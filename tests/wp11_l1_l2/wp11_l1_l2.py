#!/usr/bin/env python3
"""WP-11 (AT-BIDI-12):
1. Generates 1,000 mixed-direction UTF-8 paragraphs (plus hand-crafted L1/L2 edge cases
   including tabs S, trailing WS/isolates bridged by X9 controls, odd-level L1 resets, and
   multi-segment lines), cuts EVERY paragraph into two lines at EVERY code-point boundary,
   and verifies at -O0 and -O2 against tests/uax9_reference.py:
   - Both lines' post-L1 levels and visual character order match uax9_reference.reorder_line_l1_l2
   - Exact logical<->visual character bijection (verified inside Nitpick & Python)
   - paragraph_level_runs is bit-for-bit unchanged afterwards (resolved_levels[] not mutated)
   - No line run crosses a paragraph level run, line runs tile [lo, hi) exactly, and
     RUN_L1_RESET marks runs whose level L1 changed
2. Proves both NIKOS harnesses SAFE with 100% reachability across src/layout/reorder_l1_l4.npk,
   zero floating point, zero recursion, and zero indirect calls.
"""

import collections
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import random
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().with_suffix(".npk")
ROOT = SOURCE.parents[2]
HARNESSES = re.findall(r"^pub func:(nikos_\w+)", SOURCE.read_text(), re.M)

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import gen_ucd_bidi_tables as gen  # noqa: E402
import uax9_reference as ref  # noqa: E402

ACCESS = re.compile(r"(?:^ *|= )(?:load|store|[su]div|[su]rem) |@llvm\.mem")
FLOAT = re.compile(r"\b(?:half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|f(?:add|sub|mul|div|rem|neg|cmp)|fp(?:to[su]i|ext|trunc)|[su]itofp)\b")
FUNCTION = re.compile(r'^define [^@\n]*@(?:"([^"\n]+)"|([\w.$]+))\((.*?)^\}$', re.M | re.S)
NAME = re.compile(r'@(?:"([^"\n]+)"|([\w.$]+))')

DIR_NAMES = ("AutoLtr", "AutoRtl", "FixedLtr", "FixedRtl")
LEVEL_REMOVED = 255
RUN_L1_RESET = 1
RUN_HAS_MIRRORED = 2
RUN_HAS_CONTROLS = 4
CTL_ORIG_CLASSES = {"LRE", "LRO", "RLE", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"}

LRI, RLI, FSI, PDI = "\u2066", "\u2067", "\u2068", "\u2069"
LRE, RLE, LRO, RLO, PDF = "\u202A", "\u202B", "\u202D", "\u202E", "\u202C"
ZWSP, NSM = "\u200B", "\u0301"


def utf8_char_ranges(utf8: bytes) -> list[tuple[int, int, int]]:
    text = utf8.decode("utf-8", "replace")
    out: list[tuple[int, int, int]] = []
    off = 0
    for ch in text:
        cp = ord(ch)
        step = len(ch.encode("utf-8")) if ch != "\uFFFD" else ref._fffd_len(utf8, off)
        out.append((off, off + step, cp))
        off += step
    assert off == len(utf8)
    return out


def build_single_seg_cases() -> list[tuple[int, bytes, list[int]]]:
    """1,000+ single-segment mixed paragraphs, each cut at EVERY code-point boundary."""
    cases: list[tuple[int, bytes, list[int]]] = []

    hand = [
        "Hello שלום 123 ",
        "שלום world 456  ",
        f"א {ZWSP} {LRI}a{PDI} \tב ",
        f"א {ZWSP}\tב ",
        f"א {LRE}{PDF}\tב ",
        f"א {LRE} {PDF} ",
        f"{RLO}abc {PDF} שלום ",
        f"a {RLI}א {ZWSP} {PDI} b",
        f"א 123 \t (test) ",
        f"a {LRI}א{PDI} {RLI}b{PDI} ",
        f"{ZWSP}א{ZWSP} {ZWSP}",
        "(\u05d0) + (\u0627) 123 ",
    ]
    for t in hand:
        b = t.encode("utf-8")
        bounds = [0] + [be for _, be, _ in utf8_char_ranges(b)]
        for dm in (0, 1, 2, 3):
            cases.append((dm, b, bounds))

    # 1,000 seeded random mixed paragraphs (always containing at least one RTL or control char
    # so the full L1/L2 pipeline runs on every single one!)
    rng = random.Random(2026122911)
    pool = [
        "a", "b", "א", "ב", "ا", "1", "\u0661", " ", " ", "\t",
        "(", ")", "\u2329", "\u3009", NSM, ZWSP,
        LRI, RLI, FSI, PDI, LRE, RLE, LRO, RLO, PDF,
    ]
    rtl_seed = ["א", "ا", RLI, LRI, RLE, RLO]
    for _ in range(1000):
        dm = rng.randint(0, 3)
        chars = rng.choices(pool, k=rng.randint(2, 22))
        chars[rng.randrange(len(chars))] = rng.choice(rtl_seed)
        b = "".join(chars).encode("utf-8")
        bounds = [0] + [be for _, be, _ in utf8_char_ranges(b)]
        cases.append((dm, b, bounds))
    return cases


def unpack_line_result(blob: bytes, off: int):
    (m,) = struct.unpack_from("<I", blob, off)
    off += 4
    lvls = list(blob[off : off + m])
    off += m
    (vlen,) = struct.unpack_from("<I", blob, off)
    off += 4
    v2l = list(struct.unpack_from(f"<{vlen}I", blob, off))
    off += 4 * vlen
    (rcnt,) = struct.unpack_from("<I", blob, off)
    off += 4
    runs = []
    for _ in range(rcnt):
        bs, be, rl, rd, rf = struct.unpack_from("<IIBBB", blob, off)
        off += 11
        runs.append((bs, be, rl, rd, rf))
    return m, lvls, v2l, runs, off


def check_line_runs_invariants(
    runs: list[tuple[int, int, int, int, int]],
    para_runs: list[tuple[int, int, int]],
    line_lo: int,
    line_hi: int,
    para_level: int,
    pre_lvls: list[int],
    post_lvls: list[int],
    orig_types: list[str],
    char_ranges: list[tuple[int, int, int]],
    ucd: gen.UcdBidiData,
    ctx: str,
) -> None:
    if line_lo == line_hi:
        assert runs == [], f"{ctx}: expected 0 runs on empty line, got {runs}"
        return
    # 1. Line runs must tile [line_lo, line_hi) when sorted by byte_start (each byte covered once).
    by_logical = sorted(runs, key=lambda r: r[0])
    assert by_logical[0][0] == line_lo and by_logical[-1][1] == line_hi, (
        f"{ctx}: line runs {by_logical} do not tile [{line_lo}, {line_hi})"
    )
    for a, b in zip(by_logical, by_logical[1:]):
        assert a[0] < a[1] and a[1] == b[0], f"{ctx}: gap/overlap in line runs {by_logical}"

    # 2. NO line run may cross a paragraph level run!
    for bs, be, rl, rd, rf in runs:
        assert rd == (1 if (rl & 1) else 0), f"{ctx}: dir mismatch on run {(bs, be, rl, rd, rf)}"
        contained = any(pbs <= bs and be <= pbe for pbs, pbe, _ in para_runs)
        assert contained, f"{ctx}: line run [{bs}, {be}) crosses paragraph_level_runs {para_runs}"

    # 3. Effective post-L1 levels (including UAX #9 sec 5.2 X9 propagation) and run flags match.
    eff_post: list[int] = []
    prev_vis = para_level
    for lv in post_lvls:
        if lv == LEVEL_REMOVED:
            eff_post.append(prev_vis)
        else:
            eff_post.append(lv)
            prev_vis = lv

    for bs, be, rl, _, rf in runs:
        is_reset = (rf & RUN_L1_RESET) != 0
        want_mir = False
        want_ctl = False
        for idx, (cbs, cbe, cp) in enumerate(char_ranges):
            if cbs >= bs and cbe <= be:
                if (rl & 1) and bool(ucd.mirrored[cp]):
                    want_mir = True
                if orig_types[idx] in CTL_ORIG_CLASSES:
                    want_ctl = True
                assert eff_post[idx] == rl, f"{ctx}: char {idx} eff_post={eff_post[idx]} != run lvl={rl}"
                assert (eff_post[idx] != pre_lvls[idx]) == is_reset, (
                    f"{ctx}: char {idx} pre={pre_lvls[idx]} eff_post={eff_post[idx]} reset={is_reset}"
                )
        assert bool(rf & RUN_HAS_MIRRORED) == want_mir, f"{ctx}: RUN_HAS_MIRRORED mismatch on {(bs, be, rl, rf)}"
        assert bool(rf & RUN_HAS_CONTROLS) == want_ctl, f"{ctx}: RUN_HAS_CONTROLS mismatch on {(bs, be, rl, rf)}"


def verify_cuts_batch(
    exe: Path,
    work: Path,
    cases: list[tuple[int, bytes, list[int]]],
    ucd: gen.UcdBidiData,
) -> int:
    in_path = work / f"{exe.name}.cuts.in"
    out_path = work / f"{exe.name}.cuts.out"
    payload = bytearray(struct.pack("<I", len(cases)))
    for dm, utf8, cuts in cases:
        payload.append(dm)
        payload.extend(struct.pack("<I", len(utf8)))
        payload.extend(utf8)
        payload.extend(struct.pack("<I", len(cuts)))
        for cut in cuts:
            payload.extend(struct.pack("<I", cut))
    in_path.write_bytes(payload)
    subprocess.run([exe, "cuts", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0
    total_lines = 0

    for idx, (dm, utf8, cuts) in enumerate(cases):
        (pr_cnt,) = struct.unpack_from("<I", blob, off)
        off += 4
        para_runs = []
        for _ in range(pr_cnt):
            pbs, pbe, plv = struct.unpack_from("<IIB", blob, off)
            off += 9
            para_runs.append((pbs, pbe, plv))

        ranges = utf8_char_ranges(utf8)
        cps = [cp for _, _, cp in ranges]
        res = ref.analyze_codepoints(cps, para_dir=DIR_NAMES[dm], ucd=ucd)
        bound_to_char = {0: 0}
        for ci, (_, be, _) in enumerate(ranges):
            bound_to_char[be] = ci + 1
        # Pre-L1 resolved levels (with X9 filled from prev visible for run invariant check)
        pre_lvls = []
        prev_vis = res.para_level
        for rlv in res.resolved_levels:
            if rlv is None:
                pre_lvls.append(prev_vis)
            else:
                pre_lvls.append(rlv)
                prev_vis = rlv

        for cut in cuts:
            c_idx = bound_to_char[cut]
            for line_i, (lo_b, hi_b, lo_c, hi_c) in enumerate(((0, cut, 0, c_idx), (cut, len(utf8), c_idx, len(cps)))):
                m, got_lvls, got_v2l, got_runs, off = unpack_line_result(blob, off)
                want_lvls_opt, want_vis_abs = ref.reorder_line_l1_l2(
                    res.orig_types, res.resolved_levels, res.para_level, lo_c, hi_c
                )
                want_lvls = [LEVEL_REMOVED if lv is None else lv for lv in want_lvls_opt]
                want_v2l = [abs_i - lo_c for abs_i in want_vis_abs]

                ctx = f"{exe.name} case#{idx} ({DIR_NAMES[dm]}) cut={cut} line{line_i+1}=[{lo_b},{hi_b})"
                if m != len(want_lvls) or got_lvls != want_lvls or got_v2l != want_v2l:
                    raise AssertionError(
                        f"{ctx} text={utf8.decode('utf-8', 'replace')!r}:\n"
                        f"  got  lvls={got_lvls} v2l={got_v2l}\n"
                        f"  want lvls={want_lvls} v2l={want_v2l}"
                    )
                check_line_runs_invariants(
                    got_runs, para_runs, lo_b, hi_b, res.para_level,
                    pre_lvls[lo_c:hi_c], got_lvls, res.orig_types[lo_c:hi_c],
                    ranges[lo_c:hi_c], ucd, ctx
                )
                total_lines += 1

    assert off == len(blob), f"{exe.name}: trailing output bytes"
    return total_lines


def verify_multi_segment(exe: Path, work: Path, ucd: gen.UcdBidiData) -> int:
    """Verify multi-segment lines (LTR-first and RTL-first segments placed along first segment's dir)."""
    multi_cases = [
        (0, "abc\nשלום".encode("utf-8")),       # seg 0 LTR ("abc\n"), seg 1 RTL ("שלום") -> [seg0, seg1]
        (0, "שלום\nabc".encode("utf-8")),       # seg 0 RTL ("שלום\n"), seg 1 LTR ("abc") -> [seg1, seg0]!
        (0, "שלום\nעולם".encode("utf-8")),      # seg 0 RTL, seg 1 RTL -> [seg1, seg0]!
        (0, "abc\nשלום\n123".encode("utf-8")),  # 3 segs, LTR-first -> [seg0, seg1, seg2]
        (0, "שלום\nabc\nעולם".encode("utf-8")), # 3 segs, RTL-first -> [seg2, seg1, seg0]!
    ]
    in_path = work / f"{exe.name}.multi.in"
    out_path = work / f"{exe.name}.multi.out"
    payload = bytearray(struct.pack("<I", len(multi_cases)))
    for dm, utf8 in multi_cases:
        payload.append(dm)
        payload.extend(struct.pack("<I", len(utf8)))
        payload.extend(utf8)
        payload.extend(struct.pack("<II", 1, len(utf8)))  # single cut at end -> line1 is full slice
    in_path.write_bytes(payload)
    subprocess.run([exe, "cuts", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0

    for idx, (dm, utf8) in enumerate(multi_cases):
        (pr_cnt,) = struct.unpack_from("<I", blob, off)
        off += 4 + 9 * pr_cnt
        m, got_lvls, got_v2l, got_runs, off = unpack_line_result(blob, off)
        _, _, _, _, off = unpack_line_result(blob, off)  # empty tail line2

        # Reference: apply L1 & L2 per P1 segment, place segments in logical order along first seg's dir.
        pos = 0
        c_off = 0
        seg_orders = []
        seg_lvls = []
        first_pl = None
        while pos < len(utf8):
            end = ref.next_paragraph_break_utf8(utf8, pos)
            seg_cps = [cp for _, _, cp in utf8_char_ranges(utf8[pos:end])]
            res = ref.analyze_codepoints(seg_cps, para_dir=DIR_NAMES[dm], ucd=ucd)
            if first_pl is None:
                first_pl = res.para_level
            seg_lvls.extend(LEVEL_REMOVED if lv is None else lv for lv in res.line_levels)
            seg_orders.append([c_off + x for x in res.visual_order])
            c_off += len(seg_cps)
            pos = end
        if first_pl == 1:
            seg_orders.reverse()
        want_v2l = [x for seg in seg_orders for x in seg]
        assert got_lvls == seg_lvls and got_v2l == want_v2l, (
            f"{exe.name} multi#{idx}: got lvls={got_lvls} v2l={got_v2l}, want lvls={seg_lvls} v2l={want_v2l}"
        )
    assert off == len(blob)
    return len(multi_cases)


def accesses(body: str, lines: dict[str, int]) -> tuple[str, dict[int, int]]:
    code, block, blocks, before, returns = [], "", [], collections.defaultdict(set), set()
    for line in body.split("\n")[1:]:
        if not line.strip() or line.lstrip().startswith("#dbg"):
            continue
        if label := re.match(r'(?:"([^"]+)"|([\w.$]+)):', line):
            block = label[1] or label[2]
        code.append(line)
        blocks.append(block)
        for target in re.findall(r'label %(?:"([^"]+)"|([\w.$]+))', line):
            before[target[0] or target[1]].add(block)
        if line.startswith("  ret "):
            returns.add(block)
    alive, todo = set(returns), list(returns)
    while todo:
        new = before[todo.pop()] - alive
        alive |= new
        todo += new
    found, plain = {}, []
    for place, (line, block) in enumerate(zip(code, blocks)):
        plain.append(re.sub(r"nikos\.unknown\.\d+|@npk_chain_reset\(i32 \d+\)|, !dbg !\d+|#\d+| *; preds.*", "", line))
        at = re.search(r", !dbg !(\d+)", line)
        if at and block in alive and ACCESS.search(line) and "%nikos.cell." not in line:
            found[lines[at[1]]] = place
    return hashlib.sha256("\n".join(plain).encode()).hexdigest(), found


WP11_FUNCS = {
    "npk.reorder_l1_l4.is_l1_reset_class",
    "npk.reorder_l1_l4.count_line_chars",
    "npk.reorder_l1_l4.reverse_run_span",
    "npk.reorder_l1_l4.l2_reverse_segment",
    "npk.reorder_l1_l4.apply_l1_segment",
    "npk.reorder_l1_l4.reorder_line_body",
    "npk.reorder_l1_l4.reorder_line",
    "npk.reorder_l1_l4.line_run_count",
    "npk.reorder_l1_l4.line_run_at",
    "npk.reorder_l1_l4.line_post_l1_levels_body",
    "npk.reorder_l1_l4.line_post_l1_levels",
    "npk.reorder_l1_l4.line_visual_char_order_body",
    "npk.reorder_l1_l4.line_visual_char_order",
}


def check_ir_and_reachability(ll_path: Path, keep: Path) -> tuple[int, int]:
    ir = ll_path.read_text()
    funcs = {m[1] or m[2]: m[3] for m in FUNCTION.finditer(ir)}
    all_r_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.reorder_l1_l4.")}
    assert WP11_FUNCS.issubset(all_r_funcs), f"missing WP-11 functions: {sorted(WP11_FUNCS - set(all_r_funcs))}"
    r_funcs = {k: all_r_funcs[k] for k in WP11_FUNCS}
    for name, body in all_r_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in all_r_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(r_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in r_funcs}
        for name, (form, found) in code.items():
            places[name, form] |= set(found.values())
        for db_path in keep.glob(f"{ll.stem}.*.db"):
            db = sqlite3.connect(db_path)
            for name, line in db.execute(
                "SELECT DISTINCT f.name, s.line FROM checks c JOIN statements s ON s.id = c.statement_id"
                " JOIN functions f ON f.id = s.function_id WHERE c.status != 3"
            ):
                if name in code and line in code[name][1]:
                    seen[name, code[name][0]].add(code[name][1][line])
    best = {}
    for (name, form), found in places.items():
        left = len(found - seen[name, form])
        best[name] = min(best.get(name, (left, len(found))), (left, len(found)))
    assert set(best) == set(r_funcs), f"uncalled functions: {sorted(set(r_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in reorder_l1_l4: {unreached}"
    return sum(n for _, n in best.values()), len(r_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    cases = build_single_seg_cases()

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp11-") as tmp, ThreadPoolExecutor(2) as pool:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())

        proofs = [
            pool.submit(
                subprocess.run,
                [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll", f"npk.{SOURCE.stem}.{name}"],
                check=True,
                env={**os.environ, "NIKOS_KEEP": str(keep)},
            )
            for name in HARNESSES
        ]

        total_lines = 0
        n_multi = 0
        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            total_lines = verify_cuts_batch(exe, work, cases, ucd)
            n_multi = verify_multi_segment(exe, work, ucd)

        for job in proofs:
            job.result()

        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-11 PASS (AT-BIDI-12): {len(cases):,} paragraphs ({total_lines:,} wrapped line slices across every "
        f"code-point break) + {n_multi} multi-segment lines matched uax9_reference at -O0/-O2 with ParaSlot "
        f"immutable & zero cross-run splits; "
        + (f"{len(HARNESSES)} NIKOS harnesses SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"{len(HARNESSES)} NIKOS harnesses SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
