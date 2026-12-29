#!/usr/bin/env python3
"""WP-12 (PORT-BIDI-07, AT-BIDI-13):
1. HarfBuzz / npktext-shape Handoff Gate (1,000+ mixed English + Arabic + Hebrew + digits +
   brackets + combining marks + isolates + overrides + L4 mirrors sentences, including soft
   wrapped line slices, at -O0 and -O2):
   - Paginated `line_runs` produces identical runs across page sizes (1, 3, 256)
   - Every `BidiRun` carries a strictly ascending logical UTF-8 byte slice `[byte_start, byte_end)`
     with zero double-reversal defects when fed through a HarfBuzz-style per-run shaper
     (L4 mirror in RTL, shape in logical order, reverse RTL run ONCE) -> matches
     `uax9_reference.reorder_line_l1_l2` 100.00%
   - Every byte of the line lies in exactly one `BidiRun`
   - `line_run_mirrors` (cap=1 and cap=256) and `MirrorIter` agree 100% with Unicode 18.0.0 L4
2. Exhaustive Unicode 18.0.0 L4 Mirror Sweep:
   - Feeds ALL Unicode 18.0.0 `Bidi_Mirrored=Y` code points (both the 438 `BidiMirroring.txt`
     substitutions and all `rtlm`-only mirrored symbols, BMP + non-BMP) interspersed with
     non-mirrored scalars and ill-formed UTF-8 bytes through `MirrorIter`
   - Verifies 100.00% match on RTL runs and 0 mirrors on LTR runs (levels 0 and 2)
3. Proves both NIKOS harnesses SAFE with 100% reachability across all 6 new WP-12 functions in
   `src/layout/reorder_l1_l4.npk`, zero floating point, zero recursion, and zero indirect calls
   across all 19 functions in `src/layout/reorder_l1_l4.npk`.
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

WP12_FUNCS = {
    "npk.reorder_l1_l4.line_runs_body",
    "npk.reorder_l1_l4.line_runs",
    "npk.reorder_l1_l4.mirror_iter_init",
    "npk.reorder_l1_l4.mirror_iter_next",
    "npk.reorder_l1_l4.line_run_mirrors_body",
    "npk.reorder_l1_l4.line_run_mirrors",
}

DIR_NAMES = ("AutoLtr", "AutoRtl", "FixedLtr", "FixedRtl")
RUN_L1_RESET = 1
RUN_HAS_MIRRORED = 2
RUN_HAS_CONTROLS = 4
X9_CLASSES = {"RLE", "LRE", "RLO", "LRO", "PDF", "BN"}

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


def build_handoff_cases() -> list[tuple[int, bytes, int, int]]:
    """1,000+ mixed English + Arabic + Hebrew + bracket + L4 mirror lines (full & wrapped)."""
    cases: list[tuple[int, bytes, int, int]] = []

    hand_texts = [
        "Hello, \u0645\u0631\u062d\u0628\u0627 (\u05e9\u05dc\u05d5\u05dd) 123!",
        "\u0627\u0644\u0639\u0631\u0628\u064a\u0629 (Arabic) \u05e2\u05d1\u05e8\u05d9\u05ea [Hebrew] 456",
        "\u05e9\u05dc\u05d5\u05dd (\u222b x) + \u0645\u0631\u062d\u0628\u0627\u064b <\u05d0> ",
        "English (paren) \u05d0 (\u05d1 [c] \u05d2) end",
        f"\u0645\u0631\u062d\u0628\u0627 {LRI}a(b){PDI} \u05d0(\u2208)\u05d1 ",
        f"{RLO}abc(1){PDF} \u05e9\u05dc\u05d5\u05dd \u2329\u05d0\u3009",
        "Pure ASCII (no mirroring!) [123] <abc>",
        "Caf\u00e9 (na\u00efve) \u00abfr\u00bb 42",
        f"\u05d0 {ZWSP} \t \u0627(\u0628) \u222b ",
        "\u05d0\u0301(\u0645\u064e\u0631\u0652\u062d\u064e\u0628\u064e\u0627) 2026",
    ]
    for text in hand_texts:
        b = text.encode("utf-8")
        ranges = utf8_char_ranges(b)
        for dm in (0, 1, 2, 3):
            # Full line
            cases.append((dm, b, 0, len(b)))
            # Wrapped mid-cut (two lines)
            if len(ranges) >= 4:
                mid = ranges[len(ranges) // 2][0]
                cases.append((dm, b, 0, mid))
                cases.append((dm, b, mid, len(b)))

    # 1,000 seeded random mixed English + Arabic + Hebrew + brackets + mirrors + marks sentences
    rng = random.Random(2026122912)
    pool = [
        "a", "z", "Hello", "123", "\u0661\u0662",
        "\u05d0", "\u05e9\u05dc\u05d5\u05dd",
        "\u0627", "\u0645\u0631\u062d\u0628\u0627", "\u0645\u064e",
        " ", "\t", "(", ")", "[", "]", "<", ">", "\u2329", "\u3009",
        "\u222b", "\u2208", "\u2264", NSM, ZWSP,
        LRI, RLI, FSI, PDI, LRE, RLE, LRO, RLO, PDF,
    ]
    for i in range(1000):
        dm = rng.randint(0, 3)
        parts = rng.choices(pool, k=rng.randint(3, 18))
        b = "".join(parts).encode("utf-8")
        ranges = utf8_char_ranges(b)
        bounds = [0] + [be for _, be, _ in ranges]
        if i % 3 == 0:
            lo, hi = 0, len(b)
        else:
            a_i = rng.randrange(len(bounds))
            b_i = rng.randrange(len(bounds))
            lo, hi = (bounds[a_i], bounds[b_i]) if a_i <= b_i else (bounds[b_i], bounds[a_i])
        cases.append((dm, b, lo, hi))
    return cases


def verify_handoff(
    exe: Path,
    work: Path,
    cases: list[tuple[int, bytes, int, int]],
    ucd: gen.UcdBidiData,
) -> tuple[int, int]:
    in_path = work / f"{exe.name}.handoff.in"
    out_path = work / f"{exe.name}.handoff.out"
    payload = bytearray(struct.pack("<I", len(cases)))
    for dm, utf8, lo, hi in cases:
        payload.append(dm)
        payload.extend(struct.pack("<I", len(utf8)))
        payload.extend(utf8)
        payload.extend(struct.pack("<II", lo, hi))
    in_path.write_bytes(payload)
    subprocess.run([exe, "handoff", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0
    total_runs = 0
    total_mirrors = 0

    for idx, (dm, utf8, lo, hi) in enumerate(cases):
        (nruns,) = struct.unpack_from("<I", blob, off)
        off += 4
        runs = []
        run_mirrors = []
        for _ in range(nruns):
            bs, be, rl, rd, rf = struct.unpack_from("<IIBBB", blob, off)
            off += 11
            (nm,) = struct.unpack_from("<I", blob, off)
            off += 4
            mirs = []
            for _ in range(nm):
                ms, me, ocp, mcp, hcp = struct.unpack_from("<IIIIB", blob, off)
                off += 17
                mirs.append((ms, me, ocp, mcp, bool(hcp)))
            runs.append((bs, be, rl, rd, rf))
            run_mirrors.append(mirs)

        ranges = utf8_char_ranges(utf8)
        cps = [cp for _, _, cp in ranges]
        res = ref.analyze_codepoints(cps, para_dir=DIR_NAMES[dm], ucd=ucd)
        bound_to_char = {0: 0}
        for ci, (_, be, _) in enumerate(ranges):
            bound_to_char[be] = ci + 1
        lo_c, hi_c = bound_to_char[lo], bound_to_char[hi]
        _, want_vis_abs = ref.reorder_line_l1_l2(
            res.orig_types, res.resolved_levels, res.para_level, lo_c, hi_c
        )
        ctx = f"{exe.name} handoff#{idx} ({DIR_NAMES[dm]}) [{lo},{hi})"

        if lo == hi:
            assert runs == [], f"{ctx}: expected 0 runs on empty line, got {runs}"
            continue

        # 1. Every run has strictly ascending logical byte range [bs, be), valid UTF-8 boundaries,
        #    and every byte in [lo, hi) is covered by EXACTLY one run!
        by_logical = sorted(runs, key=lambda r: r[0])
        assert by_logical[0][0] == lo and by_logical[-1][1] == hi, f"{ctx}: tiling mismatch {by_logical}"
        for a, b in zip(by_logical, by_logical[1:]):
            assert a[0] < a[1] and a[1] == b[0], f"{ctx}: overlap/gap {by_logical}"
        for bs, be, rl, rd, rf in runs:
            assert bs in bound_to_char and be in bound_to_char, f"{ctx}: non-boundary run [{bs},{be})"
            assert bs < be, f"{ctx}: empty/inverted run [{bs},{be})"
            assert rd == (1 if (rl & 1) else 0), f"{ctx}: dir/level mismatch"

        # 2. Simulate HarfBuzz / npktext-shape handoff (ZERO double-reversal check!):
        #    Iterate visual runs left-to-right; pass UNREVERSED logical UTF-8 slice utf8[bs:be]
        #    and run.dir; inside an RTL run apply L4 mirrors in logical order and reverse ONCE!
        shaped_vis_abs: list[int] = []
        for (bs, be, rl, rd, rf), got_mirs in zip(runs, run_mirrors):
            r_lo_c = bound_to_char[bs]
            r_hi_c = bound_to_char[be]
            # Verify slice bytes are literally ascending logical utf8[bs:be]
            slice_bytes = utf8[bs:be]
            slice_chars = utf8_char_ranges(slice_bytes)
            assert [cp for _, _, cp in slice_chars] == cps[r_lo_c:r_hi_c], f"{ctx}: slice mismatch"

            # Verify L4 mirrors emitted for this run match UAX #9 L4 exactly!
            want_mirs = []
            if rd == 1:
                for c_bs, c_be, cp in slice_chars:
                    if ucd.mirrored[cp]:
                        mcp = ucd.mirror_map.get(cp, cp)
                        want_mirs.append((bs + c_bs, bs + c_be, cp, mcp, mcp != cp))
            assert got_mirs == want_mirs, f"{ctx} run[{bs},{be}) dir={rd}:\n  got ={got_mirs}\n  want={want_mirs}"
            if rd == 1 and want_mirs:
                assert (rf & RUN_HAS_MIRRORED) != 0, f"{ctx}: missing RUN_HAS_MIRRORED"
            else:
                assert (rf & RUN_HAS_MIRRORED) == 0, f"{ctx}: spurious RUN_HAS_MIRRORED"

            # Non-X9 visible characters in strictly ascending logical order inside the run
            run_vis = [ci for ci in range(r_lo_c, r_hi_c) if res.orig_types[ci] not in X9_CLASSES]
            if rd == 1:
                # Shaper reverses RTL run ONCE after logical GSUB/GPOS!
                run_vis.reverse()
            shaped_vis_abs.extend(run_vis)

            total_runs += 1
            total_mirrors += len(got_mirs)

        # Confirm zero double-reversal defects: HarfBuzz-shaped visual stream == UAX #9 L2 order!
        assert shaped_vis_abs == want_vis_abs, (
            f"{ctx}: HarfBuzz handoff visual order mismatch!\n  got ={shaped_vis_abs}\n  want={want_vis_abs}"
        )

    assert off == len(blob), f"{exe.name}: trailing bytes in handoff output"
    return total_runs, total_mirrors


def verify_exhaustive_l4_mirrors(exe: Path, work: Path, ucd: gen.UcdBidiData) -> tuple[int, int, int]:
    """Feed EVERY Unicode 18.0.0 Bidi_Mirrored=Y code point (BMP + non-BMP, paired + rtlm-only)
    plus non-mirrored chars and ill-formed UTF-8 through MirrorIter and verify 100.00% match."""
    buf = bytearray()
    expected: list[tuple[int, int, int, int, bool]] = []
    n_cp_mirror = 0
    n_rtlm_only = 0

    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        if ucd.mirrored[cp]:
            start = len(buf)
            enc = chr(cp).encode("utf-8")
            buf.extend(enc)
            end = len(buf)
            mcp = ucd.mirror_map.get(cp, cp)
            has_cp = mcp != cp
            if has_cp:
                n_cp_mirror += 1
            else:
                n_rtlm_only += 1
            expected.append((start, end, cp, mcp, has_cp))
            # Intersperse non-mirrored ASCII, Hebrew, Arabic, and ill-formed UTF-8 bytes
            if len(expected) % 17 == 0:
                buf.extend("a\u05d0\u0627".encode("utf-8"))
            if len(expected) % 53 == 0:
                buf.extend(b"\x80\xff\xc0\xaf")

    in_path = work / f"{exe.name}.mirrors.in"
    out_path = work / f"{exe.name}.mirrors.out"
    in_path.write_bytes(buf)
    subprocess.run([exe, "mirrors", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    (cnt,) = struct.unpack_from("<I", blob, 0)
    off = 4
    got = []
    for _ in range(cnt):
        ms, me, ocp, mcp, hcp = struct.unpack_from("<IIIIB", blob, off)
        off += 17
        got.append((ms, me, ocp, mcp, bool(hcp)))
    assert off == len(blob)
    assert got == expected, f"{exe.name}: exhaustive L4 mirror mismatch ({len(got)} vs {len(expected)})"
    return len(expected), n_cp_mirror, n_rtlm_only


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


def check_ir_and_reachability(ll_path: Path, keep: Path) -> tuple[int, int, int]:
    ir = ll_path.read_text()
    funcs = {m[1] or m[2]: m[3] for m in FUNCTION.finditer(ir)}
    all_r_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.reorder_l1_l4.")}
    assert len(all_r_funcs) == 19, f"unexpected reorder_l1_l4 functions ({len(all_r_funcs)}): {sorted(all_r_funcs)}"
    assert WP12_FUNCS.issubset(all_r_funcs), f"missing WP-12 functions: {sorted(WP12_FUNCS - set(all_r_funcs))}"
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

    target_funcs = {k: all_r_funcs[k] for k in WP12_FUNCS}
    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(target_funcs), len(all_r_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in target_funcs}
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
    assert set(best) == set(target_funcs), f"uncalled WP-12 functions: {sorted(set(target_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in WP-12 functions: {unreached}"
    return sum(n for _, n in best.values()), len(target_funcs), len(all_r_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    cases = build_handoff_cases()

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp12-") as tmp, ThreadPoolExecutor(2) as pool:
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

        total_runs = 0
        total_mirrors = 0
        n_all_mir = n_cp = n_rtlm = 0
        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            total_runs, total_mirrors = verify_handoff(exe, work, cases, ucd)
            n_all_mir, n_cp, n_rtlm = verify_exhaustive_l4_mirrors(exe, work, ucd)

        for job in proofs:
            job.result()

        total_acc, n_wp12, n_all = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-12 PASS (PORT-BIDI-07, AT-BIDI-13): {len(cases):,} mixed English/Arabic/Hebrew lines "
        f"({total_runs:,} visual runs, {total_mirrors:,} L4 mirrors) verified at -O0/-O2 with exact "
        f"pagination & 0 HarfBuzz double-reversal defects; exhaustive L4 sweep matched all {n_all_mir} "
        f"Unicode 18.0.0 Bidi_Mirrored=Y code points ({n_cp} cp-mirrored + {n_rtlm} rtlm-only, 0 on LTR); "
        + (f"{len(HARNESSES)} NIKOS harnesses SKIPPED (IR checked: 0 floats/recursion across all {n_all} funcs)" if total_acc == 0 else f"{len(HARNESSES)} NIKOS harnesses SAFE ({total_acc}/{total_acc} accesses in {n_wp12} WP-12 funcs, 0 floats/recursion across all {n_all} funcs)")
    )


if __name__ == "__main__":
    main()
