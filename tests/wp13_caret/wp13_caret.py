#!/usr/bin/env python3
"""WP-13 (AT-BIDI-14 Parts a & b):
On 600+ generated & hand-crafted mixed-direction lines (including wrapped slices, pure-LTR,
empty lines, deep isolates/overrides, and X9 controls), with every code-point boundary a caret
stop and every unit one cell wide, verifies at -O0 and -O2 against tests/uax9_reference.py:
  (a) `caret_edges` at EVERY byte offset equals the two edges derived from the reference's
      visual order, `is_split` is true exactly where they differ in visual x, and primary
      belongs to the lower embedding level;
  (b) from the leftmost visual stop, `caret_step_visual` to the right visits `n + 1` distinct
      stops in strictly increasing x (0..n), clamps at the right end, and to the left retraces
      the exact same `n + 1` stops in reverse and clamps at the left end.
Also proves both NIKOS harnesses SAFE with 100% reachability across all 10 functions in
`src/layout/caret_selection.npk`, zero floating point, zero recursion, and zero indirect calls.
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

WP13_FUNCS = {
    "npk.caret_selection.line_base_level",
    "npk.caret_selection.find_run_ending_at",
    "npk.caret_selection.find_run_starting_at",
    "npk.caret_selection.caret_edges_body",
    "npk.caret_selection.caret_edges",
    "npk.caret_selection.find_stop_ge",
    "npk.caret_selection.unit_edge_pos",
    "npk.caret_selection.visual_unit_at",
    "npk.caret_selection.caret_to_visual_stop",
    "npk.caret_selection.caret_step_visual_body",
    "npk.caret_selection.caret_step_visual",
}

DIR_NAMES = ("AutoLtr", "AutoRtl", "FixedLtr", "FixedRtl")
KIND_IN_RUN, KIND_LINE_START, KIND_LINE_END = 0, 1, 2
AFF_UPSTREAM, AFF_DOWNSTREAM = 0, 1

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


def ref_l2_order(levels: list[int]) -> list[int]:
    """UAX #9 L2 visual order over `len(levels)` 1-cell units with effective post-L1 levels."""
    n = len(levels)
    order = list(range(n))
    if n == 0:
        return order
    max_lvl = max(levels)
    odds = [lv for lv in levels if lv & 1]
    if not odds:
        return order
    min_odd = min(odds)
    for target in range(max_lvl, min_odd - 1, -1):
        i = 0
        while i < n:
            if levels[order[i]] >= target:
                j = i + 1
                while j < n and levels[order[j]] >= target:
                    j += 1
                order[i:j] = reversed(order[i:j])
                i = j
            else:
                i += 1
    return order


def unit_edge(stops: list[int], u: int, lvl: int, right_side: bool) -> tuple[int, int]:
    odd = (lvl & 1) != 0
    use_hi = right_side != odd
    return (stops[u + 1], AFF_UPSTREAM) if use_hi else (stops[u], AFF_DOWNSTREAM)


def edge_x_from_runs(
    edge: tuple[int, int, int, int],
    runs: list[tuple[int, int, int, int]],
    stops: list[int],
    para_lvl: int,
    n: int,
) -> int:
    """Compute geometric x in [0, n] for a CaretEdge (kind, run_idx, byte_off, dir)
    under the AT-BIDI-14 model where every unit between consecutive stops is 1 cell wide."""
    kind, run_idx, byte_off, rdir = edge
    if kind == KIND_LINE_START:
        assert run_idx == -1
        return n if para_lvl == 1 else 0
    if kind == KIND_LINE_END:
        assert run_idx == -1
        return 0 if para_lvl == 1 else n
    assert kind == KIND_IN_RUN and 0 <= run_idx < len(runs)
    # Count cells to the left of run_idx
    x_run_left = 0
    for ri in range(run_idx):
        rbs, rbe, _, _ = runs[ri]
        x_run_left += sum(1 for u in range(n) if rbs <= stops[u] < rbe)
    rbs, rbe, rlvl, rd = runs[run_idx]
    assert rd == rdir and rbs <= byte_off <= rbe
    run_units = [u for u in range(n) if rbs <= stops[u] < rbe]
    # Position of logical boundary `byte_off` inside this run
    count_before = sum(1 for u in run_units if stops[u] < byte_off)
    if rd == 0:
        return x_run_left + count_before
    return x_run_left + (len(run_units) - count_before)


def build_caret_cases() -> list[tuple[int, bytes, int, int]]:
    """620+ mixed-direction lines: 500 random visible mixed lines + 120 hand/X9/wrapped/pure-LTR."""
    cases: list[tuple[int, bytes, int, int]] = []

    hand = [
        "abcd",
        "\u05d0\u05d1\u05d2",
        "ab\u05d0\u05d1cd",
        "\u05d0\u05d1ab\u05d2\u05d3",
        "Hello \u05e9\u05dc\u05d5\u05dd 123 ",
        "\u05e9\u05dc\u05d5\u05dd world 456  ",
        "a (\u05d0 123 \u05d1) z",
        f"\u05d0 {LRI}abc{PDI} \u05d1",
        f"a {RLI}\u05d0 123 \u05d1{PDI} b",
        f"a {ZWSP}\u05d0 {LRE}b{PDF} \u05d1 ",
    ]
    for text in hand:
        b = text.encode("utf-8")
        ranges = utf8_char_ranges(b)
        for dm in (0, 1, 2, 3):
            cases.append((dm, b, 0, len(b)))
            if len(ranges) >= 4:
                mid = ranges[len(ranges) // 2][0]
                cases.append((dm, b, 0, mid))
                cases.append((dm, b, mid, len(b)))

    # 500 seeded random mixed-direction lines (visible chars -> 1:1 with uax9_reference visual_order!)
    rng = random.Random(2026122913)
    vis_pool = [
        "a", "b", "x", "\u05d0", "\u05d1", "\u0627", "\u0628",
        "1", "2", "\u0661", " ", "\t", "(", ")", "[", "]",
        LRI, RLI, FSI, PDI, NSM,
    ]
    for i in range(500):
        dm = rng.randint(0, 3)
        chars = rng.choices(vis_pool, k=rng.randint(1, 24))
        b = "".join(chars).encode("utf-8")
        ranges = utf8_char_ranges(b)
        bounds = [0] + [be for _, be, _ in ranges]
        if i % 3 == 0:
            lo, hi = 0, len(b)
        else:
            ai, bi = rng.randrange(len(bounds)), rng.randrange(len(bounds))
            lo, hi = (bounds[ai], bounds[bi]) if ai <= bi else (bounds[bi], bounds[ai])
        cases.append((dm, b, lo, hi))

    # 50 extra random lines WITH X9-removed controls (LRE/RLE/LRO/RLO/PDF/ZWSP)
    x9_pool = vis_pool + [ZWSP, LRE, RLE, LRO, RLO, PDF]
    for i in range(50):
        dm = rng.randint(0, 3)
        chars = rng.choices(x9_pool, k=rng.randint(2, 20))
        b = "".join(chars).encode("utf-8")
        cases.append((dm, b, 0, len(b)))

    return cases


def verify_caret_batch(
    exe: Path,
    work: Path,
    cases: list[tuple[int, bytes, int, int]],
    ucd: gen.UcdBidiData,
) -> tuple[int, int]:
    # Precompute reference data and build binary input payload
    precomp = []
    payload = bytearray(struct.pack("<I", len(cases)))

    for dm, utf8, lo, hi in cases:
        ranges = utf8_char_ranges(utf8)
        cps = [cp for _, _, cp in ranges]
        res = ref.analyze_codepoints(cps, para_dir=DIR_NAMES[dm], ucd=ucd)
        bound_to_char = {0: 0}
        for ci, (_, be, _) in enumerate(ranges):
            bound_to_char[be] = ci + 1
        lo_c, hi_c = bound_to_char[lo], bound_to_char[hi]
        line_lvls_opt, vis_abs = ref.reorder_line_l1_l2(
            res.orig_types, res.resolved_levels, res.para_level, lo_c, hi_c
        )
        # Effective post-L1 levels (sec 5.2 X9 propagation for 1-cell units)
        eff_lvls: list[int] = []
        prev_v = res.para_level
        for lv in line_lvls_opt:
            if lv is None:
                eff_lvls.append(prev_v)
            else:
                eff_lvls.append(lv)
                prev_v = lv

        stops = [lo] + [be for _, be, _ in ranges[lo_c:hi_c]]
        n = len(stops) - 1
        assert len(eff_lvls) == n
        vis_units = ref_l2_order(eff_lvls)
        # When no X9 chars in line, vis_units MUST equal uax9_reference.reorder_line_l1_l2!
        if all(lv is not None for lv in line_lvls_opt):
            assert vis_units == [abs_i - lo_c for abs_i in vis_abs]

        if n == 0:
            start_pos = (lo, AFF_DOWNSTREAM)
        else:
            start_pos = unit_edge(stops, vis_units[0], eff_lvls[vis_units[0]], right_side=False)

        payload.append(dm)
        payload.extend(struct.pack("<I", len(utf8)))
        payload.extend(utf8)
        payload.extend(struct.pack("<III", lo, hi, len(stops)))
        for st in stops:
            payload.extend(struct.pack("<I", st))
        payload.extend(struct.pack("<IB", start_pos[0], start_pos[1]))
        precomp.append((res.para_level, stops, eff_lvls, vis_units, start_pos))

    in_path = work / f"{exe.name}.caret.in"
    out_path = work / f"{exe.name}.caret.out"
    in_path.write_bytes(payload)
    subprocess.run([exe, "caret", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0
    total_edges = 0
    total_steps = 0

    for idx, ((dm, utf8, lo, hi), (para_lvl, stops, eff_lvls, vis_units, start_pos)) in enumerate(zip(cases, precomp)):
        n = len(stops) - 1
        (nruns,) = struct.unpack_from("<I", blob, off)
        off += 4
        runs = []
        for _ in range(nruns):
            bs, be, rl, rd = struct.unpack_from("<IIBB", blob, off)
            off += 10
            runs.append((bs, be, rl, rd))

        ctx = f"{exe.name} caret#{idx} ({DIR_NAMES[dm]}) [{lo},{hi}) n={n}"
        cell_of = [0] * n
        for x, u in enumerate(vis_units):
            cell_of[u] = x

        # --- AT-BIDI-14 (a): verify caret_edges at EVERY stop k = 0..n ---
        edges_at_stop = []
        for k in range(n + 1):
            pk, pri, pbo, pd = struct.unpack_from("<BiIB", blob, off)
            off += 10
            sk, sri, sbo, sd = struct.unpack_from("<BiIB", blob, off)
            off += 10
            is_split = bool(blob[off])
            off += 1
            pe = (pk, pri, pbo, pd)
            se = (sk, sri, sbo, sd)
            edges_at_stop.append((pe, se, is_split))
            total_edges += 1

            o = stops[k]
            if n == 0:
                assert not is_split and pe == se
                assert pe == (KIND_LINE_START, -1, lo, para_lvl), f"{ctx}: empty edge {pe}"
                continue

            # Reference trailing edge of char k - 1 (or LineStart)
            if k == 0:
                xa = n if para_lvl == 1 else 0
                la, da, ka = para_lvl, para_lvl, KIND_LINE_START
            else:
                la = eff_lvls[k - 1]
                da = la & 1
                xa = cell_of[k - 1] if da == 1 else cell_of[k - 1] + 1
                ka = KIND_IN_RUN

            # Reference leading edge of char k (or LineEnd)
            if k == n:
                xb = 0 if para_lvl == 1 else n
                lb, db, kb = para_lvl, para_lvl, KIND_LINE_END
            else:
                lb = eff_lvls[k]
                db = lb & 1
                xb = cell_of[k] + 1 if db == 1 else cell_of[k]
                kb = KIND_IN_RUN

            want_split = xa != xb
            assert is_split == want_split, (
                f"{ctx} k={k} off={o}: got is_split={is_split} want={want_split} "
                f"(xa={xa}, xb={xb}, pe={pe}, se={se})"
            )
            px = edge_x_from_runs(pe, runs, stops, para_lvl, n)
            sx = edge_x_from_runs(se, runs, stops, para_lvl, n)
            assert pbo == o and sbo == o, f"{ctx} k={k}: wrong byte_off {pe}, {se}"
            if not want_split:
                assert pe == se, f"{ctx} k={k}: non-split primary != secondary"
                assert px == xa == xb and pd == da == db, f"{ctx} k={k}: got ({px},{pd}) want ({xa},{da})"
            else:
                if la <= lb:
                    w_px, w_pd, w_pk = xa, da, ka
                    w_sx, w_sd, w_sk = xb, db, kb
                else:
                    w_px, w_pd, w_pk = xb, db, kb
                    w_sx, w_sd, w_sk = xa, da, ka
                assert (px, pd, pk) == (w_px, w_pd, w_pk), (
                    f"{ctx} k={k}: primary got ({px},{pd},{pk}) want ({w_px},{w_pd},{w_pk})"
                )
                assert (sx, sd, sk) == (w_sx, w_sd, w_sk), (
                    f"{ctx} k={k}: secondary got ({sx},{sd},{sk}) want ({w_sx},{w_sd},{w_sk})"
                )

        # --- AT-BIDI-14 (b): verify caret_step_visual right & left full traversal ---
        right_seq = []
        for _ in range(n + 2):
            ro, ra = struct.unpack_from("<IB", blob, off)
            off += 5
            right_seq.append((ro, ra))
        left_seq = []
        for _ in range(n + 2):
            lo_p, la_p = struct.unpack_from("<IB", blob, off)
            off += 5
            left_seq.append((lo_p, la_p))
        total_steps += 2 * (n + 1)

        if n == 0:
            assert right_seq == [start_pos, start_pos] and left_seq == [start_pos, start_pos]
            continue

        # Reference canonical CaretPos at every visual stop v = 0..n
        want_stops: list[tuple[int, int]] = []
        for v in range(n + 1):
            if v == 0:
                u0 = vis_units[0]
                want_stops.append(unit_edge(stops, u0, eff_lvls[u0], right_side=False))
            elif v == n:
                un = vis_units[n - 1]
                want_stops.append(unit_edge(stops, un, eff_lvls[un], right_side=True))
            else:
                ul, ur = vis_units[v - 1], vis_units[v]
                if eff_lvls[ul] <= eff_lvls[ur]:
                    want_stops.append(unit_edge(stops, ul, eff_lvls[ul], right_side=True))
                else:
                    want_stops.append(unit_edge(stops, ur, eff_lvls[ur], right_side=False))

        # 1. Right traversal visits n + 1 distinct stops in increasing x (0..n), then clamps!
        got_right = right_seq[: n + 1]
        assert got_right == want_stops, f"{ctx}: right traversal mismatch:\n  got ={got_right}\n  want={want_stops}"
        assert len(set(got_right)) == n + 1, f"{ctx}: duplicate stops in right traversal: {got_right}"
        assert right_seq[n + 1] == got_right[-1], f"{ctx}: right end did not clamp!"

        # 2. Left traversal retraces the EXACT same n + 1 stops in reverse, then clamps!
        got_left = left_seq[: n + 1]
        assert got_left == list(reversed(got_right)), f"{ctx}: left traversal did not retrace right!"
        assert left_seq[n + 1] == got_left[-1], f"{ctx}: left end did not clamp!"

        # 3. Cross-check: at every visual stop v, caret_edges(pos.byte_off) has an edge at x == v!
        stop_to_k = {st: ki for ki, st in enumerate(stops)}
        for v, (po, pa) in enumerate(got_right):
            pe, se, is_split = edges_at_stop[stop_to_k[po]]
            px = edge_x_from_runs(pe, runs, stops, para_lvl, n)
            sx = edge_x_from_runs(se, runs, stops, para_lvl, n)
            assert v in (px, sx), f"{ctx}: stop v={v} pos={(po,pa)} x not in caret_edges ({px},{sx})"

    assert off == len(blob), f"{exe.name}: trailing output bytes"
    return total_edges, total_steps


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


def check_ir_and_reachability(ll_path: Path, keep: Path) -> tuple[int, int]:
    ir = ll_path.read_text()
    funcs = {m[1] or m[2]: m[3] for m in FUNCTION.finditer(ir)}
    all_c_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.caret_selection.")}
    assert WP13_FUNCS.issubset(all_c_funcs), f"missing WP-13 functions: {sorted(WP13_FUNCS - set(all_c_funcs))}"
    for name, body in all_c_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in all_c_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    target_funcs = {k: all_c_funcs[k] for k in WP13_FUNCS}
    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(target_funcs)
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
    assert set(best) == set(target_funcs), f"uncalled WP-13 functions: {sorted(set(target_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in WP-13 functions: {unreached}"
    return sum(n for _, n in best.values()), len(target_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    cases = build_caret_cases()

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp13-") as tmp, ThreadPoolExecutor(2) as pool:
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

        total_edges = 0
        total_steps = 0
        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            total_edges, total_steps = verify_caret_batch(exe, work, cases, ucd)

        for job in proofs:
            job.result()

        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-13 PASS (AT-BIDI-14 a,b): {len(cases):,} mixed-direction lines ({total_edges:,} caret_edges "
        f"queries, {total_steps:,} visual right/left steps) matched uax9_reference at -O0/-O2 with exact "
        f"split carets, strictly increasing x, and bit-for-bit left retrace; "
        + (f"{len(HARNESSES)} NIKOS harnesses SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"{len(HARNESSES)} NIKOS harnesses SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
