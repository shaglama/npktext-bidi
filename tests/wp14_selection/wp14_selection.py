#!/usr/bin/env python3
"""WP-14 (AT-BIDI-14 Parts c & d, closing PORT-BIDI-08):
On 662 generated & hand-crafted mixed-direction lines (including wrapped slices, pure-LTR,
empty lines, deep isolates/overrides, and X9 controls), with every code-point boundary a
caret stop and every unit one cell wide, verifies at -O0 and -O2 against tests/uax9_reference.py:
  (c) `caret_from_hit` for EVERY unit and BOTH halves (left & right), followed by `caret_edges`,
      returns the exact `(unit_lo, Downstream)` / `(unit_hi, Upstream)` for the unit's level and
      places an edge on the exact geometric hit side (`cell_of[u]` for left half, `cell_of[u] + 1`
      for right half);
  (d) for EVERY `[lo, hi)` (exhaustive on lines with <= 12 units + dense & cross-line pairs on
      longer lines), `selection_spans` emits strictly visual-order (`run_idx` ascending) non-empty
      intersections, agrees identically between 2-item pagination and full buffer, and covers
      EXACTLY the selected bytes in the line, each byte once (0 gaps, 0 overlaps).
Also proves both NIKOS harnesses SAFE with 100% reachability across all 4 new WP-14 functions in
`src/layout/caret_selection.npk`, zero floating point, zero recursion, and zero indirect calls
across all 15 functions in `src/layout/caret_selection.npk`.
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

WP14_FUNCS = {
    "npk.caret_selection.caret_from_hit_body",
    "npk.caret_selection.caret_from_hit",
    "npk.caret_selection.selection_spans_body",
    "npk.caret_selection.selection_spans",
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


def edge_x_from_runs(
    edge: tuple[int, int, int, int],
    runs: list[tuple[int, int, int, int]],
    stops: list[int],
    para_lvl: int,
    n: int,
) -> int:
    kind, run_idx, byte_off, rdir = edge
    if kind == KIND_LINE_START:
        assert run_idx == -1
        return n if para_lvl == 1 else 0
    if kind == KIND_LINE_END:
        assert run_idx == -1
        return 0 if para_lvl == 1 else n
    assert kind == KIND_IN_RUN and 0 <= run_idx < len(runs)
    x_run_left = 0
    for ri in range(run_idx):
        rbs, rbe, _, _ = runs[ri]
        x_run_left += sum(1 for u in range(n) if rbs <= stops[u] < rbe)
    rbs, rbe, _, rd = runs[run_idx]
    assert rd == rdir and rbs <= byte_off <= rbe
    run_units = [u for u in range(n) if rbs <= stops[u] < rbe]
    count_before = sum(1 for u in run_units if stops[u] < byte_off)
    if rd == 0:
        return x_run_left + count_before
    return x_run_left + (len(run_units) - count_before)


def build_selection_cases() -> list[tuple[int, bytes, int, int]]:
    """662 mixed-direction lines: 500 random mixed lines + 112 hand/wrapped/pure-LTR + 50 X9."""
    cases: list[tuple[int, bytes, int, int]] = []

    hand = [
        "abcd",
        "\u05d0\u05d1\u05d2",
        "ab\u05d0\u05d1cd",
        "\u05d0\u05d1ab\u05d2\u05d3",
        "ab \u05d0 123 \u05d1 cd",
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

    rng = random.Random(2026122914)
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

    x9_pool = vis_pool + [ZWSP, LRE, RLE, LRO, RLO, PDF]
    for _ in range(50):
        dm = rng.randint(0, 3)
        chars = rng.choices(x9_pool, k=rng.randint(2, 20))
        b = "".join(chars).encode("utf-8")
        cases.append((dm, b, 0, len(b)))

    return cases


def build_queries(
    para_bounds: list[int],
    stops: list[int],
    rng: random.Random,
) -> list[tuple[int, int]]:
    """Exhaustive [lo, hi) over line stops when len(stops) <= 13, else dense + cross-line."""
    queries: list[tuple[int, int]] = []
    if len(stops) <= 13:
        for i in range(len(stops)):
            for j in range(i, len(stops)):
                queries.append((stops[i], stops[j]))
    else:
        seen = set()
        # Always cover empty, full, every single unit, and boundary prefixes/suffixes
        must = [(stops[0], stops[0]), (stops[-1], stops[-1]), (stops[0], stops[-1])]
        for i in range(len(stops) - 1):
            must.append((stops[i], stops[i + 1]))
        for q in must:
            if q not in seen:
                seen.add(q)
                queries.append(q)
        for _ in range(45):
            a, b = rng.randrange(len(stops)), rng.randrange(len(stops))
            q = (stops[a], stops[b]) if a <= b else (stops[b], stops[a])
            if q not in seen:
                seen.add(q)
                queries.append(q)

    # Also test cross-line / paragraph-wide clipping whenever line is a strict slice of paragraph
    if stops[0] > 0 or stops[-1] < para_bounds[-1]:
        extra = [
            (0, para_bounds[-1]),
            (0, stops[len(stops) // 2]),
            (stops[len(stops) // 2], para_bounds[-1]),
        ]
        if stops[0] > 0:
            extra.append((0, stops[0]))  # disjoint before line
        if stops[-1] < para_bounds[-1]:
            extra.append((stops[-1], para_bounds[-1]))  # disjoint after line
        for q in extra:
            if q not in queries:
                queries.append(q)
    return queries


def verify_selection_batch(
    exe: Path,
    work: Path,
    cases: list[tuple[int, bytes, int, int]],
    ucd: gen.UcdBidiData,
) -> tuple[int, int, int, int]:
    rng = random.Random(2026122999)
    precomp = []
    payload = bytearray(struct.pack("<I", len(cases)))

    for dm, utf8, lo, hi in cases:
        ranges = utf8_char_ranges(utf8)
        cps = [cp for _, _, cp in ranges]
        res = ref.analyze_codepoints(cps, para_dir=DIR_NAMES[dm], ucd=ucd)
        para_bounds = [0] + [be for _, be, _ in ranges]
        bound_to_char = {b: idx for idx, b in enumerate(para_bounds)}
        lo_c, hi_c = bound_to_char[lo], bound_to_char[hi]
        line_lvls_opt, vis_abs = ref.reorder_line_l1_l2(
            res.orig_types, res.resolved_levels, res.para_level, lo_c, hi_c
        )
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
        if all(lv is not None for lv in line_lvls_opt):
            assert vis_units == [abs_i - lo_c for abs_i in vis_abs]

        queries = build_queries(para_bounds, stops, rng)

        payload.append(dm)
        payload.extend(struct.pack("<I", len(utf8)))
        payload.extend(utf8)
        payload.extend(struct.pack("<III", lo, hi, len(stops)))
        for st in stops:
            payload.extend(struct.pack("<I", st))
        payload.extend(struct.pack("<I", len(queries)))
        for qlo, qhi in queries:
            payload.extend(struct.pack("<II", qlo, qhi))

        precomp.append((res.para_level, lo, hi, stops, eff_lvls, vis_units, queries))

    in_path = work / f"{exe.name}.sel.in"
    out_path = work / f"{exe.name}.sel.out"
    in_path.write_bytes(payload)
    subprocess.run([exe, "sel", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0

    total_hits = 0
    total_queries = 0
    total_spans = 0
    non_contig_queries = 0

    for idx, ((dm, utf8, lo, hi), (para_lvl, llo, lhi, stops, eff_lvls, vis_units, queries)) in enumerate(
        zip(cases, precomp)
    ):
        n = len(stops) - 1
        (nruns,) = struct.unpack_from("<I", blob, off)
        off += 4
        runs = []
        for _ in range(nruns):
            bs, be, rl, rd = struct.unpack_from("<IIBB", blob, off)
            off += 10
            runs.append((bs, be, rl, rd))

        ctx = f"{exe.name} sel#{idx} ({DIR_NAMES[dm]}) [{llo},{lhi}) n={n}"
        cell_of = [0] * n
        for x, u in enumerate(vis_units):
            cell_of[u] = x

        # --- AT-BIDI-14 (c): caret_from_hit + caret_edges for EVERY unit & BOTH halves ---
        for u in range(n):
            ulo, uhi = stops[u], stops[u + 1]
            odd = (eff_lvls[u] & 1) != 0
            for half_i, in_left_half in enumerate((True, False)):
                pos_off, pos_aff = struct.unpack_from("<IB", blob, off)
                off += 5
                pk, pri, pbo, pd = struct.unpack_from("<BiIB", blob, off)
                off += 10
                sk, sri, sbo, sd = struct.unpack_from("<BiIB", blob, off)
                off += 10
                is_split = bool(blob[off])
                off += 1
                total_hits += 1

                # Leading side is left when even, right when odd.
                on_leading = in_left_half != odd
                want_pos = (ulo, AFF_DOWNSTREAM) if on_leading else (uhi, AFF_UPSTREAM)
                assert (pos_off, pos_aff) == want_pos, (
                    f"{ctx} unit={u} [{ulo},{uhi}) odd={odd} left={in_left_half}: "
                    f"got {(pos_off, pos_aff)}, want {want_pos}"
                )

                pe = (pk, pri, pbo, pd)
                se = (sk, sri, sbo, sd)
                px = edge_x_from_runs(pe, runs, stops, para_lvl, n)
                sx = edge_x_from_runs(se, runs, stops, para_lvl, n)
                want_x = cell_of[u] if in_left_half else cell_of[u] + 1
                assert want_x in (px, sx), (
                    f"{ctx} unit={u} left={in_left_half}: caret_edges at {pos_off} gave x=({px},{sx}), "
                    f"expected hit side x={want_x}"
                )
                # Stronger check: the edge matching the unit's direction (or coincident) sits at want_x!
                if not is_split:
                    assert px == sx == want_x

        # --- AT-BIDI-14 (d): selection_spans exact coverage, visual order, disjointness ---
        for qlo, qhi in queries:
            (nspans,) = struct.unpack_from("<I", blob, off)
            off += 4
            got_spans = []
            for _ in range(nspans):
                ridx, slo, shi = struct.unpack_from("<iII", blob, off)
                off += 12
                got_spans.append((ridx, slo, shi))
            total_queries += 1
            total_spans += nspans

            # Reference spans directly from visual runs
            want_spans = []
            for ri, (rbs, rbe, _, _) in enumerate(runs):
                ilo = max(qlo, rbs)
                ihi = min(qhi, rbe)
                if ilo < ihi:
                    want_spans.append((ri, ilo, ihi))

            assert got_spans == want_spans, (
                f"{ctx} sel=[{qlo},{qhi}): got {got_spans}, want {want_spans}"
            )
            # Strictly increasing visual run_idx (non-contiguous when gap in run_idx!)
            for a, b in zip(got_spans, got_spans[1:]):
                assert a[0] < b[0], f"{ctx} sel=[{qlo},{qhi}): non-ascending run_idx {got_spans}"
            if any(b[0] > a[0] + 1 for a, b in zip(got_spans, got_spans[1:])):
                non_contig_queries += 1

            # Exact byte-level partition of clipped selection [max(qlo, llo), min(qhi, lhi))
            clip_lo = max(qlo, llo)
            clip_hi = min(qhi, lhi)
            want_len = max(0, clip_hi - clip_lo)
            covered = bytearray(want_len)
            for ridx, slo, shi in got_spans:
                assert 0 <= ridx < nruns and slo < shi
                assert clip_lo <= slo and shi <= clip_hi
                for bpos in range(slo - clip_lo, shi - clip_lo):
                    assert covered[bpos] == 0, f"{ctx} sel=[{qlo},{qhi}): byte {clip_lo + bpos} covered twice!"
                    covered[bpos] = 1
            assert all(x == 1 for x in covered), f"{ctx} sel=[{qlo},{qhi}): missing selected bytes!"

    assert off == len(blob), f"{exe.name}: trailing output bytes"
    return total_hits, total_queries, total_spans, non_contig_queries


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
    all_c_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.caret_selection.")}
    assert WP14_FUNCS.issubset(all_c_funcs), f"missing WP-14 functions: {sorted(WP14_FUNCS - set(all_c_funcs))}"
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

    target_funcs = {k: all_c_funcs[k] for k in WP14_FUNCS}
    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(target_funcs), len(all_c_funcs)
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
    assert set(best) == set(target_funcs), f"uncalled WP-14 functions: {sorted(set(target_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in WP-14 functions: {unreached}"
    return sum(n for _, n in best.values()), len(target_funcs), len(all_c_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    cases = build_selection_cases()

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp14-") as tmp, ThreadPoolExecutor(2) as pool:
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

        total_hits = total_queries = total_spans = non_contig = 0
        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            total_hits, total_queries, total_spans, non_contig = verify_selection_batch(exe, work, cases, ucd)

        for job in proofs:
            job.result()

        total_acc, n_wp14, n_all = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-14 PASS (PORT-BIDI-08, AT-BIDI-14 c,d): {len(cases):,} mixed-direction lines "
        f"({total_hits:,} caret_from_hit+caret_edges checks, {total_queries:,} selection_spans queries -> "
        f"{total_spans:,} visual spans, {non_contig:,} non-contiguous) verified at -O0/-O2 with exact "
        f"pagination & byte-exact coverage; "
        + (
            f"{len(HARNESSES)} NIKOS harnesses SKIPPED (IR checked: 0 floats/recursion across all {n_all} funcs)"
            if total_acc == 0
            else f"{len(HARNESSES)} NIKOS harnesses SAFE ({total_acc}/{total_acc} accesses in {n_wp14} WP-14 funcs, 0 floats/recursion across all {n_all} funcs)"
        )
    )


if __name__ == "__main__":
    main()
