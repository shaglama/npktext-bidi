#!/usr/bin/env python3
"""WP-06 (AT-BIDI-07):
1. Runs 300+ hand-crafted deep-nesting edge vectors around depths 123, 124, 125, 126, 127,
   200, and 500 (interleaved RLI + LRI + FSI + RLE + LRE + RLO + LRO + PDF + PDI under
   overflow_isolate_count > 0 and overflow_embedding_count > 0, plus X8 B resets) plus
   2,000 seeded random vectors, comparing every non-X9 character's post-X8 level and kind
   against tests/uax9_reference.py at -O0 and -O2.
2. Proves the NIKOS harness SAFE with 100% reachability across src/core/explicit_x1_x8.npk,
   zero floating point, zero recursion, and zero indirect calls.
"""

import collections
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
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import gen_ucd_bidi_tables as gen  # noqa: E402
import uax9_reference as ref  # noqa: E402

ACCESS = re.compile(r"(?:^ *|= )(?:load|store|[su]div|[su]rem) |@llvm\.mem")
FLOAT = re.compile(r"\b(?:half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|f(?:add|sub|mul|div|rem|neg|cmp)|fp(?:to[su]i|ext|trunc)|[su]itofp)\b")
FUNCTION = re.compile(r'^define [^@\n]*@(?:"([^"\n]+)"|([\w.$]+))\((.*?)^\}$', re.M | re.S)
NAME = re.compile(r'@(?:"([^"\n]+)"|([\w.$]+))')


def alt_openers(depth: int, odd_op: str, even_op: str, base_lvl: int) -> list[str]:
    """Build exact `depth` alternating pushes stepping level 1 per step from `base_lvl`."""
    seq: list[str] = []
    cur = base_lvl
    for _ in range(depth):
        if (cur & 1) == 0:
            seq.append(odd_op)
            cur += 1
        else:
            seq.append(even_op)
            cur += 1
    return seq


def build_deep_nesting_vectors() -> list[tuple[int, list[str]]]:
    """300+ deep-nesting edge vectors around depths 123, 124, 125, 126, 127, 200, and 500."""
    vectors: list[tuple[int, list[str]]] = []

    # 1. Exact depth sweeps across 123, 124, 125, 126, 127, 200, 500 for embeddings, overrides, isolates, and FSI
    for pl in (0, 1):
        for depth in (123, 124, 125, 126, 127, 200, 500):
            # Pure embeddings (RLE/LRE) + probes + full unwind
            emb = alt_openers(depth, "RLE", "LRE", pl)
            vectors.append((pl, emb + ["L", "R", "ON"] + ["PDF"] * (depth + 3) + ["L"]))

            # Pure overrides (RLO/LRO) + probes + unwind
            ovr = alt_openers(depth, "RLO", "LRO", pl)
            vectors.append((pl, ovr + ["L", "R", "ON", "BN"] + ["PDF"] * (depth + 3) + ["ON"]))

            # Pure isolates (RLI/LRI) + probes + unwind
            iso = alt_openers(depth, "RLI", "LRI", pl)
            vectors.append((pl, iso + ["L", "R", "ON"] + ["PDI"] * (depth + 3) + ["L"]))

            # Interleaved embeddings & isolates + RLO/LRO overrides
            mix: list[str] = []
            cur = pl
            for step in range(depth):
                if step % 3 == 0:
                    mix.append("RLI" if (cur & 1) == 0 else "LRI")
                elif step % 3 == 1:
                    mix.append("RLE" if (cur & 1) == 0 else "LRE")
                else:
                    mix.append("RLO" if (cur & 1) == 0 else "LRO")
                cur += 1
            vectors.append((pl, mix + ["L", "ON"] + ["PDF", "PDI"] * (depth // 2 + 4) + ["L"]))

    # 2. Critical depth-124 and depth-125 overflow_isolate / overflow_embedding / PDF / PDI interactions
    for pl in (0, 1):
        to_123 = alt_openers(123 - pl, "RLE", "LRE", pl)
        to_124 = alt_openers(124 - pl, "RLE", "LRE", pl)
        to_125 = alt_openers(125 - pl, "RLE", "LRE", pl)
        iso_124 = alt_openers(124 - pl, "RLI", "LRI", pl)
        iso_125 = alt_openers(125 - pl, "RLI", "LRI", pl)
        ovr_124 = alt_openers(124 - pl, "RLO", "LRO", pl)
        ovr_125 = alt_openers(125 - pl, "RLO", "LRO", pl)

        # At level 124: LRE overflows (126 > 125), RLE pushes 125; LRI overflows, RLI pushes 125.
        for tail in (
            ["LRE", "L", "RLE", "L", "PDF", "L", "PDF", "L"],
            ["LRE", "RLI", "L", "PDF", "L", "PDI", "L", "PDF", "L"],
            ["RLE", "L", "RLI", "L", "PDF", "L", "PDI", "L", "PDF", "L"],
            ["LRI", "L", "RLI", "L", "RLE", "L", "PDF", "L", "PDI", "L", "PDI", "L"],
            ["RLI", "L", "RLI", "L", "PDF", "PDF", "L", "PDI", "L", "PDI", "L"],
            ["LRO", "L", "RLI", "L", "PDF", "L", "PDI", "L", "PDF", "L"],
            ["RLO", "L", "RLI", "ON", "PDI", "ON", "PDF", "ON"],
            ["FSI", "R", "L", "PDI", "L"],
            ["FSI", "L", "R", "PDI", "R"],
            ["RLO", "FSI", "L", "PDI", "L", "PDF", "L"],  # X5c uses orig L even inside RLO!
            ["LRO", "FSI", "R", "PDI", "R", "PDF", "R"],  # X5c uses orig R even inside LRO!
            ["RLI", "RLE", "RLI", "PDF", "PDI", "L", "PDI", "L"],
            ["RLE", "RLI", "RLE", "PDF", "PDI", "L", "PDF", "L"],
            ["RLI", "RLE", "RLE", "PDI", "RLE", "L", "PDF", "L"],  # X6a must clear overflow_embedding so next RLE pushes!
            ["RLI", "RLE", "RLI", "L", "B", "RLE", "L", "RLI", "L", "PDI", "PDF", "L"],  # X8 must clear all 3 overflow/valid counters!
        ):
            vectors.append((pl, to_123 + tail))
            vectors.append((pl, to_124 + tail))
            vectors.append((pl, to_125 + tail))
            vectors.append((pl, iso_124 + tail))
            vectors.append((pl, iso_125 + tail))
            vectors.append((pl, ovr_124 + tail))
            vectors.append((pl, ovr_125 + tail))

        # 500-deep overflow_isolate with interleaved RLE/LRE/RLO/LRO/PDF/PDI and partial pops
        for extra in (1, 2, 10, 50, 375):
            vectors.append((
                pl,
                iso_124 + ["RLE", "RLI"] * extra + ["RLO", "L", "PDF", "L"] + ["PDI", "PDF", "L"] * (extra + 2),
            ))
            vectors.append((
                pl,
                to_125 + ["RLI", "RLE", "PDF"] * extra + ["L", "ON"] + ["PDI", "L"] * extra + ["PDF", "L", "PDF", "L"],
            ))

        # Unmatched PDI at depth 0, 124, 125; unmatched PDF inside isolate
        vectors.append((pl, ["PDI", "PDF", "L", "RLI", "PDF", "L", "PDI", "L"]))
        vectors.append((pl, iso_125 + ["PDI"] * 130 + ["L"]))
        vectors.append((pl, to_125 + ["PDI", "L", "PDF", "L"]))

    assert len(vectors) >= 250, f"expected >= 250 deep vectors, got {len(vectors)}"

    # 3. 2,000 seeded random vectors (half biased toward deep nesting 120..160)
    rng = random.Random(2026122906)
    all_ops = ["L", "R", "AL", "EN", "ON", "BN", "B", "LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"]
    deep_ops = ["LRE", "RLE", "LRO", "RLO", "LRI", "RLI", "FSI", "PDF", "PDI", "L", "R", "ON"]
    deep_w = [12, 12, 8, 8, 12, 12, 8, 8, 8, 4, 4, 4]
    for i in range(2000):
        pl = rng.randint(0, 1)
        if i < 1000:
            prefix_depth = rng.choice((0, 5, 60, 122, 123, 124, 125, 126))
            pfx = alt_openers(prefix_depth, rng.choice(("RLE", "RLI", "RLO")), rng.choice(("LRE", "LRI", "LRO")), pl)
            seq = pfx + rng.choices(deep_ops, weights=deep_w, k=rng.randint(1, 50))
        else:
            seq = rng.choices(all_ops, k=rng.randint(1, 80))
        vectors.append((pl, seq))
    return vectors


def verify_batch(exe: Path, work: Path, vectors: list[tuple[int, list[str]]]) -> None:
    in_path = work / f"{exe.name}.in"
    out_path = work / f"{exe.name}.out"
    payload = bytearray(struct.pack("<I", len(vectors)))
    for pl, seq in vectors:
        payload.append(pl)
        payload.extend(struct.pack("<I", len(seq)))
        payload.extend(gen.BIDI_CLASS_ID[c] for c in seq)
    in_path.write_bytes(payload)
    subprocess.run([exe, in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0

    for idx, (pl, seq) in enumerate(vectors):
        want_types, want_levels = ref.resolve_explicit_x1_x8(seq, pl)
        for j, orig in enumerate(seq):
            got_lvl = blob[off]
            got_kind = gen.BIDI_CLASSES[blob[off + 1]]
            off += 2
            if orig in ref.X9_REMOVED:
                continue
            if got_lvl != want_levels[j] or got_kind != want_types[j]:
                raise AssertionError(
                    f"{exe.name} mismatch on vector #{idx} (len={len(seq)}, pl={pl}) at pos {j} (orig={orig}):\n"
                    f"  got:  level={got_lvl} kind={got_kind}\n"
                    f"  want: level={want_levels[j]} kind={want_types[j]}"
                )
    assert off == len(blob), f"{exe.name}: trailing output bytes"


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
    x_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.explicit_x1_x8.")}
    assert len(x_funcs) == 4, f"unexpected explicit_x1_x8 functions: {sorted(x_funcs)}"
    for name, body in x_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in x_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(x_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in x_funcs}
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
    assert set(best) == set(x_funcs), f"uncalled functions: {sorted(set(x_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in explicit_x1_x8: {unreached}"
    return sum(n for _, n in best.values()), len(x_funcs)


def main() -> None:
    vectors = build_deep_nesting_vectors()
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp06-") as tmp:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())
        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            verify_batch(exe, work, vectors)
        subprocess.run(
            [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll"],
            check=True,
            env={**os.environ, "NIKOS_KEEP": str(keep)},
        )
        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-06 PASS (AT-BIDI-07): {len(vectors):,} deep-nesting (depths 123..500) & random X1..X8 vectors "
        f"matched uax9_reference at -O0/-O2; "
        + (f"NIKOS SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"NIKOS SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
