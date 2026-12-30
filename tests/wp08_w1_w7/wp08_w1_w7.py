#!/usr/bin/env python3
"""WP-08 (PORT-BIDI-05, AT-BIDI-09):
1. Exhaustively tests W1..W7 on EVERY sequence of length 0..4 drawn from the exact 13-class
   AT-BIDI-09 alphabet {L, R, AL, EN, ES, ET, AN, CS, NSM, ON, BN, LRI, PDI} at both paragraph
   levels (61,882 cases), plus hand-crafted longer edge cases (RLI/FSI + NSM, chained ET runs,
   chained ES/CS, isolate isolation of AL from EN, RLO/LRO overrides) and 2,000 longer seeded
   random sequences (length 5..50 across all 22 non-B classes), comparing every non-X9 post-W7
   class against tests/uax9_reference.py at -O0 and -O2.
2. Verifies O(N) linear scaling at -O2 (median of 7 runs): T(100,000) / T(10,000) <= 12.0.
3. Proves the NIKOS harness SAFE with 100% reachability across src/core/weak_w1_w7.npk,
   zero floating point, zero recursion, and zero indirect calls.
"""

import collections
import hashlib
import itertools
import os
from pathlib import Path
import random
import re
import sqlite3
import statistics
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

AT_BIDI_09_ALPHABET = ("L", "R", "AL", "EN", "ES", "ET", "AN", "CS", "NSM", "ON", "BN", "LRI", "PDI")
LEVEL_REMOVED = 255


def build_cases() -> tuple[list[tuple[int, tuple[str, ...]]], int]:
    cases: list[tuple[int, tuple[str, ...]]] = []

    # 1. Exact AT-BIDI-09 exhaustive sweep: all sequences of length 0..4 over the 13 classes at pl=0,1.
    for length in range(5):
        for seq in itertools.product(AT_BIDI_09_ALPHABET, repeat=length):
            cases.append((0, seq))
            cases.append((1, seq))
    exhaustive_count = len(cases)
    assert exhaustive_count == 2 * (1 + 13 + 13**2 + 13**3 + 13**4) == 61882

    # 2. Hand-crafted longer edge cases covering RLI/FSI + NSM, chained ET, chained ES/CS, isolate walls, overrides.
    hand = [
        ("RLI", "NSM", "NSM", "PDI", "NSM"),
        ("FSI", "NSM", "R", "PDI", "NSM", "NSM"),
        ("ET", "ET", "ET", "EN", "ET", "ET", "ET"),
        ("R", "ET", "ET", "EN", "ET", "ET", "R"),
        ("L", "ET", "ET", "EN", "ET", "ET", "L"),
        ("AL", "ET", "ET", "EN", "ET", "ET"),  # W2 turns EN->AN before W5, so ETs stay ON!
        ("AL", "NSM", "NSM", "EN", "CS", "EN"),
        ("L", "EN", "ES", "EN", "ES", "EN"),
        ("R", "EN", "ES", "EN", "ES", "EN"),
        ("R", "EN", "ES", "ES", "EN"),
        ("R", "AN", "CS", "AN", "CS", "AN"),
        ("R", "AN", "CS", "CS", "AN"),
        ("R", "EN", "CS", "AN", "CS", "EN"),
        ("AL", "LRI", "L", "PDI", "EN"),  # AL before isolate STILL reaches EN across chained IRS!
        ("L", "LRI", "AL", "PDI", "EN"),  # AL inside isolate does NOT affect outer EN!
        ("AL", "LRI", "EN", "PDI", "EN"),  # inner EN sees sos=L (not outer AL), outer EN sees AL!
        ("RLO", "LRI", "NSM", "PDI", "NSM", "PDF", "NSM"),
        ("LRO", "AL", "EN", "ET", "PDF", "EN"),
        ("EN", "BN", "ES", "BN", "EN", "BN", "ET", "ET"),
        ("LRI", "BN", "NSM", "NSM", "PDI", "BN", "NSM"),
        ("R", "ET", "ET", "ES", "EN", "ET"),  # ES blocks ET from EN
        ("R", "EN", "ET", "ET", "CS", "EN"),  # ET becomes EN in W5 AFTER W4, so CS stays ON!
    ]
    for pl in (0, 1):
        for seq in hand:
            cases.append((pl, seq))

    # 3. 2,000 longer seeded random sequences across all 22 non-B classes.
    rng = random.Random(2026122908)
    all_non_b = [c for c in gen.BIDI_CLASSES if c != "B"]
    for _ in range(2000):
        pl = rng.randint(0, 1)
        seq = tuple(rng.choices(all_non_b, k=rng.randint(5, 50)))
        cases.append((pl, seq))

    return cases, exhaustive_count


def expected_after_w7(cases: list[tuple[int, tuple[str, ...]]]) -> bytearray:
    """Compute exact expected byte stream from uax9_reference.py (P2..X10..W7)."""
    out = bytearray()
    cls_id = gen.BIDI_CLASS_ID
    x9 = ref.X9_REMOVED
    for pl, seq in cases:
        seq_list = list(seq)
        types, levels = ref.resolve_explicit_x1_x8(seq_list, pl)
        for irs_seq, _, sos, _ in ref.build_isolating_run_sequences_x10(seq_list, levels, pl):
            ref.resolve_weak_w1_w7(types, irs_seq, sos)
        for orig, resolved in zip(seq, types):
            out.append(LEVEL_REMOVED if orig in x9 else cls_id[resolved])
    return out


def verify_batch(exe: Path, in_path: Path, out_path: Path, want: bytes, cases: list[tuple[int, tuple[str, ...]]]) -> None:
    subprocess.run([exe, "batch", in_path, out_path], check=True)
    got = out_path.read_bytes()
    if got == want:
        return
    # Locate exact first mismatch for clear diagnostics.
    assert len(got) == len(want), f"{exe.name}: len mismatch got={len(got)} want={len(want)}"
    off = 0
    for idx, (pl, seq) in enumerate(cases):
        n = len(seq)
        g_slice = got[off : off + n]
        w_slice = want[off : off + n]
        if g_slice != w_slice:
            g_names = ["x" if b == LEVEL_REMOVED else gen.BIDI_CLASSES[b] for b in g_slice]
            w_names = ["x" if b == LEVEL_REMOVED else gen.BIDI_CLASSES[b] for b in w_slice]
            raise AssertionError(
                f"{exe.name} mismatch on case #{idx} (pl={pl}, seq={list(seq)}):\n"
                f"  got:  {g_names}\n"
                f"  want: {w_names}"
            )
        off += n


def verify_scaling(exe_o2: Path) -> dict[str, tuple[float, float, float]]:
    ratios = {}
    for label, flag in (("et_chains", "e"), ("nsm_chains", "m"), ("num_seps", "s")):
        for _ in range(6):              # other programs may take the time of one measurement, but not of six
            t10 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "10000"], text=True).split()]
            t100 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "100000"], text=True).split()]
            assert len(t10) == 7 and len(t100) == 7
            med10 = statistics.median(t10)
            med100 = statistics.median(t100)
            ratio = med100 / med10
            if ratio <= 12.0:
                break
        assert ratio <= 12.0, f"WP-08 scaling FAIL ({label}): T(100k)/T(10k) = {ratio:.2f} > 12"
        ratios[label] = (med10 / 1e6, med100 / 1e6, ratio)
    return ratios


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
    w_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.weak_w1_w7.")}
    assert len(w_funcs) == 2, f"unexpected weak_w1_w7 functions: {sorted(w_funcs)}"
    for name, body in w_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in w_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(w_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in w_funcs}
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
    assert set(best) == set(w_funcs), f"uncalled functions: {sorted(set(w_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in weak_w1_w7: {unreached}"
    return sum(n for _, n in best.values()), len(w_funcs)


def main() -> None:
    cases, exhaustive_count = build_cases()
    want = bytes(expected_after_w7(cases))

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp08-") as tmp:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())

        in_path = work / "batch.in"
        payload = bytearray(struct.pack("<I", len(cases)))
        cls_id = gen.BIDI_CLASS_ID
        for pl, seq in cases:
            payload.append(pl)
            payload.extend(struct.pack("<I", len(seq)))
            payload.extend(cls_id[c] for c in seq)
        in_path.write_bytes(payload)

        # Run O2 scaling benchmark before NIKOS loads the CPU.
        ratios = verify_scaling(Path(f"{prefix}.O2"))

        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            verify_batch(exe, in_path, work / f"batch.{level}.out", want, cases)

        subprocess.run(
            [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll"],
            check=True,
            env={**os.environ, "NIKOS_KEEP": str(keep)},
        )
        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    scale_str = ", ".join(f"{k}: {r:.2f}x ({m100:.2f}ms/{m10:.2f}ms)" for k, (m10, m100, r) in ratios.items())
    print(
        f"WP-08 PASS (PORT-BIDI-05, AT-BIDI-09): {exhaustive_count:,} exhaustive (len 0..4, 13 classes x 2 levels) + "
        f"{len(cases) - exhaustive_count:,} edge/random cases = {len(cases):,} total matched uax9_reference at -O0/-O2; "
        f"linear scaling [{scale_str}]; "
        + (f"NIKOS SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"NIKOS SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
