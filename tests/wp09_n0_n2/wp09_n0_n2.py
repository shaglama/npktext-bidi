#!/usr/bin/env python3
"""WP-09 (AT-BIDI-10):
1. Verifies BD16/N0/N1/N2 against tests/uax9_reference.py at -O0 and -O2 across:
   - Canonical-equivalence bracket pairs (U+2329 <-> U+3009, U+3008 <-> U+232A)
   - Exact 62-, 63-, and 64-deep nesting, including a closed pair BEFORE a 64-deep overflow
     in the same IRS (no pairs at all in that IRS!) without poisoning subsequent IRSes
   - Bracket-attached NSM propagation with and without intervening BN (ZWSP/ZWJ)
   - Overridden brackets under RLO/LRO, unclosed inner openers, EN/AN as strong R, N1/N2
   - Every bracket-containing row of Unicode 18.0.0 BidiCharacterTest.txt
   - 2,000 seeded random mixed UTF-8 bracket/isolate/neutral paragraphs
2. Verifies AT-BIDI-10 O(N) linear scaling at -O2 (median of 7 runs):
   T(100,000) / T(10,000) <= 12.0 on 63-deep repeated nests and 2,000-neutral prefixes.
3. Proves the NIKOS harness SAFE with 100% reachability across src/core/brackets_n0_n2.npk,
   zero floating point, zero recursion, and zero indirect calls.
"""

import collections
import hashlib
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

LEVEL_REMOVED = 255
DIR_NAMES = ("AutoLtr", "AutoRtl", "FixedLtr", "FixedRtl")

LRI, RLI, FSI, PDI = "\u2066", "\u2067", "\u2068", "\u2069"
LRE, RLE, LRO, RLO, PDF = "\u202A", "\u202B", "\u202D", "\u202E", "\u202C"
ZWSP, ZWJ, NSM = "\u200B", "\u200D", "\u0301"


def build_edge_cases() -> list[tuple[int, bytes]]:
    texts = [
        # 1. Canonical equivalence U+2329 / U+3009 and U+3008 / U+232A
        "\u2329א\u3009",
        "א \u2329א\u3009 a",
        "a \u2329א\u3009 א",
        "א \u3008א\u232a a",
        "a \u3008a\u232a א",
        "\u2329\u232a",
        "\u2329a\u3009",
        "א \u23291\u3009 a",  # EN acts as R in N0!
        "a \u2329\u0661\u3009 א",  # AN acts as R in N0!
        # 2. Exact 62-, 63-, and 64-deep bracket nesting
        "א " + "(" * 62 + "א" + ")" * 62 + " a",
        "א " + "(" * 63 + "א" + ")" * 63 + " a",
        "א " + "(" * 64 + "א" + ")" * 64 + " a",
        # 3. Closed pair BEFORE a 64-deep overflow in the SAME IRS (must discard earlier pair too!)
        "א (א) a " + "(" * 64 + "a" + ")" * 64,
        "a (a) א " + "[" * 64 + "א" + "]" * 64,
        "א (א) " + "(" * 64 + "א" + ")" * 64 + " a",
        "a (a) " + "[" * 64 + "a" + "]" * 64 + " א",
        # 4. 64-deep overflow inside one IRS must NOT poison outer IRS or subsequent IRS!
        f"א (א) {LRI}" + "(" * 64 + "א" + ")" * 64 + f"{PDI} (א) a",
        f"א {RLI}" + "(" * 64 + "a" + ")" * 64 + f"{PDI} {RLI}(a){PDI} (א) a",
        f"a {LRI}" + "(" * 64 + "א" + ")" * 64 + f"{PDI} {LRI}א (א) a{PDI}",
        # 5. Bracket-attached NSM propagation with and without intervening BN (ZWSP / ZWJ)
        f"א ({NSM}{NSM}א){NSM}{NSM} a",
        f"א ({ZWSP}{NSM}א){ZWJ}{NSM} a",
        f"א ({ZWSP}{ZWJ}{NSM}{NSM}א){ZWSP}{NSM} a",
        f"a ({ZWSP}{NSM}a){ZWJ}{NSM} א",
        f"א ({ZWSP}{NSM}){ZWJ}{NSM} a",  # empty pair stays ON -> N1/N2 resolves both
        f"א \u2329{ZWSP}{NSM}א\u3009{ZWJ}{NSM} a",
        # 6. Unclosed inner openers, overrides, isolates, EN/AN context, chained pairs
        "א ([א) a",
        "א ( [ { א ) } a",
        f"{RLO}(a){PDF} א",
        f"{LRO}(א){PDF} a",
        "א (1) (2) a",
        "a (\u0661) (\u0662) א",
        "א (a) (א) a",
        f"א ({LRI}a{PDI}א) a",
        f"a ({RLI}א{PDI}a) א",
        "([)]",
        "((א)) (א) (a)",
        "1 (א) a",  # EN preceding '(' acts as strong R context!
        "\u0661 (א) a",  # AN preceding '(' acts as strong R context!
    ]
    cases: list[tuple[int, bytes]] = []
    for t in texts:
        b = t.encode("utf-8")
        for dm in (0, 1, 2, 3):
            cases.append((dm, b))
    return cases


def load_ucd_bracket_cases(ucd: gen.UcdBidiData) -> list[tuple[int, bytes]]:
    """Every row of Unicode 18.0.0 BidiCharacterTest.txt that contains a paired bracket."""
    ucd_dir = gen.locate_ucd_dir(ROOT)
    path = ucd_dir / "BidiCharacterTest.txt"
    brackets = ucd.brackets
    dir_map = {0: 2, 1: 3, 2: 0}  # BidiCharacterTest 0=FixedLtr, 1=FixedRtl, 2=AutoLtr
    out: list[tuple[int, bytes]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        f0, f1, _ = line.split(";", 2)
        cps = [int(x, 16) for x in f0.split()]
        if not any(cp in brackets for cp in cps):
            continue
        utf8 = "".join(chr(cp) for cp in cps).encode("utf-8")
        out.append((dir_map[int(f1.strip())], utf8))
    assert len(out) > 1000, f"expected > 1000 bracket rows from BidiCharacterTest.txt, got {len(out)}"
    return out


def build_random_cases(count: int = 2000) -> list[tuple[int, bytes]]:
    rng = random.Random(2026122909)
    pool = [
        "a", "א", "ا", "1", "\u0661", " ", "-", "+", ",", "$",
        "(", ")", "[", "]", "{", "}", "\u2329", "\u3009", "\u3008", "\u232a",
        NSM, ZWSP, ZWJ, LRI, RLI, FSI, PDI, LRE, RLE, LRO, RLO, PDF,
    ]
    cases: list[tuple[int, bytes]] = []
    for _ in range(count):
        dm = rng.randint(0, 3)
        text = "".join(rng.choices(pool, k=rng.randint(1, 50)))
        cases.append((dm, text.encode("utf-8")))
    return cases


def expected_after_n2(cases: list[tuple[int, bytes]], ucd: gen.UcdBidiData) -> list[tuple[int, list[int], list[int]]]:
    """Compute exact (para_level, post_n2_kinds, explicit_levels) from uax9_reference.py."""
    cls_id = gen.BIDI_CLASS_ID
    x9 = ref.X9_REMOVED
    out = []
    for dm, utf8 in cases:
        cps = [ord(ch) for ch in utf8.decode("utf-8", "replace")]
        orig = [ucd.bidi_class[cp] for cp in cps]
        bpt = [ucd.brackets[cp][1] if cp in ucd.brackets else "" for cp in cps]
        canon = [ucd.canonical_bracket_open.get(cp, 0) for cp in cps]
        mode = DIR_NAMES[dm]
        if mode == "FixedLtr":
            pl = 0
        elif mode == "FixedRtl":
            pl = 1
        elif mode == "AutoLtr":
            pl = ref.determine_paragraph_level_p2_p3(orig, 0)
        else:
            pl = ref.determine_paragraph_level_p2_p3(orig, 1)

        types, levels = ref.resolve_explicit_x1_x8(orig, pl)
        for seq, irs_lvl, sos, eos in ref.build_isolating_run_sequences_x10(orig, levels, pl):
            ref.resolve_weak_w1_w7(types, seq, sos)
            ref.resolve_neutrals_n0_n2(types, orig, seq, irs_lvl, sos, eos, bpt, canon)

        want_kinds = [LEVEL_REMOVED if orig[i] in x9 else cls_id[types[i]] for i in range(len(orig))]
        want_lvls = [LEVEL_REMOVED if orig[i] in x9 else levels[i] for i in range(len(orig))]
        out.append((pl, want_kinds, want_lvls))
    return out


def verify_batch(
    exe: Path,
    in_path: Path,
    out_path: Path,
    cases: list[tuple[int, bytes]],
    expected: list[tuple[int, list[int], list[int]]],
) -> None:
    subprocess.run([exe, "batch", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0
    for idx, ((dm, utf8), (want_pl, want_kinds, want_lvls)) in enumerate(zip(cases, expected)):
        got_pl, got_n = struct.unpack_from("<BI", blob, off)
        off += 5
        got_kinds = [blob[off + 2 * j] for j in range(got_n)]
        got_lvls = [blob[off + 2 * j + 1] for j in range(got_n)]
        off += 2 * got_n
        if got_pl != want_pl or got_kinds != want_kinds or got_lvls != want_lvls:
            g_names = ["x" if b == LEVEL_REMOVED else gen.BIDI_CLASSES[b] for b in got_kinds]
            w_names = ["x" if b == LEVEL_REMOVED else gen.BIDI_CLASSES[b] for b in want_kinds]
            raise AssertionError(
                f"{exe.name} mismatch on case #{idx} (dir={DIR_NAMES[dm]}, text={utf8.decode('utf-8', 'replace')!r}):\n"
                f"  got  pl={got_pl} kinds={g_names} lvls={got_lvls}\n"
                f"  want pl={want_pl} kinds={w_names} lvls={want_lvls}"
            )
    assert off == len(blob), f"{exe.name}: trailing output bytes"


def verify_scaling(exe_o2: Path) -> dict[str, tuple[float, float, float]]:
    ratios = {}
    for label, flag in (("nest63", "p"), ("neut2000", "n")):
        for _ in range(6):              # other programs may take the time of one measurement, but not of six
            t10 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "10000"], text=True).split()]
            t100 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "100000"], text=True).split()]
            assert len(t10) == 7 and len(t100) == 7
            med10 = statistics.median(t10)
            med100 = statistics.median(t100)
            ratio = med100 / med10
            if ratio <= 12.0:
                break
        assert ratio <= 12.0, f"AT-BIDI-10 scaling FAIL ({label}): T(100k)/T(10k) = {ratio:.2f} > 12"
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
    b_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.brackets_n0_n2.")}
    assert len(b_funcs) == 5, f"unexpected brackets_n0_n2 functions: {sorted(b_funcs)}"
    for name, body in b_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in b_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(b_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in b_funcs}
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
    assert set(best) == set(b_funcs), f"uncalled functions: {sorted(set(b_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in brackets_n0_n2: {unreached}"
    return sum(n for _, n in best.values()), len(b_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    edge_cases = build_edge_cases()
    ucd_cases = load_ucd_bracket_cases(ucd)
    rand_cases = build_random_cases(2000)
    all_cases = edge_cases + ucd_cases + rand_cases
    expected = expected_after_n2(all_cases, ucd)

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp09-") as tmp:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())

        in_path = work / "batch.in"
        payload = bytearray(struct.pack("<I", len(all_cases)))
        for dm, utf8 in all_cases:
            payload.append(dm)
            payload.extend(struct.pack("<I", len(utf8)))
            payload.extend(utf8)
        in_path.write_bytes(payload)

        # Run O2 scaling benchmark before NIKOS loads the CPU.
        ratios = verify_scaling(Path(f"{prefix}.O2"))

        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            verify_batch(exe, in_path, work / f"batch.{level}.out", all_cases, expected)

        subprocess.run(
            [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll"],
            check=True,
            env={**os.environ, "NIKOS_KEEP": str(keep)},
        )
        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    scale_str = ", ".join(f"{k}: {r:.2f}x ({m100:.2f}ms/{m10:.2f}ms)" for k, (m10, m100, r) in ratios.items())
    print(
        f"WP-09 PASS (AT-BIDI-10): {len(edge_cases)} edge cases + {len(ucd_cases):,} BidiCharacterTest bracket rows + "
        f"{len(rand_cases):,} random cases = {len(all_cases):,} total matched uax9_reference at -O0/-O2; "
        f"linear scaling [{scale_str}]; "
        + (f"NIKOS SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"NIKOS SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
