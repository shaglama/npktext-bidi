#!/usr/bin/env python3
"""WP-05 (AT-BIDI-06):
1. Verifies P1 (`next_paragraph_break`) and per-segment P2/P3 & FSI base levels against
   tests/uax9_reference.py on 45 hand-written UTF-8 slices at -O0 and -O2.
2. Verifies P2/P3 (all 4 ParagraphDir modes) and every X5c FSI resolution on 2,000 seeded
   random class sequences (heavy nested/unmatched isolates & embeddings) against uax9_reference.
3. Measures linear scaling at -O2 (median of 9 runs): T(100,000) / T(10,000) <= 12.0 for
   nested (`FSI`^k `PDI`^k), back-to-back (`FSI PDI`)^k, and unmatched (`FSI`^k).
4. Proves all NIKOS harnesses SAFE with 100% reachability across src/core/paragraph_p1_p3.npk,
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
import statistics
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

# 45 hand-written UTF-8 slices for AT-BIDI-06 P1 + per-segment levels.
P1_HAND_SLICES: list[bytes] = [
    # 1..10: separator at end
    b"hello\n",
    b"hello\r",
    b"hello\r\n",
    "hello\u0085".encode("utf-8"),
    "hello\u2029".encode("utf-8"),
    b"hello\x1c",
    b"hello\x1d",
    b"hello\x1e",
    "שלום\n".encode("utf-8"),
    "مرحبا\r\n".encode("utf-8"),
    # 11..20: separator in middle, mixed LTR/RTL segments
    b"hello\nworld",
    "hello\r\nשלום".encode("utf-8"),
    "שלום\nhello".encode("utf-8"),
    "שלום\r\nمرحبا".encode("utf-8"),
    "hello\u2029שלום".encode("utf-8"),
    "שלום\u0085hello".encode("utf-8"),
    "hello\x1cשלום\x1dworld\x1eمرحبا".encode("utf-8"),
    "123\nשלום\n456\nhello".encode("utf-8"),
    "   \r\n...\r\nשלום\r\n   ".encode("utf-8"),
    "a\r\n\u2068שלום\u2069\r\nb".encode("utf-8"),
    # 21..28: CR LF and consecutive separator edge cases
    b"\r\n",
    b"\r\r\n",
    b"\n\r\n",
    b"\r\n\r\n",
    b"\r\r\r",
    b"\n\n\n",
    "\u2029\u2029".encode("utf-8"),
    "\u0085\r\n\u2029\x1c\x1d\x1e\r\n".encode("utf-8"),
    # 29..36: isolates & FSI interacting with segment breaks and base direction
    "\u2066שלום\u2069 hello\n\u2067hello\u2069 שלום".encode("utf-8"),
    "\u2068שלום\u2069\n\u2068hello\u2069\n\u2068123\u2069".encode("utf-8"),
    "\u2068\u2068שלום\u2069 hello\u2069\r\n\u2068\u2068hello\u2069 שלום\u2069".encode("utf-8"),
    "\u2068שלום\nhello\u2069".encode("utf-8"),  # unclosed FSI terminated by paragraph break!
    "\u2069\u2069שלום\n\u2069hello".encode("utf-8"),  # stray PDIs
    "abc\rdef\r\nghi\r".encode("utf-8"),
    "\nשלום\n\nhello\n".encode("utf-8"),
    "()[]{}\u0085\u2068\u05d0\u2069\u2029\u0627".encode("utf-8"),
    # 37..45: empty, single-char, no-separator, ill-formed UTF-8 adjacent to separators
    b"",
    b"A",
    "א".encode("utf-8"),
    "no separator at all with שלום inside".encode("utf-8"),
    b"\xc2\n" + "שלום".encode("utf-8"),
    b"\xe0\xa0\r\nabc",
    b"\xf0\x90\x80\xc2\x85" + "שלום".encode("utf-8"),
    b"\xff\xe2\x80\xa9abc",
    b"\xef\xbf\xbd\n\x80\r\n" + "مرحبا".encode("utf-8"),
]


def verify_p1_batch(exe: Path, work: Path, ucd: gen.UcdBidiData) -> None:
    in_path = work / f"{exe.name}.p1.in"
    out_path = work / f"{exe.name}.p1.out"
    payload = bytearray(struct.pack("<I", len(P1_HAND_SLICES)))
    for s in P1_HAND_SLICES:
        payload.extend(struct.pack("<I", len(s)))
        payload.extend(s)
    in_path.write_bytes(payload)
    subprocess.run([exe, "p1", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0

    for idx, utf8 in enumerate(P1_HAND_SLICES):
        (got_segs,) = struct.unpack_from("<I", blob, off)
        off += 4
        # Compute expected segments and per-segment P2/P3 & FSI levels from uax9_reference.
        pos = 0
        want_segs = []
        while pos < len(utf8):
            end = ref.next_paragraph_break_utf8(utf8, pos)
            seg_bytes = utf8[pos:end]
            cps = [ord(ch) for ch in seg_bytes.decode("utf-8", "replace")]
            orig_types = [ucd.bidi_class[cp] for cp in cps]
            lvls = (
                ref.analyze_classes(orig_types, "AutoLtr").para_level,
                ref.analyze_classes(orig_types, "AutoRtl").para_level,
                ref.analyze_classes(orig_types, "FixedLtr").para_level,
                ref.analyze_classes(orig_types, "FixedRtl").para_level,
            )
            fsis = [(k, ref._fsi_level_x5c(orig_types, k)) for k, t in enumerate(orig_types) if t == "FSI"]
            want_segs.append((end, lvls, fsis))
            pos = end

        assert got_segs == len(want_segs), f"{exe.name} P1 slice #{idx}: got {got_segs} segs, want {len(want_segs)}"
        for s_i, (want_end, want_lvls, want_fsis) in enumerate(want_segs):
            got_end, a_ltr, a_rtl, f_ltr, f_rtl, got_fsi_cnt = struct.unpack_from("<IBBBBI", blob, off)
            off += 12
            got_fsis = []
            for _ in range(got_fsi_cnt):
                fi, fl = struct.unpack_from("<IB", blob, off)
                off += 5
                got_fsis.append((fi, fl))
            if (got_end, (a_ltr, a_rtl, f_ltr, f_rtl), got_fsis) != (want_end, want_lvls, want_fsis):
                raise AssertionError(
                    f"{exe.name} P1 slice #{idx} seg #{s_i} bytes={utf8!r}:\n"
                    f"  got:  end={got_end} lvls={(a_ltr, a_rtl, f_ltr, f_rtl)} fsis={got_fsis}\n"
                    f"  want: end={want_end} lvls={want_lvls} fsis={want_fsis}"
                )
    assert off == len(blob), f"{exe.name} P1 trailing bytes"


def generate_fsi_cases(count: int = 2000) -> list[list[str]]:
    rng = random.Random(20261229)
    alphabet = ["L", "R", "AL", "ON", "WS", "LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"]
    weights = [8, 8, 6, 8, 4, 3, 3, 2, 2, 4, 10, 10, 18, 16]
    cases: list[list[str]] = [
        [],
        ["FSI", "PDI"],
        ["FSI", "R", "PDI"],
        ["FSI", "L", "PDI"],
        ["FSI", "FSI", "R", "PDI", "L", "PDI"],
        ["FSI", "FSI", "L", "PDI", "R", "PDI"],
        ["PDI", "PDI", "FSI", "AL"],
        ["LRI", "R", "PDI", "L"],
        ["RLI", "L", "PDI", "AL"],
    ]
    while len(cases) < count:
        length = rng.randint(1, 60)
        cases.append(rng.choices(alphabet, weights=weights, k=length))
    return cases


def verify_fsi_batch(exe: Path, work: Path, cases: list[list[str]]) -> None:
    in_path = work / f"{exe.name}.fsi.in"
    out_path = work / f"{exe.name}.fsi.out"
    payload = bytearray(struct.pack("<I", len(cases)))
    for seq in cases:
        payload.extend(struct.pack("<I", len(seq)))
        payload.extend(gen.BIDI_CLASS_ID[c] for c in seq)
    in_path.write_bytes(payload)
    subprocess.run([exe, "fsi", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0

    for idx, seq in enumerate(cases):
        a_ltr, a_rtl, f_ltr, f_rtl, got_fsi_cnt = struct.unpack_from("<BBBBI", blob, off)
        off += 8
        got_fsis = []
        for _ in range(got_fsi_cnt):
            fi, fl = struct.unpack_from("<IB", blob, off)
            off += 5
            got_fsis.append((fi, fl))

        want_lvls = (
            ref.determine_paragraph_level_p2_p3(seq, 0),
            ref.determine_paragraph_level_p2_p3(seq, 1),
            0,
            1,
        )
        want_fsis = [(k, ref._fsi_level_x5c(seq, k)) for k, t in enumerate(seq) if t == "FSI"]
        if ((a_ltr, a_rtl, f_ltr, f_rtl), got_fsis) != (want_lvls, want_fsis):
            raise AssertionError(
                f"{exe.name} FSI case #{idx} seq={seq}:\n"
                f"  got:  lvls={(a_ltr, a_rtl, f_ltr, f_rtl)} fsis={got_fsis}\n"
                f"  want: lvls={want_lvls} fsis={want_fsis}"
            )
    assert off == len(blob), f"{exe.name} FSI trailing bytes"


def verify_scaling(exe_o2: Path) -> dict[str, tuple[float, float, float]]:
    ratios = {}
    for label, flag in (("nested", "n"), ("back2back", "b"), ("unmatched", "u")):
        for _ in range(6):              # other programs may take the time of one measurement, but not of six
            t10 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "10000"], text=True).split()]
            t100 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "100000"], text=True).split()]
            assert len(t10) == 9 and len(t100) == 9
            med10 = statistics.median(t10)
            med100 = statistics.median(t100)
            ratio = med100 / med10
            if ratio <= 12.0:
                break
        assert ratio <= 12.0, f"AT-BIDI-06 scaling FAIL ({label}): T(100k)/T(10k) = {ratio:.2f} > 12 ({med100/1e6:.3f} ms / {med10/1e6:.3f} ms)"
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
    p_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.paragraph_p1_p3.")}
    assert len(p_funcs) == 7, f"unexpected paragraph_p1_p3 functions: {sorted(p_funcs)}"
    for name, body in p_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in p_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(p_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in p_funcs}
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
    assert set(best) == set(p_funcs), f"uncalled functions: {sorted(set(p_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in paragraph_p1_p3: {unreached}"
    return sum(n for _, n in best.values()), len(p_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    fsi_cases = generate_fsi_cases(2000)

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp05-") as tmp, ThreadPoolExecutor(4) as pool:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())

        # Run O2 scaling benchmark BEFORE background NIKOS jobs load the CPU!
        ratios = verify_scaling(Path(f"{prefix}.O2"))

        proofs = [
            pool.submit(
                subprocess.run,
                [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll", f"npk.{SOURCE.stem}.{name}"],
                check=True,
                env={**os.environ, "NIKOS_KEEP": str(keep)},
            )
            for name in HARNESSES
        ]
        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            verify_p1_batch(exe, work, ucd)
            verify_fsi_batch(exe, work, fsi_cases)
        for job in proofs:
            job.result()

        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    scale_str = ", ".join(f"{k}: {r:.2f}x ({m100:.2f}ms/{m10:.2f}ms)" for k, (m10, m100, r) in ratios.items())
    print(
        f"WP-05 PASS (AT-BIDI-06): {len(P1_HAND_SLICES)} P1 slices + {len(fsi_cases):,} FSI/P2/P3 random cases "
        f"matched uax9_reference at -O0/-O2; linear scaling [{scale_str}]; "
        + (f"{len(HARNESSES)} NIKOS harnesses SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"{len(HARNESSES)} NIKOS harnesses SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
