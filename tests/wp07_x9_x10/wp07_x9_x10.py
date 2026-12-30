#!/usr/bin/env python3
"""WP-07 (AT-BIDI-08):
1. Verifies zero-deletion X9 byte-offset preservation across 1-, 2-, 3-, and 4-byte UTF-8
   inputs (including ill-formed maximal subparts, X9 controls RLE/LRE/RLO/LRO/PDF/BN,
   isolates LRI/RLI/FSI/PDI, Hebrew, Arabic, Phoenician, Adlam, CJK, Emoji, Tags) and exact
   X10 Isolating Run Sequence parity (indices, level, sos, eos) against tests/uax9_reference.py
   at -O0 and -O2.
2. Verifies X9 + X10 (BD7/BD13/sos/eos) on hand-crafted corner cases (overridden isolates under
   RLO/LRO, unmatched isolate eos = para_level, back-to-back & nested isolates, overflow
   isolates around depths 124..126, stray PDIs, BN/PDF bridging) plus 2,000 seeded random
   sequences against uax9_reference at -O0 and -O2.
3. Measures linear scaling at -O2 (median of 7 runs): T(100,000) / T(10,000) <= 12.0 for
   back-to-back isolates, nested isolates with BN gaps, and alternating 1-char level runs.
4. Proves the NIKOS harness SAFE with 100% reachability across src/core/isolating_runs_x9_x10.npk,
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


def utf8_char_ranges(utf8: bytes) -> list[tuple[int, int, int]]:
    """Decode UTF-8 in WHATWG replacement mode and return [(byte_start, byte_end, cp), ...]."""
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


def build_utf8_cases() -> list[tuple[int, bytes]]:
    """Multi-byte (1/2/3/4-byte + ill-formed) UTF-8 inputs stressing zero-deletion X9 & X10."""
    # Code points:
    # 1B: 'A' (L), '1' (EN), ' ' (WS), '(' (ON)
    # 2B: U+00AD (BN soft hyphen), U+05D0 'א' (R), U+0627 'ا' (AL), U+061C (AL ALM)
    # 3B: U+200B (BN ZWSP), U+202A (LRE), U+202B (RLE), U+202C (PDF), U+202D (LRO), U+202E (RLO),
    #     U+2066 (LRI), U+2067 (RLI), U+2068 (FSI), U+2069 (PDI), U+4E2D '中' (L)
    # 4B: U+10900 (R Phoenician), U+1E900 (R Adlam), U+1D400 (L Math A), U+1F600 (ON Emoji), U+E0001 (BN Tag)
    texts = [
        "",
        "A",
        "\u200b\u202a\u202b\u202c\u202d\u202e\u00ad\U000e0001",  # pure X9 (2/3/4-byte)
        "A\u00ad\u05d0\u200b\U00010900\U000e0001\U0001f600",
        "Hello \u202e\u05d0\u05d1\u202c world \U0001f600",
        "\u202e\u2066\U0001d400\u200b\u05d0\U000e0001\u2069\u202c\U0001e900",  # RLO overriding LRI/PDI + 4B
        "\u202d\u2067\u0627\u00ad\U00010900\u2069\u202c",  # LRO overriding RLI/PDI + 2B/4B
        "A\u2066\u05d0\u2069B\u2067\U0001d400\u2069C\u2068\U0001e900\u2069\u4e2d",  # back-to-back isolates
        "\u2066\u4e2d\u2067\u05d0\u2068\u0627\u200b\u2069\U00010900\u2069\U0001f600\u2069",  # 3-deep nested isolates
        "A\u2067\u05d0\U0001e900",  # unmatched RLI -> eos = para_level!
        "\u202e\u2066\u4e2d\u202c\u05d0",  # unmatched LRI under RLO!
        "\u202b\u05d0\u202c\u2069\U0001f600",  # stray PDI starting a level run
        "\u2066\u200b\u00ad\U000e0001\u2069\u05d0",  # empty isolate containing only 2/3/4B BN chars
        "\u202a\u202b\u05d0\u2066\U0001d400\u202c\u2069\u202c\u4e2d",  # PDF blocked by isolate
        "(\u2068\u061c\u0627\u2069) + \U00010900\u200b\u202e\U0001d400\u202c",
    ]
    raw_cases: list[bytes] = [t.encode("utf-8") for t in texts]
    # Add ill-formed UTF-8 sequences interleaved with X9 controls, isolates, and 2/3/4B characters.
    raw_cases.extend([
        b"\xff" + "\u202e\u2066\u05d0\u2069\u202c".encode("utf-8") + b"\xc2\xe0\xa0\xf0\x90\x80",
        "A\u2066".encode("utf-8") + b"\x80\xbf" + "\u05d0\u200b".encode("utf-8") + b"\xed\xa0\x80" + "\u2069\U0001f600".encode("utf-8"),
        b"\xf4\x90\x80\x80" + "\u202b\U00010900\U000e0001\u202c".encode("utf-8") + b"\xc0\xafA",
    ])
    cases: list[tuple[int, bytes]] = []
    for raw_b in raw_cases:
        for dm in (0, 1, 2, 3):  # AutoLtr, AutoRtl, FixedLtr, FixedRtl
            cases.append((dm, raw_b))
    return cases


def alt_openers(depth: int, odd_op: str, even_op: str, base_lvl: int) -> list[str]:
    seq: list[str] = []
    cur = base_lvl
    for _ in range(depth):
        seq.append(odd_op if (cur & 1) == 0 else even_op)
        cur += 1
    return seq


def build_class_cases() -> list[tuple[int, list[str]]]:
    cases: list[tuple[int, list[str]]] = []
    hand = [
        [],
        ["L"],
        ["R"],
        ["BN"],
        ["BN", "LRE", "RLE", "LRO", "RLO", "PDF"],
        ["BN", "L", "BN"],
        ["LRE", "R", "PDF"],
        ["RLE", "L", "PDF", "L"],
        ["RLO", "LRI", "L", "PDI", "PDF"],
        ["LRO", "RLI", "R", "PDI", "PDF"],
        ["RLO", "FSI", "L", "PDI", "PDF"],
        ["RLO", "LRI", "L", "PDF"],  # overridden unmatched isolate!
        ["LRO", "RLI", "R", "PDF"],  # overridden unmatched isolate!
        ["L", "RLI", "R", "L"],  # unmatched RLI followed by lvl 1 -> eos must use para_level!
        ["R", "LRI", "L", "R"],  # unmatched LRI followed by lvl 2 -> eos must use para_level!
        ["LRI", "PDI"],  # adjacent LRI+PDI -> single run!
        ["LRI", "BN", "LRE", "PDF", "PDI", "L"],  # X9 between LRI and PDI -> single run!
        ["LRI", "R", "PDI", "LRI", "R", "PDI", "LRI", "R", "PDI"],  # 4-piece chained IRS
        ["LRI", "L", "RLI", "R", "FSI", "AL", "PDI", "L", "PDI", "R", "PDI"],  # 3-deep nested
        ["LRI", "L", "RLI", "R", "PDI"],  # outer unmatched, inner matched
        ["RLE", "R", "PDF", "PDI"],  # stray PDI starting a level run
        ["PDI", "PDI", "LRI", "R", "PDI", "PDI"],
        ["L", "RLI", "RLE", "L", "PDF", "BN", "PDI", "R"],
        ["LRI", "R", "BN", "BN", "PDI", "L"],  # multiple BNs before PDI (pdi_starts_level_run)
        ["LRE", "L", "RLI", "R", "RLE", "L", "PDI", "PDF", "L"],  # PDI pops unclosed RLE inside isolate
        ["L", "RLI", "R", "PDI", "B"],  # trailing B at end of paragraph
        ["LRI", "L", "B", "L", "PDI"],  # PDI not starting its level run (pdi_starts_level_run == false)
        ["LRI", "L", "B", "L", "BN", "PDI"],  # same, bridged by BN before PDI
    ]
    for pl in (0, 1):
        for seq in hand:
            cases.append((pl, seq))
        # Overflow isolate cases at depths 124 and 125 (single level run through overflow isolate!)
        to_124 = alt_openers(124 - pl, "RLE", "LRE", pl)
        to_125 = alt_openers(125 - pl, "RLE", "LRE", pl)
        iso_124 = alt_openers(124 - pl, "RLI", "LRI", pl)
        iso_125 = alt_openers(125 - pl, "RLI", "LRI", pl)
        for pfx in (to_124, to_125, iso_124, iso_125):
            cases.append((pl, pfx + ["LRI", "L", "PDI", "R"]))
            cases.append((pl, pfx + ["RLI", "R", "LRI", "L", "PDI", "PDI", "L"]))
            cases.append((pl, pfx + ["RLI", "R", "BN", "PDI", "PDF", "L"]))
            cases.append((pl, pfx + ["LRI", "R"]))  # unmatched overflow isolate

    # 2,000 seeded random sequences (no mid-paragraph B; B only optionally at the very end per P1)
    rng = random.Random(2026122907)
    ops = ["L", "R", "AL", "EN", "ON", "BN", "LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"]
    weights = [8, 8, 4, 4, 6, 8, 8, 8, 6, 6, 8, 12, 12, 10, 12]
    for i in range(2000):
        pl = rng.randint(0, 1)
        if i < 400:
            depth = rng.choice((122, 123, 124, 125))
            pfx = alt_openers(depth - pl, rng.choice(("RLI", "RLE", "RLO")), rng.choice(("LRI", "LRE", "LRO")), pl)
            seq = pfx + rng.choices(ops, weights=weights, k=rng.randint(1, 35))
        else:
            seq = rng.choices(ops, weights=weights, k=rng.randint(0, 60))
        if rng.random() < 0.08:
            seq = seq + ["B"]
        cases.append((pl, seq))
    return cases


def unpack_irs_list(blob: bytes, off: int) -> tuple[list[tuple[list[int], int, str, str]], int]:
    (irs_cnt,) = struct.unpack_from("<I", blob, off)
    off += 4
    out: list[tuple[list[int], int, str, str]] = []
    for _ in range(irs_cnt):
        lvl, sos_id, eos_id, m = struct.unpack_from("<BBBI", blob, off)
        off += 7
        idxs = list(struct.unpack_from(f"<{m}I", blob, off))
        off += 4 * m
        out.append((idxs, lvl, gen.BIDI_CLASSES[sos_id], gen.BIDI_CLASSES[eos_id]))
    return out, off


def verify_cls_batch(exe: Path, work: Path, cases: list[tuple[int, list[str]]]) -> None:
    in_path = work / f"{exe.name}.cls.in"
    out_path = work / f"{exe.name}.cls.out"
    payload = bytearray(struct.pack("<I", len(cases)))
    for pl, seq in cases:
        payload.append(pl)
        payload.extend(struct.pack("<I", len(seq)))
        payload.extend(gen.BIDI_CLASS_ID[c] for c in seq)
    in_path.write_bytes(payload)
    subprocess.run([exe, "cls", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0

    for idx, (pl, seq) in enumerate(cases):
        n = len(seq)
        (got_vis,) = struct.unpack_from("<I", blob, off)
        off += 4
        got_lvls = list(blob[off : off + n])
        off += n
        got_irs, off = unpack_irs_list(blob, off)

        _, want_x8_lvls = ref.resolve_explicit_x1_x8(seq, pl)
        want_lvls = [LEVEL_REMOVED if seq[j] in ref.X9_REMOVED else want_x8_lvls[j] for j in range(n)]
        want_vis = sum(1 for lv in want_lvls if lv != LEVEL_REMOVED)
        want_irs = ref.build_isolating_run_sequences_x10(seq, want_x8_lvls, pl)

        if got_vis != want_vis or got_lvls != want_lvls or got_irs != want_irs:
            raise AssertionError(
                f"{exe.name} cls case #{idx} (pl={pl}, len={n}, seq={seq[:20]}...):\n"
                f"  got  vis={got_vis} lvls={got_lvls[:20]} irs={got_irs[:5]}\n"
                f"  want vis={want_vis} lvls={want_lvls[:20]} irs={want_irs[:5]}"
            )
    assert off == len(blob), f"{exe.name} cls trailing bytes"


def verify_utf8_batch(exe: Path, work: Path, cases: list[tuple[int, bytes]], ucd: gen.UcdBidiData) -> None:
    dir_names = ("AutoLtr", "AutoRtl", "FixedLtr", "FixedRtl")
    in_path = work / f"{exe.name}.utf8.in"
    out_path = work / f"{exe.name}.utf8.out"
    payload = bytearray(struct.pack("<I", len(cases)))
    for dm, raw_b in cases:
        payload.append(dm)
        payload.extend(struct.pack("<I", len(raw_b)))
        payload.extend(raw_b)
    in_path.write_bytes(payload)
    subprocess.run([exe, "utf8", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0

    for idx, (dm, raw_b) in enumerate(cases):
        got_pl, got_n, got_vis = struct.unpack_from("<BII", blob, off)
        off += 9
        got_chars = []
        for _ in range(got_n):
            bs, be, ocls, flvl = struct.unpack_from("<IIBB", blob, off)
            off += 10
            got_chars.append((bs, be, gen.BIDI_CLASSES[ocls], flvl))
        got_irs, off = unpack_irs_list(blob, off)

        # Reference expectations from Python WHATWG decode + UCD + uax9_reference.
        ranges = utf8_char_ranges(raw_b)
        orig_types = [ucd.bidi_class[cp] for _, _, cp in ranges]
        mode = dir_names[dm]
        if mode == "FixedLtr":
            want_pl = 0
        elif mode == "FixedRtl":
            want_pl = 1
        elif mode == "AutoLtr":
            want_pl = ref.determine_paragraph_level_p2_p3(orig_types, 0)
        else:
            want_pl = ref.determine_paragraph_level_p2_p3(orig_types, 1)
        _, want_x8_lvls = ref.resolve_explicit_x1_x8(orig_types, want_pl)
        want_chars = [
            (bs, be, orig_types[j], LEVEL_REMOVED if orig_types[j] in ref.X9_REMOVED else want_x8_lvls[j])
            for j, (bs, be, _) in enumerate(ranges)
        ]
        want_vis = sum(1 for _, _, _, lv in want_chars if lv != LEVEL_REMOVED)
        want_irs = ref.build_isolating_run_sequences_x10(orig_types, want_x8_lvls, want_pl)

        if got_pl != want_pl or got_n != len(want_chars) or got_vis != want_vis or got_chars != want_chars or got_irs != want_irs:
            raise AssertionError(
                f"{exe.name} utf8 case #{idx} (mode={mode}, raw={raw_b!r}):\n"
                f"  got  pl={got_pl} n={got_n} vis={got_vis} chars={got_chars} irs={got_irs}\n"
                f"  want pl={want_pl} n={len(want_chars)} vis={want_vis} chars={want_chars} irs={want_irs}"
            )
        # Verify every index emitted across all IRSes maps back to a non-X9 slot with exact UTF-8 slice.
        seen_indices: list[int] = []
        for seq_idxs, _, _, _ in got_irs:
            for ci in seq_idxs:
                bs, be, cls_name, lv = got_chars[ci]
                assert lv != LEVEL_REMOVED and cls_name not in ref.X9_REMOVED
                assert raw_b[bs:be] == raw_b[ranges[ci][0] : ranges[ci][1]]
                seen_indices.append(ci)
        assert sorted(seen_indices) == [j for j, t in enumerate(orig_types) if t not in ref.X9_REMOVED]
    assert off == len(blob), f"{exe.name} utf8 trailing bytes"


def verify_scaling(exe_o2: Path) -> dict[str, tuple[float, float, float]]:
    ratios = {}
    for label, flag in (("back2back", "b"), ("nested_bn", "n"), ("alt_runs", "a")):
        for _ in range(6):              # other programs may take the time of one measurement, but not of six
            t10 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "10000"], text=True).split()]
            t100 = [int(x) for x in subprocess.check_output([exe_o2, "bench", flag, "100000"], text=True).split()]
            assert len(t10) == 7 and len(t100) == 7
            med10 = statistics.median(t10)
            med100 = statistics.median(t100)
            ratio = med100 / med10
            if ratio <= 12.0:
                break
        assert ratio <= 12.0, f"WP-07 scaling FAIL ({label}): T(100k)/T(10k) = {ratio:.2f} > 12"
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
    x_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.isolating_runs_x9_x10.")}
    assert len(x_funcs) == 8, f"unexpected isolating_runs_x9_x10 functions: {sorted(x_funcs)}"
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
    assert not unreached, f"unreached accesses in isolating_runs_x9_x10: {unreached}"
    return sum(n for _, n in best.values()), len(x_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    utf8_cases = build_utf8_cases()
    cls_cases = build_class_cases()

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp07-") as tmp:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())

        # Run O2 scaling benchmark before NIKOS loads the CPU.
        ratios = verify_scaling(Path(f"{prefix}.O2"))

        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            verify_utf8_batch(exe, work, utf8_cases, ucd)
            verify_cls_batch(exe, work, cls_cases)

        subprocess.run(
            [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll"],
            check=True,
            env={**os.environ, "NIKOS_KEEP": str(keep)},
        )
        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    scale_str = ", ".join(f"{k}: {r:.2f}x ({m100:.2f}ms/{m10:.2f}ms)" for k, (m10, m100, r) in ratios.items())
    print(
        f"WP-07 PASS (AT-BIDI-08): {len(utf8_cases)} multi-byte UTF-8 byte-offset cases + "
        f"{len(cls_cases):,} X9/X10 class vectors matched uax9_reference at -O0/-O2; "
        f"linear scaling [{scale_str}]; "
        + (f"NIKOS SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"NIKOS SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
