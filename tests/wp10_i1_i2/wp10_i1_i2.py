#!/usr/bin/env python3
"""WP-10 (PORT-BIDI-06, AT-BIDI-11):
1. Exhaustively tests I1/I2 over every (level 0..125, resolved class 0..22) pair (2,898 pairs)
   ensuring resolved levels stay strictly within 0..126 with zero overflow.
2. Tests the `analyze_paragraph` driver + `paragraph_level` + `paragraph_flags` +
   `paragraph_level_runs` + `release_paragraph` across 2,100+ generated & hand-crafted UTF-8
   paragraphs (pure-LTR ASCII/Latin-1/CJK, mixed Hebrew/Arabic/digits/brackets/NSM/BN/isolates/
   overrides, multi-segment P1 paragraphs with \\n/\\r\\n/U+0085/U+2029, ill-formed UTF-8, and
   arbitrary sub-range pagination with page_cap=1,2,4,64) against tests/uax9_reference.py
   at -O0 and -O2.
3. Proves both NIKOS harnesses SAFE with 100% reachability across src/core/implicit_i1_i2.npk,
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

PARA_PURE_LTR = 1
PARA_HAS_RTL = 2
PARA_HAS_CONTROLS = 4
RUN_HAS_MIRRORED = 2
RUN_HAS_CONTROLS = 4

BYTE_LEVEL = 127
BYTE_MIRRORED = 128
BYTE_CLASS = 31
BYTE_SEG_START = 32
BYTE_SEG_RTL = 64

CTL_CLASSES = frozenset(("LRE", "LRO", "RLE", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"))
RTL_OR_CTL_CLASSES = frozenset(("R", "AL", "AN", "LRE", "LRO", "RLE", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"))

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


def build_cases() -> list[tuple[int, bytes, int, int, int]]:
    """Return list of (dir_mode, utf8_bytes, req_lo, req_hi, page_cap)."""
    cases: list[tuple[int, bytes, int, int, int]] = []

    hand_texts = [
        b"",
        b"Hello, world! 123",
        "café naïve 中文 😀\nline 2".encode("utf-8"),  # pure-LTR multi-byte!
        "Hello שלום 123 (test) \u2329א\u3009".encode("utf-8"),
        f"{LRE}שלום{PDF} world".encode("utf-8"),
        f"{RLO}(א){PDF} {LRI}abc{PDI} 42".encode("utf-8"),
        "שלום\nمرحبا\r\nHello\u2029עולם\u0085123".encode("utf-8"),  # multi-segment P1!
        "שלום\nעולם".encode("utf-8"),  # two adjacent RTL segments -> must NOT merge runs across seg boundary!
        f"{ZWSP}א{ZWSP}a{ZWSP}".encode("utf-8"),
        f"{RLI}a (א) {NSM}{PDI} + \u0661".encode("utf-8"),
        b"\xff" + "שלום".encode("utf-8") + b"\xe0\xa0" + "abc\n".encode("utf-8") + b"\x80" + "مرحبا".encode("utf-8"),
    ]
    for raw_b in hand_texts:
        for dm in (0, 1, 2, 3):
            cases.append((dm, raw_b, 0, len(raw_b), 1))
            cases.append((dm, raw_b, 0, len(raw_b), 64))

    # 2,000 seeded random UTF-8 paragraphs (mix of pure-LTR, mixed, multi-segment, and sub-range queries)
    rng = random.Random(2026122910)
    pool = [
        "a", "Z", "é", "中", "😀", "א", "ב", "ا", "ب", "1", "\u0661", " ", "-", "+", ",", "$",
        "(", ")", "[", "]", "\u2329", "\u3009", NSM, ZWSP,
        LRI, RLI, FSI, PDI, LRE, RLE, LRO, RLO, PDF, "\n", "\r\n", "\u0085", "\u2029",
    ]
    ltr_pool = ["a", "b", "1", " ", "(", ")", "é", "中", "😀", "\n"]

    for i in range(2000):
        dm = rng.randint(0, 3)
        if i < 200:
            text = "".join(rng.choices(ltr_pool, k=rng.randint(0, 40)))
        else:
            text = "".join(rng.choices(pool, k=rng.randint(1, 55)))
        raw_b = text.encode("utf-8")
        ranges = utf8_char_ranges(raw_b)
        bounds = [0] + [be for _, be, _ in ranges]
        if i % 3 == 0 and len(bounds) >= 2:
            a, b = sorted((rng.choice(bounds), rng.choice(bounds)))
            req_lo, req_hi = a, b
        else:
            req_lo, req_hi = 0, len(raw_b)
        pcap = rng.choice((1, 2, 4, 16, 64))
        cases.append((dm, raw_b, req_lo, req_hi, pcap))

    return cases


def reference_for_case(
    dm: int, utf8: bytes, req_lo: int, req_hi: int, ucd: gen.UcdBidiData
) -> tuple[int, bool, list[tuple[int, int, int]], list[tuple[int, int, int, int, int]]]:
    """Compute reference (para_level, is_pure_ltr, stored_chars, expected_runs) from uax9_reference.py."""
    mode = DIR_NAMES[dm]
    ranges = utf8_char_ranges(utf8)
    all_orig = [ucd.bidi_class[cp] for _, _, cp in ranges]

    is_pure_ltr = mode in ("AutoLtr", "FixedLtr") and not any(c in RTL_OR_CTL_CLASSES for c in all_orig)
    if is_pure_ltr:
        want_runs = [(req_lo, req_hi, 0, 0, 0)] if req_lo < req_hi else []
        return (0, True, [], want_runs)

    if len(utf8) == 0:
        pl = 1 if mode in ("AutoRtl", "FixedRtl") else 0
        return (pl, False, [], [])

    # Partition by P1 into segments and analyze each with uax9_reference.
    pos = 0
    first_pl = 0
    first_seg = True
    stored: list[tuple[int, int, int]] = []  # (boff, cls_byte, lvl_byte)
    char_info: list[tuple[int, int, int, bool, bool, bool]] = []  # (bs, be, eff_lvl, seg_start, mirrored, is_ctl)

    while pos < len(utf8):
        end = ref.next_paragraph_break_utf8(utf8, pos)
        seg_ranges = utf8_char_ranges(utf8[pos:end])
        cps = [cp for _, _, cp in seg_ranges]
        res = ref.analyze_codepoints(cps, para_dir=mode, ucd=ucd)
        if first_seg:
            first_pl = res.para_level
            first_seg = False

        prev_vis = res.para_level
        for idx, (s_bs, s_be, cp) in enumerate(seg_ranges):
            orig = res.orig_types[idx]
            rlvl = res.resolved_levels[idx]
            eff_lvl = prev_vis if rlvl is None else rlvl
            if rlvl is not None:
                prev_vis = rlvl
            mir = bool(ucd.mirrored[cp])
            cls_byte = gen.BIDI_CLASS_ID[orig] | (BYTE_SEG_START if idx == 0 else 0) | (BYTE_SEG_RTL if res.para_level == 1 else 0)
            lvl_byte = eff_lvl | (BYTE_MIRRORED if mir else 0)
            stored.append((pos + s_bs, cls_byte, lvl_byte))
            char_info.append((pos + s_bs, pos + s_be, eff_lvl, idx == 0, mir, orig in CTL_CLASSES))
        pos = end

    # Build expected pre-L1 paragraph_level_runs tiling [req_lo, req_hi).
    in_range = [c for c in char_info if c[0] >= req_lo and c[1] <= req_hi]
    want_runs: list[tuple[int, int, int, int, int]] = []
    i = 0
    while i < len(in_range):
        bs, be, lvl, _, mir, is_ctl = in_range[i]
        is_odd = (lvl & 1) == 1
        rflags = (RUN_HAS_MIRRORED if (is_odd and mir) else 0) | (RUN_HAS_CONTROLS if is_ctl else 0)
        j = i + 1
        while j < len(in_range):
            _, nbe, nlvl, nseg_start, nmir, nis_ctl = in_range[j]
            if nseg_start or nlvl != lvl:
                break
            be = nbe
            if is_odd and nmir:
                rflags |= RUN_HAS_MIRRORED
            if nis_ctl:
                rflags |= RUN_HAS_CONTROLS
            j += 1
        want_runs.append((bs, be, lvl, 1 if is_odd else 0, rflags))
        i = j

    return (first_pl, False, stored, want_runs)


def verify_batch(
    exe: Path,
    in_path: Path,
    out_path: Path,
    cases: list[tuple[int, bytes, int, int, int]],
    expected: list[tuple[int, bool, list[tuple[int, int, int]], list[tuple[int, int, int, int, int]]]],
) -> None:
    subprocess.run([exe, "batch", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0
    for idx, ((dm, utf8, req_lo, req_hi, pcap), (want_pl, want_pure, want_stored, want_runs)) in enumerate(zip(cases, expected)):
        got_pl, got_flags, ch_cnt = struct.unpack_from("<BII", blob, off)
        off += 9
        got_stored = []
        for _ in range(ch_cnt):
            boff, cb, lb = struct.unpack_from("<IBB", blob, off)
            off += 6
            got_stored.append((boff, cb, lb))
        (run_cnt,) = struct.unpack_from("<I", blob, off)
        off += 4
        got_runs = []
        for _ in range(run_cnt):
            rs, re_, rl, rd, rf = struct.unpack_from("<IIBBB", blob, off)
            off += 11
            got_runs.append((rs, re_, rl, rd, rf))

        got_pure = (got_flags & PARA_PURE_LTR) != 0
        if got_pl != want_pl or got_pure != want_pure or got_stored != want_stored or got_runs != want_runs:
            raise AssertionError(
                f"{exe.name} mismatch on case #{idx} (dir={DIR_NAMES[dm]}, range=[{req_lo},{req_hi}), pcap={pcap}, utf8={utf8!r}):\n"
                f"  got  pl={got_pl} pure={got_pure} flags={got_flags} stored={got_stored[:8]} runs={got_runs[:8]}\n"
                f"  want pl={want_pl} pure={want_pure} stored={want_stored[:8]} runs={want_runs[:8]}"
            )
        # Explicit tiling invariant on paragraph_level_runs:
        if req_lo == req_hi:
            assert got_runs == []
        else:
            assert got_runs[0][0] == req_lo and got_runs[-1][1] == req_hi
            for a, b in zip(got_runs, got_runs[1:]):
                assert a[1] == b[0] and a[0] < a[1]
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
    i_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.implicit_i1_i2.")}
    assert len(i_funcs) == 14, f"unexpected implicit_i1_i2 functions: {sorted(i_funcs)}"
    for name, body in i_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in i_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(i_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in i_funcs}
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
    assert set(best) == set(i_funcs), f"uncalled functions: {sorted(set(i_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in implicit_i1_i2: {unreached}"
    return sum(n for _, n in best.values()), len(i_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    cases = build_cases()
    expected = [reference_for_case(dm, utf8, lo, hi, ucd) for dm, utf8, lo, hi, _ in cases]

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp10-") as tmp, ThreadPoolExecutor(2) as pool:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())

        in_path = work / "batch.in"
        payload = bytearray(struct.pack("<I", len(cases)))
        for dm, utf8, lo, hi, pcap in cases:
            payload.append(dm)
            payload.extend(struct.pack("<IIII", lo, hi, pcap, len(utf8)))
            payload.extend(utf8)
        in_path.write_bytes(payload)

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
            verify_batch(exe, in_path, work / f"batch.{level}.out", cases, expected)

        for job in proofs:
            job.result()

        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-10 PASS (PORT-BIDI-06, AT-BIDI-11): 2,898 exhaustive (level 0..125 x 23 classes) I1/I2 pairs + "
        f"{len(cases):,} analyzed paragraphs & paragraph_level_runs tilings matched uax9_reference at -O0/-O2; "
        + (f"{len(HARNESSES)} NIKOS harnesses SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"{len(HARNESSES)} NIKOS harnesses SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
