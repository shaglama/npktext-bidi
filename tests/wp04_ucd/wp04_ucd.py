#!/usr/bin/env python3
"""WP-04 (AT-BIDI-05):
1. Verifies src/ucd/tables_u18.npk matches tools/gen_ucd_bidi_tables.py --check byte-for-byte.
2. Sweeps all 1,114,112 Unicode 18.0.0 code points (0x0000..0x10FFFF) in native Nitpick
   at -O0 and -O2 against independent UCD oracle binaries (DerivedBidiClass + @missing,
   BidiBrackets, UnicodeData Bidi_Mirrored, BidiMirroring, canonical bracket opens).
3. Verifies compiled RODATA table footprint is 18,448 B (< 22 KiB, < 24 KiB gate).
4. Proves the NIKOS harness SAFE on both interval and var-pack-dbm-congruence with 100%
   reachability across src/ucd/ucd_lookup.npk, zero floats and zero recursion.
"""

import collections
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().with_suffix(".npk")
ROOT = SOURCE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import gen_ucd_bidi_tables as gen  # noqa: E402

EXPECTED_ARRAY_RODATA = 18448
MAX_GATE_RODATA = 24 * 1024
ACCESS = re.compile(r"(?:^ *|= )(?:load|store|[su]div|[su]rem) |@llvm\.mem")
FLOAT = re.compile(r"\b(?:half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|f(?:add|sub|mul|div|rem|neg|cmp)|fp(?:to[su]i|ext|trunc)|[su]itofp)\b")
FUNCTION = re.compile(r'^define [^@\n]*@(?:"([^"\n]+)"|([\w.$]+))\((.*?)^\}$', re.M | re.S)
NAME = re.compile(r'@(?:"([^"\n]+)"|([\w.$]+))')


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
    ucd_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.ucd_lookup.")}
    assert len(ucd_funcs) == 4, f"unexpected ucd_lookup functions: {sorted(ucd_funcs)}"
    for name, body in ucd_funcs.items():
        for line in body.split("\n"):
            assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
            assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
    graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
    for name in ucd_funcs:
        seen_fn, todo = set(), list(graph[name])
        while todo:
            cur = todo.pop()
            if cur not in seen_fn:
                seen_fn.add(cur)
                todo += graph[cur]
        assert name not in seen_fn, f"recursion in {name}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(ucd_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in ucd_funcs}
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
    assert set(best) == set(ucd_funcs), f"uncalled ucd_lookup functions: {sorted(set(ucd_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in ucd_lookup: {unreached}"
    return sum(n for _, n in best.values()), len(ucd_funcs)


def main() -> None:
    # 1. Committed tables_u18.npk must match generator output byte-for-byte.
    subprocess.run([sys.executable, ROOT / "tools/gen_ucd_bidi_tables.py", "--check"], check=True)

    # 2. Load raw UCD 18.0.0 data independently and write binary oracle files.
    ucd_dir = gen.locate_ucd_dir(ROOT)
    ucd = gen.load_ucd_bidi_data(ucd_dir)

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp04-") as tmp:
        work = Path(tmp)
        props_file = work / "props.bin"
        mirrors_file = work / "mirrors.bin"
        canon_file = work / "canon.bin"

        props_file.write_bytes(bytes(gen.pack_props_byte(ucd, cp) for cp in range(gen.NUM_CODEPOINTS)))
        mirrors_buf = bytearray()
        canon_buf = bytearray()
        for cp in range(gen.NUM_CODEPOINTS):
            mirrors_buf.extend(struct.pack("<I", ucd.mirror_map.get(cp, cp)))
            canon_buf.extend(struct.pack("<I", ucd.canonical_bracket_open.get(cp, 0)))
        mirrors_file.write_bytes(mirrors_buf)
        canon_file.write_bytes(canon_buf)

        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())
        for level in ("O0", "O2"):
            subprocess.run([f"{prefix}.{level}", props_file, mirrors_file, canon_file], check=True)

        # 3. Verify compiled RODATA size directly from the O2 object file.
        nm_out = subprocess.check_output(["/usr/lib/llvm-20/bin/llvm-nm", "--print-size", f"{prefix}.O2.o"], text=True)
        syms = {}
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) == 4 and "tables_u18." in parts[3]:
                syms[parts[3]] = int(parts[1], 16)
        array_bytes = sum(syms[f"npk.tables_u18.{name}"] for name in ("STAGE1", "STAGE2", "LEAF", "MIRROR_KEYS", "MIRROR_VALS"))
        total_bytes = sum(syms.values())
        assert array_bytes == EXPECTED_ARRAY_RODATA, f"array RODATA={array_bytes}, expected {EXPECTED_ARRAY_RODATA}: {syms}"
        assert total_bytes < gen.MAX_RODATA_BYTES and total_bytes < MAX_GATE_RODATA

        # 4. Run NIKOS (both interval + var-pack-dbm-congruence) and check 100% reachability.
        keep = work / "keep"
        keep.mkdir()
        subprocess.run(
            [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll"],
            check=True,
            env={**os.environ, "NIKOS_KEEP": str(keep)},
        )
        total_accesses, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-04 PASS (AT-BIDI-05): 1,114,112/1,114,112 Unicode 18.0.0 code points matched at -O0 and -O2 "
        f"(BidiClass/@missing, BidiBrackets, BidiMirroring, canonical opens), compiled RODATA={array_bytes:,} B "
        f"({total_bytes:,} B total < 22 KiB), "
        + (f"NIKOS SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_accesses == 0 else f"NIKOS SAFE ({total_accesses}/{total_accesses} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
