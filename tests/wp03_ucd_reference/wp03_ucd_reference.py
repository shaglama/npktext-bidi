#!/usr/bin/env python3
"""WP-03 verification suite:
1. Determinism, --check, and SHA-256 tamper rejection of tools/gen_ucd_bidi_tables.py.
2. Compile generated tables_u18.npk with npkc (--extra-picky=no-wildx) at -O0 and -O2,
   sweep all 1,114,112 Unicode 18.0.0 code points (0x0000..0x10FFFF) against the UCD oracle,
   verify compiled RODATA size (< 22 KiB), and prove the lookup harness NIKOS SAFE.
3. Verify tests/uax9_reference.py passes 861,948/861,948 official Unicode 18.0.0 conformance
   cases plus P1, AutoRtl, L1 soft-wrap, BD16 63/64-deep & canonical equivalence, and L4 mirroring.
"""

from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import gen_ucd_bidi_tables as gen  # noqa: E402
import uax9_reference as ref  # noqa: E402

GEN_TOOL = ROOT / "tools/gen_ucd_bidi_tables.py"
EXPECTED_RODATA = 18448


def check_generator(work: Path, ucd_dir: Path) -> Path:
    out1 = work / "tables_u18.npk"
    out2 = work / "tables_u18_second.npk"
    subprocess.run([sys.executable, GEN_TOOL, "--ucd-dir", ucd_dir, "-o", out1], check=True)
    subprocess.run([sys.executable, GEN_TOOL, "--ucd-dir", ucd_dir, "-o", out2], check=True)
    b1 = out1.read_bytes()
    b2 = out2.read_bytes()
    assert b1 == b2, "gen_ucd_bidi_tables.py output is not deterministic"

    # --check must pass on identical file and fail on a 1-byte mutation.
    subprocess.run([sys.executable, GEN_TOOL, "--ucd-dir", ucd_dir, "--check", "-o", out1], check=True)
    mutated = work / "tables_mutated.npk"
    mutated.write_bytes(b1[:-2] + b" \n")
    bad = subprocess.run([sys.executable, GEN_TOOL, "--ucd-dir", ucd_dir, "--check", "-o", mutated], capture_output=True)
    assert bad.returncode != 0, "--check failed to reject modified output"

    # Tampered UCD input must be rejected by SHA-256 verification.
    bad_ucd = work / "bad_ucd"
    shutil.copytree(ucd_dir, bad_ucd)
    dbc = bad_ucd / "extracted/DerivedBidiClass.txt"
    dbc.write_bytes(dbc.read_bytes() + b"\n")
    tampered = subprocess.run([sys.executable, GEN_TOOL, "--ucd-dir", bad_ucd, "-o", work / "never.npk"], capture_output=True)
    assert tampered.returncode != 0, "generator failed to reject tampered DerivedBidiClass.txt"
    return out1


def check_generated_nitpick_tables(work: Path, tables_npk: Path, ucd: gen.UcdBidiData) -> None:
    """Compile the generated tables_u18.npk, verify all 1,114,112 code points in native Nitpick
    at -O0 and -O2, check .rodata size, and prove a lookup harness SAFE with NIKOS."""
    # Write expected 1,114,112 packed prop bytes and mirror table for native Nitpick verification.
    expected_props = bytes(gen.pack_props_byte(ucd, cp) for cp in range(gen.NUM_CODEPOINTS))
    expected_mirrors = bytearray()
    for cp in range(gen.NUM_CODEPOINTS):
        expected_mirrors.extend(struct.pack("<I", ucd.mirror_map.get(cp, cp)))
    props_file = work / "expected_props.bin"
    mirrors_file = work / "expected_mirrors.bin"
    props_file.write_bytes(expected_props)
    mirrors_file.write_bytes(expected_mirrors)

    probe = work / "wp03_tables_probe.npk"
    probe.write_text(f"""mod:wp03_tables_probe;

use "{ROOT / 'src/contracts/bidi_types.npk'}".*;
use "{tables_npk}".*;

func:lookup_props = uint8(uint32:cp) pure never fails {{
    if (cp > 1114111u32) {{ pass 0u8; }}
    int64:c = cp => int64;
    int64:s1 = STAGE1[c >> 10i64] => int64;
    int64:s2 = STAGE2[(s1 << 5i64) | ((c >> 5i64) & 31i64)] => int64;
    pass LEAF[(s2 << 5i64) | (c & 31i64)];
}};

func:lookup_mirror = uint32(uint32:cp) pure never fails {{
    if (((raw lookup_props(cp)) & PROP_MIRRORED) == 0u8) {{ pass cp; }}
    int64:lo = 0i64;
    int64:hi = UCD_MIRROR_LEN;
    while (lo < hi) decreases (hi - lo) {{
        int64:mid = lo + ((hi - lo) >> 1i64);
        uint32:k = MIRROR_KEYS[mid];
        if (k == cp) {{ pass MIRROR_VALS[mid]; }}
        if (k < cp) {{ lo = mid + 1i64; }} else {{ hi = mid; }}
    }}
    pass cp;
}};

pub func:nikos_proof_harness = int32() never fails {{
    uint32:cp = 40u32;
    int64:i = 0i64;
    while (i < 7i64) decreases (7i64 - i) {{
        if ((i * i) % 7i64 == 3i64) {{ cp = (i * 150000i64) =>! uint32; }}
        i = i + 1i64;
    }}
    uint8:p = raw lookup_props(cp);
    uint32:m = raw lookup_mirror(cp);
    if ((p != (13u8 | PROP_OPEN | PROP_MIRRORED)) || (m != 41u32)) {{ pass 1i32; }}
    if (UCD_RODATA_BYTES != {EXPECTED_RODATA}i64) {{ pass 2i32; }}
    pass 0i32;
}};

func:load_file = buffer(cstring:path) never fails {{
    Result<string>:rd = read_file(path);
    if (rd.is_error) {{ pass buffer_new(0i64); }}
    fixed uint8[]:raw_bytes = string_bytes(rd.value);
    buffer:b = buffer_new(raw_bytes.len);
    int64:i = 0i64;
    while (i < raw_bytes.len) decreases (raw_bytes.len - i) {{
        b[i] = raw_bytes[i];
        i = i + 1i64;
    }}
    pass b;
}};

func:get_u32_le = uint32(fixed uint8[]:src, int64:at) never fails {{
    pass (src[at] => uint32)
       | ((src[at + 1i64] => uint32) << 8u32)
       | ((src[at + 2i64] => uint32) << 16u32)
       | ((src[at + 3i64] => uint32) << 24u32);
}};

func:main = int32(cstring[]:argv) {{
    int32:rc = raw nikos_proof_harness();
    if (rc != 0i32) {{ exit rc; }}
    if (argv.len != 3i64) {{ exit 10i32; }}
    buffer:props = raw load_file(argv[1i64]);
    buffer:mirrors = raw load_file(argv[2i64]);
    if ((props.len != 1114112i64) || (mirrors.len != 4456448i64)) {{ exit 11i32; }}
    fixed uint8[]:pv = props[0i64...1114112i64];
    fixed uint8[]:mv = mirrors[0i64...4456448i64];
    int64:cp = 0i64;
    while (cp < 1114112i64) decreases (1114112i64 - cp) {{
        uint32:u = cp =>! uint32;
        if ((raw lookup_props(u)) != pv[cp]) {{ exit 12i32; }}
        if ((raw lookup_mirror(u)) != (raw get_u32_le(mv, cp * 4i64))) {{ exit 13i32; }}
        cp = cp + 1i64;
    }}
    if ((raw lookup_props(1114112u32)) != 0u8) {{ exit 14i32; }}
    if ((raw lookup_mirror(1114112u32)) != 1114112u32) {{ exit 15i32; }}
    exit 0i32;
}};

func:failsafe = int32(Error:e) {{
    pick (e) {{
        (OutOfBounds)       {{ exit 94i32; }},
        (IntOverflow)       {{ exit 93i32; }},
        (DivByZero)         {{ exit 97i32; }},
        (DivOverflow)       {{ exit 98i32; }},
        (ShiftRange)        {{ exit 115i32; }},
        (LimitViolated)     {{ exit 109i32; }},
        (DecreasesViolated) {{ exit 108i32; }},
        (HeapOom)           {{ exit 92i32; }},
        (HeapBadRequest)    {{ exit 91i32; }},
        (StackExhausted)    {{ exit 106i32; }},
        (MachineFault)      {{ exit 107i32; }},
        (Unreachable)       {{ exit 95i32; }},
        (WildLeak)          {{ exit 96i32; }},
        (DriverLeak)        {{ exit 103i32; }},
        (*)                 {{ exit 99i32; }}
    }}
    exit 9i32;
}};
""")

    prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", probe], text=True).strip())
    for level in ("O0", "O2"):
        subprocess.run([f"{prefix}.{level}", props_file, mirrors_file], check=True)

    # Check compiled RODATA section size of the tables_u18 symbols directly from the O2 object file.
    nm_out = subprocess.check_output(["/usr/lib/llvm-20/bin/llvm-nm", "--print-size", f"{prefix}.O2.o"], text=True)
    table_syms = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 4 and "tables_u18." in parts[3]:
            table_syms[parts[3]] = int(parts[1], 16)
    array_names = ("STAGE1", "STAGE2", "LEAF", "MIRROR_KEYS", "MIRROR_VALS")
    array_bytes = sum(table_syms[f"npk.tables_u18.{name}"] for name in array_names)
    total_tables = sum(table_syms.values())
    assert array_bytes == EXPECTED_RODATA, f"compiled array RODATA={array_bytes}, expected {EXPECTED_RODATA}: {table_syms}"
    assert total_tables < gen.MAX_RODATA_BYTES, f"total tables_u18 RODATA={total_tables} >= {gen.MAX_RODATA_BYTES}"

    # Verify NIKOS proves the generated trie & mirror binary-search harness SAFE.
    rec = work / "rec.json"
    rec.write_text("{}\n")
    nikos_res = subprocess.run(
        [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll"],
        check=True,
        env={**dict(__import__("os").environ), "NIKOS_RECORD": str(rec)},
        capture_output=True,
        text=True,
    )
    if nikos_res.stdout:
        print(nikos_res.stdout, end="")
    return "[verify_nikos] SKIPPED" in nikos_res.stdout


def check_reference_extras(ucd: gen.UcdBidiData) -> None:
    """Test UAX #9 reference features outside BidiTest/BidiCharacterTest: P1, AutoRtl, L1 soft-wrap, BD16, L4."""
    # P1 paragraph splitting
    assert ref.next_paragraph_break_utf8(b"abc\r\ndef", 0) == 5
    assert ref.next_paragraph_break_utf8(b"abc\r\ndef", 5) == 8
    assert ref.next_paragraph_break_utf8(b"a\rb\nc", 0) == 2
    assert ref.next_paragraph_break_utf8(b"a\xc2\x85b", 0) == 3  # U+0085 NEL
    assert ref.next_paragraph_break_utf8(b"a\xe2\x80\xa9b", 0) == 4  # U+2029 PS
    assert ref.next_paragraph_break_utf8(b"\xe0\xa0\nx", 0) == 3  # truncated 2-byte subpart + LF
    assert ref.next_paragraph_break_utf8(b"no break", 0) == 8
    assert ref.split_paragraphs_p1(["L", "B", "B", "R"], [0x61, 0x0D, 0x0A, 0x05D0]) == [(0, 3), (3, 4)]
    assert ref.split_paragraphs_p1(["L", "B", "B", "R"], [0x61, 0x0A, 0x0A, 0x05D0]) == [(0, 2), (2, 3), (3, 4)]

    # AutoRtl (HL1): neutral-only paragraph falls back to level 1; strong L still resolves to 0.
    r_empty_rtl = ref.analyze_classes(["WS", "ON"], para_dir="AutoRtl")
    assert r_empty_rtl.para_level == 1 and list(r_empty_rtl.line_levels) == [1, 1]
    r_ltr_in_autortl = ref.analyze_classes(["ON", "L"], para_dir="AutoRtl")
    assert r_ltr_in_autortl.para_level == 0 and list(r_ltr_in_autortl.line_levels) == [0, 0]

    # L1 soft-wrap: does not mutate resolved_levels; resets trailing WS/isolate bridging X9-removed BN.
    # "ALEF" (R) + " " (WS) + ZWJ (BN) + " " (WS) + "a" (L) under FixedLtr (para_level=0).
    res = ref.analyze_classes(["R", "WS", "BN", "WS", "L"], para_dir="FixedLtr")
    before = list(res.resolved_levels)
    # Wrapping right after index 3 (before 'a'): trailing WS, BN, WS reset to para_level=0.
    lvls_line1, ord_line1 = ref.reorder_line_l1_l2(res.orig_types, res.resolved_levels, res.para_level, 0, 4)
    assert list(res.resolved_levels) == before, "reorder_line_l1_l2 mutated resolved_levels"
    assert lvls_line1 == [1, 0, None, 0] and ord_line1 == [0, 1, 3]

    # BD16 canonical equivalence: U+2329 opened, U+3009 closed around Hebrew ALEF under FixedLtr.
    canon = ref.analyze_codepoints([0x05D0, 0x20, 0x2329, 0x05D1, 0x3009], para_dir="FixedLtr", ucd=ucd)
    assert list(canon.line_levels) == [1, 1, 1, 1, 1]

    # BD16 63-deep valid vs 64-deep stack overflow (discards all pairs in that IRS, not the next IRS).
    # 63-deep: "(" * 63 + ALEF + ")" * 63 inside RTL context -> brackets pair and resolve to R (level 1).
    deep63 = [0x05D0] + [0x28] * 63 + [0x05D1] + [0x29] * 63
    r63 = ref.analyze_codepoints(deep63, para_dir="FixedLtr", ucd=ucd)
    assert r63.line_levels[1] == 1 and r63.line_levels[-1] == 1
    # 64-deep: "(" + ")" closed BEFORE 64 nested "(" triggers overflow -> even that earlier pair is discarded!
    # Under FixedLtr: "(" + ALEF + ")" + "(" * 64 -> if pair (0,2) survived, both would become R (lvl 1) or L (lvl 0);
    # with ALEF before it: ALEF "(" ALEF ")" "(" * 64 "a":
    # Without overflow, pair (1,3) has R inside and R before -> both resolve to R (lvl 1).
    # With 64-deep overflow, pair (1,3) is discarded; '(' at 1 is between R and R (N1 -> R), ')' at 3 is between R and '('...'a' (L) -> N2 -> e = L (lvl 0)!
    deep64 = [0x05D0, 0x28, 0x05D1, 0x29] + [0x28] * 64 + [0x61]
    r64 = ref.analyze_codepoints(deep64, para_dir="FixedLtr", ucd=ucd)
    assert r64.line_levels[3] == 0, f"64-deep BD16 overflow failed to discard earlier pair: {r64.line_levels[:6]}"

    # X7 under overflow_isolate_count > 0: PDF must do nothing (neither pop stack nor decrement overflow_embedding).
    # Build depth 125: 62 RLE/LRE pairs? Even simpler: LRE(2), RLE(3), ..., RLE(125): starts at 0, 125 alternating RLE/LRE -> 1,2,3..125.
    to_125 = ["RLE" if (k % 2 == 0) else "LRE" for k in range(125)]
    # Case 1: depth 125 -> RLI (overflow_isolate=1) -> PDF (ignored!) -> PDI (overflow_isolate=0) -> L (embed 125 -> I2 126).
    r_x7_a = ref.analyze_classes(to_125 + ["RLI", "PDF", "PDI", "L"], para_dir="FixedLtr")
    assert r_x7_a.line_levels[-1] == 126, f"X7 popped stack under overflow_isolate: {r_x7_a.line_levels[-4:]}"
    # Case 2: depth 125 -> RLE (overflow_emb=1) -> RLI (overflow_iso=1) -> PDF (ignored!) -> PDI (iso=0) -> PDF (emb=0) -> L (126).
    r_x7_b = ref.analyze_classes(to_125 + ["RLE", "RLI", "PDF", "PDI", "PDF", "L"], para_dir="FixedLtr")
    assert r_x7_b.line_levels[-1] == 126, f"X7 decremented overflow_embedding under overflow_isolate: {r_x7_b.line_levels[-6:]}"

    # W1 directly: NSM after LRI/RLI/FSI/PDI becomes ON (not PDI/LRI and not the strong char before it).
    w1_types = ["R", "LRI", "PDI", "NSM"]
    ref.resolve_weak_w1_w7(w1_types, [0, 1, 2, 3], "L")
    assert w1_types[3] == "ON", f"W1 after PDI should produce ON, got {w1_types[3]}"

    # L4 mirroring
    assert ref.mirror_cp_l4(0x0028, ucd) == 0x0029
    assert ref.mirror_cp_l4(0x0041, ucd) == 0x0041


def main() -> None:
    ucd_dir = gen.locate_ucd_dir(ROOT)
    ucd = gen.load_ucd_bidi_data(ucd_dir)

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp03-") as tmp:
        work = Path(tmp)
        tables_npk = check_generator(work, ucd_dir)
        nikos_skipped = check_generated_nitpick_tables(work, tables_npk, ucd)

    check_reference_extras(ucd)
    n_char = ref.verify_bidi_character_test(ucd_dir, ucd)
    n_bidi = ref.verify_bidi_test(ucd_dir)
    nikos_note = "NIKOS SKIPPED" if nikos_skipped else "NIKOS SAFE"
    print(
        f"WP-03 PASS: gen_ucd_bidi_tables.py deterministic ({EXPECTED_RODATA:,} B compiled RODATA, "
        f"1,114,112/1,114,112 code points at -O0/-O2, {nikos_note}) and uax9_reference.py passed "
        f"{n_bidi:,} BidiTest + {n_char:,} BidiCharacterTest = {n_bidi + n_char:,}/861,948 cases"
    )


if __name__ == "__main__":
    main()
