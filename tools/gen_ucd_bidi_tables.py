#!/usr/bin/env python3
"""Generate `src/ucd/tables_u18.npk` from Unicode 18.0.0 UCD files (WP-03, PORT-BIDI-03).

Reads the four pinned Unicode 18.0.0 UCD files (verified against their SHA-256 digests,
with zero network access):
  - extracted/DerivedBidiClass.txt (including all @missing unassigned RTL/AL/ET ranges)
  - BidiBrackets.txt
  - UnicodeData.txt (Bidi_Mirrored column 9 and canonical bracket equivalences)
  - BidiMirroring.txt

Builds a deterministic 3-stage RODATA trie (5-bit leaf, 5-bit stage 2, 11-bit stage 1):
  - STAGE1:      uint8[1088]   (1,088 B)
  - STAGE2:      uint16[1440]  (45 x 32 blocks = 2,880 B)
  - LEAF:        uint8[10976]  (343 x 32 blocks = 10,976 B)
  - MIRROR_KEYS: uint32[438]   (1,752 B)
  - MIRROR_VALS: uint32[438]   (1,752 B)
Total compiled RODATA footprint: 18,448 bytes (< 22 KiB), 0 runtime init, 0 heap allocs.
"""

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import subprocess
import sys

UNICODE_VERSION = "18.0.0"
NUM_CODEPOINTS = 0x110000
BLOCK_SHIFT = 5
BLOCK_SIZE = 1 << BLOCK_SHIFT
MAX_RODATA_BYTES = 22 * 1024

# Must match `enum:BidiClass` in `src/contracts/bidi_types.npk` exactly.
BIDI_CLASSES = (
    "L", "R", "AL", "EN", "ES", "ET", "AN", "CS", "NSM", "BN",
    "B", "S", "WS", "ON",
    "LRE", "LRO", "RLE", "RLO", "PDF",
    "LRI", "RLI", "FSI", "PDI",
)
BIDI_CLASS_ID = {name: idx for idx, name in enumerate(BIDI_CLASSES)}

# Must match `PROP_*` in `src/contracts/bidi_types.npk`.
PROP_CLASS = 31
PROP_OPEN = 32
PROP_CLOSE = 64
PROP_MIRRORED = 128

LONG_TO_SHORT_CLASS = {
    "Left_To_Right": "L",
    "Right_To_Left": "R",
    "Arabic_Letter": "AL",
    "European_Terminator": "ET",
}

PINNED_SHA256 = {
    "extracted/DerivedBidiClass.txt": "d9e23222522551348ea1ccfbb4f62efbf98982afb95840f8959c08ed992c5607",
    "BidiBrackets.txt": "4b3b62e4a14b84ee752808c810c602534921c09a4a1bf78cfbee566d66c125b3",
    "BidiMirroring.txt": "cd54810ebf52f0e61a730c8b9cb25975de6c85f6d788a559b416afd548923fd6",
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
}


@dataclass(frozen=True)
class UcdBidiData:
    """Complete per-codepoint Unicode 18.0.0 bidi properties across 0x0000..0x10FFFF."""

    bidi_class: list[str]
    mirrored: bytearray
    brackets: dict[int, tuple[int, str]]
    mirror_map: dict[int, int]
    canonical_bracket_open: dict[int, int]


@dataclass(frozen=True)
class BidiTrieTables:
    """Compiled 3-stage RODATA trie and sorted mirroring arrays."""

    stage1: list[int]
    stage2: list[int]
    stage2_blocks: int
    leaf: list[int]
    leaf_blocks: int
    mirror_keys: list[int]
    mirror_vals: list[int]

    @property
    def rodata_bytes(self) -> int:
        return len(self.stage1) + len(self.stage2) * 2 + len(self.leaf) + len(self.mirror_keys) * 8


def locate_ucd_dir(repo_root: Path, explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit.resolve()
    out = subprocess.check_output(
        [repo_root / "scripts/fetch_ucd_18_tests.sh", "--check"],
        text=True,
    ).strip()
    return Path(out)


def verify_pinned_files(ucd_dir: Path, verify_hashes: bool = True) -> None:
    for rel, expected in PINNED_SHA256.items():
        path = ucd_dir / rel
        if not path.is_file():
            raise ValueError(f"missing UCD file: {path}")
        if verify_hashes:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != expected:
                raise ValueError(f"{rel}: SHA-256 {digest} != pinned {expected}")


def load_ucd_bidi_data(ucd_dir: Path, verify_hashes: bool = True) -> UcdBidiData:
    """Parse DerivedBidiClass.txt, UnicodeData.txt, BidiBrackets.txt, and BidiMirroring.txt."""
    verify_pinned_files(ucd_dir, verify_hashes=verify_hashes)

    # 1. DerivedBidiClass.txt: apply @missing defaults first, then explicit assignments.
    bidi_class = ["L"] * NUM_CODEPOINTS
    dbc_lines = (ucd_dir / "extracted/DerivedBidiClass.txt").read_text(encoding="utf-8").splitlines()
    missing_count = 0
    for line in dbc_lines:
        m = re.match(r"^#\s*@missing:\s*([0-9A-F]+)\.\.([0-9A-F]+);\s*(\w+)", line)
        if m:
            lo, hi = int(m[1], 16), int(m[2], 16)
            short = LONG_TO_SHORT_CLASS.get(m[3])
            if short is None:
                raise ValueError(f"unknown @missing Bidi_Class: {m[3]}")
            for cp in range(lo, hi + 1):
                bidi_class[cp] = short
            missing_count += 1
    if missing_count == 0:
        raise ValueError("DerivedBidiClass.txt had no @missing headers")

    for line in dbc_lines:
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        rng, cls = (part.strip() for part in body.split(";", 1))
        if cls not in BIDI_CLASS_ID:
            raise ValueError(f"unknown BidiClass in DerivedBidiClass.txt: {cls}")
        if ".." in rng:
            lo_s, hi_s = rng.split("..", 1)
            lo, hi = int(lo_s, 16), int(hi_s, 16)
        else:
            lo = hi = int(rng, 16)
        for cp in range(lo, hi + 1):
            bidi_class[cp] = cls

    # 2. UnicodeData.txt: normative Bidi_Mirrored (column 9 == 'Y') and canonical decompositions (column 5).
    mirrored = bytearray(NUM_CODEPOINTS)
    canon_decomp: dict[int, list[int]] = {}
    range_start: tuple[int, str, int] | None = None
    for line in (ucd_dir / "UnicodeData.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        cols = line.split(";")
        if len(cols) < 15:
            raise ValueError(f"malformed UnicodeData.txt line: {line[:80]}")
        cp = int(cols[0], 16)
        name = cols[1]
        bc_col = cols[4]
        decomp = cols[5].strip()
        is_m = 1 if cols[9] == "Y" else 0
        if name.endswith(", First>"):
            if range_start is not None:
                raise ValueError(f"nested range start at U+{cp:04X}")
            range_start = (cp, bc_col, is_m)
        elif name.endswith(", Last>"):
            if range_start is None:
                raise ValueError(f"unmatched range end at U+{cp:04X}")
            lo, lo_bc, lo_m = range_start
            if lo_bc != bc_col or lo_m != is_m:
                raise ValueError(f"inconsistent range U+{lo:04X}..U+{cp:04X}")
            for c in range(lo, cp + 1):
                if bidi_class[c] != bc_col:
                    raise ValueError(f"U+{c:04X}: UnicodeData {bc_col} != DerivedBidiClass {bidi_class[c]}")
                mirrored[c] = is_m
            range_start = None
        else:
            if bidi_class[cp] != bc_col:
                raise ValueError(f"U+{cp:04X}: UnicodeData {bc_col} != DerivedBidiClass {bidi_class[cp]}")
            mirrored[cp] = is_m
            if decomp and not decomp.startswith("<"):
                canon_decomp[cp] = [int(x, 16) for x in decomp.split()]
    if range_start is not None:
        raise ValueError("unclosed range in UnicodeData.txt")

    # 3. BidiMirroring.txt
    mirror_map: dict[int, int] = {}
    for line in (ucd_dir / "BidiMirroring.txt").read_text(encoding="utf-8").splitlines():
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        k_s, v_s = (part.strip() for part in body.split(";", 1))
        k, v = int(k_s, 16), int(v_s, 16)
        if k in mirror_map:
            raise ValueError(f"duplicate BidiMirroring.txt key U+{k:04X}")
        if not mirrored[k]:
            raise ValueError(f"BidiMirroring.txt key U+{k:04X} lacks Bidi_Mirrored=Y in UnicodeData.txt")
        mirror_map[k] = v

    # 4. BidiBrackets.txt
    brackets: dict[int, tuple[int, str]] = {}
    for line in (ucd_dir / "BidiBrackets.txt").read_text(encoding="utf-8").splitlines():
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        cp_s, bpb_s, bpt_s = (part.strip() for part in body.split(";", 2))
        cp, bpb = int(cp_s, 16), int(bpb_s, 16)
        if bpt_s not in ("o", "c"):
            raise ValueError(f"unexpected Bidi_Paired_Bracket_Type {bpt_s!r} at U+{cp:04X}")
        if bidi_class[cp] != "ON":
            raise ValueError(f"bracket U+{cp:04X} has class {bidi_class[cp]}, expected ON")
        if not mirrored[cp] or mirror_map.get(cp) != bpb:
            raise ValueError(f"bracket U+{cp:04X} pair U+{bpb:04X} does not match BidiMirroring.txt")
        brackets[cp] = (bpb, bpt_s)

    # 5. BD16 canonical opening bracket equivalence (per UAX #9 BD16: single-char canonical decomp).
    canonical_bracket_open: dict[int, int] = {}
    for cp, (bpb, bpt) in brackets.items():
        open_cp = cp if bpt == "o" else bpb
        decomp = canon_decomp.get(open_cp)
        if decomp is not None:
            if len(decomp) != 1:
                raise ValueError(f"unexpected multi-char canonical decomp for bracket U+{open_cp:04X}: {decomp}")
            open_cp = decomp[0]
        canonical_bracket_open[cp] = open_cp

    # Verify the blueprint's single canonical-equivalence assumption (U+2329 <-> U+3008, U+232A <-> U+3009).
    non_trivial = {
        cp: open_cp
        for cp, open_cp in canonical_bracket_open.items()
        if open_cp != (cp if brackets[cp][1] == "o" else brackets[cp][0])
    }
    if non_trivial != {0x2329: 0x3008, 0x232A: 0x3008}:
        raise ValueError(f"unexpected canonical bracket equivalences: {non_trivial}")

    return UcdBidiData(
        bidi_class=bidi_class,
        mirrored=mirrored,
        brackets=brackets,
        mirror_map=mirror_map,
        canonical_bracket_open=canonical_bracket_open,
    )


def pack_props_byte(data: UcdBidiData, cp: int) -> int:
    value = BIDI_CLASS_ID[data.bidi_class[cp]]
    br = data.brackets.get(cp)
    if br is not None:
        value |= PROP_OPEN if br[1] == "o" else PROP_CLOSE
    if data.mirrored[cp]:
        value |= PROP_MIRRORED
    return value


def build_trie_tables(data: UcdBidiData) -> BidiTrieTables:
    """Compress all 1,114,112 packed property bytes into a 3-stage RODATA trie."""
    raw_props = bytearray(pack_props_byte(data, cp) for cp in range(NUM_CODEPOINTS))

    leaf_map: dict[bytes, int] = {}
    leaf_blocks: list[bytes] = []
    stage2_indices: list[int] = []
    for base in range(0, NUM_CODEPOINTS, BLOCK_SIZE):
        chunk = bytes(raw_props[base : base + BLOCK_SIZE])
        idx = leaf_map.get(chunk)
        if idx is None:
            idx = len(leaf_blocks)
            leaf_map[chunk] = idx
            leaf_blocks.append(chunk)
        stage2_indices.append(idx)

    stage2_map: dict[tuple[int, ...], int] = {}
    stage2_blocks: list[tuple[int, ...]] = []
    stage1: list[int] = []
    for base in range(0, len(stage2_indices), BLOCK_SIZE):
        chunk = tuple(stage2_indices[base : base + BLOCK_SIZE])
        idx = stage2_map.get(chunk)
        if idx is None:
            idx = len(stage2_blocks)
            stage2_map[chunk] = idx
            stage2_blocks.append(chunk)
        stage1.append(idx)

    if len(stage2_blocks) > 256:
        raise ValueError(f"STAGE1 overflow: {len(stage2_blocks)} stage-2 blocks do not fit in uint8")
    if len(leaf_blocks) > 65536:
        raise ValueError(f"STAGE2 overflow: {len(leaf_blocks)} leaf blocks do not fit in uint16")

    stage2 = [entry for block in stage2_blocks for entry in block]
    leaf = [byte for block in leaf_blocks for byte in block]
    mirror_pairs = sorted(data.mirror_map.items())
    mirror_keys = [k for k, _ in mirror_pairs]
    mirror_vals = [v for _, v in mirror_pairs]

    tables = BidiTrieTables(
        stage1=stage1,
        stage2=stage2,
        stage2_blocks=len(stage2_blocks),
        leaf=leaf,
        leaf_blocks=len(leaf_blocks),
        mirror_keys=mirror_keys,
        mirror_vals=mirror_vals,
    )
    if tables.rodata_bytes > MAX_RODATA_BYTES:
        raise ValueError(f"RODATA size {tables.rodata_bytes} exceeds budget {MAX_RODATA_BYTES}")

    # Self-check every single one of the 1,114,112 code points through the trie and mirror lookup.
    for cp in range(NUM_CODEPOINTS):
        s1 = tables.stage1[cp >> 10]
        s2 = tables.stage2[(s1 << 5) | ((cp >> 5) & 31)]
        got = tables.leaf[(s2 << 5) | (cp & 31)]
        if got != raw_props[cp]:
            raise ValueError(f"trie mismatch at U+{cp:04X}: got {got}, want {raw_props[cp]}")
    for i in range(1, len(mirror_keys)):
        if mirror_keys[i - 1] >= mirror_keys[i]:
            raise ValueError(f"MIRROR_KEYS not strictly sorted at index {i}")

    return tables


def _format_array(values: list[int], suffix: str, per_line: int) -> str:
    lines = []
    for i in range(0, len(values), per_line):
        row = ", ".join(f"{v}{suffix}" for v in values[i : i + per_line])
        lines.append(f"    {row},")
    # Strip trailing comma on the final element for clean Nitpick array syntax.
    if lines:
        lines[-1] = lines[-1].rstrip(",")
    return "\n".join(lines)


def render_tables_npk(tables: BidiTrieTables) -> str:
    """Render deterministic `src/ucd/tables_u18.npk` source."""
    s1_body = _format_array(tables.stage1, "u8", 16)
    s2_body = _format_array(tables.stage2, "u16", 16)
    leaf_body = _format_array(tables.leaf, "u8", 16)
    mk_body = _format_array(tables.mirror_keys, "u32", 8)
    mv_body = _format_array(tables.mirror_vals, "u32", 8)

    return f"""// Generated by tools/gen_ucd_bidi_tables.py from Unicode {UNICODE_VERSION} UCD. Do not edit by hand.
// Inputs (SHA-256 verified): DerivedBidiClass.txt, BidiBrackets.txt, UnicodeData.txt, BidiMirroring.txt.
// RODATA footprint: {tables.rodata_bytes} bytes ({len(tables.stage1)} + {len(tables.stage2) * 2} + {len(tables.leaf)} + {len(tables.mirror_keys) * 8}).
mod:tables_u18;

pub fixed int64:UCD_STAGE1_LEN    = {len(tables.stage1)}i64;
pub fixed int64:UCD_STAGE2_BLOCKS = {tables.stage2_blocks}i64;
pub fixed int64:UCD_STAGE2_LEN    = {len(tables.stage2)}i64;
pub fixed int64:UCD_LEAF_BLOCKS   = {tables.leaf_blocks}i64;
pub fixed int64:UCD_LEAF_LEN      = {len(tables.leaf)}i64;
pub fixed int64:UCD_MIRROR_LEN    = {len(tables.mirror_keys)}i64;
pub fixed int64:UCD_RODATA_BYTES  = {tables.rodata_bytes}i64;

pub fixed uint8[{len(tables.stage1)}]:STAGE1 = [
{s1_body}
];

pub fixed uint16[{len(tables.stage2)}]:STAGE2 = [
{s2_body}
];

pub fixed uint8[{len(tables.leaf)}]:LEAF = [
{leaf_body}
];

pub fixed uint32[{len(tables.mirror_keys)}]:MIRROR_KEYS = [
{mk_body}
];

pub fixed uint32[{len(tables.mirror_vals)}]:MIRROR_VALS = [
{mv_body}
];
"""


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    default_out = repo_root / "src/ucd/tables_u18.npk"

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ucd-dir", type=Path, help="Directory with Unicode 18.0.0 UCD files (default: fetch_ucd_18_tests.sh --check)")
    parser.add_argument("-o", "--output", type=Path, default=default_out, help="Output Nitpick source file")
    parser.add_argument("--check", action="store_true", help="Verify existing output matches byte-for-byte without writing")
    args = parser.parse_args()

    try:
        ucd_dir = locate_ucd_dir(repo_root, args.ucd_dir)
        data = load_ucd_bidi_data(ucd_dir)
        tables = build_trie_tables(data)
        rendered = render_tables_npk(tables)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"gen_ucd_bidi_tables FAIL: {exc}")

    if args.check:
        if not args.output.is_file():
            sys.exit(f"gen_ucd_bidi_tables FAIL: {args.output} does not exist")
        if args.output.read_text(encoding="utf-8") != rendered:
            sys.exit(f"gen_ucd_bidi_tables FAIL: {args.output} differs from generated output")
        print(
            f"gen_ucd_bidi_tables CHECK OK: {args.output} "
            f"({tables.rodata_bytes:,} B: STAGE1={len(tables.stage1)}, STAGE2={tables.stage2_blocks}x32, "
            f"LEAF={tables.leaf_blocks}x32, MIRROR={len(tables.mirror_keys)})"
        )
        return

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(
        f"Generated {args.output} "
        f"({tables.rodata_bytes:,} B: STAGE1={len(tables.stage1)}, STAGE2={tables.stage2_blocks}x32, "
        f"LEAF={tables.leaf_blocks}x32, MIRROR={len(tables.mirror_keys)})"
    )


if __name__ == "__main__":
    main()
