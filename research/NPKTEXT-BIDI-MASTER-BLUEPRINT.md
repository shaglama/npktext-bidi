Model: Neon
Date: 2026-12-27
Project: `npktext-bidi` — Unicode 18.0.0 UAX #9 Bidirectional Layout, Trojan-Source Defense & Split-Caret Engine in Nitpick
Target Repository: `https://github.com/shaglama/npktext-bidi` (initial commit `389a115e83ab196a8a9ddfa8663b2a62d91ac71f`, `Apache-2.0`)
Companion Repositories: `npktext-shape` (`c7bd6c3`), `npkgui` (`80aed38`), `nitpick-ide` (`nitpickd`)
Mandate: `safety > correctness > performance > all else` (`100% --extra-picky=no-wildx`, zero-libc, guaranteed `O(N)` linear time, `861,948/861,948` Unicode 18.0.0 conformance, Z3/`npkprove` + NIKOS `SAFE`)

# `npktext-bidi` Master Engineering Blueprint & Agent Execution Plan

## 1. Executive Architectural Mandate & Specification Baseline

`npktext-bidi` is Nitpick's native, zero-libc, linear-time implementation of the **Unicode Bidirectional Algorithm (UAX #9, Revision 52 for Unicode 18.0.0, released September 16, 2026)**, integrated with **Trojan Source (`CVE-2021-42574`) / UTS #39 / UAX #9 `HL4` structured-code spoofing detection** and **interactive multi-line GUI cursor/selection geometry** for `npkgui` and `nitpick-ide`.

Existing C and Rust bidi engines highlight why a ground-up, formally verified Nitpick architecture is essential:
- **Algorithmic Complexity & Memory Bugs in C (`FriBidi` 1.0.16 -> 1.0.18, Oct 2026)**: Recent `FriBidi` releases had to patch multiple **quadratic `O(N^2)` DoS traps** (on back-to-back isolate sequences, deeply nested isolates with paired brackets, `FSI` base-direction scans, and `fribidi_reorder_line()`), alongside **out-of-bounds writes** in `fribidi_remove_bidi_marks()`, stack buffer overflows, `aarch64` unsigned-`char` OOB reads, 32-bit run-pool integer overflows, and subtle `X5a..X5c`/`X7` overflow-isolate and `BD16` per-IRS 63-bracket-stack isolation bugs.
- **Maintenance & Byte-Offset Friction in Rust (`unic-bidi` `RUSTSEC-2025-0096`, `unicode-bidi`)**: `unic-bidi` was marked unmaintained in October 2025 (`RUSTSEC-2025-0096`), and naive `X9` formatting-character deletion corrupts byte/scalar indices back into the caller's UTF-8 buffer—breaking IDE syntax highlighting, cursor hit-testing, and HarfBuzz cluster mapping.
- **Double-Reversal Shaping Bugs**: Passing visually pre-reversed RTL codepoints to an OpenType shaper breaks Arabic contextual joining, reverses combining mark attachment, and causes HarfBuzz/`npktext-shape` to reverse the glyphs a *second* time back into LTR!

`npktext-bidi` solves all of these by construction:
1. **Guaranteed `O(N)` Time & Bounded Stack Constants (`0` Recursion, `0` Quadratic Scans)**: Pre-links matching isolate pairs (`LRI`/`RLI`/`FSI` <-> `PDI`) in one `O(N)` forward pass with a paragraph-sized index stack (`BD9` matching has no depth limit, unlike the `127`-slot `DirStatusEntry` stack of `X1..X8`) so `P2`/`FSI` first-strong scans never re-walk nested isolates; bounds `BD16`/`N0` bracket pairing strictly to UAX #9's **`63`-entry stack per Isolating Run Sequence** with `O(1)` canonical bracket lookup.
2. **Zero-Deletion Retaining-Index Architecture**: Rule `X9` (`RLE`, `LRE`, `RLO`, `LRO`, `PDF`, `BN`) marks slots `LEVEL_REMOVED = -1i8` in-place rather than compacting or copying the caller's UTF-8 string. Every character retains its exact `(utf8_byte_offset, utf8_byte_len, scalar_index)` throughout `P1..L4`.
3. **Static `< 22 KiB` 3-Stage Unicode 18.0.0 RODATA Trie + `uint64` SWAR / `simd<uint8, 16>` Pure-LTR Fast Path**: Pure ASCII / pure-LTR Latin paragraphs bypass `X1..N2` in nanoseconds with zero scratch traffic, emitting a single level-`0` `BidiRun`.
4. **First-Class `HL4` Structured-Code & Trojan-Source (`CVE-2021-42574`) Guard**: Emits zero-cost security bitflags and span diagnostics during `X1..X8` whenever bidi overrides/isolates/marks appear unclosed across line, string-literal, comment, or identifier boundaries—serving both `npkgui` text widgets and `nitpick-ide` / `npkc` source auditing.
5. **Exact HarfBuzz-Compatible `npktext-shape` & `npkgui` Line-Wrap Handoff**: Separates once-per-paragraph analysis (`P1..I2`) from per-wrapped-line reordering (`L1..L2`), handing **monodirectional runs in logical character order** (`Direction.Ltr` or `Direction.Rtl`) to `npktext-shape` while ordering the runs themselves visually across the wrapped line.

---

## 2. Mandatory Nitpick Language, Build & Verification Rules for Agents

Agents working in `shaglama/npktext-bidi` MUST enforce these `npkc` (`--extra-picky=no-wildx`) rules:
1. **Declarations**: `mod:<name>;` header; `=` and trailing `;` on every `struct`, `enum`, `trait`, and `impl`; **semicolon `;` after every `enum` variant**; `#[derive(Copy)]` on every `enum` embedded in a `#[derive(Copy)]` struct (`D-327` / `NITPICK-TYPE-087`).
2. **Functions & Error Propagation**: Use `NIL(...)` + `pass NIL;` (never `void`); never declare explicit `Result<T>` return types; unwrap `never fails` calls with `raw fn(...)` and propagate fallible calls with `relay fn(...)`.
3. **Control Flow & Safety**: Single-variable-per-line declarations; zero implicit integer casts (`=>` widen, `=>!` explicit narrow); `is (c) : a : b` ternaries; qualified `(Enum.Variant)` arms and **`(*) { ... }`** wildcard in `pick` (never `_`); explicit `decreases <expr>` on every `while` loop; **zero recursion**; exhaustive 14-arm `func:failsafe` (`D-179` / `NITPICK-REACH-002`); `exit` only in `main` and `failsafe`; avoid reserved keyword `limit` (use `max_ticks` or `cap`).
4. **NIKOS Gate**: Always run `opt` (`sroa`, `instcombine`, `early-cse`, `simplifycfg`, `lower-switch`, `dce`) -> `ikos-pp -opt=basic` -> `ikos-analyzer -d=var-pack-dbm-congruence -a=boa -a=dbz -a=nullity -a=prover`, requiring **`0` definite unsafe checks, `0` warnings, and `SAFE`**.

---

## 3. Repository Architecture & Frozen 9-Port Interface Contract (`PORT-BIDI-01..09`)

### 3.1 Repository Directory Tree (`shaglama/npktext-bidi`)

```text
npktext-bidi/
├── LICENSE                              # Existing Apache-2.0 (commit 389a115)
├── README.md                            # Architecture, UAX #9 rev 52 rules & integration guide
├── nitpick.toml                         # Pinned LLVM 20.1.8, Z3 4.16.0 / npkprove
├── tools/
│   └── gen_ucd_bidi_tables.py           # Offline deterministic generator: Unicode 18.0.0 UCD -> src/ucd/tables_u18.npk
├── scripts/
│   ├── build.sh                         # Out-of-tree --extra-picky=no-wildx static builder
│   ├── verify_seed.sh                   # Phase-0 seed + -O0/-O2 parity + NIKOS SAFE gate
│   └── fetch_ucd_18_tests.sh            # Checksum-verified fetcher for Unicode 18.0.0 BidiTest.txt & BidiCharacterTest.txt
├── src/
│   ├── contracts/
│   │   ├── handles.npk                  # PORT-BIDI-01: ParaId, LineId, IrsId, RunId (int64, 0 = NO_*)
│   │   ├── bidi_types.npk               # PORT-BIDI-01: 23 BidiClass variants, ParagraphDir, BidiLevel, BidiRun, CaretAffinity, SpoofFlags
│   │   └── errors.npk                   # PORT-BIDI-01: BidiStatus, BidiLimits, TickBudget
│   ├── session/
│   │   ├── bidi_session.npk             # Single reusable BidiSession arena (zero per-frame heap churn in npkgui)
│   │   └── utf8_fastpath.npk            # PORT-BIDI-02: RFC 3629 UTF-8 decoder (WHATWG replacement U+FFFD mode + strict mode) & SWAR/SIMD pure-LTR scanner
│   ├── ucd/
│   │   ├── tables_u18.npk               # PORT-BIDI-03: Generated <22 KiB 3-stage RODATA trie (DerivedBidiClass, BidiBrackets, BidiMirroring, Canonical equiv)
│   │   └── ucd_lookup.npk               # PORT-BIDI-03: O(1) bounds-proved lookup functions (`lookup_bidi_props`, `lookup_mirror_cp`)
│   ├── core/
│   │   ├── paragraph_p1_p3.npk          # PORT-BIDI-04: P1 paragraph splitter, O(N) isolate-link prepass, P2/P3 & FSI base level resolver
│   │   ├── explicit_x1_x8.npk           # PORT-BIDI-04: 127-slot DirStatusStack, X1..X8 overflow_isolate / overflow_embedding / valid_isolate state machine
│   │   ├── isolating_runs_x9_x10.npk    # PORT-BIDI-05: Zero-deletion X9 marking, level-run extraction, BD13 Isolating Run Sequence (IRS) chain + sos/eos
│   │   ├── weak_w1_w7.npk               # PORT-BIDI-05: Per-IRS linear-chain W1..W7 weak-type resolver (including isolate-adjacent NSM -> ON!)
│   │   ├── brackets_n0_n2.npk           # PORT-BIDI-06: BD16 63-slot per-IRS Paired Bracket Algorithm (canonical equiv) + N0/N1/N2 neutral resolver
│   │   └── implicit_i1_i2.npk           # PORT-BIDI-06: I1/I2 final implicit level resolution (levels 0..126)
│   ├── layout/
│   │   ├── reorder_l1_l4.npk            # PORT-BIDI-07: Per-wrapped-line L1 whitespace/isolate reset, L2 run reversal, L4 mirror flags & logical<->visual maps
│   │   └── caret_selection.npk          # PORT-BIDI-08: Split/dual caret geometry, visual arrow-key cursor stepping, non-contiguous visual selection rects
│   ├── security/
│   │   └── trojan_hl4.npk               # PORT-BIDI-09: CVE-2021-42574 Trojan Source detector, UTS #39 mixed-direction identifier guard & UAX #9 HL4 code-token isolator
│   ├── api/
│   │   └── npktext_bidi_api.npk         # Clean top-level API for npktext-shape, npkgui & nitpick-ide
│   ├── seed/
│   │   └── npktext_bidi_seed.npk           # Phase-0 executable contract & NIKOS proof harness
│   └── bin/
│       └── bidi_conformance_runner.npk  # Native Nitpick runner for 770,241 BidiTest + 91,707 BidiCharacterTest cases!
└── tests/
    ├── check_npktext_bidi_plan.py       # Contract, port, and zero-collision track checker
    ├── verify_ucd_conformance.py        # Orchestrates 861,948 official Unicode 18.0.0 test invocations + FriBidi 1.0.18 differential check
    └── trojan_source_suite.py           # CVE-2021-42574 adversarial test suite
```

### 3.2 Frozen 9-Port Contract Table (`PORT-BIDI-01..09`)

| Port ID | Subsystem Boundary | Owner WP | Contract Surface (`src/` Path) | Downstream Consumers |
| :--- | :--- | :--- | :--- | :--- |
| `PORT-BIDI-01` | Core `int64` Handles, 23 `BidiClass` Variants, `ParagraphDir`, `BidiRun`, `BidiSession` | `WP-01` | `src/contracts/{handles,bidi_types,errors}.npk`, `src/session/bidi_session.npk` | All tracks, `npktext-shape`, `npkgui` |
| `PORT-BIDI-02` | UTF-8 Decoder (Strict & U+FFFD Replacement) + `uint64` SWAR / `simd<uint8,16>` Pure-LTR Fast Path | `WP-02` | `src/session/utf8_fastpath.npk` | Paragraph analyzer, `npkgui` |
| `PORT-BIDI-03` | Unicode 18.0.0 `<22 KiB` 3-Stage Static RODATA Trie (`BidiClass`, `BidiBrackets`, `BidiMirroring`) | `WP-04` | `src/ucd/{tables_u18,ucd_lookup}.npk` | All UAX #9 rule passes |
| `PORT-BIDI-04` | `O(N)` Isolate Pre-Linker, `P1..P3` Paragraph/FSI Base Level & `X1..X8` 127-Slot Explicit Stack | `WP-06` | `src/core/{paragraph_p1_p3,explicit_x1_x8}.npk` | `X9..X10` IRS builder, `HL4` guard |
| `PORT-BIDI-05` | Zero-Deletion `X9`, `X10` (`BD13` Isolating Run Sequences + `sos`/`eos`), and `W1..W7` Weak Resolver | `WP-08` | `src/core/{isolating_runs_x9_x10,weak_w1_w7}.npk` | `N0..N2` bracket/neutral resolver |
| `PORT-BIDI-06` | `BD16` 63-Slot Per-IRS Paired Bracket Algorithm (`N0`), `N1..N2` Neutrals, and `I1..I2` Implicit Levels | `WP-10` | `src/core/{brackets_n0_n2,implicit_i1_i2}.npk` | Line reorderer (`PORT-BIDI-07`) |
| `PORT-BIDI-07` | Per-Wrapped-Line `L1` Reset, `L2` Visual Run Reordering, `L4` Mirror Metadata & `npktext-shape` Handoff | `WP-12` | `src/layout/reorder_l1_l4.npk` | `npktext-shape`, `npkgui` line layout |
| `PORT-BIDI-08` | Split/Dual Caret Geometry, Visual Left/Right Cursor Stepping & Non-Contiguous Selection Rects | `WP-14` | `src/layout/caret_selection.npk` | `npkgui` text input / editor widgets |
| `PORT-BIDI-09` | Trojan Source (`CVE-2021-42574`) Spoof Diagnostics & UAX #9 `HL4` Structured-Code Token Isolator | `WP-16` | `src/security/trojan_hl4.npk` | `nitpick-ide` (`nitpickd`), `npkgui` code views |

---

## 4. Exact UAX #9 (Revision 52, Unicode 18.0.0) Algorithmic Specification

Agents MUST implement every rule below verbatim—zero shortcuts or approximate heuristics:

### 4.1 Unicode 18.0.0 Static RODATA Trie (`PORT-BIDI-03`, `WP-03..04`)
- **Inputs**: Official Unicode 18.0.0 (released `2026-09-16`) files: `DerivedBidiClass.txt` (including all `@missing` unassigned RTL block defaults in `U+0590..U+08FF`, `U+FB1D..U+FDFF`, `U+FE70..U+FEFF`, `U+10800..U+10FFF`, `U+1E800..U+1EFFF`, plus `U+20A0..U+20CF`, whose unassigned code points default to `ET`!), `BidiBrackets.txt`, `UnicodeData.txt` (`Bidi_Mirrored` column 9 == `'Y'` and canonical decomposition equivalence for `BD16` such as `U+2329 <-> U+3008` and `U+232A <-> U+3009`), and `BidiMirroring.txt`.
- **Encoding**:
  - Valid codepoints `cp <= 0x10FFFF` index a 3-stage static table (`STAGE1[cp >> 10]` -> `STAGE2[((s1 => int64) << 5) | ((cp >> 5) & 31)]` -> `LEAF[((s2 => int64) << 5) | (cp & 31)]`) where every shift/mask index bound is statically Dischargeable by Z3/`npkprove` and NIKOS without branches.
  - `STAGE1` is `uint8[1088]`, `STAGE2` is `uint16` (45 unique 32-entry blocks for Unicode 18.0.0) and `LEAF` is `uint8` (343 unique 32-entry blocks): 14,944 bytes.
  - Each 8-bit leaf packs:
    - Bits `0..4` (`5` bits): `BidiClass` (`0..22`).
    - Bits `5..6` (`2` bits): `BracketType` (`0 = None`, `1 = Open`, `2 = Close`).
    - Bit `7` (`1` bit): `is_bidi_mirrored` (normative `UnicodeData.txt` `Bidi_Mirrored=Y`, which is a strict superset of `BidiMirroring.txt`!).
  - The 438 `BidiMirroring.txt` pairs are two sorted `uint32[438]` arrays, `MIRROR_KEYS[]` / `MIRROR_VALS[]` (3,504 bytes; some keys lie outside the BMP), searched in at most 9 probes and only when bit `7` is set. No second table is needed for `BidiBrackets.txt`: all 130 brackets appear in `BidiMirroring.txt` and each one's paired bracket is its mirror glyph. For `BD16`, the canonical opening code point is the character itself (`Open`) or its mirror (`Close`), with `U+2329` mapped to `U+3008`, the only canonical equivalence among them.
  - Total compiled RODATA footprint: **`~18 KiB`** (18,448 bytes), `0` runtime initialization, `0` heap allocations.

### 4.2 Fast Pure-LTR Bypass & `O(N)` Isolate Pre-Linking (`WP-02`, `WP-05`)
1. **Pure-LTR Fast Path (`utf8_fastpath.npk`)**:
   - While scanning UTF-8 into `CharSlot`s (or pre-scanning raw bytes in 8-byte `uint64` chunks `((chunk & 0x8080808080808080u64) == 0u64)`), track `has_rtl_or_bidi_ctl: bool` and paragraph breaks (`0x0A`, `0x0D`, `0x1C..0x1E`, `U+0085`, `U+2029`).
   - If `ParagraphDir` is `AutoLtr` or `FixedLtr` and **no character** in the paragraph has `BidiClass in {R, AL, AN, RLE, LRE, RLO, LRO, PDF, RLI, LRI, FSI, PDI}` (remember: `EN`, `ES`, `ET`, `CS`, `NSM`, `BN`, `WS`, `ON`, `S` at base level `0` *never* produce odd levels under `W1..I2`!), skip `X1..I2` completely: set `para_level = 0`, assign all non-`X9` slots `level = 0` (`X9` `BN` slots marked `LEVEL_REMOVED` for `BidiCharacterTest` parity), and emit `1` LTR `BidiRun`.
2. **`O(N)` Isolate Matching Pre-Pass (`paragraph_p1_p3.npk`)**:
   - Why `FriBidi` < 1.0.17 went `O(N^2)`: Rule `P2` and Rule `X5c` (`FSI`) require finding the first strong character (`L`, `R`, `AL`) while skipping over nested `LRI`/`RLI`/`FSI .. PDI` ranges. Without pre-linked isolate pairs, nested `FSI`s re-scan the entire tail of the paragraph `O(N)` times (`O(N^2)` total!).
   - **Mandatory Linear Solution**: Run a single forward pass with an explicit integer stack (`isolate_open_stack: int32[]`) linking every isolate initiator `i` (`LRI`, `RLI`, `FSI`) to its matching `PDI` index `match_pdi[i]` (or `para_len` if unmatched). Then evaluate `FSI` strong directions **right-to-left** (or memoized) so jumping across a nested isolate `j` takes **`O(1)`** via `cursor = match_pdi[j] + 1`! Total time for `100,000` nested/chained `FSI`s is strictly `O(N)`.

### 4.3 Explicit Levels `X1..X8` & Exact Stack Overflow Counters (`WP-06`)
- Fixed stack `status_stack: DirStatusEntry[127]` (`stack` itself is a reserved keyword) (`UAX9_MAX_DEPTH = 125`; indices `0..126`), `top = 0` initialized to `{ level: para_level, override_mode: Neutral, is_isolate: false }`.
- Counters: `overflow_isolate_count = 0`, `overflow_embedding_count = 0`, `valid_isolate_count = 0`.
- **`X2..X5` (`RLE`, `LRE`, `RLO`, `LRO`)**: Compute `new_lvl` (`next_odd_level` for `RLE`/`RLO`, `next_even_level` for `LRE`/`LRO`). If `new_lvl <= 125 && overflow_isolate_count == 0 && overflow_embedding_count == 0`, push `{ new_lvl, mode, is_isolate: false }`; else if `overflow_isolate_count == 0`, increment `overflow_embedding_count`. All four receive `LEVEL_REMOVED` at `X9`.
- **`X5a..X5c` (`RLI`, `LRI`, `FSI`)**: First assign the initiator itself the **current** `status_stack[top].level` (applying `status_stack[top].override_mode` if non-neutral!). For `FSI`, determine effective `RLI` (`1`) vs `LRI` (`0`) using the `O(1)`-jump pre-linked `P2`/`P3` scan up to `match_pdi[i]`. Compute `new_lvl`. If `new_lvl <= 125 && overflow_isolate_count == 0 && overflow_embedding_count == 0`, increment `valid_isolate_count` and push `{ new_lvl, Neutral, is_isolate: true }`; **else increment `overflow_isolate_count`** (crucial: an overflowed isolate does NOT increment `valid_isolate_count`!).
- **`X6` (every type except `B`, `BN`, `RLE`, `LRE`, `RLO`, `LRO`, `PDF`, `RLI`, `LRI`, `FSI`, `PDI`)**: Set the character's level to `status_stack[top].level`; if `status_stack[top].override_mode` is non-neutral, reset its class to `L` or `R` accordingly.
- **`X6a` (`PDI`)**:
  1. If `overflow_isolate_count > 0`: decrement `overflow_isolate_count`.
  2. Else if `valid_isolate_count > 0`: set `overflow_embedding_count = 0`; while `!status_stack[top].is_isolate`, decrement `top`; decrement `top` (popping the isolate entry itself!); decrement `valid_isolate_count`.
  3. Set the `PDI` character's level to the **new** `status_stack[top].level` and apply `status_stack[top].override_mode` if non-neutral!
- **`X7` (`PDF`)**: If `overflow_isolate_count > 0`, do nothing! Else if `overflow_embedding_count > 0`, decrement `overflow_embedding_count`. Else if `!status_stack[top].is_isolate && top >= 1`, decrement `top`.
- **`X8`**: At paragraph separator `B`, reset stack/counters and assign `B` `para_level`.

### 4.4 Zero-Deletion `X9..X10` Isolating Run Sequences & `W1..W7` (`WP-07..08`)
- **`X9`**: Mark `RLE`, `LRE`, `RLO`, `LRO`, `PDF`, `BN` as `is_x9_removed = true` (leaving them at their original slice positions; all subsequent rules `X10..N2` iterate only over non-`X9`-removed indices!).
- **`X10` (`BD13` Isolating Run Sequences)**:
  - Partition non-`X9` characters into maximal contiguous same-level **level runs**.
  - Chain level run `A` to level run `B` iff `A` ends with an isolate initiator (`LRI`/`RLI`/`FSI`) whose matching `PDI` (`match_pdi`) is the first character of `B`! Every level run not starting with a matched `PDI` begins a distinct **Isolating Run Sequence (`IRS`)**.
  - Represent each `IRS` virtually as a flat slice of original character indices `irs_chars: int32[]` inside `BidiSession`—so `W1..W7` and `N0..N2` run as simple, contiguous `0 .. irs_len - 1` loops with `0` pointer chasing!
  - Compute `sos` and `eos` (`BidiClass.L` for even, `BidiClass.R` for odd) from `max(irs_level, prev_visible_char_level_or_para_level)` and `max(irs_level, next_visible_char_level_or_para_level)` (noting that if an `IRS` ends at an unmatched isolate initiator, the "following" level for `eos` is `para_level` per `X10`!).
- **`W1..W7` Exact Corner Cases**:
  - `W1`: `NSM` takes the class of the preceding character in the `IRS` (`sos` if at index `0`), **EXCEPT** if that preceding character is `LRI`, `RLI`, `FSI`, or `PDI`, in which case `NSM` becomes **`ON`**!
  - Execute `W2` (`EN -> AN` after `AL`), `W3` (`AL -> R`), `W4` (a single `ES` between two `EN` -> `EN`; a single `CS` between two numbers of the **same** type -> that type), `W5` (maximal `ET` spans adjacent before *or* after `EN` -> `EN` in one forward+backward linear sweep), `W6` (remaining `ES`/`ET`/`CS` -> `ON`), and `W7` (`EN -> L` when last strong in `{L, R, sos}` was `L`).

### 4.5 `BD16` / `N0` 63-Entry Paired Bracket Algorithm, `N1..N2` & `I1..I2` (`WP-09..10`)
- **`BD16` Exact 63-Slot Stack Rule (Per-IRS!)**:
  - Allocate `bracket_stack: BracketOpenSlot[63]` (`UAX9_MAX_BRACKET_DEPTH = 63`). Reset `btop = 0` at the start of **each** Isolating Run Sequence (`FriBidi` 1.0.18 bugfix: an overflow in IRS #1 MUST NOT disable bracket pairing in IRS #2!).
  - When scanning `k in 0..irs_len`:
    - If `irs_chars[k]` currently has class `ON` and `BracketType == Open`:
      - **If `btop == 63`: stop `BD16` for the remainder of this `IRS` and return an empty pair list**. Pairs already recorded for this `IRS` are discarded too, so `N0` changes nothing in it and its brackets go to `N1`/`N2` as ordinary neutrals.
      - Else push `{ irs_pos: k, canonical_open_cp }`.
    - If `irs_chars[k]` has class `ON` and `BracketType == Close`: walk `s` downward from `btop - 1` to `0`; if `bracket_stack[s].canonical_open_cp == char_canonical_open_cp`, record pair `(bracket_stack[s].irs_pos, k)` and set `btop = s` (popping it and any unclosed inner openers!), then break.
  - Sort recorded `(open_pos, close_pos)` pairs ascending by `open_pos` (insertion sort or merge sort over `<=irs_len/2` pairs).
  - **`N0` Resolution**: Treating `R`, `EN`, and `AN` as strong `R` (and `L` as strong `L`), let `e` be the `IRS` embedding direction (`L` if even, `R` if odd) and `o` the opposite direction:
    1. Scan `(open_pos + 1) .. close_pos`: if any char has strong dir `e`, resolve both brackets to `e`.
    2. Else if any char inside has strong dir `o`: scan backward from `open_pos - 1` down to `0` (falling back to `sos`) for the nearest preceding strong dir (`L`, `R`, `EN`->`R`, `AN`->`R`). If that preceding context is `o`, resolve both brackets to `o`; else resolve both to `e`.
    3. Else (zero strong chars inside): leave both brackets `ON`.
    4. **Crucial `N0` NSM Rule**: Whenever a bracket at `pos` resolves to `L` or `R`, any contiguous sequence of characters immediately following `pos` in the `IRS` whose **original** `BidiClass` (before `W1`!) was `NSM` MUST also be updated to that bracket's resolved `L` or `R`!
- **`N1` & `N2`**: Again treating `EN` and `AN` as `R` for neutral context, maximal contiguous runs of `NI` (`B`, `S`, `WS`, `ON`, `FSI`, `LRI`, `RLI`, `PDI`) bounded on both sides (including `sos`/`eos`) by the same strong direction resolve to that direction (`N1`); all remaining `NI` resolve to `e` (`N2`).
- **`I1` & `I2`**: Even level `e`: `R -> e + 1`, `AN|EN -> e + 2`. Odd level `e`: `L|AN|EN -> e + 1`. (Max resolved level = `126`).

### 4.6 Multi-Line Wrapping (`L1..L4`), `npktext-shape` Handoff & Split-Caret Geometry (`PORT-BIDI-07..08`)

1. **Two-Phase Paragraph vs. Wrapped-Line Contract (`reorder_l1_l4.npk`)**:
   - **`analyze_paragraph(session, utf8_bytes, para_dir)`** executes `P1..I2` **once** per paragraph, returning an immutable `ParaId` storing `original_classes[]` and `resolved_levels[]`.
   - Whenever `npkgui` wraps the paragraph at logical byte boundaries `[line_byte_lo, line_byte_hi)`, **`reorder_line(session, para_id, line_byte_lo, line_byte_hi)`** copies only that line's `resolved_levels` slice and applies:
     - **`L1`**: Using **original** `BidiClass`es (ignoring `X9`-removed `BN`/embeddings seated between whitespace!), reset to `para_level`: (a) any `S` or `B` in the line, (b) any contiguous run of `WS`, `FSI`, `LRI`, `RLI`, `PDI` (and intervening `X9` chars) immediately preceding `S` or `B`, and (c) any contiguous run of `WS`, `FSI`, `LRI`, `RLI`, `PDI` (and intervening `X9` chars) at the **end of the wrapped line** (`line_byte_hi`).
     - **`L2` Run-Level & Character-Level Reversal**: Coalesce contiguous visible characters of equal post-`L1` level into logical `BidiRun`s, then reverse contiguous run spans from `max_level` down to `min_odd_level` (producing `visual_runs: BidiRun[]` in left-to-right screen order, plus `logical_to_visual[]` and `visual_to_logical[]` index maps for `BidiTest` / `BidiCharacterTest`).
2. **Zero-Double-Reversal Contract with `npktext-shape`**:
   - Each `BidiRun` in `visual_runs[]` carries `{ int64:byte_start; int64:byte_end; int32:cp_start; int32:cp_end; uint8:level; RunDir:dir; }`.
   - **IRONCLAD RULE**: `[byte_start, byte_end)` is a forward slice into the caller's original logical UTF-8 buffer! `npkgui` iterates `visual_runs` from `0` to `visual_runs.len - 1` (left-to-right on screen), passing each `run`'s **unreversed logical UTF-8 slice** and `run.dir` (`Ltr` if `(run.level & 1) == 0`, `Rtl` if `(run.level & 1) == 1`) to `npktext-shape`. `npktext-shape` shapes the run in logical order, applies `L4` (the `lookup_mirror_cp` code point when the font maps it, otherwise the OpenType `rtlm` feature on that character) and `ltra`/`rtla`, and reverses the output glyph array internally for `Rtl` runs!
3. **Split/Dual Caret & Non-Contiguous Visual Selection (`caret_selection.npk`)**:
   - Logical cursor `(byte_offset, CaretAffinity.Upstream | Downstream)`: At a bidi level transition (`run_a.level != run_b.level`), `compute_caret_geometry(...)` returns `CaretVisual { int32:primary_x_cluster; RunDir:primary_flag_dir; bool:is_split; int32:secondary_x_cluster; RunDir:secondary_flag_dir; }`.
   - Visual `Left` / `Right` arrow keys step along the visual cluster order derived from `visual_runs` + `npktext-shape` clusters, whereas `Backspace` / `Delete` operate strictly on logical `(byte_offset)` boundaries!
   - `compute_selection_spans(line_id, sel_byte_lo, sel_byte_hi)` intersects `[sel_byte_lo, sel_byte_hi)` with each `visual_run` in `visual_runs[]`, emitting `1..K` disjoint visual `[run_idx, logical_sub_lo, logical_sub_hi]` spans ready for `npkgui` highlight rect rendering.

### 4.7 Trojan Source (`CVE-2021-42574`) & UAX #9 `HL4` Code Mode (`PORT-BIDI-09`, `WP-15..16`)
- **`audit_trojan_source(session, utf8_bytes, SyntaxSpan[]:tokens)`**:
  - Flags `SPOOF_UNCLOSED_OVERRIDE` (`LRE`/`RLE`/`LRO`/`RLO` without matching `PDF` inside the same string literal, comment, or physical line), `SPOOF_UNCLOSED_ISOLATE` (`LRI`/`RLI`/`FSI` without matching `PDI` inside the same token/line), `SPOOF_STRAY_POP` (unmatched `PDF`/`PDI`), `SPOOF_EXPLICIT_OVERRIDE` (any `LRO`/`RLO` in source code, which forces deceptive visual ordering), and `SPOOF_MIXED_DIR_IDENTIFIER` (`L` and `R`/`AL` mixed in a single `SyntaxKind.Identifier` span per UTS #39 / UAX #31). Homoglyph identifiers (`CVE-2021-42694`) are out of scope: detecting them needs the UTS #39 confusables data, which this library does not carry.
- **UAX #9 `HL4` Structured-Code Layout**: Given lexer token boundaries (`Comment`, `StringLiteral`, `Identifier`, `Punctuation`) from `nitpick-ide` (`nitpickd`), evaluates bidi isolation **per syntactic token** (wrapping each non-ASCII string/comment/identifier in an implicit isolate boundary) so an RTL string literal or comment in `.npk` code can **never** visually reorder surrounding operators, braces, or statements!

---

## 5. Master Granular Execution Plan (`18` WPs, `9` Ports, `18` Acceptance Gates)

### 5.1 Execution Topologies: 4-Way Parallel Swarm OR Single-Writer Linear Duet

- **Stage 0 (`WP-00..WP-02`, Sequential)**: Build/NIKOS scripts, frozen `PORT-BIDI-01..02` contracts, `BidiSession` arena, UTF-8 + SWAR pure-LTR fast path, and NIKOS-verified Phase-0 seed.
- **Stages 1–2 (`WP-03..WP-16`, 4 Zero-Collision Parallel Worker Tracks `A..D`)**:
  - **Track A (`tools/*`, `src/ucd/*`)**: `WP-03..WP-04` (`PORT-BIDI-03` Unicode 18.0.0 table generator & `<22 KiB` static RODATA trie).
  - **Track B (`src/core/*`)**: `WP-05..WP-10` (`PORT-BIDI-04..06` full UAX #9 `P1..I2` engine).
  - **Track C (`src/layout/*`)**: `WP-11..WP-14` (`PORT-BIDI-07..08` `L1..L4` wrapped-line reorderer, `npktext-shape` handoff, split caret & visual selection).
  - **Track D (`src/security/*`)**: `WP-15..WP-16` (`PORT-BIDI-09` Trojan Source `CVE-2021-42574` auditor & `HL4` code isolator).
- **Stage 3 (`WP-17`, Convergence)**: Public facade `npktext_bidi_api.npk`, native `bidi_conformance_runner.npk` executing all **861,948** Unicode 18.0.0 official conformance tests + `FriBidi` 1.0.18 differential & `O(N)` scaling verification + NIKOS `SAFE` signoff.

### 5.2 Master Work-Package Table (`WP-00..WP-17`)

| WP ID | Stage / Track | Model Tier | Owned Paths (Zero Collision) | Ports (`Consumes -> Provides`) | Granular Deliverable & Verification Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WP-00` | `Stage 0` | `TIER-S` | `nitpick.toml`, `scripts/build.sh`, `scripts/verify_seed.sh`, `scripts/fetch_ucd_18_tests.sh`, `tests/check_npktext_bidi_plan.py` | `NONE -> NONE` | Out-of-tree `npkc --extra-picky=no-wildx` builder, NIKOS gate, SHA-256-pinned Unicode 18.0.0 UCD fetcher, and plan checker (`AT-BIDI-01`, `AT-BIDI-02`). |
| `WP-01` | `Stage 0` | `TIER-M` | `src/contracts/handles.npk`, `src/contracts/bidi_types.npk`, `src/contracts/errors.npk`, `src/session/bidi_session.npk`, `src/seed/npktext_bidi_seed.npk` | `NONE -> PORT-BIDI-01` | 23 `BidiClass` enums, `ParagraphDir`, `BidiRun`, `CaretVisual`, `SpoofFlags`, reusable `BidiSession` arena, and NIKOS-verified Phase-0 seed (`AT-BIDI-01..03`). |
| `WP-02` | `Stage 0` | `TIER-M` | `src/session/utf8_fastpath.npk` | `PORT-BIDI-01 -> PORT-BIDI-02` | RFC 3629 UTF-8 decoder (strict & WHATWG U+FFFD replacement) + `uint64` SWAR / `simd<uint8,16>` pure-LTR fast-path detector (`AT-BIDI-04`). |
| `WP-03` | `Stage 1 / Track A` | `TIER-M` | `tools/gen_ucd_bidi_tables.py` | `NONE -> NONE` | Deterministic Python 3 compiler generating compact 3-stage RODATA trie from Unicode 18.0.0 `DerivedBidiClass.txt`, `BidiBrackets.txt`, `UnicodeData.txt`, `BidiMirroring.txt` (`AT-BIDI-05`). |
| `WP-04` | `Stage 1 / Track A` | `TIER-M` | `src/ucd/tables_u18.npk`, `src/ucd/ucd_lookup.npk` | `PORT-BIDI-01 -> PORT-BIDI-03` | `< 22 KiB` `fixed` static RODATA tables + `O(1)` bounds-proved `lookup_bidi_props(cp)` & `lookup_mirror_cp(cp)` (`AT-BIDI-05`). |
| `WP-05` | `Stage 1 / Track B` | `TIER-H` | `src/core/paragraph_p1_p3.npk` | `PORT-BIDI-01..03 -> NONE` | `P1` paragraph splitter, `O(N)` right-to-left memoized isolate pre-linker (`match_pdi[]`), `P2`/`P3` & `FSI` base level resolver (`AT-BIDI-06`). |
| `WP-06` | `Stage 1 / Track B` | `TIER-H` | `src/core/explicit_x1_x8.npk` | `PORT-BIDI-01..03 -> PORT-BIDI-04` | 127-slot `DirStatusStack` + exact `X1..X8` `overflow_isolate` / `overflow_embedding` / `valid_isolate` state machine (`AT-BIDI-07`). |
| `WP-07` | `Stage 1 / Track B` | `TIER-H` | `src/core/isolating_runs_x9_x10.npk` | `PORT-BIDI-01, PORT-BIDI-04 -> NONE` | Zero-deletion `X9` flagger, level-run extractor, `BD13` Isolating Run Sequence (`IRS`) virtual index builder & `sos`/`eos` computer (`AT-BIDI-08`). |
| `WP-08` | `Stage 1 / Track B` | `TIER-H` | `src/core/weak_w1_w7.npk` | `PORT-BIDI-01, PORT-BIDI-04 -> PORT-BIDI-05` | Per-IRS `O(N)` `W1..W7` weak-type resolver (including `LRI`/`RLI`/`FSI`/`PDI`-preceded `NSM -> ON` & bidirectional `W5` `ET` sweeps) (`AT-BIDI-09`). |
| `WP-09` | `Stage 2 / Track B` | `TIER-H` | `src/core/brackets_n0_n2.npk` | `PORT-BIDI-01, PORT-BIDI-03, PORT-BIDI-05 -> NONE` | `BD16` 63-slot per-IRS Paired Bracket Algorithm (canonical equiv + empty pair list on stack-full), `N0` + `NSM` follower update, `N1` & `N2` (`AT-BIDI-10`). |
| `WP-10` | `Stage 2 / Track B` | `TIER-M` | `src/core/implicit_i1_i2.npk` | `PORT-BIDI-01, PORT-BIDI-05 -> PORT-BIDI-06` | `I1` & `I2` implicit level resolver (`0..126`) completing immutable `ParaAnalysis` (`AT-BIDI-11`). |
| `WP-11` | `Stage 2 / Track C` | `TIER-H` | `src/layout/reorder_l1_l4.npk` (Part 1: L1 & L2) | `PORT-BIDI-01, PORT-BIDI-06 -> NONE` | Per-wrapped-line `L1` trailing/segment whitespace+isolate reset (bridging `X9` chars) + `L2` subsequence reversal & logical<->visual maps (`AT-BIDI-12`). |
| `WP-12` | `Stage 2 / Track C` | `TIER-M` | `src/layout/reorder_l1_l4.npk` (Part 2: Runs & L4) | `PORT-BIDI-01, PORT-BIDI-03, PORT-BIDI-06 -> PORT-BIDI-07` | Visual-order `BidiRun[]` emitter (with **logical** byte slices inside each run for `npktext-shape`!) + `L4` mirror iterator (`AT-BIDI-13`). |
| `WP-13` | `Stage 2 / Track C` | `TIER-M` | `src/layout/caret_selection.npk` (Part 1: Split Caret) | `PORT-BIDI-01, PORT-BIDI-07 -> NONE` | `(byte_offset, CaretAffinity)` -> `CaretVisual` primary/secondary split-caret & directional pennant calculator + visual arrow-key stepper (`AT-BIDI-14`). |
| `WP-14` | `Stage 2 / Track C` | `TIER-M` | `src/layout/caret_selection.npk` (Part 2: Selection) | `PORT-BIDI-01, PORT-BIDI-07 -> PORT-BIDI-08` | Logical `[sel_lo, sel_hi)` -> disjoint visual run span projector & `(x_px -> byte_offset)` hit-test helper (`AT-BIDI-14`). |
| `WP-15` | `Stage 1 / Track D` | `TIER-M` | `src/security/trojan_hl4.npk` (Part 1: Trojan Detector), `tests/trojan_source_suite.py` | `PORT-BIDI-01..03 -> NONE` | `CVE-2021-42574` unclosed embedding/override/isolate, explicit `LRO`/`RLO`, and UTS #39 mixed-direction identifier scanner (`AT-BIDI-15`). |
| `WP-16` | `Stage 2 / Track D` | `TIER-M` | `src/security/trojan_hl4.npk` (Part 2: HL4 Code Mode) | `PORT-BIDI-01..07 -> PORT-BIDI-09` | UAX #9 `HL4` token-isolated source-code bidi layout mode for `nitpick-ide` (`nitpickd`) & `npkgui` code editors (`AT-BIDI-15`). |
| `WP-17` | `Stage 3` | `TIER-H` | `src/api/npktext_bidi_api.npk`, `src/bin/bidi_conformance_runner.npk`, `tests/verify_ucd_conformance.py` | `PORT-BIDI-01..09 -> NONE` | Unified public API, native `861,948`-case Unicode 18.0.0 conformance runner, `FriBidi` 1.0.18 differential & `O(N)` scaling proof, NIKOS `SAFE` signoff (`AT-BIDI-16..18`). |

---

## 6. Machine-Checkable Acceptance Gates (`AT-BIDI-01..18`)

| Gate ID | Stage | Concrete Pass / Fail Verification Criterion |
| :--- | :--- | :--- |
| `AT-BIDI-01` | `Stage 0` | `scripts/verify_seed.sh` compiles `src/seed/npktext_bidi_seed.npk` (`--extra-picky=no-wildx`) to zero-libc static ELFs with `-O0 == -O2` exit `0`. |
| `AT-BIDI-02` | `Stage 0` | `check_npktext_bidi_plan.py` verifies `0` file collisions across Tracks `A..D` and exact 23-class `BidiClass` parity. |
| `AT-BIDI-03` | `Stage 0` | NIKOS (`SROA -> ikos-pp -> ikos-analyzer`) proves `npk.npktext_bidi_seed.nikos_proof_harness` `SAFE` (`0` unsafe checks, `0` warnings). |
| `AT-BIDI-04` | `Stage 0` | UTF-8 decoder rejects/replaces all overlong, surrogate (`U+D800..U+DFFF`), and `> U+10FFFF` byte sequences per WHATWG/RFC 3629; pure-LTR fast path allocates `0` IRS/bracket scratch bytes on ASCII/Latin-1 text. |
| `AT-BIDI-05` | `Stage 1` | Exhaustive sweep of all `1,114,112` Unicode scalar/surrogate codepoints (`0x0000..0x10FFFF`) matches Unicode 18.0.0 `DerivedBidiClass.txt` (including `@missing` unassigned RTL blocks!), `BidiBrackets.txt`, and `BidiMirroring.txt` **100.00%**, with compiled RODATA size `< 24 KiB`. |
| `AT-BIDI-06` | `Stage 1` | `100,000` nested and back-to-back `FSI..PDI` sequences complete `P2`/`P3` + `X5c` in `< 15 ms` with empirically verified linear `O(N)` scaling (`T(100k) / T(10k) <= 12x`). |
| `AT-BIDI-07` | `Stage 1` | `X1..X8` passes 200+ deep-nesting edge vectors around depths `124`, `125`, `126`, `127`, and `500` (interleaved `RLI` + `RLE` + `PDF` + `PDI` under `overflow_isolate_count > 0`). |
| `AT-BIDI-08` | `Stage 1` | Zero-deletion `X9` preserves exact UTF-8 byte offsets for every surviving and `X9`-removed character across multi-byte 2/3/4-byte UTF-8 inputs. |
| `AT-BIDI-09` | `Stage 1` | `W1..W7` passes all isolate-boundary `NSM -> ON`, `AL -> AN -> R`, and chained `ET` edge cases. |
| `AT-BIDI-10` | `Stage 2` | `BD16`/`N0` passes canonical-equivalence bracket pairs (`U+2329` opened, `U+3009` closed), `63`-deep valid nesting, `64`-deep per-IRS stack-full stop (no pairs at all in that IRS, including ones closed before the overflow) without poisoning subsequent IRSes, and bracket-attached `NSM` propagation. |
| `AT-BIDI-11` | `Stage 2` | `I1..I2` resolves levels strictly within `0..126` with zero arithmetic overflow. |
| `AT-BIDI-12` | `Stage 2` | Multi-line `reorder_line` (`L1` + `L2`) resets trailing whitespace/isolates at arbitrary soft word-wrap boundaries without mutating paragraph `resolved_levels[]`. |
| `AT-BIDI-13` | `Stage 2` | **HarfBuzz Handoff Gate**: Every `BidiRun` in `visual_runs[]` is ordered visually left-to-right across the line while `utf8[run.byte_start .. run.byte_end]` remains in strictly ascending logical order (`0` double-reversal defects on mixed English + Arabic + Hebrew sentences). |
| `AT-BIDI-14` | `Stage 2` | Split-caret calculator produces exact dual visual positions at LTR/RTL boundaries, invertible visual arrow traversal across every cluster boundary, and exact disjoint visual selection spans for mixed-direction selections. |
| `AT-BIDI-15` | `Stage 2` | `trojan_source_suite.py` detects `100%` of original `CVE-2021-42574` (commenting-out, early-return, stretched-string) payloads with `0` false positives on clean `HL4`-isolated localized strings/comments. |
| `AT-BIDI-16` | `Stage 3` | **Unicode 18.0.0 `BidiTest.txt` Gate**: `bidi_conformance_runner` passes **`100.00%` of all `770,241` expanded `(class_sequence, mode)` test cases** (`0` skipped rows). |
| `AT-BIDI-17` | `Stage 3` | **Unicode 18.0.0 `BidiCharacterTest.txt` Gate**: `bidi_conformance_runner` passes **`100.00%` of all `91,707` concrete codepoint/bracket test cases** (`0` skipped rows) — **861,948 / 861,948 total official conformance pass!** |
| `AT-BIDI-18` | `Stage 3` | Full `npktext-bidi` library compiles `--extra-picky=no-wildx` with `0` floating-point instructions, `0` recursion, `0` NIKOS definite unsafe checks/warnings, and 100% differential agreement with `FriBidi` 1.0.18 across 50,000 fuzzed UTF-8 paragraphs. |

---

## 7. Live-Verified Phase-0 Seed (`src/seed/npktext_bidi_seed.npk`)

The following Phase-0 seed was compiled and verified live against `npkc` (`--extra-picky=no-wildx`, `27` obligation rows emitted, static zero-libc ELFs at `-O0` and `-O2` both exiting `0`) and NIKOS-clean (`ikos-analyzer` with `var-pack-dbm-congruence`: **`83` checks: `23` ok, `60` unreachable, `0` errors, `0` warnings**). This covers the calls the harness makes with fixed arguments, not every input, and NIKOS does not model Nitpick traps such as `IntOverflow`; discharge `npkc --obligations` for those.

```nitpick
// Phase-0 Executable Seed & NIKOS Formal Soundness Harness for npktext-bidi (shaglama/npktext-bidi).
mod:npktext_bidi_seed;

pub fixed int64:UAX9_MAX_DEPTH         = 125i64;
pub fixed int64:UAX9_STATUS_STACK_CAP  = 127i64;
pub fixed int64:UAX9_MAX_BRACKET_DEPTH = 63i64;

#[derive(Copy)]
pub enum:BidiClass = {
    L; R; AL; EN; ES; ET; AN; CS; NSM; BN;
    B; S; WS; ON;
    LRE; LRO; RLE; RLO; PDF;
    LRI; RLI; FSI; PDI;
};

#[derive(Copy)]
pub enum:OverrideStatus = {
    Neutral;
    ForceLtr;
    ForceRtl;
};

#[derive(Copy)]
pub struct:DirStatusEntry = {
    int64:level;
    OverrideStatus:override_mode;
    bool:is_isolate;
};

// UAX #9 BD3/X2..X5: least greater odd level (`(level + 1) | 1`) and least greater even level (`(level + 2) & ~1`).
pub func:next_odd_level = int64(int64:lvl) pure never fails {
    int64:clamped = is (lvl < 0i64) : 0i64 : (is (lvl > 125i64) : 125i64 : lvl);
    pass ((clamped + 1i64) | 1i64);
};

pub func:next_even_level = int64(int64:lvl) pure never fails {
    int64:clamped = is (lvl < 0i64) : 0i64 : (is (lvl > 125i64) : 125i64 : lvl);
    pass ((clamped + 2i64) & (~1i64));
};

// UAX #9 I1 & I2 implicit level resolution over resolved weak/neutral BidiClass.
pub func:resolve_implicit_level = int64(int64:embed_lvl, BidiClass:cls) pure never fails {
    int64:e = is (embed_lvl < 0i64) : 0i64 : (is (embed_lvl > 125i64) : 125i64 : embed_lvl);
    bool:is_odd = (e & 1i64) != 0i64;
    if (!is_odd) {
        pick (cls) {
            (BidiClass.R)  { pass (e + 1i64); },
            (BidiClass.AN) { pass (e + 2i64); },
            (BidiClass.EN) { pass (e + 2i64); },
            (*)  { pass e; }
        }
    }
    pick (cls) {
        (BidiClass.L)  { pass (e + 1i64); },
        (BidiClass.AN) { pass (e + 1i64); },
        (BidiClass.EN) { pass (e + 1i64); },
        (*)  { pass e; }
    }
};

// Trojan Source (CVE-2021-42574) control codepoint detector for HL4 structured-code diagnostics.
pub func:is_bidi_control_cp = bool(uint32:cp) pure never fails {
    if ((cp == 8206u32) || (cp == 8207u32) || (cp == 1564u32)) { pass true; } // LRM, RLM, ALM
    if ((cp >= 8234u32) && (cp <= 8238u32)) { pass true; } // LRE..RLO
    if ((cp >= 8294u32) && (cp <= 8297u32)) { pass true; } // LRI..PDI
    pass false;
};

pub func:nikos_proof_harness = int32() never fails {
    if ((raw next_odd_level(0i64)) != 1i64) { pass 1i32; }
    if ((raw next_odd_level(1i64)) != 3i64) { pass 2i32; }
    if ((raw next_even_level(0i64)) != 2i64) { pass 3i32; }
    if ((raw next_even_level(1i64)) != 2i64) { pass 4i32; }
    if ((raw resolve_implicit_level(0i64, BidiClass.AN)) != 2i64) { pass 5i32; }
    if ((raw resolve_implicit_level(1i64, BidiClass.EN)) != 2i64) { pass 6i32; }
    if ((raw resolve_implicit_level(125i64, BidiClass.L)) != 126i64) { pass 7i32; }
    if (!(raw is_bidi_control_cp(8238u32))) { pass 8i32; } // U+202E RLO
    if (raw is_bidi_control_cp(65u32)) { pass 9i32; }     // 'A'
    pass 0i32;
};

func:main = int32(cstring[]:argv) {
    if (argv.len < 0i64) { exit 2i32; }
    exit (raw nikos_proof_harness());
};

// Exit codes: nitpick-libs/PLAYBOOK.md section 3 (DriverLeak = 103 is this stack's own; the PLAYBOOK assigns none).
func:failsafe = int32(Error:e) {
    pick (e) {
        (OutOfBounds)       { exit 94i32; },
        (IntOverflow)       { exit 93i32; },
        (DivByZero)         { exit 97i32; },
        (DivOverflow)       { exit 98i32; },
        (ShiftRange)        { exit 115i32; },
        (LimitViolated)     { exit 109i32; },
        (DecreasesViolated) { exit 108i32; },
        (HeapOom)           { exit 92i32; },
        (HeapBadRequest)    { exit 91i32; },
        (StackExhausted)    { exit 106i32; },
        (MachineFault)      { exit 107i32; },
        (Unreachable)       { exit 95i32; },
        (WildLeak)          { exit 96i32; },
        (DriverLeak)        { exit 103i32; },
        (*)                 { exit 99i32; }
    }
    exit 9i32;
};
```

---

## 8. Primary Standards & Reference Citations

- **Unicode Standard Version 18.0.0 (September 16, 2026) & UCD Data**: [https://www.unicode.org/versions/Unicode18.0.0/](https://www.unicode.org/versions/Unicode18.0.0/) & [https://www.unicode.org/Public/18.0.0/ucd/](https://www.unicode.org/Public/18.0.0/ucd/)
- **UAX #9 — Unicode Bidirectional Algorithm (Revision 52, 2026-09-01)**: [http://www.unicode.org/reports/tr9/](http://www.unicode.org/reports/tr9/)
- **HarfBuzz Buffer Direction & Logical-Input Shaping Contract**: [https://harfbuzz.github.io/harfbuzz-hb-buffer.html](https://harfbuzz.github.io/harfbuzz-hb-buffer.html)
- **Peer Engine Bug & Maintenance History**: [FriBidi 1.0.17–1.0.18 Release Notes](https://github.com/fribidi/fribidi/releases), [SheenBidi](https://github.com/Tehreer/SheenBidi), [RUSTSEC-2025-0096 (`unic-bidi`)](https://rustsec.org/advisories/RUSTSEC-2025-0096.html)
- **Trojan Source & Bidi Spoofing Advisories**: [CVE-2021-42574 Overview](https://safeguard.sh/resources/blog/trojan-source-unicode-bidi-attack-technique), [Trojan Source paper & proofs of concept](https://trojansource.codes/)
