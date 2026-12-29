Model: Neon
Date: 2026-12-27
Project: `npktext-bidi` — Unicode 18.0.0 UAX #9 Bidirectional Layout, Trojan-Source Defense & Split-Caret Engine in Nitpick
Target Repository: `https://github.com/shaglama/npktext-bidi` (initial commit `389a115e83ab196a8a9ddfa8663b2a62d91ac71f`, `Apache-2.0`)
Companion Repositories: `npktext-shape` (`c7bd6c3`), `npkgui` (`80aed38`), `npkforge` (`nitpickd`)
Mandate: `safety > correctness > performance > all else` (`100% --extra-picky=no-wildx`, zero-libc, guaranteed `O(N)` linear time, `861,948/861,948` Unicode 18.0.0 conformance, Z3/`npkprove` + NIKOS `SAFE`)

# `npktext-bidi` Master Engineering Blueprint & Agent Execution Plan

## 1. Executive Architectural Mandate & Specification Baseline

`npktext-bidi` is Nitpick's native, zero-libc, linear-time implementation of the **Unicode Bidirectional Algorithm (UAX #9, Revision 52 for Unicode 18.0.0, released September 16, 2026)**, integrated with **Trojan Source (`CVE-2021-42574`) / UTS #39 / UAX #9 `HL4` structured-code spoofing detection** and **interactive multi-line GUI cursor/selection geometry** for `npkgui` and `npkforge`.

Existing C and Rust bidi engines highlight why a ground-up, formally verified Nitpick architecture is essential:
- **Algorithmic Complexity & Memory Bugs in C (`FriBidi` 1.0.16 -> 1.0.18, Oct 2026)**: Recent `FriBidi` releases had to patch multiple **quadratic `O(N^2)` DoS traps** (on back-to-back isolate sequences, deeply nested isolates with paired brackets, `FSI` base-direction scans, and `fribidi_reorder_line()`), alongside **out-of-bounds writes** in `fribidi_remove_bidi_marks()`, stack buffer overflows, `aarch64` unsigned-`char` OOB reads, 32-bit run-pool integer overflows, and subtle `X5a..X5c`/`X7` overflow-isolate and `BD16` per-IRS 63-bracket-stack isolation bugs.
- **Maintenance & Byte-Offset Friction in Rust (`unic-bidi` `RUSTSEC-2025-0096`, `unicode-bidi`)**: `unic-bidi` was marked unmaintained in October 2025 (`RUSTSEC-2025-0096`), and naive `X9` formatting-character deletion corrupts byte/scalar indices back into the caller's UTF-8 buffer—breaking IDE syntax highlighting, cursor hit-testing, and HarfBuzz cluster mapping.
- **Double-Reversal Shaping Bugs**: Passing visually pre-reversed RTL codepoints to an OpenType shaper breaks Arabic contextual joining, reverses combining mark attachment, and causes HarfBuzz/`npktext-shape` to reverse the glyphs a *second* time back into LTR!

The FriBidi release numbers and the RustSec id in the list above were not re-verified in review. No rule or gate below depends on them: every rule cites UAX #9 revision 52 itself, whose text, data files and test counts were checked against `https://www.unicode.org/Public/18.0.0/ucd/` (revision 52 is a reissue for Unicode 18.0 with no rule change).

`npktext-bidi` solves all of these by construction:
1. **Guaranteed `O(N)` Time & Bounded Stack Constants (`0` Recursion, `0` Quadratic Scans)**: Pre-links matching isolate pairs (`LRI`/`RLI`/`FSI` <-> `PDI`) in one `O(N)` forward pass with a paragraph-sized index stack (`BD9` matching has no depth limit, unlike the `127`-slot `DirStatusEntry` stack of `X1..X8`) so `P2`/`FSI` first-strong scans never re-walk nested isolates; bounds `BD16`/`N0` bracket pairing strictly to UAX #9's **`63`-entry stack per Isolating Run Sequence** with `O(1)` canonical bracket lookup.
2. **Zero-Deletion Retaining-Index Architecture**: Rule `X9` (`RLE`, `LRE`, `RLO`, `LRO`, `PDF`, `BN`) marks slots `LEVEL_REMOVED = 255u8` in-place rather than compacting or copying the caller's UTF-8 string. Every character retains its byte range in the text throughout `P1..L4`.
3. **Static `< 22 KiB` 3-Stage Unicode 18.0.0 RODATA Trie + `uint64` SWAR / `simd<uint8, 16>` Pure-LTR Fast Path**: Pure ASCII / pure-LTR Latin paragraphs bypass `X1..N2` in nanoseconds with zero scratch traffic, emitting a single level-`0` `BidiRun`.
4. **First-Class `HL4` Structured-Code & Trojan-Source (`CVE-2021-42574`) Guard**: Emits zero-cost security bitflags and span diagnostics during `X1..X8` whenever bidi overrides/isolates/marks appear unclosed across line, string-literal, comment, or identifier boundaries—serving both `npkgui` text widgets and `npkforge` / `npkc` source auditing.
5. **Exact HarfBuzz-Compatible `npktext-shape` & `npkgui` Line-Wrap Handoff**: Separates once-per-paragraph analysis (`P1..I2`) from per-wrapped-line reordering (`L1..L2`), handing **monodirectional runs in logical character order** (`Direction.Ltr` or `Direction.Rtl`) to `npktext-shape` while ordering the runs themselves visually across the wrapped line.

---

## 2. Mandatory Nitpick Language, Build & Verification Rules for Agents

Agents working in `shaglama/npktext-bidi` MUST enforce these `npkc` (`--extra-picky=no-wildx`) rules:
1. **Declarations**: `mod:<name>;` header; `=` and trailing `;` on every `struct`, `enum`, `trait`, and `impl`; **semicolon `;` after every `enum` variant**; `#[derive(Copy)]` on every `enum` embedded in a `#[derive(Copy)]` struct (`D-327` / `NITPICK-TYPE-087`).
2. **Functions & Error Propagation**: Use `NIL(...)` + `pass NIL;` (never `void`); never declare explicit `Result<T>` return types; unwrap `never fails` calls with `raw fn(...)` and propagate fallible calls with `relay fn(...)`.
3. **Control Flow & Safety**: Single-variable-per-line declarations; zero implicit integer casts (`=>` widen, `=>!` explicit narrow); `is (c) : a : b` ternaries; qualified `(Enum.Variant)` arms and **`(*) { ... }`** wildcard in `pick` (never `_`); explicit `decreases <expr>` on every `while` loop; **zero recursion**; exhaustive 14-arm `func:failsafe` (`D-179` / `NITPICK-REACH-002`); `exit` only in `main` and `failsafe`; avoid reserved keyword `limit` (use `max_ticks` or `cap`).
4. **NIKOS Gate**: Run `scripts/verify_nikos.sh PROGRAM [ENTRY]`, requiring `The program is SAFE`: `0` errors, `0` warnings and `0` unproven places.
   - The script and `nikos_gate.py` come from `npkcompress`; section 2 rule 4 of its blueprint has the passes and what code and harnesses have to do to be provable (tables and buffers of a constant size, unknown bytes and lengths, one call of each form instead of a loop of calls, a function that may refuse split from the one that acts).
   - Corrected 2026-12-29: this rule used to name the passes of the Phase-0 gate. They analyse `npkc`'s IR as it is, where NIKOS stops at the first `decreases` loop and reports the rest as unreachable, so a harness could pass without its code being analysed. `verify_seed.sh` still prints the Phase-0 counts of the seed, only for comparison.
   - `tests/nikos_unproven.json` records places that stay unproven, per harness, and the gate refuses any that is not in it. There are none, and it should stay so. The file also names the programs for which the interval domain alone is run. A check counts as proven when either domain proves it, so where intervals prove everything the second domain adds nothing but time (for `wp01_session` 100 seconds against 2).
   - After a call that can refuse, NIKOS takes the state for either outcome, so it no longer knows a size that the call set. A comparison with the expected size brings it back, but only through a pointer to the session (`release_steps` in `tests/wp01_session/wp01_session.npk`).
   - A pass covers the entry point analysed with the inputs its harness supplies. It does not model Nitpick traps (`IntOverflow`, `OutOfBounds`, ...), which `npkc --obligations` covers.
5. **Borrowed Slices**: A slice is a second-class borrow (`TYPE_REFERENCE.md` section 9.2.1): it can be passed down and returned only when rooted at a parameter, and a `BidiSession` cannot keep a caller's slice past the call (`NITPICK-BORROW-002`). So the session copies what it must keep (levels, classes), never the text, and every function that returns a list writes it into a caller-provided slice and returns the count.

---

## 3. Repository Architecture & Frozen 9-Port Interface Contract (`PORT-BIDI-01..09`)

### 3.1 Repository Directory Tree (`shaglama/npktext-bidi`)

```text
npktext-bidi/
├── LICENSE                              # Existing Apache-2.0 (commit 389a115)
├── README.md                            # Architecture, UAX #9 rev 52 rules & integration guide (WP-17)
├── nitpick.toml                         # Pinned LLVM 20.1.8, Z3 4.16.0 / npkprove
├── tools/
│   └── gen_ucd_bidi_tables.py           # Offline deterministic generator: Unicode 18.0.0 UCD -> src/ucd/tables_u18.npk
├── scripts/
│   ├── build.sh                         # Out-of-tree --extra-picky=no-wildx static builder
│   ├── verify_seed.sh                   # Phase-0 seed + -O0/-O2 parity + NIKOS SAFE gate
│   ├── verify_nikos.sh                  # NIKOS on one entry point of one program
│   ├── nikos_gate.py                    # IR preparation and verdict for verify_nikos.sh
│   └── fetch_ucd_18_tests.sh            # Checksum-verified fetcher for Unicode 18.0.0 BidiTest.txt & BidiCharacterTest.txt
├── src/
│   ├── contracts/
│   │   ├── handles.npk                  # PORT-BIDI-01: ParaId, LineId (int64, 0 = NO_*)
│   │   ├── bidi_types.npk               # PORT-BIDI-01: 23 BidiClass variants, the types of section 3.3, the bits of lookup_bidi_props, RUN_*, PARA_* and SPOOF_*
│   │   └── errors.npk                   # PORT-BIDI-01: the four named errors, BidiLimits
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
│   │   └── caret_selection.npk          # PORT-BIDI-08: Split/dual caret edges, visual arrow-key stepping over caller-supplied caret stops, hit-test resolution, selection spans
│   ├── security/
│   │   └── trojan_hl4.npk               # PORT-BIDI-09: CVE-2021-42574 Trojan Source detector, mixed-direction identifier flag & UAX #9 HL4 per-token segment analysis
│   ├── api/
│   │   └── npktext_bidi_api.npk         # Clean top-level API for npktext-shape, npkgui & npkforge
│   ├── seed/
│   │   └── npktext_bidi_seed.npk           # Phase-0 executable contract & NIKOS proof harness
│   └── bin/
│       └── bidi_conformance_runner.npk  # Native Nitpick runner for 770,241 BidiTest + 91,707 BidiCharacterTest cases!
└── tests/
    ├── check_npktext_bidi_plan.py       # Contract, port, and file-ownership checker
    ├── nikos_gate.py                    # Planted faults for verify_nikos.sh; runs every program in the form the gate analyses
    ├── npkc_prepared.py                 # npkc whose IR is rewritten that way, for nikos_gate.py
    ├── nikos_unproven.json              # Places that NIKOS leaves open, per harness (none)
    ├── uax9_reference.py                # WP-03: plain Python transcription of UAX #9 P2..L2, the oracle for every generated test vector
    ├── verify_ucd_conformance.py        # Orchestrates the 861,948 official Unicode 18.0.0 cases, the generated-vector differential and the scaling runs
    ├── trojan_source_suite.py           # CVE-2021-42574 adversarial test suite
    └── wpNN_<topic>/                    # Each work package's own test programs and fixtures (see section 5.2)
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
| `PORT-BIDI-07` | Paragraph Analysis Entry, Paragraph Level Runs for the Itemizer, Per-Wrapped-Line `L1` Reset, `L2` Visual Run Reordering, `L4` Mirror Metadata & `npktext-shape` Handoff | `WP-12` | `src/layout/reorder_l1_l4.npk` | `npktext-shape`, `npkgui` itemizer and line layout |
| `PORT-BIDI-08` | Split/Dual Caret Edges, Visual Left/Right Caret Stepping, Hit-Test Resolution & Non-Contiguous Selection Spans | `WP-14` | `src/layout/caret_selection.npk` | `npkgui` text input / editor widgets |
| `PORT-BIDI-09` | Trojan Source (`CVE-2021-42574`) Spoof Diagnostics & UAX #9 `HL4` Per-Token Segment Analysis for Source Code | `WP-16` | `src/security/trojan_hl4.npk` | `npkforge` (`nitpickd`), `npkgui` code views |

### 3.3 Public Surface Other Repositories Code Against (`PORT-BIDI-01`, `03`, `07`, `08`, `09`)

`PORT-BIDI-02` and `PORT-BIDI-04..06` are internal: no other repository may import them. Byte offsets are relative to the first byte of the slice given to `analyze_paragraph` and fall on code-point boundaries. This library has no glyph positions and no grapheme data (those live in `npktext-shape` and in `npkgui`, both built after it), so nothing here is in pixels: carets and selections are reported as a visual run plus a logical byte offset, and the caller turns that into `x` from its shaped clusters.

```nitpick
#[derive(Copy)] pub struct:ParaId = { int64:i; };  // 0 = NO_PARA. Low 32 bits: slot; high 32 bits: generation, so a released id is detected.
#[derive(Copy)] pub struct:LineId = { int64:i; };  // 0 = NO_LINE. Valid until the next reorder_line, analyze_paragraph, release_paragraph or session_trim on the same session.
#[derive(Copy)] pub enum:ParagraphDir  = { AutoLtr; AutoRtl; FixedLtr; FixedRtl; };  // Auto*: P2/P3, falling back to that direction when there is no strong character (HL1)
#[derive(Copy)] pub enum:RunDir        = { Ltr; Rtl; };
#[derive(Copy)] pub enum:CaretAffinity = { Upstream; Downstream; };  // attached to the character that ends at the offset / that starts at it
#[derive(Copy)] pub enum:SyntaxKind    = { Other; Identifier; Punctuation; StringContent; CommentContent; };
#[derive(Copy)] pub enum:EdgeKind      = { InRun; LineStart; LineEnd; };

#[derive(Copy)] pub struct:BidiRun = {
    int64:byte_start;  // logical order, byte_start < byte_end
    int64:byte_end;
    uint8:level;       // 0..126
    RunDir:dir;        // Rtl exactly when level is odd
    uint8:flags;       // RUN_L1_RESET = 1, RUN_HAS_MIRRORED = 2, RUN_HAS_CONTROLS = 4
};
#[derive(Copy)] pub struct:SyntaxSpan  = { int64:byte_lo; int64:byte_hi; SyntaxKind:kind; };
#[derive(Copy)] pub struct:CaretPos    = { int64:byte_off; CaretAffinity:affinity; };
#[derive(Copy)] pub struct:CaretEdge   = { EdgeKind:kind; int32:run_idx; int64:byte_off; RunDir:dir; };
#[derive(Copy)] pub struct:CaretVisual = { CaretEdge:primary; CaretEdge:secondary; bool:is_split; };
#[derive(Copy)] pub struct:SelSpan     = { int32:run_idx; int64:byte_lo; int64:byte_hi; };
#[derive(Copy)] pub struct:SpoofDiag   = { int64:byte_off; uint32:cp; uint32:flag; };
#[derive(Copy)] pub struct:BidiLimits  = { int64:max_para_bytes; int64:max_scratch_bytes; int64:max_live_paragraphs; };
```

```text
PORT-BIDI-01  session_init(BidiLimits) -> BidiSession
              session_trim(BidiSession->, int64:keep_bytes) -> NIL
PORT-BIDI-03  lookup_bidi_props(uint32:cp) -> uint8
              lookup_mirror_cp(uint32:cp) -> uint32                       // cp itself when it has no mirror
PORT-BIDI-07  next_paragraph_break(fixed uint8[]:utf8, int64:from) -> int64
              analyze_paragraph(BidiSession->, fixed uint8[]:utf8, ParagraphDir) -> ParaId
              release_paragraph(BidiSession->, ParaId) -> NIL
              paragraph_level(BidiSession->, ParaId) -> uint8
              paragraph_flags(BidiSession->, ParaId) -> uint32
              paragraph_level_runs(BidiSession->, ParaId, int64:byte_lo, int64:byte_hi, BidiRun[]:out) -> int64
              reorder_line(BidiSession->, ParaId, int64:line_byte_lo, int64:line_byte_hi) -> LineId
              line_run_count(BidiSession->, LineId) -> int64
              line_runs(BidiSession->, LineId, int64:first, BidiRun[]:out) -> int64
PORT-BIDI-08  caret_edges(BidiSession->, LineId, int64:byte_off) -> CaretVisual
              caret_from_hit(BidiSession->, LineId, int64:unit_lo, int64:unit_hi, bool:in_left_half) -> CaretPos
              caret_step_visual(BidiSession->, LineId, CaretPos, bool:to_right, fixed int64[]:stops) -> CaretPos
              selection_spans(BidiSession->, LineId, int64:sel_lo, int64:sel_hi, int64:first, SelSpan[]:out) -> int64
PORT-BIDI-09  analyze_code_line(BidiSession->, fixed uint8[]:utf8, fixed SyntaxSpan[]:spans) -> ParaId
              audit_trojan_source(fixed uint8[]:utf8, fixed SyntaxSpan[]:spans, int64:from_byte, SpoofDiag[]:out) -> int64
```

A function with an `out` slice writes at most `out.len` entries and returns how many it wrote; the caller continues from the last entry (`first`, `byte_lo` or `from_byte`) until it gets fewer than `out.len`. `paragraph_flags` returns `PARA_PURE_LTR`, `PARA_HAS_RTL`, `PARA_HAS_CONTROLS`, `PARA_CODE_MODE` and the `SPOOF_*` bits of section 4.7. Every function returns a `Result`. `analyze_paragraph` and the paragraph accessors are written by `WP-10` in `src/core/implicit_i1_i2.npk`, the driver that chains `P1..I2` and stores the result; every other function is in its port's own file. `src/api/npktext_bidi_api.npk` (`WP-17`) gathers them under one import and adds nothing a consumer needs before then, so `npkgui` can integrate once `WP-16` lands. The named errors are:

| Error | Raised when | State afterwards |
| :--- | :--- | :--- |
| `BidiParaTooLong` | A paragraph that is not pure left-to-right is longer than `max_para_bytes`, or needs more scratch than `max_scratch_bytes` | No paragraph is created. The caller lays the text out left to right and marks it as not bidi-resolved. |
| `BidiNoSlot` | `max_live_paragraphs` ids are live | No paragraph is created |
| `BidiStaleHandle` | A `ParaId` or `LineId` that was released or superseded | Unchanged |
| `BidiBadRange` | An offset outside the paragraph or line, not on a code-point boundary (a pure left-to-right paragraph does not record the boundaries, so there any offset inside it is accepted), or `lo > hi`; unsorted or overlapping `spans` or `stops` | Unchanged |

Ill-formed UTF-8 is not an error: analysis decodes in replacement mode, each maximal ill-formed subsequence counts as one `U+FFFD` (class `ON`) and keeps its byte range. Allocation failure is not an error either: in Nitpick it is the `HeapOom` trap, which ends the process, so the session compares every growth request with `max_scratch_bytes` before it allocates and the limits are the only defence.

Corrected with `WP-01` (2026-12-29), before anything was built on it:
- `BidiRun` had `cp_start` and `cp_end`. A pure left-to-right paragraph keeps nothing per character (section 4.2) and the text is not kept, so for non-ASCII text they could not be computed. No repository uses them: everything downstream counts bytes. The index of every 64th byte, which existed only for them, is gone too.
- A `LineId` also ends with `analyze_paragraph` and `session_trim`, because the line's runs are kept in the scratch arrays (section 4.8). A caller that needs the line again calls `reorder_line` again, as it already had to after ordering any other line.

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
   - If `ParagraphDir` is `AutoLtr` or `FixedLtr` and **no character** in the paragraph has `BidiClass in {R, AL, AN, RLE, LRE, RLO, LRO, PDF, RLI, LRI, FSI, PDI}` (remember: `EN`, `ES`, `ET`, `CS`, `NSM`, `BN`, `WS`, `ON`, `S` at base level `0` *never* produce odd levels under `W1..I2`!), skip `X1..I2` completely: the paragraph level is `0`, every character is at level `0` (`BN` characters are still reported as removed by `X9`), and a line is `1` LTR `BidiRun`.
   - The scan runs before any per-character storage is written. A paragraph that takes this path stores only its length, its level and `PARA_PURE_LTR`: its memory is `O(1)` whatever its length, `max_para_bytes` does not apply to it, and `reorder_line`, `paragraph_level_runs` and the caret functions answer from the flag (one level-`0` run for any range). The conformance runner derives the `x` marks from the original classes, which is all `X9` depends on. `AutoRtl` and `FixedRtl` never take this path.
   - A byte below `0x80`, or a lead byte from `0xC2` to `0xD5` (code points below `U+0580`), cannot start a character of the classes listed above: the lowest such code point is `U+0590`. Only other lead bytes need the trie. `U+0085` is the one paragraph separator in that range.
2. **`O(N)` Isolate Matching Pre-Pass (`paragraph_p1_p3.npk`)**:
   - The quadratic trap: Rule `P2` and Rule `X5c` (`FSI`) require finding the first strong character (`L`, `R`, `AL`) while skipping over nested `LRI`/`RLI`/`FSI .. PDI` ranges. Without pre-linked isolate pairs, nested `FSI`s re-scan the entire tail of the paragraph `O(N)` times (`O(N^2)` total!).
   - **Mandatory Linear Solution**: Run a single forward pass with an explicit integer stack (`isolate_open_stack: int32[]`) linking every isolate initiator `i` (`LRI`, `RLI`, `FSI`) to its matching `PDI` index `match_pdi[i]` (or `para_len` if unmatched). Then evaluate `FSI` strong directions **right-to-left** (or memoized) so jumping across a nested isolate `j` takes **`O(1)`** via `cursor = match_pdi[j] + 1`! Total time for `100,000` nested/chained `FSI`s is strictly `O(N)`. Each character is examined by at most one such scan (that of its innermost enclosing matched isolate, or the paragraph's own), which is what makes the total linear in any evaluation order. `BD9` counts only isolate initiators and `PDI`s; embeddings and overrides do not take part.
3. **`P1` and Separators Inside the Slice**:
   - `next_paragraph_break(utf8, from)` returns the offset just past the next class-`B` character (`CR LF` is kept together as one terminator) or `utf8.len`. Callers holding multi-paragraph text split with it and analyse each piece.
   - A slice given to `analyze_paragraph` normally holds one paragraph, with at most one separator at its end. If a separator occurs earlier (an editor that splits on `LF` only can hold `U+2029` or `U+0085` inside a line), analysis does not fail: each UAX #9 paragraph in the slice becomes a segment with its own level (the rules restart, `X8`), and `reorder_line` orders a line that spans segments by applying `L1` and `L2` inside each and placing the segments in logical order along the direction of the first one. Neither conformance file exercises `P1` (both state it), so `AT-BIDI-06` carries its cases.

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
- **`X9`**: Mark `RLE`, `LRE`, `RLO`, `LRO`, `PDF`, `BN` as `is_x9_removed = true` (leaving them at their original slice positions; all subsequent rules `X10..N2` iterate only over non-`X9`-removed indices!). Removal depends on the original class alone (`X6` never retypes `BN`). For output the `L1` clause of UAX #9 section 5.2 applies: a removed character takes the level of the character before it on the line, or the paragraph level at the start of the line, so every byte of a line lies in exactly one run and the shaper sees the control as a default-ignorable inside that run.
- **`X10` (`BD13` Isolating Run Sequences)**:
  - Partition non-`X9` characters into maximal contiguous same-level **level runs**.
  - Chain level run `A` to level run `B` iff `A` ends with an isolate initiator (`LRI`/`RLI`/`FSI`) whose matching `PDI` (`match_pdi`) is the first character of `B`! Every level run not starting with a matched `PDI` begins a distinct **Isolating Run Sequence (`IRS`)**.
  - Isolate initiators and `PDI`s are recognised here, in the `eos` rule and in `L1` by their original class: under an override, `X5a..X6a` reset their current class to `L` or `R`, and they still link level runs.
  - Represent each `IRS` virtually as a flat slice of original character indices `irs_chars: int32[]` inside `BidiSession`—so `W1..W7` and `N0..N2` run as simple, contiguous `0 .. irs_len - 1` loops with `0` pointer chasing!
  - Compute `sos` and `eos` (`BidiClass.L` for even, `BidiClass.R` for odd) from `max(irs_level, prev_visible_char_level_or_para_level)` and `max(irs_level, next_visible_char_level_or_para_level)` (noting that if an `IRS` ends at an unmatched isolate initiator, the "following" level for `eos` is `para_level` per `X10`!).
- **`W1..W7` Exact Corner Cases**:
  - `W1`: `NSM` takes the class of the preceding character in the `IRS` (`sos` if at index `0`), **EXCEPT** if that preceding character is `LRI`, `RLI`, `FSI`, or `PDI`, in which case `NSM` becomes **`ON`**!
  - Execute `W2` (`EN -> AN` after `AL`), `W3` (`AL -> R`), `W4` (a single `ES` between two `EN` -> `EN`; a single `CS` between two numbers of the **same** type -> that type), `W5` (maximal `ET` spans adjacent before *or* after `EN` -> `EN` in one forward+backward linear sweep), `W6` (remaining `ES`/`ET`/`CS` -> `ON`), and `W7` (`EN -> L` when last strong in `{L, R, sos}` was `L`).

### 4.5 `BD16` / `N0` 63-Entry Paired Bracket Algorithm, `N1..N2` & `I1..I2` (`WP-09..10`)
- **`BD16` Exact 63-Slot Stack Rule (Per-IRS!)**:
  - Allocate `bracket_stack: BracketOpenSlot[63]` (`UAX9_MAX_BRACKET_DEPTH = 63`). Reset `btop = 0` at the start of **each** Isolating Run Sequence (`BD16` is defined per sequence: an overflow in one must not disable pairing in the next).
  - When scanning `k in 0..irs_len`:
    - If `irs_chars[k]` currently has class `ON` and `BracketType == Open`:
      - **If `btop == 63`: stop `BD16` for the remainder of this `IRS` and return an empty pair list**. Pairs already recorded for this `IRS` are discarded too, so `N0` changes nothing in it and its brackets go to `N1`/`N2` as ordinary neutrals. This is the wording of revision 52 ("stop processing BD16 for the remainder of the isolating run sequence and return an empty list"); `BidiCharacterTest.txt` carries the 62-, 63- and 64-deep cases.
      - Else push `{ irs_pos: k, canonical_open_cp }`.
    - If `irs_chars[k]` has class `ON` and `BracketType == Close`: walk `s` downward from `btop - 1` to `0`; if `bracket_stack[s].canonical_open_cp == char_canonical_open_cp`, record pair `(bracket_stack[s].irs_pos, k)` and set `btop = s` (popping it and any unclosed inner openers!), then break.
  - Record each pair at its opener: `pair_close[open_pos] = close_pos` in an `int32` array over the sequence's positions (`-1` elsewhere). Walking that array upward yields the pairs sorted by opener with no sort; on stack overflow the entries written for this sequence are reset to `-1`.
  - **`N0` Resolution**: Treating `R`, `EN`, and `AN` as strong `R` (and `L` as strong `L`), let `e` be the `IRS` embedding direction (`L` if even, `R` if odd) and `o` the opposite direction:
    1. Scan `(open_pos + 1) .. close_pos`: if any char has strong dir `e`, resolve both brackets to `e`.
    2. Else if any char inside has strong dir `o`: scan backward from `open_pos - 1` down to `0` (falling back to `sos`) for the nearest preceding strong dir (`L`, `R`, `EN`->`R`, `AN`->`R`). If that preceding context is `o`, resolve both brackets to `o`; else resolve both to `e`.
    3. Else (zero strong chars inside): leave both brackets `ON`.
    4. **Crucial `N0` NSM Rule**: Whenever a bracket at `pos` resolves to `L` or `R`, any contiguous sequence of characters immediately following `pos` in the `IRS` whose **original** `BidiClass` (before `W1`!) was `NSM` MUST also be updated to that bracket's resolved `L` or `R`!
  - **Linear time**: a pair's enclosed types are not changed by pairs processed before it (an earlier pair either encloses it or ends before it, and the `NSM`s an earlier pair retypes follow that pair's own brackets), so steps 1 and 2 ask "is there a strong `e`, a strong `o`, between these positions" and both are answered in `O(1)` from two prefix counts over the sequence taken after `W7` (strong `L`; strong `R` counting `EN` and `AN`). The backward search of step 2 must see earlier pairs' resolved brackets, so it is a real scan. It stops at the first strong type, and every pair that searches leaves two strong brackets behind it, so the searches cover disjoint stretches and stay linear together. Without the prefix counts the enclosed scans cost up to `63 x irs_len`.
  - The `NSM` rule walks positions of the sequence, which already omits `X9`-removed characters, so a `BN` (`ZWJ`, `ZWSP`) between a bracket and its mark does not block it; `BidiCharacterTest.txt` has a group of cases for this.
- **`N1` & `N2`**: Again treating `EN` and `AN` as `R` for neutral context, maximal contiguous runs of `NI` (`B`, `S`, `WS`, `ON`, `FSI`, `LRI`, `RLI`, `PDI`) bounded on both sides (including `sos`/`eos`) by the same strong direction resolve to that direction (`N1`); all remaining `NI` resolve to `e` (`N2`).
- **`I1` & `I2`**: Even level `e`: `R -> e + 1`, `AN|EN -> e + 2`. Odd level `e`: `L|AN|EN -> e + 1`. (Max resolved level = `126`).

### 4.6 Multi-Line Wrapping (`L1..L4`), `npktext-shape` Handoff & Split-Caret Geometry (`PORT-BIDI-07..08`)

1. **Two-Phase Paragraph vs. Wrapped-Line Contract (`reorder_l1_l4.npk`)**:
   - **`analyze_paragraph(session, utf8_bytes, para_dir)`** executes `P1..I2` **once** per paragraph, returning an immutable `ParaId` storing `original_classes[]` and `resolved_levels[]`.
   - **Storage and cost**: outside the pure-LTR path the session keeps two bytes per UTF-8 byte of the paragraph, the resolved level and the original class of the character the byte belongs to (continuation bytes repeat their lead byte's values). The spare bits of the two bytes hold what else a line needs: whether the character is mirrored (`BYTE_MIRRORED`, in the level byte), and in the class byte whether a segment starts here (`BYTE_SEG_START`), whether that segment's paragraph level is 1 (`BYTE_SEG_RTL`), and whether this is a continuation byte (`BYTE_CONT`). Segments therefore need no list of their own. `reorder_line` therefore indexes by byte offset and costs `O(line bytes)`; it never walks from the start of the paragraph, so a paragraph wrapped into any number of lines costs `O(N)` in total. The text itself is not kept.
   - **`paragraph_level_runs`** returns the logical level runs of a byte range before `L1`. The itemizer in `npkgui` intersects them with script and style spans and shapes each piece once for the unwrapped paragraph.
   - Whenever `npkgui` wraps the paragraph at logical byte boundaries `[line_byte_lo, line_byte_hi)`, **`reorder_line(session, para_id, line_byte_lo, line_byte_hi)`** copies only that line's `resolved_levels` slice and applies:
     - **`L1`**: Using **original** `BidiClass`es (ignoring `X9`-removed `BN`/embeddings seated between whitespace!), reset to `para_level`: (a) any `S` or `B` in the line, (b) any contiguous run of `WS`, `FSI`, `LRI`, `RLI`, `PDI` (and intervening `X9` chars) immediately preceding `S` or `B`, and (c) any contiguous run of `WS`, `FSI`, `LRI`, `RLI`, `PDI` (and intervening `X9` chars) at the **end of the wrapped line** (`line_byte_hi`).
     - **`L2` Run-Level & Character-Level Reversal**: Coalesce contiguous visible characters of equal post-`L1` level into logical `BidiRun`s, then reverse contiguous run spans from `max_level` down to `min_odd_level` (producing `visual_runs: BidiRun[]` in left-to-right screen order, plus `logical_to_visual[]` and `visual_to_logical[]` index maps for `BidiTest` / `BidiCharacterTest`). The reversal works on runs, not characters: `O(runs x levels present)`, with at most 127 levels.
     - **Run boundaries**: a line run never crosses a paragraph level-run boundary, and characters whose level `L1` changed form runs of their own, flagged `RUN_L1_RESET`, even next to a run of the same level. Each line run is thus a sub-range of exactly one piece the caller shaped. A reset run holds only whitespace, isolate controls and separators, whose advances do not depend on direction, so the caller reuses those glyphs although the run's direction changed. Splitting runs this way does not change the visual order `L2` produces.
2. **Zero-Double-Reversal Contract with `npktext-shape`**:
   - Each `BidiRun` in `visual_runs[]` carries `{ int64:byte_start; int64:byte_end; uint8:level; RunDir:dir; uint8:flags; }`.
   - **IRONCLAD RULE**: `[byte_start, byte_end)` is a forward slice into the caller's original logical UTF-8 buffer! `npkgui` iterates `visual_runs` from `0` to `visual_runs.len - 1` (left-to-right on screen), passing each `run`'s **unreversed logical UTF-8 slice** and `run.dir` (`Ltr` if `(run.level & 1) == 0`, `Rtl` if `(run.level & 1) == 1`) to `npktext-shape`. `npktext-shape` shapes the run in logical order, applies `L4` (the `lookup_mirror_cp` code point when the font maps it, otherwise the OpenType `rtlm` feature on that character) and `ltra`/`rtla`, and reverses the output glyph array internally for `Rtl` runs!
3. **Split/Dual Caret, Visual Movement, Hit Testing & Selection (`caret_selection.npk`)**:
   - A caret is `CaretPos { byte_off, affinity }`. At offset `o`, the character ending at `o` (`a`) and the character starting at `o` (`b`) each offer an edge: `a`'s trailing edge (its right side when its level is even, its left side when odd) and `b`'s leading edge. `caret_edges` returns them as `CaretEdge { kind, run_idx, byte_off, dir }`: the visual run holding the character, the logical boundary inside that run, and the run's direction for the caret's direction flag. The caller computes `x` for a `(run, boundary)` pair from its shaped clusters, and from `GDEF` ligature carets inside a ligature (`npktext-shape` `PORT-SHAPE-10`).
   - `is_split` is false when `a` and `b` are in the same run or their edges coincide (two runs of the same direction that are visual neighbours); then `secondary == primary`. Otherwise the primary edge is the one whose run has the lower level, where characters of the enclosing direction are inserted. At the start or end of a line the missing neighbour is the line's edge in the paragraph direction (`EdgeKind.LineStart` / `LineEnd`, at the paragraph level).
   - `caret_from_hit`: the caller finds the cluster or grapheme `[unit_lo, unit_hi)` under the pointer and which half was hit. The result is `(unit_lo, Downstream)` for the half on the unit's leading side and `(unit_hi, Upstream)` for the other; the leading side is the left one at an even level. The affinity keeps the caret on the side that was clicked, at a direction boundary and at a soft wrap alike.
   - `caret_step_visual` needs the caret stops, which only the caller knows (UAX #29 grapheme boundaries, restricted to cluster boundaries): `stops` is the ascending list of byte offsets in the line where a caret may rest, both ends of the line included. The `n` units between consecutive stops are ordered visually by `L2` on the level of each unit's first byte, which gives `n + 1` visual stops. The stop between left unit `u` and right unit `v` maps to `u`'s right edge or `v`'s left edge, taken from the unit with the lower level (from `u` on a tie); the right edge of an even-level unit is `(unit_hi, Upstream)` and its left edge `(unit_lo, Downstream)`, and the reverse holds at an odd level. The function converts the input to its visual stop, moves one stop, and converts back. At the visual end of the line it returns its input unchanged and the caller moves to the neighbouring line. Cost is `O(n)` per key press.
   - `Backspace`, `Delete` and logical movement work on byte offsets alone and need nothing from this library.
   - `selection_spans` intersects `[sel_lo, sel_hi)` with each visual run of the line and emits the non-empty intersections in visual order as `SelSpan { run_idx, byte_lo, byte_hi }`. The caller turns each into a rectangle and merges rectangles that touch.

### 4.7 Trojan Source (`CVE-2021-42574`) & UAX #9 `HL4` Code Mode (`PORT-BIDI-09`, `WP-15..16`)
- **`audit_trojan_source(utf8_bytes, spans, from_byte, out)`** (stateless; it needs no analysis and may run over a whole file):
  - Flags `SPOOF_UNCLOSED_OVERRIDE` (`LRE`/`RLE`/`LRO`/`RLO` without matching `PDF` inside the same string literal, comment, or physical line), `SPOOF_UNCLOSED_ISOLATE` (`LRI`/`RLI`/`FSI` without matching `PDI` inside the same token/line), `SPOOF_STRAY_POP` (unmatched `PDF`/`PDI`), `SPOOF_EXPLICIT_OVERRIDE` (any `LRO`/`RLO` in source code, which forces deceptive visual ordering), and `SPOOF_MIXED_DIR_IDENTIFIER` (`L` and `R`/`AL` mixed in a single `SyntaxKind.Identifier` span; a heuristic of this library, not a UTS #39 restriction level). Each finding is a `SpoofDiag` naming the control's byte offset, so the caller can draw a badge on it. Without spans, "token" means the physical line. `analyze_paragraph` computes the same unclosed, stray and override bits during `X1..X8` at no extra pass and reports them through `paragraph_flags`. Homoglyph identifiers (`CVE-2021-42694`) are out of scope: detecting them needs the UTS #39 confusables data, which this library does not carry.
- **UAX #9 `HL4` Structured-Code Layout (`analyze_code_line`)**: Given the lexer's spans for one source line (`Comment`/`String` content, `Identifier`, `Punctuation`; sorted and non-overlapping, with uncovered bytes treated as `Other`), each span is analysed as an independent segment, which is what `HL4` permits: `P2..I2` run on the span alone, at base level `0` for every kind except `StringContent` and `CommentContent`, whose base level comes from `P2`/`P3` on the span's own text. `reorder_line` then applies `L1` and `L2` inside each segment and places the segments left to right in logical order, so an RTL string literal or comment can never visually reorder the operators, braces or statements around it.
  - Segments are deliberately not emulated by wrapping each token in isolates (`HL3`): a stray `PDI` inside a string would close an emulated isolate early and let the rest of the string reorder the code after it. With independent segments, unclosed embeddings, overrides and isolates end with their span and an unmatched `PDF` or `PDI` matches nothing, by construction. Two adjacent RTL tokens also stay in token order, which whole-line `L2` over merged levels would not guarantee.
  - Lexers should pass string and comment delimiters as `Punctuation` and only the text between them as `StringContent` / `CommentContent`; otherwise an RTL comment is drawn with its closing delimiter on the left.
  - A span with no RTL character and no bidi control takes the fast path of section 4.2, so a line of ordinary code costs one scan and stores nothing per character.

### 4.8 Limits, Memory, Long Paragraphs and Re-Analysis (`PORT-BIDI-01`, `WP-01`, `WP-17`)

- **Defaults**: `max_para_bytes = 4,194,304` (4 MiB), `max_scratch_bytes = 134,217,728` (128 MiB), `max_live_paragraphs = 65,536`. All three are per session and set at `session_init`; `BIDI_DEFAULT_LIMITS` holds these values.
- **Memory bounds**, which `AT-BIDI-19` measures: a pure-LTR paragraph keeps `O(1)` bytes at any length. Any other paragraph keeps `2` bytes per UTF-8 byte, in buffers rounded up to whole blocks of 64, and analysis uses `24` bytes of scratch per code point (`CharSlot`, with the byte of `lookup_bidi_props`, the current class, the level and the length in bytes: `4`; `match_pdi`, which for a bracket holds its canonical opening bracket instead: `4`; isolating-run position list: `4`; `pair_close`: `4`; the two `N0` prefix counts: `8`). `reorder_line` keeps its runs in the same arrays, since no analysis is running then. A run needs at most 12 bytes and there are no more runs than characters, so every line of a paragraph that could be analysed fits, and `reorder_line` cannot run out of scratch. Scratch belongs to the session, grows geometrically, is reused by every later call and is returned by `session_trim(keep_bytes)`, which leaves at most `keep_bytes` in memory that no live paragraph needs. A line of 1,000,000 characters containing RTL text therefore needs at most 24 MB of scratch while it is analysed and 2 to 8 MB afterwards; the same line in pure ASCII needs neither.
- **Over the limit**: a paragraph that is not pure LTR and exceeds `max_para_bytes` fails with `BidiParaTooLong` before any scratch is touched. The caller draws it left to right and flags it, as editors do for over-long lines.
- **No incremental mode in the first release**: inserting one character can change the level of every character after it, so an edit re-analyses its paragraph. The costs that make this acceptable are the ones the gates fix: one scan for a pure-LTR paragraph, linear time with the constants above otherwise. A code editor passes one line per call. To replace a paragraph, release the old id and analyse again: the slot and its storage are reused, so steady-state editing allocates nothing. Only the slot released last keeps its storage, so closing a document does not leave its memory behind, and a new paragraph does not take over a buffer that is far too long for it. A slot that has gone through all 2^31 generations is not used again.
- **Threads**: a `BidiSession` is used by one thread at a time; sessions share nothing but the read-only tables.

---

## 5. Master Granular Execution Plan (`18` WPs, `9` Ports, `19` Acceptance Gates)

### 5.1 Execution Topologies: 4-Way Parallel Swarm OR Single-Writer Linear Duet

- **Stage 0 (`WP-00..WP-02`, Sequential)**: Build/NIKOS scripts, frozen `PORT-BIDI-01..02` contracts, `BidiSession` arena, UTF-8 + SWAR pure-LTR fast path, and NIKOS-verified Phase-0 seed.
- **Stages 1–2 (`WP-03..WP-16`, 4 Zero-Collision Parallel Worker Tracks `A..D`)**:
  - **Track A (`tools/*`, `src/ucd/*`)**: `WP-03..WP-04` (`PORT-BIDI-03` Unicode 18.0.0 table generator & `<22 KiB` static RODATA trie).
  - **Track B (`src/core/*`)**: `WP-05..WP-10` (`PORT-BIDI-04..06` full UAX #9 `P1..I2` engine).
  - **Track C (`src/layout/*`)**: `WP-11..WP-14` (`PORT-BIDI-07..08` `L1..L4` wrapped-line reorderer, `npktext-shape` handoff, split caret & visual selection).
  - **Track D (`src/security/*`)**: `WP-15..WP-16` (`PORT-BIDI-09` Trojan Source `CVE-2021-42574` auditor & `HL4` code isolator).
- **Stage 3 (`WP-17`, Convergence)**: Public facade `npktext_bidi_api.npk`, native `bidi_conformance_runner.npk` executing all **861,948** Unicode 18.0.0 official conformance tests + generated-vector differential against `tests/uax9_reference.py` & `O(N)` scaling verification + NIKOS `SAFE` signoff.
- **What each track needs from the others**: the rule passes of Track B work on arrays of classes, so `WP-05..WP-08` and `WP-10` can be written and tested before Track A's trie exists (their tests supply classes directly); only `WP-09` needs `lookup_bidi_props` for bracket identity, and the `analyze_paragraph` driver in `WP-10` is the first code that needs both tracks. Track D's `WP-15` needs only the trie; `WP-16` needs the driver and `WP-12`.

### 5.2 Master Work-Package Table (`WP-00..WP-17`)

| WP ID | Stage / Track | Model Tier | Owned Paths (Zero Collision) | Ports (`Consumes -> Provides`) | Granular Deliverable & Verification Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WP-00` | `Stage 0` | `TIER-S` | `nitpick.toml`, `scripts/build.sh`, `scripts/verify_seed.sh`, `scripts/verify_nikos.sh`, `scripts/nikos_gate.py`, `scripts/fetch_ucd_18_tests.sh`, `tests/check_npktext_bidi_plan.py`, `tests/nikos_gate.py`, `tests/npkc_prepared.py`, `tests/nikos_unproven.json` | `NONE -> NONE` | Out-of-tree `npkc --extra-picky=no-wildx` builder, NIKOS gate, SHA-256-pinned Unicode 18.0.0 UCD fetcher (it also checks the row counts of the two conformance files: 770,241 and 91,707 cases), and plan checker (`AT-BIDI-01`, `AT-BIDI-02`). |
| `WP-01` | `Stage 0` | `TIER-M` | `src/contracts/handles.npk`, `src/contracts/bidi_types.npk`, `src/contracts/errors.npk`, `src/session/bidi_session.npk`, `src/seed/npktext_bidi_seed.npk` | `NONE -> PORT-BIDI-01` | 23 `BidiClass` enums, `ParagraphDir`, `BidiRun`, `CaretVisual`, `SpoofFlags`, reusable `BidiSession` arena, and NIKOS-verified Phase-0 seed (`AT-BIDI-01..03`). |
| `WP-02` | `Stage 0` | `TIER-M` | `src/session/utf8_fastpath.npk` | `PORT-BIDI-01 -> PORT-BIDI-02` | RFC 3629 UTF-8 decoder (strict & WHATWG U+FFFD replacement) + `uint64` SWAR / `simd<uint8,16>` pure-LTR fast-path detector (`AT-BIDI-04`). |
| `WP-03` | `Stage 1 / Track A` | `TIER-M` | `tools/gen_ucd_bidi_tables.py`, `tests/uax9_reference.py` | `NONE -> NONE` | Deterministic Python 3 compiler generating compact 3-stage RODATA trie from Unicode 18.0.0 `DerivedBidiClass.txt`, `BidiBrackets.txt`, `UnicodeData.txt`, `BidiMirroring.txt`; and a plain, unoptimised Python transcription of UAX #9 `P2..L2` that itself passes 861,948 / 861,948 and is the oracle for every generated vector in `AT-BIDI-07..12` and `AT-BIDI-18` (`AT-BIDI-05`). |
| `WP-04` | `Stage 1 / Track A` | `TIER-M` | `src/ucd/tables_u18.npk`, `src/ucd/ucd_lookup.npk` | `PORT-BIDI-01 -> PORT-BIDI-03` | `< 22 KiB` `fixed` static RODATA tables + `O(1)` bounds-proved `lookup_bidi_props(cp)` & `lookup_mirror_cp(cp)` (`AT-BIDI-05`). |
| `WP-05` | `Stage 1 / Track B` | `TIER-H` | `src/core/paragraph_p1_p3.npk` | `PORT-BIDI-01..03 -> NONE` | `P1` paragraph splitter, `O(N)` right-to-left memoized isolate pre-linker (`match_pdi[]`), `P2`/`P3` & `FSI` base level resolver (`AT-BIDI-06`). |
| `WP-06` | `Stage 1 / Track B` | `TIER-H` | `src/core/explicit_x1_x8.npk` | `PORT-BIDI-01..03 -> PORT-BIDI-04` | 127-slot `DirStatusStack` + exact `X1..X8` `overflow_isolate` / `overflow_embedding` / `valid_isolate` state machine (`AT-BIDI-07`). |
| `WP-07` | `Stage 1 / Track B` | `TIER-H` | `src/core/isolating_runs_x9_x10.npk` | `PORT-BIDI-01, PORT-BIDI-04 -> NONE` | Zero-deletion `X9` flagger, level-run extractor, `BD13` Isolating Run Sequence (`IRS`) virtual index builder & `sos`/`eos` computer (`AT-BIDI-08`). |
| `WP-08` | `Stage 1 / Track B` | `TIER-H` | `src/core/weak_w1_w7.npk` | `PORT-BIDI-01, PORT-BIDI-04 -> PORT-BIDI-05` | Per-IRS `O(N)` `W1..W7` weak-type resolver (including `LRI`/`RLI`/`FSI`/`PDI`-preceded `NSM -> ON` & bidirectional `W5` `ET` sweeps) (`AT-BIDI-09`). |
| `WP-09` | `Stage 2 / Track B` | `TIER-H` | `src/core/brackets_n0_n2.npk` | `PORT-BIDI-01, PORT-BIDI-03, PORT-BIDI-05 -> NONE` | `BD16` 63-slot per-IRS Paired Bracket Algorithm (canonical equiv + empty pair list on stack-full), `N0` + `NSM` follower update, `N1` & `N2` (`AT-BIDI-10`). |
| `WP-10` | `Stage 2 / Track B` | `TIER-M` | `src/core/implicit_i1_i2.npk` | `PORT-BIDI-01, PORT-BIDI-05 -> PORT-BIDI-06` | `I1` & `I2` implicit level resolver (`0..126`), and the `analyze_paragraph` driver that chains `WP-02` and `WP-05..10`, splits segments (section 4.2 item 3), stores the two bytes per byte of section 4.6 in the session and serves `paragraph_level`, `paragraph_flags`, `paragraph_level_runs` and `release_paragraph` (`AT-BIDI-11`). |
| `WP-11` | `Stage 2 / Track C` | `TIER-H` | `src/layout/reorder_l1_l4.npk` (Part 1: L1 & L2) | `PORT-BIDI-01, PORT-BIDI-06 -> NONE` | Per-wrapped-line `L1` trailing/segment whitespace+isolate reset (bridging `X9` chars) + `L2` subsequence reversal & logical<->visual maps (`AT-BIDI-12`). |
| `WP-12` | `Stage 2 / Track C` | `TIER-M` | `src/layout/reorder_l1_l4.npk` (Part 2: Runs & L4) | `PORT-BIDI-01, PORT-BIDI-03, PORT-BIDI-06 -> PORT-BIDI-07` | Visual-order `BidiRun[]` emitter (with **logical** byte slices inside each run for `npktext-shape`!) + `L4` mirror iterator (`AT-BIDI-13`). |
| `WP-13` | `Stage 2 / Track C` | `TIER-M` | `src/layout/caret_selection.npk` (Part 1: Split Caret) | `PORT-BIDI-01, PORT-BIDI-07 -> NONE` | `caret_edges` (`(byte_offset)` -> `CaretVisual` primary/secondary edges with direction) and `caret_step_visual` over caller-supplied stops (`AT-BIDI-14`). |
| `WP-14` | `Stage 2 / Track C` | `TIER-M` | `src/layout/caret_selection.npk` (Part 2: Selection) | `PORT-BIDI-01, PORT-BIDI-07 -> PORT-BIDI-08` | `selection_spans` (logical `[sel_lo, sel_hi)` -> disjoint visual run spans) and `caret_from_hit` (hit unit and half -> `CaretPos`; the caller owns pixels) (`AT-BIDI-14`). |
| `WP-15` | `Stage 1 / Track D` | `TIER-M` | `src/security/trojan_hl4.npk` (Part 1: Trojan Detector), `tests/trojan_source_suite.py` | `PORT-BIDI-01..03 -> NONE` | `CVE-2021-42574` unclosed embedding/override/isolate, explicit `LRO`/`RLO`, and UTS #39 mixed-direction identifier scanner (`AT-BIDI-15`). |
| `WP-16` | `Stage 2 / Track D` | `TIER-M` | `src/security/trojan_hl4.npk` (Part 2: HL4 Code Mode) | `PORT-BIDI-01..07 -> PORT-BIDI-09` | UAX #9 `HL4` source-code mode `analyze_code_line`: one independent segment per lexer span, laid out in token order, for `npkforge` (`nitpickd`) & `npkgui` code editors (`AT-BIDI-15`). |
| `WP-17` | `Stage 3` | `TIER-H` | `src/api/npktext_bidi_api.npk`, `src/bin/bidi_conformance_runner.npk`, `tests/verify_ucd_conformance.py`, `README.md` | `PORT-BIDI-01..09 -> NONE` | Unified public API, native `861,948`-case Unicode 18.0.0 conformance runner (it feeds `BidiTest.txt` rows as class arrays and `BidiCharacterTest.txt` rows as UTF-8), generated-vector differential, long-paragraph scaling and memory measurements, NIKOS `SAFE` signoff (`AT-BIDI-16..19`). |

**Shared files and order.** Three files have two work packages each, and the second starts only after the first has landed: `src/layout/reorder_l1_l4.npk` (`WP-11`, then `WP-12`), `src/layout/caret_selection.npk` (`WP-13`, then `WP-14`), `src/security/trojan_hl4.npk` (`WP-15`, then `WP-16`). Within Track B the order is `WP-05`, `06`, `07`, `08`, `09`, `10`. Every other file has one owner.

**Tests.** Besides the paths listed, each work package owns the directory `tests/wpNN_<topic>/` for its test programs and fixtures and adds its `[[test]]` table to `nitpick.toml` when the first one lands (`WP-00` owns the rest of that file). A gate names its inputs; expected levels and orders for generated inputs come from `tests/uax9_reference.py`, never from the code under test.

---

## 6. Machine-Checkable Acceptance Gates (`AT-BIDI-01..19`)

Timing gates are ratios between two measurements taken on the same machine in the same run (medians, as stated), so they hold on any CI runner; absolute times are recorded in the report and not gated. "The reference" is `tests/uax9_reference.py`. Generated inputs come from a seeded generator, so a failure reproduces.

| Gate ID | Stage | Concrete Pass / Fail Verification Criterion |
| :--- | :--- | :--- |
| `AT-BIDI-01` | `Stage 0` | `scripts/verify_seed.sh` compiles `src/seed/npktext_bidi_seed.npk` (`--extra-picky=no-wildx`) to zero-libc static ELFs with `-O0 == -O2` exit `0`. |
| `AT-BIDI-02` | `Stage 0` | `check_npktext_bidi_plan.py` verifies that every path in section 5.2 has one owner (two, in the stated order, for the three shared files), that no track writes another track's paths, and that `BidiClass` has exactly the 23 values of `DerivedBidiClass.txt`. |
| `AT-BIDI-03` | `Stage 0` | `scripts/verify_nikos.sh` proves `npk.npktext_bidi_seed.nikos_proof_harness` `SAFE` (`0` errors, `0` warnings, `0` unproven places). |
| `AT-BIDI-04` | `Stage 0` | UTF-8 decoder rejects/replaces all overlong, surrogate (`U+D800..U+DFFF`), and `> U+10FFFF` byte sequences per WHATWG/RFC 3629: on every 1-, 2- and 3-byte sequence and the 4-byte sequences at each range boundary, the replacement-mode result equals Python's `bytes.decode("utf-8", "replace")` code point for code point, with the same byte ranges. Pure-LTR fast path: for ASCII and Latin-1 paragraphs of 1 KiB and 1 MiB the session's retained-byte and scratch-byte counters do not change. |
| `AT-BIDI-05` | `Stage 1` | Exhaustive sweep of all `1,114,112` Unicode scalar/surrogate codepoints (`0x0000..0x10FFFF`) matches Unicode 18.0.0 `DerivedBidiClass.txt` (including `@missing` unassigned RTL blocks!), `BidiBrackets.txt`, and `BidiMirroring.txt` **100.00%**, with compiled RODATA size `< 24 KiB`. |
| `AT-BIDI-06` | `Stage 1` | On nested (`FSI` x k then `PDI` x k) and back-to-back (`FSI PDI` x k) inputs, `P2`/`P3` + `X5c` scale linearly: `T(k = 100,000) / T(k = 10,000) <= 12` (median of 9 runs). `P1`: on 40 hand-written slices (separator at the end, in the middle, `CR LF`, `U+2029`, `U+0085`, consecutive separators, segments of both directions) `next_paragraph_break` and the per-segment levels match the reference applied to each segment. |
| `AT-BIDI-07` | `Stage 1` | `X1..X8` passes 200+ deep-nesting edge vectors around depths `124`, `125`, `126`, `127`, and `500` (interleaved `RLI` + `RLE` + `PDF` + `PDI` under `overflow_isolate_count > 0`); expected levels come from the reference. |
| `AT-BIDI-08` | `Stage 1` | Zero-deletion `X9` preserves exact UTF-8 byte offsets for every surviving and `X9`-removed character across multi-byte 2/3/4-byte UTF-8 inputs. |
| `AT-BIDI-09` | `Stage 1` | `W1..W7` match the reference on every sequence of up to 4 classes drawn from `L R AL EN ES ET AN CS NSM ON BN LRI PDI`, at both paragraph levels (generated, about 62,000 cases), which covers the isolate-boundary `NSM -> ON`, `AL -> AN -> R` and chained `ET` cases. |
| `AT-BIDI-10` | `Stage 2` | `BD16`/`N0` passes canonical-equivalence bracket pairs (`U+2329` opened, `U+3009` closed), `63`-deep valid nesting, `64`-deep per-IRS stack-full stop (no pairs at all in that IRS, including ones closed before the overflow) without poisoning subsequent IRSes, and bracket-attached `NSM` propagation with and without a `BN` between bracket and mark; expected levels come from the reference. `N0` on 63-deep nests repeated to 10,000 and 100,000 brackets scales with a ratio `<= 12`. |
| `AT-BIDI-11` | `Stage 2` | `I1..I2` resolves levels strictly within `0..126` with zero arithmetic overflow, checked exhaustively over every (level `0..125`, resolved class) pair; the `analyze_paragraph` driver returns the reference's levels on 2,000 generated paragraphs and its `paragraph_level_runs` tile the requested range exactly. |
| `AT-BIDI-12` | `Stage 2` | Multi-line `reorder_line` (`L1` + `L2`) resets trailing whitespace/isolates at arbitrary soft word-wrap boundaries without mutating paragraph `resolved_levels[]`: for 1,000 generated mixed paragraphs, each cut into two lines at every code-point boundary, both lines' levels and visual order equal the reference's for that break, `paragraph_level_runs` is unchanged afterwards, and no line run crosses a paragraph level run. |
| `AT-BIDI-13` | `Stage 2` | **HarfBuzz Handoff Gate**: Every `BidiRun` in `visual_runs[]` is ordered visually left-to-right across the line while `utf8[run.byte_start .. run.byte_end]` remains in strictly ascending logical order (`0` double-reversal defects on mixed English + Arabic + Hebrew sentences), and every byte of the line lies in exactly one run. |
| `AT-BIDI-14` | `Stage 2` | On 500 generated mixed-direction lines, with every code-point boundary a caret stop and every unit one cell wide: (a) `caret_edges` at each offset equals the two edges derived from the reference's visual order, and `is_split` is true exactly where they differ in position; (b) from the leftmost visual stop, `caret_step_visual` to the right visits `n + 1` distinct stops in increasing `x`, and to the left retraces them exactly; (c) `caret_from_hit` for each unit and half, followed by `caret_edges`, puts an edge on the hit side of that unit; (d) for every `[lo, hi)`, `selection_spans` covers exactly the selected bytes, each once. |
| `AT-BIDI-15` | `Stage 2` | `trojan_source_suite.py` runs reproducers written in this repository for the three published `CVE-2021-42574` techniques (commenting-out, early-return, stretched-string) in Nitpick, C and Python syntax: `audit_trojan_source` flags `100%` of them, each `SpoofDiag` offset being that of a control character, with `0` findings on 200 lines of Hebrew and Arabic comments and string literals that use no controls or only isolates balanced inside one literal. Under `analyze_code_line` every reproducer's spans appear in ascending logical order from left to right, including a string holding a stray `PDI` and two adjacent RTL tokens. |
| `AT-BIDI-16` | `Stage 3` | **Unicode 18.0.0 `BidiTest.txt` Gate**: `bidi_conformance_runner` passes **`100.00%` of all `770,241` expanded `(class_sequence, mode)` test cases** (`0` skipped rows) of the SHA-256-pinned file; the rows are fed as class arrays. |
| `AT-BIDI-17` | `Stage 3` | **Unicode 18.0.0 `BidiCharacterTest.txt` Gate**: `bidi_conformance_runner` passes **`100.00%` of all `91,707` concrete codepoint/bracket test cases** (`0` skipped rows) — **861,948 / 861,948 total official conformance pass!** |
| `AT-BIDI-18` | `Stage 3` | Full `npktext-bidi` library compiles `--extra-picky=no-wildx` with `0` floating-point instructions and `0` recursion (checked on the emitted LLVM IR: no `float` or `double` operand, no cycle in the call graph), `0` NIKOS errors/warnings on each public entry point's harness, and 100% agreement with the reference, in levels (`X9`-removed positions ignored) and visual order, on 50,000 generated UTF-8 paragraphs of 1 to 2,000 code points drawn from one representative per class, every bracket and its canonical equivalent, and every control. If `libfribidi` is installed the same paragraphs also go through `fribidi_get_par_embedding_levels_ex` with this library's classes and bracket types; disagreements are listed and triaged against UAX #9 but do not fail the gate, and the step reports itself skipped when the library is absent. |
| `AT-BIDI-19` | `Stage 3` | **Long paragraphs, limits and lifecycle.** (a) `analyze_paragraph` + `reorder_line` over the whole paragraph satisfy `T(1,000,000) / T(100,000) <= 12` code points (median of 5) for each family: alternating Hebrew and Latin words; 63-deep bracket nests repeated; 2,000 neutrals before each bracket pair; `ET` runs around `EN`; isolates and embeddings alternating to depth 125 and beyond; a level change at every character. (b) On those inputs the session counters show retained bytes `<= 2 x bytes + bytes / 16 + 4096` and scratch `<= 24 x code points + 4096`. (c) A 64 MiB ASCII paragraph analyses with both counters unchanged, `reorder_line` on any range returns one run, and the pure-LTR path on 1 MiB of ASCII is at least 10 times faster than the full pipeline on 1 MiB of alternating Hebrew and Latin words. (d) A paragraph of `max_para_bytes + 1` bytes holding one Hebrew letter fails with `BidiParaTooLong` and leaves the counters unchanged. (e) A released `ParaId` and a superseded `LineId` give `BidiStaleHandle`; analysing and releasing one paragraph 10,000 times leaves the scratch high-water mark where the first round put it. |

---

## 7. Live-Verified Phase-0 Seed (`src/seed/npktext_bidi_seed.npk`)

The following Phase-0 seed was compiled and verified live against `npkc` (`--extra-picky=no-wildx`, `27` obligation rows emitted, static zero-libc ELFs at `-O0` and `-O2` both exiting `0`) and NIKOS-clean (`ikos-analyzer` with `var-pack-dbm-congruence`: **`83` checks: `23` ok, `60` unreachable, `0` errors, `0` warnings**). This covers the calls the harness makes with fixed arguments, not every input, and NIKOS does not model Nitpick traps such as `IntOverflow`; discharge `npkc --obligations` for those.

This is the seed as Phase 0 left it. Since `WP-01` the file imports `BidiClass` and `UAX9_MAX_DEPTH` from `src/contracts/bidi_types.npk`, with the same counts. `DirStatusEntry` and the two stack sizes, which the seed did not use, come with `WP-06` and `WP-09`.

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
