# npktext-bidi

Unicode 18.0.0 Bidirectional Algorithm (UAX #9, Revision 52) engine, split-caret / visual-selection geometry,
and CVE-2021-42574 Trojan Source defense for the npk GUI stack, written in [Nitpick](../nitpick) without libc
or C libraries.

It is a leaf library with zero runtime dependencies, zero floating-point operations, zero recursion, and an
18,448-byte static RODATA UCD trie (`DerivedBidiClass`, `BidiBrackets`, `BidiMirroring`) requiring no runtime
initialization.

## Features

| Capability | Port | Description |
| :--- | :--- | :--- |
| Session & limits | `PORT-BIDI-01` | Reusable `BidiSession` arena (`2 B/byte` retained, `24 B/cp` scratch), generational `ParaId` / `LineId`, explicit quotas (`BidiLimits`), `session_trim` |
| Unicode 18.0.0 UCD lookup | `PORT-BIDI-03` | `O(1)` 3-stage static RODATA trie (`18,448` bytes total) for all `1,114,112` code points: `Bidi_Class`, `Bidi_Paired_Bracket_Type`, `Bidi_Mirrored`, and `Bidi_Mirroring_Glyph` |
| Pure-LTR fast path | `PORT-BIDI-02` | `uint64` SWAR pre-scan skipping `X1..I2` in `O(1)` memory (`0` retained bytes, `0` scratch bytes, exempt from `max_para_bytes`) for pure left-to-right text |
| Full UAX #9 rev 52 pipeline | `PORT-BIDI-04..07` | `P1` paragraph breaks, `O(N)` isolate pre-linking (`BD9`/`P2`/`P3`/`FSI`), `X1..X8` 125-depth explicit stack, zero-deletion `X9`, `BD13` isolating run sequences (`X10`), `W1..W7`, per-IRS 63-slot `BD16`/`N0` + canonical equivalence (`U+2329`/`U+3008`, `U+232A`/`U+3009`), `N1..N2`, `I1..I2`, wrapped-line `L1` reset, `L2` run reversal, and `L4` mirror iterator |
| Shaper handoff | `PORT-BIDI-07` | `line_runs` emits visual-order `BidiRun`s with strictly ascending logical UTF-8 slices (`[byte_start, byte_end)`), preventing double reversal with `npktext-shape` |
| Caret & selection | `PORT-BIDI-08` | `caret_edges` (primary/secondary split caret), `caret_step_visual`, `caret_from_hit`, and non-contiguous `selection_spans` in visual run order |
| Trojan Source & HL4 code mode | `PORT-BIDI-09` | Stateless `audit_trojan_source` (`SPOOF_*` diagnostics) and `analyze_code_line` isolating each lexer token into its own UAX #9 segment (`HL4`) in strictly ascending token order |

## Use

Import the unified public facade by relative path from a sibling checkout:

```nitpick
use "../../npktext-bidi/src/api/npktext_bidi_api.npk".*;

func:layout_line = int64(fixed uint8[]:utf8, BidiRun[]:out) never fails {
    BidiSession:s = raw session_init(BIDI_DEFAULT_LIMITS);
    Result<ParaId>:rp = analyze_paragraph(@s, utf8, ParagraphDir.AutoLtr);
    if (rp.is_error) { pass -1i64; }
    Result<LineId>:rl = reorder_line(@s, rp.value, 0i64, utf8.len);
    if (rl.is_error) {
        discard(release_paragraph(@s, rp.value));
        pass -1i64;
    }
    Result<int64>:rn = line_runs(@s, rl.value, 0i64, out);
    discard(release_paragraph(@s, rp.value));
    if (rn.is_error) { pass -1i64; }
    pass rn.value;
};
```

Public entry points exported by [npktext_bidi_api.npk](src/api/npktext_bidi_api.npk) (frozen in section 3.3 of the
[blueprint](research/NPKTEXT-BIDI-MASTER-BLUEPRINT.md)):

- **Session (`PORT-BIDI-01`):** `session_init`, `session_trim`
- **UCD (`PORT-BIDI-03`):** `lookup_bidi_props`, `lookup_bidi_class`, `lookup_mirror_cp`
- **Paragraph & wrapped lines (`PORT-BIDI-07`):** `next_paragraph_break`, `analyze_paragraph`, `release_paragraph`,
  `paragraph_level`, `paragraph_flags`, `paragraph_level_runs`, `reorder_line`, `line_run_count`, `line_runs`,
  `mirror_iter_init`, `mirror_iter_next`, `line_run_mirrors`
- **Caret & selection (`PORT-BIDI-08`):** `caret_edges`, `caret_from_hit`, `caret_step_visual`, `selection_spans`
- **Security & HL4 code mode (`PORT-BIDI-09`):** `analyze_code_line`, `audit_trojan_source`

What to know before relying on it:

- **Errors leave the session unchanged.** `BidiParaTooLong` (over `max_para_bytes` or `max_scratch_bytes`, never raised
  for pure-LTR text), `BidiNoSlot` (`max_live_paragraphs` reached), `BidiStaleHandle` (released `ParaId` or superseded
  `LineId`), and `BidiBadRange` (out-of-bounds, mid-codepoint offset, `lo > hi`, or unsorted/overlapping spans or stops).
- **One active line per session.** `reorder_line` stores runs in the session scratch arrays; any later `reorder_line`,
  `analyze_paragraph`, `analyze_code_line`, `release_paragraph`, or `session_trim` invalidates the previous `LineId`.
- **Ill-formed UTF-8 is replaced, not rejected.** Decoding follows WHATWG replacement mode (`U+FFFD`, class `ON`),
  preserving exact byte ranges.
- **Threads.** A `BidiSession` is single-threaded; sessions share only the immutable RODATA tables.

## Native conformance & benchmark runner

`scripts/build.sh -o DIR src/bin/bidi_conformance_runner.npk` builds `DIR/bidi_conformance_runner.O2`:

```text
bidi_conformance_runner biditest  <path/to/BidiTest.txt>
bidi_conformance_runner chartest  <path/to/BidiCharacterTest.txt>
bidi_conformance_runner diff      <in.bin> <out.bin>
bidi_conformance_runner stress
```

## Conformance, scaling & speed

Measured with `-O2` on x86_64 Linux (Intel Xeon Gold 6146) against SHA-256-pinned Unicode 18.0.0 UCD data:

- **Official Unicode 18.0.0 conformance (`AT-BIDI-16`, `AT-BIDI-17`):**
  - `BidiTest.txt`: **770,241 / 770,241** (`100.00%`, `0` skipped) in `~0.83 s`
  - `BidiCharacterTest.txt`: **91,707 / 91,707** (`100.00%`, `0` skipped; `-O0` and `-O2` parity) in `~0.25 s`
  - **Total: 861,948 / 861,948 passed**
- **Generated-vector differential (`AT-BIDI-18`):**
  - **50,000 / 50,000** seeded UTF-8 paragraphs (`1..2,000` code points covering all 23 classes, all 130 brackets plus
    canonical equivalents `U+2329`/`U+3008` & `U+232A`/`U+3009`, and all 15 bidi/format controls): **100.00%** agreement
    with `tests/uax9_reference.py` in levels and visual order (`1.7 s` native `-O2`).
  - Against GNU FriBidi `1.0.16` (`libfribidi.so.0`, using the same Unicode 18.0.0 classes and brackets): `4,559/50,000`
    disagreements, all triaged against UAX #9 rev 52 to two known FriBidi `1.0.16` bugs (`FSI` lookahead scanning past
    its matching `PDI` as in `FSI AN PDI FSI R`, and `BD16`/`N0` dropping bracket pairs after `bracket + NSM` as in
    `[ NSM ( R ) ! R`).
- **Linear `O(N)` scaling & memory bounds (`AT-BIDI-19`, median of 5 runs):**

| Family | `100,000` cp | `1,000,000` cp | Ratio (`<= 12x`) | Retained (1M) | Scratch (1M) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Alternating Hebrew & Latin words | 8.7 ms | 89.4 ms | 10.26x | 2,800,000 B | 24,000,024 B |
| 63-deep bracket nests repeated | 9.7 ms | 101.3 ms | 10.43x | 2,015,744 B | 24,000,024 B |
| 2,000 neutrals before each bracket pair | 7.9 ms | 81.6 ms | 10.32x | 2,001,024 B | 24,000,024 B |
| `ET` runs around `EN` | 7.3 ms | 74.6 ms | 10.27x | 2,020,096 B | 24,000,024 B |
| Isolates & embeddings to depth 140 (> 125) | 26.7 ms | 267.6 ms | 10.01x | 5,978,624 B | 24,000,024 B |
| Level change at every character (1M runs) | 9.7 ms | 98.8 ms | 10.17x | 3,000,064 B | 24,000,024 B |

- **Pure-LTR fast path:** 64 MiB ASCII paragraph analyzes in `~9.7 ms` (`~6.8 GB/s`) with `0` retained bytes, `0` scratch
  bytes, and `1` LTR run on any range. On 1 MiB, the pure-LTR fast path (`0.068 ms`) is **`~930x`** faster than the full
  pipeline on 1 MiB of alternating Hebrew and Latin words (`63.6 ms`, floor `>= 10x`).
- **Limits & steady-state lifecycle:** `max_para_bytes + 1` bytes with a single Hebrew letter returns `BidiParaTooLong`
  without changing session counters; released `ParaId` and superseded `LineId` return `BidiStaleHandle`; 10,000
  consecutive analyze + reorder + release rounds keep both scratch and retained high-water marks constant after round 1.

## Tests & formal verification

`scripts/fetch_ucd_18_tests.sh` downloads and SHA-256-verifies the six pinned Unicode 18.0.0 UCD files (cached under
`~/.cache/npktext-bidi/ucd-18.0.0`). `scripts/ci.sh` runs all 19 verification gates (Phase-0 seed, plan/ownership check,
WP-01 through WP-17 suites covering `AT-BIDI-01..19`, and the 53-fault NIKOS gate control suite):

```bash
bash scripts/fetch_ucd_18_tests.sh
bash scripts/ci.sh
```

Whole-library static & formal audit results (`--extra-picky=no-wildx`):

- **LLVM IR (`AT-BIDI-18`):** all `128` functions across all `17` library modules contain `0` floating-point
  instructions, `0` indirect calls, `0` recursion, and `0` `=>! wild` casts.
- **NIKOS static analysis (`AT-BIDI-03`, `AT-BIDI-18`):** `31 / 31` `nikos_*` harnesses across all `16` test programs
  prove `SAFE` with `0` errors, `0` warnings, and `0` unproven places (`tests/nikos_unproven.json` is empty for every
  program), reaching **`2,006 / 2,006`** (`100.00%`, `0` unreached) memory accesses and divisions across all `128 / 128`
  library functions.
- **Z3 obligations (`npkc --obligations`, Z3 `4.16.0`):** `408 / 826` rows discharged statically — including `100%` of
  `div-zero` (`6/6`), `div-min` (`6/6`), and `shift-range` (`1/1`) — with the remaining `418` caller-dependent rows
  keeping their compiler-emitted runtime checks.
