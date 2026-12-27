Model: Neon
Date: 2026-12-27

# `shaglama/npktext-bidi` Phase-0 Bootstrap Checklist

- **Upstream Repository**: `https://github.com/shaglama/npktext-bidi` (skeleton commit `389a115e83ab196a8a9ddfa8663b2a62d91ac71f`)
- **Ecosystem Build Tier**: `Tier 0` (Linux-only)
- **Scope**: `18` Work Packages | `9` Frozen Interface Ports | `19` Acceptance Gates

## Included Blueprints
- `research/NPKTEXT-BIDI-MASTER-BLUEPRINT.md`

## Phase-0 Seeds

Each seed compiles with `npkc --extra-picky=no-wildx`, links and exits `0` at `-O0` and `-O2`. A NIKOS pass covers the calls the seed's harness makes with its fixed arguments; it does not cover every input or Nitpick's own traps (`IntOverflow`, `ShiftRange`, ...). See the header of `scripts/verify_seed.sh`.

- `src/seed/npktext_bidi_seed.npk`: NIKOS `0` errors, `0` warnings (`83` checks: `23` `Ok`, `60` `Unreachable`)

## Quick Verification Command
```bash
./scripts/verify_seed.sh                  # skips NIKOS, out loud, when it is not installed
./scripts/verify_seed.sh --require-nikos  # CI and before landing
```
