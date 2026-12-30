#!/usr/bin/env bash
# scripts/ci.sh — npktext-bidi full gate driver.
# Runs the Phase-0 seed, plan checker, every landed WP suite (AT-BIDI-01..19) and the NIKOS gate.
# NIKOS is required locally; set NPKTEXT_BIDI_ALLOW_NO_NIKOS=1 on hosted runners where IKOS/NIKOS
# is not installed (all -O0/-O2 functional, conformance, scaling and IR float/recursion gates still run).
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

allow_no_nikos="${NPKTEXT_BIDI_ALLOW_NO_NIKOS:-0}"
has_nikos=0
if command -v "${IKOS_PP:-ikos-pp}" >/dev/null 2>&1 && command -v "${IKOS_ANALYZER:-ikos-analyzer}" >/dev/null 2>&1; then
    has_nikos=1
fi
if (( ! has_nikos )) && [[ "$allow_no_nikos" != "1" ]]; then
    echo "[ci] FAIL: ikos-pp / ikos-analyzer not found (set NPKTEXT_BIDI_ALLOW_NO_NIKOS=1 on hosted runners)" >&2
    exit 1
fi

run_step() {
    local idx="$1" total="$2" label="$3"
    shift 3
    echo "=== [$idx/$total] $label ==="
    "$@"
}

TOTAL=19
if (( has_nikos )); then
    run_step 1 "$TOTAL" "Phase-0 seed (AT-BIDI-01, AT-BIDI-03)" bash scripts/verify_seed.sh --require-nikos
else
    run_step 1 "$TOTAL" "Phase-0 seed (AT-BIDI-01; NIKOS skipped)" bash scripts/verify_seed.sh
fi
run_step  2 "$TOTAL" "Plan & BidiClass checker (AT-BIDI-02)"  python3 -B tests/check_npktext_bidi_plan.py
run_step  3 "$TOTAL" "WP-01 session & contracts"              python3 -B tests/wp01_session/wp01_session.py
run_step  4 "$TOTAL" "WP-02 UTF-8 & pure-LTR (AT-BIDI-04)"    python3 -B tests/wp02_utf8/wp02_utf8.py
run_step  5 "$TOTAL" "WP-03 UCD tables & 861,948 oracle"      python3 -B tests/wp03_ucd_reference/wp03_ucd_reference.py
run_step  6 "$TOTAL" "WP-04 1,114,112 UCD lookup (AT-BIDI-05)" python3 -B tests/wp04_ucd/wp04_ucd.py
run_step  7 "$TOTAL" "WP-05 P1-P3 & FSI (AT-BIDI-06)"         python3 -B tests/wp05_p1_p3/wp05_p1_p3.py
run_step  8 "$TOTAL" "WP-06 X1-X8 explicit (AT-BIDI-07)"      python3 -B tests/wp06_x1_x8/wp06_x1_x8.py
run_step  9 "$TOTAL" "WP-07 X9-X10 IRS (AT-BIDI-08)"          python3 -B tests/wp07_x9_x10/wp07_x9_x10.py
run_step 10 "$TOTAL" "WP-08 W1-W7 weak (AT-BIDI-09)"          python3 -B tests/wp08_w1_w7/wp08_w1_w7.py
run_step 11 "$TOTAL" "WP-09 BD16/N0-N2 brackets (AT-BIDI-10)" python3 -B tests/wp09_n0_n2/wp09_n0_n2.py
run_step 12 "$TOTAL" "WP-10 I1-I2 & driver (AT-BIDI-11)"      python3 -B tests/wp10_i1_i2/wp10_i1_i2.py
run_step 13 "$TOTAL" "WP-11 L1/L2 wrapped lines (AT-BIDI-12)" python3 -B tests/wp11_l1_l2/wp11_l1_l2.py
run_step 14 "$TOTAL" "WP-12 line_runs & L4 mirrors (AT-BIDI-13)" python3 -B tests/wp12_runs_l4/wp12_runs_l4.py
run_step 15 "$TOTAL" "WP-13 split caret & visual step (AT-BIDI-14 a,b)" python3 -B tests/wp13_caret/wp13_caret.py
run_step 16 "$TOTAL" "WP-14 hit-test & selection spans (AT-BIDI-14 c,d)" python3 -B tests/wp14_selection/wp14_selection.py
run_step 17 "$TOTAL" "WP-15+16 Trojan Source & HL4 code mode (AT-BIDI-15)" python3 -B tests/trojan_source_suite.py
run_step 18 "$TOTAL" "WP-17 Unicode 18.0.0 861,948 conformance, 50k diff & scaling (AT-BIDI-16..19)" python3 -B tests/verify_ucd_conformance.py

if (( has_nikos )); then
    run_step 19 "$TOTAL" "NIKOS gate controls (53 faults + all programs)" python3 -B tests/nikos_gate.py
    echo "[ci] $TOTAL/$TOTAL GATES GREEN"
else
    echo "=== [19/$TOTAL] NIKOS gate controls: SKIPPED (NPKTEXT_BIDI_ALLOW_NO_NIKOS=1) ==="
    echo "[ci] 18/$TOTAL GATES GREEN (1 SKIPPED: NIKOS; per-WP NIKOS harnesses also skipped)"
fi
