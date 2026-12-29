#!/usr/bin/env bash
# scripts/verify_nikos.sh [--record [--domains a,b]] [program.npk | program.ll] [entry-point]
# Defaults to the manifest entry and its nikos_proof_harness. Only paths
# reachable from the selected entry are checked. An entry returns int32 and has
# one `pass 0i32`, its last statement. Nitpick trap obligations are separate
# from NIKOS (`npkc --obligations`).
#
# nikos_gate.py prepares the IR (its header says why npkc's IR cannot be
# analyzed as it is) and gives the verdict. The gate fails on a definite error,
# on an analysis that does not reach the end of the harness, and on any check
# no domain proves, unless tests/nikos_unproven.json records it. "SAFE" is
# printed only when every check is proven.
#
# Domains: `interval` always, and the manifest's domain on the same bitcode. A
# check is proven when either proves it. The manifest's domain takes too long
# on some large programs, so --record can leave it out for one of them:
#   scripts/verify_nikos.sh --record --domains interval program.npk
#
# The passes leave out instcombine. It rewrites `i + 7` as `i | 7`, and NIKOS then
# loses the relation between i and the length that the bounds check compares it
# with. jump-threading is there for `if (a || b) { return }`: npkc keeps such a
# condition as a flag in memory, and NIKOS would not learn that neither holds
# behind it.
#
# NIKOS_KEEP=DIR keeps the analyzed IR and the results as DIR/PROGRAM.ENTRY.ll and
# .DOMAIN.db, to find in them what no harness reaches.
#
# Limit: sroa runs before NIKOS and deletes a store past the end of a stack
# array that nothing reads. npkc guards every index, so its output has no such
# store without a trap in front of it.
set -euo pipefail
die() { echo "[verify_nikos] FAIL: $*" >&2; exit 1; }
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${LLVM_BIN:-/usr/lib/llvm-20/bin}:$PATH:$HOME/.local/bin"
pp="${IKOS_PP:-ikos-pp}"
analyzer="${IKOS_ANALYZER:-ikos-analyzer}"
if ! command -v "$pp" >/dev/null || ! command -v "$analyzer" >/dev/null; then
  if [[ "${NPKTEXT_BIDI_ALLOW_NO_NIKOS:-0}" == "1" ]]; then
    echo "[verify_nikos] SKIPPED (NPKTEXT_BIDI_ALLOW_NO_NIKOS=1, no ikos-pp/ikos-analyzer): $*"
    exit 0
  fi
  command -v "$pp" >/dev/null || die "ikos-pp not found (set IKOS_PP)"
  die "ikos-analyzer not found (set IKOS_ANALYZER)"
fi
record_file="${NIKOS_RECORD:-$scripts/../tests/nikos_unproven.json}"

usage="usage: scripts/verify_nikos.sh [--record [--domains a,b]] [program.npk | program.ll] [entry-point]"
baseline=0 record=() domains="" rewritten=""
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    # verify_seed.sh additionally needs the original Phase-0 counts for the
    # npkgui roadmap generator.
    --seed) baseline=1 ;;
    # For tests/npkc_prepared.py: writes the program that NIKOS would analyze, to be run.
    --rewrite) [[ -n "${2:-}" ]] || die "$usage"; rewritten="$2"; shift ;;
    --record) record=(--record) ;;
    --domains) [[ -n "${2:-}" ]] || die "$usage"; domains="${2//,/ }"; shift ;;
    *) die "$usage" ;;
  esac
  shift
done
(( $# <= 2 )) || die "$usage"
[[ -z "$domains" || ${#record[@]} -gt 0 ]] || die "--domains goes with --record"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
case "${1:-}" in
  *.ll) ir="$1" ;;
  *) ir="$("$scripts/build.sh" --ir-only -o "$work" "${@:1:1}").ll" ;;
esac
[[ -f "$ir" ]] || die "$ir not found"
name="$(basename "$ir" .ll)"
entry="${2:-}"
if [[ -z "$entry" ]]; then
  mapfile -t entries < <(sed -nE 's/^define .*@"?(([A-Za-z0-9_$.:]+\.)?nikos_proof_harness)"?\(.*/\1/p' "$ir")
  [[ -z "$rewritten" || ${#entries[@]} -gt 0 ]] || entries=(main)     # a command line tool has none
  (( ${#entries[@]} == 1 )) || die "$name needs exactly one nikos_proof_harness or an explicit entry point"
  entry="${entries[0]}"
fi
read -r pinned llvm recorded < <(python3 -I - "$scripts/../nitpick.toml" "$record_file" "$name" <<'PY'
import json, sys, tomllib
with open(sys.argv[1], "rb") as f:
    manifest = tomllib.load(f)
with open(sys.argv[2]) as f:
    record = json.load(f)
print(manifest["verify"]["nikos"]["domain"], manifest["toolchain"]["llvm"], *record.get(sys.argv[3], {}).get("domains", []))
PY
)
domains="${domains:-${recorded:-interval $pinned}}"
version="$(opt --version)"
[[ " ${version%%$'\n'*} " == *" $llvm "* ]] || die "opt must be LLVM $llvm (set LLVM_BIN)"

# -allow-dbg-mismatch: `name` gives the values debug types that match nothing.
run_nikos() { # domain, bitcode, database, log
  "$analyzer" -allow-dbg-mismatch -d="$1" -a=boa -a=dbz -a=nullity -a=prover \
    --display-checks=fail --entry-points="$entry" "$2" -o "$3" >"$4" 2>&1 \
    || { tail -n 20 "$4" >&2; die "ikos-analyzer failed on $name ($1)"; }
}

python3 -I "$scripts/nikos_gate.py" prepare ${rewritten:+--run} "$ir" "$work/ready.ll" "$entry"
opt --passes='function(sroa,early-cse,jump-threading,early-cse,simplifycfg,lower-switch),dce' "$work/ready.ll" -o "$work/ready.bc"
"$pp" -opt=basic "$work/ready.bc" -o "$work/plain.bc"
opt -S --passes=verify "$work/plain.bc" -o "$work/plain.ll"
python3 -I "$scripts/nikos_gate.py" refresh "$work/plain.ll" "$work/fresh.ll"
[[ -z "$rewritten" ]] || { cp "$work/fresh.ll" "$rewritten"; exit 0; }
# One line number per instruction, so that a check has the same name in every run,
# and a name per value, which nikos_gate.py needs.
opt --passes=debugify -debugify-level=location+variables -S "$work/fresh.ll" -o "$work/numbered.ll" \
  2>"$work/debugify.log" \
  || { cat "$work/debugify.log" >&2; die "debugify failed on $name"; }
python3 -I "$scripts/nikos_gate.py" name "$work/numbered.ll" "$work/pp.ll"
opt --passes=verify "$work/pp.ll" -o "$work/pp.bc"
jobs=() results=()
for domain in $domains; do
  run_nikos "$domain" "$work/pp.bc" "$work/$domain.db" "$work/$domain.log" &
  jobs+=($!) results+=("$domain=$work/$domain.db")
done
failed=0
for job in "${jobs[@]}"; do wait "$job" || failed=1; done
(( failed == 0 )) || exit 1
if [[ -n "${NIKOS_KEEP:-}" ]]; then
  cp "$work/pp.ll" "$NIKOS_KEEP/$name.$entry.ll"
  for domain in $domains; do cp "$work/$domain.db" "$NIKOS_KEEP/$name.$entry.$domain.db"; done
fi
python3 -I "$scripts/nikos_gate.py" judge "${record[@]}" "$record_file" "$name" "$entry" "${results[@]}"

# The Phase-0 counts describe npkc's IR as it is, with the loops cut short, so
# they are a fixed reference to compare with, not a proof.
if (( baseline )); then
  opt --passes='sroa,early-cse,correlated-propagation' "$ir" -o "$work/seed.bc"
  "$pp" -opt=basic "$work/seed.bc" -o "$work/seed.pp.bc"
  run_nikos "$pinned" "$work/seed.pp.bc" "$work/seed.db" "$work/seed.log"
  read -r ok unreachable bad < <(python3 -I - "$work/seed.db" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
counts = dict(db.execute("SELECT status, COUNT(*) FROM checks GROUP BY status"))
print(counts.pop(0, 0), counts.pop(3, 0), sum(counts.values()))
PY
)
  (( bad == 0 && ok > 0 )) || { tail -n 20 "$work/seed.log" >&2; die "$name (seed): $bad warnings or errors, $ok ok"; }
  echo "[verify_seed] $name: Phase-0 NIKOS counts: $((ok + unreachable)) checks, $ok ok, $unreachable unreachable, 0 warnings, 0 errors"
fi
