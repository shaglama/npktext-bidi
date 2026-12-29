#!/usr/bin/env bash
# scripts/fetch_ucd_18_tests.sh [--check]
# Puts the Unicode 18.0.0 files that the table generator and the gates read into
# ~/.cache/npktext-bidi/ucd-18.0.0 (or UCD_18_DIR) and prints that directory.
# Downloads what is missing or damaged. With --check it only looks and never uses
# the network, which is how tests find the files.
#
# Each file must have the SHA-256 below. The two conformance files must also have
# as many cases as AT-BIDI-16 and AT-BIDI-17 name, so a new pin cannot quietly
# shrink them. A row of BidiTest.txt is one case for each paragraph direction in
# its bit set.
set -euo pipefail
die() { echo "[fetch_ucd] FAIL: $*" >&2; exit 1; }
[[ $# == 0 || ( $# == 1 && "$1" == --check ) ]] || die "usage: scripts/fetch_ucd_18_tests.sh [--check]"
base=https://www.unicode.org/Public/18.0.0/ucd
directory="${UCD_18_DIR:-$HOME/.cache/npktext-bidi/ucd-18.0.0}"

has_digest() { # FILE SHA-256
  [[ -f "$1" && "$(sha256sum <"$1")" == "$2  -" ]]
}

while read -r digest file; do
  path="$directory/$file"
  if has_digest "$path" "$digest"; then continue; fi
  [[ $# == 0 ]] || die "$path is missing or damaged: run scripts/fetch_ucd_18_tests.sh"
  mkdir -p "$(dirname "$path")"
  curl --fail --silent --show-error --location --proto '=https' --retry 3 -o "$path.part" "$base/$file" || die "cannot download $base/$file"
  has_digest "$path.part" "$digest" || die "$base/$file has other bytes than the pinned ones (kept as $path.part)"
  mv "$path.part" "$path"
  echo "[fetch_ucd] $file" >&2
done <<'EOF'
9af2f882a4ab50912e388f069a673b94eacd82fa6d07d20a3ff7f3c759e905aa BidiTest.txt
045b24d2c8ab066951bd32fe8c6b4de34647f72b5b1c7df0265f24ab53573e01 BidiCharacterTest.txt
d9e23222522551348ea1ccfbb4f62efbf98982afb95840f8959c08ed992c5607 extracted/DerivedBidiClass.txt
4b3b62e4a14b84ee752808c810c602534921c09a4a1bf78cfbee566d66c125b3 BidiBrackets.txt
cd54810ebf52f0e61a730c8b9cb25975de6c85f6d788a559b416afd548923fd6 BidiMirroring.txt
0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950 UnicodeData.txt
EOF

cases="$(awk -F';' '/^[^#@]/ { n += $2 % 2 + int($2 / 2) % 2 + int($2 / 4) % 2 } END { print n + 0 }' "$directory/BidiTest.txt")"
[[ "$cases" == 770241 ]] || die "BidiTest.txt has $cases cases, not 770241"
cases="$(awk '/^[0-9A-F]/ { n++ } END { print n + 0 }' "$directory/BidiCharacterTest.txt")"
[[ "$cases" == 91707 ]] || die "BidiCharacterTest.txt has $cases cases, not 91707"
echo "$directory"
