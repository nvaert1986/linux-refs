#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 045: old-form records of 3.4 volumes Windows upgraded.
#  - SC-001: every record of the lab upgrade pairs (F-WR-129's evidence:
#    nos34-314, nos37-314, nos34-37 m0 against m1; tr31-314.m2 against
#    up31-314.m1; s31 against up31-37.m1) that the rule covers converts
#    to Windows' own converted record, row by row (refs_wconv_lab suite,
#    REFS_CONV_PAIRS);
#  - SC-002: writer round trips on the unconverted nos34-37.m0 (3.4 to 3.7,
#    Server 2022) and nos34-314.m0 (3.4 to 3.14, Server 2025) through the
#    core executor and refs-fuse, strict-clean after every commit
#    (tests/lab/upgrade-rw.sh).
# The images are only read; the copies lie in a temporary folder.
# Exit: 0 pass, 1 a finding, 77 no lab images or tools.
set -u
B=${1:-userspace/build/test}
U=${REFS_UPGRADE_DIR:-/mnt/vm/linux-refs/upgrade}
T=${REFS_SUFF22_TR:-/mnt/vm/linux-refs/suff22/tr}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
kunit=$repo/userspace/build/refs-kunit
[[ -x $kunit && -x $B/refs-wstep ]] || exit 77
[[ -f $U/nos34-37.m0.raw && -f $U/nos34-314.m0.raw ]] || exit 77
tmp=$(mktemp -d "${TMPDIR:-/tmp}/s045.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
pairs=$tmp/pairs.txt
: > "$pairs"
add() { [[ -f $1 && -f $2 ]] && echo "$1 $2" >> "$pairs"; }
add "$U/nos34-314.m0.raw" "$U/nos34-314.m1.raw"
add "$U/nos37-314.m0.raw" "$U/nos37-314.m1.raw"
add "$U/nos34-37.m0.raw" "$U/nos34-37.m1.raw"
add "$T/tr31-314.m2.raw" "$U/up31-314.m1.raw"
add "$T/s31.raw" "$U/up31-37.m1.raw"
rc=0
out=$(REFS_TEST_SUITES=refs_wconv_lab REFS_CONV_PAIRS=$pairs "$kunit" 2>&1)
echo "$out" | grep -E '# (all pairs|.*refused [0-9])'
echo "$out" | grep -q '^ok 1 refs_wconv_lab' || { echo "$out" | tail -20; rc=1; }
"$repo/tests/lab/upgrade-rw.sh" "$B" "$tmp/rw" \
	"$U/nos34-37.m0.raw" 3.7u "$U/nos34-314.m0.raw" 3.14u || rc=1
exit "$rc"
