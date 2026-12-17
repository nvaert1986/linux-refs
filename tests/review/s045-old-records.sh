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
#  - 4Kn (F-WR-129 "4Kn", 4096-byte sectors, 4 KiB clusters): the pairs
#    k34-37, k34-314, k37-314 m0 against m1 in SC-001, and the round trips
#    on their m0 images, when REFS_K4N_DIR holds the volumes
#    (tests/lab/k4n-extract.sh makes them from the lab captures).
#  - 4Kn at 64 KiB clusters (F-WR-129 "4Kn at 64 KiB clusters"): the pairs
#    k34-37 and k34-314 m0 against m1 in SC-001, and the round trips on
#    their m0 images, when REFS_K4N64_DIR holds the volumes (k4n-extract.sh
#    on beta4/k4n64).
#  - 3.4 to 3.7 at 64 KiB clusters (F-WR-129, Server 2022): the pair
#    tr34-37k64.m2 (nothing opened) against c3437r.after (every file read)
#    in SC-001, the round trips on tr34-37k64.m2 and on refs-upgrade's U1
#    result mk34-64k-U1-to-3.7.
#  - The fifth path (F-WR-126 G-10, part F): the pair tr34-37.m2 against
#    Server 2025's tr3437-314.m2 in SC-001, and refs-upgrade's U13 result
#    of tr34-37.m2 against it (Server 2022's 0x1D0 root converted by the
#    3.7 to 3.14 rule, byte for byte), the round trips on tr3437-314.m2
#    and on the U13 results in REFS_G10_OUT
#    (/mnt/vm/linux-refs-w23-g10-out) when present.
#  - Q-120 (F-WR-129): every folder (0x38 name row kept) and file record
#    Server 2022 converted to 3.7 on the fifth path, by the 3.7 to 3.14
#    rule: lab q107 u4-srv2022 against Server 2025's mounts m2 and m3
#    (REFS_Q107_DIR, REFS_BETA4_Q120) in SC-001.
# The images are only read; the copies lie in a temporary folder.
# Exit: 0 pass, 1 a finding, 77 no lab images or tools.
set -u
B=${1:-userspace/build/test}
U=${REFS_UPGRADE_DIR:-/mnt/vm/linux-refs/upgrade}
T=${REFS_SUFF22_TR:-/mnt/vm/linux-refs/suff22/tr}
K=${REFS_K4N_DIR:-/mnt/vm/linux-refs-work/k4n-conv}
K64=${REFS_K4N64_DIR:-/mnt/vm/linux-refs-work/k4n64-conv}
P=${REFS_SUFF22_UP2:-/mnt/vm/linux-refs/suff22/up2}
C=${REFS_BETA4_C64:-/mnt/vm/linux-refs/beta4/c64}
O=${REFS_UPGRADE_OUT:-/mnt/vm/linux-refs-upgrade-out}
G=${REFS_G10_OUT:-/mnt/vm/linux-refs-w23-g10-out}
Q7=${REFS_Q107_DIR:-/mnt/vm/linux-refs/w20run/q107}
Q120=${REFS_BETA4_Q120:-/mnt/vm/linux-refs/beta4/q120}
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
for p in k34-37 k34-314 k37-314; do
	add "$K/$p.m0.raw" "$K/$p.m1.raw"
done
for p in k34-37 k34-314; do
	add "$K64/$p.m0.raw" "$K64/$p.m1.raw"
done
add "$P/tr34-37k64.m2.raw" "$C/c3437r.after.raw"
add "$T/tr34-37.m2.raw" "$P/tr3437-314.m2.raw"
add "$G/u13-tr34-37.raw" "$P/tr3437-314.m2.raw"
for m in m2 m3; do
	add "$Q7/u4-srv2022/after.raw" "$Q120/q107u4b-srv2025.$m.raw"
done
rc=0
out=$(REFS_TEST_SUITES=refs_wconv_lab REFS_CONV_PAIRS=$pairs "$kunit" 2>&1)
echo "$out" | grep -E '# (all pairs|.*refused [0-9])'
echo "$out" | grep -q '^ok 1 refs_wconv_lab' || { echo "$out" | tail -20; rc=1; }
"$repo/tests/lab/upgrade-rw.sh" "$B" "$tmp/rw" \
	"$U/nos34-37.m0.raw" 3.7u "$U/nos34-314.m0.raw" 3.14u || rc=1
if [[ -f $K/k34-37.m0.raw && -f $K/k34-314.m0.raw && -f $K/k37-314.m0.raw ]]
then
	"$repo/tests/lab/upgrade-rw.sh" "$B" "$tmp/rw4kn" \
		"$K/k34-37.m0.raw" 3.7u "$K/k34-314.m0.raw" 3.14u \
		"$K/k37-314.m0.raw" 3.14r || rc=1
fi
if [[ -f $K64/k34-37.m0.raw && -f $K64/k34-314.m0.raw ]]; then
	"$repo/tests/lab/upgrade-rw.sh" "$B" "$tmp/rw4kn64" \
		"$K64/k34-37.m0.raw" 3.7u "$K64/k34-314.m0.raw" 3.14u || rc=1
fi
if [[ -f $P/tr34-37k64.m2.raw && -f $O/mk34-64k-U1-to-3.7.img ]]; then
	"$repo/tests/lab/upgrade-rw.sh" "$B" "$tmp/rw64k" \
		"$P/tr34-37k64.m2.raw" 3.7r "$O/mk34-64k-U1-to-3.7.img" 3.7r ||
		rc=1
fi
if [[ -f $P/tr3437-314.m2.raw ]]; then
	"$repo/tests/lab/upgrade-rw.sh" "$B" "$tmp/rwg10" \
		"$P/tr3437-314.m2.raw" 3.14u || rc=1
fi
for g in "$G"/u13-*.raw; do
	[[ -f $g && $g != *-written.raw ]] || continue
	"$repo/tests/lab/upgrade-rw.sh" "$B" "$tmp/rwg10u" "$g" 3.14r || rc=1
done
exit "$rc"
