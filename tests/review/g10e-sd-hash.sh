#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# G-10 (e) (F-WR-044 "After the upgrade to 3.14", V): on 3.14 a descriptor
# row keeps the hash it was written with, a later write never rehashes
# it, and new rows get the plain hash. Checked here:
#  - refs-info --strict on Server 2025's own mounts of lab q107 (q120
#    q107u4b-srv2025 m2 and m3, where Server 2022's dedup-hashed row
#    0x1F1E5F3A stays): no error (S17 takes either rule on 3.14);
#  - refs-upgrade --to 3.14 (U13) of q107 u4-srv2022: done, the strict
#    check of the result passing (it failed S17 with exit 3 before);
#  - a read-write mount of a copy of m2 through refs-fuse, a new file and
#    folder in every top folder: every descriptor row there before is still
#    there with the same key, and the strict check has no error.
# The images are only read; the copies lie in a temporary folder.
# Exit: 0 pass, 1 a finding, 77 no lab images or tools.
set -u
B=${1:-userspace/build/test}
Q7=${REFS_Q107_DIR:-/mnt/vm/linux-refs/w20run/q107}
Q120=${REFS_BETA4_Q120:-/mnt/vm/linux-refs/beta4/q120}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
tdump=$repo/userspace/build/rb-tdump
m2=$Q120/q107u4b-srv2025.m2.raw
m3=$Q120/q107u4b-srv2025.m3.raw
u4=$Q7/u4-srv2022/after.raw
[[ -x $B/refs-info && -x $B/refs-upgrade && -x $B/refs-fuse && -x $tdump ]] ||
	exit 77
[[ -f $m2 && -f $m3 && -f $u4 ]] || exit 77
command -v fusermount3 >/dev/null && [[ -e /dev/fuse ]] || exit 77
tmp=$(mktemp -d "${TMPDIR:-/tmp}/g10e.XXXXXX") || exit 1
trap 'fusermount3 -uz "$tmp/mnt" 2>/dev/null; rm -rf "$tmp"' EXIT
fail=0

strict_clean() {
	local out

	out=$("$B/refs-info" --strict "$1" 2>&1)
	if ! grep -q 'Result: *0 errors' <<<"$out"; then
		echo "g10e: $2: strict errors"
		grep -E '^ *error' <<<"$out" | head -5
		fail=1
	fi
}

sd_rows() {
	"$tdump" "$1" 2>/dev/null | grep -o '^obj530 row [^ ]* k=[0-9a-f]*' | sort
}

strict_clean "$m2" m2
strict_clean "$m3" m3

cp --sparse=always "$u4" "$tmp/u13.raw" && chmod u+w "$tmp/u13.raw" || exit 1
if ! "$B/refs-upgrade" -y -q --to 3.14 "$tmp/u13.raw" >"$tmp/u13.out" 2>&1; then
	echo "g10e: U13 of u4-srv2022 failed"
	tail -3 "$tmp/u13.out"
	fail=1
fi
strict_clean "$tmp/u13.raw" U13
rm -f "$tmp/u13.raw"

cp --sparse=always "$m2" "$tmp/m2.raw" && chmod u+w "$tmp/m2.raw" || exit 1
sd_rows "$tmp/m2.raw" >"$tmp/before"
mkdir -p "$tmp/mnt"
if ! "$B/refs-fuse" -o rw "$tmp/m2.raw" "$tmp/mnt" 2>"$tmp/err"; then
	echo "g10e: refs-fuse -o rw of m2 refused"
	head -3 "$tmp/err"
	exit 1
fi
for d in "$tmp"/mnt/*/; do
	[[ $d == *"System Volume Information"* ]] && continue
	echo "invented test data" >"$d/g10e-new.txt" && mkdir "$d/g10e-dir" ||
		fail=1
done
fusermount3 -u "$tmp/mnt"
for _ in $(seq 1 60); do
	pgrep -f "[r]efs-fuse -o rw $tmp/m2.raw" >/dev/null || break
	sleep 0.5
done
sd_rows "$tmp/m2.raw" >"$tmp/after"
gone=$(comm -23 "$tmp/before" "$tmp/after")
if [[ -n $gone ]]; then
	echo "g10e: descriptor rows changed or gone after the write:"
	echo "$gone" | head -5
	fail=1
fi
strict_clean "$tmp/m2.raw" "m2 after the write"
echo "g10e: $(wc -l <"$tmp/before") rows before, $(wc -l <"$tmp/after") after"
exit $fail
