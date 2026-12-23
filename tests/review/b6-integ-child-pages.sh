#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# beta6 item 1 (docs/spec/beta6-child-page-design.md): the integrity switch
# (system.refs_integrity) of a file whose checksummed rows need child pages.
# A 96 MiB file at 4 KiB clusters has 24,576 clusters; with integrity on its
# rows carry 3,072 bytes of digests each at most (REFS_WEXT_CSUM_ROW_DIG_MAX),
# so the stream table grows past one embedded level (3.4/3.7: 376-byte root;
# 3.14: 4,040 bytes) and shrinks back on off. 2.0.0-beta5 refused both with
# EOPNOTSUPP. On 3.14, 3.7 and 3.4: on, then off, each through refs-fuse;
# after each step the image is strict clean and the bytes are unchanged.
# Then the trial bound of one switch (REFS_WTREE_DRY_STREAM_MAX, 48 table
# pages): 255 MiB on 3.14 switches, 1 GiB is refused before any change.
# Usage: b6-integ-child-pages.sh [BUILD_DIR]
# Runs in a user namespace (unshare -rm) when not root.
# Exit: 0 clean, 1 a difference, 77 no FUSE, setfattr or user namespace.
set -u
root=$(cd "$(dirname "$0")/../.." && pwd)
b=${1:-$root/userspace/build/test}
[[ -x $b/refs-fuse && -x $b/mkfs.refs && -x $b/refs-info ]] || exit 77
[[ -c /dev/fuse ]] && command -v fusermount3 >/dev/null || exit 77
command -v setfattr >/dev/null || exit 77
# system.* names need CAP_SYS_ADMIN: a user namespace of its own
if [[ $(id -u) != 0 ]]; then
	unshare -rm true 2>/dev/null || exit 77
	exec unshare -rm "$0" "$b"
fi
tmp=$(mktemp -d)
m=$tmp/m
mkdir "$m"
trap 'mountpoint -q "$m" && fusermount3 -u "$m"; rm -rf "$tmp"' EXIT
src=$tmp/src.bin
# invented data: a counter pattern, no two clusters alike
awk 'BEGIN { for (i = 0; i < 1572864; i++) printf "%063d\n", i }' >"$src"
[[ $(stat -c %s "$src") == 100663296 ]] || { echo "b6i: source size"; exit 1; }
fail=0

mnt() {
	local _
	for _ in $(seq 50); do
		"$b/refs-fuse" -o rw "$img" "$m" 2>/dev/null && return 0
		sleep 0.2
	done
	echo "b6i: $ver: mount failed"
	return 1
}

umnt() {
	local _
	fusermount3 -u "$m" || return 1
	for _ in $(seq 50); do
		"$b/refs-info" "$img" 2>/dev/null |
			grep -q 'Shut down cleanly: *yes' && return 0
		sleep 0.2
	done
	return 0
}

check() {
	if ! "$b/refs-info" --check --strict "$img" >"$tmp/strict" 2>&1; then
		echo "b6i: $ver: FAIL: strict after $1:" \
			"$(grep -m3 -E 'error|checksum' "$tmp/strict")"
		fail=1
	fi
}

for ver in 3.14 3.7 3.4; do
	img=$tmp/v-$ver.raw
	rm -f "$img"
	"$b/mkfs.refs" -q -V "$ver" -c 4096 --size $((2 << 30)) "$img" || exit 1
	mnt || exit 1
	cp "$src" "$m/f.bin" || { echo "b6i: $ver: copy failed"; exit 1; }
	umnt || exit 1
	for v in 1 0; do
		mnt || exit 1
		if ! setfattr -n system.refs_integrity -v $v "$m/f.bin"; then
			echo "b6i: $ver: FAIL: integrity $v refused"
			fail=1
		fi
		umnt || exit 1
		check "integrity $v"
		mnt || exit 1
		got=$(getfattr --only-values -n system.refs_integrity \
			"$m/f.bin" 2>/dev/null)
		[[ $got == "$v" ]] ||
			{ echo "b6i: $ver: FAIL: integrity reads '$got'"; fail=1; }
		cmp -s "$src" "$m/f.bin" ||
			{ echo "b6i: $ver: FAIL: bytes differ after $v"; fail=1; }
		umnt || exit 1
	done
	rm -f "$img"
done

# 3.14, 4 KiB: 255 MiB (85 rows of 768 clusters, at most 5 to a 16 KiB
# leaf: more than the old 16 trial pages, within the 48 of
# REFS_WTREE_DRY_STREAM_MAX) switches; 1 GiB (342 rows, more than 48
# pages) is refused with EOPNOTSUPP and nothing changes
ver=3.14
img=$tmp/v-big.raw
for mib in 255 1024; do
	# a fresh 4 GiB volume each: the 1 GiB file fits with room to spare
	# (the clusters of a deleted file come back only at a checkpoint)
	rm -f "$img"
	"$b/mkfs.refs" -q -V 3.14 -c 4096 --size $((4 << 30)) "$img" || exit 1
	mnt || exit 1
	for _ in $(seq $(((mib + 95) / 96))); do cat "$src"; done |
		head -c $((mib << 20)) >"$m/f.bin" ||
		{ echo "b6i: $mib MiB: write failed"; exit 1; }
	umnt || exit 1
	mnt || exit 1
	if setfattr -n system.refs_integrity -v 1 "$m/f.bin" 2>"$tmp/err"; then
		[[ $mib == 255 ]] ||
			{ echo "b6i: $mib MiB: FAIL: on not refused"; fail=1; }
	elif [[ $mib == 255 ]] || ! grep -q 'not supported' "$tmp/err"; then
		echo "b6i: $mib MiB: FAIL: on: $(cat "$tmp/err")"
		fail=1
	fi
	umnt || exit 1
	check "$mib MiB on"
	mnt || exit 1
	want=1
	[[ $mib == 255 ]] || want=0
	got=$(getfattr --only-values -n system.refs_integrity "$m/f.bin" \
		2>/dev/null)
	[[ $got == "$want" ]] ||
		{ echo "b6i: $mib MiB: FAIL: integrity reads '$got'"; fail=1; }
	for _ in $(seq $(((mib + 95) / 96))); do cat "$src"; done |
		head -c $((mib << 20)) | cmp -s - "$m/f.bin" ||
		{ echo "b6i: $mib MiB: FAIL: bytes differ"; fail=1; }
	if [[ $mib == 255 ]] &&
		! setfattr -n system.refs_integrity -v 0 "$m/f.bin"; then
		echo "b6i: $mib MiB: FAIL: off refused"
		fail=1
	fi
	umnt || exit 1
	check "$mib MiB off"
done
rm -f "$img"
((fail)) || echo "b6i: integrity on and off of a 96 MiB file on 3.14, 3.7, 3.4, of 255 MiB on 3.14 (1 GiB refused): strict clean"
exit $fail
