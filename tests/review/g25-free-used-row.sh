#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Q-115 G-25 (2.2, spec 041): the 2.1 writer's frees into a table 0x21 row
# without bitmap that is marked used. Windows' 3.7 volume of EXP-242
# (trep.after.raw, clean) has its format-time container (real 0x8000,
# metadata pages and file data) full: a used row without bitmap whose
# +0x16 is 0x7C. Before the fix the first delete whose clusters lay there
# failed (REFS_AQ_FREE_USED) and the mount went read-only. Through
# refs-fuse of the build in $1, on a copy: every file and folder of
# "base" deleted, then the rest of the tree; a clean unmount; the volume
# clean, refs-info --check without failure, nothing left but the stream
# folder. The allocator rows themselves are KUnit cases (refs_alloc_map
# map_free_unknown_states, refs_alloc_cls alloc_cls_free_g25).
# Exit: 0 clean, 1 a failure, 77 no lab image, refs-fuse, /dev/fuse or
# fusermount3.
set -u
B=${1:-userspace/build/test}
src=${REFS_G25_IMAGE:-/mnt/vm/linux-refs/trep/EXP-242/trep.after.raw}
[[ -x $B/refs-fuse && -x $B/refs-info && -c /dev/fuse && -f $src ]] || exit 77
command -v fusermount3 >/dev/null || exit 77
tmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/g25.XXXXXX")
trap 'fusermount3 -uz "$tmp/mnt" 2>/dev/null; rm -rf "$tmp"' EXIT
mkdir -p "$tmp/mnt"
cp --sparse=always "$src" "$tmp/v.raw" && chmod u+w "$tmp/v.raw" || exit 1
"$B/refs-fuse" -o rw "$tmp/v.raw" "$tmp/mnt" || { echo "g25: mount failed"; exit 1; }
fail=0
rm -rf "$tmp/mnt/base" 2>"$tmp/rm.err" ||
	{ echo "g25: deleting base failed: $(head -1 "$tmp/rm.err")"; fail=1; }
rm -rf "${tmp:?}"/mnt/* 2>"$tmp/rm.err" ||
	{ echo "g25: deleting the rest failed: $(head -1 "$tmp/rm.err")"; fail=1; }
left=$(find "$tmp/mnt" -mindepth 1 -maxdepth 1 ! -name .refs-streams | wc -l)
((left == 0)) || { echo "g25: $left entries left"; fail=1; }
fusermount3 -u "$tmp/mnt" || fail=1
for _ in $(seq 1 120); do
	pgrep -f "[r]efs-fuse -o rw $tmp/v.raw" >/dev/null || break
	sleep 0.5
done
"$B/refs-info" "$tmp/v.raw" | grep -q 'Shut down cleanly: *yes' ||
	{ echo "g25: not shut down cleanly"; fail=1; }
"$B/refs-info" --check "$tmp/v.raw" >"$tmp/check" 2>&1 ||
	{ echo "g25: refs-info --check:"; tail -3 "$tmp/check"; fail=1; }
grep -q 'Result: *0 failures' "$tmp/check" ||
	{ echo "g25: $(grep 'Result:' "$tmp/check")"; fail=1; }
exit $fail
