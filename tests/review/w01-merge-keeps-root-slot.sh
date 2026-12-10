#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Writer regression (spec 038 T025, found by the 3000-operation kernel
# sequence on 3.14): a folder made and folders removed in one transaction.
# The new folder's object table row gets its table root's digest at the
# commit through a slot on the object table leaf; the removals merged
# that leaf away and the slot was dropped with it, so the commit left the
# row with its provisional reference: "table 0x...: page at LCN ... has a
# bad checksum" on the next mount, strict 3 errors. Now the slot follows
# the row to the page the merge moved it to (fix_orphan(), fix_follow()).
# A fresh 3.14 volume, 600 folders, unmounted; then one refs-fuse session:
# mkdir new, rmdir the last 150 folders, unmount: strict clean, new there.
# Usage: w01-merge-keeps-root-slot.sh [BUILD_DIR]
# Exit: 0 clean, 1 a difference, 77 no FUSE.
set -u
root=$(cd "$(dirname "$0")/../.." && pwd)
b=${1:-$root/userspace/build/test}
[[ -x $b/refs-fuse && -x $b/mkfs.refs && -x $b/refs-info && -x $b/refs-ls ]] || exit 77
[[ -c /dev/fuse ]] && command -v fusermount3 >/dev/null || exit 77
tmp=$(mktemp -d)
m=$tmp/m
mkdir "$m"
trap 'mountpoint -q "$m" && fusermount3 -u "$m"; rm -rf "$tmp"' EXIT
img=$tmp/v.raw
"$b/mkfs.refs" -q -V 3.14 -c 4096 --size $((2 << 30)) "$img" || exit 1
"$b/refs-fuse" -o rw,experimental_write "$img" "$m" || exit 77
for i in $(seq 0 599); do
	mkdir "$m/d$i" || { echo "w01: mkdir d$i failed"; exit 1; }
done
fusermount3 -u "$m" || exit 1
# the first daemon may still hold the image for a moment after the unmount
for _ in $(seq 50); do
	"$b/refs-fuse" -o rw,experimental_write,commit=60 "$img" "$m" 2>/dev/null &&
		break
	sleep 0.2
done
mountpoint -q "$m" || { echo "w01: second mount failed"; exit 1; }
mkdir "$m/new" || { echo "w01: mkdir new failed"; exit 1; }
for i in $(seq 599 -1 450); do
	rmdir "$m/d$i" || { echo "w01: rmdir d$i failed"; exit 1; }
done
fusermount3 -u "$m" || exit 1
# its commit and clean dismount end with the daemon: wait for the image
for _ in $(seq 50); do
	"$b/refs-info" "$img" 2>/dev/null | grep -q 'Shut down cleanly: *yes' && break
	sleep 0.2
done
fail=0
if ! "$b/refs-info" --check --strict "$img" >"$tmp/strict" 2>&1; then
	echo "w01: FAIL: strict: $(grep -m3 -E 'error|checksum' "$tmp/strict")"
	fail=1
fi
"$b/refs-ls" "$img" /new >/dev/null 2>&1 ||
	{ echo "w01: FAIL: /new cannot be listed"; fail=1; }
n=$("$b/refs-ls" "$img" / 2>/dev/null | grep -c .)
[[ $n == 451 ]] || { echo "w01: FAIL: $n names in the root, 451 wanted"; fail=1; }
((fail)) || echo "w01: mkdir and 150 rmdirs in one transaction: strict clean"
exit $fail
