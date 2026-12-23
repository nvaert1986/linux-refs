#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# copies-itest.sh - the kernel's copy= views in a test VM (spec 056 T079,
# TR-006): the scenario of tests/tools/refs-fuse-copy-test.sh on virtio
# disks. A builder volume (layout 2 with its namespace) with one byte
# flipped in a page the listing needs is the mounted disk and view 0;
# views 1 and 2 are the good volume. Every disk is attached read-only.
# The init's copies_check() mounts without and with views, walks, checks
# the remount rule and the refusals; this script checks its results, the
# report lines in the console and that no image changed.
#
# Usage: tests/kernel/copies-itest.sh BZIMAGE
# run.sh takes the VM lock itself (shared, waiting).
set -u
bz=${1:?usage: copies-itest.sh BZIMAGE}
repo=$(cd "$(dirname "$0")/../.." && pwd)
B=$repo/userspace/build/test
work=$(mktemp -d -p /mnt/vm/linux-refs-work copies.XXXXXX) || exit 1
trap 'rm -rf "$work"' EXIT
export REFS_TEST_ANY_CONTAINER_SIZE=1

"$B/rb-write" 2 ns "$work/c1.img" &&
	cp "$work/c1.img" "$work/c2.img" &&
	cp "$work/c1.img" "$work/main.img" &&
	python3 -I -c 'import sys
f = open(sys.argv[1], "r+b"); f.seek(704512 + 0x200); b = f.read(1)
f.seek(704512 + 0x200); f.write(bytes([b[0] ^ 1]))' "$work/main.img" &&
	cp "$work/main.img" "$work/c0.img" || { echo "copies-itest: FAIL: images"; exit 1; }
before=$(cd "$work" && sha256sum ./*.img)

log=$work/run.log
# the KASAN kernel runs every KUnit suite at boot first: a long timeout
VM_TIMEOUT=${VM_TIMEOUT:-1500} "$repo/tests/kernel/run.sh" "$bz" \
	"$work/main.img::copymain" "$work/c0.img::copyview" \
	"$work/c1.img::copyview" "$work/c2.img::copyview" >"$log" 2>&1
rc=$?
console=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$log" | head -1)
fails=0
fail() {
	echo "copies-itest: FAIL: $*"
	fails=$((fails + 1))
}
((rc == 0)) || fail "run.sh exit $rc: $(tail -5 "$log")"
src=${console:-$log}
[[ -f $src ]] || src=$log
for want in "copies: without views the walk fails" "copies: mount with 2 views" \
	"copies: walk with 2 views" "copies: mount with 3 views" \
	"copies: walk with 3 views" "copies: remount with the same views" \
	"copies: remount with other views refused" "copies: one view refused" \
	"copies: own device refused" "copies: a view twice refused" \
	"copies: nocsum refused"; do
	# a kernel line may land inside the init's line: match its start
	grep -aq "REFS-TEST: ok ${want:0:32}" "$src" "$log" ||
		echo "copies-itest: note: \"$want\" not seen whole (a kernel line split it); run.sh's result counts it"
done
# the damaged page itself (the KUnit suites log other lines)
grep -aq "table 0x702: page at volume offset 704512 .*served from copy 1, nothing repaired" "$src" "$log" ||
	fail "no report line"
grep -aq "reads served from another copy" "$src" "$log" ||
	fail "no unmount line"
grep -aq "REFS-TEST: FAIL" "$src" "$log" && fail "a check of the init failed"
after=$(cd "$work" && sha256sum ./*.img)
[[ "$after" == "$before" ]] || fail "an image changed"
grep -ah "REFS-TEST: copies: [0-9]* entries" "$src" "$log" | sort -u
if ((fails)); then
	echo "copies-itest: $fails failure(s) (log kept: $log)"
	trap - EXIT
	exit 1
fi
echo "copies-itest: ok"
