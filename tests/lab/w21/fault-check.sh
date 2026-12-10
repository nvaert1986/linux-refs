#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fault-check.sh: the write part's checks find each injected fault class
# (spec 039 SC-001, T012). Four builds of the tools, each with one fault
# compiled in (REFS_TEST_FAULT, never in a normal build), each through the
# write part's own step that must find it:
#   1 a wrong reference row (mkdir names a directory ID one off)
#     -> fuse step (fuse-e2e.sh --step): the session stops writing, the
#        model and the clean payload differ
#   2 a checkpoint written without the flush before it
#     -> fuse crash cuts (fuse-crash.sh, the crashlog build): cut images
#        fail
#   3 a missing change journal record (no bare "Rename: new name")
#     -> fuse journal wrap (journal-run.sh): the loop's records differ
#   4 a leaked cluster per commit
#     -> fuse step: the strict checker's leak warnings (F-WR-038)
# Each must FAIL; a fault that passes fails this script. The clean build
# passing the same steps is the write part itself.
#
# Usage: fault-check.sh --rset DIR --mnt DIR --out DIR [--jobs N] [--cuts K]
# --rset: the round-trip set (3.7-4k, 3.4-4k); --mnt: an empty directory
# the caller owns. The journal step uses the lab's exp233 (REFS_W20_DIR,
# default ~/Projects/linux-refs-images/cache/w20steps). Builds go to
# userspace/build/fault-N.
# Exit status: 0 every fault was found, 1 one was not, 2 usage or setup.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
w20=${REFS_W20_DIR:-$HOME/Projects/linux-refs-images/cache/w20steps}
rset='' mnt='' out='' jobs=8 cuts=40

die() { echo "fault-check: $*" >&2; exit 2; }

while (($#)); do
	case $1 in
	--rset) rset=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--jobs) jobs=${2:?}; shift ;;
	--cuts) cuts=${2:?}; shift ;;
	-h | --help) sed -n '3,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
[[ -d $rset && -d $mnt && -n $out ]] || die "see --help"
[[ -f $w20/exp233_step01.raw ]] || die "no $w20/exp233_step01.raw"
mkdir -p "$out" || die "cannot make $out"
b=$repo/userspace/build
for n in 1 2 3 4; do
	extra=
	((n == 2)) && extra=-DREFS_TEST_WRITE_LOG	# the crashlog build
	make -s -C "$repo/userspace" -j"$jobs" B="build/fault-$n" \
		CFLAGS="-O2 -g -DREFS_TEST_FAULT=$n $extra" tools \
		>"$out/build-$n.log" 2>&1 || die "build of fault $n failed ($out/build-$n.log)"
done

fail=0
found() {	# found N WHAT RC: the step must have failed (exit 1)
	if (($3 == 1)); then
		echo "ok   fault $1 ($2): found"
	else
		echo "FAIL fault $1 ($2): not found (step exit $3)"
		fail=1
	fi
}
step37=$rset/3.7-4k
"$here/fuse-e2e.sh" --image "$step37/seed.raw" --version 3.7 --mnt "$mnt" \
	--step "$step37/step-run/step.txt" --tools "$b/fault-1" \
	--out "$out/fault-1" >"$out/fault-1.log" 2>&1
found 1 "wrong reference row, fuse step" $?
REFS_CRASHLOG=$b/fault-2 "$here/fuse-crash.sh" --image "$rset/3.4-4k/seed.raw" \
	--version 3.4 --mnt "$mnt" --cuts "$cuts" --seed 1 \
	--out "$out/fault-2" >"$out/fault-2.log" 2>&1
found 2 "checkpoint without flush, fuse crash cuts" $?
REFS_TOOLS=$b/fault-3 "$here/journal-run.sh" --image "$w20/exp233_step01.raw" \
	--version 3.7 --mnt "$mnt" --out "$out/fault-3" >"$out/fault-3.log" 2>&1
found 3 "missing journal record, fuse journal wrap" $?
"$here/fuse-e2e.sh" --image "$step37/seed.raw" --version 3.7 --mnt "$mnt" \
	--step "$step37/step-run/step.txt" --tools "$b/fault-4" \
	--out "$out/fault-4" >"$out/fault-4.log" 2>&1
found 4 "leaked cluster, fuse step" $?
exit $fail
