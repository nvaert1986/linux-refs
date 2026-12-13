#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# seek-race.sh: the regression test of the fixes 36d5d1c and 20d5ea6 in
# the test VM (KASAN kernel, panic_on_warn): on a writable mount of a copy
# of IMAGE, tests/kernel/seek-race.c walks a file of more than 1,024 runs
# with SEEK_HOLE while another process commits again and again, and
# unlinks and renames names of a linked file across commits. Without the
# fixes KASAN reports a use-after-free (the freed volume, or the freed
# upcase table); with them run.sh finds no kernel report.
#
# Usage: tests/kernel/seek-race.sh BZIMAGE --out DIR [--time SECONDS] IMAGE
# The VM runs under the lab VM lock (run.sh), nice 19, idle I/O class.
# Exit status: 0 no kernel report and the program ran, 1 not, 2 usage.
set -uo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
die() { echo "seek-race: $*" >&2; exit 2; }
bz=${1:-}
[[ -f $bz ]] || die "usage: seek-race.sh BZIMAGE --out DIR [--time S] IMAGE"
shift
out='' secs=120
while (($#)); do
	case $1 in
	--out) out=${2:?}; shift ;;
	--time) secs=${2:?}; shift ;;
	-*) die "unknown option $1" ;;
	*) break ;;
	esac
	shift
done
image=${1:-}
[[ -n $out && -f $image ]] || die "no --out or no image"
mkdir -p "$out" || die "cannot make $out"
root=$out/root
rm -rf "$root"
mkdir -p "$root/soak/bin" "$root/soak/lib"
gcc -static -O2 -Wall -o "$root/soak/bin/seek-race" \
	"$repo/tests/kernel/seek-race.c" || die "build of seek-race.c failed"
printf '/soak/bin/seek-race\t@D/soak\t%s\n' "$secs" >"$root/soak/cmds"
cp --sparse=always "$image" "$out/vol.raw" && chmod u+w "$out/vol.raw" ||
	die "copy of $image failed"
REFS_NO_KUNIT=1 REFS_APPEND="kunit.enable=0 panic_on_warn=1 ${REFS_APPEND:-}" \
	REFS_SOAK_ROOT=$root REFS_VM_CPUS=${REFS_VM_CPUS:-12-19} \
	REFS_VM_MEM=${REFS_VM_MEM:-4096} VM_TIMEOUT=$((secs + 1200)) \
	REFS_LOG_DIR=$out \
	nice -n 19 ionice -c3 "$repo/tests/kernel/run.sh" "$bz" \
	"$out/vol.raw::rw=soak" >"$out/run.txt" 2>&1
rc=$?
listing=$(ls "$out"/vm-*.log.listing 2>/dev/null | head -1)
grep "^SOAKLOG rwsoak0 0: " "$listing" 2>/dev/null |
	sed 's/^SOAKLOG rwsoak0 0: //' >"$out/guest.log"
cat "$out/guest.log"
grep -E "KASAN|BUG:|WARNING:|use-after-free" "$out"/vm-*.log 2>/dev/null |
	head -5
if ((rc)) || ! grep -q "SEEK_HOLE walks" "$out/guest.log"; then
	echo "seek-race: FAIL (run.sh $rc; log $out/run.txt)"
	exit 1
fi
echo "seek-race: pass"
exit 0
