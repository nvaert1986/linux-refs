#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fuse-crash.sh: 029 part F on refs-fuse read-write (spec 037 T021, local
# part): the crashlog build of refs-fuse records every device write and
# flush of a session that runs a generated step file (029 part B) through
# the step executor; crash-run.sh then cuts the log at seeded points,
# replays each cut onto the seed and checks: the strict checker, the
# reader, and per operation the old or the new state (every operation
# whose fsync or sync returned before the cut: new). With --kill the
# session is killed (SIGKILL) at a seeded moment instead of unmounted,
# and the image as the kill left it is checked the same way (one cut: all
# of the log). The step then has 4000 operations unless --ops says
# otherwise, so that the kill comes in the middle of them; a kill after the
# last operation fails the run.
#
# ReFS 1.1 and 1.2 (spec 057 T085): V is 1.1 or 1.2 and SEED a volume that
# Windows wrote (roundtrip-set.sh --v1x); crash-run.sh also checks the payload
# words of every cut.
#
# Usage: fuse-crash.sh --image SEED --version V --mnt DIR --out DIR
#                      [--seed N] [--ops M] [--cuts K] [--loss L]
#                      [--commit S] [--prefix P] [--kill]
# Exit status: 0 every cut passed, 1 a cut failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
w20=$repo/tests/lab/w20
cl=${REFS_CRASHLOG:-$repo/userspace/build/crashlog}
tools=${REFS_TOOLS:-$repo/userspace/build}
image='' version='' mnt='' out='' seed=1 ops='' cuts=50 loss=tear commit=2
prefix='' kill=0
py=(python3 -I)

die() { echo "fuse-crash: $*" >&2; exit 2; }

while (($#)); do
	case $1 in
	--image) image=${2:?}; shift ;;
	--version) version=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	--cuts) cuts=${2:?}; shift ;;
	--loss) loss=${2:?}; shift ;;
	--commit) commit=${2:?}; shift ;;
	--prefix) prefix=${2:?}; shift ;;
	--kill) kill=1 ;;
	-h | --help) sed -n '3,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
[[ -f $image && -n $version && -d $mnt && -n $out ]] || die "see --help"
[[ -x $cl/refs-fuse ]] || die "$cl/refs-fuse missing (the crashlog build)"
[[ -n $ops ]] || ops=$( ((kill)) && echo 4000 || echo 40)
mkdir -p "$out" || die "cannot make $out"
pid=
umount_now() {
	if findmnt -n "$mnt" >/dev/null 2>&1; then
		fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"
	fi
	[[ -n $pid ]] && wait "$pid" 2>/dev/null
	pid=
}
trap umount_now EXIT

work=$out/work.img
base=$out/seed.img	# writable: replay.py copies it with its mode
rm -f "$work" "$base" "$out/run.wlog"
cp --sparse=always "$image" "$work" && chmod u+w "$work" &&
	cp --sparse=always "$image" "$base" && chmod u+w "$base" ||
	die "copy failed"
p=${prefix#@}
"${py[@]}" "$w20/step.py" gen --seed "$seed" --ops "$ops" --version "$version" \
	${p:+--prefix "$p"} >"$out/step.txt" || die "step gen failed"
[[ $prefix == @* ]] && sed -i "\\|^mkdir */$p\$|d" "$out/step.txt"

REFS_WRITE_LOG="$out/run.wlog" "$cl/refs-fuse" -f \
	-o "rw,experimental_write,streams=xattr,commit=$commit" "$work" "$mnt" \
	>"$out/fuse.log" 2>&1 &
pid=$!
for _ in $(seq 50); do
	findmnt -n "$mnt" >/dev/null 2>&1 && break
	sleep 0.1
done
findmnt -n "$mnt" >/dev/null 2>&1 || die "mount failed: $(cat "$out/fuse.log")"
if ((kill)); then
	"${py[@]}" "$w20/run-step.py" "$out/step.txt" "$mnt" --keep-going \
		--streams xattr --ops-json "$out/ops.json" >"$out/run.txt" 2>&1 &
	runner=$!
	# a seeded moment within the run (0.05 to 1.5 s)
	sleep "$(awk -v s="$seed" 'BEGIN { srand(s); printf "%.2f", 0.05 + rand() * 1.45 }')"
	kill -KILL "$pid"
	wait "$runner" 2>/dev/null
	wait "$pid" 2>/dev/null
	pid=
	fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"
	cuts=0
else
	"${py[@]}" "$w20/run-step.py" "$out/step.txt" "$mnt" --keep-going \
		--streams xattr --ops-json "$out/ops.json" >"$out/run.txt" 2>&1
	umount_now
fi
[[ -s $out/ops.json ]] || die "no ops.json"
if ((kill)); then
	# the operations after the kill find no file system: ENOTCONN
	late=$(grep -c '"return": "ENOTCONN"' "$out/ops.json")
	((late)) || die "the kill came after the last operation"
	echo "killed before the last $late of $ops operations"
fi
ended=()
((kill)) || ended=(--unmounted)
"$repo/tests/crash/crash-run.sh" --image "$base" --log "$out/run.wlog" \
	--out "$out/cuts" --cuts "$cuts" --seed "$seed" --loss "$loss" \
	--step "$out/step.txt" --ops "$out/ops.json" --version "$version" \
	--tools "$tools" --data-in-place --no-readonly "${ended[@]}" \
	>"$out/crash.txt" 2>&1
rc=$?
rm -f "$work" "$base"
n=$(grep -c '^cut ' "$out/crash.txt")
bad=$(grep -c '^cut .*FAIL' "$out/crash.txt")
printf '%s v%s seed=%s %s: %s cuts, %s failed%s\n' "$(basename "$image")" \
	"$version" "$seed" "$( ((kill)) && echo kill || echo "log/$loss")" "$n" "$bad" \
	"$( ((rc == 2)) && echo " (harness error, see crash.txt)")" | tee "$out/summary.txt"
exit $rc
