#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# stale-views.sh: the regression tests of the five stale views on
# writable mounts (spec 042 FR-020, SC-006, T014, T015) in the test VM
# (the KASAN kernel, panic_on_warn): fresh mkfs.refs volumes of 3.4, 3.7
# and 3.14 (and a 3.14 one with -o wsl, case 7 alone: chmod and chown
# while commits run) are mounted read-write side by side and
# tests/kernel/stale-views.c runs its sequences on each (the stream
# folder's listing after a commit, xattr reads after a second name, writes
# and readahead while commits run, and the stream folder's entries after a
# rename, a move, a second name, an unlink of one name, a delete of their
# owner and a rename of a directory), once with the caches kept and once
# with them dropped between the change and the reads. Passes when every
# program reports "0 failed", the kernel reports nothing (KASAN, BUG,
# WARNING) and every volume is strict clean afterwards. On the code before
# the fixes (beta2, 78c43fb) the case 5 checks fail (and cases 1 to 4
# with the right timing or under KASAN).
#
# Usage: tests/kernel/stale-views.sh BZIMAGE --out DIR [--time SECONDS]
# REFS_MODULE and REFS_APPEND pass through to run.sh; tools from
# REFS_TOOLS (default userspace/build). The VM runs under the lab VM
# lock (run.sh), nice 19, idle I/O class.
# Exit status: 0 passed, 1 not, 2 usage.
set -uo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
die() { echo "stale-views: $*" >&2; exit 2; }
bz=${1:-}
[[ -f $bz ]] || die "usage: stale-views.sh BZIMAGE --out DIR [--time S]"
shift
out='' secs=40
while (($#)); do
	case $1 in
	--out) out=${2:?}; shift ;;
	--time) secs=${2:?}; shift ;;
	*) die "unknown argument $1" ;;
	esac
	shift
done
[[ -n $out ]] || die "no --out"
[[ -x $tools/mkfs.refs && -x $tools/refs-info ]] || die "no tools in $tools"
mkdir -p "$out" || die "cannot make $out"
root=$out/root
rm -rf "$root"
mkdir -p "$root/soak/bin" "$root/soak/lib"
gcc -static -O2 -Wall -o "$root/soak/bin/stale-views" \
	"$repo/tests/kernel/stale-views.c" || die "build of stale-views.c failed"
printf '/soak/bin/stale-views\t@D\t%s\n' "$secs" >"$root/soak/cmds"
disks=()
# 3.14wsl: a 3.14 volume mounted with -o wsl (case 7 alone)
vers=(3.4 3.7 3.14 3.14wsl)
for v in "${vers[@]}"; do
	rm -f "$out/v$v.raw"
	"$tools/mkfs.refs" -q -V "${v%wsl}" -c 4096 --size $((2 << 30)) \
		"$out/v$v.raw" || die "mkfs.refs $v failed"
	if [[ $v == *wsl ]]; then
		disks+=("$out/v$v.raw::rw=soakwsl")
	else
		disks+=("$out/v$v.raw::rw=soak")
	fi
done
REFS_NO_KUNIT=1 REFS_APPEND="kunit.enable=0 panic_on_warn=1 ${REFS_APPEND:-}" \
	REFS_SOAK_ROOT=$root REFS_VM_CPUS=${REFS_VM_CPUS:-12-19} \
	REFS_VM_MEM=${REFS_VM_MEM:-4096} VM_TIMEOUT=$((4 * secs + 1200)) \
	REFS_LOG_DIR=$out \
	nice -n 19 ionice -c3 "$repo/tests/kernel/run.sh" "$bz" "${disks[@]}" \
	>"$out/run.txt" 2>&1
rc=$?
fail=0
((rc)) && { echo "stale-views: FAIL: run.sh $rc (log $out/run.txt)"; fail=1; }
listing=$(ls "$out"/vm-*.log.listing 2>/dev/null | head -1)
for i in "${!vers[@]}"; do
	v=${vers[i]}
	s=rwsoak$i
	[[ $v == *wsl ]] && s=rwsoak${i}wsl
	grep -a "^SOAKLOG $s 0: " "$listing" 2>/dev/null |
		sed "s/^SOAKLOG $s 0: //" >"$out/guest-$v.log"
	sed "s/^/  $v: /" "$out/guest-$v.log"
	if ! grep -q '^stale-views: [0-9]* checks, 0 failed$' "$out/guest-$v.log"; then
		echo "stale-views: FAIL $v: the program did not end with 0 failed"
		fail=1
	fi
	if "$tools/refs-info" --check --strict "$out/v$v.raw" >"$out/strict-$v" 2>&1 &&
		grep -q "Clean payload: *yes" "$out/strict-$v"; then
		echo "stale-views: $v: strict clean, clean payload"
	else
		echo "stale-views: FAIL $v: strict checker or payload"
		grep -v '^ ' "$out/strict-$v" | grep -i -m5 -E 'error|fail|S[0-9]'
		fail=1
	fi
done
if grep -aE "KASAN|BUG:|WARNING:|use-after-free" "$out"/vm-*.log 2>/dev/null |
	head -5 | grep -q .; then
	echo "stale-views: FAIL: kernel report in $out"
	fail=1
fi
((fail)) && exit 1
echo "stale-views: pass"
exit 0
