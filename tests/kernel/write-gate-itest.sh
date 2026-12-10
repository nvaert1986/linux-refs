#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# write-gate-itest.sh: the mount gates of the kernel writer in the test VM
# (spec 038 T003, FR-001, FR-002). One VM, one disk per refusal, each
# mounted read-only first, remounted read-write with experimental_write
# (reconfigure), which must fail with the mount staying read-only, then
# mounted read-write with experimental_write (fill_super), which must
# fail too (init.c gate_checks()):
#   unclean   a volume left by a crash (a kill run's whole write log
#             replayed onto its seed, tests/crash/replay.py): "not shut
#             down cleanly"
#   version   the lab's ReFS 3.1 base image: "not supported yet"
#   rodev     a fresh mkfs.refs volume attached read-only (the block
#             layer refuses to open it for writing: EACCES, no line of
#             ours)
#   path31    3.1 upgraded to 3.7 by Server 2022 (q108u b31-srv2022, VBR
#             flags 0x0A): "a 3.1 or 3.2 volume upgraded to 3.7"
#   w11       3.4 upgraded to 3.14 by Windows 11 (q108u b34-w11,
#             checkpoint flags 0x602): "a Windows 11 upgrade to 3.14"
#   srv25     3.7 upgraded to 3.14 by Server 2025 (upgrade series
#             up37-314.m2): "a 3.7 volume upgraded to 3.14 by Server 2025"
#   vbrflags  the same upgrade after its first mount (up37-314.m1, VBR
#             flags 0xA6, the allow-list): "unknown VBR flags 0xa6"
#   cstate    3.3 upgraded to 3.7 (up33-37.m1, the allow-list): "unknown
#             container state 0x201"
# Afterwards: every image byte-identical to its source, and the kernel's
# log names the reason twice (the remount and the mount; rodev: the
# block layer refuses both, EACCES). The images of the Q-108 paths are
# copies (REFS_GATE_Q108U, REFS_GATE_UPGRADE); the cases whose image is
# missing are skipped and named. The other allow-list refusals and the
# log position stay KUnit cases (refs_wgate, refs_wallow); a metadata
# checksum other than CRC-64 has no image (a changed VBR field makes the
# volume unreadable too), KUnit as well. nocsum, force_version and the
# missing opt-in are write-itest.sh cases (fill_super and remount).
#
# --nowrite (spec 038 T028, FR-021): BZIMAGE and REFS_MODULE are a build
# without CONFIG_REFS_FS_WRITE (build-kernel.sh VERSION nowrite): every
# disk must be refused with "experimental_write: built without write
# support (CONFIG_REFS_FS_WRITE)" instead of its own reason (rodev: the
# block layer, as above), and stay unchanged.
#
# Usage: tests/kernel/write-gate-itest.sh BZIMAGE [--nowrite]
# REFS_MODULE and REFS_APPEND pass through to run.sh; the unclean seed and
# log come from REFS_GATE_SEED and REFS_GATE_LOG (default: round-trip set
# 2's 3.14-4k seed and the 3.14-4k-kill16 crash run). Exit status: 0
# passed, 1 not, 2 setup.
set -uo pipefail
# the boot runs every KUnit suite first: on a loaded machine that alone
# came near run.sh's default of 300 s (spec 039 trial)
export VM_TIMEOUT=${VM_TIMEOUT:-900}
bz=${1:?usage: write-gate-itest.sh BZIMAGE [--nowrite]}
nowrite=0
[[ ${2:-} == --nowrite ]] && nowrite=1
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
seed=${REFS_GATE_SEED:-/mnt/vm/linux-refs-w21/roundtrip-2/3.14-4k/seed.raw}
wlog=${REFS_GATE_LOG:-/mnt/vm/linux-refs-w21/kcrash/3.14-4k-kill16/run.wlog}
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work wgate.XXXXXX)
trap 'rm -rf "$work"' EXIT
[[ -f $seed && -f $wlog ]] || { echo "write-gate-itest: no seed or log"; exit 2; }
n=$(python3 -I "$repo/tests/crash/replay.py" info "$wlog" | awk '$1 == "events" { print $2 }')
# replay.py copies the seed with its mode: a writable copy first
cp --sparse=always "$seed" "$work/seed.raw" && chmod u+w "$work/seed.raw" || exit 2
python3 -I "$repo/tests/crash/replay.py" cut "$work/seed.raw" "$wlog" --out "$work/unclean.raw" \
	--cut "$n" --loss none >/dev/null || { echo "write-gate-itest: replay failed"; exit 2; }
"$tools/refs-info" "$work/unclean.raw" | grep -q 'Shut down cleanly: *no' ||
	{ echo "write-gate-itest: the replayed image is clean"; exit 2; }
cp --sparse=always "$C/refs-3.1/base_c4k_14393.1884.vhd" "$work/version.vhd" &&
	chmod u+w "$work/version.vhd" || exit 2
"$tools/mkfs.refs" -q -V 3.14 -c 4096 --size $((1152 << 20)) "$work/rodev.raw" || exit 2
names=(unclean version rodev)
files=("$work/unclean.raw" "$work/version.vhd" "$work/rodev.raw")
want=("not shut down cleanly" "not supported yet: writing ReFS 3.1" "")
q108u=${REFS_GATE_Q108U:-/mnt/vm/linux-refs/w20run/q108u}
upg=${REFS_GATE_UPGRADE:-/mnt/vm/linux-refs/upgrade}
for c in \
	"path31|$q108u/b31-srv2022/after.raw|not supported yet: writing a 3.1 or 3.2 volume upgraded to 3.7 (boot sector flags 0xa)" \
	"w11|$q108u/b34-w11/after.raw|not supported yet: writing a Windows 11 upgrade to 3.14 (checkpoint flags 0x602)" \
	"srv25|$upg/up37-314.m2.raw|not supported yet: writing a 3.7 volume upgraded to 3.14 by Server 2025" \
	"vbrflags|$upg/up37-314.m1.raw|not supported yet: unknown VBR flags 0xa6" \
	"cstate|$upg/up33-37.m1.raw|not supported yet: unknown container state 0x201"; do
	IFS='|' read -r n src w <<<"$c"
	if [[ ! -f $src ]]; then
		echo "write-gate-itest: $n: skipped (no $src)"
		continue
	fi
	cp --sparse=always "$src" "$work/$n.raw" && chmod u+w "$work/$n.raw" || exit 2
	names+=("$n")
	files+=("$work/$n.raw")
	want+=("$w")
done
if ((nowrite)); then
	for i in "${!want[@]}"; do
		[[ -n ${want[i]} ]] &&
			want[i]="experimental_write: built without write support (CONFIG_REFS_FS_WRITE)"
	done
fi
for f in "${files[@]}"; do
	cp --sparse=always "$f" "$f.before"
done
args=()
for i in "${!files[@]}"; do
	if [[ ${names[i]} == rodev ]]; then
		args+=("${files[i]}::rw=gatero")
	else
		args+=("${files[i]}::rw=gate")
	fi
done
fail=0
"$repo/tests/kernel/run.sh" "$bz" "${args[@]}" >"$work/run.txt" 2>&1 || fail=1
grep -E '^run:' "$work/run.txt"
log=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$work/run.txt" | head -1)
for i in "${!names[@]}"; do
	f=${files[i]}
	d=vd$(printf "\\x$(printf %x $((97 + i)))")
	if cmp -s "$f" "$f.before"; then
		r="unchanged"
	else
		r="CHANGED"
		fail=1
	fi
	line=$(grep -a -m1 "refs: ${d}[0-9]*: " "$log" | sed 's/^\[[ 0-9.]*\] //')
	info=$(grep -a "REFS-INFO: rwgate[a-z]*$i: " "$log" | sed "s/.*REFS-INFO: rwgate[a-z]*$i: //" |
		paste -sd ';' -)
	if [[ -n ${want[i]} ]]; then
		nl=$(grep -a "refs: ${d}[0-9]*: " "$log" | grep -cF -- "${want[i]}")
		if ((nl < 2)); then
			r+=", $nl log lines with \"${want[i]}\" (2 wanted: remount, mount)"
			fail=1
		fi
	fi
	echo "write-gate-itest: ${names[i]}: $info; image $r; log: ${line:-none}"
done
exit $fail
