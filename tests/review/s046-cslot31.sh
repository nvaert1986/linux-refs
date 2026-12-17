#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046, F-CONT-010 (3.1 at 4 KiB): the checksum slots of a run-time
# metadata container's row (+0x50, 16 parity words over the CRC32C of
# every allocated cluster; container slot parity, RE 2026-12-16, V on
# EXP-863 s5/s6, EXP-857 s4).
#  1. rb-cslot computes Windows' stored words exactly (16 of 16) for
#     container 0xA of the three Server 2016 captures, and the strict
#     checker finds them clean;
#  2. refs-wstep writes 1,500 named streams of 5,000 bytes into a copy of
#     EXP-863 step00 (container 0 fills): the writer places no metadata
#     outside the format-time container (Server 2016 fails on it even with
#     the parity right, cause open, RE 2026-12-16), so the writes end with
#     ENOSPC (why "cont0"), container 0xA gets no new cluster (the count
#     is the one of the seed, parity still 16/16) and refs-info --check
#     --strict is clean.
# The captures are only read; the copy lies in a temporary folder under
# REFS_LAB_TMP (default /mnt/vm/linux-refs-tmp).
# Exit: 0 pass, 1 a finding, 77 no tools, no captures or no scratch space.
set -u
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=$repo/userspace/build
[[ -x $B/refs-wstep && -x $B/rb-cslot && -x $B/refs-info ]] || exit 77
[[ -f $X/EXP-863/s5.raw && -f $X/EXP-863/s6.raw && -f $X/EXP-857/s4.raw &&
   -f $X/EXP-863/step00.raw ]] || exit 77
base=${REFS_LAB_TMP:-/mnt/vm/linux-refs-tmp}
mkdir -p "$base" 2>/dev/null || exit 77
tmp=$(mktemp -d "$base/cslot31.XXXXXX") || exit 77
trap 'rm -rf "$tmp"' EXIT
fail=0
for img in EXP-863/s5 EXP-863/s6 EXP-857/s4; do
	out=$("$B/rb-cslot" -q "$X/$img.raw" 10)
	if [[ $? != 0 ]] ||
	   ! grep -q '^container 0xa .* stored slots: 16/16 words match$' \
		<<< "$out"; then
		echo "$img: container 0xA parity differs:"
		echo "$out"
		fail=1
	fi
	if ! "$B/refs-info" --strict "$X/$img.raw" > "$tmp/strict.txt" 2>&1 ||
	   grep -q 'F-CONT-010' "$tmp/strict.txt"; then
		echo "$img: strict check:"
		grep -E 'error|F-CONT-010' "$tmp/strict.txt" | head -5
		fail=1
	fi
done
{
	printf 'mkdir\t/K\n'
	printf 'create\t/K/k2.bin\t10\tk2\n'
	echo commit
	for i in $(seq 1 1500); do
		printf 'xset\t/K/k2.bin\tst%04d\t5000\tk2%d\n' "$i" "$i"
		((i % 200)) || echo commit
	done
	echo sync
} > "$tmp/step.flat"
seed=$("$B/rb-cslot" -q "$X/EXP-863/step00.raw" 10 |
	sed -n 's/^container 0xa real 0x8000 allocated \([0-9]*\) .*$/\1/p')
"$B/refs-wstep" --image "$X/EXP-863/step00.raw" --ops "$tmp/step.flat" \
	--out "$tmp/run" --save-image "$tmp/volume.raw" > "$tmp/wstep.txt" 2>&1
if [[ ! -f $tmp/volume.raw ]] || ! grep -q '"errno":28' "$tmp/run/ops.json" ||
   ! grep -q '"why":"cont0"' "$tmp/run/ops.json"; then
	echo "refs-wstep: no ENOSPC (cont0) for the pages past container 0:"
	tail -5 "$tmp/wstep.txt"
	fail=1
fi
[[ -f $tmp/volume.raw ]] || exit 1
out=$("$B/rb-cslot" -q "$tmp/volume.raw" 10)
n=$(sed -n 's/^container 0xa real 0x8000 allocated \([0-9]*\) stored [a-z]*: 16\/16 words match$/\1/p' <<< "$out")
if [[ -z $n || -z $seed ]] || ((n != seed)); then
	echo "written image: container 0xA got new clusters (seed ${seed:-?}, now ${n:-?}):"
	echo "$out"
	fail=1
fi
if ! "$B/refs-info" --check --strict "$tmp/volume.raw" > "$tmp/strict.txt" 2>&1; then
	echo "written image: strict check:"
	grep -E 'error|warn' "$tmp/strict.txt" | head -5
	fail=1
fi
exit $fail
