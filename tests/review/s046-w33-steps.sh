#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046: writing ReFS 3.3 (Windows 10 1709 volumes).
#  - the shipped switch writes a 3.3 volume (on since Windows 10 1709
#    accepted the four round-trip images, F-WR-097), without the test
#    switch (REFS_TEST_WRITE_OLD): v2 steps of the fuzzer's model through
#    the core executor, strict-clean after every commit, on a 3.3 lab
#    volume at 4 KiB (the features image of the lab cache; the RE's fresh
#    2 GiB format EXP-439 when it is there).
# The images are only read; the volume copies lie in a temporary folder.
# Exit: 0 pass, 1 a finding, 77 no lab images or tools.
set -u
# the lab's content rules, not in the public source
[[ -f $(dirname "$0")/../lab/verify/labcontent.py ]] || { echo "no Windows lab files"; exit 77; }
B=${1:-userspace/build/test}
C=${REFS_CACHE_33:-$HOME/Projects/linux-refs-images/cache/refs-3.3}
E=${REFS_EXP_33:-/mnt/vm/linux-refs/exp/EXP-439/step00.raw}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
wstep=$repo/userspace/build/refs-wstep
[[ -x $wstep ]] || exit 77
tmp=$(mktemp -d "${TMPDIR:-/tmp}/s046.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
seeds=()
# the lab cache's features image: a GPT disk, the volume in partition 2
if [[ -f $C/features_c4k_16299.125.vhd ]]; then
	mkdir -p "$tmp/rset/3.3-feat-4k"
	dd if="$C/features_c4k_16299.125.vhd" of="$tmp/rset/3.3-feat-4k/seed.raw" \
		bs=1M iflag=skip_bytes skip=33619968 count=2016 conv=sparse \
		status=none || exit 1
	truncate -s 2113798144 "$tmp/rset/3.3-feat-4k/seed.raw"
	seeds+=("$tmp/rset/3.3-feat-4k/seed.raw")
fi
if [[ -f $E ]]; then
	mkdir -p "$tmp/rset/3.3-fmt-4k"
	cp --sparse=always "$E" "$tmp/rset/3.3-fmt-4k/seed.raw" || exit 1
	seeds+=("$tmp/rset/3.3-fmt-4k/seed.raw")
fi
((${#seeds[@]})) || exit 77
fail=0
printf 'mkdir\t/x\ncommit\n' > "$tmp/one.flat"
for s in "${seeds[@]}"; do
	# the shipped switch: written
	if ! env -u REFS_TEST_WRITE_OLD "$wstep" --image "$s" --ops "$tmp/one.flat" \
			--out "$tmp/off" > "$tmp/off.txt" 2>&1; then
		echo "$s: the shipped switch did not write 3.3" >&2
		cat "$tmp/off.txt" >&2
		fail=1
	fi
	rm -rf "$tmp/off"
	for seed in 101 102 103; do
		st=$tmp/s$seed.step
		python3 -I "$repo/tests/lab/w20/step.py" gen --seed $seed --ops 120 \
			--version 3.3 --format v2 --profile mixed \
			--prefix wf$seed > "$st" || { fail=1; continue; }
		if ! env -u REFS_TEST_WRITE_OLD python3 -I "$repo/tests/lab/wfuzz/wfuzz.py" \
				step "$st" --image "$s" --version 3.3 \
				--wstep "$wstep" --out "$tmp/o$seed" > "$tmp/r.txt" 2>&1; then
			echo "$s seed $seed:" >&2
			tail -5 "$tmp/r.txt" >&2
			fail=1
		fi
		rm -rf "$tmp/o$seed"
	done
done
exit $fail
