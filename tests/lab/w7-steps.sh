#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# w7-steps.sh: our writer in Windows' place on a W-7 experiment (spec 046
# W-7, F-WR-130 "Metadata space"; the RE track's EXP-842 to EXP-844): a
# copy of the experiment's start image (step00.raw) gets the same steps
# through refs-fuse -o rw (folders of two 200-byte files each, then one
# folder of 100-byte files; counts and names from the step journals), an
# image after each step, then tests/lab/page-place.py on Windows' images
# and on ours: the container positions that got new pages, per step.
# 3.1 and 3.2 are written through the test build's REFS_TEST_WRITE_OLD.
#
# Usage: tests/lab/w7-steps.sh EXP_DIR OUT_DIR [TOOLS_DIR]
# Exit: 0 done, 1 a step failed, 77 no image or no refs-fuse.
set -uo pipefail
exp=$1
out=$2
B=${3:-userspace/build/test}
here=$(cd "$(dirname "$0")" && pwd)
[[ -f $exp/step00.raw && -x $B/refs-fuse ]] || exit 77
mkdir -p "$out/mnt"
img=$out/ours.raw
cp --sparse=always "$exp/step00.raw" "$img" && chmod u+w "$img" || exit 1
info=$("$B/refs-info" "$img")
cs=$(awk '/Cluster size/{print $3}' <<<"$info")
cc=$(awk '/Container size/{print $5}' <<<"$info")
sig=$(awk '/Volume signature/{print $3}' <<<"$info")
steps=()
for j in "$exp"/*.journal.json; do
	s=$(basename "$j" .journal.json)
	steps+=("$s")
done

mount_rw() {
	REFS_TEST_WRITE_OLD=1 "$B/refs-fuse" -o rw "$img" "$out/mnt" \
		2>>"$out/fuse.err"
}

umount_rw() {
	local _

	fusermount3 -u "$out/mnt" || return 1
	for _ in $(seq 1 240); do
		pgrep -f "[r]efs-fuse -o rw $img" >/dev/null || return 0
		sleep 0.5
	done
	return 1
}

ours=()
for s in "${steps[@]}"; do
	mount_rw || { echo "w7-steps: $s: mount refused"; tail -2 "$out/fuse.err"; exit 1; }
	while read -r line; do
		op=$(sed -n 's/.*"op":"\([a-z]*\)".*/\1/p' <<<"$line")
		p=$(sed -n 's/.*"path":"\([^"]*\)".*/\1/p' <<<"$line")
		n=$(sed -n 's/.*"count":\([0-9]*\).*/\1/p' <<<"$line")
		mkdir -p "$out/mnt/$p" || { echo "w7-steps: $s: mkdir $p"; umount_rw; exit 1; }
		if [[ $op == folders ]]; then
			for ((i = 0; i < n; i++)); do
				d=$(printf '%s/d%05d' "$out/mnt/$p" "$i")
				if ! { mkdir "$d" &&
				       printf '%0200d' 0 >"$d/f0.txt" &&
				       printf '%0200d' 1 >"$d/f1.txt"; }; then
					echo "w7-steps: $s: $p: stopped at folder $i of $n"
					break
				fi
			done
		else
			for ((i = 0; i < n; i++)); do
				printf '%0100d' "$i" >"$(printf '%s/file-with-a-longer-name-%06d.dat' "$out/mnt/$p" "$i")" ||
					{ echo "w7-steps: $s: $p: stopped at file $i of $n"; break; }
			done
		fi
	done <"$exp/$s.journal.json"
	umount_rw || { echo "w7-steps: $s: unmount"; exit 1; }
	cp --sparse=always "$img" "$out/$s.ours.raw"
	ours+=("$out/$s.ours.raw")
	"$B/refs-info" --strict "$img" 2>&1 | grep -E 'Result:' | tail -1 |
		sed "s/^/w7-steps: $s: strict /"
done
echo "== Windows"
win=()
for s in "${steps[@]}"; do
	win+=("$exp/$s.raw")
done
python3 -I "$here/page-place.py" "$cs" "$cc" "$sig" "$exp/step00.raw" "${win[@]}"
echo "== ours"
python3 -I "$here/page-place.py" "$cs" "$cc" "$sig" "$exp/step00.raw" "${ours[@]}"
