#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046, SC-001 round 3: 3.1 and 3.2 images (4 KiB) for the Windows
# check of the F-WR-132 (a) and (b) writing: move-on chains (a file moved
# A to B to C in two steps and in one, on to a fourth folder, back from C
# to the origin, the delete of a file still forwarded, an append in the
# third folder) and files with 320 and 1,000 named streams of 5,000 bytes
# (record trees of level 3). Each image starts as a copy of Windows' own
# fresh format (the RE's EXP-863 and EXP-864 step00) and is written by
# refs-wstep (the shipped switch); it is checked with refs-info --check
# --strict, and the record trees are listed (rb-tdump --rtree).
#
# Round 3b and 3c (beta4, after the Server 2016 bug check): 3.1 to 3.3
# pages stay in container 0 (refs_alloc_open(), F-WR-130 follow-up; 3b
# also kept 0x830 of its clusters free, 3c no more), which holds fewer
# streams of 5,000 bytes (their rows are metadata pages): K_STREAMS and
# K2_STREAMS set the counts of K\k.bin and K\k2.bin (default 320 and
# 1,000, round 3; 0 leaves the file without streams), and FILL=1 adds a
# 3.1 image whose container 0 is filled with small files up to the
# writer's own limit.
#
# Round 3d (beta4, F-CONT-010): on 3.1 at 4 KiB pages go on past container
# 0 again and the writer keeps the container's checksum slots; ONLY=3.1
# makes the 3.1 image alone.
#
# Usage: [K_STREAMS=N] [K2_STREAMS=N] [FILL=1] [ONLY=3.1]
#	w3132-r3-images.sh OUT_DIR
set -eu
out=${1:?usage: w3132-r3-images.sh OUT_DIR}
k1=${K_STREAMS:-320}
k2=${K2_STREAMS:-1000}
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=$repo/userspace/build
T=$'\t'
streams() {	# PATH FIRST LAST
	local i
	for i in $(seq "$2" "$3"); do
		printf 'xset\t%s\tst%04d\t5000\t%s%d\n' "$1" "$i" "${1##*/}" "$i"
	done
}
ops() {
	printf '%s\n' "mkdir${T}/A" "mkdir${T}/B" "mkdir${T}/C" "mkdir${T}/D" \
		"mkdir${T}/K" \
		"create${T}/A/m1.txt${T}6000${T}m1" \
		"create${T}/A/m2.txt${T}3000${T}m2" \
		"create${T}/A/m3.txt${T}2000${T}m3" \
		"create${T}/A/m4.txt${T}4096${T}m4" \
		"create${T}/A/m5.txt${T}700${T}m5" \
		"create${T}/A/stay.txt${T}100${T}st" \
		"create${T}/K/k.bin${T}10${T}k" \
		"create${T}/K/k2.bin${T}10${T}k2" sync \
		"rename${T}/A/m1.txt${T}/B/m1.txt" commit \
		"rename${T}/B/m1.txt${T}/C/m1.txt" commit \
		"rename${T}/A/m2.txt${T}/B/m2.txt" \
		"rename${T}/B/m2.txt${T}/C/m2.txt" \
		"append${T}/C/m1.txt${T}4096${T}a1" commit \
		"rename${T}/A/m3.txt${T}/B/m3.txt" commit \
		"rename${T}/B/m3.txt${T}/C/m3.txt" commit \
		"rename${T}/C/m3.txt${T}/A/m3.txt" commit \
		"rename${T}/A/m4.txt${T}/B/m4.txt" commit \
		"rename${T}/B/m4.txt${T}/C/m4.txt" commit \
		"rename${T}/C/m4.txt${T}/D/m4.txt" \
		"append${T}/D/m4.txt${T}3000${T}a4" commit \
		"rename${T}/A/m5.txt${T}/B/m5.txt" commit \
		"rename${T}/B/m5.txt${T}/C/m5.txt" commit \
		"delete${T}/C/m2.txt" sync
	((k1)) && streams /K/k.bin 1 "$k1"
	echo commit
	((k2)) && streams /K/k2.bin 1 "$k2"
	echo sync
}
one() {	# NAME EXP
	local d=$out/$1 src=$X/$2/step00.raw
	rm -rf "$d"
	mkdir -p "$d"
	ops > "$d/step.flat"
	"$B/refs-wstep" --image "$src" --ops "$d/step.flat" --out "$d/run" \
		--save-image "$d/volume.raw" > "$d/wstep.txt" 2>&1
	if grep -q '"errno":[1-9]' "$d/run/ops.json"; then
		echo "$1: an operation failed" >&2
		return 1
	fi
	python3 -I -c 'import json, sys
for line in open(sys.argv[1]):
    d = json.loads(line)
json.dump(d["manifest"], open(sys.argv[2], "w"), indent=1)' \
		"$d/run/checks.jsonl" "$d/expected.json"
	"$B/refs-info" --check --strict "$d/volume.raw" > "$d/strict.txt" 2>&1
	for f in /K/k.bin /K/k2.bin; do
		echo "$f"
		"$B/rb-tdump" "$d/volume.raw" --rtree "$f" | grep '^node' || true
	done > "$d/trees.txt"
	sha256sum "$src" | sed "s|$src|$2/step00.raw|" > "$d/source.sha256"
}
# 3.1: small files in /F until the writer refuses new names (ENOSPC: the
# budget keeps one change's pages and one delete's in container 0);
# the image keeps the files made before the first refusal
fill() {	# NAME EXP
	local d=$out/$1 src=$X/$2/step00.raw i n
	rm -rf "$d"
	mkdir -p "$d"
	{
		echo "mkdir${T}/F"
		for i in $(seq 1 2000); do
			printf 'create\t/F/f%04d.txt\t%d\tf%d\n' "$i" $((i % 7 * 100)) "$i"
			((i % 50)) || echo commit
		done
		echo sync
	} > "$d/try.flat"
	"$B/refs-wstep" --image "$src" --ops "$d/try.flat" --out "$d/try" \
		> /dev/null 2>&1
	n=$(python3 -I -c 'import json, sys
ops = json.load(open(sys.argv[1]))
print(next((o["index"] for o in ops if o["errno"]), len(ops)))' \
		"$d/try/ops.json")
	rm -rf "$d/try"
	head -n "$n" "$d/try.flat" > "$d/step.flat"
	rm -f "$d/try.flat"
	echo sync >> "$d/step.flat"
	"$B/refs-wstep" --image "$src" --ops "$d/step.flat" --out "$d/run" \
		--save-image "$d/volume.raw" > "$d/wstep.txt" 2>&1
	if grep -q '"errno":[1-9]' "$d/run/ops.json"; then
		echo "$1: an operation failed" >&2
		return 1
	fi
	python3 -I -c 'import json, sys
for line in open(sys.argv[1]):
    d = json.loads(line)
json.dump(d["manifest"], open(sys.argv[2], "w"), indent=1)' \
		"$d/run/checks.jsonl" "$d/expected.json"
	"$B/refs-info" --check --strict "$d/volume.raw" > "$d/strict.txt" 2>&1
	sha256sum "$src" | sed "s|$src|$2/step00.raw|" > "$d/source.sha256"
}
mkdir -p "$out"
one 3.1-4k-exp863 EXP-863
if [[ ${ONLY:-} != 3.1 ]]; then
	one 3.2-4k-exp864 EXP-864
fi
if [[ ${FILL:-0} == 1 ]]; then
	fill 3.1-4k-exp863-cont0 EXP-863
fi
