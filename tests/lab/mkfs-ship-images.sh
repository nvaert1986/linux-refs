#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 047 T031 and T032: volumes of 3.1, 3.2 and 3.3 made by the shipped
# mkfs.refs (no test build) at captured sizes (1984 and 10176 MiB at 4 KiB,
# 1984 MiB at 64 KiB), each also written by refs-wstep (a short step:
# folders, files, an append, a rename, a delete, named streams). Every
# volume is checked with refs-info --check --strict. fresh.raw is the
# volume as mkfs made it, volume.raw the one after the writer step.
#
# Usage: mkfs-ship-images.sh OUT_DIR
set -eu
out=${1:?usage: mkfs-ship-images.sh OUT_DIR}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=$repo/userspace/build
T=$'\t'
ops() {
	printf '%s\n' "mkdir${T}/docs" "mkdir${T}/docs/sub" "mkdir${T}/data" \
		"create${T}/docs/a.txt${T}3000${T}a" \
		"create${T}/docs/b.txt${T}70000${T}b" \
		"create${T}/docs/sub/c.txt${T}100${T}c" \
		"create${T}/data/big.bin${T}1500000${T}big" \
		"create${T}/data/empty.txt${T}0${T}e" sync \
		"append${T}/docs/a.txt${T}5000${T}a2" commit \
		"rename${T}/docs/b.txt${T}/docs/sub/b-moved.txt" commit \
		"create${T}/data/tmp.txt${T}500${T}t" \
		"delete${T}/data/tmp.txt" commit \
		"xset${T}/docs/a.txt${T}note${T}20${T}n1" \
		"xset${T}/docs/a.txt${T}other${T}5000${T}n2" sync
	for i in $(seq 1 30); do
		printf 'create\t/data/f%02d.dat\t%d\tf%d\n' "$i" $((i * 777)) "$i"
		((i % 5)) || echo commit
	done
	echo sync
}
one() {	# NAME VERSION CLUSTER SIZE_MIB
	local d=$out/$1
	rm -rf "$d"
	mkdir -p "$d"
	"$B/mkfs.refs" -V "$2" -c "$3" --size $(($4 * 1048576)) -q "$d/fresh.raw" \
		> "$d/mkfs.txt" 2>&1
	"$B/refs-info" --check --strict "$d/fresh.raw" > "$d/strict-fresh.txt" 2>&1
	ops > "$d/step.flat"
	"$B/refs-wstep" --image "$d/fresh.raw" --ops "$d/step.flat" --out "$d/run" \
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
	grep -q "0 errors, 0 warnings" "$d/strict.txt" "$d/strict-fresh.txt"
	if head -c $((128 << 20)) "$d/fresh.raw" | grep -aq MKFSTEST; then
		echo "$1: test marker" >&2
		return 1
	fi
	echo "$1: ok"
}
mkdir -p "$out"
for v in 3.1 3.2 3.3; do
	one "$v-4k-1984m" "$v" 4096 1984
	one "$v-4k-10176m" "$v" 4096 10176
	one "$v-64k-1984m" "$v" 65536 1984
done
