#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046 W-13 (F-WR-132): 3.1 and 3.2 images (4 and 64 KiB) whose change
# journal was written by refs-wstep past the first cluster of its written
# part, for the Windows check. Each image starts as a copy of the RE's
# EXP-857 to EXP-860 s1 (Windows' own volume with a journal) and gets one
# step of creates, renames and deletes with a commit every third operation
# (4 KiB: 150 operations, 64 KiB: 600, so the written part passes the first
# cluster). Checked with refs-info --check --strict; the journal is listed
# with refs-usn and rb-tdump --journal.
#
# Usage: w13-journal-images.sh OUT_DIR
set -eu
out=${1:?usage: w13-journal-images.sh OUT_DIR}
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=$repo/userspace/build
ops() {	# COUNT
	python3 -I -c '
import sys
n = int(sys.argv[1])
live = []
k = 0
for i in range(n):
    kind = i % 5
    if kind in (0, 1, 3) or not live:
        name = "/w13_%04d_with_a_longer_file_name" % i
        print("create\t%s\t%d\tj" % (name, 100 + i))
        live.append(name)
    elif kind == 2:
        old = live.pop(0)
        new = "/r13_%04d_renamed_to_a_longer_name" % i
        print("rename\t%s\t%s" % (old, new))
        live.append(new)
    else:
        print("delete\t%s" % live.pop(0))
    k += 1
    if k % 3 == 0:
        print("commit")
print("sync")' "$1"
}
one() {	# NAME EXP COUNT CLUSTER
	local d=$out/$1 src=$X/$2/s1.raw next need
	rm -rf "$d"
	mkdir -p "$d"
	ops "$3" > "$d/step.flat"
	"$B/refs-usn" "$src" > "$d/journal-source.txt" 2>&1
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
	"$B/refs-usn" "$d/volume.raw" > "$d/journal.txt" 2> "$d/journal-info.txt"
	"$B/refs-usn" --json "$d/volume.raw" > "$d/journal.jsonl" 2>/dev/null
	"$B/rb-tdump" "$d/volume.raw" --journal > "$d/journal-rows.txt"
	next=$(sed -n 's/.*next USN \([0-9]*\).*/\1/p' "$d/journal-info.txt")
	need=$(((next + $4 - 1) / $4))
	echo "$1: next USN $next, written part $need clusters of $4"
	[ "$need" -ge 2 ] || { echo "$1: journal still in the first cluster" >&2; return 1; }
	sha256sum "$src" | sed "s|$src|$2/s1.raw|" > "$d/source.sha256"
}
mkdir -p "$out"
one 3.1-4k-exp857 EXP-857 150 4096
one 3.2-4k-exp858 EXP-858 150 4096
one 3.1-64k-exp859 EXP-859 600 65536
one 3.2-64k-exp860 EXP-860 600 65536
