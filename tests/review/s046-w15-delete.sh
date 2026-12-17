#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046, W-15 (a), EXP-865 (Server 2016, 3.1) and EXP-866 (Windows 10
# 1703, 3.2), 4 KiB: deletes of named streams from two files of 300
# streams of 5,000 bytes (record trees of level 3), K\k.bin from the end
# and K\j.bin from the start, down to 150, 40, 10, 3 and 0 streams.
# Starting from Windows' own s1, refs-wstep makes the same deletes step by
# step; after each step both record trees must have Windows' form (root
# level and rows, pages and rows per level) and the record's +0x18 (pages
# below the root) and +0x20 (rows), and refs-info --check --strict must be
# clean. The images are only read; the copies lie in a temporary folder.
# Exit: 0 pass, 1 a finding, 77 no tools or no captures.
set -u
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=$repo/userspace/build
[[ -x $B/refs-wstep && -x $B/rb-tdump && -x $B/refs-info ]] || exit 77
[[ -f $X/EXP-865/s6.raw || -f $X/EXP-866/s6.raw ]] || exit 77
tmp=$(mktemp -d "${TMPDIR:-/tmp}/s046w15.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
counts=(300 150 40 10 3 0)
# the deletes of step s(K+2): k.bin from the end, j.bin from the start
ops() {	# K
	local a=${counts[$1]} b=${counts[$1 + 1]} i n=0 first
	first=$((300 - a + 1))
	{
		for ((i = a; i > b; i--)); do
			printf 'xdel\t/K/k.bin\tst%04d\n' "$i"
		done
		for ((i = first; i < first + a - b; i++)); do
			printf 'xdel\t/K/j.bin\tst%04d\n' "$i"
		done
	} | while IFS= read -r l; do
		echo "$l"
		n=$((n + 1))
		((n % 20)) || echo commit
	done
	echo sync
}
# root level, node flags, rows; pages and rows per level; +0x18, +0x20
shape() {	# IMAGE PATH
	python3 -I - "$B/rb-tdump" "$1" "$2" <<'PY'
import collections, subprocess, sys
tdump, img, path = sys.argv[1:4]
out = subprocess.run([tdump, img, "--rtree", path], capture_output=True,
                     text=True).stdout
lv = collections.defaultdict(list)
root = None
for line in out.splitlines():
    p = line.split()
    if p and p[0] == "node":
        if p[1] == "0":
            root = (p[3], p[5], p[7])
        else:
            lv[int(p[3])].append(p[7])
rec = subprocess.run([tdump, img, "--record", path], capture_output=True,
                     text=True).stdout.split()
h = bytes.fromhex(rec[3]) if len(rec) > 3 else b""
print(root, sorted(lv.items(), reverse=True),
      int.from_bytes(h[0x18:0x20], "little"),
      int.from_bytes(h[0x20:0x28], "little"))
PY
}
for e in EXP-865 EXP-866; do
	[[ -f $X/$e/s1.raw && -f $X/$e/s6.raw ]] || continue
	src=$X/$e/s1.raw
	for k in 0 1 2 3 4; do
		st=$((k + 2))
		ops "$k" > "$tmp/ops.flat"
		rm -rf "$tmp/run"
		if ! env -u REFS_TEST_WRITE_OLD "$B/refs-wstep" --image "$src" \
				--ops "$tmp/ops.flat" --out "$tmp/run" \
				--save-image "$tmp/m$st.raw" > "$tmp/w.txt" 2>&1 ||
		   grep -q '"errno":[1-9]' "$tmp/run/ops.json"; then
			echo "$e s$st: the deletes failed" >&2
			cat "$tmp/w.txt" >&2
			fail=1
			break
		fi
		for f in /K/k.bin /K/j.bin; do
			w=$(shape "$X/$e/s$st.raw" "$f")
			m=$(shape "$tmp/m$st.raw" "$f")
			if [[ $w != "$m" ]]; then
				echo "$e s$st $f: Windows $w, ours $m" >&2
				fail=1
			fi
		done
		if ! "$B/refs-info" --check --strict "$tmp/m$st.raw" \
				> "$tmp/strict.txt" 2>&1; then
			echo "$e s$st: refs-info --check --strict:" >&2
			grep -E 'error|Result' "$tmp/strict.txt" | head -5 >&2
			fail=1
		fi
		[[ $src == "$X/$e/s1.raw" ]] || rm -f "$src"
		src=$tmp/m$st.raw
	done
	rm -f "$src"
done
exit $fail
