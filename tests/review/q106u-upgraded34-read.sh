#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Q-106 (2.0.0-beta2): on a 3.4 volume upgraded to 3.7 (Server 2022) or
# 3.14 (Server 2025), boot sector flag 0x20 clear, the pages below a record
# moved after the upgrade keep the old folder's table ID and one table can
# mix IDs (F-WR-125, F-REC-008 exception). The reader refused D\big2 there
# ("table ID"). On the lab q106u images this checks, through the build in
# $1, on copies:
#  - every file of the four upgraded images reads in full;
#  - its content equals the same file's on the 3.4 source image (files
#    moved or renamed by the guest are matched by their last name, C\f2x
#    became A\f2), D\big2 after Windows' write equals the hash the guest
#    logged;
#  - refs-info --strict reports no errors;
#  - refs-fuse mounts all four for writing (Q-107; Server 2025's with
#    checkpoint flags 0x2602 kept, Q-108, and 3.4's schema rows and
#    journal ID form kept, Q-110; the writes themselves:
#    q107-upgraded34-rw.sh).
# Exit: 0 clean, 1 a difference, 77 no lab images or python3.
set -u
B=${1:-userspace/build/test}
src=${REFS_Q106U:-/mnt/vm/linux-refs-work/b6-seeds/q106u}
command -v python3 >/dev/null || exit 77
base=q106u-3.4-srv2019.raw
up=(q106u-3.4-upgraded-srv2022-3.7.raw q106u-3.4-upgraded-srv2025-3.14.raw
    q106u-3.4-upgraded-srv2022-3.7-big2-written.raw
    q106u-3.4-upgraded-srv2025-3.14-big2-written.raw)
for f in "$base" "${up[@]}"; do
	[[ -f $src/$f ]] || exit 77
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
fail() {
	echo "q106u: FAIL: $*"
	fails=1
}

# "sha path" per file of image $1
sums() {
	local f out
	"$B/refs-ls" -R --json "$1" >"$tmp/ls.json" 2>/dev/null || return 1
	python3 -I -c '
import json, sys
for e in json.load(open(sys.argv[1])):
    if e["type"] != "dir":
        print(e["path"])' "$tmp/ls.json" >"$tmp/files" || return 1
	while read -r f; do
		out=$("$B/refs-cat" --sha256 "$1" "$f" 2>&1) ||
			{ echo "ERR $f"; continue; }
		echo "$out $f"
	done <"$tmp/files"
}

for f in "$base" "${up[@]}"; do
	cp --sparse=always "$src/$f" "$tmp/$f" || exit 77
done
sums "$tmp/$base" >"$tmp/base.sums" || fail "$base: refs-ls"
want_big2=$(grep -ho 'big2 sha256 [0-9a-f]*' "$src"/c-srv2022-guest-ops.log |
	    awk '{ print $3 }')
for f in "${up[@]}"; do
	sums "$tmp/$f" >"$tmp/up.sums" || { fail "$f: refs-ls"; continue; }
	grep '^ERR' "$tmp/up.sums" | while read -r _ p; do
		echo "q106u: FAIL: $f: $p does not read"
	done
	grep -q '^ERR' "$tmp/up.sums" && fails=1
	written=0
	[[ $f == *written* ]] && written=1
	python3 -I - "$tmp/base.sums" "$tmp/up.sums" "$written" \
		"$want_big2" <<'EOF' || fail "$f: content differs from the 3.4 source"
import sys
def load(p):
    m = {}
    for l in open(p):
        s, path = l.split()
        if s != "ERR":
            m[path] = s
    return m
base = {k.rsplit("/", 1)[-1].replace("f2x", "f2"): v
        for k, v in load(sys.argv[1]).items()}
up = load(sys.argv[2])
bad = 0
if "D/big2" not in up:
    print("q106u: D/big2 missing")
    bad = 1
for k, v in up.items():
    if k == "D/big2" and sys.argv[3] == "1":
        want = sys.argv[4]
    else:
        want = base.get(k.rsplit("/", 1)[-1])
    if want is not None and want != v:
        print("q106u: %s: %s, want %s" % (k, v, want))
        bad = 1
sys.exit(bad)
EOF
	"$B/refs-info" --strict "$tmp/$f" >"$tmp/strict" 2>&1
	grep -q 'Result: *0 errors' "$tmp/strict" ||
		{ fail "$f: refs-info --strict"; grep error "$tmp/strict" | head -5; }
	if [[ -x $B/refs-fuse && -c /dev/fuse ]]; then
		mkdir -p "$tmp/mnt"
		if "$B/refs-fuse" -o rw,experimental_write "$tmp/$f" "$tmp/mnt" \
			>"$tmp/fuse" 2>&1; then
			fusermount3 -u "$tmp/mnt"
		else
			fail "$f: refused: $(cat "$tmp/fuse")"
		fi
	fi
done
exit $fails
