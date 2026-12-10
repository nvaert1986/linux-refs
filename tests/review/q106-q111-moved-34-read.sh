#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# 1.5.3: two reader fixes found by the 2.x writer work, checked on the
# Windows-written lab images, through the build in $1:
#  1. On every volume whose boot sector flag 0x20 is clear (plain 3.4,
#     written by Server 2019 and Windows 10, and 3.1 to 3.4 volumes that
#     Windows upgraded), a big file moved to another folder in a later
#     session keeps the pages below its record with the old folder's table
#     ID (F-REC-008 exception, Q-106, Q-108). 1.5.2 refused such files
#     ("table ID"). Images: lab q106u (Server 2022 and 2025 upgrades of
#     3.4, D\big2) and q108u (plain 3.4 by Server 2019 and Windows 10,
#     D2\big2; 3.1 upgrades).
#  2. A folder whose stored row count is below its rows (left by Windows'
#     own failed renames and moves on Server 2025 upgrades of 3.4,
#     F-BTREE-024, Q-111). 1.5.2 refused the folder ("more rows than
#     counted"). Images: lab q109 and q111.
# Checks:
#  - every folder of every image lists and every file reads in full;
#  - q106u: each file's content equals the same file's on the 3.4 source
#    image (files moved or renamed by the guest are matched by their last
#    name, C\f2x became A\f2); D\big2 after Windows' write equals the hash
#    the guest logged.
# Reads the images in place (the tools never write).
# Exit: 0 clean, 1 a difference, 77 no lab images or python3.
set -u
B=${1:-userspace/build/test}
q106u=${REFS_Q106U:-/mnt/vm/linux-refs-w21/q106u}
runs=${REFS_W20RUN:-/mnt/vm/linux-refs/w20run}
command -v python3 >/dev/null || exit 77
base=q106u-3.4-srv2019.raw
up=(q106u-3.4-upgraded-srv2022-3.7.raw q106u-3.4-upgraded-srv2025-3.14.raw
    q106u-3.4-upgraded-srv2022-3.7-big2-written.raw
    q106u-3.4-upgraded-srv2025-3.14-big2-written.raw)
for f in "$base" "${up[@]}"; do
	[[ -f $q106u/$f ]] || exit 77
done
others=()
for d in "$runs"/q108u/*/ "$runs"/q109/*/ "$runs"/q111/*/; do
	[[ -f $d/after.raw ]] && others+=("$d/after.raw")
done
((${#others[@]})) || exit 77
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
fail() {
	echo "q106-q111: FAIL: $*"
	fails=1
}

# "sha path" per file of image $1 ("ERR path" for a file that does not
# read); fails when a folder does not list
sums() {
	local f out
	"$B/refs-ls" -R --json "$1" >"$tmp/ls.json" 2>"$tmp/ls.err" || return 1
	python3 -I -c '
import json, sys
for e in json.load(open(sys.argv[1])):
    if e["type"] != "dir":
        print(e["path"])' "$tmp/ls.json" >"$tmp/files" || return 1
	while read -r f; do
		out=$("$B/refs-cat" --sha256 "$1" "$f" 2>&1) ||
			{ echo "ERR $f"; continue; }
		echo "${out%% *} $f"
	done <"$tmp/files"
}

# every folder lists and every file reads
reads() {	# IMAGE NAME OUT
	if ! sums "$1" >"$3"; then
		fail "$2: refs-ls: $(head -2 "$tmp/ls.err")"
		return 1
	fi
	if grep -q '^ERR' "$3"; then
		grep '^ERR' "$3" | head -5 | while read -r _ p; do
			echo "q106-q111: FAIL: $2: $p does not read"
		done
		fails=1
	fi
	return 0
}

reads "$q106u/$base" "$base" "$tmp/base.sums"
want_big2=$(grep -ho 'big2 sha256 [0-9a-f]*' "$q106u"/c-srv2022-guest-ops.log |
	    awk '{ print $3 }')
for f in "${up[@]}"; do
	reads "$q106u/$f" "$f" "$tmp/up.sums" || continue
	written=0
	[[ $f == *written* ]] && written=1
	python3 -I - "$tmp/base.sums" "$tmp/up.sums" "$written" \
		"$want_big2" <<'EOF' || fail "$f: content differs from the 3.4 source"
import sys
def load(p):
    m = {}
    for l in open(p):
        s, path = l.split(None, 1)
        if s != "ERR":
            m[path.strip()] = s
    return m
base = {k.rsplit("/", 1)[-1].replace("f2x", "f2"): v
        for k, v in load(sys.argv[1]).items()}
up = load(sys.argv[2])
bad = 0
big2 = [k for k in up if k.lstrip("/") == "D/big2"]
if not big2:
    print("q106-q111: D/big2 missing")
    bad = 1
for k, v in up.items():
    if k.lstrip("/") == "D/big2" and sys.argv[3] == "1":
        want = sys.argv[4]
    else:
        want = base.get(k.rsplit("/", 1)[-1])
    if want is not None and want != v:
        print("q106-q111: %s: %s, want %s" % (k, v, want))
        bad = 1
sys.exit(bad)
EOF
done
for img in "${others[@]}"; do
	name=${img#"$runs"/}
	reads "$img" "${name%/after.raw}" "$tmp/o.sums"
done
exit $fails
