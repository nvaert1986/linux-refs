#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Review finding 21 (1.5.2): a file moved on a 3.4 volume that Windows
# Server 2025 upgraded keeps its original number at +0x58 (F-REC-023,
# F-NS-042), which another file of its new directory can hold. refs-fuse
# and the kernel keyed files by (directory, +0x58), so two files shared one
# node: f14 showed f10's inode and data. On the Windows-written lab volumes
# with moved files this checks, through the build in $1:
#  - refs-ls --json: every file's ID equals the file ID Windows reported in
#    the run's manifest (f10: its original ID);
#  - refs-fuse, on the volumes that hold the collision (t082*-3.4):
#    distinct inode numbers for every file, each file's content equal to
#    refs-cat's and to the manifest, and each file's streams (names and
#    contents) as the manifest lists them.
# Mounts in a fresh folder under $TMPDIR, unmounted in a trap.
# Exit: 0 clean, 1 a difference, 77 no lab images, python3 or FUSE.
set -u
B=${1:-userspace/build/test}
runs=${REFS_W20RUN:-/mnt/vm/linux-refs/w20run}
command -v python3 >/dev/null || exit 77
imgs=()
for r in t082-3.4 t082b-3.4 mkfs1203-refs-3.4-2g-4k mkfs1203-refs-3.4-3g-4k; do
	[[ -f $runs/$r/after.raw && -f $runs/$r/manifest-after.json ]] &&
		imgs+=("$r")
done
((${#imgs[@]})) || exit 77
tmp=$(mktemp -d)
mnt=$tmp/mnt
cleanup() {
	mountpoint -q "$mnt" && { fusermount3 -u "$mnt" || fusermount3 -uz "$mnt"; }
	rm -rf "$tmp"
}
trap cleanup EXIT
fails=0
fail() {
	echo "f21: FAIL: $*"
	fails=1
}
fuse_ok=1
[[ -x $B/refs-fuse && -c /dev/fuse ]] && command -v fusermount3 >/dev/null ||
	fuse_ok=0

for r in "${imgs[@]}"; do
	img=$runs/$r/after.raw man=$runs/$r/manifest-after.json
	# IDs: refs-ls against the manifest (file_id: serial, number, directory)
	"$B/refs-ls" -lR --json "$img" / >"$tmp/ls.json" 2>/dev/null ||
		{ fail "$r: refs-ls"; continue; }
	python3 -I - "$tmp/ls.json" "$man" <<'EOF' || fail "$r: file IDs differ from Windows'"
import json, sys
ls = {e["path"]: e for e in json.load(open(sys.argv[1]))}
bad = 0
for e in json.load(open(sys.argv[2]))["entries"]:
    if e.get("type") != "file" or not e.get("file_id"):
        continue
    b = bytes.fromhex(e["file_id"])
    want = (int.from_bytes(b[16:24], "little"), int.from_bytes(b[8:16], "little"))
    p = e["path"].replace("\\", "/")
    got = (ls[p]["dir_id"], ls[p]["file_number"]) if p in ls else None
    if got != want:
        print(f"f21: {p}: id {got} want {want}")
        bad = 1
sys.exit(bad)
EOF
	[[ $r == t082* ]] || continue
	((fuse_ok)) || { echo "f21: $r: refs-fuse checks skipped (no FUSE)"; continue; }
	mkdir -p "$mnt"
	"$B/refs-fuse" "$img" "$mnt" 2>"$tmp/err" || { fail "$r: mount: $(cat "$tmp/err")"; continue; }
	# the manifest's files and streams, one line each: PATH STREAM SHA256
	python3 -I - "$man" >"$tmp/want" <<'EOF'
import json, sys
for e in json.load(open(sys.argv[1]))["entries"]:
    if e.get("type") != "file":
        continue
    p = e["path"].replace("\\", "/")
    print(p, ":", e["sha256"])
    for s in e.get("streams", []):
        print(p, s["name"], s["sha256"])
EOF
	# stat the collision's second name first: a shared node made it f10
	n=$(cd "$mnt" && find . -path ./.refs-streams -prune -o -type f -print |
		sort -r | xargs -d '\n' stat -c %i | sort | uniq -d | wc -l)
	[[ $n == 0 ]] || fail "$r: $n inode numbers shared by several files"
	[[ $(stat -c %i "$mnt/f10") != "$(stat -c %i "$mnt/f14")" ]] ||
		fail "$r: f10 and f14 share an inode"
	while read -r p s h; do
		if [[ $s == : ]]; then
			got=$(sha256sum <"$mnt/$p" | cut -c1-64)
			cat=$("$B/refs-cat" --sha256 "$img" "/$p" | cut -c1-64)
		else
			got=$(sha256sum <"$mnt/.refs-streams/$p/$s" | cut -c1-64)
			cat=$("$B/refs-cat" --sha256 --stream "$s" "$img" "/$p" | cut -c1-64)
		fi
		[[ $got == "$h" && $cat == "$h" ]] ||
			fail "$r: $p $s: fuse $got refs-cat $cat manifest $h"
	done <"$tmp/want"
	# each file's stream folder lists exactly its own streams
	while read -r p; do
		want=$(awk -v p="$p" '$1 == p && $2 != ":" { print $2 }' "$tmp/want" | sort)
		got=$(ls "$mnt/.refs-streams/$p" 2>/dev/null | sort)
		[[ $got == "$want" ]] || fail "$r: streams of $p: '$got' want '$want'"
	done < <(awk '$2 == ":" { print $1 }' "$tmp/want")
	fusermount3 -u "$mnt" || fail "$r: unmount"
done
((fails)) || echo "f21: ok (${imgs[*]})"
exit $fails
