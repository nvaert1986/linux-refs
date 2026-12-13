#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# markers-check.sh: the compressed and shared-cluster markers (spec 090
# SC-001, SC-002) through refs-ls --markers and refs-fuse, on the lab
# volumes (no VM; the kernel driver's FIEMAP and lsattr run in the kernel
# lab):
#  - compression/exp*_after (spec 013 set, 3.14, LZ4/ZSTD, 4 and 64 KiB):
#    every file the meta lists in refused_paths is compressed (the list is
#    a capture-time rule and incomplete on exp102 to exp104, so files it
#    does not list may be compressed too), at least one file is compressed
#    when the meta names compressed containers, never more than the size;
#    exp*_before: 0 everywhere;
#  - refs-3.14/features_c{4,64}k (F-FEAT-020): dedup/copy-a.bin, copy-b.bin
#    and repeated.bin shared in full, half-shared.bin at least half (Q-113:
#    we count it in full), unique.bin and files without the dedup feature 0;
#  - refs-3.1 base images: shared_bytes null (no verified layout);
#  - refs-fuse on one compressed and one dedup volume: lsattr shows c for
#    the compressed files only, the xattrs equal refs-ls's numbers.
# Usage: tests/lab/markers-check.sh [BUILD]   (default userspace/build/test)
# Exit: 0 clean, 1 a difference, 77 no lab images or tools.
set -uo pipefail
B=${1:-userspace/build/test}
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
command -v python3 >/dev/null && command -v jq >/dev/null || exit 77
[[ -x $B/refs-ls ]] || exit 77
comp=("$C"/compression/exp*_after.raw "$C"/compression/exp*_before.raw)
feat=("$C"/refs-3.14/features_c4k_*.vhd "$C"/refs-3.14/features_c64k_*.vhd)
[[ -f ${comp[0]} && -f ${feat[0]} ]] || exit 77
tmp=$(mktemp -d)
trap 'mountpoint -q "$tmp/m" && fusermount3 -u "$tmp/m"; rm -rf "$tmp"' EXIT
fails=0
fail() {
	echo "markers: FAIL: $*"
	fails=1
}

# refs-ls --json --markers of image $1 into $2
markers() {
	"$B/refs-ls" -R --json --markers "$1" >"$2" 2>"$tmp/err" ||
		{ fail "$(basename "$1"): refs-ls: $(head -2 "$tmp/err")"; return 1; }
}

for img in "${comp[@]}"; do
	meta=${img%.raw}.meta.json
	[[ -f $meta ]] || continue
	markers "$img" "$tmp/ls.json" || continue
	python3 -I - "$tmp/ls.json" "$meta" "$(basename "$img")" <<'EOF' || fails=1
import json, sys
ls = json.load(open(sys.argv[1]))
meta = json.load(open(sys.argv[2]))
want = {p.replace("\\", "/") for p in meta.get("refused_paths") or []}
before = meta.get("stage") == "before"
bad = 0
seen = 0
for e in ls:
    if e["type"] != "file":
        continue
    p = e["path"].lstrip("/")
    if "markers_error" in e:
        print("markers: FAIL: %s: %s: error %d" % (sys.argv[3], p, e["markers_error"]))
        bad = 1
        continue
    c = e["compressed_bytes"]
    seen += c > 0
    if (p in want and not c) or c > e["size"] or (before and c):
        print("markers: FAIL: %s: %s: compressed_bytes %d, size %d, listed %s"
              % (sys.argv[3], p, c, e["size"], p in want))
        bad = 1
if not before and meta.get("compressed_containers") and not seen:
    print("markers: FAIL: %s: no compressed file" % sys.argv[3])
    bad = 1
sys.exit(bad)
EOF
done

for img in "${feat[@]}"; do
	man=${img%.vhd}.manifest.json
	[[ -f $man ]] || continue
	markers "$img" "$tmp/ls.json" || continue
	python3 -I - "$tmp/ls.json" "$man" "$(basename "$img")" <<'EOF' || fails=1
import json, sys
ls = json.load(open(sys.argv[1]))
man = json.load(open(sys.argv[2]))
dedup = {e["path"] for e in man["entries"] if "dedup" in (e.get("features") or [])}
bad = 0
seen = set()
for e in ls:
    if e["type"] != "file":
        continue
    p = e["path"].lstrip("/")
    if "markers_error" in e or e.get("shared_bytes") is None:
        print("markers: FAIL: %s: %s: %s" % (sys.argv[3], p, e.get("markers_error", "shared_bytes null")))
        bad = 1
        continue
    s, size = e["shared_bytes"], e["size"]
    name = p.rsplit("/", 1)[-1]
    if p in dedup:
        seen.add(name)
        if name == "unique.bin":
            ok, want = s == 0, "0"
        elif name == "half-shared.bin":
            ok, want = size // 2 <= s <= size, "at least half (Q-113)"
        else:
            ok, want = size <= s <= size + 65536, "the whole file"
        if not ok:
            print("markers: FAIL: %s: %s: shared_bytes %d, want %s" % (sys.argv[3], p, s, want))
            bad = 1
    elif s:
        print("markers: FAIL: %s: %s: shared_bytes %d, want 0" % (sys.argv[3], p, s))
        bad = 1
for n in ("copy-a.bin", "copy-b.bin", "half-shared.bin", "repeated.bin"):
    if n not in seen:
        print("markers: FAIL: %s: dedup/%s not checked" % (sys.argv[3], n))
        bad = 1
sys.exit(bad)
EOF
done

for img in "$C"/refs-3.1/*.vhd; do
	[[ -f $img ]] || continue
	markers "$img" "$tmp/ls.json" || continue
	jq -e 'map(select(.type == "file" and .shared_bytes != null)) | length == 0' \
		"$tmp/ls.json" >/dev/null ||
		fail "$(basename "$img"): shared_bytes on ReFS 3.1"
	break
done

# refs-fuse: lsattr and the xattrs agree with refs-ls
if [[ -x $B/refs-fuse && -c /dev/fuse ]] && command -v fusermount3 >/dev/null &&
   command -v lsattr >/dev/null && command -v getfattr >/dev/null; then
	for img in "${comp[0]}" "${feat[0]}"; do
		mkdir -p "$tmp/m"
		"$B/refs-ls" -R --json --markers "$img" >"$tmp/ls.json" 2>/dev/null || continue
		if ! "$B/refs-fuse" "$img" "$tmp/m" 2>"$tmp/fuse"; then
			fail "$(basename "$img"): refs-fuse: $(head -2 "$tmp/fuse")"
			continue
		fi
		jq -r '.[] | select(.type == "file" and (.markers_error == null)) |
		       [.path, .compressed_bytes, (.shared_bytes // "none")] | @tsv' \
			"$tmp/ls.json" | head -200 >"$tmp/want"
		while IFS=$'\t' read -r p c s; do
			f=$tmp/m/${p#/}
			flags=$(lsattr -- "$f" 2>/dev/null | awk '{ print $1 }')
			has_c=0
			[[ $flags == *c* ]] && has_c=1
			if (((c > 0) != has_c)); then
				fail "$(basename "$img"): $p: lsattr '$flags', compressed_bytes $c"
			fi
			x=$(getfattr --only-values -n system.refs_compressed -- "$f" 2>/dev/null)
			[[ $x == "$c" ]] ||
				fail "$(basename "$img"): $p: system.refs_compressed '$x', want $c"
			x=$(getfattr --only-values -n system.refs_shared -- "$f" 2>/dev/null)
			[[ $s == none && -z $x || $x == "$s" ]] ||
				fail "$(basename "$img"): $p: system.refs_shared '$x', want $s"
		done <"$tmp/want"
		fusermount3 -u "$tmp/m"
	done
fi
exit $fails
