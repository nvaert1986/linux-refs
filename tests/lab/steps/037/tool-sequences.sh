#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# tool-sequences.sh: everyday tools on refs-fuse read-write (spec 037
# T017, Story 2): on a copy of SEED, in a new top folder, cp -a of an
# invented tree, rsync -a --no-owner --no-group of a changed copy of it,
# tar x of an archive, an editor's save (a temporary file renamed over the
# file), a user.* xattr, rm -r of one subtree. Each result is compared
# with the same steps on a local directory (diff -r), during the session
# and after the unmount through a read-only mount; then the strict
# checker. The written image stays in OUT for the Windows round trip.
#
# Usage: tool-sequences.sh --image SEED --mnt DIR --out DIR [--tools DIR]
# Exit status: 0 passed, 1 a check failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
image='' mnt='' out=''
while (($#)); do
	case $1 in
	--image) image=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--tools) tools=${2:?}; shift ;;
	-h | --help) sed -n '3,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "tool-sequences: unknown argument: $1" >&2; exit 2 ;;
	esac
	shift
done
[[ -f $image && -d $mnt && -n $out ]] || { echo "tool-sequences: see --help" >&2; exit 2; }
mkdir -p "$out"
vol=$out/volume.raw
loc=$out/local
pid=
fail=0
bad() { echo "tool-sequences: FAIL: $*" | tee -a "$out/checks.txt"; fail=1; }
stop() {
	if findmnt -n "$mnt" >/dev/null 2>&1; then
		fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"
	fi
	[[ -n $pid ]] && wait "$pid" 2>/dev/null
	pid=
}
trap stop EXIT
start() {
	"$tools/refs-fuse" -f -o "$1" "$vol" "$mnt" >>"$out/fuse.log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		findmnt -n "$mnt" >/dev/null 2>&1 && return 0
		sleep 0.1
	done
	bad "mount $1"
	exit 1
}

cp --sparse=always "$image" "$vol" && chmod u+w "$vol" || exit 2
rm -rf "$loc" "$out/src" "$out/tree.tar"
: >"$out/checks.txt"
: >"$out/fuse.log"
# an invented tree: three levels, small and larger files, an empty one
python3 -I - "$out/src" <<'PY'
import os, random, sys
root = sys.argv[1]
rnd = random.Random(37)
for d in ("docs", "docs/notes", "docs/notes/old", "src", "src/lib", "empty"):
    os.makedirs(os.path.join(root, d), exist_ok=True)
sizes = [0, 1, 100, 4095, 4096, 4097, 70000, 300000]
for i in range(24):
    d = rnd.choice(["docs", "docs/notes", "docs/notes/old", "src", "src/lib", "."])
    with open(os.path.join(root, d, "file%02d.bin" % i), "wb") as f:
        f.write(rnd.randbytes(rnd.choice(sizes)))
PY
mkdir -p "$loc"
tar -C "$out/src" -cf "$out/tree.tar" .

steps() {	# DIR: the tool steps below DIR/t
	local t=$1/t
	mkdir "$t" &&
	cp -a "$out/src" "$t/cp" &&
	cp -a "$out/src" "$out/src2" && printf 'changed' >"$out/src2/docs/file-new.txt" &&
	rm "$out/src2/src/lib"/* &&
	rsync -a --no-owner --no-group --no-perms "$out/src2/" "$t/rs/" &&
	mkdir "$t/tar" && tar -C "$t/tar" -xf "$out/tree.tar" --no-same-owner &&
	printf 'version 1\n' >"$t/doc.txt" &&
	printf 'version 2\n' >"$t/.doc.txt.swp" && mv "$t/.doc.txt.swp" "$t/doc.txt" &&
	rm -r "$t/tar/docs"
	local rc=$?
	rm -rf "$out/src2"
	return $rc
}

steps "$loc" || { echo "tool-sequences: the local steps failed" >&2; exit 2; }
start rw,experimental_write,streams=xattr
steps "$mnt" 2>"$out/steps.err" || bad "a tool failed: $(head -3 "$out/steps.err")"
if command -v setfattr >/dev/null; then
	setfattr -n user.note -v invented "$mnt/t/doc.txt" || bad "setfattr"
fi
diff -r "$loc/t" "$mnt/t" >"$out/diff-live.txt" 2>&1 || bad "live: $(head -3 "$out/diff-live.txt")"
stop
"$tools/refs-info" --check --strict "$vol" >"$out/strict.txt" 2>&1 || bad "strict checker"
grep -q 'Clean payload: *yes' "$out/strict.txt" || bad "no clean payload"
start ro,streams=xattr
diff -r "$loc/t" "$mnt/t" >"$out/diff-after.txt" 2>&1 || bad "after: $(head -3 "$out/diff-after.txt")"
if command -v getfattr >/dev/null; then
	[[ $(getfattr -n user.note --only-values "$mnt/t/doc.txt" 2>/dev/null) == invented ]] ||
		bad "xattr after"
fi
stop
rm -rf "$loc" "$out/src" "$out/tree.tar"
((fail)) || echo "tool-sequences: $(basename "$image"): passed" | tee -a "$out/checks.txt"
exit $fail
