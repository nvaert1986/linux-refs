#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# tool-seq-itest.sh: the tool sequences of spec 037 T017
# (tests/lab/steps/037/tool-sequences.sh) through the kernel writer (spec
# 038). The static test VM has no cp, rsync or tar, so the init does what
# they do, one system call at a time, from an operation list made here
# (init.c step_disk(): mkdir, put, rename, rmr, xval): in a new top folder
# /t, a copy of an invented tree (cp -a), a changed copy of it written as
# rsync writes (each file as ".NAME.XXXXXX", then renamed), the tree
# unpacked in tar's member order, an editor's save (a temporary file
# renamed over doc.txt), one subtree removed (rm -r) and a user.* xattr.
# The same steps run with the real tools on a local directory. For each
# folder of a round-trip set (seed.raw) a copy of the seed is attached
# writable (one VM for all); afterwards: every operation ok, the strict
# checker with the clean payload, diff -r of the local result and a
# read-only refs-fuse mount, the xattr.
#
# Usage: tests/kernel/tool-seq-itest.sh BZIMAGE --set DIR --mnt DIR
#        [--keep]
# --keep: the written volume stays as DIR/<folder>/tools/volume.raw with
# checks.txt, strict.txt, diff-after.txt (the round-trip layout);
# otherwise everything is in a temporary folder. REFS_MODULE and
# REFS_APPEND pass through to run.sh. Exit status: 0 passed, 1 not.
set -uo pipefail
bz=${1:?usage: tool-seq-itest.sh BZIMAGE --set DIR --mnt DIR [--keep]}
shift
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
set_dir='' mnt='' keep=0
while (($#)); do
	case $1 in
	--set) set_dir=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	--keep) keep=1 ;;
	*) echo "tool-seq-itest: unknown argument $1"; exit 2 ;;
	esac
	shift
done
[[ -d $mnt && -d $set_dir ]] || { echo "tool-seq-itest: --set DIR --mnt DIR"; exit 2; }
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work tseq.XXXXXX)
trap 'findmnt -n "$mnt" >/dev/null 2>&1 && fusermount3 -u "$mnt"; rm -rf "$work"' EXIT
mkdir -p "$work/steps" "$work/local"

# the invented tree of tool-sequences.sh (the same generator and seed)
python3 -I - "$work/src" <<'PY'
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
tar -C "$work/src" -cf "$work/tree.tar" .
# the local result with the real tools (tool-sequences.sh steps())
t=$work/local/t
mkdir "$t" &&
cp -a "$work/src" "$t/cp" &&
cp -a "$work/src" "$work/src2" && printf 'changed' >"$work/src2/docs/file-new.txt" &&
rm "$work/src2/src/lib"/* &&
rsync -a --no-owner --no-group --no-perms "$work/src2/" "$t/rs/" &&
mkdir "$t/tar" && tar -C "$t/tar" -xf "$work/tree.tar" --no-same-owner &&
printf 'version 1\n' >"$t/doc.txt" &&
printf 'version 2\n' >"$t/.doc.txt.swp" && mv "$t/.doc.txt.swp" "$t/doc.txt" &&
rm -r "$t/tar/docs" || { echo "tool-seq-itest: the local steps failed"; exit 2; }
# the same steps as single system calls for the init
python3 -I - "$work/src" "$work/src2" "$work/tree.tar" >"$work/tools.ops" <<'PY'
import os, random, sys, tarfile
src, src2, tar = sys.argv[1:4]
rnd = random.Random(41)
out = []
def put(p, data):
    out.append("put\t%s\t%s" % (p, data.hex()))
def tree(base, dst, rsync=False):
    out.append("mkdir\t" + dst)
    for d, dirs, files in os.walk(base):
        dirs.sort()
        rel = os.path.relpath(d, base)
        here = dst if rel == "." else dst + "/" + rel
        for n in dirs:
            out.append("mkdir\t%s/%s" % (here, n))
        for n in sorted(files):
            data = open(os.path.join(d, n), "rb").read()
            if rsync:
                tmp = "%s/.%s.%s" % (here, n, "".join(
                    rnd.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                    for _ in range(6)))
                put(tmp, data)
                out.append("rename\t%s\t%s/%s" % (tmp, here, n))
            else:
                put("%s/%s" % (here, n), data)
out.append("mkdir\t/t")
tree(src, "/t/cp")
tree(src2, "/t/rs", rsync=True)
out.append("mkdir\t/t/tar")
with tarfile.open(tar) as tf:
    for m in tf.getmembers():
        name = os.path.normpath(m.name)
        if name == ".":
            continue
        if m.isdir():
            out.append("mkdir\t/t/tar/" + name)
        elif m.isfile():
            put("/t/tar/" + name, tf.extractfile(m).read())
put("/t/doc.txt", b"version 1\n")
put("/t/.doc.txt.swp", b"version 2\n")
out.append("rename\t/t/.doc.txt.swp\t/t/doc.txt")
out.append("rmr\t/t/tar/docs")
out.append("xval\t/t/doc.txt\tnote\tinvented")
print("\n".join(out))
PY
nops=$(wc -l <"$work/tools.ops")
args=()
names=()
i=0
for d in "$set_dir"/*/; do
	n=$(basename "$d")
	[[ -e $d/seed.raw ]] || continue
	cp --sparse=always "$(readlink -f "$d/seed.raw")" "$work/$n.raw" &&
		chmod u+w "$work/$n.raw" || exit 1
	cp "$work/tools.ops" "$work/steps/rwstep$i.ops"
	args+=("$work/$n.raw::rw=step")
	names+=("$n")
	i=$((i + 1))
done
fail=0
REFS_LOG_DIR=${REFS_LOG_DIR:-$work/log} REFS_STEP_DIR=$work/steps \
	"$repo/tests/kernel/run.sh" "$bz" "${args[@]}" >"$work/run.txt" 2>&1 || fail=1
grep -E '^run:' "$work/run.txt" | grep -v 'entries equal'
log=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$work/run.txt" | head -1).listing
[[ -f $log ]] || { echo "tool-seq-itest: no listing of the VM"; exit 1; }
for i in "${!names[@]}"; do
	n=${names[i]}
	o=$work/out/$n
	((keep)) && o=$set_dir/$n/tools
	mkdir -p "$o"
	img=$work/$n.raw
	: >"$o/checks.txt"
	bad() { echo "tool-seq-itest: FAIL: $*" >>"$o/checks.txt"; }
	ok=$(grep -c "\"step\":\"rwstep$i\".*\"result\":\"ok\"" "$log")
	((ok == nops)) || bad "$ok of $nops operations ok: $(grep "\"step\":\"rwstep$i\"" "$log" |
		grep -v '"ok"' | head -3 | tr '\n' ' ')"
	"$tools/refs-info" --check --strict "$img" >"$o/strict.txt" 2>&1 || bad "strict checker"
	grep -q 'Clean payload: *yes' "$o/strict.txt" || bad "no clean payload"
	if "$tools/refs-fuse" -o ro,streams=xattr "$img" "$mnt" >"$o/fuse.log" 2>&1; then
		diff -r "$work/local/t" "$mnt/t" >"$o/diff-after.txt" 2>&1 ||
			bad "after: $(head -3 "$o/diff-after.txt")"
		if command -v getfattr >/dev/null; then
			[[ $(getfattr -n user.note --only-values "$mnt/t/doc.txt" 2>/dev/null) == invented ]] ||
				bad "xattr after"
		fi
		fusermount3 -u "$mnt"
	else
		bad "read-only refs-fuse mount"
	fi
	if [[ -s $o/checks.txt ]]; then
		fail=1
		echo "$n tools: FAIL"
		sed 's/^/    /' "$o/checks.txt"
	else
		echo "tool-seq-itest: $n: passed ($nops operations)" | tee "$o/checks.txt"
	fi
	((keep)) && mv "$img" "$o/volume.raw"
done
exit $fail
