#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fsck-refs-test.sh: fsck.refs (spec 058 T004, T005) on volumes made by
# mkfs.refs: a sound one, one with a damaged page, one that is no ReFS; the
# exit codes of fsck(8); the report writes nothing; a repair, its undo file
# and the undo; the manual page has every option of --help.
# Usage: fsck-refs-test.sh BUILD_DIR
# Exit status: 0 all passed, 1 a test failed.

set -euo pipefail

build=$(cd "${1:?usage: fsck-refs-test.sh BUILD_DIR}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
page=$here/../../man/fsck.refs.8
fsck=$build/fsck.refs
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

fail() {
	echo "fsck-refs-test: FAIL: $*"
	fails=$((fails + 1))
}

# run WANT_CODE[,CODE] ARGS...: the output is left in $out
run() {
	local want=$1 rc=0

	shift
	out=$("$fsck" "$@" 2>&1) || rc=$?
	[[ ,$want, == *,$rc,* ]] || fail "'$*': exit $rc, not $want: $out"
}

has() {
	grep -qF -- "$1" <<<"$out" || fail "no '$1' in: $out"
}

lacks() {
	! grep -qF -- "$1" <<<"$out" || fail "'$1' in: $out"
}

# The first cluster of root $2 (real clusters only)
root_lcn() {
	"$build/refs-info" --json "$1" | python3 -I -c '
import json, sys
r = json.load(sys.stdin)["roots"][int(sys.argv[1])]
assert r["real"]
print(r["lcn"])' "$2"
}

# The content of an image; blocks of zeros and holes count as nothing
sum() {
	python3 -I -c '
import hashlib, os, sys
h, fd = hashlib.sha256(), os.open(sys.argv[1], os.O_RDONLY)
size, at = os.fstat(fd).st_size, 0
while at < size:
    try:
        at = os.lseek(fd, at, os.SEEK_DATA)
    except OSError:
        break
    end = os.lseek(fd, at, os.SEEK_HOLE)
    at -= at % 65536
    while at < end:
        b = os.pread(fd, 65536, at)
        if b.strip(b"\0"):
            h.update(at.to_bytes(8, "little") + b)
        at += 65536
print(h.hexdigest())' "$1"
}

# When the file was last written, to the nanosecond
written() {
	stat -c %y "$1"
}

for ver in 3.4 3.7 3.14; do
	img=$tmp/v$ver.img
	truncate -s 4G "$img"
	"$build/mkfs.refs" -q -V "$ver" -c 65536 "$img" >/dev/null
	was=$(written "$img")

	run 0 "$img"
	has "ReFS $ver, 64 KiB clusters"
	has "No damage found."
	run 0 -n -q "$img"
	[[ $(wc -l <<<"$out") == 1 ]] || fail "-q prints more: $out"
	run 0 -a "$img"
	has "ReFS $ver, clean"

	# nothing to repair: nothing is written, no undo file is made
	run 0 --repair -y --undo-file "$tmp/none.undo" "$img"
	has "Nothing was written."
	[[ $(written "$img") == "$was" ]] || fail "$ver: the image was written"
	[[ ! -e $tmp/none.undo ]] || fail "$ver: an undo file for nothing"

	# a bad superblock copy: repaired, taken back, repaired again
	undo=$tmp/v$ver.undo
	good=$(sum "$img")
	printf '\xff' | dd of="$img" bs=1 conv=notrunc status=none \
		seek=$((($(stat -c %s "$img") / 65536 - 2) * 65536 + 0x60))
	bad=$(sum "$img")
	run 0,4 "$img"
	lacks "No damage"
	run 1 --repair -y --undo-file "$undo" "$img"
	has "Repaired."
	[[ $(sum "$img") == "$good" ]] || fail "$ver: not the old superblock"
	[[ $(stat -c %a "$undo") == 600 ]] || fail "$ver: mode of the undo file"
	run 0 "$img"
	has "No damage found."
	run 0 --undo "$undo" "$img"
	[[ $(sum "$img") == "$bad" ]] || fail "$ver: not taken back"
	run 0 --undo "$undo" "$img"
	has "already as it was"
	# an undo file is never overwritten
	run 8 --repair -y --undo-file "$undo" "$img"
	[[ $(sum "$img") == "$bad" ]] || fail "$ver: written without an undo file"
	# without a terminal and without -y nobody answers
	rc=0
	out=$(setsid "$fsck" --repair --no-undo "$img" 2>&1 </dev/null) || rc=$?
	[[ $rc == 32 ]] || fail "$ver: no answer: exit $rc: $out"
	[[ $(sum "$img") == "$bad" ]] || fail "$ver: written without an answer"
	run 1 --repair -y --no-undo "$img"
	# the volume was used since: a changed byte in what the undo looks at
	printf '\xee' | dd of="$img" bs=1 conv=notrunc status=none \
		seek=$((($(stat -c %s "$img") / 65536 - 2) * 65536 + 0x61))
	run 8 --undo "$undo" "$img"
	has "it was used since"
	run 1 --repair -y --no-undo "$img"
	[[ $(sum "$img") == "$good" ]] || fail "$ver: not whole again"

	# one byte wrong in the small allocator's page: an error, named
	printf '\xff' | dd of="$img" bs=1 conv=notrunc status=none \
		seek=$(($(root_lcn "$img" 12) * 65536 + 0x8001))
	was=$(written "$img")
	run 4 "$img"
	has "ERROR: "
	has "cannot be repaired by this version"
	lacks "No damage"
	run 4 -q "$img"
	has "Nothing was written."
	run 0 -a "$img"
	[[ $(written "$img") == "$was" ]] || fail "$ver: the image was written"
done

run 16 --repair -y "$tmp/v3.4.img"
run 16 --wrong "$tmp/v3.4.img"
run 16
run 8 "$tmp/none.img"
truncate -s 64M "$tmp/zero.img"
run 8 "$tmp/zero.img"
lacks "No damage"
run 4 -a "$tmp/zero.img"
run 0 --version
has "linux-refs"

# an image in use: a warning, and the check goes on
if command -v losetup >/dev/null && [[ $EUID == 0 ]]; then
	loop=$(losetup -f --show "$tmp/v3.4.img")
	run 0 "$tmp/v3.4.img"
	losetup -d "$loop"
	has "the result may be wrong"
fi

if command -v man >/dev/null 2>&1; then
	warn=$(MANWIDTH=80 man --warnings -l "$page" 2>&1 >/dev/null || true)
	[[ -z "$warn" ]] || fail "man warnings: $warn"
	text=$(MANWIDTH=200 man -l "$page" 2>/dev/null | col -bx)
	for o in $("$fsck" --help | grep -o -- '--[a-z][a-z-]*' | sort -u); do
		grep -qF -- "$o" <<<"$text" || fail "$o is not in the page"
	done
fi

[[ $fails == 0 ]] || exit 1
echo "fsck-refs-test: all passed"
