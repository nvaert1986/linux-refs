#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# exit-codes.sh: the exit codes and messages of mkfs.refs on image files
# (spec 040 T008, T019, a part of T020): 0 done, 1 refused by a check, 2 usage,
# 3 I/O. Image files in a temporary directory only; no block device and no
# root. Run by "make test" with the test build directory as argument.
# Exit status: 0 all passed, 1 a test failed.

set -u
B="${1:-userspace/build/test}"
tool="$B/mkfs.refs"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

fail() {
	echo "exit-codes: FAIL: $*"
	fails=$((fails + 1))
}

# expect EXIT "TEXT in stderr" -- arguments
expect() {
	local want=$1 text=$2
	shift 3
	"$tool" "$@" >"$tmp/out" 2>"$tmp/err"
	local rc=$?
	[[ $rc == "$want" ]] || fail "$*: exit $rc, wanted $want: $(head -2 "$tmp/err")"
	if [[ -n "$text" ]] && ! grep -q -- "$text" "$tmp/err" "$tmp/out"; then
		fail "$*: no '$text' in: $(head -3 "$tmp/err")"
	fi
}

mkimg() {	# NAME MIB
	truncate -s "${2}M" "$tmp/$1"
}

[[ -x "$tool" ]] || { echo "exit-codes: $tool not built"; exit 1; }

# usage errors: 2, and the versions are listed
expect 2 "-V is required" -- img
grep -q "3.4" "$tmp/err" && grep -q "3.7" "$tmp/err" && grep -q "3.14" "$tmp/err" ||
	fail "the versions are not listed"
expect 2 "unknown version" -- -V 3.5 img
expect 2 "needs -V 3.14" -- -V 3.7 --dev-drive img
expect 2 "does not exist" -- -V 3.7 "$tmp/missing"
expect 2 "directory" -- -V 3.7 "$tmp"
expect 0 "usage" -- --help
expect 0 "mkfs.refs (linux-refs)" -- --version
mkimg ok 1200
sum_before=$(sha256sum <"$tmp/ok")

# spec 059: 1.1 and 1.2 are made (64 KiB clusters only), and 1.1 is not taken for
# 3.1; a refused run leaves the image alone
for v in 1.1 1.2; do
	expect 2 "" -- -V "$v" -c 4096 "$tmp/ok"
	expect 0 "ReFS $v" -- -n -V "$v" "$tmp/ok"
	[[ $(sha256sum <"$tmp/ok") == "$sum_before" ]] ||
		fail "-V $v changed the image"
	mkimg "new$v" 1200
	expect 0 "" -- -q -V "$v" "$tmp/new$v"
	got=$(od -An -tu1 -j40 -N2 "$tmp/new$v" | tr -s ' ')
	[[ $got == " ${v/./ }" ]] || fail "-V $v: the boot sector says$got"
	rm -f "$tmp/new$v"
done

# below the minimum: 1; the minimum is in the message
mkimg small 1000
expect 1 "1152 MiB" -- -V 3.7 "$tmp/small"

# the dry run: 0, the layout on stdout, nothing written
expect 0 "" -- -n -V 3.7 "$tmp/ok"
grep -q "^checkpoints " "$tmp/out" || fail "no layout in the dry run"
grep -q "^version 3.7" "$tmp/out" || fail "no version in the dry run"
[[ $(sha256sum <"$tmp/ok") == "$sum_before" ]] || fail "the dry run changed the image"
expect 0 "" -- -n -q -V 3.14 "$tmp/ok"
grep -q "ReFS 3.14" "$tmp/out" && fail "-q printed the plan line"
expect 0 "ReFS 3.4" -- -n -V 3.4 "$tmp/ok"
# what the facts do not cover yet is refused, by -n too (the plan shown is
# one that can be written): the Windows 11 oracle (Q-100 item 10, so also
# --dev-drive) and -I with 64 KiB clusters (F-BTREE-065)
expect 1 "not supported yet" -- -n -V 3.14 --dev-drive "$tmp/ok"
expect 1 "not supported yet" -- -n -V 3.14 --oracle win11 "$tmp/ok"
expect 1 "not supported yet" -- -n -V 3.7 -I -c 65536 "$tmp/ok"
expect 1 "not supported yet" -- -V 3.14 --oracle win11 "$tmp/ok"
[[ $(sha256sum <"$tmp/ok") == "$sum_before" ]] || fail "a refused run changed the image"

# a recognised file system: refused without -f, named with -f
mkimg ntfs 1200
printf 'NTFS    ' | dd of="$tmp/ntfs" bs=1 seek=3 conv=notrunc status=none
expect 1 "NTFS" -- -n -V 3.7 "$tmp/ntfs"
expect 0 "NTFS" -- -n -f -V 3.7 "$tmp/ntfs"
expect 0 "NTFS" -- -n -f -q -V 3.7 "$tmp/ntfs"

# --size creates nothing for a dry run beyond the checks, and a failed check
# leaves the file size alone
expect 1 "minimum" -- -n -V 3.7 --size 500M "$tmp/new"
[[ -e "$tmp/new" ]] && fail "a refused --size created the file"
expect 1 "smaller" -- -n -V 3.7 --size 100M "$tmp/ok"

if ((fails)); then
	echo "exit-codes: $fails failed"
	exit 1
fi
echo "exit-codes: all passed"
