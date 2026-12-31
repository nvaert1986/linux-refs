#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# v1x-check.sh: what the steps of v1x-rw.h left on a ReFS 1.1 or 1.2 volume
# (spec 057 T083). The same steps run in an ordinary folder; the tree
# refs-extract finds in /v1 must be that one: names, types, sizes, bytes,
# and the times of the names that begin with "t-". Called by write-itest.sh
# (the driver) and refs-fuse-rw-test.sh (refs-fuse).
#
# Usage: v1x-check.sh TOOLS IMAGE FOLDER
# FOLDER: an existing one for the files of the test; what it makes there
# (v1x.*) is removed again. Exit status: 0 the same, 1 not.
set -uo pipefail
tools=${1:?usage: v1x-check.sh TOOLS IMAGE FOLDER}
img=${2:?usage: v1x-check.sh TOOLS IMAGE FOLDER}
work=$(mktemp -d "${3:?usage: v1x-check.sh TOOLS IMAGE FOLDER}/v1x.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
here=$(cd "$(dirname "$0")" && pwd)
fail() { echo "v1x-check: $*"; exit 1; }

mkdir "$work/want" "$work/got"
gcc -O2 -Wall -D_GNU_SOURCE -DV1X_RW_MAIN -x c -o "$work/v1x" "$here/v1x-rw.h" ||
	fail "v1x-rw.h does not build"
"$work/v1x" steps "$work/want" model || fail "the steps fail in a folder"
"$tools/refs-extract" "$img" /v1 "$work/got" >"$work/out" 2>&1 ||
	fail "refs-extract: $(tail -1 "$work/out")"
got=$work/got
[[ -d $got/v1 ]] && got=$got/v1
diff -r "$work/want/v1" "$got" >"$work/diff" 2>&1 ||
	fail "not the tree expected: $(head -5 "$work/diff")"
list() { (cd "$1" && find . -name 't-*' -printf '%y %T@ %p\n' | sort); }
[[ $(list "$work/want/v1") == "$(list "$got")" ]] ||
	fail "times: $(list "$got")"
echo "v1x-check: $(find "$got" -type f | wc -l) files as in the model"
