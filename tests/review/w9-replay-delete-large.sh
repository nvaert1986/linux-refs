#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# The log replay on 3.1 and 3.2 cuts of a delete of large files (F-LOG-019
# seventh pass, EXP-814 and EXP-819), through the build in $1:
#  - EXP-819 (3.2): the window frees about 1.2 GiB that the replay holds
#    (spec 041 FR-024) while those clusters are still allocated; the
#    replay must not count them off the free space (it refused every page
#    take with ENOSPC). R1 is not refused, and the read-write replay of a
#    copy leaves exactly Windows' free count in table 0x21;
#  - EXP-814 (3.1): a file record has a leaf page of its own on 3.1 and
#    3.2, and deleting the file frees it (F-WR-087, F-WR-119); the replay's
#    0x02 of the name row must free it too (it leaked 16 pages):
#    refs-info --strict on the replayed copy finds no error and no leak
#    (F-WR-038).
# The images are only read; the copies lie in a temporary folder
# (REFS_LAB_TMP, else TMPDIR).
# Exit: 0 clean, 1 a difference, 77 no lab images or no FUSE.
set -u
B=${1:-userspace/build/test}
lab=${REPLAY_LAB_DIR:-/mnt/vm/linux-refs}
arch=${REPLAY_ARCHIVE_DIR:-/mnt/vm/linux-refs-re-archive/exp}
[[ -x $B/refs-fuse && -x $B/refs-info && -x $B/refs-ls ]] || exit 77
command -v fusermount3 >/dev/null || exit 77
pair() {
	local d=$lab/exp/EXP-$1
	[[ -f $d/cut.raw ]] || d=$arch/EXP-$1
	[[ -f $d/cut.raw && -f $d/cut.replayed.raw ]] && echo "$d"
}
d814=$(pair 814) || exit 77
d819=$(pair 819) || exit 77
tmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/w9dl.XXXXXX") || exit 1
trap 'fusermount3 -uz "$tmp/mnt" 2>/dev/null; rm -rf "$tmp"' EXIT
mkdir -p "$tmp/mnt"
fail=0

# the read-write replay of $1 into $tmp/rw.raw, then refs-info --strict
rw_strict() {
	local _
	cp --sparse=always "$1" "$tmp/rw.raw" && chmod u+w "$tmp/rw.raw" ||
		return 1
	"$B/refs-fuse" -o rw,unverified=replay "$tmp/rw.raw" "$tmp/mnt" \
		2>"$tmp/err" || return 1
	fusermount3 -u "$tmp/mnt" 2>/dev/null || fusermount3 -uz "$tmp/mnt"
	for _ in $(seq 1 120); do
		pgrep -f "[r]efs-fuse -o rw,unverified=replay $tmp/rw.raw" \
			>/dev/null || break
		sleep 0.5
	done
	"$B/refs-info" --strict "$tmp/rw.raw" >"$tmp/strict" 2>&1
}

free21() {
	sed -n 's/.*table 0x21: \([0-9]*\) clusters free.*/\1/p' "$1" | head -1
}

# EXP-819: not refused, and Windows' free count after the read-write replay
if ! "$B/refs-ls" -R --json --replay --unverified replay "$d819/cut.raw" \
		>/dev/null 2>"$tmp/err819"; then
	echo "EXP-819: R1 replay: $(tail -1 "$tmp/err819")" >&2
	fail=1
fi
if ! rw_strict "$d819/cut.raw"; then
	echo "EXP-819: read-write replay: $(grep -E 'Result|refused' "$tmp/err" "$tmp/strict" 2>/dev/null | tail -1)" >&2
	fail=1
else
	"$B/refs-info" --strict "$d819/cut.replayed.raw" >"$tmp/theirs" 2>&1
	ours=$(free21 "$tmp/strict")
	theirs=$(free21 "$tmp/theirs")
	if [[ -z $ours || $ours != "$theirs" ]]; then
		echo "EXP-819: table 0x21 free ${ours:-?}, Windows ${theirs:-?}" >&2
		fail=1
	fi
fi

# EXP-814: the deleted files' record pages are free again: no leak
if ! rw_strict "$d814/cut.raw"; then
	echo "EXP-814: read-write replay: $(grep -E 'Result|refused' "$tmp/err" "$tmp/strict" 2>/dev/null | tail -1)" >&2
	fail=1
elif grep -q 'F-WR-038' "$tmp/strict"; then
	echo "EXP-814: the replay leaked clusters:" >&2
	grep 'F-WR-038' "$tmp/strict" | head -3 >&2
	fail=1
fi
exit $fail
