#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Q-108 (2.0.0-beta2): the upgrade paths of lab q108u (F-WR-125 "Added
# 2026-12-08 (Q-108 (2), upgrade paths)", F-REC-008 widened). On copies of
# the after-images, through the build in $1:
#  - every file reads in full; on plain 3.4 (Server 2019, Windows 10) too,
#    where D2\big2, moved in a later session, keeps its old folder's table
#    ID on the pages below its record (the reader took it as damage);
#  - refs-info --strict (not on 3.1, which it does not check) reports no
#    errors and no warnings (big2's pages and data are owned once they
#    read; 3.1's allocator bands are placed, Q-110 (3)), but: the Windows
#    11 upgrades warn about the 0x38 log they keep (S15 F-WR-125, Q-110
#    (4)); b31-srv2019 notes (info, not a warning since the RE called it
#    Windows-normal on 2026-12-16) four leaf pages below 3.1 records that
#    kept the table ID of the folder the record was moved from (S19 F-WR-125,
#    spec 049; before S19 read those pages they were two unowned 16 KiB
#    runs, S8 F-WR-038);
#  - refs-fuse -o rw,experimental_write mounts plain 3.4 and refuses every
#    other path with the path named: a 3.1 or 3.2 source (boot sector flags
#    0x0A) at every version, the Windows 11 upgrade of 3.4, and ReFS 3.1
#    itself: since 2026-12-15 3.1 is written (spec 046), but this volume's
#    change journal has unwritten (0x40) extent rows the journal writer
#    does not take (F-WR-047 (1); asked as W-13 in questions.md).
# Exit: 0 clean, 1 a difference, 77 no lab images or python3.
set -u
B=${1:-userspace/build/test}
src=${REFS_Q108U:-/mnt/vm/linux-refs/w20run/q108u}
command -v python3 >/dev/null || exit 77
# image, what refs-fuse says ("rw": mounts for writing)
cases=(
	"b34-srv2019|rw"
	"b34-w10|rw"
	"b34-w11|writing a Windows 11 upgrade to 3.14 (checkpoint flags 0x602)"
	"a-3.1|writing this volume (-95)"
	"b31-srv2019|writing a 3.1 or 3.2 volume upgraded to 3.4 (boot sector flags 0xa)"
	"b31-srv2022|writing a 3.1 or 3.2 volume upgraded to 3.7 (boot sector flags 0xa)"
	"b31-srv2025|writing a 3.1 or 3.2 volume upgraded to 3.14 (boot sector flags 0xa)"
	"b31-w11|writing a 3.1 or 3.2 volume upgraded to 3.14 (boot sector flags 0xa)"
)
for c in "${cases[@]}"; do
	[[ -f $src/${c%%|*}/after.raw ]] || exit 77
done
tmp=$(mktemp -d)
itmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/q108u.XXXXXX")
m=$tmp/m
mkdir -p "$m"
trap 'mountpoint -q "$m" && fusermount3 -u "$m"; rm -rf "$tmp" "$itmp"' EXIT
fails=0
fail() {
	echo "q108u: FAIL: $*"
	fails=1
}

for c in "${cases[@]}"; do
	name=${c%%|*}
	want=${c#*|}
	img=$itmp/$name.raw
	cp --sparse=always "$src/$name/after.raw" "$img" || exit 77
	chmod u+w "$img"
	"$B/refs-ls" -R --json "$img" >"$tmp/ls.json" 2>"$tmp/ls.err" ||
		fail "$name: refs-ls: $(head -2 "$tmp/ls.err")"
	python3 -I -c '
import json, sys
for e in json.load(open(sys.argv[1])):
    if e["type"] != "dir":
        print(e["path"])' "$tmp/ls.json" >"$tmp/files" 2>/dev/null
	[[ -s $tmp/files ]] || fail "$name: no files listed"
	n=0
	while read -r f; do
		n=$((n + 1))
		"$B/refs-cat" --sha256 "$img" "$f" >/dev/null 2>"$tmp/cat.err" ||
			fail "$name: $f does not read: $(head -1 "$tmp/cat.err")"
	done <"$tmp/files"
	[[ $name == b34-* ]] && ! grep -qx 'D2/big2' "$tmp/files" &&
		fail "$name: D2/big2 missing"
	if [[ $name != a-3.1 ]]; then
		"$B/refs-info" --strict "$img" >"$tmp/strict" 2>&1
		# Q-110 (3): 3.1's bands of tables 0x20 and 0x22 and the
		# 0x21 rows of flags 0x6 are placed; b31-srv2019 keeps four
		# leaf pages with a moved record's old table ID (S19: an info
		# line, Windows-normal after moves and after an upgrade)
		warn=0
		# the 0x38 log a Windows 11 upgrade keeps (S15, F-WR-125
		# "Q-119 (b)": a warning)
		[[ $name == *-w11 ]] && warn=1
		grep -q "Result: *0 errors, $warn warnings" "$tmp/strict" ||
			{ fail "$name: refs-info --strict, want $warn warnings"
			  grep -E '^  (error|warning)' "$tmp/strict" | head -5; }
		if [[ $name == b31-srv2019 ]]; then
			[[ $(grep -c 'S19 F-WR-125' "$tmp/strict") == 4 ]] ||
				fail "$name: the moved records' pages not noted (S19)"
		fi
		# the 0x38 log a Windows 11 upgrade keeps: Windows 11's own
		# form on 3.14 (F-LOG-004), a warning (Server 2025 logs event
		# 138 when it replaces it, F-WR-125 "Q-119 (b)")
		if [[ $name == *-w11 ]]; then
			grep -q 'warning .*S15 F-LOG-004 .*0x38 form on 3.14' \
				"$tmp/strict" ||
				fail "$name: no S15 warning on the 0x38 log"
		fi
	fi
	if [[ -x $B/refs-fuse && -c /dev/fuse ]] &&
	   command -v fusermount3 >/dev/null; then
		if "$B/refs-fuse" -o rw,experimental_write "$img" "$m" \
			>"$tmp/fuse" 2>&1; then
			fusermount3 -u "$m"
			[[ $want == rw ]] || fail "$name: mounted for writing"
		elif [[ $want == rw ]]; then
			fail "$name: refused: $(cat "$tmp/fuse")"
		elif ! grep -qF "not supported yet: $want" "$tmp/fuse"; then
			fail "$name: refused for another reason: $(cat "$tmp/fuse")"
		fi
	fi
	rm -f "$img"
	echo "q108u: $name: $n files"
done
exit $fails
