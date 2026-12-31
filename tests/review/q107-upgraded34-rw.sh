#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Q-107, Q-108 (2.0.0-beta2): writing a 3.4 volume upgraded to 3.7 by
# Server 2022 (boot sector flag 0x20 clear, flags word 0x06; F-WR-125) or
# to 3.14 by Server 2025 (the same flags word, checkpoint flags 0x2602 kept
# as found, F-CKPT-054). On copies of the lab q106u images and of q107
# u4-srv2025 (Windows' own folder operations after the upgrade), through
# refs-fuse of the build in $1:
#  - folder operations: mkdir, rename, move, rmdir (the 0x38 name row of
#    an upgraded volume, Q-107 (1)); on u4 Windows already made E and
#    renamed A/sub, B and D, so those steps are left out there;
#  - file data: a new file, an append, an overwrite inside D/big2 (stream
#    table pages below the record, some with another folder's table ID,
#    Q-106), a new big file;
#  - rename and move of files, among them D/big2 and B/big1 (pages below
#    the record stay as they are, F-WR-125) and a move back home (D/f1 to
#    A);
#  - the records F-WR-125 Q-109 says to leave alone, each change refused
#    with the mount going on: A/big3 (moved in after the upgrade; Server
#    2022 gave it n1's number 12, whose 0x20 row is n1's form-1 row;
#    Server 2025 left +0x58 = 5, A's row 5 is f1's form-1 row) and B/n1
#    (Server 2022: its original number is big3's; Server 2025: +0x58 =
#    12 and its named row in B is 7): rename, move, move home, delete;
#    on Server 2025 also D/f1 (moved after the upgrade, +0x58 = 5), D/big2
#    (+0x58 = 8, no row in D) and C/f3 (+0x58 = 2, C's row of f5);
#  - delete of a small and of a big file;
# then a clean dismount, refs-info --strict with no error and no warning
# but the page slot a Server 2025 upgrade leaves (F-WR-125 Q-107 (4)), the
# tree as expected and every written file read back with the hash it had
# through the mount.
# The Server 2025 images are writable since Q-110 (the schema table keeps
# 3.4's rows, the journal ID is the 0xF0 attribute's, F-WR-125); a refusal
# of any image fails.
# Exit: 0 clean, 1 a difference, 77 no lab images, refs-fuse, /dev/fuse,
# fusermount3 or sha256sum.
set -u
B=${1:-userspace/build/test}
src=${REFS_Q106U:-/mnt/vm/linux-refs-work/b6-seeds/q106u}
u4=${REFS_Q107U4:-/mnt/vm/linux-refs/w20run/q107/u4-srv2025/after.raw}
u4b=${REFS_Q107U4B:-/mnt/vm/linux-refs/w20run/q107/u4-srv2022/after.raw}
srcs=("$src/q106u-3.4-upgraded-srv2022-3.7.raw"
      "$src/q106u-3.4-upgraded-srv2022-3.7-big2-written.raw"
      "$src/q106u-3.4-upgraded-srv2025-3.14.raw"
      "$src/q106u-3.4-upgraded-srv2025-3.14-big2-written.raw"
      "$u4" "$u4b")
[[ -x $B/refs-fuse && -c /dev/fuse ]] || exit 77
command -v fusermount3 >/dev/null && command -v sha256sum >/dev/null ||
	exit 77
for f in "${srcs[@]}"; do
	[[ -f $f ]] || exit 77
done
# lab q109: Server 2025 mounted the q106u image again (lanes a and g left
# the tree as it was, the same steps apply), when present; lanes e and h
# failed to rename and move the stuck file and left the row counts of
# folders A and B (and D on h) above or below their rows (F-WR-125 Q-111):
# they mount for writing, every file reads, names are neither added nor
# removed in those folders (EOPNOTSUPP, the mount goes on) while C takes a
# new file; strict warns once per such folder (F-BTREE-024)
q109=${REFS_Q109:-/mnt/vm/linux-refs/w20run/q109}
for l in srv2025-a g-srv2025; do
	[[ -f $q109/$l/after.raw ]] && srcs+=("$q109/$l/after.raw")
done
q109refused=()
for l in srv2025-e srv2025-h; do
	[[ -f $q109/$l/after.raw ]] && q109refused+=("$q109/$l/after.raw")
done
tmp=$(mktemp -d)
itmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/q107rw.XXXXXX")
m=$tmp/m
mkdir -p "$m"
pid=
fails=0

stop() {
	if mountpoint -q "$m"; then
		fusermount3 -u "$m" 2>/dev/null || fusermount3 -uz "$m"
	fi
	[[ -n $pid ]] && wait "$pid" 2>/dev/null
	pid=
}
trap 'stop; rm -rf "$tmp" "$itmp"' EXIT

fail() {
	echo "q107rw: FAIL: $*"
	fails=1
}

# run CMD...: one operation on the mount; a failure is a test failure
run() {
	"$@" 2>>"$tmp/ops" || fail "$img: $*"
}

# refused CMD...: an operation the writer must refuse (Q-109)
refused() {
	"$@" 2>/dev/null && fail "$img: not refused: $*"
	mountpoint -q "$m" || fail "$img: mount gone after: $*"
}

# Invented content: a byte pattern of $1 bytes from seed $2
pattern() {
	awk -v n="$1" -v s="$2" 'BEGIN {
		for (i = 0; i < n; i += 64)
			printf "%064d", (i * 7919 + s) % 1000003 }' | head -c "$1"
}

for f in "${srcs[@]}"; do
	img=$(basename "$f")
	pre=0
	if [[ $f == "$u4" ]]; then
		img=q107-u4-srv2025.raw
		pre=1
	elif [[ $f == "$u4b" ]]; then
		img=q107-u4-srv2022.raw
		pre=1
	elif [[ $f == "$q109"/* ]]; then
		img=q109-$(basename "$(dirname "$f")").raw
	fi
	cp --sparse=always "$f" "$itmp/$img" || exit 77
	chmod u+w "$itmp/$img"
	"$B/refs-fuse" -f -o rw,experimental_write "$itmp/$img" "$m" \
		>"$tmp/log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		mountpoint -q "$m" && break
		sleep 0.1
	done
	if ! mountpoint -q "$m"; then
		stop
		fail "$img: not mounted for writing: $(cat "$tmp/log")"
		rm -f "$itmp/$img"
		continue
	fi
	: >"$tmp/ops"
	# u4: Windows already made E and renamed A/sub, B and D
	d=D
	((pre)) && d=D2
	# file data
	run sh -c "echo new-file >'$m/A/nf'"
	run sh -c "echo appended >>'$m/A/f4'"
	pattern 3000000 1 >"$tmp/big" && run cp "$tmp/big" "$m/A/big4"
	run dd of="$m/$d/big2" bs=1 seek=20000000 conv=notrunc status=none \
		if=<(printf 'inside')
	run sh -c "echo tail >>'$m/$d/big2'"
	# folders
	((pre)) || run mkdir "$m/E"
	run mkdir "$m/E/F"
	run sh -c "echo in-new-folder >'$m/E/F/x'"
	if ((!pre)); then
		run mv "$m/A/sub" "$m/A/sub2"
		run mv "$m/B" "$m/C/"
		run mv "$m/D" "$m/D2"
	fi
	run mkdir "$m/C/B/nd"
	run rmdir "$m/C/B/nd"
	# rename and move of files, the big ones with pages below the record
	# D/big2 (from A, 8) and C/f3 (from A, 2): on Server 2025 moved after
	# the upgrade, +0x58 kept the original number (F-NS-043), which D has
	# no row for and which C's row gives f5: refused (F-WR-125 Q-109)
	big2=E/big2r
	if [[ $img == *srv2025* ]]; then
		refused mv "$m/D2/big2" "$m/E/big2"
		refused mv "$m/D2/big2" "$m/D2/big2r"
		refused rm "$m/D2/big2"
		refused mv "$m/C/f3" "$m/E/f3"
		refused mv "$m/C/f3" "$m/C/f3r"
		refused rm "$m/C/f3"
		big2=D2/big2
	else
		run mv "$m/D2/big2" "$m/E/big2"
		run mv "$m/E/big2" "$m/E/big2r"
		run mv "$m/C/f3" "$m/E/f3"
		run mv "$m/E/f3" "$m/C/f3"
	fi
	run mv "$m/C/B/big1" "$m/A/big1"
	run mv "$m/A/big4" "$m/E/F/big4"
	run mv "$m/A/nf" "$m/A/nf2"
	# D/f1 came from A (0x701:5): a move back home (F-WR-123); on Server
	# 2025 it was moved after the upgrade and kept +0x58 = 5, which is
	# A's row of its own form-1 and big3's +0x58 (F-NS-043, Q-109)
	f1=A/f1
	if [[ $img == *srv2025* ]]; then
		refused mv "$m/D2/f1" "$m/A/f1"
		refused mv "$m/D2/f1" "$m/D2/f1r"
		refused rm "$m/D2/f1"
		f1=D2/f1
	else
		run mv "$m/D2/f1" "$m/A/f1"
	fi
	# Q-109: A/big3 and B/n1 stay as Windows left them
	refused mv "$m/A/big3" "$m/A/big3r"
	refused mv "$m/A/big3" "$m/E/big3"
	refused rm "$m/A/big3"
	refused mv "$m/C/B/n1" "$m/A/n1"
	refused mv "$m/C/B/n1" "$m/C/B/n1r"
	refused mv "$m/C/B/n1" "$m/E/n1"
	refused rm "$m/C/B/n1"
	n1=./C/B/n1
	# deletes
	run rm "$m/A/f2" "$m/D2/g1" "$m/C/B/frag1"
	run sh -c "echo after-moves >>'$m/$big2'"
	(cd "$m" && sha256sum A/f4 A/nf2 A/big1 "$f1" "$big2" E/F/big4 \
		E/F/x C/f3) >"$tmp/sums" 2>>"$tmp/ops" || fail "$img: read on the mount"
	(cd "$m" && find . \( -path './System Volume Information' -o \
		-path ./.refs-streams \) -prune -o -print | sort) >"$tmp/tree"
	stop
	[[ -s $tmp/ops ]] && sed "s/^/q107rw: $img: /" "$tmp/ops"
	grep -q 'clean dismount' "$tmp/log" ||
		fail "$img: no clean dismount: $(tail -3 "$tmp/log")"
	"$B/refs-info" --strict "$itmp/$img" >"$tmp/strict" 2>&1
	if [[ $img == *srv2025* ]]; then
		# the page slot of the upgrade, nothing else (F-WR-125 Q-107 (4))
		grep -q 'Result: *0 errors, 1 warnings' "$tmp/strict" &&
			grep -q 'warning S8  F-WR-125' "$tmp/strict"
	else
		grep -q 'Result: *0 errors, 0 warnings' "$tmp/strict"
	fi || { fail "$img: refs-info --strict"
		grep -E 'error|warning' "$tmp/strict" | head -5; }
	{ printf '%s\n' . ./A ./A/big1 ./A/big3 "./$f1" ./A/f4 ./A/nf2 \
		./A/sub2 ./A/sub2/f6 ./C ./C/B ./C/B/keep "$n1" ./C/f3 \
		./C/f5 ./D2 ./D2/acl1 ./E ./E/F ./E/F/big4 ./E/F/x "./$big2"
	  ((pre)) && echo ./A/new1; } | sort >"$tmp/want"
	diff "$tmp/want" "$tmp/tree" >/dev/null ||
		fail "$img: tree: $(diff "$tmp/want" "$tmp/tree" | tr '\n' ' ')"
	"$B/refs-ls" -R "$itmp/$img" 2>/dev/null |
		grep -v '^System Volume Information' | sed 's|^|./|' |
		sort >"$tmp/rtree"
	grep -v '^\.$' "$tmp/want" | diff - "$tmp/rtree" >/dev/null ||
		fail "$img: refs-ls tree differs from the mount's"
	while read -r h p; do
		got=$("$B/refs-cat" --sha256 "$itmp/$img" "$p" 2>&1)
		[[ $got == "$h" ]] || fail "$img: $p reads $got, want $h"
	done <"$tmp/sums"
	rm -f "$itmp/$img"
done
for f in "${q109refused[@]}"; do
	img=q109-$(basename "$(dirname "$f")").raw
	off=(A B)
	[[ $img == *-h.raw ]] && off=(A B D)
	cp --sparse=always "$f" "$itmp/$img" || exit 77
	chmod u+w "$itmp/$img"
	"$B/refs-ls" -R "$itmp/$img" 2>/dev/null |
		grep -v '^System Volume Information' >"$tmp/files0"
	"$B/refs-fuse" -f -o rw,experimental_write "$itmp/$img" "$m" \
		>"$tmp/log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		mountpoint -q "$m" && break
		sleep 0.1
	done
	if ! mountpoint -q "$m"; then
		stop
		fail "$img: not mounted for writing: $(cat "$tmp/log")"
		rm -f "$itmp/$img"
		continue
	fi
	# every file reads, as the read-only tools read it
	while read -r p; do
		[[ -f $m/$p ]] || continue
		a=$(sha256sum <"$m/$p" | cut -d' ' -f1)
		b=$("$B/refs-cat" --sha256 "$itmp/$img" "$p" 2>&1)
		[[ $a == "$b" ]] || fail "$img: $p reads $a, want $b"
	done <"$tmp/files0"
	for d in "${off[@]}"; do
		refused touch "$m/$d/q111new"
		refused mkdir "$m/$d/q111dir"
	done
	refused mv "$m/C/f5" "$m/A/f5"
	refused rm "$m/B/keep"
	: >"$tmp/ops"
	run sh -c "echo q111 >'$m/C/q111new'"
	stop
	grep -q 'clean dismount' "$tmp/log" ||
		fail "$img: no clean dismount: $(tail -3 "$tmp/log")"
	"$B/refs-ls" -R "$itmp/$img" 2>/dev/null |
		grep -v '^System Volume Information' >"$tmp/files1"
	{ cat "$tmp/files0"; echo C/q111new; } | sort | diff - <(sort "$tmp/files1") \
		>/dev/null || fail "$img: tree: $(diff "$tmp/files0" "$tmp/files1" |
			tr '\n' ' ')"
	"$B/refs-info" --strict "$itmp/$img" >"$tmp/strict" 2>&1
	w=$(grep -c 'warning S1  F-BTREE-024' "$tmp/strict")
	grep -q "Result: *0 errors, $((w + 1)) warnings" "$tmp/strict" &&
		grep -q 'warning S8  F-WR-125' "$tmp/strict" &&
		((w == ${#off[@]})) || { fail "$img: refs-info --strict"
		grep -E 'error|warning' "$tmp/strict" | head -6; }
	rm -f "$itmp/$img"
done
exit $fails
