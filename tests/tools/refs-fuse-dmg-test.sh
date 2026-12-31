#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-fuse-dmg-test.sh - spec 056 FR-012: a read-write mount of a volume
# with one unreadable directory page (a bad checksum here; a mirror's
# differing copies give EIO the same way), on 3.14 and 3.7.
#
#  1. a later leaf of directory /d that both checkpoints reach: the
#     read-write mount is refused (the hold would be unknown); read-only
#     works
#  2. the same page with the test build's REFS_TEST_NO_OLDER_HOLD (as if
#     the older checkpoint did not reach it, which this writer never
#     leaves): the mount is read-write, changes in /e commit (and the
#     session reopens), every change in or below /d gets EIO, the mount
#     stays writable, /d and its pages are unchanged, the strict checker
#     reports nothing but /d; a hard link with a name in /d is refused
#  3. the root page of /d: refused even with the switch
#  4. the parent-child table's page (a global root): refused
#
# Usage: refs-fuse-dmg-test.sh [BUILD_DIR]
set -u
B="${1:-userspace/build/test}"
F="$B/refs-fuse"
if [[ ! -x "$F" || ! -x "$B/rb-tdump" || ! -c /dev/fuse ]] ||
   ! command -v fusermount3 >/dev/null; then
	echo "refs-fuse-dmg-test: skipped (refs-fuse, rb-tdump, /dev/fuse or fusermount3 missing)"
	exit 0
fi
tmp=$(mktemp -d)
itmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/refs-fuse-dmg.XXXXXX")
m=$tmp/m
mkdir -p "$m"
pid=
fails=0
V=

stop() {
	if mountpoint -q "$m"; then
		fusermount3 -u "$m" 2>/dev/null || fusermount3 -uz "$m"
	fi
	[[ -n $pid ]] && wait "$pid" 2>/dev/null
	pid=
}

cleanup() {
	stop
	rm -rf "$tmp" "$itmp"
}
trap cleanup EXIT

fail() {
	echo "refs-fuse-dmg-test: FAIL: $V: $*"
	fails=$((fails + 1))
}

# start IMAGE OPTS [ENV=VALUE]: 0 mounted, 1 refused (the driver exited)
start() {
	env ${3:+"$3"} "$F" -f -o "$2" "$1" "$m" >"$tmp/log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		mountpoint -q "$m" && return 0
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	wait "$pid" 2>/dev/null
	pid=
	return 1
}

damage() {
	printf '\xde\xad\xbe\xef' |
		dd of="$1" bs=1 seek=$(($2 * 4096 + 0x800)) conv=notrunc \
			status=none
}

pagesums() {
	local l

	for l in $("$B/rb-tdump" "$base" --dirpages /d | awk '$1 == "page" { print $3 }'); do
		dd if="$1" bs=4096 skip=$((l)) count=4 status=none | sha256sum
	done
}

# eio WHAT CMD...: the command fails with EIO exactly
eio() {
	local what=$1

	shift
	if "$@" 2>"$tmp/err"; then
		fail "$what succeeded"
	elif ! grep -q "Input/output error" "$tmp/err"; then
		fail "$what: $(cat "$tmp/err")"
	fi
}

run() {
	V=$1
	base=$itmp/base-$V.raw
	"$B/mkfs.refs" -V "$V" -q --size 1207959552 "$base" ||
		{ fail "mkfs.refs"; return; }
	# /d (a two-level table: 40 files, /d/sub, a name of a linked file)
	# and /e; a second session changes /e only, so both checkpoints
	# reach the pages of /d
	start "$base" rw || { fail "mount: $(cat "$tmp/log")"; return; }
	mkdir "$m/d" "$m/e" "$m/d/sub"
	for i in $(seq 1 40); do echo "file$i" >"$m/d/f$i"; done
	echo x >"$m/d/sub/s"
	echo one >"$m/e/f"
	echo linked >"$m/e/lf"
	ln "$m/e/lf" "$m/d/lf2" || fail "hard link"
	stop
	start "$base" rw || { fail "remount: $(cat "$tmp/log")"; return; }
	echo two >"$m/e/g"
	stop

	local pages leaf root
	pages=$("$B/rb-tdump" "$base" --dirpages /d)
	root=$(awk '$1 == "page" && $2 == 1 { print $3; exit }' <<<"$pages")
	leaf=$(awk '$1 == "page" && $2 == 0 { l = $3 } END { print l }' <<<"$pages")
	if [[ -z $root || -z $leaf || $leaf == $(awk '$1 == "page" && $2 == 0 { print $3; exit }' <<<"$pages") ]]; then
		fail "no later leaf of /d: $pages"
		return
	fi
	REFS_TDUMP_OLDER=1 "$B/rb-tdump" "$base" --dirpages /d |
		grep -q "^page 0 $leaf\$" || fail "the older checkpoint misses $leaf"

	# 1. refused without the switch; read-only works
	img=$itmp/refused-$V.raw
	cp --sparse=always "$base" "$img"
	damage "$img" "$leaf"
	if start "$img" rw; then
		fail "1: read-write mount not refused"
		stop
	else
		grep -q "older checkpoint reaches it" "$tmp/log" ||
			fail "1: refusal: $(cat "$tmp/log")"
		grep -q "read-write refused" "$tmp/log" ||
			fail "1: no refusal line: $(cat "$tmp/log")"
	fi
	if start "$img" ro; then
		[[ $(cat "$m/e/f") == one ]] || fail "1: read-only: /e/f"
		stop
	else
		fail "1: read-only mount: $(cat "$tmp/log")"
	fi

	# 2. per-operation refusals
	img=$itmp/ops-$V.raw
	cp --sparse=always "$base" "$img"
	damage "$img" "$leaf"
	local before lsbefore
	before=$(pagesums "$img")
	lsbefore=$("$B/refs-ls" -R "$img" /d 2>&1)
	# what the damage alone makes the strict checker report
	"$B/refs-info" --check --strict "$img" 2>&1 |
		grep -iE "error|bad|fail" | grep -vE "Result:|Object trees:|Serial number:|GUID:" >"$tmp/strict0"
	[[ -s $tmp/strict0 ]] || fail "2: the damage is not reported"
	grep -vqE "0x701|0x702:0x3|rows, 1 failed\$" "$tmp/strict0" &&
		fail "2: damage reported elsewhere: $(cat "$tmp/strict0")"
	if start "$img" rw,commit=1 REFS_TEST_NO_OLDER_HOLD=1; then
		grep -q "changes in or below it are refused" "$tmp/log" ||
			fail "2: no notice of the refused directory"
		echo new >"$m/e/h" || fail "2: a file outside /d"
		mkdir "$m/e/x" || fail "2: a directory outside /d"
		# a commit and the session's reopen before the attempts
		sleep 2.5
		grep -q "writing stopped" "$tmp/log" && fail "2: poisoned before the attempts"
		eio "2: a write in /d" sh -c "echo z >'$m/d/f40'"
		eio "2: a new file in /d" sh -c "echo z >'$m/d/new'"
		eio "2: mkdir in /d" mkdir "$m/d/q"
		eio "2: a new file below /d" sh -c "echo z >'$m/d/sub/t'"
		eio "2: a rename of /d" mv "$m/d" "$m/d9"
		eio "2: a move into /d" mv "$m/e/f" "$m/d/f"
		eio "2: a write to the linked file" sh -c "echo z >>'$m/e/lf'"
		eio "2: a rename of the linked file" mv "$m/e/lf" "$m/e/lf3"
		eio "2: a new link into /d" ln "$m/e/g" "$m/d/g2"
		rm -rf "$m/d" 2>/dev/null
		echo after >"$m/e/i" || fail "2: the mount did not stay writable"
		grep -q "writing stopped" "$tmp/log" && fail "2: the mount was poisoned"
		stop
		[[ $(pagesums "$img") == "$before" ]] || fail "2: a page of /d changed"
		[[ $("$B/refs-ls" -R "$img" /d 2>&1) == "$lsbefore" ]] ||
			fail "2: /d's listing changed"
		for f in h i; do
			[[ $("$B/refs-cat" "$img" "/e/$f" 2>/dev/null) ]] ||
				fail "2: /e/$f not committed"
		done
		[[ $("$B/refs-cat" "$img" /e/lf 2>/dev/null) == linked ]] ||
			fail "2: the linked file changed"
		"$B/refs-ls" "$img" /e/x >/dev/null 2>&1 || fail "2: /e/x not committed"
		# the strict checker reports what the damage alone made it
		# report (/d, and the linked file whose second name it hides)
		"$B/refs-info" --check --strict "$img" 2>&1 |
			grep -iE "error|bad|fail" | grep -vE "Result:|Object trees:|Serial number:|GUID:" >"$tmp/strict"
		diff "$tmp/strict0" "$tmp/strict" >"$tmp/sdiff" ||
			fail "2: strict checker: $(head -5 "$tmp/sdiff")"
	else
		fail "2: read-write mount refused: $(cat "$tmp/log")"
	fi

	# 3. the root page of /d: refused even with the switch
	img=$itmp/root-$V.raw
	cp --sparse=always "$base" "$img"
	damage "$img" "$root"
	if start "$img" rw REFS_TEST_NO_OLDER_HOLD=1; then
		fail "3: read-write mount with a damaged directory root"
		stop
	fi

	# 4. the parent-child table's page (global root 4): refused
	img=$itmp/pc-$V.raw
	cp --sparse=always "$base" "$img"
	damage "$img" "$("$B/rb-tdump" "$img" --dirpages @4 |
		awk '$1 == "page" { print $3; exit }')"
	if start "$img" rw REFS_TEST_NO_OLDER_HOLD=1; then
		fail "4: read-write mount with a damaged parent-child page"
		stop
	fi
	rm -f "$itmp"/*-"$V".raw
}

run 3.14
run 3.7

if ((fails)); then
	echo "refs-fuse-dmg-test: $fails failure(s)"
	exit 1
fi
echo "refs-fuse-dmg-test: pass"
