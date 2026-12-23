#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-fuse-copy-test.sh - refs-fuse -o copy= and refs-info --copy (spec 056
# FR-023, FR-026 to FR-029, FR-031; TR-006 host part): views of a mirror's copies stand in as image
# files. The main image has a damaged metadata page (a builder
# page the listing needs); one view is the same damaged copy, the others are good.
# The mount must read through a good view, report the range once, and
# write nothing to any image. Every refusal of FR-027 is checked. Test data
# is invented (the builder volume).
#
# Usage: tests/tools/refs-fuse-copy-test.sh BUILD_DIR (the REFS_TEST_HOOKS
# build, as the other refs-fuse tests)
set -u
B=${1:?usage: refs-fuse-copy-test.sh BUILD_DIR}
F="$B/refs-fuse"
export REFS_TEST_ANY_CONTAINER_SIZE=1
if [[ ! -x "$F" || ! -c /dev/fuse ]] || ! command -v fusermount3 >/dev/null; then
	echo "refs-fuse-copy-test: skipped (refs-fuse, /dev/fuse or fusermount3 missing)"
	exit 0
fi
tmp=$(mktemp -d)
mounts=()
declare -A pids
fails=0

cleanup() {
	local m
	for m in "${mounts[@]}"; do
		mountpoint -q "$m" && { fusermount3 -u "$m" || fusermount3 -uz "$m"; }
	done
	rm -rf "$tmp"
}
trap cleanup EXIT

fail() {
	echo "refs-fuse-copy-test: FAIL: $*"
	fails=$((fails + 1))
}

# mnt NAME IMAGE [OPTIONS...]: mount at $tmp/NAME, refs-fuse in the
# foreground (its log, also the unmount line, goes to $tmp/log.NAME)
mnt() {
	local name=$1 m="$tmp/$1" img=$2
	shift 2
	local i pid
	mkdir -p "$m"
	"$F" -f "$@" "$img" "$m" 2>"$tmp/log.$(basename "$m")" &
	pid=$!
	for ((i = 0; i < 100; i++)); do
		mountpoint -q "$m" && { mounts+=("$m"); pids[$name]=$pid; return 0; }
		kill -0 "$pid" 2>/dev/null || { wait "$pid"; return 1; }
		sleep 0.1
	done
	kill "$pid"
	wait "$pid"
	return 1
}

# umnt NAME: unmount and wait for the foreground process (its log ends)
umnt() {
	fusermount3 -u "$tmp/$1" || fail "$1: unmount"
	wait "${pids[$1]}"
}

sums() {
	sha256sum "$tmp"/*.img
}

# layout 2 with its namespace; the page of table 0x702 at LCN 556 (byte
# 704512) is one the listing of "Many" needs: one byte flipped in its body
"$B/rb-write" 2 ns "$tmp/c1.img" &&
	cp "$tmp/c1.img" "$tmp/c2.img" &&
	cp "$tmp/c1.img" "$tmp/main.img" &&
	python3 -I -c 'import sys
f = open(sys.argv[1], "r+b"); f.seek(704512 + 0x200); b = f.read(1)
f.seek(704512 + 0x200); f.write(bytes([b[0] ^ 1]))' "$tmp/main.img" &&
	cp "$tmp/main.img" "$tmp/c0.img" &&
	cp "$tmp/c1.img" "$tmp/other.img" || { fail "rb-write"; exit 1; }
# another volume of the same size: its VBR differs (one byte of the serial)
printf '\x5a' | dd of="$tmp/other.img" bs=1 seek=72 conv=notrunc status=none
cmp -s "$tmp/main.img" "$tmp/c1.img" && { fail "the damage is missing"; exit 1; }
cp "$tmp/c1.img" "$tmp/short.img" && truncate -s -1M "$tmp/short.img"
before=$(sums)

# without views the damaged object tree stops the volume
if mnt plain "$tmp/main.img"; then
	ls -R "$tmp/plain" >/dev/null 2>&1 && fail "the damaged volume reads without views"
	umnt plain
fi

# with views: two and three, the damaged copy first
for set in "c0 c1" "c0 c1 c2"; do
	opts=()
	for c in $set; do opts+=(-o "copy=$tmp/$c.img"); done
	name="v$(echo "$set" | wc -w)"
	if ! mnt "$name" "$tmp/main.img" "${opts[@]}"; then
		fail "$name: mount: $(cat "$tmp/log.$name")"
		continue
	fi
	got=$(cd "$tmp/$name" && find . -mindepth 1 -path ./.refs-streams -prune -o -print |
		sed 's|^\./||' | sort)
	want=$("$B/refs-ls" -R "$tmp/c1.img" | sort)
	[[ "$got" == "$want" ]] || fail "$name: tree differs from the good copy"
	umnt "$name"
	log=$(cat "$tmp/log.$name")
	grep -q "served from copy 1, nothing repaired" <<<"$log" ||
		fail "$name: no report line: $log"
	grep -q "copy 0 ($tmp/c0.img) bad checksum" <<<"$log" ||
		fail "$name: copy 0 not reported bad: $log"
	n=$(grep -c "served from copy" <<<"$log")
	[[ $n -eq 1 ]] || fail "$name: $n report lines for one page"
	grep -q "reads served from another copy" <<<"$log" ||
		fail "$name: no unmount summary"
done

# FR-027 refusals: each mount must fail with its message
refuse() {	# NAME MESSAGE OPTIONS...
	local name=$1 msg=$2
	shift 2
	if mnt "$name" "$tmp/main.img" "$@"; then
		fail "$name: mounted"
		umnt "$name"
	elif ! grep -q -- "$msg" "$tmp/log.$name"; then
		fail "$name: wrong message: $(cat "$tmp/log.$name")"
	fi
}
refuse one '1 views given' -o "copy=$tmp/c1.img"
refuse four '4 views given' -o "copy=$tmp/c0.img" -o "copy=$tmp/c1.img" \
	-o "copy=$tmp/c2.img" -o "copy=$tmp/short.img"
refuse self "own device or a view named twice" -o "copy=$tmp/main.img" -o "copy=$tmp/c1.img"
refuse twice "own device or a view named twice" -o "copy=$tmp/c1.img" -o "copy=$tmp/c1.img"
refuse size "bytes, the volume's device has" -o "copy=$tmp/c1.img" -o "copy=$tmp/short.img"
refuse vbr "VBR differs" -o "copy=$tmp/c1.img" -o "copy=$tmp/other.img"
refuse nocsum "refused with nocsum" -o nocsum -o "copy=$tmp/c0.img" -o "copy=$tmp/c1.img"
refuse missing "copy=$tmp/none.img" -o "copy=$tmp/c1.img" -o "copy=$tmp/none.img"

# refs-info --check --copy (FR-031): the page reported per copy, exit 1
out=$("$B/refs-info" --check --copy "$tmp/c0.img" --copy "$tmp/c1.img" \
	"$tmp/main.img" 2>&1)
rc=$?
((rc == 1)) || fail "refs-info --copy: exit $rc"
grep -q "copy 0 ($tmp/c0.img) bad checksum, copy 1 ($tmp/c1.img) verifies" <<<"$out" ||
	fail "refs-info --copy: no per-copy line"
grep -q "^copies: 1 reads failed on the volume and verified on a view" <<<"$out" ||
	fail "refs-info --copy: no summary"
out=$("$B/refs-info" --check --copy "$tmp/c1.img" --copy "$tmp/c2.img" \
	"$tmp/c1.img" 2>&1) && fail "refs-info --copy: the volume itself accepted"
"$B/refs-info" --copy "$tmp/c1.img" --copy "$tmp/c2.img" "$tmp/main.img" \
	>/dev/null 2>&1 && fail "refs-info: --copy without --check accepted"

# integrity data (spec 056 T076): a lab image of Server 2025 (ReFS 3.14)
# with integrity files, when the lab cache has it; one byte of the first
# unit of an integrity file flipped on the main image and view 0
lab=${LAB_IMAGES_DIR:-$HOME/Projects/linux-refs-images}/cache/refs-3.14/features_c4k_26100.33650.vhd
if [[ -r $lab ]]; then
	cp --sparse=always "$lab" "$tmp/imain.img" && chmod u+w "$tmp/imain.img" &&
		truncate -s -512 "$tmp/imain.img" &&	# the fixed VHD's footer
		"$B/refs-cat" "$tmp/imain.img" integrity/enabled-early.bin >"$tmp/good.bin" &&
		cp --sparse=always "$tmp/imain.img" "$tmp/ic1.img" &&
		python3 -I - "$tmp/imain.img" "$tmp/good.bin" <<'PY' &&
import os, sys
img, good = sys.argv[1], open(sys.argv[2], "rb").read(4096)
fd = os.open(img, os.O_RDWR)
size = os.fstat(fd).st_size
pos = 0
while pos < size:
    try:
        d = os.lseek(fd, pos, os.SEEK_DATA)
    except OSError:
        break
    h = os.lseek(fd, d, os.SEEK_HOLE)
    at = d
    while at < h:
        n = min(64 << 20, h - at)
        i = os.pread(fd, n + 4096, at).find(good)
        if i >= 0:
            p = at + i + 100
            b = os.pread(fd, 1, p)
            os.pwrite(fd, bytes([b[0] ^ 1]), p)
            sys.exit(0)
        at += n
    pos = h
sys.exit(1)
PY
		cp --sparse=always "$tmp/imain.img" "$tmp/ic0.img" || fail "integrity images"
	"$B/refs-cat" "$tmp/imain.img" integrity/enabled-early.bin >/dev/null 2>&1 &&
		fail "integrity: the damaged unit reads without views"
	isums=$(sha256sum "$tmp"/imain.img "$tmp"/ic0.img "$tmp"/ic1.img)
	if mnt integ "$tmp/imain.img" -o "copy=$tmp/ic0.img" -o "copy=$tmp/ic1.img"; then
		cmp -s "$tmp/integ/integrity/enabled-early.bin" "$tmp/good.bin" ||
			fail "integrity: the file differs from the good copy"
		umnt integ
		grep -q "data in table 0x[0-9a-f]* at volume offset [0-9]* (4096 bytes): copy 0 ($tmp/ic0.img) bad checksum, copy 1 ($tmp/ic1.img) verifies; served from copy 1" "$tmp/log.integ" ||
			fail "integrity: no report line: $(cat "$tmp/log.integ")"
	else
		fail "integrity: mount: $(cat "$tmp/log.integ")"
	fi
	[[ "$(sha256sum "$tmp"/imain.img "$tmp"/ic0.img "$tmp"/ic1.img)" == "$isums" ]] ||
		fail "integrity: an image changed"
	rm -f "$tmp"/imain.img "$tmp"/ic0.img "$tmp"/ic1.img
else
	echo "refs-fuse-copy-test: integrity case skipped (no $lab)"
fi

# FR-023: the mount stays writable after a rescue. A volume of mkfs.refs
# with a folder written by refs-fuse, a page of that folder damaged on the
# main image and view 0: with views, a read-write mount must write and
# commit after the rescue (the allocator's walk of the older checkpoint
# read the page without the views and stopped the writer, review
# 2026-12-19). The views stay unchanged; the main image is written.
mk=$B/../mkfs.refs
[[ -x $mk ]] || mk=$B/mkfs.refs
if [[ -x $mk ]] && "$mk" -q -V 3.14 -L t --size 2147483648 "$tmp/wc1.img" &&
	mnt wsetup "$tmp/wc1.img" -o rw; then
	mkdir -p "$tmp/wsetup/d1/d2"
	for i in $(seq 1 40); do echo "file $i" >"$tmp/wsetup/d1/f$i.txt"; done
	echo x >"$tmp/wsetup/d1/d2/g.txt"
	umnt wsetup
	cp --sparse=always "$tmp/wc1.img" "$tmp/wmain.img"
	if python3 -I - "$tmp/wmain.img" "$B/refs-ls" <<'PY'
import os, subprocess, sys
img, ls = sys.argv[1], sys.argv[2]
fd = os.open(img, os.O_RDWR)
size = os.fstat(fd).st_size
pos, cands = 0, []
while pos < size:
    try:
        d = os.lseek(fd, pos, os.SEEK_DATA)
    except OSError:
        break
    h = os.lseek(fd, d, os.SEEK_HOLE)
    c = (d + 4095) // 4096 * 4096
    while c < h:
        if os.pread(fd, 4, c) == b"MSB+":
            cands.append(c)
        c += 4096
    pos = h
for c in cands:
    b = os.pread(fd, 1, c + 0x200)
    os.pwrite(fd, bytes([b[0] ^ 1]), c + 0x200)
    r = subprocess.run([ls, "-R", img], capture_output=True)
    top = subprocess.run([ls, img], capture_output=True)
    if r.returncode and b"bad checksum" in r.stderr and top.returncode == 0:
        sys.exit(0)
    os.pwrite(fd, b, c + 0x200)
sys.exit(1)
PY
	then
		cp --sparse=always "$tmp/wmain.img" "$tmp/wc0.img"
		wsums=$(sha256sum "$tmp/wc0.img" "$tmp/wc1.img")
		if mnt wrw "$tmp/wmain.img" -o rw -o "copy=$tmp/wc0.img" -o "copy=$tmp/wc1.img"; then
			ls -R "$tmp/wrw" >/dev/null 2>&1 || fail "writable: walk"
			echo after >"$tmp/wrw/d1/after-rescue.txt" && sync ||
				fail "writable: a change after the rescue failed"
			umnt wrw
			grep -q "writing stopped" "$tmp/log.wrw" &&
				fail "writable: the writer stopped: $(grep 'writing stopped' "$tmp/log.wrw")"
			[[ $("$B/refs-cat" "$tmp/wmain.img" d1/after-rescue.txt 2>/dev/null) == after ]] ||
				fail "writable: the file written after the rescue is not on the volume"
		else
			fail "writable: mount: $(cat "$tmp/log.wrw")"
		fi
		[[ "$(sha256sum "$tmp/wc0.img" "$tmp/wc1.img")" == "$wsums" ]] ||
			fail "writable: a view changed"
	else
		fail "writable: no page found to damage"
	fi
	rm -f "$tmp"/wc0.img "$tmp"/wc1.img "$tmp"/wmain.img
else
	fail "writable: mkfs.refs or the first read-write mount"
fi

# nothing written to any image (FR-028)
[[ "$(sums)" == "$before" ]] || fail "an image changed"

if ((fails)); then
	echo "refs-fuse-copy-test: $fails failure(s)"
	exit 1
fi
echo "refs-fuse-copy-test: ok"
