#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-fuse-rw-test.sh: refs-fuse read-write (spec 037) on copies of the
# lab's Windows-made step images (029 w20steps): start refusals, the
# writer state (lazy transaction, commit= timer, data bound, poisoning),
# namespace, data, modes and times, streams, pending deletes, fsync, a
# full volume, a changeless session, a kill (the next read-write mount
# replays the empty window, spec 041). After each session the
# strict checker and the readers. Every mount is unmounted in a trap.
# Run by "make test" with the test build (its REFS_FUSE_BOUND and
# REFS_FUSE_FAIL_AFTER hooks); skipped (exit 0) without refs-fuse,
# /dev/fuse, fusermount3 or the step images (REFS_W20_DIR, default the
# lab cache). Image copies go to REFS_LAB_TMP (default TMPDIR); mount
# points to TMPDIR.
# Exit status: 0 all passed (or skipped), 1 a test failed.

set -u
B="${1:-userspace/build/test}"
F="$B/refs-fuse"
W=${REFS_W20_DIR:-$HOME/Projects/linux-refs-images/cache/w20steps}
if [[ ! -x "$F" || ! -c /dev/fuse ]] || ! command -v fusermount3 >/dev/null ||
   [[ ! -f $W/exp205_step01.raw || ! -f $W/exp204_step01.raw ]]; then
	echo "refs-fuse-rw-test: skipped (refs-fuse, /dev/fuse, fusermount3 or the step images missing)"
	exit 0
fi
tmp=$(mktemp -d)
itmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/refs-fuse-rw.XXXXXX")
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

cleanup() {
	stop
	rm -rf "$tmp" "$itmp"
}
trap cleanup EXIT

fail() {
	echo "refs-fuse-rw-test: FAIL: $*"
	fails=$((fails + 1))
}

# copy NAME EXP: a writable copy of step 1 of run EXP
copy() {
	cp --sparse=always "$W/${2}_step01.raw" "$itmp/$1.raw" &&
		chmod u+w "$itmp/$1.raw"
}

# start IMAGE OPTIONS: refs-fuse in the foreground, its log in $tmp/log
start() {
	"$F" -f -o "$2" "$1" "$m" >"$tmp/log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		mountpoint -q "$m" && return 0
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	pid=
	fail "mount $2: $(cat "$tmp/log")"
	return 1
}

# strict IMAGE WHAT: the checker is clean and the clean payload is there
strict() {
	"$B/refs-info" --check --strict "$1" >"$tmp/strict" 2>&1 ||
		fail "$2: strict checker: $(grep -v '^ ' "$tmp/strict" | head -5)"
	grep -q 'Clean payload: *yes' "$tmp/strict" || fail "$2: no clean payload"
}

# spec 042: plain rw writes (FR-010); the 2.1 opt-in is an alias (FR-008)
RW=rw

# ---- T001 to T003, T015: start, findmnt, a changeless session ----
copy a exp205
sha=$(sha256sum <"$itmp/a.raw")
start "$itmp/a.raw" "$RW" && {
	findmnt -n -o OPTIONS "$m" | grep -q '^rw,' || fail "findmnt: not rw"
	ls -R "$m" >/dev/null
	cat "$m/A/f100" >/dev/null
	# a second writer of the same image is refused (030 FR-002)
	"$F" -o "$RW" "$itmp/a.raw" "$tmp" >"$tmp/out2" 2>&1 &&
		{ fail "second writer mounted"; fusermount3 -u "$tmp"; }
	grep -q 'in use by another writer' "$tmp/out2" ||
		fail "second writer: $(cat "$tmp/out2")"
	stop
}
[[ $(sha256sum <"$itmp/a.raw") == "$sha" ]] ||
	fail "a changeless session changed the image"
start "$itmp/a.raw" ro && {
	findmnt -n -o OPTIONS "$m" | grep -q '^ro,' || fail "findmnt: not ro"
	stop
}
# spec 042 SC-002: no option is read-only; the alias writes with its
# notice; the 2.1 form rw,experimental_write as rw; ro,experimental_write
# read-only with the notice; each changeless session leaves the image as
# it was
for o in cache_mb=8 experimental_write rw,experimental_write \
	ro,experimental_write; do
	start "$itmp/a.raw" "$o" && {
		want=ro
		[[ $o == *experimental_write && $o != ro,* ]] && want=rw
		findmnt -n -o OPTIONS "$m" | grep -q "^$want," ||
			fail "-o $o: not $want: $(findmnt -n -o OPTIONS "$m")"
		ls -R "$m" >/dev/null
		if [[ $want == rw ]]; then
			grep -q 'mounted read-write (ReFS 3\.[0-9]*, commit=5 s)' "$tmp/log" ||
				fail "-o $o: no read-write line: $(cat "$tmp/log")"
		else
			touch "$m/A/new" 2>/dev/null && fail "-o $o: a create worked"
		fi
		if [[ $o == *experimental_write ]]; then
			grep -q 'experimental_write is no longer needed: it is an alias of rw since 2.2' \
				"$tmp/log" || fail "-o $o: no notice: $(cat "$tmp/log")"
		fi
		stop
	}
	[[ $(sha256sum <"$itmp/a.raw") == "$sha" ]] ||
		fail "-o $o: a changeless session changed the image"
done
if command -v qemu-img >/dev/null; then	# the image readers stay read-only
	for f in qcow2 vpc vhdx; do
		qemu-img create -q -f $f "$itmp/q.$f" 64M
		"$F" -o "$RW" "$itmp/q.$f" "$m" >"$tmp/out" 2>&1 && fail "$f mounted rw"
		grep -q 'read-write refused: not supported yet: rw on .* images; use -o ro to read' "$tmp/out" ||
			fail "$f: $(cat "$tmp/out")"
		stop
	done
fi

# ---- T004, T007 to T011, T015: one session of changes ----
start "$itmp/a.raw" "$RW,commit=60" && {
	w=$m/A/w
	mkdir "$w" || fail "mkdir"
	printf 'first' >"$w/f" || fail "create"
	[[ $(cat "$w/f") == first ]] || fail "read back in one transaction"
	[[ -e $w/f && " $(echo "$w"/*) " == *" $w/f "* ]] ||
		fail "listing in one transaction"
	# data (T008): the same changes on a local file
	head -c 70000 /dev/urandom >"$tmp/src"
	cp "$tmp/src" "$w/d" && cp "$tmp/src" "$tmp/d"
	for f in "$w/d" "$tmp/d"; do
		printf 'appended' >>"$f"
		printf 'XYZ' | dd of="$f" bs=1 seek=4093 conv=notrunc status=none
		printf 'past' | dd of="$f" bs=1 seek=90000 conv=notrunc status=none
		truncate -s 81000 "$f"
		truncate -s 100000 "$f"
	done
	cmp -s "$w/d" "$tmp/d" || fail "data changes read back"
	# namespace (T007)
	mkdir "$w/sub" && touch "$w/sub/x" && mv "$w/sub/x" "$w/sub/y" ||
		fail "namespace: mkdir, create, rename"
	mv "$w/f" "$w/sub/f2" 2>/dev/null	# a move: refused where not built
	rm "$w/sub/y" || fail "unlink"
	# symlinks and special files (spec 018 T012), the kernel's rules:
	# 3.4, 3.7 and 3.14 only, devices 3.14 only and as root (CAP_MKNOD)
	ver=$(grep -o 'ReFS 3\.[0-9]*' "$tmp/log" | head -1)
	case "$ver" in
	"ReFS 3.4" | "ReFS 3.7" | "ReFS 3.14")
		ln -s x "$w/sl" || fail "symlink (Windows form)"
		[[ -L $w/sl && $(readlink "$w/sl") == x ]] ||
			fail "Windows-form symlink read back: $(readlink "$w/sl")"
		ln -s /abs/t "$w/lx" || fail "symlink (LX form)"
		[[ -L $w/lx && $(readlink "$w/lx") == /abs/t ]] ||
			fail "LX symlink read back: $(readlink "$w/lx")"
		ln -s 'a//b' "$w/lx2" && [[ $(readlink "$w/lx2") == a//b ]] ||
			fail "LX symlink a//b"
		mknod "$w/fifo" p || fail "mknod of a FIFO"
		[[ -p $w/fifo ]] || fail "FIFO type: $(stat -c %F "$w/fifo")"
		python3 -I -c 'import os,stat,sys; os.mknod(sys.argv[1], stat.S_IFSOCK | 0o644)' \
			"$w/sock" || fail "mknod of a socket"
		[[ -S $w/sock ]] || fail "socket type: $(stat -c %F "$w/sock")"
		cat "$w/sock" 2>/dev/null && fail "open of a socket"
		if ((EUID == 0)); then
			if [[ $ver == "ReFS 3.14" ]]; then
				mknod "$w/cdev" c 1 3 || fail "mknod c 1 3"
				[[ $(stat -c '%F %t:%T' "$w/cdev") == "character special file 1:3" ]] ||
					fail "chardev: $(stat -c '%F %t:%T' "$w/cdev")"
				mknod "$w/bdev" b 8 0 || fail "mknod b 8 0"
				[[ $(stat -c '%F %t:%T' "$w/bdev") == "block special file 8:0" ]] ||
					fail "blockdev: $(stat -c '%F %t:%T' "$w/bdev")"
				cat "$w/cdev" 2>/dev/null && fail "nodev: a device opened"
			else
				mknod "$w/cdev" c 1 3 2>"$tmp/err" &&
					fail "mknod c on $ver"
				grep -q 'not supported' "$tmp/err" ||
					fail "mknod c on $ver: $(cat "$tmp/err")"
			fi
		fi
		;;
	*)
		mknod "$w/fifo" p 2>/dev/null && fail "mknod of a FIFO on $ver"
		ln -s x "$w/sl" 2>/dev/null && fail "symlink on $ver"
		;;
	esac
	touch "$w/CON" 2>/dev/null && fail "a Win32 device name"
	# modes and times (T009)
	touch -d '2021-02-03 04:05:06' "$w/d"
	[[ $(stat -c %Y "$w/d") == $(date -d '2021-02-03 04:05:06' +%s) ]] ||
		fail "touch -d"
	chmod a-w "$w/d" || fail "chmod a-w"
	[[ $(stat -c %A "$w/d") == -r--r--r-- ]] || fail "read-only shown: $(stat -c %A "$w/d")"
	chmod u+w "$w/d" || fail "chmod u+w"
	[[ $(stat -c %A "$w/d") == -rw-r--r-- ]] || fail "writable again"
	chmod 644 "$w/d" || fail "chmod to the shown mode"
	chmod 700 "$w/d" 2>/dev/null && fail "chmod 700"
	chmod 700 "$w" 2>/dev/null && fail "chmod of a directory"
	# streams (T010)
	if command -v setfattr >/dev/null; then
		setfattr -n user.s1 -v 0x00112233445566778899 "$w/d" || fail "setxattr"
		[[ $(getfattr -n user.s1 -e hex --only-values "$w/d" 2>/dev/null |
		     od -An -tx1 | tr -d ' \n') != "" ]] || fail "getxattr"
		setfattr -n user.s2 -v two "$w/d" && setfattr -x user.s2 "$w/d" ||
			fail "removexattr"
		# the stream folder (FR-012): create, append, truncate, delete
		sf=$m/.refs-streams/A/w/d
		printf 'stream one' >"$sf/s3" && printf ' more' >>"$sf/s3" ||
			fail "stream folder: write"
		[[ $(cat "$sf/s3") == "stream one more" ]] || fail "stream folder: read"
		truncate -s 6 "$sf/s3" || fail "stream folder: truncate"
		printf 'x' >"$sf/s4" && rm "$sf/s4" || fail "stream folder: delete"
		mv "$sf/s3" "$sf/s5" 2>/dev/null && fail "stream folder: rename"
		mkdir "$sf/x" 2>/dev/null && fail "stream folder: mkdir"
	fi
	# pending delete (T011)
	printf 'held' >"$w/held"
	python3 -I - "$w" <<'PY' || fail "pending delete"
import errno, os, sys
w = sys.argv[1]
fd = os.open(w + "/held", os.O_RDONLY)
os.unlink(w + "/held")
assert "held" not in os.listdir(w), "name still listed"
try:
    os.close(os.open(w + "/held", os.O_CREAT | os.O_WRONLY, 0o644))
    raise SystemExit("create over a pending delete succeeded")
except OSError as e:
    assert e.errno == errno.EBUSY, e
assert os.read(fd, 10) == b"held"
os.close(fd)
assert "held" not in os.listdir(w)
PY
	# fsync (T013 basic): returns, the change is committed
	python3 -I -c "import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)" "$w/d" ||
		fail "fsync"
	df --output=avail "$m" >/dev/null || fail "statfs"
	stop
}
strict "$itmp/a.raw" "session"
"$B/refs-cat" "$itmp/a.raw" /A/w/d >"$tmp/d.out" 2>/dev/null &&
	cmp -s "$tmp/d.out" "$tmp/d" || fail "refs-cat after unmount"
"$B/refs-cat" --stream s1 "$itmp/a.raw" /A/w/d 2>/dev/null | od -An -tx1 |
	tr -d ' \n' | grep -qx 00112233445566778899 || fail "stream by refs-cat"
if command -v setfattr >/dev/null; then
	[[ $("$B/refs-cat" --stream s3 "$itmp/a.raw" /A/w/d 2>/dev/null) == "stream" ]] ||
		fail "stream folder file by refs-cat"
	"$B/refs-cat" --stream s4 "$itmp/a.raw" /A/w/d >/dev/null 2>&1 &&
		fail "deleted stream still there"
fi
"$B/refs-ls" "$itmp/a.raw" /A/w 2>/dev/null | grep -q held && fail "pending delete back"
# spec 018 T012: the symlinks and special files after the unmount
case "$ver" in
"ReFS 3.4" | "ReFS 3.7" | "ReFS 3.14")
	"$B/refs-ls" -l "$itmp/a.raw" /A/w >"$tmp/ls" 2>&1 || fail "refs-ls -l of A/w"
	grep -q ' sl -> x$' "$tmp/ls" || fail "refs-ls: sl"
	grep -q '^l .* lx -> /abs/t$' "$tmp/ls" || fail "refs-ls: lx"
	grep -q '^p .* fifo$' "$tmp/ls" || fail "refs-ls: fifo"
	grep -q '^sock .* sock$' "$tmp/ls" || fail "refs-ls: sock"
	if ((EUID == 0)) && [[ $ver == "ReFS 3.14" ]]; then
		grep -q '^c  *1, 3 .* cdev$' "$tmp/ls" || fail "refs-ls: cdev"
		grep -q '^b  *8, 0 .* bdev$' "$tmp/ls" || fail "refs-ls: bdev"
	fi
	# spec 018 T013: refs-extract makes the symlinks and the FIFO, skips
	# the socket and the devices (no option for device nodes)
	mkdir -p "$tmp/x"
	"$B/refs-extract" "$itmp/a.raw" /A/w "$tmp/x" >"$tmp/xo" 2>"$tmp/xe" ||
		fail "refs-extract of A/w: $(cat "$tmp/xe")"
	[[ $(readlink "$tmp/x/A/w/lx") == /abs/t ]] || fail "refs-extract: lx"
	[[ $(readlink "$tmp/x/A/w/sl") == x ]] || fail "refs-extract: sl"
	[[ -p $tmp/x/A/w/fifo ]] || fail "refs-extract: fifo"
	[[ ! -e $tmp/x/A/w/sock ]] || fail "refs-extract: socket made"
	grep -q 'sock: an AF_UNIX socket, skipped' "$tmp/xe" ||
		fail "refs-extract: socket message"
	grep -q ' 1 FIFOs, ' "$tmp/xo" || fail "refs-extract: FIFO count: $(cat "$tmp/xo")"
	if ((EUID == 0)) && [[ $ver == "ReFS 3.14" ]]; then
		[[ ! -e $tmp/x/A/w/cdev ]] || fail "refs-extract: device made"
		grep -q 'cdev: a WSL character device (1, 3), skipped: no option for device nodes' \
			"$tmp/xe" || fail "refs-extract: device message"
		grep -q ' 2 devices skipped, ' "$tmp/xo" ||
			fail "refs-extract: device count"
	fi
	"$B/refs-ls" --json "$itmp/a.raw" /A/w 2>/dev/null | python3 -I -c '
import json, sys
t = {e["name"]: e for e in json.load(sys.stdin)}
assert t["lx"]["type"] == "lxlink" and t["lx"]["lx_target"] == "/abs/t", t["lx"]
assert t["fifo"]["type"] == "fifo", t["fifo"]
assert t["sock"]["type"] == "socket", t["sock"]
if "cdev" in t:
    assert t["cdev"]["type"] == "chardev", t["cdev"]
    assert t["cdev"]["rdev"] == {"major": 1, "minor": 3}, t["cdev"]
' || fail "refs-ls --json: WSL types"
	start "$itmp/a.raw" ro && {
		[[ $(readlink "$m/A/w/lx") == /abs/t && -p $m/A/w/fifo ]] ||
			fail "remount: LX symlink or FIFO"
		if ((EUID == 0)) && [[ $ver == "ReFS 3.14" ]]; then
			[[ $(stat -c '%t:%T' "$m/A/w/cdev") == 1:3 ]] ||
				fail "remount: chardev numbers"
		fi
		stop
	}
	;;
esac

# ---- T005: commit= timer and data bound ----
copy b exp205
start "$itmp/b.raw" "$RW,commit=1" && {
	printf 'timer' >"$m/A/t1"
	sleep 2.5
	cp --sparse=always "$itmp/b.raw" "$itmp/b2.raw"
	"$B/refs-cat" "$itmp/b2.raw" /A/t1 2>/dev/null | grep -qx timer ||
		fail "commit=1: not on disk after 2.5 s"
	stop
}
rm -f "$itmp/b2.raw"
REFS_FUSE_BOUND=1048576 start "$itmp/b.raw" "$RW,commit=60" && {
	dd if=/dev/zero of="$m/A/big" bs=1M count=4 status=none
	stop
	n=$(grep -o '[0-9]* commit(s)' "$tmp/log" | grep -o '^[0-9]*')
	((${n:-0} >= 3)) || fail "data bound: ${n:-0} commits"
}
strict "$itmp/b.raw" "bound"

# ---- T006: an I/O error after a change poisons the mount ----
copy c exp205
REFS_FUSE_FAIL_AFTER=1 start "$itmp/c.raw" "$RW,commit=60" && {
	printf 'kept' >"$m/A/k1"
	python3 -I -c "import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)" "$m/A/k1" ||
		fail "poison: first fsync"
	printf 'lost' >"$m/A/k2"
	python3 -I -c "import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)" "$m/A/k2" 2>/dev/null &&
		fail "poison: fsync after the failure succeeded"
	mkdir "$m/A/k3" 2>"$tmp/err" && fail "poison: a later change succeeded"
	# the mount is read-only after the poisoning (owner 2026-12-07)
	grep -q 'Read-only file system' "$tmp/err" ||
		fail "poison: a later change not EROFS: $(cat "$tmp/err")"
	[[ $(cat "$m/A/f100" | wc -c) == 100 ]] || fail "poison: reading stopped"
	stop
	[[ $(grep -c 'writing stopped' "$tmp/log") == 1 ]] || fail "poison: log line"
}
"$B/refs-cat" "$itmp/c.raw" /A/k1 2>/dev/null | grep -qx kept || fail "poison: committed file"
"$B/refs-ls" "$itmp/c.raw" /A 2>/dev/null | grep -q k2 && fail "poison: lost file there"
# spec 041: the next read-write mount replays the (empty) window, as
# Windows does after a writer without a log (F-WR-062 "An empty window")
start "$itmp/c.raw" "$RW" && {
	[[ $(cat "$m/A/k1") == kept ]] || fail "unclean: replayed volume"
	stop
}
grep -q 'log replay: window' "$tmp/log" || fail "unclean: no replay: $(cat "$tmp/log")"
"$B/refs-info" "$itmp/c.raw" 2>/dev/null | grep -q 'Shut down cleanly: *yes' ||
	fail "unclean: not clean after the replay mount"

# ---- T016: a kill after a commit ----
copy d exp205
start "$itmp/d.raw" "$RW,commit=60" && {
	printf 'durable' >"$m/A/kd"
	python3 -I -c "import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)" "$m/A/kd"
	printf 'gone' >"$m/A/kg"
	kill -KILL "$pid"
	wait "$pid" 2>/dev/null
	pid=
	fusermount3 -u "$m" 2>/dev/null || fusermount3 -uz "$m"
}
"$B/refs-cat" "$itmp/d.raw" /A/kd 2>/dev/null | grep -qx durable || fail "kill: fsynced file"
start "$itmp/d.raw" ro && { [[ $(cat "$m/A/kd") == durable ]] || fail "kill: ro read"; stop; }
start "$itmp/d.raw" "$RW" && {
	[[ $(cat "$m/A/kd") == durable ]] || fail "kill: replayed read"
	[[ -e $m/A/kg ]] && fail "kill: the lost file after the replay"
	stop
}
grep -q 'log replay: window' "$tmp/log" || fail "kill: no replay: $(cat "$tmp/log")"

# ---- T014: a full volume ----
copy e exp205
start "$itmp/e.raw" "$RW,commit=60" && {
	dd if=/dev/zero of="$m/A/fill" bs=4M status=none 2>"$tmp/dd"
	grep -q 'No space left' "$tmp/dd" || fail "full: no ENOSPC: $(cat "$tmp/dd")"
	[[ $(df --output=avail "$m" | tail -1) -lt 65536 ]] || fail "full: statfs"
	touch "$m/A/more" 2>/dev/null && rm -f "$m/A/more"
	mv "$m/A/f100" "$m/A/f100b" || fail "full: rename"
	rm "$m/A/fill" || fail "full: delete"
	stop
}
strict "$itmp/e.raw" "full"

# ---- T012: journal records per file handle, path operations without ----
if [[ -f $W/exp234_step01.raw ]]; then
	copy u exp234
	start "$itmp/u.raw" "$RW" && {
		printf 'hello' >"$m/ns/jn1.txt"
		mv "$m/ns/jn1.txt" "$m/ns/jn2.txt"
		printf 'more' >>"$m/ns/jn2.txt"
		rm "$m/ns/jn2.txt"
		# a same-folder replace: the target's delete first (Q-106 (1))
		printf 'a' >"$m/ns/jr1.txt"
		printf 'b' >"$m/ns/jr2.txt"
		mv -f "$m/ns/jr1.txt" "$m/ns/jr2.txt"
		# the last name goes: "File delete | Close", moved or once
		# linked alike; "Hard link change | Close" while one stays
		# (F-USN-008 Q-111 (2))
		printf 'm' >"$m/ns/jm1.txt"
		mv "$m/ns/jm1.txt" "$m/tm/jm1.txt"
		rm "$m/tm/jm1.txt"
		printf 'h' >"$m/ns/jh1.txt"
		ln "$m/ns/jh1.txt" "$m/tm/jh2.txt"
		rm "$m/ns/jh1.txt"
		rm "$m/tm/jh2.txt"
		stop
	}
	strict "$itmp/u.raw" "journal"
	"$B/refs-usn" "$itmp/u.raw" 2>/dev/null | awk '$4 ~ /jr[12]/ { print $3, $4 }' \
		>"$tmp/usn"
	printf '%s\n' "file_create ns/jr1.txt" "data_extend|file_create ns/jr1.txt" \
		"data_extend|file_create|close ns/jr1.txt" "file_create ns/jr2.txt" \
		"data_extend|file_create ns/jr2.txt" \
		"data_extend|file_create|close ns/jr2.txt" \
		"file_delete|close ns/jr2.txt" "rename_old_name ns/jr1.txt" \
		"rename_new_name ns/jr2.txt" "rename_new_name|close ns/jr2.txt" \
		>"$tmp/usn.want"
	cmp -s "$tmp/usn" "$tmp/usn.want" ||
		fail "journal replace: $(diff "$tmp/usn.want" "$tmp/usn" | head -5)"
	"$B/refs-usn" "$itmp/u.raw" 2>/dev/null | awk '$4 ~ /jn[12]/ { print $3, $4 }' \
		>"$tmp/usn"
	printf '%s\n' "file_create ns/jn1.txt" "data_extend|file_create ns/jn1.txt" \
		"data_extend|file_create|close ns/jn1.txt" "rename_old_name ns/jn1.txt" \
		"rename_new_name ns/jn2.txt" "rename_new_name|close ns/jn2.txt" \
		"data_extend ns/jn2.txt" "data_extend|close ns/jn2.txt" \
		"file_delete|close ns/jn2.txt" >"$tmp/usn.want"
	cmp -s "$tmp/usn" "$tmp/usn.want" ||
		fail "journal records: $(diff "$tmp/usn.want" "$tmp/usn" | head -5)"
	"$B/refs-usn" "$itmp/u.raw" 2>/dev/null |
		awk '$4 ~ /j[mh][12]/ && $3 ~ /hard_link|delete/ { print $3, $4 }' \
		>"$tmp/usn"
	printf '%s\n' "file_delete|close tm/jm1.txt" \
		"hard_link_change|close tm/jh2.txt" \
		"hard_link_change|close ns/jh1.txt" "file_delete|close tm/jh2.txt" \
		>"$tmp/usn.want"
	cmp -s "$tmp/usn" "$tmp/usn.want" ||
		fail "journal last names: $(diff "$tmp/usn.want" "$tmp/usn" | head -5)"
fi

# ---- F-USN-010, 3.7 with the journal: names deleted while a handle is open ----
# A handle's name is known while the file has one name at the open (FUSE's
# OPEN carries none): a link made after the open keeps it known.
if [[ -f $W/exp233_step01.raw ]]; then
	copy k exp233
	start "$itmp/k.raw" "$RW" && {
		# one handle through the deleted name: both records at its close
		printf 'one' >"$m/tm/ka1"
		exec 3<"$m/tm/ka1"
		ln "$m/tm/ka1" "$m/tm/kb1" && ln "$m/tm/ka1" "$m/tm/kc1" ||
			fail "usn 3.7: links"
		rm "$m/tm/ka1" || fail "usn 3.7: unlink of a held name"
		[[ ! -e $m/tm/ka1 && $(cat "$m/tm/kb1") == one ]] ||
			fail "usn 3.7: hidden name, other names"
		exec 3<&-
		sleep 0.5	# FUSE sends RELEASE after close(2) returned
		# the handle on a name that stays: a bare record at the delete
		printf 'two' >"$m/tm/kd1"
		exec 4<"$m/tm/kd1"
		ln "$m/tm/kd1" "$m/tm/ke1" || fail "usn 3.7: link 2"
		rm "$m/tm/ke1" || fail "usn 3.7: unlink of another name"
		exec 4<&-
		sleep 0.5
		# a handle whose name is not known: the unlink is refused
		exec 5<"$m/tm/kb1"
		rm "$m/tm/kc1" 2>/dev/null && fail "usn 3.7: unknown handle"
		exec 5<&-
		sleep 0.5
		# one name: "File delete | Close" at the last close
		printf 'three' >"$m/tm/kp1"
		exec 6<"$m/tm/kp1"
		rm "$m/tm/kp1" || fail "usn 3.7: unlink of an open file"
		exec 6<&-
		sleep 0.5
		[[ -e $m/tm/kc1 && ! -e $m/tm/kp1 ]] || fail "usn 3.7: names after"
		# a moved file's delete (F-USN-008 Q-111 (2))
		printf 'four' >"$m/tm/km1"
		mv "$m/tm/km1" "$m/ns/km1" && rm "$m/ns/km1" ||
			fail "usn 3.7: moved file"
		stop
	}
	strict "$itmp/k.raw" "usn 3.7"
	"$B/refs-usn" "$itmp/k.raw" 2>/dev/null |
		awk '$4 ~ /tm\/k[a-e]1|tm\/kp1/ && $3 ~ /hard_link|delete/ { print $3, $4 }' \
		>"$tmp/usn"
	printf '%s\n' "hard_link_change|close tm/kb1" "hard_link_change|close tm/kc1" \
		"hard_link_change tm/ka1" "hard_link_change|close tm/kb1" \
		"hard_link_change|close tm/ke1" "hard_link_change tm/ke1" \
		"hard_link_change|close tm/kd1" "file_delete|close tm/kp1" \
		>"$tmp/usn.want"
	cmp -s "$tmp/usn" "$tmp/usn.want" ||
		fail "usn 3.7 records: $(diff "$tmp/usn.want" "$tmp/usn" | head -8)"
	"$B/refs-usn" "$itmp/k.raw" 2>/dev/null |
		awk '$4 ~ /km1/ && $3 ~ /hard_link|delete/ { print $3, $4 }' \
		>"$tmp/usn"
	[[ $(cat "$tmp/usn") == "file_delete|close ns/km1" ]] ||
		fail "usn 3.7 moved file: $(cat "$tmp/usn")"
fi

# ---- 3.7: hard links ----
copy h exp204
start "$itmp/h.raw" "$RW" && {
	ln "$m/A/f100" "$m/A/l100" || fail "link"
	[[ $(stat -c %h "$m/A/f100") == 2 ]] || fail "link count"
	rm "$m/A/l100" || fail "unlink a link"
	# a write through the second name after the first name's delete
	# (refs-fuse answered ENOENT, round-trip set 2 3.14-4k op 4)
	printf 'base' >"$m/A/hl1" && ln "$m/A/hl1" "$m/A/hl2" &&
		rm "$m/A/hl1" || fail "link and delete the first name"
	printf 'more' >>"$m/A/hl2" || fail "write through the remaining name"
	[[ $(cat "$m/A/hl2") == basemore ]] || fail "read through the remaining name"
	# a name deleted while open, its delete at the last close: the other
	# names stay (refs-fuse made the file gone, ENOENT through them;
	# fuse-fuzz seed 60847 under load, when RELEASE came after the UNLINK)
	printf 'one' >"$m/A/ho1" && ln "$m/A/ho1" "$m/A/ho2" &&
		ln "$m/A/ho1" "$m/A/ho3" || fail "open delete: links"
	exec 3>>"$m/A/ho3"
	rm "$m/A/ho3" || fail "open delete: unlink while open"
	exec 3>&-
	sleep 0.5	# FUSE sends RELEASE after close(2) returned
	truncate -s 2 "$m/A/ho1" && printf 'x' >>"$m/A/ho2" ||
		fail "open delete: change through the other names"
	[[ $(cat "$m/A/ho1") == onx && ! -e $m/A/ho3 ]] ||
		fail "open delete: the other names' data"
	stop
}
strict "$itmp/h.raw" "links"
[[ $("$B/refs-cat" "$itmp/h.raw" /A/hl2 2>/dev/null) == basemore ]] ||
	fail "links: data written through the remaining name"

# ---- open flags: O_TRUNC, O_APPEND, O_EXCL ----
# An overwrite with ">" (O_WRONLY|O_CREAT|O_TRUNC) kept the old size: with
# libfuse's atomic_o_trunc the kernel leaves O_TRUNC to OPEN, which did not
# truncate. New volumes of every version: a resident and a larger file,
# O_TRUNC without O_CREAT, an empty overwrite, a hard link (3.7, 3.14), a
# named stream, a file with the read-only attribute (refused, EACCES from
# the kernel's permission check without root); appends with O_APPEND land
# at the end, O_CREAT|O_EXCL on a name in use is EEXIST. Then a remount.
otrunc() {
	python3 -I -c 'import os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_TRUNC)
os.write(fd, sys.argv[2].encode())
os.close(fd)' "$@"
}
for ver in 3.4 3.7 3.14; do
	"$B/mkfs.refs" -q -V "$ver" --size 2147483648 "$itmp/o.raw" ||
		{ fail "mkfs $ver"; continue; }
	start "$itmp/o.raw" "$RW" && {
		printf 'a longer first content' >"$m/s" && printf 'new' >"$m/s" ||
			fail "otrunc $ver: small"
		yes 0123456789 | head -c 300000 >"$m/b" && printf 'short' >"$m/b" ||
			fail "otrunc $ver: large"
		printf 'twelve bytes' >"$m/t" && otrunc "$m/t" T ||
			fail "otrunc $ver: O_TRUNC alone"
		printf 'not empty' >"$m/e" && : >"$m/e" || fail "otrunc $ver: empty"
		if [[ $ver != 3.4 ]]; then
			printf 'linked content' >"$m/h1" && ln "$m/h1" "$m/h2" &&
				printf 'L' >"$m/h2" || fail "otrunc $ver: link"
		fi
		# a named stream: its folder shows once the file has one
		sf=$m/.refs-streams/s/st1
		if command -v setfattr >/dev/null; then
			setfattr -n user.st1 -v 'a stream of some length' "$m/s" &&
				printf 'S' >"$sf" || fail "otrunc $ver: stream"
		else
			printf 'S' >"$tmp/S" && sf=$tmp/S
		fi
		[[ $(stat -c %s "$sf") == 1 && $(cat "$sf") == S ]] ||
			fail "otrunc $ver: stream size $(stat -c %s "$sf")"
		printf 'read-only' >"$m/r" && chmod a-w "$m/r" || fail "otrunc $ver: ro"
		{ printf 'x' >"$m/r"; } 2>/dev/null &&
			fail "otrunc $ver: ro file overwritten"
		otrunc "$m/r" x 2>/dev/null && fail "otrunc $ver: ro file truncated"
		printf 'ab' >"$m/a" && printf 'c' >>"$m/a" || fail "append $ver"
		printf 'd' | dd of="$m/a" oflag=append conv=notrunc status=none ||
			fail "append $ver: O_APPEND at offset 0"
		printf 'q' | dd of="$m/a" conv=excl status=none 2>"$tmp/err" &&
			fail "excl $ver: an existing name opened"
		grep -q 'File exists' "$tmp/err" || fail "excl $ver: $(cat "$tmp/err")"
		stop
	}
	strict "$itmp/o.raw" "open flags $ver"
	start "$itmp/o.raw" ro && {
		for fw in s:new b:short t:T e: r:read-only a:abcd; do
			f=${fw%%:*} w=${fw#*:}
			[[ $(stat -c %s "$m/$f") == "${#w}" &&
			   $(cat "$m/$f") == "$w" ]] ||
				fail "open flags $ver: $f after the remount: $(stat -c %s "$m/$f") bytes"
		done
		if command -v getfattr >/dev/null; then
			[[ $(getfattr -n user.st1 --only-values "$m/s" 2>/dev/null) == S ]] ||
				fail "open flags $ver: stream after the remount"
		fi
		if [[ $ver != 3.4 ]]; then
			[[ $(cat "$m/h1") == L && $(stat -c %s "$m/h1") == 1 ]] ||
				fail "open flags $ver: link after the remount"
		fi
		stop
	}
	rm -f "$itmp/o.raw"
done

# the change journal (3.7 and 3.14 with it on): the records of a rewrite,
# "Data truncation", then with "Data extend", then with Close (F-WR-032)
for ex in exp233 exp234; do
	[[ -f $W/${ex}_step01.raw ]] || continue
	copy o "$ex"
	start "$itmp/o.raw" "$RW" && {
		printf 'hello world' >"$m/ns/ow1" && printf 'x' >"$m/ns/ow1" ||
			fail "otrunc journal $ex: write"
		stop
	}
	strict "$itmp/o.raw" "otrunc journal $ex"
	"$B/refs-usn" "$itmp/o.raw" 2>/dev/null | awk '$4 ~ /ow1/ { print $3, $4 }' \
		>"$tmp/usn"
	printf '%s\n' "file_create ns/ow1" "data_extend|file_create ns/ow1" \
		"data_extend|file_create|close ns/ow1" "data_truncation ns/ow1" \
		"data_extend|data_truncation ns/ow1" \
		"data_extend|data_truncation|close ns/ow1" >"$tmp/usn.want"
	cmp -s "$tmp/usn" "$tmp/usn.want" ||
		fail "otrunc journal $ex: $(diff "$tmp/usn.want" "$tmp/usn" | head -5)"
	rm -f "$itmp/o.raw"
done

# ---- the read-only attribute (owner 2026-12-07, F-WR-120): no change until u+w ----
# Without root the FUSE kernel module's permission check (default_permissions)
# refuses the opens for writing, truncate and user.* first (EACCES); the
# rest reaches refs-fuse, which refuses with EPERM for everyone.
copy r exp204
start "$itmp/r.raw" "$RW" && {
	f=$m/A/ro
	printf 'ro' >"$f" && printf 'other' >"$m/A/o" || fail "ro: create"
	ln "$f" "$m/A/rl" || fail "ro: link"
	exec 3>>"$f"
	chmod a-w "$f" || fail "ro: chmod a-w"
	printf 'x' >&3 2>/dev/null && fail "ro: write through an open descriptor"
	exec 3>&-
	# F-WR-120: a rename and a move of it are allowed, the attribute kept
	mv "$m/A/rl" "$m/A/rl2" && mkdir "$m/A/sub" && mv "$m/A/rl2" "$m/A/sub/rl" &&
		[[ $(stat -c %A "$m/A/sub/rl") == -r--r--r-- ]] &&
		mv "$m/A/sub/rl" "$m/A/rl" && rmdir "$m/A/sub" ||
		fail "ro: rename and move of it"
	for what in rm mv-over touch truncate xattr; do
		case $what in
		rm) rm -f "$f" 2>"$tmp/err" ;;
		mv-over) mv "$m/A/o" "$f" 2>"$tmp/err" ;;
		touch) touch -d @100000000 "$f" 2>"$tmp/err" ;;
		truncate) truncate -s 0 "$f" 2>"$tmp/err" ;;
		xattr) setfattr -n user.s1 -v 1 "$f" 2>"$tmp/err" ;;
		esac && fail "ro: $what succeeded"
		grep -Eq 'Operation not permitted|Permission denied' "$tmp/err" ||
			fail "ro: $what: $(cat "$tmp/err")"
	done
	grep -q 'Operation not permitted' <(rm -f "$f" 2>&1) || fail "ro: rm not EPERM"
	[[ $(cat "$m/A/rl") == ro ]] || fail "ro: content changed"
	chmod u+w "$f" || fail "ro: chmod u+w"
	printf 'w' >>"$f" || fail "ro: write after u+w"
	rm "$m/A/rl" "$f" || fail "ro: delete after u+w"
	stop
}
strict "$itmp/r.raw" "read-only attribute"

# ---- a file of many separate extents on new volumes (F-WR-118) ----
# One-cluster writes with a hole between each: the 3.14 stream table grows
# in place to 138 rows, then moves to a leaf (the about 70th extent was
# refused with ENOSPC before the fix); 3.4 and 3.7 the same counts. Then
# the file moves to a new folder: on 3.4 its table's pages take the
# folder's table ID (F-REC-008; the reader refused the old one before).
for vc in 3.4:4096 3.7:65536 3.14:4096 3.14:65536; do
	ver=${vc%%:*} cl=${vc##*:}
	"$B/mkfs.refs" -q -V "$ver" -c "$cl" --size 2147483648 "$itmp/x.raw" ||
		{ fail "mkfs $vc"; continue; }
	head -c "$cl" /dev/zero | tr '\0' Z >"$tmp/z"
	rm -f "$tmp/want"
	start "$itmp/x.raw" "$RW" && {
		for i in $(seq 0 159); do
			dd if="$tmp/z" bs="$cl" seek=$((2 * i)) of="$tmp/want" \
				conv=notrunc status=none
			dd if="$tmp/z" bs="$cl" seek=$((2 * i)) of="$m/sp" \
				conv=notrunc status=none 2>"$tmp/err" ||
				{ fail "extents $vc: write $i: $(cat "$tmp/err")"; break; }
		done
		mkdir "$m/D" && mv "$m/sp" "$m/D/sp" || fail "extents $vc: move"
		stop
	}
	strict "$itmp/x.raw" "extents $vc"
	[[ $("$B/refs-cat" --sha256 "$itmp/x.raw" /D/sp 2>/dev/null | cut -c1-64) == \
	   $(sha256sum <"$tmp/want" | cut -c1-64) ]] ||
		fail "extents $vc: content"
	rm -f "$itmp/x.raw"
done

# ---- moves back home and over a name in another folder (F-WR-123, F-WR-124) ----
# On 3.4 a moved file's identity is its original file ID, so the node is
# keyed anew on every move; a replaced target's node must not take the
# moved file's entry. The same descriptor reads the file across the moves.
for e in exp203 exp204 exp205; do
	[[ -f $W/${e}_step01.raw ]] || continue
	copy q "$e"
	start "$itmp/q.raw" "$RW" && {
		mkdir "$m/P" "$m/Q" || fail "moves $e: mkdir"
		printf 'back' >"$m/P/b" && mv "$m/P/b" "$m/Q/b" &&
			printf 'X' >>"$m/Q/b" && mv "$m/Q/b" "$m/P/b2" ||
			fail "moves $e: move back home"
		[[ $(cat "$m/P/b2") == backX && ! -e $m/Q/b ]] ||
			fail "moves $e: moved back reads $(cat "$m/P/b2")"
		printf 's1' >"$m/P/s" && printf 't1' >"$m/Q/t" || fail "moves $e: create"
		exec 3<"$m/P/s"
		mv "$m/P/s" "$m/Q/t" || fail "moves $e: move over Q/t"
		[[ $(cat "$m/Q/t") == s1 && ! -e $m/P/s ]] ||
			fail "moves $e: replaced Q/t reads $(cat "$m/Q/t")"
		# back home over a name there, through the moved file's new name
		printf 'u1' >"$m/P/u" && mv "$m/Q/t" "$m/P/u" ||
			fail "moves $e: move back over P/u"
		[[ $(cat "$m/P/u") == s1 && $(cat <&3) == s1 && ! -e $m/Q/t ]] ||
			fail "moves $e: P/u reads $(cat "$m/P/u")"
		exec 3<&-
		if [[ $e != exp203 ]]; then	# a target that keeps another name
			printf 'h1' >"$m/Q/h" && ln "$m/Q/h" "$m/Q/h2" &&
				printf 's3' >"$m/P/s3" && mv "$m/P/s3" "$m/Q/h" ||
				fail "moves $e: move over a linked name"
			[[ $(cat "$m/Q/h") == s3 && $(cat "$m/Q/h2") == h1 &&
			   $(stat -c %h "$m/Q/h2") == 1 ]] ||
				fail "moves $e: linked target: $(cat "$m/Q/h2")"
			# the target's node addressed by the replaced name (its
			# other names gone): writes through its first name stay
			# in it (fuse-fuzz seed 3758)
			printf 'g1' >"$m/P/g" && ln "$m/P/g" "$m/Q/g2" &&
				ln "$m/Q/g2" "$m/Q/g3" && rm "$m/Q/g2" &&
				printf 'k1' >"$m/Q/k" && ln "$m/Q/k" "$m/P/k2" &&
				mv "$m/P/k2" "$m/Q/g3" && printf 'W' >>"$m/P/g" ||
				fail "moves $e: replace of a node's address"
			[[ $(cat "$m/P/g") == g1W && $(cat "$m/Q/g3") == k1 &&
			   $(cat "$m/Q/k") == k1 && $(stat -c %h "$m/P/g") == 1 ]] ||
				fail "moves $e: address replaced: $(cat "$m/P/g") $(cat "$m/Q/g3")"
			# three names, the node knows the last two: both
			# deleted, writes through the first still find the
			# file (fuse-fuzz seed 4373: ENOENT)
			printf 'm1' >"$m/P/m" && ln "$m/P/m" "$m/Q/m2" &&
				ln "$m/Q/m2" "$m/Q/m3" && rm "$m/Q/m2" &&
				rm "$m/Q/m3" && printf 'W' >>"$m/P/m" ||
				fail "moves $e: delete of a node's known names"
			[[ $(cat "$m/P/m") == m1W && $(stat -c %h "$m/P/m") == 1 ]] ||
				fail "moves $e: names deleted: $(cat "$m/P/m")"
		fi
		stop
	}
	strict "$itmp/q.raw" "moves $e"
	[[ $("$B/refs-cat" "$itmp/q.raw" /P/u 2>/dev/null) == s1 &&
	   $("$B/refs-cat" "$itmp/q.raw" /P/b2 2>/dev/null) == backX ]] ||
		fail "moves $e: content after the unmount"
	rm -f "$itmp/q.raw"
done

# ---- inode numbers: one per file for the mount, after a FORGET too ----
# SIGUSR2 (test build) makes the kernel forget every unused inode, as
# memory pressure does; the FUSE node IDs are new after it, st_ino stays
# (it was the node ID: fuse-fuzz seeds 3156 and 3173 split a file's names
# into two inode numbers, so tar, rsync -H and du missed hard links).
# evict WHAT: the kernel forgets, refs-fuse counts no node but the root
evict() {
	local c
	c=$(grep -c 'test: evicted' "$tmp/log")
	kill -USR2 "$pid"
	for _ in $(seq 50); do
		(($(grep -c 'test: evicted' "$tmp/log") > c)) && break
		sleep 0.1
	done
	tail -n 1 "$tmp/log" | grep -q 'evicted, 0 nodes' ||
		fail "$1: eviction: $(tail -n 1 "$tmp/log")"
}

# same WHAT INO NAME...: every name reports inode number INO
same() {
	local what=$1 ino=$2 got
	shift 2
	got=$(stat -c %i "$@" | sort -u | tr '\n' ' ')
	[[ $got == "$ino " ]] || fail "$what: inode numbers $got (want $ino)"
}

# dino WHAT DIR INO NAME...: the listing's d_ino of the names is INO
dino() {
	local got
	got=$(python3 -c 'import os, sys
print(" ".join(sorted({str(e.inode()) for e in os.scandir(sys.argv[1])
		       if e.name in sys.argv[2:]})))' "$2" "${@:4}")
	[[ $got == "$3" ]] || fail "$1: d_ino $got (want $3)"
}

for e in exp204 exp205; do
	copy i "$e"
	ino=
	start "$itmp/i.raw" "$RW" && {
		mkdir "$m/I" "$m/I/s" && printf 'one' >"$m/I/a" &&
			ln "$m/I/a" "$m/I/b" && ln "$m/I/a" "$m/I/s/c" &&
			ln "$m/I/a" "$m/ia" || fail "ino $e: links"
		ino=$(stat -c %i "$m/I/a")
		dir=$(stat -c %i "$m/I")
		same "ino $e: links" "$ino" "$m/I/a" "$m/I/b" "$m/I/s/c" "$m/ia"
		evict "ino $e"
		same "ino $e: after a FORGET" "$ino" "$m/ia" "$m/I/s/c" \
			"$m/I/b" "$m/I/a"
		same "ino $e: folder" "$dir" "$m/I" "$m/I/." "$m/I/s/.."
		dino "ino $e" "$m/I" "$ino" a b
		# a name made after the FORGET, one deleted, a FORGET between
		ln "$m/I/b" "$m/I/s/e" && rm "$m/I/a" || fail "ino $e: relink"
		evict "ino $e: relink"
		same "ino $e: relinked" "$ino" "$m/I/s/e" "$m/I/b" "$m/ia"
		stop
	}
	[[ -n $ino ]] || continue
	# the read-only mount and a second read-write one: the same numbers
	for o in ro "$RW"; do
		start "$itmp/i.raw" "$o" && {
			same "ino $e $o: remount" "$ino" "$m/I/b" "$m/I/s/c" \
				"$m/I/s/e" "$m/ia"
			evict "ino $e $o"
			same "ino $e $o: remount, FORGET" "$ino" "$m/ia" \
				"$m/I/s/e" "$m/I/s/c" "$m/I/b"
			same "ino $e $o: folder" "$dir" "$m/I"
			stop
		}
	done
	strict "$itmp/i.raw" "ino $e"
	rm -f "$itmp/i.raw"
done

# 3.4: a moved file's identity is its original file ID (F-REC-023), a new
# key; its number stays for the mount, moves back home (F-WR-123) too
if [[ -f $W/exp203_step01.raw ]]; then
	copy i exp203
	start "$itmp/i.raw" "$RW" && {
		mkdir "$m/P" "$m/Q" && printf 'mv' >"$m/P/f" &&
			printf 'st' >"$m/P/g" || fail "ino 3.4: create"
		ino=$(stat -c %i "$m/P/f")
		other=$(stat -c %i "$m/P/g")
		mv "$m/P/f" "$m/Q/f" || fail "ino 3.4: move"
		evict "ino 3.4"
		same "ino 3.4: moved" "$ino" "$m/Q/f"
		mv "$m/Q/f" "$m/P/f" || fail "ino 3.4: move back home"
		evict "ino 3.4: back"
		same "ino 3.4: moved back" "$ino" "$m/P/f"
		mv "$m/P/f" "$m/Q/f2" && evict "ino 3.4: again"
		same "ino 3.4: moved again" "$ino" "$m/Q/f2"
		same "ino 3.4: the other file" "$other" "$m/P/g"
		stop
	}
	# the next mount numbers the moved file anew; it keeps that number
	start "$itmp/i.raw" "$RW" && {
		ino=$(stat -c %i "$m/Q/f2")
		[[ $ino != "$(stat -c %i "$m/P/g")" ]] ||
			fail "ino 3.4: remount: moved file shares a number"
		mv "$m/Q/f2" "$m/P/f" && evict "ino 3.4: remount"
		same "ino 3.4: remount, moved back" "$ino" "$m/P/f"
		stop
	}
	strict "$itmp/i.raw" "ino 3.4"
	rm -f "$itmp/i.raw"
fi

# ---- spec 090 on a writable mount: FS_IOC_GETFLAGS on any handle ----
# A read-write handle has no stream until its first read, and a commit
# closes every handle's stream: lsattr on such a handle crashed refs-fuse
# (beta3 gate, the fuse soak). Each state once, then the mount still
# answers, the label ioctl too.
copy j exp205
start "$itmp/j.raw" "$RW,commit=60" && {
	python3 -I - "$m" <<'PY' || fail "GETFLAGS on rw handles"
import fcntl, os, struct, sys
GETFLAGS, GETFSLABEL = 0x80086601, 0x81009431
m = sys.argv[1]
def flags(fd, what):
    try:
        struct.unpack("=I", fcntl.ioctl(fd, GETFLAGS, bytes(4)))
    except OSError as e:
        sys.exit("%s: %s" % (what, e))
os.makedirs(m + "/G", exist_ok=True)
fd = os.open(m + "/G/new", os.O_RDWR | os.O_CREAT, 0o644)
flags(fd, "a new file, no read")
os.write(fd, b"invented test data\n" * 300)
flags(fd, "after a write")
os.fsync(fd)
flags(fd, "after a commit")
os.pread(fd, 16, 0)
flags(fd, "after a read")
os.fsync(fd)
flags(fd, "after a read and a commit")
os.close(fd)
fd = os.open(m + "/G/new", os.O_RDONLY)
flags(fd, "read-only open, no read")
os.close(fd)
fd = os.open(m, os.O_RDONLY)
fcntl.ioctl(fd, GETFSLABEL, bytes(256))
os.close(fd)
PY
	mountpoint -q "$m" || fail "GETFLAGS: refs-fuse is gone"
	[[ $(stat -c %s "$m/G/new") == 5700 ]] || fail "GETFLAGS: size"
	stop
}
strict "$itmp/j.raw" "GETFLAGS on rw handles"
rm -f "$itmp/j.raw"

if ((fails)); then
	echo "refs-fuse-rw-test: $fails failed"
	exit 1
fi
echo "refs-fuse-rw-test: all passed"
