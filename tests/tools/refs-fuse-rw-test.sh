#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-fuse-rw-test.sh: refs-fuse read-write (spec 037) on copies of the
# lab's Windows-made step images (029 w20steps): start refusals, the
# writer state (lazy transaction, commit= timer, data bound, poisoning),
# namespace, data, modes and times, streams, pending deletes, fsync, a
# full volume, a changeless session, a kill (the next read-write mount
# replays the empty window, spec 041), names that differ only in case (on
# new 3.1, 3.4, 3.7 and 3.14 volumes), and with the test switch 1.1 and 1.2
# (tests/kernel/v1x-rw.h). After each session the strict checker and the
# readers. Every mount is unmounted in a trap.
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

fsync_dir() {
	python3 -I -c 'import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
os.fsync(fd)' "$1"
}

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
	# a rename over a file: refused while it is open, never after its close,
	# although FUSE sends RELEASE after close(2) returned (a race: without
	# the wait in op_rename() about 1 in 1,000 fails)
	python3 -I - "$w" <<'PY' || fail "rename over a file just closed"
import errno, os, sys
new, old = sys.argv[1] + "/rc-new", sys.argv[1] + "/rc-old"
def make(p):
    os.close(os.open(p, os.O_CREAT | os.O_WRONLY, 0o644))
make(new)
make(old)
fd = os.open(old, os.O_RDONLY)
try:
    os.rename(new, old)
    raise SystemExit("rename over an open file succeeded")
except OSError as e:
    assert e.errno == errno.EBUSY, e
os.close(fd)
for i in range(5000):
    make(new)
    os.close(os.open(old, os.O_RDONLY))
    os.rename(new, old)
os.unlink(old)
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

# ---- a full volume whose commit for more room fails: EIO, not ENOSPC ----
copy p exp205
REFS_FUSE_FAIL_AFTER=1 start "$itmp/p.raw" "$RW,commit=60" && {
	printf 'kept' >"$m/A/k1"
	fsync_dir "$m/A" || fail "room: first fsync"
	mkdir "$m/A/k2" || fail "room: a change before it"
	truncate -s 1T "$m/A/k1" 2>"$tmp/err" && fail "room: 1 TiB fits"
	grep -q 'Input/output error' "$tmp/err" ||
		fail "room: a failed commit is not EIO: $(cat "$tmp/err")"
	mkdir "$m/A/k3" 2>"$tmp/err" && fail "room: a later change succeeded"
	grep -q 'Read-only file system' "$tmp/err" ||
		fail "room: a later change not EROFS: $(cat "$tmp/err")"
	stop
}
"$B/refs-cat" "$itmp/p.raw" /A/k1 2>/dev/null | grep -qx kept ||
	fail "room: committed file"
rm -f "$itmp/p.raw"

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
# a file gets clusters up to its end, also where nothing is written: a write
# or a truncate far past the end that does not fit is refused, and the mount
# goes on (it ended there with EIO, and the open transaction was lost)
for v in 3.4 3.14; do
	"$B/mkfs.refs" -q -V "$v" -c 65536 --size 2G "$itmp/f.raw" >"$tmp/out" 2>&1 ||
		{ fail "far $v: mkfs: $(cat "$tmp/out")"; continue; }
	start "$itmp/f.raw" "$RW,commit=60" && {
		dd if=/dev/zero of="$m/fill" bs=1M 2>/dev/null
		truncate -s -$((400 * 65536)) "$m/fill" && sync "$m/fill" ||
			fail "far $v: 400 clusters free"
		python3 -I - "$m/f" >"$tmp/out" 2>&1 <<'PY' || fail "far $v: $(cat "$tmp/out")"
import errno, os, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR)
os.write(fd, b"kept")
far = 1000 << 16
for what, f in (("truncate", lambda: os.ftruncate(fd, far)),
                ("fallocate", lambda: os.posix_fallocate(fd, 0, far)),
                ("write", lambda: os.pwrite(fd, b"x", far))):
    try:
        f()
        raise SystemExit(what + ": succeeded")
    except OSError as e:
        assert e.errno == errno.ENOSPC, (what, e)
assert os.fstat(fd).st_size == 4
os.pwrite(fd, b"end", 200 << 16)		# this one fits
os.fsync(fd)
PY
		stop
	}
	strict "$itmp/f.raw" "far $v"
	{ [[ $("$B/refs-cat" "$itmp/f.raw" /f | head -c 4) == kept ]] &&
	  [[ $("$B/refs-cat" "$itmp/f.raw" /f | tail -c 3) == end ]]; } ||
		fail "far $v: content"
	rm -f "$itmp/f.raw"
done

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

# ---- a folder moves under a new name in one step (spec 060) ----
# The tree below it, a file open in it, a second move before any commit, and a
# folder as target, which stays refused. With the journal on (exp233, exp234):
# one pair of rename records with both parents.
for e in exp203 exp204 exp205 exp233 exp234; do
	[[ -f $W/${e}_step01.raw ]] || continue
	copy q "$e"
	start "$itmp/q.raw" "$RW" && {
		mkdir -p "$m/P/dir/s1/s2" "$m/Q/have" && printf 'deep' >"$m/P/dir/s1/s2/f" &&
			printf 'open' >"$m/P/dir/o" || fail "folder move $e: make"
		exec 3<>"$m/P/dir/o"
		python3 -I - "$m" <<'PY' || fail "folder move $e"
import errno, os, sys
m = sys.argv[1]
def no(want, a, b):
    try:
        os.rename(m + a, m + b)
    except OSError as e:
        assert e.errno == want, (a, b, e)
    else:
        raise SystemExit("%s to %s worked" % (a, b))
no(errno.EINVAL, "/P/dir", "/P/dir/s1/x")
no(errno.EOPNOTSUPP, "/P/dir", "/Q/have")
no(errno.EOPNOTSUPP, "/P/dir", "/Q/HAVE")
no(errno.EINVAL, "/P/dir", "/Q/dot.")
ino = os.stat(m + "/P/dir").st_ino
os.rename(m + "/P/dir", m + "/Q/other")
assert os.stat(m + "/Q/other").st_ino == ino
assert not os.path.exists(m + "/P/dir") and os.listdir(m + "/P") == []
assert sorted(os.listdir(m + "/Q")) == ["have", "other"]
assert open(m + "/Q/other/s1/s2/f").read() == "deep"
# a child goes up and its old parent below it, before a commit
os.rename(m + "/Q/other/s1", m + "/P/up")
os.rename(m + "/Q/other", m + "/P/up/s2/low")
PY
		printf 'X' >&3 || fail "folder move $e: write through the open file"
		exec 3<&-
		[[ $(cat "$m/P/up/s2/low/o") == Xpen && $(cat "$m/P/up/s2/f") == deep ]] ||
			fail "folder move $e: content"
		stop
	}
	strict "$itmp/q.raw" "folder move $e"
	[[ $("$B/refs-cat" "$itmp/q.raw" /P/up/s2/low/o 2>/dev/null) == Xpen &&
	   $("$B/refs-cat" "$itmp/q.raw" /P/up/s2/f 2>/dev/null) == deep ]] ||
		fail "folder move $e: content after the unmount"
	if [[ $e == exp23[34] ]]; then
		"$B/refs-usn" "$itmp/q.raw" 2>/dev/null |
			awk '$3 ~ /rename/ { print $3, $4 }' | tail -9 >"$tmp/usn"
		# the paths as refs-usn finds them now: the folders moved on
		printf '%s\n' "rename_old_name dir" "rename_new_name other" \
			"rename_new_name|close other" "rename_old_name s1" \
			"rename_new_name up" "rename_new_name|close up" \
			"rename_old_name other" "rename_new_name low" \
			"rename_new_name|close low" >"$tmp/usn.want"
		sed 's, .*/, ,' "$tmp/usn" | cmp -s - "$tmp/usn.want" ||
			fail "folder move $e: journal: $(diff "$tmp/usn.want" "$tmp/usn" | head -5)"
	fi
	rm -f "$itmp/q.raw"
done

# ---- a file renamed over a name in another case, and files with EAs ----
# (spec 060 B and C) The folder shows the name as given, in the same folder,
# from another one and over a name whose file keeps another; two names of one
# file, and one name in another case, are left alone by the kernel. On 3.14
# (exp205, exp234) a file with EAs gets a second name and moves.
for e in exp203 exp204 exp205 exp233 exp234; do
	[[ -f $W/${e}_step01.raw ]] || continue
	copy q "$e"
	links=1 eas=
	[[ $e == exp203 ]] && links=
	[[ $e == exp205 || $e == exp234 ]] && eas=1
	start "$itmp/q.raw" "$RW" && {
		python3 -I - "$m" "$links" "$eas" <<'PY' || fail "other case $e"
import os, sys
m, links, eas = sys.argv[1] + "/", sys.argv[2], sys.argv[3]
def put(p, text):
    with open(m + p, "w") as f:
        f.write(text)
def get(p):
    with open(m + p) as f:
        return f.read()
os.mkdir(m + "C")
os.mkdir(m + "D")
for p in ("C/file", "C/two", "C/keep"):
    put(p, "old")
put("C/a", "a")
put("D/b", "b")
with open(m + "C/a") as held:
    os.rename(m + "C/a", m + "C/FILE")
    assert held.read() == "a"
os.rename(m + "D/b", m + "C/Two")
assert sorted(os.listdir(m + "C")) == ["FILE", "Two", "keep"]
assert (get("C/file"), get("C/FILE"), get("C/TWO")) == ("a", "a", "b")
put("C/file", "more")
assert get("C/FILE") == "more"
os.rename(m + "C/keep", m + "C/KEEP")
assert "keep" in os.listdir(m + "C")
if links:
    put("C/t", "t")
    os.link(m + "C/t", m + "D/t2")
    put("D/s", "s")
    os.rename(m + "D/s", m + "C/T")
    assert get("C/t") == "s" and get("D/t2") == "t"
    assert os.stat(m + "D/t2").st_nlink == 1
    os.link(m + "C/T", m + "C/u")
    for new in ("C/u", "C/U"):
        os.rename(m + "C/T", m + new)
        assert os.stat(m + "C/u").st_nlink == 2
    names = os.listdir(m + "C")
    assert "T" in names and "u" in names and "U" not in names, names
if eas:
    ea = "system.refs_ea."
    put("C/e", "ea")
    os.setxattr(m + "C/e", ea + "ONE", b"12345")
    os.setxattr(m + "C/e", ea + "TWO", b"xy")
    os.link(m + "C/e", m + "D/e2")
    put("C/g", "g")
    os.setxattr(m + "C/g", ea + "G", b"moved")
    put("D/g2", "gone")
    os.rename(m + "C/g", m + "D/G2")
    os.setxattr(m + "D/e2", ea + "THREE", b"3")
    os.removexattr(m + "C/e", ea + "ONE")
    for p in ("C/e", "D/e2"):
        assert os.getxattr(m + p, ea + "TWO") == b"xy"
        assert os.getxattr(m + p, ea + "THREE") == b"3"
    assert os.getxattr(m + "D/g2", ea + "G") == b"moved"
    # the first and the last EA of a file with two names
    for p in ("D/t2",):
        os.link(m + p, m + "C/t3")
        os.setxattr(m + "C/t3", ea + "F", b"first")
        assert os.getxattr(m + p, ea + "F") == b"first"
        os.removexattr(m + p, ea + "F")
PY
		stop
	}
	strict "$itmp/q.raw" "other case $e"
	"$B/refs-ls" -R "$itmp/q.raw" >"$tmp/ls" 2>/dev/null
	grep -q 'FILE' "$tmp/ls" && grep -q 'Two' "$tmp/ls" ||
		fail "other case $e: names on the disk"
	[[ $("$B/refs-cat" "$itmp/q.raw" /C/file 2>/dev/null) == more ]] ||
		fail "other case $e: content after the unmount"
	if [[ $e == exp23[34] ]]; then
		"$B/refs-usn" "$itmp/q.raw" >"$tmp/usn" 2>/dev/null
		grep 'file_delete' "$tmp/usn" | grep -q 'two' &&
			grep 'rename_new_name' "$tmp/usn" | grep -q 'Two' ||
			fail "other case $e: journal names"
	fi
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

# ---- names that differ only in case (F-NS-028), on every version ----
# As the kernel's case_checks() (tests/kernel/init.c): the splits of the
# first 300 names leave page separators that equal a name of the second 300
# but for the case (F-BTREE-061). A new name that exists in another case is
# refused with EEXIST, in the open transaction and after a new mount; then
# renames and deletes by another case.
cat >"$tmp/case.py" <<'PY'
import ctypes, errno, os, sys
m, step, links = sys.argv[1], sys.argv[2], sys.argv[3] == "links"
N, D = 300, m + "/d/"
libc = ctypes.CDLL(None, use_errno=True)
bad = {}

def create(p):
    os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644))

def noreplace(p):
    if libc.renameat2(-100, (m + "/src").encode(), -100, p.encode(), 1):
        raise OSError(ctypes.get_errno(), "renameat2")
    os.rename(p, m + "/src")    # the source back, for the next name

def want(what, err, fn, *a):
    try:
        fn(*a)
        got = 0
    except OSError as e:
        got = e.errno
    if got != err:
        bad.setdefault(what, []).append((a[0], errno.errorcode.get(got, got)))

if step == "make":
    create(m + "/src")
    os.mkdir(m + "/d")
    for c in "Bc":
        for i in range(N):
            want("create", 0, create, D + "n%03u%s" % (i, c))
if step in ("make", "again"):
    for i in range(N):
        for f in ("N%03uB", "N%03uc", "N%03ub", "N%03uC", "n%03ub", "n%03uC"):
            want("found in another case", 0, os.stat, D + f % i)
    ops = [("create", create), ("mkdir", os.mkdir), ("rename", noreplace)]
    if links:
        ops.append(("link", lambda p: os.link(m + "/src", p)))
    for k, (what, fn) in enumerate(ops):
        for i in range(N):
            want(what + " refused", errno.EEXIST, fn, D + "%s%03u%s" %
                 ("n" if k & 1 else "N", i, "C" if (i ^ k) & 1 else "b"))
if step == "change":
    for i in range(N):
        old = D + "N%03u%s" % (i, "b" if i % 3 == 2 else "C")
        if i % 3 == 1:
            want("delete", 0, os.unlink, old)
        else:
            want("rename", 0, os.rename, old,
                 D + "%s%03u" % ("y" if i % 3 else "x", i))
        want("old name gone", errno.ENOENT, os.stat,
             D + "n%03u%s" % (i, "B" if i % 3 == 2 else "c"))
    for i in range(1, N, 3):
        want("made again in another case", 0, create, D + "N%03uC" % i)
names = sorted(os.listdir(D))
if step == "change":
    exp = ["n%03u%s" % (i, "c" if i % 3 == 2 else "B") for i in range(N)]
    exp += [("x%03u", "N%03uC", "y%03u")[i % 3] % i for i in range(N)]
else:
    exp = ["n%03u%s" % (i, c) for i in range(N) for c in "Bc"]
if names != sorted(exp):
    bad["listing"] = sorted(set(names) ^ set(exp))
for what, l in bad.items():
    print("%s: %s: %d wrong, first %s" % (step, what, len(l), l[0]))
sys.exit(bool(bad))
PY
# small data on a nearly full volume, as the init does on the driver
if command -v cc >/dev/null; then
	cc -O2 -Wall -D_GNU_SOURCE -DSMALL_RW_MAIN -x c -o "$tmp/small-rw" \
		"$(dirname "$0")/../kernel/small-rw.h" || fail "small-rw does not build"
	"$B/mkfs.refs" -q -V 3.14 -c 65536 --size 2G "$itmp/s.raw" >"$tmp/out" 2>&1 ||
		fail "small data: mkfs: $(cat "$tmp/out")"
	start "$itmp/s.raw" "$RW,commit=60" && {
		"$tmp/small-rw" "$m" >"$tmp/out" 2>&1 ||
			fail "small data: $(cat "$tmp/out")"
		stop
	}
	strict "$itmp/s.raw" "small data"
	rm -f "$itmp/s.raw"
fi
# the names cached in several spellings, as the init does on the driver
if ! command -v cc >/dev/null; then
	echo "refs-fuse-rw-test: names cached in several spellings: skipped (no cc)"
	ln -s "$(command -v true)" "$tmp/case-cached"
	ln -s "$(command -v true)" "$tmp/dead-names"
else
	cc -O2 -Wall -DCASE_CACHED_MAIN -x c -o "$tmp/case-cached" \
		"$(dirname "$0")/../kernel/case-cached.h" ||
		fail "case-cached does not build"
	# what is gone and still held, its name given to another one
	cc -O2 -Wall -DDEAD_NAMES_MAIN -x c -o "$tmp/dead-names" \
		"$(dirname "$0")/../kernel/dead-names.h" ||
		fail "dead-names does not build"
fi
for v in 3.1 3.4 3.7 3.14; do
	# 3.1 is only made at some sizes, this is one
	"$B/mkfs.refs" -q -V "$v" -c 4096 --size 2080374784 "$itmp/n.raw" \
		>"$tmp/out" 2>&1 || { fail "case $v: mkfs: $(cat "$tmp/out")"; continue; }
	links=links	# 3.1 and 3.4 have none
	[[ $v == 3.1 || $v == 3.4 ]] && links=none
	# commit=60: the first checks run in the open transaction
	start "$itmp/n.raw" "$RW,commit=60" && {
		python3 -I "$tmp/case.py" "$m" make $links >"$tmp/out" 2>&1 ||
			fail "case $v: $(cat "$tmp/out")"
		stop
	}
	start "$itmp/n.raw" "$RW,commit=60" && {
		python3 -I "$tmp/case.py" "$m" again $links >"$tmp/out" 2>&1 ||
			fail "case $v, new mount: $(cat "$tmp/out")"
		python3 -I "$tmp/case.py" "$m" change $links >"$tmp/out" 2>&1 ||
			fail "case $v: $(cat "$tmp/out")"
		"$tmp/case-cached" "$m" $links >"$tmp/out" 2>&1 ||
			fail "case $v, cached names: $(cat "$tmp/out")"
		"$tmp/dead-names" "$m" none >"$tmp/out" 2>&1 ||
			fail "$v, held after the end: $(cat "$tmp/out")"
		stop
	}
	strict "$itmp/n.raw" "case $v"
	rm -f "$itmp/n.raw"
done

# ---- 1.1 and 1.2 (spec 057): a volume with no cluster left for data takes
# what needs none (FR-023) ----
for v in 1.1 1.2; do
	src=$(ls "${REFS_V1X_DIR:-$HOME/Projects/linux-refs-images/cache}/refs-$v"/base_*.vhd 2>/dev/null | head -1)
	[[ -n $src ]] || { echo "refs-fuse-rw-test: $v skipped (no image)"; continue; }
	# a fixed VHD without its footer is a raw disk
	cp --sparse=always "$src" "$itmp/o.raw" && chmod u+w "$itmp/o.raw" &&
		truncate -s -512 "$itmp/o.raw"
	start "$itmp/o.raw" "$RW,commit=60" && {
		head -c 100000 /dev/zero >"$m/full.bin" || fail "$v full: first file"
		k=0
		while avail=$(df --output=avail -B65536 "$m" | tail -1)
		      ((avail > 0 && k < 200)); do
			: >"$m/fill$k" || fail "$v full: fill$k"
			# free clusters in many places take several files
			for ((n = avail; n; n /= 2)); do
				truncate -s $((n * 65536)) "$m/fill$k" 2>/dev/null && break
			done
			k=$((k + 1))
			sync -f "$m"
		done
		((avail == 0)) || fail "$v full: $avail clusters left"
		printf 'over' | dd of="$m/full.bin" bs=1 seek=70000 conv=notrunc status=none ||
			fail "$v full: overwrite"
		printf 'tail' >>"$m/full.bin" || fail "$v full: append in the last cluster"
		touch -d @1000000000 "$m/full.bin" || fail "$v full: times"
		: >"$m/new name" || fail "$v full: new name"
		truncate -s 200000 "$m/full.bin" 2>"$tmp/out" && fail "$v full: grown"
		grep -q 'No space left' "$tmp/out" || fail "$v full: $(cat "$tmp/out")"
		# folders and moves take none either
		{ mkdir "$m/from" "$m/to" && : >"$m/from/a" && : >"$m/from/b"; } ||
			fail "$v full: mkdir"
		ino=$(stat -c %i "$m/from/a")
		mv "$m/from/a" "$m/to/c" || fail "$v full: move"
		mv "$m/full.bin" "$m/to/full" || fail "$v full: move with data"
		[[ $(stat -c %i "$m/to/c") == "$ino" ]] || fail "$v full: a move changed the number"
		rmdir "$m/from" 2>"$tmp/out" && fail "$v full: rmdir of a folder with a file"
		grep -q 'not empty' "$tmp/out" || fail "$v full: $(cat "$tmp/out")"
		mv "$m/from/b" "$m/to/" || fail "$v full: second move"
		# from is still in the ID of two files
		rmdir "$m/from" || fail "$v full: rmdir"
		sync -f "$m"
		[[ ! -e "$m/from" ]] || fail "$v full: from is still there"
		: >"$m/to/late" || fail "$v full: a name after the moves"
		mv -f "$m/to/late" "$m/to/b" || fail "$v full: replace"
		rm "$m/to/c" || fail "$v full: delete"
		mkdir "$m/to/up" && mv "$m/to/up" "$m/" || fail "$v full: move a folder"
		mv "$m/up" "$m/renamed" || fail "$v full: rename a folder"
		mv "$m/to/full" "$m/full.bin" || fail "$v full: move back"
		mv "$m/to" "$m/to/x" 2>/dev/null && fail "$v full: a folder into itself"
		truncate -s 70004 "$m/full.bin" || fail "$v full: truncate"
		stop
	}
	"$B/refs-info" --check --strict "$itmp/o.raw" >"$tmp/out" 2>&1 ||
		fail "$v full: strict: $(tail -3 "$tmp/out")"
	[[ $("$B/refs-cat" "$itmp/o.raw" /full.bin 2>/dev/null | tail -c 6 | tr '\0' .) == ..over ]] ||
		fail "$v full: read back"
	"$B/refs-ls" -R "$itmp/o.raw" 2>/dev/null | grep -v fill | sort >"$tmp/out"
	for k in renamed to/b full.bin; do
		grep -q "$k\$" "$tmp/out" || fail "$v full: $k is not on the volume"
	done
	grep -qE '(from|to/c|to/late|up)$' "$tmp/out" && fail "$v full: a removed name is there"
	rm -f "$itmp/o.raw"
done

# ---- 1.1 and 1.2: holes and, on 1.2, named streams (spec 057 T074, T076) ----
for v in 1.1 1.2; do
	src=$(ls "${REFS_V1X_DIR:-$HOME/Projects/linux-refs-images/cache}/refs-$v"/base_*.vhd 2>/dev/null | head -1)
	[[ -n $src ]] || continue	# said above
	img=$itmp/o.raw
	cp --sparse=always "$src" "$img" && chmod u+w "$img" &&
		truncate -s -512 "$img"
	seq 100000 | head -c 400000 >"$tmp/want"
	start "$img" "$RW" && {
		cat "$tmp/want" >"$m/holes.bin" || fail "$v holes: create"
		sync -f "$m"
		python3 -I - "$m/holes.bin" "$tmp/want" "$v" >"$tmp/out" 2>&1 <<-'PY' || fail "$v holes: $(cat "$tmp/out")"
			import ctypes, errno, os, sys
			libc = ctypes.CDLL(None, use_errno=True)
			libc.fallocate.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64)
			for p in sys.argv[1:3]:
			    fd = os.open(p, os.O_RDWR)
			    # keep the size and punch: 60,000 to 330,000, then data in it
			    if p == sys.argv[1]:
			        used = os.fstat(fd).st_blocks
			        if libc.fallocate(fd, 3, 60000, 270000):
			            sys.exit("punch: " + os.strerror(ctypes.get_errno()))
			        os.fsync(fd)
			        if os.fstat(fd).st_blocks >= used:
			            sys.exit("a hole gave nothing back")
			    else:
			        os.pwrite(fd, bytes(270000), 60000)
			    os.pwrite(fd, b"in the hole", 200000)
			    os.close(fd)
			p, name = sys.argv[1], "user.Str\u00e9am"
			data = bytes(i * 7 % 251 for i in range(60000))
			try:
			    os.setxattr(p, "user.first", b"one")
			    if sys.argv[3] == "1.1":
			        sys.exit("1.1 took a named stream")
			except OSError as e:
			    if sys.argv[3] != "1.1" or e.errno != errno.EOPNOTSUPP:
			        raise
			    sys.exit(0)
			os.setxattr(p, name, data)
			os.setxattr(p, "user.gone", data[:9000])
			os.removexattr(p, "user.gone")
			if sorted(x for x in os.listxattr(p) if x.startswith("user.")) != [name, "user.first"]:
			    sys.exit("names %s" % os.listxattr(p))
			if os.getxattr(p, name) != data:
			    sys.exit("another content")
		PY
		cmp "$m/holes.bin" "$tmp/want" || fail "$v holes: content"
		stop
	}
	strict "$img" "$v holes"
	"$B/refs-cat" "$img" /holes.bin 2>/dev/null | cmp - "$tmp/want" ||
		fail "$v holes: read back"
	if [[ $v == 1.2 ]]; then
		[[ $("$B/refs-cat" --stream first "$img" /holes.bin 2>/dev/null) == one ]] ||
			fail "$v streams: read back"
	fi
	rm -f "$img"
done

# ---- 1.1 and 1.2: the steps the init runs on the driver too (T083) ----
here=$(cd "$(dirname "$0")/../kernel" && pwd)
v1x=$tmp/v1x-rw
if ! command -v gcc >/dev/null || ! gcc -O2 -Wall -D_GNU_SOURCE \
	-DV1X_RW_MAIN -x c -o "$v1x" "$here/v1x-rw.h"; then
	fail "v1x-rw.h does not build"
	v1x=
fi
# free clusters the strict checker counts, less what Windows holds back
v1x_free() {
	"$B/refs-info" --check --strict "$1" 2>/dev/null |
		awk -v held="$2" '/Allocator rows:/ { print $(NF - 2) - held }'
}
for v in 1.1 1.2; do
	src=$(ls "${REFS_V1X_DIR:-$HOME/Projects/linux-refs-images/cache}/refs-$v"/base_*.vhd 2>/dev/null | head -1)
	[[ -n $src && -n $v1x ]] || continue	# said above
	held=2140
	[[ $v == 1.2 ]] && held=6640
	cp --sparse=always "$src" "$itmp/base.raw" && chmod u+w "$itmp/base.raw" &&
		truncate -s -512 "$itmp/base.raw"
	img=$itmp/o.raw
	cp --sparse=always "$itmp/base.raw" "$img"
	# read-only: not a byte written
	start "$img" "ro" && {
		find "$m" -type f -name '*[13579]*' -exec cat {} + >/dev/null 2>&1
		touch "$m/new" 2>/dev/null && fail "$v read-only: written"
		stop
	}
	cmp "$img" "$itmp/base.raw" || fail "$v read-only: the image changed"
	start "$img" "ro" && { ls -lR "$m" >/dev/null 2>&1; stop; }
	start "$img" "$RW" && {
		ls -lR "$m" >/dev/null 2>&1
		avail=$(df --output=avail -B65536 "$m" | tail -1)
		((avail == $(v1x_free "$itmp/base.raw" $held))) ||
			fail "$v statfs: $avail clusters"
		stop
	}
	cmp "$img" "$itmp/base.raw" || fail "$v without a change: the image changed"
	start "$img" "$RW,commit=60" && {
		"$v1x" steps "$m" driver >"$tmp/out" 2>&1 ||
			fail "$v steps: $(cat "$tmp/out")"
		"$tmp/case-cached" "$m" none >"$tmp/out" 2>&1 ||
			fail "$v cached names: $(cat "$tmp/out")"
		"$tmp/dead-names" "$m" over >"$tmp/out" 2>&1 ||
			fail "$v, held after the end: $(cat "$tmp/out")"
		stop
	}
	strict "$img" "$v steps"
	"$here/v1x-check.sh" "$B" "$img" "$tmp" >"$tmp/out" 2>&1 ||
		fail "$v steps: $(cat "$tmp/out")"
	# each commit opens the volume again: that is no unclean volume
	grep -q 'not shut down cleanly' "$tmp/log" && fail "$v: called unclean while written"
	cp --sparse=always "$itmp/base.raw" "$img"
	start "$img" "$RW,commit=60" && {
		"$v1x" full "$m" driver >"$tmp/out" 2>&1 ||
			fail "$v full: $(cat "$tmp/out")"
		stop
	}
	strict "$img" "$v full"
	# commit=: on the volume without a sync; a write error stops the writing
	cp --sparse=always "$itmp/base.raw" "$img"
	start "$img" "$RW,commit=1" && {
		printf 'timer' >"$m/timer"
		sleep 2.5
		cp --sparse=always "$img" "$itmp/o2.raw"
		"$B/refs-cat" "$itmp/o2.raw" /timer 2>/dev/null | grep -qx timer ||
			fail "$v commit=1: not on disk after 2.5 s"
		stop
	}
	strict "$img" "$v commit=1"
	REFS_FUSE_FAIL_AFTER=1 start "$img" "$RW,commit=60" && {
		printf 'kept' >"$m/k1"
		fsync_dir "$m" || fail "$v write error: first fsync"
		# the first new cluster of a session already meets the error
		printf 'lost' 2>/dev/null >"$m/k2"
		fsync_dir "$m" 2>/dev/null && fail "$v write error: fsync succeeded"
		mkdir "$m/k3" 2>"$tmp/err" && fail "$v write error: a later change"
		grep -q 'Read-only file system' "$tmp/err" ||
			fail "$v write error: not EROFS: $(cat "$tmp/err")"
		[[ $(cat "$m/timer") == timer ]] || fail "$v write error: reading stopped"
		stop
		[[ $(grep -c 'writing stopped' "$tmp/log") == 1 ]] ||
			fail "$v write error: log line"
	}
	"$B/refs-cat" "$img" /k1 2>/dev/null | grep -qx kept ||
		fail "$v write error: the committed file"
	"$B/refs-ls" "$img" / 2>/dev/null | grep -q 'k[23]$' &&
		fail "$v write error: a lost name is there"
	# not shut down cleanly (T097): killed, without the mark, one slot torn
	cp --sparse=always "$itmp/base.raw" "$img"
	start "$img" "$RW,commit=60" && {
		mkdir "$m/k" && printf 'durable' >"$m/k/kd" &&
			head -c 200000 /dev/zero | tr '\0' d >"$m/k/big"
		fsync_dir "$m/k" || fail "$v kill: fsync"
		printf 'gone' >"$m/k/kg"
		kill -KILL "$pid"
		wait "$pid" 2>/dev/null
		pid=
		fusermount3 -u "$m" 2>/dev/null || fusermount3 -uz "$m"
	}
	for how in killed mark torn; do
		w="$v $how"
		[[ $how == killed ]] || "$here/../crash/unclean1x.py" "$how" "$img" ||
			fail "$w: unclean1x.py"
		"$B/refs-info" "$img" 2>/dev/null | grep -q 'Shut down cleanly: *no' ||
			[[ $how == torn ]] || fail "$w: called clean"
		cp --sparse=always "$img" "$itmp/o2.raw"
		start "$img" ro && {
			[[ $(cat "$m/k/kd") == durable ]] || fail "$w: ro read"
			stop
		}
		cmp "$img" "$itmp/o2.raw" || fail "$w: a read-only mount wrote"
		# with nothing changed the unmount makes it clean
		start "$itmp/o2.raw" "$RW" && stop
		strict "$itmp/o2.raw" "$w, nothing changed"
		start "$img" "$RW,commit=60" && {
			[[ $(cat "$m/k/kd") == durable ]] || fail "$w: read"
			[[ -e $m/k/kg ]] && fail "$w: the lost file"
			rm "$m/k/big" && mkdir "$m/k/$how" &&
				head -c 300000 /dev/zero | tr '\0' e >"$m/k/big" ||
				fail "$w: writing"
			stop
		}
		strict "$img" "$w"
		[[ $("$B/refs-cat" "$img" /k/big 2>/dev/null | tr -d e | wc -c) == 0 &&
			$("$B/refs-cat" "$img" /k/big 2>/dev/null | wc -c) == 300000 ]] ||
			fail "$w: read back"
	done
	# a damaged page the last checkpoint needs: refused, with the reason
	"$here/../crash/unclean1x.py" page "$img" || fail "$v, a damaged page: unclean1x.py"
	start "$img" ro && stop
	cp --sparse=always "$img" "$itmp/o2.raw"
	if "$F" -o "$RW" "$img" "$m" >"$tmp/log" 2>&1; then
		fail "$v, a damaged page: mounted"
		stop
	fi
	grep -q 'whose last checkpoint is not whole' "$tmp/log" ||
		fail "$v, a damaged page: $(cat "$tmp/log")"
	cmp "$img" "$itmp/o2.raw" || fail "$v, a damaged page: written"
	rm -f "$img" "$itmp/o2.raw" "$itmp/base.raw"
done

if ((fails)); then
	echo "refs-fuse-rw-test: $fails failed"
	exit 1
fi
echo "refs-fuse-rw-test: all passed"
