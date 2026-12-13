#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-fuse-test.sh: the FUSE driver on synthetic volumes, as a normal user
# (spec 007 T007, FR-001 to FR-031): the builder's namespace volume of every
# layout and mkdisk.py disks mounted; listing against refs-ls, case
# lookups, stat (times, hard links as one inode), owner and masks,
# partition= and offset=, every changing request refused with EROFS, reads
# that fail without stopping the daemon, refusals at mount time, damaged
# volumes, the images unchanged. Every mount is unmounted in a trap.
# Run by "make test"; skipped (exit 0) without refs-fuse, /dev/fuse or
# fusermount3. File data, holes and links are checked on the lab images.
# Exit status: 0 all passed (or skipped), 1 a test failed.

set -u
# synthetic volumes have small containers (refs_vbr_any_container_size;
# honoured by the test build only, -DREFS_TEST_HOOKS)
export REFS_TEST_ANY_CONTAINER_SIZE=1
B="${1:-userspace/build/test}"	# the test build (make test)
T=tests/tools
F="$B/refs-fuse"
if [[ ! -x "$F" || ! -c /dev/fuse ]] || ! command -v fusermount3 >/dev/null; then
	echo "refs-fuse-test: skipped (refs-fuse, /dev/fuse or fusermount3 missing)"
	exit 0
fi
tmp=$(mktemp -d)
mounts=()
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
	echo "refs-fuse-test: FAIL: $*"
	fails=$((fails + 1))
}

# mnt NAME IMAGE [OPTIONS...]: mount at $tmp/NAME, 0 on success
mnt() {
	local m="$tmp/$1" img=$2
	shift 2
	mkdir -p "$m"
	"$F" "$@" "$img" "$m" 2>"$tmp/err.$(basename "$m")" || return 1
	mounts+=("$m")
	mountpoint -q "$m"
}

umnt() {
	fusermount3 -u "$tmp/$1" || fail "unmount $1"
	mountpoint -q "$tmp/$1" && fail "$1 still mounted"
}

# FILETIME of the builder's records (rb_ns_record_info()), last write, ns
ft_ns() {	# FILE_NUMBER SUBDIR_ID
	echo $(((133000000000000000 + $1 * 1000 + $2 + 1 - 116444736000000000) * 100))
}

# the builder volume of every layout
for l in 0 1 2 3 4 5 6 7; do	# 6, 7: 3.1 (spec 011)
	img="$tmp/v$l.img"
	"$B/rb-write" "$l" ns "$img" || { fail "rb-write $l"; continue; }
	sha=$(sha256sum <"$img")
	mnt "l$l" "$img" || { fail "layout $l: mount: $(cat "$tmp/err.l$l")"; continue; }
	m="$tmp/l$l"
	# the same names as refs-ls, everywhere
	got=$(cd "$m" && find . -mindepth 1 -path ./.refs-streams -prune -o -print |
		sed 's|^\./||' | sort)
	want=$("$B/refs-ls" -R "$img" | sort)
	[[ "$got" == "$want" ]] || fail "layout $l: tree differs from refs-ls"
	# the stream folder (spec 009) mirrors every directory
	got=$(cd "$m/.refs-streams" && find . -mindepth 1 -type d ! -name : |
		sed 's|^\./||' | sort)
	want=$(cd "$m" && find . -mindepth 1 -path ./.refs-streams -prune -o \
		-type d -print | sed 's|^\./||' | sort)
	[[ "$got" == "$want" ]] || fail "layout $l: stream folder differs from the tree"
	# lookups in another case (FR-010)
	[[ -e "$m/docs/b.txt" && -e "$m/README.TXT" && -d "$m/MANY" ]] ||
		fail "layout $l: case-insensitive lookup"
	[[ -e "$m/Nope" ]] && fail "layout $l: a missing name exists"
	# stat (FR-012): type, size, last-write time, permissions
	[[ $(stat -c '%F %s %a' "$m/Readme.txt") == "regular file 200 644" ]] ||
		fail "layout $l: stat of Readme.txt: $(stat -c '%F %s %a' "$m/Readme.txt")"
	[[ $(stat -c '%F %a' "$m/Docs") == "directory 755" ]] ||
		fail "layout $l: stat of Docs"
	[[ $(stat -c %.9Y "$m/Readme.txt" | tr -d .) == "$(ft_ns 2 0)" ]] ||
		fail "layout $l: time of Readme.txt"
	[[ $(stat -c %.9Y "$m/Docs" | tr -d .) == "$(ft_ns 0 $((0x701)))" ]] ||
		fail "layout $l: time of Docs"
	[[ $(stat -c '%U' "$m/Docs/a.txt") == "$(id -un)" ]] ||
		fail "layout $l: owner"
	# hard links: one inode, link count 3 (from 3.7 on; not on 3.4, layouts
	# 0 and 3, nor 3.1, layouts 6 and 7, F-V31-010)
	if [[ $l != 0 && $l != 3 && $l != 6 && $l != 7 ]]; then
		[[ $(stat -c '%i %h' "$m/Docs/hl-a.bin" "$m/Docs/hl-b.bin" \
			"$m/hl-c.bin" | sort -u | wc -l) == 1 &&
		   $(stat -c %h "$m/hl-c.bin") == 3 ]] ||
			fail "layout $l: hard links"
	fi
	# every changing request: EROFS (FR-030)
	for cmd in "touch $m/new" "mkdir $m/d" "rm $m/Readme.txt" \
		"rmdir $m/Many" "mv $m/Readme.txt $m/x" "ln $m/Readme.txt $m/y" \
		"ln -s x $m/z" "chmod 600 $m/Readme.txt" "truncate -s 0 $m/Readme.txt" \
		"setfattr -n user.x -v 1 $m/Readme.txt"; do
		[[ $cmd == setfattr* ]] && ! command -v setfattr >/dev/null && continue
		$cmd 2>"$tmp/w" && fail "layout $l: '$cmd' succeeded"
		grep -q 'Read-only file system' "$tmp/w" ||
			fail "layout $l: '$cmd': $(cat "$tmp/w")"
	done
	# the builder's files carry no data: the read fails, the daemon lives
	cat "$m/Readme.txt" >/dev/null 2>"$tmp/r" && fail "layout $l: read succeeded"
	grep -q 'Input/output error' "$tmp/r" || fail "layout $l: read: $(cat "$tmp/r")"
	ls "$m/Many" >/dev/null || fail "layout $l: daemon gone after a failed read"
	# no xattrs yet (spec 009)
	if command -v getfattr >/dev/null; then
		[[ -z "$(getfattr -d "$m/Readme.txt" 2>/dev/null)" ]] ||
			fail "layout $l: xattrs listed"
	fi
	umnt "l$l"
	[[ $(sha256sum <"$img") == "$sha" ]] || fail "layout $l: image changed"
done

# owner and masks (FR-002)
img="$tmp/v2.img"
mnt own "$img" -o uid=1234,gid=5678 || fail "mount uid/gid"
[[ $(stat -c '%u %g' "$tmp/own") == "1234 5678" ]] ||
	fail "uid/gid: $(stat -c '%u %g' "$tmp/own")"
umnt own
mnt masks "$img" -o fmask=077,dmask=027 || fail "mount masks"
[[ $(stat -c %a "$tmp/masks/Readme.txt") == 600 &&
   $(stat -c %a "$tmp/masks/Docs") == 750 ]] || fail "fmask/dmask"
umnt masks
mnt um "$img" -o umask=007 || fail "mount umask"
[[ $(stat -c %a "$tmp/um/Readme.txt") == 660 &&
   $(stat -c %a "$tmp/um/Docs") == 770 ]] || fail "umask"
umnt um

# disk images: the partition found by itself, partition=, offset=
python3 -I "$T/mkdisk.py" --part "$img" --part blank:1048576 "$tmp/gpt.img" &&
python3 -I "$T/mkdisk.py" --part "$img" --part "$tmp/v1.img" "$tmp/two.img" ||
	fail "mkdisk"
mnt gpt "$tmp/gpt.img" && [[ -e "$tmp/gpt/Docs/a.txt" ]] || fail "GPT disk"
umnt gpt
mnt p2 "$tmp/two.img" -o partition=2 && [[ -e "$tmp/p2/Readme.txt" ]] ||
	fail "partition=2"
umnt p2
mnt off "$tmp/two.img" -o offset=1048576 && [[ -e "$tmp/off/Docs" ]] ||
	fail "offset="
umnt off

# mount -t fuse.refs-fuse and fstab go through mount.fuse3 (FR-004)
if command -v mount.fuse3 >/dev/null; then
	mkdir -p "$tmp/mf"
	if PATH="$(cd "$B" && pwd):$PATH" mount.fuse3 "$img" "$tmp/mf" \
		-t fuse.refs-fuse -o ro,driveletter=D 2>"$tmp/err.mf"; then
		mounts+=("$tmp/mf")
		grep -q " $tmp/mf fuse.refs-fuse ro," /proc/mounts ||
			fail "mount.fuse3: not a read-only fuse.refs-fuse mount"
		[[ -e "$tmp/mf/Docs/a.txt" ]] || fail "mount.fuse3: tree"
		umnt mf
	else
		fail "mount.fuse3: $(cat "$tmp/err.mf")"
	fi
fi

# refusals at mount time (FR-001, FR-003): exit 2, nothing mounted
refuse() {	# NAME PATTERN ARGS...
	local name=$1 pat=$2
	shift 2
	mkdir -p "$tmp/$name"
	"$F" "$@" >"$tmp/out" 2>&1
	[[ $? == 2 ]] || fail "$name: exit status"
	grep -qE -- "$pat" "$tmp/out" || fail "$name: no '$pat' in: $(head -c 300 "$tmp/out")"
	mountpoint -q "$tmp/$name" && { fail "$name: mounted"; fusermount3 -u "$tmp/$name"; }
}
: >"$tmp/zero.img"
truncate -s 1M "$tmp/zero.img"
refuse r1 'no ReFS volume' "$tmp/zero.img" "$tmp/r1"
refuse r2 'ReFS partitions, choose one' "$tmp/two.img" "$tmp/r2"
# a request for writing (spec 042 FR-008, FR-010, FR-011; spec 037
# FR-002): -o rw or the alias experimental_write (with its notice) runs
# the gates, which refuse the builder's invented volume naming the item;
# rw and ro conflict; options the writer refuses
sha_r=$(sha256sum <"$img")
refuse r3 "^refs-fuse: $img: read-write refused: not supported yet: .*; use -o ro to read" \
	-o rw "$img" "$tmp/r3"
refuse r3b 'not supported yet: ' -o rw,experimental_write "$img" "$tmp/r3b"
grep -q 'experimental_write is no longer needed: it is an alias of rw since 2.2$' \
	"$tmp/out" || fail "r3b: no notice of the alias"
refuse r3c 'read-write refused: not supported yet: ' -o experimental_write \
	"$img" "$tmp/r3c"
grep -q 'experimental_write is no longer needed' "$tmp/out" ||
	fail "r3c: no notice of the alias"
refuse r3d 'read-write refused: not supported yet: rw with nocsum; use -o ro to read' \
	-o rw,nocsum "$img" "$tmp/r3d"
refuse r3e 'not supported yet: rw with force_version' \
	-o rw,force_version "$img" "$tmp/r3e"
refuse r3f 'not supported yet: rw with checkpoint=older' \
	-o rw,checkpoint=older "$img" "$tmp/r3f"
refuse r3g 'commit=0: 1 to 60 seconds' -o rw,commit=0 "$img" "$tmp/r3g"
refuse r3h 'commit=61: 1 to 60 seconds' -o rw,experimental_write,commit=61 \
	"$img" "$tmp/r3h"
refuse r3i 'rw and ro conflict' -o rw,ro "$img" "$tmp/r3i"
refuse r3j 'rw and ro conflict' -o ro,rw "$img" "$tmp/r3j"
[[ $(sha256sum <"$img") == "$sha_r" ]] || fail "rw refusals: image changed"
# the alias with ro: read-only, with the notice (FR-008); nothing written
mnt alias "$img" -o ro,experimental_write || fail "ro,experimental_write: mount"
if mountpoint -q "$tmp/alias"; then
	grep -q " $tmp/alias fuse.refs-fuse ro," /proc/mounts ||
		fail "ro,experimental_write: not read-only"
	grep -q 'alias of rw since 2.2; ignored with ro' "$tmp/err.alias" ||
		fail "ro,experimental_write: notice $(cat "$tmp/err.alias")"
	umnt alias
fi
[[ $(sha256sum <"$img") == "$sha_r" ]] || fail "ro,experimental_write: image changed"
# mount(8) and fstab pass rw to FUSE helpers unless ro is given (FR-010):
# through mount.fuse3 without ro the gates run (and refuse the builder's
# volume), with ro it mounts read-only (above)
if command -v mount.fuse3 >/dev/null; then
	mkdir -p "$tmp/mfrw"
	if PATH="$(cd "$B" && pwd):$PATH" mount.fuse3 "$img" "$tmp/mfrw" \
		-t fuse.refs-fuse -o rw,driveletter=D 2>"$tmp/err.mfrw"; then
		mounts+=("$tmp/mfrw")
		fail "mount.fuse3 -o rw: the builder's volume mounted read-write"
		umnt mfrw
	else
		grep -q 'read-write refused: not supported yet: ' "$tmp/err.mfrw" ||
			fail "mount.fuse3 -o rw: $(cat "$tmp/err.mfrw")"
	fi
	[[ $(sha256sum <"$img") == "$sha_r" ]] || fail "mount.fuse3 -o rw: image changed"
fi
refuse r4 '^usage' "$img"
refuse r5 'bad driveletter' -o driveletter=12 "$img" "$tmp/r5"
refuse r6 'cannot open' "$tmp/missing.img" "$tmp/r6"
"$F" --version | grep -q '^refs-fuse (linux-refs) ' || fail "--version"
"$F" --help | grep -q 'driveletter' || fail "--help"
"$F" --help | grep -q 'commit=N' && "$F" --help | grep -q -- '-o rw  ' &&
	"$F" --help | grep -q 'alias of rw since 2.2' &&
	"$F" --help | grep -q 'every mount gets' ||
	fail "--help: the write options (spec 037 T023, spec 042 T011)"

# damaged volumes (FR-031): refused cleanly at mount, or mounted with
# errors per entry; the daemon never dies and unmounts
for mode in bad-objtree pair-differ bad-objtab bad-supb ok ns-badrec; do
	"$B/rb-write" 2 "$mode" "$tmp/f.img" 2>/dev/null || { fail "rb-write $mode"; continue; }
	if mnt "f-$mode" "$tmp/f.img"; then
		m="$tmp/f-$mode"
		timeout 60 find "$m" -type f -exec cat {} + >/dev/null 2>&1
		timeout 60 ls -laR "$m" >/dev/null 2>&1
		mountpoint -q "$m" && ls "$m" >/dev/null 2>&1 ||
			fail "$mode: the daemon stopped"
		umnt "f-$mode"
	else
		mountpoint -q "$tmp/f-$mode" && fail "$mode: mounted after an error"
		grep -qE 'cannot be opened|no ReFS volume' "$tmp/err.f-$mode" ||
			fail "$mode: $(head -c 200 "$tmp/err.f-$mode")"
	fi
done

# a file moved on 3.4 (F-REC-023, review finding 21): moved.bin holds
# a.txt's +0x58 in Docs, but is a file of its own (node, inode, size, time)
for l in 0 3; do
	"$B/rb-write" "$l" ns-moved "$tmp/m.img" || { fail "rb-write ns-moved $l"; continue; }
	mnt "m$l" "$tmp/m.img" || { fail "moved $l: mount"; continue; }
	m="$tmp/m$l"
	# stat moved.bin first: a shared node would hand a.txt its record
	got=$(stat -c '%i %s' "$m/Docs/moved.bin" "$m/Docs/a.txt" "$m/Readme.txt")
	[[ $(cut -d' ' -f1 <<<"$got" | sort -u | wc -l) == 3 ]] ||
		fail "moved $l: inode numbers shared: $got"
	[[ $(cut -d' ' -f2 <<<"$got" | tr '\n' ' ') == "500 200 200 " ]] ||
		fail "moved $l: sizes $got"
	[[ $(stat -c %.9Y "$m/Docs/moved.bin" | tr -d .) == "$(ft_ns 5 0)" ]] ||
		fail "moved $l: time of moved.bin"
	umnt "m$l"
done

if ((fails)); then
	echo "refs-fuse-test: $fails failed"
	exit 1
fi
echo "refs-fuse-test: all passed"
