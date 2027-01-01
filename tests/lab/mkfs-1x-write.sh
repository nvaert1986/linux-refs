#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# mkfs-1x-write.sh - spec 059: new ReFS 1.1 and 1.2 volumes, written by us
#
# Usage: mkfs-1x-write.sh [DIR]
#   DIR      work folder on a file system that takes sparse files of 5 TiB
#            (tmpfs does, f2fs does not); default: $TMPDIR or /tmp
#   JOBS=N   volumes at once (default 4)
#
# Each volume is made by mkfs.refs, mounted with refs-fuse, filled with files
# of invented data, unmounted, checked with refs-info --strict and fsck.refs,
# and mounted once more: every file must be the same.
set -uo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
bin=${BIN:-$here/../../userspace/build}
top=$(mktemp -d "${1:-${TMPDIR:-/tmp}}/mkfs1x.XXXXXX") || exit 2
export bin top
for t in mkfs.refs refs-fuse refs-info fsck.refs; do
	[[ -x $bin/$t ]] || { echo "mkfs-1x-write: $bin/$t: not built" >&2; exit 2; }
done

mount_it() {	# image folder options log; sets pid
	"$bin/refs-fuse" -f -o "$3" "$1" "$2" >>"$4" 2>&1 &
	pid=$!
	for _ in {1..100}; do
		mountpoint -q "$2" && return 0
		sleep 0.05
	done
	return 1
}

sums() { (cd "$1" && find . -type f -exec sha256sum {} + | sort -k2); }

fill() {	# folder, bytes of the largest file
	local n
	mkdir -p "$1/a/b" || return 1
	for n in {1..60}; do
		head -c $((n * 7919)) /dev/urandom >"$1/a/f$n" || return 1
	done
	head -c "$2" /dev/urandom >"$1/a/b/big" || return 1
	mv "$1/a/f1" "$1/a/b/g1" && rm "$1/a/f2" "$1/a/f3"
}

one() {
	local ver=$1 size=$2 d why='' big=40M pid
	shift 2
	d=$(mktemp -d "$top/v.XXXX") && mkdir "$d/m" || return 1
	# the limit of the driver for files with integrity on 1.x is about 12 MiB
	[[ " $* " != *' -I '* ]] || big=8M
	truncate -s "$size" "$d/v.img"
	if ! "$bin/mkfs.refs" -q -V "$ver" "$@" "$d/v.img" >"$d/log" 2>&1; then
		why="format: $(tail -1 "$d/log")"
	elif ! mount_it "$d/v.img" "$d/m" rw "$d/log"; then
		why="mount: $(tail -1 "$d/log")"
	else
		fill "$d/m" "$big" 2>>"$d/log" || why="writing: $(tail -1 "$d/log")"
		sums "$d/m" >"$d/before"
		fusermount3 -u "$d/m"
		wait "$pid" || why+=" refs-fuse ended with an error"
	fi
	if [[ -z $why ]]; then
		"$bin/refs-info" --check --strict "$d/v.img" >"$d/check" 2>&1 ||
			why="check: $(grep -E '^ *(error|warning)' "$d/check" | head -1)"
		[[ $("$bin/fsck.refs" -n "$d/v.img" 2>&1 | tail -1) == 'No damage'* ]] ||
			why+=" fsck.refs finds damage"
		mount_it "$d/v.img" "$d/m" ro "$d/log" || why+=" second mount"
		sums "$d/m" >"$d/after"
		fusermount3 -u "$d/m"
		wait "$pid"
		cmp -s "$d/before" "$d/after" || why+=" the files differ"
		[[ $(wc -l <"$d/after") == 59 ]] || why+=" not 59 files"
	fi
	echo "$ver $size $*: ${why:-ok}"
	[[ -z $why ]] || return 1
	rm -rf -- "${d:?}"
}
export -f one mount_it sums fill

printf '%s\n' '1.2 2G' '1.1 2G' '1.2 512M' '1.1 512M' \
	'1.2 1G --sector-size 4096' '1.1 1G --sector-size 4096' \
	'1.2 2G -L Test -I' '1.1 2G -L Test -I' '1.2 100G' '1.1 1T' '1.2 5T' |
	xargs -P "${JOBS:-4}" -L 1 bash -c 'one "$@"' _
rc=$?
rmdir -- "$top" 2>/dev/null || echo "kept: $top"
((rc == 0)) || exit 1
