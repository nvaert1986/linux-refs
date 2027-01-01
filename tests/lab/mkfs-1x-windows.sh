#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# mkfs-1x-windows.sh - spec 059 T011: volumes for the runs on Windows Server
# 2012 (ReFS 1.1) and 2012 R2 (1.2)
#
# Usage: mkfs-1x-windows.sh DIR [large]
#
# Makes DIR/NAME.img, DIR/NAME.json (its files, in the form of the Windows scan)
# and DIR/tools. Per version: three sizes as mkfs.refs leaves them, one with
# 4096-byte sectors, one with a label and integrity, one with files written by
# refs-fuse. With "large": two of 5 TiB per version instead, empty and with files;
# DIR must then be on tmpfs (f2fs and ext4 do not take the files; a few MB of
# memory are used). The runs, one Windows start per volume:
#	DIR/tools/tests/lab/fsck-windows.sh run DIR
# (Windows mounts the volume, checks its health, writes, changes and deletes
# files, mounts it again; then our check on what came back.)
# Exit status: 0 done, 1 a volume could not be made, 2 usage or setup.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
bin=$repo/userspace/build

die() { echo "mkfs-1x-windows: $*" >&2; exit "${2:-1}"; }
[[ ${1:-} && $1 != -* ]] || { sed -n '/^# Usage:/,/^# Exit/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
mkdir -p "$1" && dir=$(cd "$1" && pwd) || exit 2
[[ -z $(ls -A "$dir") ]] || die "$dir is not empty" 2
for t in mkfs.refs refs-fuse refs-info fsck.refs; do
	[[ -x $bin/$t ]] || die "$bin/$t: not built" 2
done

files() {	# image: files written by our driver
	local m pid n rc=0
	m=$(mktemp -d "$dir/mnt.XXXXXX") || return 1
	"$bin/refs-fuse" -f -o rw "$1" "$m" >"$dir/fuse.log" 2>&1 &
	pid=$!
	for _ in {1..100}; do mountpoint -q "$m" && break; sleep 0.05; done
	mountpoint -q "$m" || return 1
	mkdir -p "$m/linux/deep/er" || rc=1
	for n in {1..80}; do
		head -c $((n * 4099)) /dev/urandom >"$m/linux/file $n.dat" || rc=1
	done
	head -c 30M /dev/urandom >"$m/linux/deep/er/large.bin" || rc=1
	mv "$m/linux/file 7.dat" "$m/linux/deep/moved.dat" || rc=1
	rm "$m/linux/file 9.dat" || rc=1
	fusermount3 -u "$m" || rc=1
	wait "$pid" || rc=1
	rmdir "$m" && rm -f "$dir/fuse.log"
	return $rc
}

while read -r name ver size opts; do
	img=$dir/$name.img
	read -ra o <<<"$opts"
	truncate -s "$size" "$img"
	"$bin/mkfs.refs" -q -V "$ver" "${o[@]}" "$img" || die "$name: format failed"
	[[ $name != *-files ]] || files "$img" || die "$name: writing failed"
	[[ $("$bin/fsck.refs" -n "$img" 2>&1 | tail -1) == 'No damage'* ]] ||
		die "$name: fsck.refs finds damage"
	python3 -I "$here/w20/listing.py" --tools "$bin" "$img" >"$dir/$name.json" ||
		die "$name cannot be listed"
	echo "$name"
done < <(if [[ ${2:-} == large ]]; then cat <<'LARGE'
1.1-5t 1.1 5T
1.1-5t-files 1.1 5T
1.2-5t 1.2 5T
1.2-5t-files 1.2 5T
LARGE
else cat <<'LIST'
1.1-512m 1.1 512M
1.1-3g 1.1 3G
1.1-100g 1.1 100G
1.1-3g-4kn 1.1 3G --sector-size 4096
1.1-3g-integ 1.1 3G -L LinuxVolume -I
1.1-3g-files 1.1 3G
1.2-512m 1.2 512M
1.2-3g 1.2 3G
1.2-100g 1.2 100G
1.2-3g-4kn 1.2 3G --sector-size 4096
1.2-3g-integ 1.2 3G -L LinuxVolume -I
1.2-3g-files 1.2 3G
LIST
fi)

# so that the source may change while Windows runs
mkdir -p "$dir/tools/userspace/build" || exit 2
cp -R "$repo/tests" "$repo/scripts" "$dir/tools/" || exit 2
for t in "$bin"/refs-* "$bin/fsck.refs" "$bin/mkfs.refs"; do
	[[ -f $t && -x $t && $t != *kunit* ]] && cp -- "$t" "$dir/tools/userspace/build/"
done
echo "prepared: $(find "$dir" -maxdepth 1 -name '*.img' | wc -l) volumes in $dir"
