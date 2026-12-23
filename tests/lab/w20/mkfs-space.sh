#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# mkfs-space.sh - a ReFS volume made by Linux on a Storage Spaces space
# (spec 056 T052, TR-001): the space of copies of a lab pool's members gets
# a GPT disk with one Basic Data partition (from 1 MiB, whole MiB) holding
# an empty volume of mkfs.refs. Written whole through `sspaces-export
# --read-write` (rootless) with qemu-img, zeros too, so that no byte of the
# old volume stays where the new one may expect zeros. The members become
# fully allocated (twice the space for a two-way mirror): put OUTDIR where
# there is room.
#
# Usage: mkfs-space.sh OUTDIR VERSION MEMBER...
#   OUTDIR gets disk1.raw, disk2.raw, ... (sparse copies of the members,
#   written) and the files a lab cache pool folder has (manifest.json is
#   not made: itest-spaces-rw.sh does not need it).
#   VERSION: the ReFS version for mkfs.refs (3.14 for Server 2025).
#   SSPACES_DIR: the linux-storage-spaces checkout (built tools).
set -euo pipefail
out=${1:?usage: mkfs-space.sh OUTDIR VERSION MEMBER...}
ver=${2:?}
shift 2
repo=$(cd "$(dirname "$0")/../../.." && pwd)
ss=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces-w20}
mkdir -p "$out"
i=1
for m in "$@"; do
	cp --sparse=always "$m" "$out/disk$i.raw"
	chmod u+w "$out/disk$i.raw"
	i=$((i + 1))
done
members=("$out"/disk*.raw)
size=$("$ss/build/sspaces-info" "${members[@]}" |
	sed -n 's/^ *space .*: Mirror .*, \([0-9]*\) bytes,.*/\1/p;s/^ *space .*: Simple.*, \([0-9]*\) bytes,.*/\1/p' | head -1)
[[ -n $size ]] || { echo "mkfs-space: no space size from sspaces-info" >&2; exit 1; }
tmp=$(mktemp -d -p "$out")
trap 'rm -rf "$tmp" "${sdir:-}"' EXIT
truncate -s "$size" "$tmp/disk.img"
# whole MiB: the volume is a whole number of clusters
sgdisk -n 1:2048:+$((size / 1048576 - 2))M -t 1:0700 "$tmp/disk.img" >/dev/null
first=$(sgdisk -i 1 "$tmp/disk.img" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')
last=$(sgdisk -i 1 "$tmp/disk.img" | sed -n 's/^Last sector: \([0-9]*\).*/\1/p')
plen=$(((last - first + 1) * 512))
"$repo/userspace/build/mkfs.refs" -q -V "$ver" -L labspace --size "$plen" "$tmp/part.img"
dd if="$tmp/part.img" of="$tmp/disk.img" bs=1M seek=$((first * 512)) oflag=seek_bytes \
	conv=sparse,notrunc status=none
rm -f "$tmp/part.img"
# a short path: a Unix socket path has at most 107 bytes
sdir=$(mktemp -d -p "${XDG_RUNTIME_DIR:-/tmp}")
sock=$sdir/rw.sock
"$ss/build/sspaces-export" --socket "$sock" --read-write --once "${members[@]}" \
	2>"$tmp/export.err" &
pid=$!
for _ in $(seq 40); do [[ -S $sock ]] && break; sleep 0.5; done
[[ -S $sock ]] || { cat "$tmp/export.err" >&2; exit 1; }
qemu-img convert -n -f raw -O raw "$tmp/disk.img" "nbd+unix:///?socket=$sock"
wait "$pid"
echo "mkfs-space: ReFS $ver, partition at sector $first, $plen bytes, on $size bytes of space"
