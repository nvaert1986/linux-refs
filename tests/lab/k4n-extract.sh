#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# k4n-extract.sh: the ReFS volumes of the 4Kn conversion pairs (F-WR-129
# "4Kn": k34-37, k34-314, k37-314, each m0 and m1) as raw images with
# 4096-byte sectors, for the spec 045 tests (tests/review/s045-old-records.sh,
# REFS_K4N_DIR). The lab captures are the 512-byte data volume that holds
# the 4Kn disk as inner.vhdx (Windows mounts a 4Kn volume on the lab's
# 512-byte virtual disks as RAW, Q-117): the VHDX is copied out with
# refs-extract, read through the image layer (rb-imgcat) and its ReFS
# partition cut out, sparse. The captures are only read.
#
# The 64 KiB set (F-WR-129 "4Kn at 64 KiB clusters", beta4/k4n64) has
# k34-37 and k34-314 only; pairs without captures are skipped.
#
# usage: k4n-extract.sh BUILD SRC OUT
#   BUILD  the tools (userspace/build, with rb-imgcat)
#   SRC    the folder of the captures (k34-37.m0.raw and so on)
#   OUT    the folder for the volumes (about 2 GiB apparent, sparse, each)
# Exit: 0 done, 1 a step failed, 2 usage, 77 no captures.
set -uo pipefail
[[ $# -eq 3 ]] || { sed -n 3,18p "$0"; exit 2; }
build=$(cd "$1" && pwd) || exit 2
src=$2 out=$3
[[ -x $build/refs-extract && -x $build/rb-imgcat && -x $build/refs-info ]] ||
	exit 2
[[ -f $src/k34-37.m0.raw ]] || exit 77
mkdir -p "$out" || exit 2
tmp=$(mktemp -d "$out/.k4n.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
for p in k34-37 k34-314 k37-314; do
	for m in m0 m1; do
		name=$p.$m
		[[ -f $out/$name.raw ]] && continue
		# a capture set without this pair (k4n64: k34-37, k34-314 only)
		[[ -f $src/$name.raw ]] || continue
		"$build/refs-extract" "$src/$name.raw" /inner.vhdx "$tmp/x" \
			> /dev/null || exit 1
		"$build/rb-imgcat" -o "$tmp/disk" "$tmp/x/inner.vhdx" \
			> /dev/null || exit 1
		# the ReFS partition: start and size from the GPT
		read -r start size < <("$build/refs-info" --partitions \
			"$tmp/disk" | awk '/ ReFS [0-9]/ { print $2, $3; exit }')
		[[ -n ${start:-} && -n ${size:-} ]] || exit 1
		dd if="$tmp/disk" of="$tmp/$name.raw" bs=4096 \
			skip=$((start / 4096)) count=$((size / 4096)) \
			conv=sparse status=none || exit 1
		chmod a-w "$tmp/$name.raw"
		mv "$tmp/$name.raw" "$out/$name.raw" || exit 1
		rm -rf "${tmp:?}/x" "${tmp:?}/disk"
		echo "$out/$name.raw"
	done
done
exit 0
