#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# overwrite.sh: a forced format of mkfs.refs over an ext4, F2FS, swap, GPT
# (whole disk) and ReFS image leaves no old signature: blkid -p and wipefs
# report nothing of the old file system or partition table afterwards, and
# an old signature is refused without -f (spec 040 review items 1 and 2).
# Image files in a temporary directory only; a case whose tool is missing
# is skipped.
# Usage: overwrite.sh [build dir] (holds mkfs.refs.test)
# Exit status: 0 all passed, 1 a case failed.

set -u
B="${1:-userspace/build}"
tool="$B/mkfs.refs.test"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/mkfs-overwrite.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fails=0
size=$((2 * 1024 * 1024 * 1024))

fail() {
	echo "overwrite: FAIL: $*"
	fails=$((fails + 1))
}

have() { command -v "$1" >/dev/null; }

# what the old volume was: a function per case that fills $tmp/old.img
mk_ext4() { have mkfs.ext4 && mkfs.ext4 -q -F "$1" >/dev/null 2>&1; }
mk_f2fs() { have mkfs.f2fs && mkfs.f2fs -q -f "$1" >/dev/null 2>&1; }
mk_swap() { have mkswap && mkswap "$1" >/dev/null 2>&1; }
mk_gpt() { have sfdisk && echo 'label: gpt
start=2048, size=1G, type=L' | sfdisk -q "$1" >/dev/null 2>&1; }
mk_refs() { "$tool" -V 3.4 -q "$1" >/dev/null 2>&1; }

for kind in ext4 f2fs swap gpt refs; do
	img="$tmp/old.img"
	rm -f "$img"
	truncate -s $size "$img"
	if ! "mk_$kind" "$img"; then
		echo "overwrite: $kind skipped (tool missing)"
		continue
	fi
	if "$tool" -V 3.7 -q "$img" >"$tmp/out" 2>&1; then
		fail "$kind: formatted over without -f"
	fi
	if ! "$tool" -V 3.7 -q -f "$img" >"$tmp/out" 2>&1; then
		fail "$kind: -f: $(head -2 "$tmp/out")"
		continue
	fi
	if have blkid; then
		out=$(blkid -p -o export "$img" 2>&1 || true)
		if grep -qiE '^(TYPE|PTTYPE)=(ext|f2fs|swap|gpt|dos|LVM|linux_raid|xfs|btrfs|ntfs|vfat)' <<<"$out"; then
			fail "$kind: blkid still sees: $(tr '\n' ' ' <<<"$out")"
		fi
	fi
	if have wipefs; then
		out=$(wipefs -n "$img" 2>&1 | tail -n +2 | awk '{print tolower($3)}' | sort -u | tr '\n' ' ')
		case "$out" in
		"" | *refs*) ;;
		*) fail "$kind: wipefs still sees: $out" ;;
		esac
	fi
done

echo "overwrite: $fails failed"
[[ $fails == 0 ]]
