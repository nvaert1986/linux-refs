#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# e2e-suite.sh: fuse-e2e.sh over every writable version and cluster size
# (spec 037 T017/T020, local part): Windows-made step images of the lab
# (w20steps: 3.4, 3.7, 3.14 at 4 KiB and 64 KiB) and mkfs.refs images
# (3.4, 3.7, 3.14 at 4 KiB and 64 KiB), SEEDS step files of OPS operations
# each.
#
# Usage: e2e-suite.sh --mnt DIR --out DIR [--seeds N] [--ops M]
#                     [--first S] [--keep-last]
# --keep-last keeps the written image of each seed set's last run (the
# round-trip inputs). Results: OUT/summary.txt, one line per run.
# Exit status: 0 every run passed, 1 a run failed, 2 usage.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
W=${REFS_W20_DIR:-$HOME/Projects/linux-refs-images/cache/w20steps}
mnt='' out='' seeds=3 ops=60 first=1 keeplast=0

while (($#)); do
	case $1 in
	--mnt) mnt=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--seeds) seeds=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	--first) first=${2:?}; shift ;;
	--keep-last) keeplast=1 ;;
	-h | --help) sed -n '3,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "e2e-suite: unknown argument: $1" >&2; exit 2 ;;
	esac
	shift
done
[[ -d $mnt && -n $out ]] || { echo "e2e-suite: see --help" >&2; exit 2; }
mkdir -p "$out/seeds"

# NAME VERSION SOURCE (w20 run or mkfs:CLUSTER) [PREFIX: the step's top
# folder; below a new folder in the root, the 64 KiB seeds' files give the
# security descriptor (034 T014)]
sets=(
	"w20-3.4-4k 3.4 exp203"
	"w20-3.7-4k 3.7 exp204"
	"w20-3.14-4k 3.14 exp205"
	"w20-3.4-64k 3.4 exp210 @plain"
	"w20-3.7-64k 3.7 exp212 @plain"
	"w20-3.14-64k 3.14 exp229 @seq010"
	"mkfs-3.4-4k 3.4 mkfs:4096"
	"mkfs-3.7-4k 3.7 mkfs:4096"
	"mkfs-3.14-4k 3.14 mkfs:4096"
	"mkfs-3.4-64k 3.4 mkfs:65536"
	"mkfs-3.7-64k 3.7 mkfs:65536"
	"mkfs-3.14-64k 3.14 mkfs:65536"
)
fail=0
: >"$out/summary.txt"
for s in "${sets[@]}"; do
	read -r name ver src pfx <<<"$s"
	seed_img=$out/seeds/$name.raw
	case $src in
	mkfs:*)
		[[ -f $seed_img ]] || "$tools/mkfs.refs" -q -V "$ver" \
			-c "${src#mkfs:}" --size 2147483648 "$seed_img" ||
			{ echo "$name: mkfs failed" >>"$out/summary.txt"; fail=1; continue; }
		;;
	*)
		[[ -f $W/${src}_step01.raw ]] ||
			{ echo "$name: no seed image" >>"$out/summary.txt"; continue; }
		seed_img=$W/${src}_step01.raw
		;;
	esac
	last=$((first + seeds - 1))
	for ((sd = first; sd <= last; sd++)); do
		k=()
		((keeplast && sd == last)) && k=(--keep)
		"$here/fuse-e2e.sh" --image "$seed_img" --version "$ver" \
			--mnt "$mnt" --out "$out/$name/seed$sd" --seed "$sd" \
			--ops "$ops" ${pfx:+--prefix "$pfx"} "${k[@]}" \
			>/dev/null 2>&1 || fail=1
		sed "s/^[^ ]* /$name /" "$out/$name/seed$sd/summary.txt" \
			>>"$out/summary.txt" 2>/dev/null ||
			echo "$name seed=$sd: no summary (setup failed)" >>"$out/summary.txt"
	done
done
cat "$out/summary.txt"
exit $fail
