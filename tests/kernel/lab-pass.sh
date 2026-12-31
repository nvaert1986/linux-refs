#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# lab-pass.sh: every lab image through the kernel test VM (spec 008 T008
# to T011), in batches (a batch of more than 24 disks over several VMs), one after
# the other (run.sh takes the VM lock for each):
#   a  the 24 VHDs of refs-3.{1,2,3,4,7,14}, two damaged copies (only the
#      damaged file fails with EIO; with nocsum it reads as stored),
#      cache/efs (encrypted files refused)
#   b  upgrade, upgrade31 and upgrade32 (before, mid, after), replayed,
#      4kn, win11
#   g  compression (every file read, spec 013), extended attributes (spec 015),
#      stream snapshots (cache/snapshots, spec 014), cache/reparse (raw
#      reparse data as an xattr), ZERO (not ReFS)
#   c  cache/large (about 34 GiB of file data)
#   d  cache/capped (ReFS 3.5, 3.6, 3.8 to 3.13; F-V3X-013)
#   j  ReFS 1.x builder volumes, clean and with faults (spec 016 T008)
#   e, f, h  fault-injected builder volumes (rb-write, 8 modes; e: layouts
#      0 to 2, f: 3 to 5, h: the 3.1 layouts 6 and 7, spec 011): mounted
#      and walked, no report, oops, hang or write (spec 008 SC-004)
#   k  ReFS 1.1 and 1.2 (spec 016 T012): cache/refs-1.1, cache/refs-1.2,
#      cache/move1x (VBR 1.1 with 1.2 checkpoints among them), and EXP-912
#      and EXP-913 (files moved between folders: some share folder and file
#      number with another file, F-V1X-053; each must read as itself), and
#      EXP-929 and EXP-930 (a 1.2 stream made longer without a write reads
#      as zeros after its valid data length, F-REC-086)
#   n  names in another case (1.6.2): the folders of EXP-925 to
#      EXP-928 (3.4, 3.14, 3.7, 3.1), whose page separators equal a name
#      but for the case
#   o  1.6 (spec 091): the six 3.x captures of cache/unclean mounted with
#      checkpoint=older, compared with the tools' view of that checkpoint
#
# Usage: tests/kernel/lab-pass.sh BZIMAGE [BATCH...]   (default: a b g k n o c d e f h j)
#        tests/kernel/lab-pass.sh --batches   prints every batch defined
#        below, for the release gate, whose list must hold them all
# A batch holds at most 25 images (with the output disk, vda to vdz).
# Cache from REFS_CACHE (default ~/Projects/linux-refs-images/cache),
# experiments from REFS_EXP_DIR (default /mnt/vm/linux-refs/exp);
# damaged copies in /mnt/vm/linux-refs-work, made on first use.
# With REFS_NEED_LAB_IMAGES=1 (the release gate) a batch with fewer disks than
# it had when this was written (DISKS below) fails: an image that is gone
# would otherwise only make the batch shorter.
# Exit status: 0 every batch passed, 1 not.
set -uo pipefail
if [[ ${1:-} == --batches ]]; then
	# a batch is an array with a one-letter name
	grep -v '^[[:space:]]*#' "$0" | grep -oE '(^|[[:space:]])[a-z]=\(' |
		tr -d '[:space:]=(' | grep -o . | sort -u | paste -sd ' '
	exit 0
fi
bz=${1:?usage: lab-pass.sh BZIMAGE [BATCH...]}
shift
repo=$(cd "$(dirname "$0")/../.." && pwd)
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
W=/mnt/vm/linux-refs-work
L=${REFS_LOG_DIR:-/mnt/vm/linux-refs-logs}
# shellcheck source=tests/kernel/workvol.sh
. "$repo/tests/kernel/workvol.sh"
refs_workvol_check lab-pass "$W" "$L"
B=$repo/userspace/build
cd "$repo" || exit 1
mkdir -p "$W" "$L"

# extra listing-check options from an image's meta file
meta_opts() {
	local meta=${1%.*}.meta.json n
	[[ -f $meta ]] || return 0
	n=$(jq -r '.refused_files // empty' "$meta")
	[[ -n $n ]] && printf '::refused=%s' "$n"
	jq -e '.extra_hashes' "$meta" >/dev/null 2>&1 &&
		printf '::extra_hashes=%s' "$meta"
	# the image's own version: an upgraded copy (capped/*_after) may
	# carry the manifest of its stage before the upgrade
	n=$(jq -r '.refs_version // empty' "$meta")
	[[ -n $n ]] && printf '::refs_version=%s' "$n"
	return 0
}

a=("$C"/refs-3.1/*.vhd "$C"/refs-3.2/*.vhd "$C"/refs-3.3/*.vhd "$C"/refs-3.4/*.vhd
   "$C"/refs-3.7/*.vhd "$C"/refs-3.14/*.vhd)
for v in "$C"/refs-3.14/features_c4k_*.vhd "$C"/refs-3.7/features_c64k_*.vhd; do
	[[ -f $v ]] || continue
	n=$(basename "$v" .vhd)
	d=$W/dmg-$n
	if [[ ! -f $d/damaged.img || ! -f $d/path ]]; then
		mkdir -p "$d"
		python3 -I tests/lab/extract-damage.py --copy-only "$B/refs-cat" \
			"$B/refs-extract" "$v" "${v%.vhd}.manifest.json" "$d" \
			>"$d/path" || { echo "lab-pass: no damaged copy of $n"; exit 1; }
		ln -sf damaged.img "$d/damaged.vhd"	# a fixed VHD
	fi
	a+=("$d/damaged.vhd::damaged=$(cat "$d/path")::manifest=${v%.vhd}.manifest.json")
	# the same with nocsum: that file reads as stored (spec 009 FR-041)
	a+=("$d/damaged.vhd::damaged=$(cat "$d/path")::manifest=${v%.vhd}.manifest.json::nocsum")
done
for r in "$C"/efs/*.raw; do
	[[ -f $r ]] && a+=("$r$(meta_opts "$r")")
done

# shellcheck disable=SC2034 # used through the nameref below
b=("$C"/upgrade/*.raw "$C"/upgrade31/*.raw "$C"/upgrade32/*.raw
   "$C"/replayed/*.replayed.raw
   "$C"/4kn/*.raw "$C"/win11/refs-3.14/*.vhd)
g=()
# compressed containers are read (spec 013): no refused count from the
# images' metadata, which records what 1.0 refused
for r in "$C"/compression/*.raw; do
	[[ -f $r ]] && g+=("$r")
done
for r in "$C"/reparse/*.raw; do	# spec 009 T011
	[[ -f $r ]] && g+=("$r")
done
for r in "$C"/ea/*.raw; do	# extended attributes (spec 015)
	[[ -f $r ]] && g+=("$r")
done
for r in "$C"/snapshots/*.raw; do	# stream snapshots (spec 014)
	[[ -f $r ]] && g+=("$r")
done
# WSL's owner, group and mode with the mount option wsl (spec 015 T004)
[[ -f $C/ea/exp103_after.raw ]] && g+=("$C/ea/exp103_after.raw::wsl")
g+=(ZERO)

# ReFS 1.x (spec 016 T012)
# shellcheck disable=SC2034 # used through the nameref below
k=()
for r in "$C"/refs-1.1/*.vhd "$C"/refs-1.2/*.vhd "$C"/move1x/*.raw; do
	[[ -f $r ]] && k+=("$r$(meta_opts "$r")")
done
# moved files (s2 to s5; the experiments' meta.json is per experiment)
for r in "$X"/EXP-91[23]/s[2-5].raw "$X"/EXP-9{29,30}/s[2-5].raw; do
	if [[ -f $r ]]; then
		k+=("$r::manifest=${r%.raw}.manifest.json")
	else
		echo "lab-pass: skip, no $r"
	fi
done

# shellcheck disable=SC2034 # used through the nameref below
n=()
for r in "$X"/EXP-92[5-8]/s3.raw; do
	if [[ -f $r ]]; then
		n+=("$r::manifest=${r%.raw}.manifest.json")
	else
		echo "lab-pass: skip, no $r"
	fi
done

# shellcheck disable=SC2034 # used through the nameref below
o=()
for r in "$C"/unclean/exp04[456]_*.raw; do
	[[ -f $r ]] && o+=("$r::older")
done

# shellcheck disable=SC2034 # used through the nameref below
c=("$C"/large/*.raw)

d=()
for r in "$C"/capped/*.raw; do
	[[ -f $r ]] || continue
	m=${r%.raw}.manifest.json
	nm=$(basename "$r" .raw)
	[[ -f $m ]] || m=$(dirname "$r")/${nm%_*}_before.manifest.json
	d+=("$r::manifest=$m$(meta_opts "$r")")
done

# fault-injected builder volumes, made on first use
modes="bad-objtree pair-differ bad-objtab bad-supb ns ns-badrec vbr-upgraded vbr-older"
e=() f=() h=()
mkdir -p "$W/hostile"
for l in 0 1 2 3 4 5 6 7; do
	for m in $modes; do
		v=$W/hostile/l$l-$m.img
		[[ -f $v ]] || "$B/rb-write" "$l" "$m" "$v" ||
			{ echo "lab-pass: rb-write $l $m failed"; exit 1; }
		if ((l < 3)); then
			e+=("$v::hostile")
		elif ((l < 6)); then
			f+=("$v::hostile")
		else
			h+=("$v::hostile")	# 3.1 (spec 011 T005)
		fi
	done
done
# ReFS 1.x builder volumes, clean and with faults (spec 016 T008); made
# afresh each time (they are small to make, the builder may change)
# shellcheck disable=SC2034 # used through the nameref below
j=()
for m in v11 v12 v12-badsupb v12-badckpt v12-badobj v12-badcsum v12-baddir \
	v11-unclean; do
	r=$W/hostile/$m.img
	"$B/rb-write" 0 "$m" "$r" || { echo "lab-pass: rb-write $m failed"; exit 1; }
	j+=("$r::hostile")
done

# A KASAN kernel runs the KUnit suites (about 280 s of 900 alone in 2.3)
# and the walks several times slower: batch a's first VM (the twelve
# 10,000-file base images) ran out of time in the 2.3 gate with two other
# lab VMs beside it. Twice the time for KASAN kernels.
slow=1
grep -qs '^CONFIG_KASAN=y' "$(dirname "$(dirname "$(dirname "$(dirname "$bz")")")")/.config" &&
	slow=2

declare -A DISKS=([a]=36 [b]=60 [g]=43 [k]=36 [n]=4 [o]=6 [c]=4 [d]=24
	[e]=24 [f]=24 [h]=16 [j]=8)
fail=0
for x in "${@:-a b g k n o c d e f h j}"; do
	for y in $x; do
		declare -n arr=$y
		t=900
		[[ $y == c ]] && t=3000
		t=$((t * slow))
		echo "=== batch $y (${#arr[@]} disks) $(date +%T)"
		# a batch without images would pass without a test
		((${#arr[@]})) ||
			{ echo "lab-pass: FAIL batch $y has no images"; fail=1; }
		if [[ ${REFS_NEED_LAB_IMAGES:-0} == 1 ]] &&
			((${#arr[@]} < ${DISKS[$y]:-1})); then
			echo "lab-pass: FAIL batch $y has ${#arr[@]} disks, not ${DISKS[$y]}"
			fail=1
		fi
		# at most 24 disks per VM (run.sh takes 25 with ZERO); a batch
		# that grew past that runs in several VMs, one after the other,
		# each with its own log folder (run.sh names its log after the
		# kernel, so a second VM would overwrite the first one's log)
		for ((i = 0; i < ${#arr[@]}; i += 24)); do
			lp=$L
			((${#arr[@]} > 24)) && lp=$L/vm$((i / 24 + 1)) &&
				mkdir -p "$lp"
			REFS_LOG_DIR=$lp VM_TIMEOUT=$t tests/kernel/run.sh "$bz" \
				"${arr[@]:i:24}" || fail=1
		done
		echo "=== batch $y done $(date +%T)"
		unset -n arr
	done
done
exit $fail
