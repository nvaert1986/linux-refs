#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# campaign.sh: damaged volumes through the kernel driver (spec 010 T004).
# Image i of a campaign is either input i of the fuzz_open corpora as a
# disk image (fuzz-image; i below the corpus size) or a seeded mutation
# (fuzz/mutate.py) of a base image: the builder volumes (8 layouts, plain
# and with a namespace; the 1.1 and 1.2 builder volumes), the 3.4/3.7/3.14
# features images, the 4Kn image.
# Images go through the test VM in chunks of 24 in the ::hostile mode
# (mount, walk, read every file, stream and xattr; only a report, oops,
# hang or write counts); KUnit is off in these boots. A chunk with a
# finding keeps its images, seeds and logs; clean chunks are deleted.
# Resumable: DIR/state lists the finished chunks.
#
# Usage: tests/kernel/campaign.sh [options] BZIMAGE DIR
#   --corpus            begin with every fuzz_open corpus input (the
#                       committed seeds and /mnt/vm/linux-refs-fuzz)
#   --corpus-dir DIR    the same, from the corpus files in DIR
#   --count N           mutated volumes (default 1000)
#   --seed S            first seed (default 1)
#   --chunks A-B[,C-D]  only chunks A to B (and C to D ...; segments;
#                       default all)
#   --vms N             VMs side by side (default 1; the VM lock is shared)
#   --append ARGS       more kernel arguments (default panic_on_warn=1)
#   --bases compression the bases are the compressed lab volumes instead
#                       (cache/compression, spec 013 T008: a trial; at
#                       about 550 MB of data per mutated copy they are not
#                       in the default list)
#   --bases ea          the lab volumes with extended attributes instead
#                       (cache/ea, spec 015 T006: a trial)
#   --bases v1x         ReFS 1.1 and 1.2 instead: the builder volumes
#                       (rb-write v11, v12) and the 1.x lab volumes
#                       (cache/refs-1.1, cache/refs-1.2; spec 016 T010)
# Exit status: 0 no finding, 1 findings (listed in DIR/results.log), 2 usage.
set -uo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
corpus=0 cdirs=() count=1000 seed=1 range="" vms=1 append="panic_on_warn=1"
basesel=default
while [[ ${1:-} == --* ]]; do
	case $1 in
	--corpus) corpus=1 ;;
	--corpus-dir) corpus=1 cdirs+=("$2"); shift ;;
	--count) count=$2; shift ;;
	--seed) seed=$2; shift ;;
	--chunks) range=$2; shift ;;
	--vms) vms=$2; shift ;;
	--append) append=$2; shift ;;
	--bases) basesel=$2; shift ;;
	*) echo "campaign: unknown option $1"; exit 2 ;;
	esac
	shift
done
bz=${1:?usage: campaign.sh [options] BZIMAGE DIR}
dir=${2:?usage: campaign.sh [options] BZIMAGE DIR}
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
# shellcheck source=tests/kernel/workvol.sh
. "$repo/tests/kernel/workvol.sh"
refs_workvol_check campaign "$dir" /mnt/vm/linux-refs-work
B=$repo/userspace/build
CHUNK=24
mkdir -p "$dir/bases"
touch "$dir/state" "$dir/results.log"

# the corpus inputs, in a fixed order. The corpus grows while the
# harnesses run, so the first run copies it into DIR/corpus and every later
# run of this campaign (resumed, or the next chunks of a segmented one)
# uses that copy: image i stays the same image.
inputs=()
if ((corpus)); then
	if [[ ! -d $dir/corpus ]]; then
		((${#cdirs[@]})) || cdirs=("$repo/fuzz/corpus/fuzz_open"
					    /mnt/vm/linux-refs-fuzz/fuzz_open/corpus)
		rm -rf "$dir/corpus.tmp"
		mkdir -p "$dir/corpus.tmp"
		for c in "${cdirs[@]}"; do
			[[ -d $c ]] && find "$c" -type f -exec cp -n -t "$dir/corpus.tmp" {} +
		done
		mv "$dir/corpus.tmp" "$dir/corpus"
	fi
	while IFS= read -r f; do inputs+=("$f"); done < <(
		find "$dir/corpus" -type f | sort)
fi
# the bases: builder volumes once, then lab images
bases=()
if [[ $basesel == compression ]]; then
	for b in "$C"/compression/*_after.raw; do
		[[ -f $b ]] && bases+=("$b")
	done
elif [[ $basesel == ea ]]; then
	for b in "$C"/ea/*_after.raw; do
		[[ -f $b ]] && bases+=("$b")
	done
elif [[ $basesel == v1x ]]; then
	for m in v11 v12; do
		b=$dir/bases/$m.img
		[[ -f $b ]] || "$B/rb-write" 0 "$m" "$b" ||
			{ echo "campaign: rb-write $m failed"; exit 1; }
		bases+=("$b")
	done
	for b in "$C"/refs-1.1/*.vhd "$C"/refs-1.2/*.vhd; do
		[[ -f $b ]] && bases+=("$b")
	done
elif [[ $basesel != default ]]; then
	echo "campaign: unknown bases $basesel"
	exit 2
fi
for l in 0 1 2 3 4 5 6 7; do	# 6, 7: 3.1 (spec 011)
	[[ $basesel == default ]] || break
	for m in ok ns; do
		b=$dir/bases/l$l-$m.img
		[[ -f $b ]] || "$B/rb-write" "$l" "$m" "$b" ||
			{ echo "campaign: rb-write $l $m failed"; exit 1; }
		bases+=("$b")
	done
done
# the ReFS 1.1 and 1.2 builder volumes (spec 016)
for m in v11 v12; do
	[[ $basesel == default ]] || break
	b=$dir/bases/$m.img
	[[ -f $b ]] || "$B/rb-write" 0 "$m" "$b" ||
		{ echo "campaign: rb-write $m failed"; exit 1; }
	bases+=("$b")
done
for b in "$C"/refs-3.4/features_c4k_*.vhd "$C"/refs-3.7/features_c64k_*.vhd \
	"$C"/refs-3.14/features_c4k_*.vhd "$C"/4kn/*.raw; do
	[[ $basesel == default ]] || break
	[[ -f $b ]] && bases+=("$b")
done
total=$((${#inputs[@]} + count))
nchunks=$(((total + CHUNK - 1) / CHUNK))
[[ -n $range ]] || range=0-$((nchunks - 1))
[[ $range =~ ^[0-9]+-[0-9]+(,[0-9]+-[0-9]+)*$ ]] ||
	{ echo "campaign: --chunks $range: not A-B[,C-D...]"; exit 2; }
chunks=()
for part in ${range//,/ }; do
	for ((k = ${part%-*}; k <= ${part#*-} && k < nchunks; k++)); do
		chunks+=("$k")
	done
done
echo "campaign: $total images (${#inputs[@]} corpus, $count mutated from seed $seed), chunks $range of $nchunks, $vms VM(s)"

# Image i of the campaign into directory @2; prints its run.sh argument
make_image() {
	local i=$1 d=$2 b s out
	if ((i < ${#inputs[@]})); then
		out=$d/c$i.img
		"$B/fuzz-image" "${inputs[i]}" "$out" || return 1
		echo "corpus $i ${inputs[i]##*/}" >>"$d/seeds"
	else
		s=$((seed + i - ${#inputs[@]}))
		b=${bases[s % ${#bases[@]}]}
		if [[ $b == */4kn/* ]]; then
			mkdir -p "$d/4kn"
			out=$d/4kn/m$s.raw	# run.sh: 4096-byte sectors
		elif [[ $b == *.vhd ]]; then
			out=$d/m$s.vhd
		else
			out=$d/m$s.img
		fi
		python3 -I "$repo/fuzz/mutate.py" "$b" "$s" "$out" >>"$d/seeds" ||
			return 1
	fi
	echo "$out::hostile"
}

run_chunk() {
	local k=$1 d=$dir/chunk-$1 i args=() rc out
	rm -rf "$d"
	mkdir -p "$d"
	for ((i = k * CHUNK; i < (k + 1) * CHUNK && i < total; i++)); do
		out=$(make_image "$i" "$d") || {
			echo "chunk $k: cannot make image $i" >>"$dir/results.log"
			return 1
		}
		args+=("$out")
	done
	REFS_LOG_DIR=$d/logs REFS_NO_KUNIT=1 REFS_APPEND="kunit.enable=0 $append" \
		nice -n 19 "$repo/tests/kernel/run.sh" "$bz" "${args[@]}" \
		>"$d/run.out" 2>&1
	rc=$?
	if ((rc)); then
		# images, seeds and logs stay for the triage; QEMU refusing an
		# image (the VM never ran) is a setup error, not a finding
		if grep -qs '^qemu-system' "$d"/logs/*.qemu; then
			echo "chunk $k: SETUP ERROR ($(grep -h '^qemu-system' "$d"/logs/*.qemu | head -1 | cut -c1-120))" \
				>>"$dir/results.log"
		else
			echo "chunk $k: FINDING (images $((k * CHUNK))-$((i - 1)), kept in $d)" \
				>>"$dir/results.log"
		fi
	else
		# how far the volumes got: mounted (then walked and read) or refused
		echo "chunk $k: ok ($(grep -hc 'REFS-INFO: hostile.* mounted' "$d"/logs/vm-*.log 2>/dev/null | head -1) of $((i - k * CHUNK)) mounted)" \
			>>"$dir/results.log"
		rm -rf "$d"
	fi
	echo "$k" >>"$dir/state"
	return 0
}

running=0
for k in "${chunks[@]}"; do
	grep -qx "$k" "$dir/state" && continue
	run_chunk "$k" &
	running=$((running + 1))
	if ((running >= vms)); then
		wait -n
		running=$((running - 1))
	fi
done
wait
found=$(grep -cE "FINDING|SETUP ERROR" "$dir/results.log")
done_n=$(sort -u "$dir/state" | wc -l)
echo "campaign: $done_n of $nchunks chunks done, $found with findings (see $dir/results.log)"
((found == 0))
