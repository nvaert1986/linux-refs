#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fuse-fuzz.sh: random operation sequences through refs-fuse read-write
# (spec 037): WORKERS parallel loops, each running fuse-e2e.sh with fresh
# seeds on the writable seed images in turn until MINUTES have passed.
# Every run is checked as fuse-e2e.sh checks it (strict checker, live view,
# reader, model); a failing run keeps its directory.
#
# Usage: fuse-fuzz.sh --mntdir DIR --out DIR [--workers N] [--minutes M]
#                     [--ops K] [--first-seed S] [--corpus FILE] [--evict]
# --mntdir: a directory the caller owns; worker I mounts at DIR/wI.
# --corpus: seeds that once failed (fuse-corpus.txt), run first, with the
# steps they gave then (fuse-e2e.sh --no-overwrite); they count toward the
# minutes.
# --evict: fuse-e2e.sh --evict (REFS_TOOLS=userspace/build/test).
# Run it pinned and low: taskset -c 12-19 nice -n 19 ionice -c3 ...
# Exit status: 0 no failing run, 1 a run failed, 2 usage.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
W=${REFS_W20_DIR:-$HOME/Projects/linux-refs-images/cache/w20steps}
mntdir='' out='' workers=8 minutes=12 ops=120 first=1000 corpus='' evict=''

while (($#)); do
	case $1 in
	--mntdir) mntdir=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--workers) workers=${2:?}; shift ;;
	--minutes) minutes=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	--first-seed) first=${2:?}; shift ;;
	--corpus) corpus=${2:?}; shift ;;
	--evict) evict=--evict ;;
	-h | --help) sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "fuse-fuzz: unknown argument: $1" >&2; exit 2 ;;
	esac
	shift
done
[[ -d $mntdir && -n $out ]] || { echo "fuse-fuzz: see --help" >&2; exit 2; }
[[ -z $corpus || -r $corpus ]] || { echo "fuse-fuzz: no corpus $corpus" >&2; exit 2; }
((workers >= 1 && workers <= 8)) || { echo "fuse-fuzz: 1 to 8 workers" >&2; exit 2; }
mkdir -p "$out"
sets=("3.4 exp203 " "3.7 exp204 " "3.14 exp205 " "3.14 exp229 @seq010"
      "3.7 exp212 @plain")
end=$(($(date +%s) + 60 * minutes))

worker() {
	local i=$1 n=0 c=0 sd ver ex pfx d old
	local -a mine=()
	mkdir -p "$mntdir/w$i"
	# this worker's share of the corpus, then fresh seeds
	if [[ -n $corpus ]]; then
		while read -r sd; do
			[[ $sd =~ ^[0-9]+$ ]] || continue
			((c++ % workers == i)) && mine+=("$sd")
		done <"$corpus"
	fi
	while (($(date +%s) < end)); do
		old=''
		if ((${#mine[@]})); then
			sd=${mine[0]}
			mine=("${mine[@]:1}")
			old=--no-overwrite
		else
			sd=$((first + n * workers + i))
			n=$((n + 1))
		fi
		read -r ver ex pfx <<<"${sets[$((sd % ${#sets[@]}))]}"
		d=$out/w$i/s$sd
		if "$here/fuse-e2e.sh" --image "$W/${ex}_step01.raw" --version "$ver" \
			--mnt "$mntdir/w$i" --out "$d" --seed "$sd" --ops "$ops" \
			${pfx:+--prefix "$pfx"} $evict $old >/dev/null 2>&1; then
			cat "$d/summary.txt" >>"$out/pass.txt"
			rm -rf "$d"
		else
			cat "$d/summary.txt" >>"$out/fail.txt" 2>/dev/null ||
				echo "w$i seed $sd: setup failed" >>"$out/fail.txt"
		fi
	done
}

: >"$out/pass.txt"
: >"$out/fail.txt"
pids=()
for ((i = 0; i < workers; i++)); do
	worker "$i" &
	pids+=($!)
done
wait "${pids[@]}"
p=$(wc -l <"$out/pass.txt")
f=$(wc -l <"$out/fail.txt")
echo "fuse-fuzz: $((p + f)) runs, $f failed" | tee "$out/summary.txt"
((f == 0))
