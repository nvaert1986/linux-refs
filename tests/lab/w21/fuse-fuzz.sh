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
# --format v2 (spec 044 T016): steps of format v2, the profile by the seed
# (wfuzz.py's list), every path below a new folder wf<seed> where the set
# gives none; fuse-e2e.sh checks the errno rule too. --cuts K (spec 044
# FR-027): the crashlog build of refs-fuse (userspace/build/crashlog,
# REFS_CRASHLOG) records the rw mount; crash-run.sh then checks K seeded
# cuts and one cut after every flush of the log (no loss: every commit's
# image), each by the strict checker, the reader and the old-or-new
# state of every operation. A failing run keeps its log, ops.json and
# step (FR-017: its cuts reproduce from the log by replay.py).
# Run it pinned and low: taskset -c 12-19 nice -n 19 ionice -c3 ...
# Exit status: 0 no failing run, 1 a run failed, 2 usage.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
W=${REFS_W20_DIR:-$HOME/Projects/linux-refs-images/cache/w20steps}
cl=${REFS_CRASHLOG:-$repo/userspace/build/crashlog}
mntdir='' out='' workers=8 minutes=12 ops=120 first=1000 corpus='' evict=''
format=v1 cuts=0
profiles=(mixed namespace data streams links held fullvol)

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
	--format) format=${2:?}; shift ;;
	--cuts) cuts=${2:?}; shift ;;
	-h | --help) sed -n '3,28p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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

# one run: fuse-e2e.sh, with --cuts the crashlog build and crash-run.sh
run_one() {	# run_one IMAGE VERSION MNT OUT SEED [fuse-e2e options...]
	local img=$1 ver=$2 m=$3 d=$4 sd=$5 rc
	shift 5
	if ((cuts == 0)); then
		"$here/fuse-e2e.sh" --image "$img" --version "$ver" --mnt "$m" \
			--out "$d" --seed "$sd" --ops "$ops" "$@" >/dev/null 2>&1
		return
	fi
	mkdir -p "$d"
	rm -f "$d/run.wlog"
	REFS_WRITE_LOG=$d/run.wlog "$here/fuse-e2e.sh" --image "$img" \
		--version "$ver" --mnt "$m" --out "$d" --seed "$sd" --ops "$ops" \
		--tools "$cl" "$@" >/dev/null 2>&1
	rc=$?
	((rc == 2)) && return 2
	# the seed as it was, writable (replay.py copies it with its mode)
	cp --sparse=always "$img" "$d/seed.img" && chmod u+w "$d/seed.img" ||
		return 2
	"$repo/tests/crash/crash-run.sh" --image "$d/seed.img" --log "$d/run.wlog" \
		--out "$d/k/cuts" --cuts "$cuts" --seed "$sd" --step "$d/step.txt" \
		--ops "$d/ops.json" --version "$ver" --tools "$cl" --data-in-place \
		--no-readonly >"$d/crash.txt" 2>&1
	"$repo/tests/crash/crash-run.sh" --image "$d/seed.img" --log "$d/run.wlog" \
		--out "$d/c/cuts" --points flushes --loss none --step "$d/step.txt" \
		--ops "$d/ops.json" --version "$ver" --tools "$cl" --data-in-place \
		--no-readonly >"$d/commits.txt" 2>&1
	# judged as cut-accept.sh judges: "prefix" cuts (data not written back
	# yet, Q-006) counted, "lost" and "other" fail, as every strict, reader
	# or replay failure does
	local k
	for k in k c; do
		grep -qE '(strict|reader|replay)=FAIL' "$d/$k/cuts/report.txt" && rc=1
		"$here/kernel-crash.sh" --classify "$d/$k" >/dev/null 2>&1
		tail -1 "$d/$k/classes.txt" | grep -q 'lost 0, other 0$' || rc=1
	done
	rm -f "$d/seed.img"
	sed -i "s/\$/; cuts: $(tail -1 "$d/k/classes.txt" | sed 's/^classes: //'); commits: $(tail -1 "$d/c/classes.txt" | sed 's/^classes: //')/" \
		"$d/summary.txt" 2>/dev/null
	return $rc
}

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
		v2=()
		if [[ $format == v2 && -z $old ]]; then
			v2=(--format v2 --profile "${profiles[$((sd / ${#sets[@]} % ${#profiles[@]}))]}")
			pfx=wf$sd	# its own new folder: the model knows all
		fi
		if run_one "$W/${ex}_step01.raw" "$ver" "$mntdir/w$i" "$d" "$sd" \
			${pfx:+--prefix "$pfx"} $evict $old "${v2[@]}"; then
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
