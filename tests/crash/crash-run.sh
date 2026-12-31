#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# crash-run.sh: replay power cuts of a write log and check every result
# (spec 029 part F, T025).
#
# Usage: crash-run.sh --image SEED --log LOG --out DIR [options]
#   --image SEED     the image as it was before the writer ran (kept intact)
#   --log LOG        the write log of that run (logdev or the crashlog build)
#   --out DIR        results: DIR/cut-N/*.txt, DIR/results.tsv, DIR/report.txt
#   --cuts K         how many cut points (default 20; seeded, see replay.py
#                    points); 0: only the full log
#   --seed S         seed of the cut points and of every loss (default 1);
#                    the same seed, log and image give the same run
#   --loss L         none, drop or tear (default tear, see replay.py)
#   --points P       the cuts instead of --cuts: "flushes" (one after every
#                    flush of the log: each commit's image with --loss none,
#                    spec 044 FR-027) or a comma-separated list
#   --from-cut N     skip cuts below N (a writer that has not made its
#                    volume yet, e.g. mkfs.refs, has nothing to check there)
#   --step STEP --ops OPS.json --version V [--before MANIFEST]
#                    the step the writer ran, the executor's ops.json of the
#                    run and the ReFS version: per operation, whether the
#                    old or the new state is seen (opstate.py); MANIFEST is
#                    the manifest of SEED (default: made from SEED here)
#   --data-in-place  file contents are not compared per operation (plain
#                    data is overwritten in place, opstate.py)
#   --no-readonly    the read-only attribute is not compared (opstate.py)
#   --unmounted      the log ends with a clean unmount: on ReFS 1.x the whole
#                    log must leave the clean payload in both checkpoints
#   --tools DIR      refs-info and refs-extract (default userspace/build, or
#                    REFS_TOOLS)
#   --keep           keep every cut image and its extraction
#   --members M0,M1,... --logs L0,L1,...
#                    instead of --image and --log (spec 056 T016): the
#                    member disks of a Storage Spaces space as they were
#                    before the run and one logdev log per member; each cut
#                    is made on every member by the host clock (replay.py
#                    cut-members), the space is then set up read-write once
#                    (sspaces-export --read-write --once and one connection:
#                    the resync of linux-storage-spaces) and exported
#                    read-only into the image the checks read. Needs
#                    SSPACES_DIR (its tools built) and qemu-img.
#
# For each cut: the image after the cut, `refs-info --check --strict`, the
# reader (refs-extract of the whole volume, scanned into a manifest) and, with
# --step, the state of every operation; on ReFS 1.1 and 1.2 also the payload
# words of the checkpoints (payload1x.py, spec 057 CR-2). A cut passes when
# all of them accept it. The log is made by recording a writer: the kernel driver in a QEMU
# test VM behind logdev, or a tool built with B=build/crashlog (README.md).
# Exit status: 0 every cut passed, 1 a cut failed, 2 usage or a tool missing.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
w20=$repo/tests/lab/w20
tools=${REFS_TOOLS:-$repo/userspace/build}
image= log= out= step= ops= version= before= members= logs=
cuts=20 seed=1 loss=tear from=0 keep=0 dip=() given= unmounted=()

die() { echo "crash-run: $*" >&2; exit 2; }

while (($#)); do
	case $1 in
	--image) image=${2:?}; shift ;;
	--log) log=${2:?}; shift ;;
	--members) members=${2:?}; shift ;;
	--logs) logs=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--cuts) cuts=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	--loss) loss=${2:?}; shift ;;
	--from-cut) from=${2:?}; shift ;;
	--points) given=${2:?}; shift ;;
	--step) step=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	--version) version=${2:?}; shift ;;
	--before) before=${2:?}; shift ;;
	--tools) tools=${2:?}; shift ;;
	--keep) keep=1 ;;
	--data-in-place) dip+=(--data-in-place) ;;
	--unmounted) unmounted=(--unmounted) ;;
	--no-readonly) dip+=(--no-readonly) ;;
	-h | --help) sed -n '3,51p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
mimgs=() mlogs=()
if [[ -n $members$logs ]]; then
	[[ -z $image$log ]] || die "--members/--logs or --image/--log, not both"
	IFS=, read -r -a mimgs <<<"$members"
	IFS=, read -r -a mlogs <<<"$logs"
	((${#mimgs[@]} && ${#mimgs[@]} == ${#mlogs[@]})) ||
		die "--members and --logs: one log per member"
	ss=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces}
	for t in "$ss/build/sspaces-export" qemu-img; do
		command -v "$t" >/dev/null || die "$t is missing"
	done
	[[ -n $out ]] || die "--out is required"
else
	[[ -f $image && -f $log && -n $out ]] || die "--image, --log and --out are required (see --help)"
fi
[[ $cuts =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ && $from =~ ^[0-9]+$ ]] ||
	die "--cuts, --seed and --from-cut are numbers"
case $loss in none | drop | tear) ;; *) die "--loss is none, drop or tear" ;; esac
if [[ -n $step$ops$version ]]; then
	[[ -f $step && -f $ops && -n $version ]] ||
		die "--step, --ops and --version go together"
fi
for t in refs-info refs-extract; do
	[[ -x $tools/$t ]] || die "$tools/$t not found (make tools, or --tools)"
done
mkdir -p "$out" || die "cannot create $out"
py=(python3 -I)

if ((${#mimgs[@]})); then
	nev=$("${py[@]}" -c 'import sys; sys.path.insert(0, sys.argv[1]); import replay; print(len(replay.MergedLog(sys.argv[2:]).events))' \
		"$here" "${mlogs[@]}") || die "unusable member logs"
	if [[ $given == flushes ]]; then
		points=$("${py[@]}" "$here/replay.py" points-members "${mlogs[@]}" --flushes)
	elif [[ -n $given ]]; then
		points=${given//,/ }
	elif ((cuts == 0)); then
		points=$nev
	else
		points=$("${py[@]}" "$here/replay.py" points-members "${mlogs[@]}" \
			--count "$cuts" --seed "$seed")
	fi || die "no cut points"
elif ! nev=$("${py[@]}" "$here/replay.py" info "$log" --json | "${py[@]}" -c \
	'import json,sys; print(json.load(sys.stdin)["events"])'); then
	die "unusable log $log"
elif [[ $given == flushes ]]; then
	points=$("${py[@]}" "$here/replay.py" points "$log" --flushes) ||
		die "no cut points"
elif [[ -n $given ]]; then
	points=${given//,/ }
elif ((cuts == 0)); then
	points=$nev
else
	points=$("${py[@]}" "$here/replay.py" points "$log" --count "$cuts" --seed "$seed") ||
		die "no cut points"
fi

# the reader: the whole volume extracted, scanned into a manifest
reader() { # reader IMAGE WORKDIR MANIFEST
	local img=$1 dir=$2 man=$3
	rm -rf "$dir"
	mkdir -p "$dir" &&
		"$tools/refs-extract" "$img" / "$dir" >"$dir.txt" 2>&1 || return 1
	"${py[@]}" "$w20/scan.py" "$dir" >"$man" 2>>"$dir.txt" || return 1
}

# spec 056 T016: the members after a cut, resynced by one read-write
# setup of linux-storage-spaces, then the space copied read-only to IMAGE
space_image() { # space_image DIR IMAGE MEMBER...
	local dir=$1 img=$2 sock=$1/space.sock pid
	shift 2
	rm -f "$sock" "$img"
	"$ss/build/sspaces-export" --read-write --once --socket "$sock" "$@" \
		>"$dir/resync.txt" 2>&1 &
	pid=$!
	for _ in $(seq 40); do [ -S "$sock" ] && break; sleep 0.5; done
	[ -S "$sock" ] && qemu-img info "nbd+unix:///?socket=$sock" >/dev/null 2>&1
	wait "$pid" || return 1
	rm -f "$sock"
	"$ss/build/sspaces-export" --once --socket "$sock" "$@" \
		>>"$dir/resync.txt" 2>&1 &
	pid=$!
	for _ in $(seq 40); do [ -S "$sock" ] && break; sleep 0.5; done
	qemu-img convert -f raw -O raw "nbd+unix:///?socket=$sock" "$img" \
		>>"$dir/resync.txt" 2>&1 || { kill "$pid"; wait "$pid"; return 1; }
	wait "$pid"
}

if ((${#mimgs[@]})) && [[ -n $step && -z $before ]]; then
	mkdir -p "$out/before"
	space_image "$out/before" "$out/before/image.img" "${mimgs[@]}" ||
		die "the seed members cannot be exported (see $out/before/resync.txt)"
	image=$out/before/image.img
fi
if [[ -n $step && -z $before ]]; then
	before=$out/before.json
	reader "$image" "$out/before-extract" "$before" ||
		die "the reader cannot read the seed image (see $out/before-extract.txt)"
	rm -rf "$out/before-extract"
fi

# ReFS 1.x (VBR +0x28, F-V1X-001): the payload words are checked too; not of
# a space, whose members have the log
v1x=0
if ((!${#mimgs[@]})) &&
	[[ $(od -An -tx1 -j3 -N4 "$image" | tr -d ' ') == 52654653 ]]; then
	v1x=$(($(od -An -tu1 -j40 -N1 "$image")))
fi

: >"$out/results.tsv"
: >"$out/report.txt"
fail=0 total=0
for n in $points; do
	((n < from)) && continue
	total=$((total + 1))
	d=$out/cut-$n
	rm -rf "$d"
	mkdir -p "$d"
	img=$d/image.img
	status=()
	cutarg=(--log "$log" --cut "$n")
	if ((${#mimgs[@]})); then
		# the cut on every member, the resync, the space as one image
		if "${py[@]}" "$here/replay.py" cut-members --images "${mimgs[@]}" \
			--logs "${mlogs[@]}" --outdir "$d/members" --cut "$n" \
			--seed "$seed" --loss "$loss" >"$d/replay.json" 2>"$d/replay.txt" &&
			space_image "$d" "$img" "$d"/members/m*.raw; then
			ct=$("${py[@]}" -c 'import json,sys; t=json.load(open(sys.argv[1]))["cut_time"]; print("" if t is None else t)' "$d/replay.json")
			cutarg=()
			[[ -n $ct ]] && cutarg=(--cut-time "$ct")
			((keep)) || rm -rf "$d/members"
		else
			echo "replay or resync failed" >>"$d/replay.txt"
			false
		fi
	else
		"${py[@]}" "$here/replay.py" cut "$image" "$log" --out "$img" \
			--cut "$n" --seed "$seed" --loss "$loss" >"$d/replay.json" 2>"$d/replay.txt"
	fi
	if (($? != 0)); then
		status+=("replay=FAIL")
		echo "cut $n: ${status[*]}" | tee -a "$out/report.txt"
		printf '%s\t%s\t%s\t%s\t%s\n' "$n" "$seed" fail - - >>"$out/results.tsv"
		fail=1
		continue
	fi
	strict=ok reader=ok opsr=-
	"$tools/refs-info" --check --strict "$img" >"$d/strict.txt" 2>&1 || strict=FAIL
	reader "$img" "$d/extract" "$d/observed.json" || reader=FAIL
	if [[ -n $step && $reader == ok ]]; then
		if "${py[@]}" "$here/opstate.py" classify --step "$step" --ops "$ops" \
			--before "$before" --observed "$d/observed.json" \
			--version "$version" "${cutarg[@]}" "${dip[@]}" \
			>"$d/ops.txt" 2>&1; then
			opsr=ok
		else
			opsr=FAIL
		fi
		summary=$(grep '^summary' "$d/ops.txt" | tail -1)
	else
		summary=
	fi
	payload=-
	if [[ $v1x == 1 ]]; then
		payload=ok
		"${py[@]}" "$here/payload1x.py" "$image" "$img" --log "$log" \
			--cut "$n" ${ops:+--ops "$ops"} "${unmounted[@]}" \
			>"$d/payload.txt" 2>&1 || payload=FAIL
	fi
	line="cut $n/$nev: strict=$strict reader=$reader"
	[[ $payload != - ]] && line+=" payload=$payload"
	[[ $opsr != - ]] && line+=" ops=$opsr (${summary#summary })"
	echo "$line" | tee -a "$out/report.txt"
	res=pass
	if [[ $strict != ok || $reader != ok || $payload == FAIL ||
	      $opsr == FAIL ]]; then
		res=fail
		fail=1
	fi
	printf '%s\t%s\t%s\t%s\t%s\n' "$n" "$seed" "$res" "$strict/$reader" "$opsr" >>"$out/results.tsv"
	if ((!keep)); then
		rm -f "$img"
		rm -rf "$d/extract"
	fi
done
passed=$(grep -c "	pass	" "$out/results.tsv")
echo "crash-run: $passed of $total cuts passed (seed $seed, loss $loss, log $nev events)" |
	tee -a "$out/report.txt"
exit "$fail"
