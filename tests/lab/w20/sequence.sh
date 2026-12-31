#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# sequence.sh: a sequence of Windows steps on one volume (spec 029 part E,
# T022, SC-002): each step is generated (step.py gen, its own top folder
# s<i>), applied by the volume's own Windows (wincheck.sh --step), and the
# volume Windows leaves is the next step's input. After every step
# compare.py checks Windows (events, refsutil), our strict checker, our
# reader against Windows' scan, and the model's expected state against
# Windows' scan after the step. Until the writer exists (spec 030) every
# step is a Windows step; L steps follow with it.
#
# On ReFS 1.1 and 1.2 (spec 057 T091, T092) a step is a turn of both sides in
# one folder, /rt: Linux writes first (fuse-e2e.sh, or the kernel driver in the
# test VM, write-step-itest.sh), then Windows checks the volume, reads every
# file, compares it with ours and goes on with the same files and folders. The
# names, sizes and contents of the whole volume are followed by one model
# over all steps of both sides, which every scan has to equal. After
# every turn the volume must be native (native1x.py) with a clean payload in both
# checkpoints. One turn is one start of Windows.
#
# Usage: sequence.sh IMAGE --steps N --seed S [--ops M] [--max-size BYTES]
#                    [--out DIR] [--tools DIR]
#                    [--linux fuse|kernel:BZIMAGE] [--usn] [--keep]   (1.x only)
#   --usn   the volume has a change journal: Windows' list of it against ours,
#           before and after Windows' step
#   --keep  keep the volumes of every turn (default: the last one)
#   WINCHECK=PROGRAM in the environment: instead of wincheck.sh (rehearsals)
#   DISK_FULL (default 88): stop before a turn when the file system of --out is
#           used to this percentage; a volume may take MAX_MIB (default 512)
# Exit: 0 every step passed, 1 a step failed (the sequence stops there),
#       2 usage, 3 no room.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
B="$ROOT/userspace/build"
WINCHECK=${WINCHECK:-$HERE/wincheck.sh}

usage() {
	sed -n '/^# Usage:/,/^# Exit:/p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

[[ $# -ge 1 && $1 != -* ]] || usage
image=$1
shift
steps="" seed="" ops=20 max_size=262144 out="" linux=fuse usn=0 keep=0
while [[ $# -gt 0 ]]; do
	case $1 in
	--steps) steps=${2:-}; shift ;;
	--seed) seed=${2:-}; shift ;;
	--ops) ops=${2:-}; shift ;;
	--max-size) max_size=${2:-}; shift ;;
	--out) out=${2:-}; shift ;;
	--tools) B=${2:-}; shift ;;
	--linux) linux=${2:-}; shift ;;
	--usn) usn=1 ;;
	--keep) keep=1 ;;
	*) usage ;;
	esac
	shift
done
[[ $steps =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ && $ops =~ ^[0-9]+$ &&
   $max_size =~ ^[0-9]+$ && -r $image ]] || usage

ver=$("$B/refs-info" --json "$image" 2>/dev/null | jq -r '.version // empty')
case $ver in
3.4 | 3.7 | 3.14) ;;
1.1 | 1.2)
	case $linux in
	fuse) [[ -x $B/refs-fuse ]] || usage ;;
	kernel:*) [[ -f ${linux#kernel:} ]] || usage ;;
	*) usage ;;
	esac
	;;
*) echo "sequence: $image: ReFS ${ver:-?}: no Windows oracle (1.1, 1.2, 3.4, 3.7, 3.14)" >&2
   exit 2 ;;
esac
out=${out:-/mnt/vm/linux-refs/w20seq/$(date -u +%Y%m%dT%H%M%SZ)-$(basename "$image" | tr -c 'A-Za-z0-9._\n-' _)}
mkdir -p "$out" || exit 2

cur=$image
summary="$out/sequence.tsv"
printf 'step\tresult\trun\n' >"$summary"

# --- turns of Linux and Windows on 1.x --------------------------------------
if [[ $ver == 1.* ]]; then
	py=(python3 -I)
	mnt=$out/mnt
	mkdir -p "$mnt" || exit 2
	trap 'rmdir "$mnt" 2>/dev/null' EXIT

	scan() { # scan IMAGE OUT: what our reader finds, streams included
		"${py[@]}" "$HERE/listing.py" --tools "$B" "$1" >"$2"
	}
	# end the sequence: TURN WHAT
	failed() {
		printf '%d\t%s\t%s\n' "$1" "$2" "$out" >>"$summary"
		echo "sequence: turn $1: $2 ($out)" >&2
		exit 1
	}
	# room for one more turn, and no volume that was written in full
	room() {
		local used mib
		used=$(df --output=pcent "$out" | tail -1 | tr -dc 0-9)
		mib=$(($(du -B1 "$(readlink -f "$1")" | cut -f1) >> 20))
		((used < ${DISK_FULL:-88})) ||
			{ echo "sequence: $out is on a file system that is $used % full: stopped" >&2; exit 3; }
		((mib <= ${MAX_MIB:-512})) ||
			{ echo "sequence: $1 takes $mib MiB, more than ${MAX_MIB:-512}: stopped" >&2; exit 3; }
	}
	# the next step below /rt, after all steps so far: SEED FILE
	next_step() {
		local a=() f
		for f in "${done_steps[@]}"; do a+=(--after "$f"); done
		"${py[@]}" "$HERE/step.py" gen --seed "$1" --ops "$ops" --version "$ver" \
			--max-size "$max_size" --prefix rt "${a[@]}" >"$2"
	}
	model() { # model OUT: all steps so far on the first volume
		if ((${#done_steps[@]})); then
			"${py[@]}" "$HERE/step.py" model "$out/start.json" "${done_steps[@]}" \
				--version "$ver" >"$1"
		else
			cp "$out/start.json" "$1"
		fi
	}
	# equal A B: two manifests, streams and attributes included
	equal() {
		(cd "$HERE" && "${py[@]}" - "$1" "$2" <<-'EOF'
			import json, sys
			sys.path.insert(0, ".")
			import step
			d = step.compare_manifests(*(json.load(open(p)) for p in sys.argv[1:]))
			print("%d differences" % len(d), *d[:20], sep="\n")
			sys.exit(1 if d else 0)
		EOF
		)
	}
	journal() { # journal RUN WHICH IMAGE: Windows' list against refs-usn's
		local d=$1/usn-$2
		mkdir -p "$d" && ln -sf "$(readlink -f "$3")" "$d/v.raw" &&
			cp "$1/$2.usn.csv" "$d/v.usn.csv" &&
			"${py[@]}" "$ROOT/tests/lab/usn-check.py" --tool "$B/refs-usn" "$d" \
				>"$d.txt" 2>&1
	}

	image=$(readlink -f "$image")
	out=$(cd "$out" && pwd)
	mnt=$out/mnt cur=$image summary=$out/sequence.tsv
	done_steps=()
	scan "$cur" "$out/start.json" || failed 0 "the first scan failed"
	for ((i = 1; i <= steps; i++)); do
		room "$cur"
		echo "sequence: turn $i of $steps (ReFS $ver, Linux: ${linux%%:*})"
		l=$out/linux$i run=$out/run$i
		mkdir -p "$l"
		next_step $((seed + 2 * i - 1)) "$l/step.txt" || failed $i "no step for Linux"
		if [[ $linux == fuse ]]; then
			"$ROOT/tests/lab/w21/fuse-e2e.sh" --image "$cur" --version "$ver" \
				--mnt "$mnt" --out "$l" --step "$l/step.txt" --tools "$B" --keep \
				>"$l/log.txt" 2>&1 || failed $i "Linux failed: $l/checks.txt"
			r=$l
		else
			# a set of one volume; its folder begins with the version
			mkdir -p "$l/set/$ver-rt/step-run"
			ln -sfn "$(readlink -f "$cur")" "$l/set/$ver-rt/seed.raw"
			cp "$l/step.txt" "$l/set/$ver-rt/step-run/"
			echo "refs-fuse: not run" >"$l/set/$ver-rt/step-run/summary.txt"
			scan "$cur" "$l/set/$ver-rt/step-run/before.json" ||
				failed $i "the scan before the step failed"
			REFS_TOOLS=$B REFS_NO_KUNIT=1 \
				REFS_APPEND="kunit.enable=0 ${REFS_APPEND:-}" \
				"${KERNEL_STEP:-$ROOT/tests/kernel/write-step-itest.sh}" \
				"${linux#kernel:}" --mnt "$mnt" --set "$l/set" --out "$l/vm" --keep \
				>"$l/log.txt" 2>&1 || failed $i "Linux failed: $l/log.txt"
			r=$l/vm/$ver-rt
		fi
		done_steps+=("$r/expected.json.step")
		model "$l/model.json" 2>"$l/model.txt" || failed $i "the model refused the Linux step"
		scan "$r/volume.raw" "$l/listing.json" || failed $i "we cannot read $r/volume.raw"
		equal "$l/model.json" "$l/listing.json" >"$l/model.txt" ||
			failed $i "our volume is not the model's: $l/model.txt"

		# Windows: reads all of it, then its own step
		next_step $((seed + 2 * i)) "$out/windows$i.txt" || failed $i "no step for Windows"
		u=()
		((usn)) && u=(--usn)
		"$WINCHECK" "$r/volume.raw" --step "$out/windows$i.txt" \
			--expected "$l/listing.json" --out "$run" "${u[@]}" </dev/null ||
			failed $i "Windows failed: $run/result.json"
		done_steps+=("$out/windows$i.txt")
		model "$run/expected-after.json" || failed $i "the model refused the Windows step"
		"${py[@]}" "$HERE/compare.py" "$run" --before "$r/volume.raw" --build "$B" \
			--expected "$l/model.json" --expected-after "$run/expected-after.json" ||
			failed $i "the comparison failed: $run/report.md"
		grep -q 'clean payload \[True, True\]' "$run/native.txt" ||
			failed $i "no clean payload after Windows: $run/native.txt"
		if ((usn)); then
			journal "$run" before "$r/volume.raw" || failed $i "the journal differs: $run/usn-before.txt"
			journal "$run" after "$run/after.raw" || failed $i "the journal differs: $run/usn-after.txt"
		fi
		# our reader on what Windows left, streams included
		scan "$run/after.raw" "$run/linux-after.json" || failed $i "we cannot read $run/after.raw"
		equal "$run/expected-after.json" "$run/linux-after.json" >"$run/linux-after.txt" ||
			failed $i "we read it otherwise: $run/linux-after.txt"
		room "$run/after.raw"
		printf '%d\tpass\t%s\n' "$i" "$run" >>"$summary"
		if ((!keep)); then
			rm -f -- "$r/volume.raw"
			[[ $cur == "$image" ]] || rm -f -- "$cur"
		fi
		cur=$run/after.raw
	done
	echo "$cur" >"$out/last"
	echo "sequence: $steps turns passed ($summary)"
	exit 0
fi

for ((i = 1; i <= steps; i++)); do
	st="$out/step$i.txt"
	run="$out/run$i"
	python3 -I "$HERE/step.py" gen --seed $((seed + i)) --ops "$ops" \
		--version "$ver" --max-size "$max_size" --prefix "s$i" >"$st" ||
		{ echo "sequence: step $i: generation failed" >&2; exit 1; }
	echo "sequence: step $i of $steps (ReFS $ver)"
	if ! "$WINCHECK" "$cur" --step "$st" --out "$run"; then
		printf '%d\tguest failed\t%s\n' "$i" "$run" >>"$summary"
		echo "sequence: step $i: the Windows run did not complete ($run)" >&2
		exit 1
	fi
	python3 -I "$HERE/step.py" model "$run/manifest-ro.json" "$st" \
		--version "$ver" >"$run/expected-after.json" ||
		{ echo "sequence: step $i: the model refused the step" >&2; exit 1; }
	if python3 -I "$HERE/compare.py" "$run" --before "$cur" \
		--expected-after "$run/expected-after.json"; then
		printf '%d\tpass\t%s\n' "$i" "$run" >>"$summary"
	else
		printf '%d\tfail\t%s\n' "$i" "$run" >>"$summary"
		echo "sequence: step $i failed: $run/report.md" >&2
		exit 1
	fi
	cur="$run/after.raw"
done
echo "sequence: $steps steps passed ($summary)"
