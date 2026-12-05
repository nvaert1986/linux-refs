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
# Usage: sequence.sh IMAGE --steps N --seed S [--ops M] [--max-size BYTES]
#                    [--out DIR]
# Exit: 0 every step passed, 1 a step failed (the sequence stops there),
#       2 usage.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
B="$ROOT/userspace/build"

usage() {
	sed -n '/^# Usage:/,/^# Exit:/p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

[[ $# -ge 1 && $1 != -* ]] || usage
image=$1
shift
steps="" seed="" ops=20 max_size=262144 out=""
while [[ $# -gt 0 ]]; do
	case $1 in
	--steps) steps=${2:-}; shift ;;
	--seed) seed=${2:-}; shift ;;
	--ops) ops=${2:-}; shift ;;
	--max-size) max_size=${2:-}; shift ;;
	--out) out=${2:-}; shift ;;
	*) usage ;;
	esac
	shift
done
[[ $steps =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ && $ops =~ ^[0-9]+$ &&
   $max_size =~ ^[0-9]+$ && -r $image ]] || usage

ver=$("$B/refs-info" --json "$image" 2>/dev/null | jq -r '.version // empty')
case $ver in
3.4 | 3.7 | 3.14) ;;
*) echo "sequence: $image: ReFS ${ver:-?}: no Windows oracle (3.4, 3.7, 3.14)" >&2
   exit 2 ;;
esac
out=${out:-/mnt/vm/linux-refs/w20seq/$(date -u +%Y%m%dT%H%M%SZ)-$(basename "$image" | tr -c 'A-Za-z0-9._\n-' _)}
mkdir -p "$out" || exit 2

cur=$image
summary="$out/sequence.tsv"
printf 'step\tresult\trun\n' >"$summary"
for ((i = 1; i <= steps; i++)); do
	st="$out/step$i.txt"
	run="$out/run$i"
	python3 -I "$HERE/step.py" gen --seed $((seed + i)) --ops "$ops" \
		--version "$ver" --max-size "$max_size" --prefix "s$i" >"$st" ||
		{ echo "sequence: step $i: generation failed" >&2; exit 1; }
	echo "sequence: step $i of $steps (ReFS $ver)"
	if ! "$HERE/wincheck.sh" "$cur" --step "$st" --out "$run"; then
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
