#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# campaign-1x.sh: the long run of the writer fuzzer on ReFS 1.1 and 1.2 (spec
# 057 T089), half of TIME for each version, on the core executor with its
# address and undefined-behaviour checks. No VM, no lock. A failure does not
# stop it: each one is made small and kept in OUT/<version>/failures.
#
# Usage: campaign-1x.sh TIME --out DIR [--rset DIR] [--workers N]
#                       [--first-seed S] [--cuts K]
# TIME: of both versions together, as 5400, 90m or 8h.
# --rset: the seeds (roundtrip-set.sh --v1x, default
# /mnt/vm/linux-refs-w21/wfuzz-1x); one that is missing stops the campaign
# before it starts. --workers: 1 to 8, default 8, on CPUs 12-19 (WFUZZ_CPUS).
# --first-seed: default 80000000, for 1.2 10,000,000 more; another campaign on
# the same code needs other seeds, the same ones give the same runs.
# --cuts: crash cuts of a run, default 8.
# Results: OUT/summary.txt; OUT/<version>/ as wfuzz.sh run makes it.
# Exit status: 0 no failure and a passed run on every seed folder that can be
# written, 1 not, 2 usage or a missing seed.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
# shellcheck source=scripts/gate-v1x.sh
. "$repo/scripts/gate-v1x.sh"
out='' rset=/mnt/vm/linux-refs-w21/wfuzz-1x workers=8 first=80000000 cuts=8
die() { echo "campaign-1x: $*" >&2; exit 2; }
case ${1:-} in
-h | --help) sed -n '3,/^# written, 1/s/^# \{0,1\}//p' "$0"; exit 0 ;;
esac
[[ ${1:-} =~ ^([1-9][0-9]*)([smh]?)$ ]] || die "TIME first, as 5400, 90m or 8h (--help)"
secs=${BASH_REMATCH[1]}
case ${BASH_REMATCH[2]} in
m) secs=$((secs * 60)) ;;
h) secs=$((secs * 3600)) ;;
esac
shift
while (($#)); do
	case $1 in
	--out) out=${2:?}; shift ;;
	--rset) rset=${2:?}; shift ;;
	--workers) workers=${2:?}; shift ;;
	--first-seed) first=${2:?}; shift ;;
	--cuts) cuts=${2:?}; shift ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
[[ -n $out ]] || die "--out"
[[ $workers =~ ^[1-8]$ ]] || die "1 to 8 workers"
[[ ! -e $out/summary.txt ]] || die "$out has a campaign already"
"$repo/tests/lab/w21/roundtrip-set.sh" --v1x --check --out "$rset" || exit 2
# wfuzz.py takes the build with the checks when it is there: it must be there,
# and of this code
make -s -C "$repo/userspace" build/refs-wstep-asan || die "no build/refs-wstep-asan"
mkdir -p "$out" || exit 2
{
	echo "campaign-1x: $secs s for 1.1 and 1.2 together, $workers workers, $cuts cuts per run"
	echo "code: $(git -C "$repo" rev-parse --short=12 HEAD), $(git -C "$repo" status --porcelain --untracked-files=no | wc -l) uncommitted changes"
} | tee "$out/summary.txt"
bad=0
for v in 1.1 1.2; do
	WFUZZ_CPUS=${WFUZZ_CPUS:-12-19} "$here/wfuzz.sh" run --out "$out/$v" \
		--rset "$rset" --versions "$v" --seconds $((secs / 2)) \
		--workers "$workers" --cuts "$cuts" \
		--first-seed $((first + (${v#1.} - 1) * 10000000)) \
		>"$out/$v.log" 2>&1
	rc=$?
	{
		echo
		echo "ReFS $v: $( ((rc)) && echo "FAILURES (exit $rc)" || echo "no failure")"
		sed -n '/^wfuzz: /,$p' "$out/$v.log"
		echo "  runs per seed folder: $(cut -f5,11 "$out/$v/runs.tsv" |
			sort | uniq -c | awk '{ printf "%s%s %s %s", s, $2, $1, $3; s = ", " }')"
		unused=$(v1x_unused "$out/$v/runs.tsv" "$v")
		[[ -z $unused ]] || echo "  no passed run on: $unused"
	} | tee -a "$out/summary.txt"
	((rc)) && bad=1
	[[ -z $(v1x_unused "$out/$v/runs.tsv" "$v") ]] || bad=1
done
exit $bad
