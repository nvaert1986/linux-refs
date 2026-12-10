#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# save-baseline.sh: store a release's benchmark once (spec 012 T004,
# T011), so later releases compare against it without measuring it again:
#   tests/perf/baseline/VERSION.json          summary (compare.py --out)
#   tests/perf/baseline/VERSION.records.jsonl the raw records
#   tests/perf/baseline/VERSION.machine       where it was measured
# Stored numbers compare only on the same machine and setup; the gate's
# speed step skips a baseline from another machine (release-gate.sh).
#
# Usage: tests/perf/save-baseline.sh VERSION BENCH_DIR BZIMAGE [VM_CPUS]
#   BENCH_DIR  a finished bench.sh directory (its records.jsonl)
#   BZIMAGE    the perf kernel the records were measured with
#        tests/perf/save-baseline.sh --write [--replace] VERSION WBENCH_DIR
#   the write benchmarks (spec 039 T015): a finished wbench.sh directory
#   (summary.json, records.jsonl, machine.txt) stored as
#   VERSION-write.json, VERSION-write.records.jsonl, VERSION-write.machine;
#   only when compare.py --write reads it, both drivers have records and
#   no benchmark had a pathology. --replace: overwrite a stored write
#   baseline (the release gate's run on the release commit replaces an
#   earlier one).
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
if [[ ${1:-} == --write ]]; then
	replace=0
	shift
	[[ ${1:-} == --replace ]] && { replace=1; shift; }
	ver=${1:?usage: save-baseline.sh --write [--replace] VERSION WBENCH_DIR}
	dir=${2:?usage: save-baseline.sh --write [--replace] VERSION WBENCH_DIR}
	out=$repo/tests/perf/baseline
	for f in summary.json records.jsonl machine.txt; do
		[[ -s $dir/$f ]] || { echo "save-baseline: no $dir/$f"; exit 1; }
	done
	if ((!replace)); then
		for f in "$ver-write.json" "$ver-write.records.jsonl" "$ver-write.machine"; do
			[[ ! -e $out/$f ]] || { echo "save-baseline: $out/$f exists"; exit 1; }
		done
	fi
	python3 -I "$repo/tests/perf/compare.py" --write "$dir/summary.json" >/dev/null ||
		{ echo "save-baseline: compare.py cannot read $dir/summary.json"; exit 1; }
	python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if d.get("kind") == "write" and d.get("pathologies") == 0
         and d.get("fuse") and d.get("kernel") else 1)' "$dir/summary.json" ||
		{ echo "save-baseline: $dir: a pathology, or a driver without records"; exit 1; }
	mkdir -p "$out"
	cp "$dir/summary.json" "$out/$ver-write.json"
	cp "$dir/records.jsonl" "$out/$ver-write.records.jsonl"
	cp "$dir/machine.txt" "$out/$ver-write.machine"
	echo "save-baseline: $ver write baseline stored ($(wc -l <"$dir/records.jsonl") records)"
	exit 0
fi
ver=${1:?usage: save-baseline.sh VERSION BENCH_DIR BZIMAGE [VM_CPUS]}
dir=${2:?usage: save-baseline.sh VERSION BENCH_DIR BZIMAGE [VM_CPUS]}
bz=${3:?usage: save-baseline.sh VERSION BENCH_DIR BZIMAGE [VM_CPUS]}
cpus=${4:-0,2,4,6}
out=$repo/tests/perf/baseline
rec=$dir/records.jsonl

[[ -s $rec ]] || { echo "save-baseline: no records in $rec"; exit 1; }
for f in "$ver.json" "$ver.records.jsonl" "$ver.machine"; do
	[[ ! -e $out/$f ]] || { echo "save-baseline: $out/$f exists"; exit 1; }
done
mkdir -p "$out"
python3 -I "$repo/tests/perf/compare.py" --out "$out/$ver.json" "$rec"
cp "$rec" "$out/$ver.records.jsonl"
"$repo/tests/perf/machine.sh" "$bz" "$cpus" >"$out/$ver.machine"
echo "save-baseline: $ver stored ($(wc -l <"$rec") records)"
