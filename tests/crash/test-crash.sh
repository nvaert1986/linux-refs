#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# test-crash.sh: tests of the crash harness that need no VM (spec 029 part
# F, T023 to T025). Builds logdev and the crashlog variant of the tools
# (B=build/crashlog), runs the unit tests of the Python side and of logdev,
# then records mkfs.refs through the crashlog device layer and replays,
# cuts and checks that log with crash-run.sh.
#
# What it cannot test yet: a writer that changes a volume after mkfs.refs
# (refs-fuse is read-only in 2.0, so there is no step to cut and no
# operation to find old or new on a real volume); the operation states are
# covered by opstate.py's unit tests and by a no-write step here.
#
# Usage: tests/crash/test-crash.sh [-j N]    (TMPDIR for the scratch folder)
# Exit status: 0 all passed, 1 a check failed.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
jobs=${2:-20}
[[ ${1:-} == -j ]] || jobs=20
cl=$repo/userspace/build/crashlog
py=(python3 -I)
fail=0
work=$(mktemp -d "${TMPDIR:-/tmp}/crash-test.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
SIZE=1207959552		# the smallest volume mkfs.refs makes

ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
check() { # check DESCRIPTION COMMAND...
	local d=$1
	shift
	if "$@" >"$work/out.txt" 2>&1; then ok "$d"; else bad "$d"; tail -5 "$work/out.txt"; fi
}
refuse() { # refuse DESCRIPTION COMMAND... (must fail)
	local d=$1
	shift
	if "$@" >"$work/out.txt" 2>&1; then bad "$d (it passed)"; else ok "$d"; fi
}

echo "== build"
nice -n 19 ionice -c3 make -C "$here" >"$work/build.txt" 2>&1 ||
	{ tail -20 "$work/build.txt"; exit 1; }
nice -n 19 ionice -c3 make -C "$repo/userspace" -j"$jobs" B=build/crashlog \
	CFLAGS="-O2 -g -DREFS_TEST_WRITE_LOG" tools >"$work/build.txt" 2>&1 ||
	{ tail -20 "$work/build.txt"; exit 1; }

echo "== unit tests"
check "replay, cuts, loss, points, operation states" \
	"${py[@]}" "$here/test_crash.py"
check "logdev: NBD protocol, qemu-io, markers, kill" \
	"${py[@]}" "$here/test_logdev.py"

echo "== the crashlog device layer (mkfs.refs)"
for v in 3.14 3.4; do
	d=$work/v$v
	mkdir -p "$d"
	img=$d/vol.img
	log=$d/mkfs.wlog
	blank=$d/blank.img
	truncate -s $SIZE "$blank"
	refuse "$v: no REFS_WRITE_LOG: writing refused" \
		"$cl/mkfs.refs" -q -V "$v" --size $SIZE "$img"
	[[ ! -s $img ]] && ok "$v: ... and nothing written" || bad "$v: image written without a log"
	check "$v: mkfs.refs records a log" \
		env REFS_WRITE_LOG="$log" "$cl/mkfs.refs" -q -V "$v" --size $SIZE "$img"
	refuse "$v: an existing log is never overwritten" \
		env REFS_WRITE_LOG="$log" "$cl/mkfs.refs" -q -f -V "$v" "$img"
	info=$("${py[@]}" "$here/replay.py" info "$log" --json)
	"${py[@]}" -c '
import json, sys
i = json.loads(sys.argv[1])
assert i["complete"] and i["writes"] > 10 and i["flushes"] >= 3, i
' "$info" && ok "$v: the log is complete, with writes and flushes" ||
		bad "$v: log content: $info"
	"${py[@]}" "$here/replay.py" cut "$blank" "$log" --out "$d/full.img" \
		--loss none >/dev/null
	if cmp -s "$d/full.img" "$img"; then
		ok "$v: replaying the whole log gives the image mkfs.refs wrote"
	else
		bad "$v: replay differs from the written image"
	fi
	check "$v: the replayed image passes refs-info --check --strict" \
		"$cl/refs-info" --check --strict "$d/full.img"

	# a power cut before the volume is whole: refused by our reader
	nev=$(echo "$info" | "${py[@]}" -c 'import json,sys; print(json.load(sys.stdin)["events"])')
	"${py[@]}" "$here/replay.py" cut "$blank" "$log" --out "$d/early.img" \
		--cut $((nev / 2)) --loss none >/dev/null
	refuse "$v: a cut in the middle of mkfs.refs is not accepted" \
		"$cl/refs-info" --check --strict "$d/early.img"

	# crash-run: the whole log, then every cut
	check "$v: crash-run, whole log" \
		"$here/crash-run.sh" --image "$blank" --log "$log" --out "$d/run0" \
		--cuts 0 --tools "$cl"
	refuse "$v: crash-run reports failing cuts (all cuts, mkfs.refs not whole)" \
		"$here/crash-run.sh" --image "$blank" --log "$log" --out "$d/run1" \
		--cuts $((nev + 1)) --seed 2 --tools "$cl"
	grep -q "^$nev	2	pass" "$d/run1/results.tsv" && ok "$v: the full cut passed" ||
		bad "$v: full cut not passed in results.tsv"
	grep -q "^0	2	fail" "$d/run1/results.tsv" && ok "$v: cut 0 (a blank disk) failed" ||
		bad "$v: cut 0 not failed in results.tsv"
	check "$v: crash-run --from-cut skips the cuts before the volume" \
		"$here/crash-run.sh" --image "$blank" --log "$log" --out "$d/run2" \
		--cuts 0 --from-cut "$nev" --tools "$cl"
	# repeatable: same seed, same results and same bytes
	for r in a b; do
		"$here/crash-run.sh" --image "$blank" --log "$log" --out "$d/rep$r" \
			--cuts 10 --seed 9 --keep --tools "$cl" >/dev/null 2>&1
		(cd "$d/rep$r" && sha256sum cut-*/image.img results.tsv | sort -k2) >"$d/rep$r.sum"
	done
	if [[ -s $d/repa.sum ]] && cmp -s "$d/repa.sum" "$d/repb.sum"; then
		ok "$v: the same seed gives the same cuts, images and results"
	else
		bad "$v: runs with one seed differ"
	fi
	rm -f "$d/blank.img" "$d/full.img" "$d/early.img"
	rm -rf "$d/run1" "$d/repa" "$d/repb"

	echo "== crash-run on a whole volume ($v)"
	printf 'step v1 seed=3\nsync\n' >"$d/s.step"
	cat >"$d/ops.json" <<'JSON'
[{"index": 0, "op": "sync", "args": {}, "start_ns": 1, "end_ns": 2, "return": "ok"}]
JSON
	"${py[@]}" "$here/synth.py" rewrite "$img" "$d/rewrite.wlog" --off 0 --len 4096
	"${py[@]}" "$here/synth.py" flip "$img" "$d/flip.wlog" --off 3
	check "$v: a write that changes nothing passes (strict, reader, operations)" \
		"$here/crash-run.sh" --image "$img" --log "$d/rewrite.wlog" --out "$d/r1" \
		--cuts 0 --step "$d/s.step" --ops "$d/ops.json" --version "$v" --tools "$cl"
	refuse "$v: a flipped byte of the boot sector fails the run" \
		"$here/crash-run.sh" --image "$img" --log "$d/flip.wlog" --out "$d/r2" \
		--cuts 0 --step "$d/s.step" --ops "$d/ops.json" --version "$v" --tools "$cl"
	grep -q "strict=FAIL reader=FAIL" "$d/r2/report.txt" &&
		ok "$v: ... both the strict checker and the reader report it" ||
		bad "$v: flipped byte: $(cat "$d/r2/report.txt")"
	rm -f "$img"
done

echo "== release builds carry no write log"
for t in mkfs.refs refs-fuse refs-info; do
	f=$repo/userspace/build/$t
	[[ -f $f ]] || continue
	if grep -q REFS_WRITE_LOG "$f"; then bad "$t has the crashlog device layer"
	else ok "$t has no crashlog device layer"; fi
done
grep -q REFS_WRITE_LOG "$cl/mkfs.refs" && ok "the crashlog build has it" ||
	bad "the crashlog build lacks REFS_WRITE_LOG"

((fail)) && echo "test-crash: FAILED" || echo "test-crash: all passed"
exit "$fail"
