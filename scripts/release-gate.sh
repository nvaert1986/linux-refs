#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# release-gate.sh: the 1.0 release gate (spec 010 T010), in parts the
# owner starts one by one ("continue"), each about 1 to 2 hours:
#
#   checks       make quality, test, itest (from 1.5 with the older
#                checkpoint and refs-recover on cache/forensics),
#                itest-containers (1.5), itest-large;
#                every kernel built (6.18, 6.18.64, 7.0.14, 7.3.5, 7.4 built in
#                and as a module; 6.18.64 kasan and fuzz); REFS_FS_FUZZ off
#                in every release configuration; lab passes: 6.18 batch a,
#                6.18.64/7.0.14/7.3.5/7.4 all batches, the modules batch a, KASAN
#                all batches (panic_on_warn)
#                The userspace checks run on the harness CPUs side by side
#                with the kernel work: the four versions build side by side,
#                then the lab passes run LABVMS VMs at a time.
#   segment N    fuzzing, N = 1 to 4: a quarter of the kernel campaign (the
#                fuzz_open corpus + 40,000 mutated volumes on the KASAN
#                kernel, the same + 40,000 more on the fuzz kernel; VMS VMs
#                per kernel) and in parallel the userspace harnesses of
#                that segment (one at a time, 8 workers on CPUs 12-19)
#   short        a fix release's fuzzing (owner 2026-12-24, 1.6.2): the
#                harnesses that reach the changed code (SHORT) and the
#                first quarter of the kernel campaign, instead of the four
#                segments
#   spaces       ReFS on Storage Spaces (specs 019, 020; from 1.4): the
#                linux-storage-spaces tools (SSPACES_DIR), make
#                itest-spaces, the kernel driver on the exported spaces
#                (itest-spaces-kernel.sh), the device-mapper kernels
#                (VERSION-KIND-dm) and itest-spaces-dm.sh; after checks
#                (it uses the kernels checks builds)
#   all          checks, spaces, then segments 1 to 4, up to the first
#                failure (parts that passed before on this commit, or
#                segments carried over with --fuzz-from, are skipped)
#   status       which parts passed on which commit
#
# The gate passes when "checks", "spaces" and segments 1 to 4 passed on the
# same commit (the HEAD of the repository; a change means running them
# again). --fuzz-from REV (owner 2026-11-25, release 1.4): segments that
# passed on the gate commit REV count for this commit too, but only when
# everything the segments test is byte-identical between REV and HEAD
# (fs/, userspace/, fuzz/, tests/kernel/campaign.sh,
# scripts/kernel-integrate.sh; only userspace/Makefile's VERSION line may
# differ, and userspace/tests, which the segments do not run); status says
# so per segment.
# Results: /mnt/vm/linux-refs-gate/<commit>/ (one .md report per part).
#
# Options (before the part): --quick (small sizes, for a dry run),
# --utime SEC (each harness, default 1980 = 33 min), --count N (mutated
# volumes per kernel, default 40000: about as long as the harnesses with
# 3 VMs per kernel on 6 cores), --vms N (campaign VMs per kernel, default
# 3), --labvms N (lab-pass VMs at a time in checks, default 3), --bjobs N
# (make -j of each kernel build, default 6; four build side by side),
# --workers N (default 8), --ucpus LIST (default 12-19),
# --vmcpus LIST (the test VMs' CPUs, default 0-7; without hyperthread
# siblings on the owner's laptop: 0,2,4,6,8,10).
# Exit status: 0 the part passed, 1 it failed, 2 usage.
set -uo pipefail
opts=("$@")	# for "all": the options again, without the part
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo" || exit 2
quick=0 utime=1980 count=40000 vms=3 workers=8 ucpus=12-19 labvms=3 bjobs=6
fuzz_from=
while [[ ${1:-} == --* ]]; do
	case $1 in
	--quick) quick=1 utime=60 count=96 ;;
	--utime) utime=$2; shift ;;
	--count) count=$2; shift ;;
	--vms) vms=$2; shift ;;
	--labvms) labvms=$2; shift ;;
	--bjobs) bjobs=$2; shift ;;
	--workers) workers=$2; shift ;;
	--ucpus) ucpus=$2; shift ;;
	--vmcpus) export REFS_VM_CPUS=$2; shift ;;
	--fuzz-from) fuzz_from=$2; shift ;;
	*) echo "release-gate: unknown option $1"; exit 2 ;;
	esac
	shift
done
opts=("${opts[@]:0:${#opts[@]}-$#}")
part=${1:-}
commit=$(git rev-parse --short=12 HEAD)
dirty=$(git status --porcelain --untracked-files=no | wc -l)
# shellcheck source=tests/kernel/workvol.sh
. tests/kernel/workvol.sh
refs_workvol_check release-gate
G=/mnt/vm/linux-refs-gate/$commit
K=/mnt/vm/linux-refs-kernels/build
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
mkdir -p "$G"
SEGMENTS=4
HARNESSES=("fuzz_btree fuzz_ckpt fuzz_data" "fuzz_dev fuzz_ns fuzz_open fuzz_globals"
	   "fuzz_page fuzz_part fuzz_compress fuzz_img fuzz_log" "fuzz_supb fuzz_vbr fuzz_ea fuzz_efs fuzz_recover fuzz_usn")

# the harnesses of part "short": whole volumes with every name looked up in
# the other case, tree walk and lookup, records and names, streams, the boot
# sector (1.6.3)
SHORT="fuzz_open fuzz_btree fuzz_ns fuzz_data fuzz_vbr"

report='' fail=0
step() {	# step NAME COMMAND...: runs, logs, one report line
	local name=$1 log rc
	shift
	log=$G/$(echo "$name" | tr ' /' '__').log
	echo "== $name"
	"$@" >"$log" 2>&1
	rc=$?
	if ((rc)); then
		echo "- FAIL $name (exit $rc, $log)" >>"$report"
		echo "   FAIL (exit $rc): $log"
		fail=1
	else
		echo "- ok   $name" >>"$report"
	fi
	return $rc
}

begin() {	# begin PART: a fresh report
	report=$G/$1.md
	{
		echo "# Release gate: $1"
		echo
		echo "Commit $commit$( ((dirty)) && echo " (with $dirty uncommitted changes: not valid for a release)"), started $(date '+%F %T')"
		echo "Cores: test VMs on ${REFS_VM_CPUS:-0-7}, userspace harnesses on $ucpus ($workers workers)"
		((quick)) && echo "QUICK run (small sizes): not valid for a release"
		echo
	} >"$report"
}

finish() {	# finish PART
	{
		echo
		echo "Ended $(date '+%F %T'): $( ((fail)) && echo FAILED || echo PASSED)"
	} >>"$report"
	((fail || quick || dirty)) || touch "$G/$1.passed"
	echo "release-gate: $1 $( ((fail)) && echo FAILED || echo passed) (report $report)"
	exit $fail
}

# REFS_FS_FUZZ must never be on in a kernel for real use
fuzz_off() {
	local c bad=0
	for c in "$K"/*-builtin/.config "$K"/*-module/.config; do
		[[ -f $c ]] || continue
		if grep -q '^CONFIG_REFS_FS_FUZZ=y' "$c"; then
			echo "$c: CONFIG_REFS_FS_FUZZ=y"
			bad=1
		fi
	done
	return $bad
}

# spec 012 T009: the benchmark against the newest stored baseline (the
# previous release's), with one rerun before a regression counts; skipped
# (logged) until a baseline and the volume pairs exist
perf() {
	local base bz=$K/6.18.64-perf/arch/x86/boot/bzImage pairs=() p
	base=$(find tests/perf/baseline -name '*.json' 2>/dev/null | sort -V | tail -1)
	while read -r p; do
		[[ -z $p || $p == \#* ]] && continue
		# a ReFS volume, optionally with :its NTFS twin
		if [[ $p == *:* ]]; then
			pairs+=("$C/${p%%:*}:$C/${p#*:}")
		else
			pairs+=("$C/$p")
		fi
	done <tests/perf/pairs.txt
	if [[ -z $base || ${#pairs[@]} -eq 0 ]]; then
		echo "perf: no baseline or no volumes yet: skipped"
		return 0
	fi
	# stored numbers compare only on the same machine and VM setup
	if [[ -f ${base%.json}.machine ]] &&
	   ! diff -q <(grep -E '^(cpu|vm):' "${base%.json}.machine") \
		     <(tests/perf/machine.sh "$bz" | grep -E '^(cpu|vm):') >/dev/null; then
		echo "perf: $base was measured on another machine or setup: skipped"
		echo "perf: measure the previous release here first (tests/perf/save-baseline.sh)"
		return 0
	fi
	for p in 1 2; do
		rm -rf "$G/perf$p"
		tests/perf/bench.sh "$bz" "$G/perf$p" "${pairs[@]}" || return 1
		python3 -I tests/perf/compare.py --baseline "$base" \
			--out "$G/perf$p/summary.json" "$G/perf$p/records.jsonl" &&
			return 0
		echo "perf: worse than $base; run $p of 2"
	done
	return 1
}

lab() {		# lab KERNEL [BATCH...] with the environment given
	tests/kernel/lab-pass.sh "$K/$1/arch/x86/boot/bzImage" "${@:2}"
}

checks() {
	local b="a b g k n o c d e f h j" upid kpid
	((quick)) && b="a"
	begin checks
	# the userspace checks on the E-cores (ucpus), side by side with the
	# kernel work on the cores the caller allows
	(
		taskset -cp "$ucpus" "$BASHPID" >/dev/null
		step "make quality" make -s quality
		step "make test" make -s test
		step "make itest" make -s itest
		# release 1.5: disk images (spec 021: qemu-img conversions and
		# the Windows-made images of cache/vhdx)
		step "make itest-containers" make -s itest-containers
		((quick)) || step "make itest-large" make -s itest-large
	) &
	upid=$!
	(
		kernels
		grep -q '^- FAIL build' "$report" && exit 1
		step "REFS_FS_FUZZ off in release builds" fuzz_off
		# the lab VMs may use the harness CPUs too (no harness runs in
		# checks; the userspace checks there end early)
		export REFS_VM_CPUS="${REFS_VM_CPUS:-0-7},$ucpus"
		# alone first: it makes the damaged and hostile images the other
		# passes share (lab-pass.sh, on first use)
		step "lab 6.18 batch a" lab 6.18-builtin a
		# then labvms VMs at a time, the longest pass first
		# shellcheck disable=SC2086 # the batch list is words
		{
			echo "lab 6.18.64 kasan|env REFS_APPEND=panic_on_warn=1 tests/kernel/lab-pass.sh $K/6.18.64-kasan/arch/x86/boot/bzImage $b"
			for v in 6.18.64 7.0.14 7.3.5 7.4; do
				echo "lab $v builtin|tests/kernel/lab-pass.sh $K/$v-builtin/arch/x86/boot/bzImage $b"
			done
			for v in 6.18.64 7.0.14 7.3.5 7.4; do
				echo "lab $v module|env REFS_MODULE=$K/$v-module/fs/refs/refs.ko tests/kernel/lab-pass.sh $K/$v-module/arch/x86/boot/bzImage a"
			done
		} | {
			# the pipe's subshell owns the passes: it waits for them
			while IFS='|' read -r name cmd; do
				while (($(jobs -rp | wc -l) >= labvms)); do wait -n; done
				# shellcheck disable=SC2086 # cmd is words
				step "$name" $cmd &
			done
			wait
		}
		# alone after the lab passes, on the P-cores (spec 012 T009)
		step "perf" perf
	) &
	kpid=$!
	wait "$upid"
	wait "$kpid"
	grep -q '^- FAIL' "$report" && fail=1
	finish checks
}

# Every kernel built: the versions side by side, each version's builds
# one after the other (they share its source tree)
kernels() {
	local v
	for v in "6.18 builtin" "6.18.64 builtin module kasan fuzz perf" \
		 "7.0.14 builtin module" "7.3.5 builtin module" \
		 "7.4 builtin module"; do
		(
			# shellcheck disable=SC2086 # v is words
			set -- $v
			local ver=$1 var
			shift
			for var; do
				step "build $ver $var" env JOBS="$bjobs" \
					tests/kernel/build-kernel.sh "$ver" "$var"
			done
		) &
	done
	wait
}

# The chunk range of segment N in a campaign of TOTAL images
chunks_of() {
	local n=$1 total=$2 nch first last
	nch=$(((total + 23) / 24))
	first=$(((n - 1) * nch / SEGMENTS))
	last=$((n * nch / SEGMENTS - 1))
	echo "$first-$last"
}

freeze_corpus() {	# the fuzz_open corpus of this commit, copied once
	local c
	[[ -d $G/corpus-fuzz_open ]] && return 0
	rm -rf "$G/corpus-fuzz_open.tmp"
	mkdir -p "$G/corpus-fuzz_open.tmp"
	for c in fuzz/corpus/fuzz_open /mnt/vm/linux-refs-fuzz/fuzz_open/corpus; do
		[[ -d $c ]] && find "$c" -type f -exec cp -n -t "$G/corpus-fuzz_open.tmp" {} +
	done
	mv "$G/corpus-fuzz_open.tmp" "$G/corpus-fuzz_open"
	echo "- kernel campaign corpus frozen: $(find "$G/corpus-fuzz_open" -type f | wc -l) fuzz_open inputs" >>"$report"
}

uharness() {	# one userspace harness for utime seconds on the E-cores
	local h=$1 d=$G/userspace/$1 corp=/mnt/vm/linux-refs-fuzz/$1/corpus
	mkdir -p "$d" "$corp"
	(cd "$d" && nice -n 19 ionice -c3 taskset -c "$ucpus" \
		"$repo/userspace/build/$h" -max_total_time="$utime" \
		-jobs="$workers" -workers="$workers" -print_final_stats=1 \
		"$corp" "$repo/fuzz/corpus/$h" >run.log 2>&1)
	if compgen -G "$d/crash-*" >/dev/null || compgen -G "$d/leak-*" >/dev/null ||
		compgen -G "$d/timeout-*" >/dev/null || compgen -G "$d/oom-*" >/dev/null ||
		grep -qsE '^(==[0-9]+==)?ERROR|^SUMMARY' "$d"/fuzz-*.log; then
		echo "$h: a finding, see $d"
		return 1
	fi
	echo "$h: $(cat "$d"/fuzz-*.log 2>/dev/null | grep -o 'number_of_executed_units: [0-9]*' | awk '{s += $2} END {print s + 0}') runs, no findings"
}

segment() {	# segment N, or: segment short
	local n=$1 total upid h rng run name=segment-$1
	if [[ $n == short ]]; then
		n=1 name=short run=$SHORT
	else
		run=${HARNESSES[n - 1]:-}
	fi
	((n >= 1 && n <= SEGMENTS)) || { echo "release-gate: segment 1 to $SEGMENTS"; exit 2; }
	begin "$name"
	step "build harnesses and tools" make -s -C userspace fuzz-build tools
	# the kernel campaign: the corpus + COUNT per kernel, fixed seeds per
	# commit (KASAN 1.., fuzz kernel 1000001..). The fuzz_open corpus grows
	# while the harnesses run (segment 2 runs fuzz_open), so it is frozen
	# once per commit: every segment computes its chunks from the same
	# total and the campaigns read the same inputs.
	freeze_corpus
	total=$(($(find "$G/corpus-fuzz_open" -type f | wc -l) + count))
	rng=$(chunks_of "$n" "$total")
	echo "- kernel campaign chunks $rng of each kernel's $(((total + 23) / 24))" >>"$report"
	(
		for h in $run; do
			uharness "$h" || exit 1
		done
	) >"$G/$name-userspace.log" 2>&1 &
	upid=$!
	step "kernel campaign (KASAN kernel)" tests/kernel/campaign.sh \
		--corpus-dir "$G/corpus-fuzz_open" \
		--count "$count" --seed 1 --chunks "$rng" --vms "$vms" \
		"$K/6.18.64-kasan/arch/x86/boot/bzImage" "$G/campaign-kasan" &
	local kpid=$!
	step "kernel campaign (fuzz kernel)" tests/kernel/campaign.sh \
		--corpus-dir "$G/corpus-fuzz_open" \
		--count "$count" --seed 1000001 --chunks "$rng" --vms "$vms" \
		"$K/6.18.64-fuzz/arch/x86/boot/bzImage" "$G/campaign-fuzz"
	wait "$kpid" || fail=1
	if wait "$upid"; then
		echo "- ok   userspace $run" >>"$report"
	else
		echo "- FAIL userspace $run ($G/$name-userspace.log)" >>"$report"
		fail=1
	fi
	sed 's/^/  /' "$G/$name-userspace.log" >>"$report"
	finish "$name"
}

# carried REV N: segment N passed on gate commit REV and what it tests is
# unchanged since; prints the reason, or nothing
carried() {
	local prev
	[[ -n $fuzz_from ]] || return 1
	prev=$(git rev-parse --short=12 "$fuzz_from" 2>/dev/null) || return 1
	[[ -f /mnt/vm/linux-refs-gate/$prev/segment-$1.passed ]] || return 1
	# only the release version line may differ (the 1.3 gate ran on
	# 1.3.0-dev, the release bumped it, owner 2026-11-22); the unit tests
	# (userspace/tests) are not part of the segments, which run the fuzz
	# harnesses and the kernel campaign only (1.4 fixed a test fixture for
	# OpenSSL 4)
	git diff --exit-code -I '^VERSION [?]= ' "$prev" HEAD -- fs userspace \
		':!userspace/tests' fuzz tests/kernel/campaign.sh \
		scripts/kernel-integrate.sh >/dev/null || return 1
	echo "carried over from gate commit $prev (fs, userspace apart from its unit tests, fuzz and the campaign unchanged since, apart from the version)"
}

spaces() {
	local ss=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces} v
	begin spaces
	echo "linux-storage-spaces: $(git -C "$ss" log --oneline -1)" >>"$report"
	export SSPACES_DIR=$ss
	step "linux-storage-spaces tools" make -s -C "$ss" tools
	step "make itest-spaces" make -s itest-spaces
	step "kernel driver on the exported spaces" tests/lab/itest-spaces-kernel.sh
	for v in "6.18.64 builtin" "6.18.64 module" "6.18.64 kasan" "7.3.5 builtin"; do
		# shellcheck disable=SC2086 # v is words
		step "build $v dm" env JOBS="$bjobs" tests/kernel/build-kernel.sh $v
	done
	grep -q '^- FAIL' "$report" ||
		step "dm-sspaces (itest-spaces-dm)" tests/lab/itest-spaces-dm.sh
	grep -q '^- FAIL' "$report" && fail=1
	finish spaces
}

status() {
	local p ok=1 why
	echo "release gate for commit $commit$( ((dirty)) && echo " (uncommitted changes)")"
	for p in checks spaces segment-1 segment-2 segment-3 segment-4; do
		if [[ -f $G/$p.passed ]]; then
			echo "  $p: passed"
		elif [[ $p == segment-* ]] && why=$(carried "${p#segment-}"); then
			echo "  $p: $why"
		elif [[ -f $G/$p.md ]]; then
			echo "  $p: $(tail -1 "$G/$p.md")"
			ok=0
		else
			echo "  $p: not run"
			ok=0
		fi
	done
	((ok)) && echo "GATE PASSED" || echo "gate not passed yet"
	((ok))
}

case $part in
checks) checks ;;
spaces) spaces ;;
segment) segment "${2:?segment N}" ;;
short) segment short ;;
status) status ;;
all)	# checks, then the segments, back to back, up to the first failure
	for p in checks spaces "segment 1" "segment 2" "segment 3" "segment 4"; do
		if [[ -f $G/${p/ /-}.passed ]]; then
			echo "release-gate: $p passed before on this commit"
			continue
		fi
		if [[ $p == segment* ]] && carried "${p#segment }" >/dev/null; then
			echo "release-gate: $p $(carried "${p#segment }")"
			continue
		fi
		# shellcheck disable=SC2086 # p is words ("segment N")
		"$repo/scripts/release-gate.sh" "${opts[@]}" $p || exit 1
	done
	status ;;
*) echo "usage: release-gate.sh [options] checks|spaces|short|segment N|all|status"; exit 2 ;;
esac
