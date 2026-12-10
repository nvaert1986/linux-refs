#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# release-gate.sh: the 1.0 release gate (spec 010 T010), in parts the
# owner starts one by one ("continue"), each about 1 to 2 hours:
#
#   checks       make quality, test, itest (from 1.5 with the older
#                checkpoint and refs-recover on cache/forensics),
#                itest-containers (1.5), itest-large;
#                every kernel built (6.18, 6.18.64, 7.0.14, 7.3.5 built in
#                and as a module; 6.18.64 kasan, fuzz, perf and lockdep;
#                6.18.64 and 7.3.5 nowrite, the module without
#                CONFIG_REFS_FS_WRITE); REFS_FS_FUZZ off
#                in every release configuration; lab passes: 6.18 batch a,
#                6.18.64/7.0.14/7.3.5 all batches, the modules batch a, KASAN
#                all batches (panic_on_warn)
#                The userspace checks run on the harness CPUs side by side
#                with the kernel work: the four versions build side by side,
#                then the lab passes run LABVMS VMs at a time.
#   segment N    fuzzing, N = 1 to 4: a quarter of the kernel campaign (the
#                fuzz_open corpus + 40,000 mutated volumes on the KASAN
#                kernel, the same + 40,000 more on the fuzz kernel; VMS VMs
#                per kernel) and in parallel the userspace harnesses of
#                that segment (one at a time, 8 workers on CPUs 12-19)
#   spaces       ReFS on Storage Spaces (specs 019, 020; from 1.4): the
#                linux-storage-spaces tools (SSPACES_DIR), make
#                itest-spaces, the kernel driver on the exported spaces
#                (itest-spaces-kernel.sh), the device-mapper kernels
#                (VERSION-KIND-dm) and itest-spaces-dm.sh; after checks
#                (it uses the kernels checks builds)
#   write        the writer (spec 039, release 2.1): refs-fuse read-write
#                end to end per version and cluster size, long sequences,
#                the crash runs (process kill and logged-device cuts on
#                refs-fuse, the NBD logdev and QEMU kill on the kernel),
#                the journal-on round trip and wrap run (refs-fuse, 036
#                T020, T021 the Linux side), the fault classes it must
#                find (SC-001: four builds with one injected fault each,
#                tests/lab/w21/fault-check.sh), the kernel write itests on
#                the KASAN and lockdep kernels,
#                the soaks on refs-fuse and the kernel, the write-speed
#                baseline; after checks (it uses the kernels checks
#                builds). The Windows round trips (029 B to D, the Windows
#                sample of the cut images) are a manual step in the RE lab:
#                the report names them, the part cannot pass them itself.
#   all          checks, spaces, write, then segments 1 to 4, up to the
#                first failure (parts that passed before on this commit, or
#                segments carried over with --fuzz-from, are skipped)
#   status       which parts passed on which commit
#
# The gate passes when "checks", "spaces", "write" and segments 1 to 4 passed on the
# same commit (the HEAD of the repository; a change means running them
# again). --fuzz-from REV (owner 2026-11-25, release 1.4): segments that
# passed on the gate commit REV count for this commit too, but only when
# everything the segments test is byte-identical between REV and HEAD
# (fs/, userspace/, fuzz/, tests/kernel/campaign.sh,
# scripts/kernel-integrate.sh; only userspace/Makefile's VERSION line may
# differ, and userspace/tests, which the segments do not run); status says
# so per segment. "write" is never carried.
# Results: /mnt/vm/linux-refs-gate/<commit>/ (one .md report per part;
# every report line carries the step's run time in seconds). The kernels:
# REFS_KERNEL_DIR/build (default /mnt/vm/linux-refs-kernels, the folder of
# build-kernel.sh).
#
# Options (before the part): --quick (small sizes, for a dry run),
# --utime SEC (each harness, default 1980 = 33 min), --wtime SEC (each
# write-path harness of 2.0: fuzz_mkfs_opts, fuzz_wobj, fuzz_alloc,
# fuzz_wtree; default: --utime; owner 2026-12-03: 33 min for these, 15 for
# the rest), --count N (mutated
# volumes per kernel, default 40000: about as long as the harnesses with
# 3 VMs per kernel on 6 cores), --vms N (campaign VMs per kernel, default
# 3), --labvms N (lab-pass VMs at a time in checks, default 3), --bjobs N
# (make -j of each kernel build, default 6; four build side by side),
# --workers N (default 8), --ucpus LIST (default 12-19),
# --vmcpus LIST (the test VMs' CPUs, default 0-7; without hyperthread
# siblings on the owner's laptop: 0,2,4,6,8,10).
# The write part (spec 039 FR-002, the adopted sizes as defaults):
# --rsteps N (runs of every step file per version and driver, default 1),
# --cuts N (crash cuts per version and driver, default 200), --wsample P
# (percent of the cut images the RE lab mounts in Windows, default 10;
# written to the report for the manual step), --rset DIR (the round-trip
# set with the seeds and step files, default
# /mnt/vm/linux-refs-w21/roundtrip-2), --kseq DIR (the long kernel
# sequences, a set of 3000-operation steps, default
# /mnt/vm/linux-refs-w21/kseq-1208n; not with --quick). --quick: 1 step
# run, 5 cuts.
# --dry-run (spec 039 T001: the stub step list): every step prints its
# command and counts as ok, nothing runs; reports go to the gate
# folder's dry-run/ and no part is marked passed.
# Exit status: 0 the part passed, 1 it failed, 2 usage.
set -uo pipefail
opts=("$@")	# for "all": the options again, without the part
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo" || exit 2
quick=0 utime=1980 wtime='' count=40000 vms=3 workers=8 ucpus=12-19 labvms=3 bjobs=6
fuzz_from=
rsteps=1 cuts=200 wsample=10 rset=/mnt/vm/linux-refs-w21/roundtrip-2 dry=0
kseq=/mnt/vm/linux-refs-w21/kseq-1208n
while [[ ${1:-} == --* ]]; do
	case $1 in
	--quick) quick=1 utime=60 wtime=60 count=96 rsteps=1 cuts=5 ;;
	--rsteps) rsteps=$2; shift ;;
	--cuts) cuts=$2; shift ;;
	--wsample) wsample=$2; shift ;;
	--rset) rset=$2; shift ;;
	--kseq) kseq=$2; shift ;;
	--dry-run) dry=1 ;;
	--utime) utime=$2; shift ;;
	--wtime) wtime=$2; shift ;;
	--count) count=$2; shift ;;
	--vms) vms=$2; shift ;;
	--labvms) labvms=$2; shift ;;
	--bjobs) bjobs=$2; shift ;;
	--workers) workers=$2; shift ;;
	--ucpus) ucpus=$2; shift ;;
	--vmcpus) export REFS_VM_CPUS=$2; shift ;;
	--fuzz-from) fuzz_from=$2; shift ;;
	-h | --help)	# the header above, then the defaults in force
		sed -n '3,/^# Exit status/s/^# \{0,1\}//p' "$0"
		echo "Defaults: --utime $utime --wtime ${wtime:-$utime} --count $count --vms $vms" \
			"--labvms $labvms --bjobs $bjobs --workers $workers --ucpus $ucpus" \
			"--rsteps $rsteps --cuts $cuts --wsample $wsample --rset $rset --kseq $kseq"
		exit 0 ;;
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
((dry)) && G=$G/dry-run
# the kernels (build-kernel.sh honours the same variable)
K=${REFS_KERNEL_DIR:-/mnt/vm/linux-refs-kernels}/build
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
mkdir -p "$G"
SEGMENTS=4
# the write-path harnesses first in their segment: the writer's of 2.1
# (spec 039 FR-003: fuzz_wns, fuzz_wdata, fuzz_wusn in segments 1 to 3),
# then 2.0's (spec 040 T084, 031 T053, 032 T042, 033)
HARNESSES=("fuzz_wns fuzz_wtree fuzz_btree fuzz_ckpt fuzz_data" "fuzz_wdata fuzz_alloc fuzz_dev fuzz_ns fuzz_open fuzz_strict"
	   "fuzz_wusn fuzz_wobj fuzz_page fuzz_part fuzz_compress fuzz_img fuzz_log"
	   "fuzz_mkfs_opts fuzz_supb fuzz_vbr fuzz_ea fuzz_efs fuzz_recover fuzz_usn")
WRITE_HARNESSES=" fuzz_mkfs_opts fuzz_wobj fuzz_alloc fuzz_wtree fuzz_wns fuzz_wdata fuzz_wusn "

report='' fail=0
step() {	# step NAME COMMAND...: runs, logs, one report line (with its time)
	local name=$1 log rc t0 took
	shift
	log=$G/$(echo "$name" | tr ' /' '__').log
	t0=$(date +%s)
	echo "== $name ($(date '+%F %T'))"
	if ((dry)); then
		echo "   would run: $*"
		echo "$*" >"$log"
		rc=0
	else
		"$@" >"$log" 2>&1
		rc=$?
	fi
	took=$(($(date +%s) - t0))
	if ((rc)); then
		echo "- FAIL $name (exit $rc, $log, ${took} s)" >>"$report"
		echo "   FAIL (exit $rc, ${took} s): $log"
		fail=1
	else
		echo "- ok   $name (${took} s)" >>"$report"
		echo "   ok (${took} s)"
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
		((dry)) && echo "DRY RUN (nothing ran): not valid for a release"
		echo
	} >"$report"
}

finish() {	# finish PART
	{
		echo
		echo "Ended $(date '+%F %T'): $( ((fail)) && echo FAILED || echo PASSED)"
	} >>"$report"
	((fail || quick || dirty || dry)) || touch "$G/$1.passed"
	echo "release-gate: $1 $( ((fail)) && echo FAILED || echo passed) (report $report)"
	exit $fail
}

# REFS_FS_FUZZ must never be on in a kernel for real use
fuzz_off() {
	local c bad=0
	for c in "$K"/*-builtin/.config "$K"/*-module/.config "$K"/*-nowrite/.config; do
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
	# the read baselines only (VERSION-write.json is the writer's, 039)
	base=$(find tests/perf/baseline -name '*.json' ! -name '*-write.json' \
		2>/dev/null | sort -V | tail -1)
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
	local b="a b g c d e f h" upid kpid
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
			for v in 6.18.64 7.0.14 7.3.5; do
				echo "lab $v builtin|tests/kernel/lab-pass.sh $K/$v-builtin/arch/x86/boot/bzImage $b"
			done
			for v in 6.18.64 7.0.14 7.3.5; do
				echo "lab $v module|env REFS_MODULE=$K/$v-module/fs/refs/refs.ko tests/kernel/lab-pass.sh $K/$v-module/arch/x86/boot/bzImage a"
			done
			# spec 039 FR-004: the kernel write tests on every
			# kernel built (the write part runs them on the
			# 6.18.64 module, KASAN and lockdep kernels)
			for v in 6.18 6.18.64 7.0.14 7.3.5; do
				echo "kernel write itest $v builtin|tests/kernel/write-itest.sh $K/$v-builtin/arch/x86/boot/bzImage"
			done
			for v in 7.0.14 7.3.5; do
				echo "kernel write itest $v module|env REFS_MODULE=$K/$v-module/fs/refs/refs.ko tests/kernel/write-itest.sh $K/$v-module/arch/x86/boot/bzImage"
			done
			echo "kernel write gates 7.3.5 nowrite|env REFS_MODULE=$K/7.3.5-nowrite/fs/refs/refs.ko tests/kernel/write-gate-itest.sh $K/7.3.5-nowrite/arch/x86/boot/bzImage --nowrite"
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
	# nowrite: the module without CONFIG_REFS_FS_WRITE (spec 038 T028)
	for v in "6.18 builtin" "6.18.64 builtin module kasan fuzz perf lockdep nowrite" \
		 "7.0.14 builtin module" "7.3.5 builtin module nowrite"; do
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
	if ((dry)); then	# no copy: an empty corpus stands in
		mkdir -p "$G/corpus-fuzz_open"
		return 0
	fi
	rm -rf "$G/corpus-fuzz_open.tmp"
	mkdir -p "$G/corpus-fuzz_open.tmp"
	for c in fuzz/corpus/fuzz_open /mnt/vm/linux-refs-fuzz/fuzz_open/corpus; do
		[[ -d $c ]] && find "$c" -type f -exec cp -n -t "$G/corpus-fuzz_open.tmp" {} +
	done
	mv "$G/corpus-fuzz_open.tmp" "$G/corpus-fuzz_open"
	echo "- kernel campaign corpus frozen: $(find "$G/corpus-fuzz_open" -type f | wc -l) fuzz_open inputs" >>"$report"
}

uharness() {	# one userspace harness for utime (wtime) seconds on the E-cores
	local h=$1 d=$G/userspace/$1 corp=/mnt/vm/linux-refs-fuzz/$1/corpus t=$utime
	[[ -n $wtime && $WRITE_HARNESSES == *" $h "* ]] && t=$wtime
	if ((dry)); then
		echo "$h: would run $t s ($workers workers on CPUs $ucpus)"
		return 0
	fi
	mkdir -p "$d" "$corp"
	(cd "$d" && nice -n 19 ionice -c3 taskset -c "$ucpus" \
		"$repo/userspace/build/$h" -max_total_time="$t" \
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

segment() {
	local n=$1 total upid h rng
	((n >= 1 && n <= SEGMENTS)) || { echo "release-gate: segment 1 to $SEGMENTS"; exit 2; }
	begin "segment-$n"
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
		for h in ${HARNESSES[n - 1]}; do
			uharness "$h" || exit 1
		done
	) >"$G/segment-$n-userspace.log" 2>&1 &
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
		echo "- ok   userspace ${HARNESSES[n - 1]}" >>"$report"
	else
		echo "- FAIL userspace ${HARNESSES[n - 1]} ($G/segment-$n-userspace.log)" >>"$report"
		fail=1
	fi
	sed 's/^/  /' "$G/segment-$n-userspace.log" >>"$report"
	finish "segment-$n"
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

# spec 039: the round-trip set's folders (VERSION-CLUSTER, mkfs-VERSION-CLUSTER),
# one per line as "FOLDER VERSION"
rset_folders() {
	local d f
	for d in "$rset"/*/; do
		f=$(basename "$d")
		[[ -f $d/seed.raw && -f $d/step-run/step.txt ]] || continue
		f=${f#mkfs-}
		echo "$(basename "$d") ${f%-*}"
	done
}

# spec 039 FR-006, T013 to T015: the write speed. 2.1 sets no regression
# threshold (plan-2.x settled points): the measurement is stored as the
# first write baseline, tests/perf/baseline/2.1-write.json, and only a
# pathology fails (tests/perf/write-bounds.txt). Skipped (logged) until the
# write benchmarks exist (tests/perf/wbench.sh).
wperf() {
	local out=$G/wperf
	if [[ ! -x tests/perf/wbench.sh ]]; then
		echo "wperf: no write benchmarks yet (tests/perf/wbench.sh, spec 039 T013): skipped"
		return 0
	fi
	rm -rf "$out"
	# refs-fuse, then the kernel half on the 6.18.64 module kernel (not
	# KASAN), one test VM per image
	REFS_MODULE="$K/6.18.64-module/fs/refs/refs.ko" \
		tests/perf/wbench.sh --out "$out" --bounds tests/perf/write-bounds.txt \
		--kernel "$K/6.18.64-module/arch/x86/boot/bzImage" \
		"$rset/3.4-4k/seed.raw:3.4" "$rset/3.7-4k/seed.raw:3.7" \
		"$rset/3.14-4k/seed.raw:3.14" || return 1
	# stored on a clean, full run only; committed with the release (T018)
	((quick || dirty)) && return 0
	tests/perf/save-baseline.sh --write --replace 2.1 "$out"
}

write() {
	local W=$G/write mnt f v r k bz seqs=3 soak=600 fmin=30 ops=2000 imgs=()
	((quick)) && seqs=1 soak=30 fmin=1 ops=200
	begin write
	{
		echo "Round-trip set: $rset; sizes: --rsteps $rsteps --cuts $cuts --wsample $wsample"
		echo
		echo "Manual (RE lab, Windows VMs under the VM lock, spec 039 FR-001 2, 4):"
		echo "the Windows round trip (029 B to D) of the refs-fuse and kernel step"
		echo "runs below, and Windows mounting $wsample % of the cut images; record"
		echo "the result in this report before the release."
		echo
	} >>"$report"
	mkdir -p "$W"
	mnt=$(mktemp -d "${TMPDIR:-/tmp}/refs-gate-write.XXXXXX") || exit 2
	# one empty mount folder per tool (fuse-fuzz makes its own below z/)
	mkdir -p "$mnt"/e "$mnt"/z "$mnt"/c "$mnt"/k "$mnt"/j
	trap 'for f in e c k j; do fusermount3 -u -q "$mnt/$f" 2>/dev/null; done
	      rmdir "$mnt"/z/* "$mnt"/* "$mnt" 2>/dev/null' EXIT
	step "build tools and refs-fuse" make -s tools
	step "build the crashlog refs-fuse" nice -n 19 ionice -c3 \
		make -s -C userspace -j"$bjobs" B=build/crashlog \
		CFLAGS="-O2 -g -DREFS_TEST_WRITE_LOG" tools
	# the NBD logged device of kernel-crash.sh (the 039 trial on a fresh
	# work tree failed every kernel crash step without it)
	step "build logdev" make -s -C tests/crash
	grep -q '^- FAIL' "$report" && { fail=1; finish write; }
	# refs-fuse: every step file of the set, RSTEPS times (029 B, the
	# Linux side; strict checker and reader inside, 029 A)
	while read -r f v; do
		for ((r = 1; r <= rsteps; r++)); do
			step "fuse step $f run $r" tests/lab/w21/fuse-e2e.sh \
				--image "$rset/$f/seed.raw" --version "$v" --mnt "$mnt/e" \
				--step "$rset/$f/step-run/step.txt" --keep \
				--out "$W/fuse-step/$f-$r"
		done
	done < <(rset_folders)
	# long mixed sequences (029 E) per version on refs-fuse
	for f in 3.4-4k:3.4 3.7-4k:3.7 3.14-4k:3.14; do
		for ((r = 1; r <= seqs; r++)); do
			step "fuse sequence ${f%%:*} $r" tests/lab/w21/fuse-e2e.sh \
				--image "$rset/${f%%:*}/seed.raw" --version "${f#*:}" \
				--mnt "$mnt/e" --seed $((39000 + r)) --ops "$ops" \
				--out "$W/fuse-seq/${f%%:*}-$r"
		done
	done
	step "fuse random sequences ($fmin min)" taskset -c "$ucpus" nice -n 19 ionice -c3 \
		tests/lab/w21/fuse-fuzz.sh --mntdir "$mnt/z" --out "$W/fuse-fuzz" \
		--workers "$workers" --minutes "$fmin" \
		--corpus tests/lab/w21/fuse-corpus.txt
	# crash runs (029 F): logged-device cuts and a process kill per version;
	# judged by cut-accept.sh (no lost or other cut; "prefix" cuts, data
	# not written back yet, 037 Open 2, counted in the step log)
	for f in 3.4-4k:3.4 3.7-4k:3.7 3.14-4k:3.14 3.14-64k:3.14; do
		step "fuse crash ${f%%:*} cuts" \
			tests/lab/w21/cut-accept.sh "$W/fuse-crash/${f%%:*}-cuts" -- \
			tests/lab/w21/fuse-crash.sh \
			--image "$rset/${f%%:*}/seed.raw" --version "${f#*:}" \
			--mnt "$mnt/c" --cuts "$cuts" --seed 1 \
			--out "$W/fuse-crash/${f%%:*}-cuts"
		step "fuse crash ${f%%:*} kill" \
			tests/lab/w21/cut-accept.sh "$W/fuse-crash/${f%%:*}-kill" -- \
			tests/lab/w21/fuse-crash.sh \
			--image "$rset/${f%%:*}/seed.raw" --version "${f#*:}" \
			--mnt "$mnt/c" --seed 2 --kill \
			--out "$W/fuse-crash/${f%%:*}-kill"
	done
	for f in 3.4-4k 3.7-4k 3.14-4k; do
		imgs+=("$rset/$f/seed.raw:${f%-*}")
	done
	step "fuse soak" tests/soak/fuse-soak.sh --out "$W/fuse-soak" \
		--time "$soak" "${imgs[@]}"
	# the journal-on round trip and the wrap run (036 T020, T021, the
	# Linux side) on the lab's journal step images
	for f in exp233:3.7 exp234:3.14; do
		step "fuse journal round trip and wrap ${f#*:}" \
			tests/lab/w21/journal-run.sh \
			--image "$C/w20steps/${f%%:*}_step01.raw" --version "${f#*:}" \
			--mnt "$mnt/j" --out "$W/fuse-journal/${f#*:}"
	done
	# SC-001: the steps above find each injected fault class (four
	# builds with one fault each must fail them)
	step "fault classes found (SC-001)" nice -n 19 ionice -c3 \
		tests/lab/w21/fault-check.sh --rset "$rset" --mnt "$mnt/j" \
		--jobs "$bjobs" --out "$W/fault-check"
	# the kernel: the write itests (038) on the 6.18.64 module and on the
	# KASAN and lockdep kernels (panic_on_warn), the step files of the set
	# (029 B, the Linux side), then the crash runs and the soak on KASAN
	for k in module kasan lockdep; do
		bz=$K/6.18.64-$k/arch/x86/boot/bzImage
		local env=(env REFS_APPEND=panic_on_warn=1)
		[[ $k == module ]] && env=(env REFS_MODULE="$K/6.18.64-module/fs/refs/refs.ko")
		step "kernel write itest $k" "${env[@]}" tests/kernel/write-itest.sh "$bz"
		step "kernel write gates $k" "${env[@]}" tests/kernel/write-gate-itest.sh "$bz"
		step "kernel step files $k" "${env[@]}" tests/kernel/write-step-itest.sh \
			"$bz" --mnt "$mnt/k" --set "$rset" --out "$W/kernel-step-$k" --keep
		# long mixed sequences (029 E) through the kernel: the 3000
		# operation steps of 038 T025 (--kseq), on KASAN
		[[ $k == kasan ]] && ! ((quick)) &&
			step "kernel sequences $k" "${env[@]}" tests/kernel/write-step-itest.sh \
				"$bz" --mnt "$mnt/k" --set "$kseq" --out "$W/kernel-seq-$k"
	done
	# the read-only build (FR-021): experimental_write refused, nothing
	# written (spec 038 T028)
	step "kernel write gates nowrite" env \
		REFS_MODULE="$K/6.18.64-nowrite/fs/refs/refs.ko" \
		tests/kernel/write-gate-itest.sh \
		"$K/6.18.64-nowrite/arch/x86/boot/bzImage" --nowrite
	bz=$K/6.18.64-kasan/arch/x86/boot/bzImage
	for f in 3.4-4k:3.4 3.7-4k:3.7 3.14-4k:3.14 3.14-64k:3.14; do
		step "kernel crash ${f%%:*} cuts" \
			tests/lab/w21/cut-accept.sh "$W/kernel-crash/${f%%:*}-cuts" -- \
			env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh "$bz" \
			--image "$rset/${f%%:*}/seed.raw" --version "${f#*:}" \
			--cuts "$cuts" --seed 1 --out "$W/kernel-crash/${f%%:*}-cuts"
		step "kernel crash ${f%%:*} kill" \
			tests/lab/w21/cut-accept.sh "$W/kernel-crash/${f%%:*}-kill" -- \
			env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh "$bz" \
			--image "$rset/${f%%:*}/seed.raw" --version "${f#*:}" \
			--seed 2 --kill --out "$W/kernel-crash/${f%%:*}-kill"
	done
	step "kernel soak" tests/soak/kernel-soak.sh "$bz" --out "$W/kernel-soak" \
		--time "$soak" "${imgs[@]}"
	# alone at the end, on the P-cores (spec 039 FR-006)
	step "write speed (baseline 2.1)" wperf
	grep -q '^- FAIL' "$report" && fail=1
	finish write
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
	for p in checks spaces write segment-1 segment-2 segment-3 segment-4; do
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
write) write ;;
segment) segment "${2:?segment N}" ;;
status) status ;;
all)	# checks, then the segments, back to back, up to the first failure
	for p in checks spaces write "segment 1" "segment 2" "segment 3" "segment 4"; do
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
*) echo "usage: release-gate.sh [options] checks|spaces|write|segment N|all|status"; exit 2 ;;
esac
