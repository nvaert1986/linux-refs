#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# release-gate.sh: the 1.0 release gate (spec 010 T010), in parts the
# owner starts one by one ("continue"), each about 1 to 2 hours; from 2.3
# write runs first (new product code is tested mostly there, so a write
# failure costs least), then checks, spaces, upgrade and the segments:
#
#   write        see below (listed after the segments for its length)
#   checks       make quality, test, itest (from 1.5 with the older
#                checkpoint and refs-recover on cache/forensics),
#                itest-containers (1.5), itest-large;
#                the 2.4 lab steps (tests/lab/w24/gate-steps.sh: needs
#                /mnt/vm/linux-refs/exp EXP-875 to EXP-900);
#                every kernel built (6.18, 6.18.x, 7.0.14, 7.3.x, 7.4 built in
#                and as a module; 6.18.x kasan, fuzz, perf and lockdep;
#                6.18.x and 7.3.x nowrite, the module without
#                CONFIG_REFS_FS_WRITE); REFS_FS_FUZZ off
#                in every release configuration; lab passes: 6.18 batch a,
#                6.18.x/7.0.14/7.3.x/7.4 all batches, the modules batch a, KASAN
#                all batches (panic_on_warn); first of all, every batch
#                lab-pass.sh defines must be in LAB_BATCHES (k, j and o
#                were in no gate up to 2.0.0-beta6)
#                From 2.0.0-beta7 the strict checker over every 1.1 and 1.2
#                image of the lab (tests/lab/strict-1x.conf), and no write
#                itest may leave a case out for want of a lab image.
#                The userspace checks run on the harness CPUs side by side
#                with the kernel work: the five versions build side by side,
#                then the lab passes run LABVMS VMs at a time.
#   segment N    fuzzing, N = 1 to 4: a quarter of the kernel campaign (the
#                fuzz_open corpus + 40,000 mutated volumes on the KASAN
#                kernel, the same + 40,000 more on the fuzz kernel; VMS VMs
#                per kernel) and in parallel the userspace harnesses of
#                that segment (one at a time, 8 workers on CPUs 12-19),
#                then the writer fuzzer on the core executor (spec 044:
#                random operation sequences against the model, checked
#                after every commit and at crash cuts; segment 1 runs its
#                corpus first; never at the same time as a harness), and
#                then the same fuzzer on ReFS 1.1 and 1.2 (spec 057; its own
#                time and seed set, --q1time and --rset1x). A
#                finding does not stop the others: every harness and the
#                writer fuzzer run, the report lists each as ok or FAIL,
#                and the part fails at the end naming every finding (a
#                rerun then needs only those)
#   short        a fix release's fuzzing (owner 2026-12-24, 1.6.2), instead
#                of the four segments: the harnesses that reach the changed
#                code (SHORT), the writer fuzzer as in segment 1, and of the
#                kernel campaign a quarter of the corpus inputs and a
#                quarter of the mutated volumes. With --write-harnesses
#                (2.0.0-beta8: only fsck.refs and one commit fix changed)
#                the harnesses that write take the place of SHORT
#   spaces       ReFS on Storage Spaces (specs 019, 020; from 1.4): the
#                linux-storage-spaces tools (SSPACES_DIR), make
#                itest-spaces, the kernel driver on the exported spaces
#                (itest-spaces-kernel.sh), the device-mapper kernels
#                (VERSION-KIND-dm) and itest-spaces-dm.sh; after checks
#                (it uses the kernels checks builds)
#   spaces-rw    ReFS writing on Storage Spaces (spec 056, 2.5): needs
#                linux-storage-spaces with --read-write (2.0.0-beta1 or
#                later; the part fails otherwise, never skips); its tools,
#                the 6.18.x module and KASAN device-mapper kernels, the
#                read-write verdict of every lab pool and the read-only
#                export that writes nothing (itest-spaces-rw.sh --host),
#                then the kernel writer on every writable space through
#                dm-sspaces on the module and the KASAN kernel
#                (itest-spaces-rw.sh). The Windows round trips of the
#                written members (wincheck.sh --members), the crash cuts
#                on mirrors (crash-run.sh --members, --srcuts) and the
#                error paths (thin ENOSPC, differing copies, a failing
#                copy) are manual steps the report names (spec 056 TR-001
#                to TR-003); the part cannot pass them itself. Never
#                carried: it runs again on every commit and after every
#                change of linux-storage-spaces (status and all compare
#                the commit it passed with)
#   write        the writer (spec 039, release 2.1): refs-fuse read-write
#                end to end per version and cluster size, long sequences,
#                the crash runs (process kill and logged-device cuts on
#                refs-fuse, the NBD logdev and QEMU kill on the kernel),
#                the journal-on round trip and wrap run (refs-fuse, 036
#                T020, T021 the Linux side), the fault classes it must
#                find (SC-001: four builds with one injected fault each,
#                tests/lab/w21/fault-check.sh), the kernel write itests on
#                the KASAN and lockdep kernels (from 2.4 the beta5 kernel
#                paths, write-wsl-itest.sh, on the module and KASAN),
#                the soaks on refs-fuse and the kernel, the write-speed
#                baseline; from 2.2 the writer fuzzer's part (spec 044
#                FR-027): its corpus through the core executor, refs-fuse
#                and the kernel first, refs-fuse random sequences of step
#                format v2 with per-commit and K cuts, kernel sequences
#                on KASAN after the kernel crash runs, the fuzz images of
#                the Windows sample. It builds the kernels it uses
#                (6.18.x module, kasan, lockdep, nowrite) first, so it
#                runs before checks; from 2.0.0-beta7 the 1.1 and 1.2 steps
#                of scripts/gate-v1x.sh (refs-fuse end to end, crash cuts
#                and kills on refs-fuse and the KASAN kernel, kernel
#                sequences; every one has a name for trial v1x:NAME, and
#                a missing seed fails); the write-speed baseline is stored
#                only when every other step of the part passed. The
#                Windows round trips (029 B to D, the Windows
#                sample of the cut images) are a manual step in the RE lab:
#                the report names them, the part cannot pass them itself.
#   upgrade      refs-upgrade (spec 043, 2.2): the plan's parts upg-unit,
#                upg-refuse, upg-check, upg-oracle, upg-crash (in the unit
#                suites), upg-fuzz, upg-style; upg-roundtrip and upg-states
#                with UPG_WINDOWS=1 (else a manual RE-lab step); in "all"
#                and "status" since every step runs (F-WR-126; its oracle
#                parts need the lab's inputs, specs/043-refs-upgrade)
#   all          write, checks, spaces, spaces-rw, upgrade, then segments 1 to 4, up to the
#                first failure (parts that passed before on this commit, or
#                segments carried over with --fuzz-from, are skipped)
#   status       which parts passed on which commit
#   ready [PART...]  what would stop PART (default: all of them), without
#                running anything: see "Before a part starts" below
#   rerun segment N --from REV [--wfuzz] [--wfuzz1x] [HARNESS ...]
#                a step-level rerun (owner rule 2026-12-13: a fault in a
#                test, checker, harness or gate script reruns only the
#                failed steps; passed steps are kept and recorded with the
#                commit they passed on): only the HARNESSes named (in the
#                segment's order) and, with --wfuzz and --wfuzz1x, the
#                writer fuzzer of segment N on 3.x and on 1.x, on this commit with the usual --utime, --wtime,
#                --qtime, --workers and --ucpus. The report segment-N.md
#                quotes the kernel campaign lines and the passed userspace
#                lines of REV's segment N ("carried from REV"), the rerun
#                steps, git diff --stat REV HEAD and the changed files
#                outside the test paths. Refused (exit 2) when REV's
#                segment-N.md does not show both kernel campaigns ok, a
#                HARNESS is not one of segment N's, or a harness (or the
#                writer fuzzer) left out did not pass on REV. Reruns of
#                different segments may run at the same time with
#                different --ucpus.
#   trial PART [N] | trial NAME...
#                a trial run before the real gate (owner rule: every new
#                or changed harness, judge or gate step runs once at its
#                full gate length first): PART (write, checks, spaces,
#                spaces-rw, upgrade, short, segment N) as the gate runs it, or the NAMEs
#                given, each a userspace harness (fuzz_*, --utime or
#                --wtime) or wfuzz[:N] (the writer fuzzer of segment N,
#                default 1, --qtime), wfuzz1x[:N] (the same on 1.1 and 1.2,
#                --q1time), v1x:NAME (one of the 1.x steps of write and
#                checks; v1x:list prints the names, v1x:fuse, v1x:kernel and
#                v1x:checks run all of that kind; the kernel ones use the
#                6.18.x KASAN kernel, built before), w24steps (checks' 2.4 lab steps) or
#                wsl:module, wsl:kasan (write's 2.4 kernel itest on that
#                6.18.x kernel, built before). Results in the gate folder's trial/;
#                never marks anything passed, never stores a baseline
#   carry PART --from REV --reason TEXT [--note FILE]
#                PART (checks, spaces, write, upgrade) passed on REV and
#                counts for this commit: needs REV's PART.passed (for write
#                a note FILE, as REV's write-carried.md, will do instead;
#                it is copied into the report); the report gives the reason
#                and the same change listing as rerun
#
# The gate passes when "write", "checks", "spaces", "spaces-rw", "upgrade" and segments 1 to 4 passed on the
# same commit (the HEAD of the repository; a change means running them
# again). --fuzz-from REV (owner 2026-11-25, release 1.4): segments that
# passed on the gate commit REV count for this commit too, but only when
# everything the segments test is byte-identical between REV and HEAD
# (fs/, userspace/, fuzz/, tests/kernel/campaign.sh,
# scripts/kernel-integrate.sh; only userspace/Makefile's VERSION line may
# differ, and userspace/tests, which the segments do not run); status says
# so per segment. "write" and "spaces-rw" are never carried.
# Results: /mnt/vm/linux-refs-gate/<commit>/ (one .md report per part;
# every report line carries the step's run time in seconds). The kernels:
# REFS_KERNEL_DIR/build (default /mnt/vm/linux-refs-kernels, the folder of
# build-kernel.sh).
#
# Before a part starts (scripts/gate-ready.sh): no uncommitted change, one
# version string in the release notes, the tools, the module and the manual
# pages, every seed volume there, room on the work volume; else it is refused
# (exit 2), and so it is when --quick, --dry-run or trial do not apply.
# --unready runs it all the same; a part on a changed tree is never passed.
# When the part ends, the commit, the tree and the kernels it booted must
# still be those it began with.
# --resume: after a power cut or a failure, on the same commit with the same
# sizes: the steps that PART's report has as ok are kept, with the time they
# ran, all others run (again); builds always run. The kernel campaigns go on
# at the chunk they had reached. The report before is kept as PART.md.N.
#
# Options (before the part): --quick (small sizes, for a dry run),
# --utime SEC (each harness, default 1980 = 33 min), --wtime SEC (each
# write-path harness of 2.0: fuzz_mkfs_opts, fuzz_wobj, fuzz_alloc,
# fuzz_wtree; default: --utime; owner 2026-12-03: 33 min for these, 15 for
# the rest), --count N (mutated
# volumes per kernel, default 40000: about as long as the harnesses with
# 3 VMs per kernel on 6 cores), --vms N (campaign VMs per kernel, default
# 3), --labvms N (lab-pass VMs at a time in checks, default 3), --bjobs N
# (make -j of each kernel build, default 6; five build side by side),
# --workers N (default 8), --ucpus LIST (default 12-19),
# --vmcpus LIST (the test VMs' CPUs, default 0-7; without hyperthread
# siblings on the owner's laptop: 0,2,4,6,8,10).
# The write part (spec 039 FR-002, the adopted sizes as defaults):
# --rsteps N (runs of every step file per version and driver, default 1),
# --cuts N (crash cuts per version and driver, default 200), --wsample P
# (percent of the cut images the RE lab mounts in Windows, default 10;
# written to the report for the manual step), --rset DIR (the round-trip
# set with the seeds and step files, default
# /mnt/vm/linux-refs-work/b6-seeds/roundtrip-2), --kseq DIR (the long kernel
# sequences, a set of 3000-operation steps, default
# /mnt/vm/linux-refs-w21/kseq-1208n; not with --quick). --quick: 1 step
# run, 5 cuts.
# The writer fuzzer (spec 044, the owner's sizes of Q-001 as defaults):
# --qtime SEC (the core sequence fuzzer per segment, default 1980),
# --qcuts K (crash cuts per core run, default 8), --kfuzz N (kernel
# sequences per version in the write part, default 4, of 1,000 operations
# with 40 cuts each). --quick: 60 s, 2 cuts, 1 sequence. --qrset DIR (the
# core fuzzer's seed images, default /mnt/vm/linux-refs-work/b6-seeds/wfuzz-23: the
# round-trip set's folders and the 3.1, 3.2 and 3.3 seeds of spec 046,
# links; the sets of these names in linux-refs-w21 lost 26 seeds and have two
# wrong ones since 2026-12-22), --qversions LIST (the versions it writes, default
# 3.1,3.2,3.3,3.4,3.7,3.14; wfuzz.py's own default leaves 3.1 to 3.3 out).
# Writing 1.1 and 1.2 (spec 057): --q1time SEC (the core fuzzer on 1.x per
# segment, default 660: a third of --qtime for two versions, as its six
# versions get), --rset1x DIR (the 1.x seeds, roundtrip-set.sh --v1x,
# default /mnt/vm/linux-refs-w21/wfuzz-1x), --v1xops N (operations of each
# refs-fuse run on 1.x, default 1000). --quick: 60 s, 100 operations.
# The spaces-rw part (spec 056, OQ-08 defaults): --srcuts N (crash cuts per
# mirror layout and path on Server 2025, for the manual step, default 50;
# 20 on each other version), --srops N (operations of each generated step,
# default 200), --srseed S (default 5601). --quick: 1 cut, 20 operations.
# --dry-run (spec 039 T001: the stub step list): every step prints its
# command and counts as ok, nothing runs; reports go to the gate
# folder's dry-run/ and no part is marked passed. --quick runs and a
# tree with uncommitted changes never mark a part passed either (rerun
# and carry included). The write-speed baseline the write part stores
# (tests/perf/baseline/*-write.*, committed with the release) does not
# count as an uncommitted change: no part reads it.
# Exit status: 0 the part passed, 1 it failed, 2 usage.
set -uo pipefail
opts=("$@")	# for "all": the options again, without the part
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo" || exit 2
quick=0 utime=1980 wtime='' count=40000 vms=3 workers=8 ucpus=12-19 labvms=3 bjobs=6
fuzz_from='' resume=0 unready=0 shortset=''
rsteps=1 cuts=200 wsample=10 rset=/mnt/vm/linux-refs-work/b6-seeds/roundtrip-2 dry=0
qtime=1980 qcuts=8 kfuzz=4
q1time=660 v1xops=1000 rset1x=/mnt/vm/linux-refs-w21/wfuzz-1x
# journals of ReFS 1.1 and 1.2 (EXP-565, EXP-581), for the unit tests
w1x=${W1X_DIR:-/mnt/vm/linux-refs-work/b7-s8/w1x}
srcuts=50 srops=200 srseed=5601
qrset=/mnt/vm/linux-refs-work/b6-seeds/wfuzz-23 qversions=3.1,3.2,3.3,3.4,3.7,3.14
kseq=/mnt/vm/linux-refs-w21/kseq-1208n
while [[ ${1:-} == --* ]]; do
	case $1 in
	--quick) quick=1 utime=60 wtime=60 count=96 rsteps=1 cuts=5 qtime=60 qcuts=2 kfuzz=1 srcuts=1 srops=20 q1time=60 v1xops=100 ;;
	--srcuts) srcuts=$2; shift ;;
	--srops) srops=$2; shift ;;
	--srseed) srseed=$2; shift ;;
	--qtime) qtime=$2; shift ;;
	--qcuts) qcuts=$2; shift ;;
	--q1time) q1time=$2; shift ;;
	--v1xops) v1xops=$2; shift ;;
	--rset1x) rset1x=$2; shift ;;
	--qrset) qrset=$2; shift ;;
	--qversions) qversions=$2; shift ;;
	--kfuzz) kfuzz=$2; shift ;;
	--write-harnesses) shortset='write' ;;
	--rsteps) rsteps=$2; shift ;;
	--cuts) cuts=$2; shift ;;
	--wsample) wsample=$2; shift ;;
	--rset) rset=$2; shift ;;
	--kseq) kseq=$2; shift ;;
	--dry-run) dry=1 ;;
	--resume) resume=1 ;;
	--unready) unready=1 ;;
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
			"--rsteps $rsteps --cuts $cuts --wsample $wsample --rset $rset --kseq $kseq" \
			"--qtime $qtime --qcuts $qcuts --kfuzz $kfuzz --qrset $qrset --qversions $qversions" \
			"--q1time $q1time --v1xops $v1xops --rset1x $rset1x" \
			"--srcuts $srcuts --srops $srops --srseed $srseed"
		exit 0 ;;
	*) echo "release-gate: unknown option $1"; exit 2 ;;
	esac
	shift
done
opts=("${opts[@]:0:${#opts[@]}-$#}")
part=${1:-}
commit=$(git rev-parse --short=12 HEAD)
# shellcheck source=scripts/gate-ready.sh
. scripts/gate-ready.sh
dirty=$(tree_changes | wc -l)
trial=0
[[ $part == trial ]] && trial=1
# shellcheck source=tests/kernel/workvol.sh
. tests/kernel/workvol.sh
# shellcheck source=tests/kernel/kernels.sh
. tests/kernel/kernels.sh
refs_workvol_check release-gate
G=${REFS_GATE_DIR:-/mnt/vm/linux-refs-gate}/$commit
((dry)) && G=$G/dry-run
((trial)) && G=$G/trial
# the kernels (build-kernel.sh honours the same variable)
K=${REFS_KERNEL_DIR:-/mnt/vm/linux-refs-kernels}/build
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
mkdir -p "$G"
SEGMENTS=4
# shellcheck source=scripts/gate-chunks.sh
. scripts/gate-chunks.sh
# shellcheck source=scripts/gate-v1x.sh
. scripts/gate-v1x.sh
# the batches of the lab passes (tests/kernel/lab-pass.sh)
LAB_BATCHES="a b g k n o c d e f h j"
# the write-path harnesses first in their segment: the writer's of 2.1
# (spec 039 FR-003: fuzz_wns, fuzz_wdata, fuzz_wusn in segments 1 to 3),
# then 2.0's (spec 040 T084, 031 T053, 032 T042, 033); 2.2's writer fuzzer
# harnesses (spec 044: fuzz_wseq, fuzz_wgate) and the one of fsck.refs (spec
# 058) in segment 4, the shortest
HARNESSES=("fuzz_wns fuzz_wtree fuzz_btree fuzz_ckpt fuzz_data fuzz_efsraw" "fuzz_wdata fuzz_alloc fuzz_dev fuzz_ns fuzz_open fuzz_strict fuzz_globals"
	   "fuzz_wusn fuzz_wobj fuzz_page fuzz_part fuzz_compress fuzz_img fuzz_log fuzz_wrp"
	   "fuzz_wseq fuzz_wgate fuzz_fsck fuzz_mkfs_opts fuzz_supb fuzz_vbr fuzz_ea fuzz_efs fuzz_recover fuzz_usn")
# the harnesses of part "short": names and trees in the writer, whole volumes
# with every name looked up in the other case, tree walk and lookup, records
# and names, streams
SHORT="fuzz_wns fuzz_open fuzz_btree fuzz_ns fuzz_data"
WRITE_HARNESSES=" fuzz_fsck fuzz_mkfs_opts fuzz_wobj fuzz_alloc fuzz_wtree fuzz_wns fuzz_wdata fuzz_wusn fuzz_wseq fuzz_wgate "

report='' fail=0 before='' booted=()
# kept NAME: the report before has the step as ok (--resume); a build runs
# always, it costs little when nothing is to be done
kept() {
	local t
	[[ -n $before && $1 != *build* && $1 != *tools* ]] || return 1
	t=$(grep -F -- "- ok   $1 (" "$before" | tail -1)
	t=${t#"- ok   $1 ("}
	[[ $t =~ ^[0-9]+\ s(, kept from .*)?\)$ ]] || return 1
	echo "- ok   $1 (${t%% *} s, kept from ${before##*/})"
}

# put_aside FOLDER: results of a step that did not end stay, out of the way
# of the step that runs again
put_aside() {
	((resume && !dry)) && [[ $1 == "$G"/* && -e $1 ]] || return 0
	mv "$1" "$1.old-$(date +%Y%m%d-%H%M%S)"
}

step() {	# step NAME COMMAND...: runs, logs, one report line (with its time)
	local name=$1 log rc t0 took i
	shift
	if kept "$name" >>"$report"; then
		echo "== $name: passed before, kept"
		return 0
	fi
	for ((i = 1; i < $#; i++)); do
		[[ ${!i} == --out ]] && { i=$((i + 1)); put_aside "${!i}"; break; }
	done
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
		# what a kept step wrote must be on the disk before its line
		((dry)) || sync -f "$G"
		echo "- ok   $name (${took} s)" >>"$report"
		sync -d "$report"
		echo "   ok (${took} s)"
	fi
	return $rc
}

# the options that decide what a part tests, for --resume
sizes() {
	echo "Sizes: quick $quick utime $utime wtime ${wtime:-$utime} count $count" \
		"rsteps $rsteps cuts $cuts qtime $qtime qcuts $qcuts kfuzz $kfuzz" \
		"q1time $q1time v1xops $v1xops srcuts $srcuts srops $srops" \
		"srseed $srseed qversions $qversions rset $rset qrset $qrset" \
		"rset1x $rset1x kseq $kseq"
}

begin() {	# begin PART: a fresh report
	local n=1
	report=$G/$1.md
	if ((resume)) && [[ -s $report ]]; then
		((dirty && !dry)) && refuse "--resume: the tree has uncommitted changes"
		grep -qxF -- "$(sizes)" "$report" ||
			refuse "--resume: $report is of other sizes, or has none"
		while [[ -e $report.$n ]]; do n=$((n + 1)); done
		before=$report.$n
		mv "$report" "$before"
	fi
	{
		echo "# Release gate: $1"
		echo
		echo "Commit $commit$( ((dirty)) && echo " (with $dirty uncommitted changes: not valid for a release)"), started $(date '+%F %T')"
		sizes
		echo "Cores: test VMs on ${REFS_VM_CPUS:-0-7}, userspace harnesses on $ucpus ($workers workers)"
		((quick)) && echo "QUICK run (small sizes): not valid for a release"
		((dry)) && echo "DRY RUN (nothing ran): not valid for a release"
		((trial)) && echo "TRIAL run: not valid for a release"
		[[ -n $before ]] && echo "Resumed: steps that were ok in ${before##*/} are kept"
		echo
	} >"$report"
}

finish() {	# finish PART
	local k
	# another session may have changed the tree or the kernels meanwhile
	if ((!dry)); then
		[[ $(git rev-parse --short=12 HEAD) == "$commit" ]] ||
			{ echo "- FAIL the work tree is on another commit now" >>"$report"; fail=1; }
		((dirty)) || [[ -z $(tree_changes) ]] ||
			{ echo "- FAIL the work tree was changed while the part ran" >>"$report"; fail=1; }
		for k in "${booted[@]}"; do
			kernel_current "$k" >"$G/.kernel" ||
				{ echo "- FAIL kernel $(cat "$G/.kernel")" >>"$report"; fail=1; }
		done
	fi
	{
		echo
		echo "Ended $(date '+%F %T'): $( ((fail)) && echo FAILED || echo PASSED)"
	} >>"$report"
	((fail || quick || dirty || dry || trial)) || touch "$G/$1.passed"
	((dry)) || sync -f "$G"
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
	local base bz=$K/$REFS_K618-perf/arch/x86/boot/bzImage pairs=() p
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
	REFS_NEED_LAB_IMAGES=1 tests/kernel/lab-pass.sh "$K/$1/arch/x86/boot/bzImage" "${@:2}"
}

# every batch lab-pass.sh defines is in LAB_BATCHES, and the other way
# round: a batch left out of the gate's list was never missed (k, j, o)
batches_listed() {
	local want have
	want=$(tests/kernel/lab-pass.sh --batches | tr ' ' '\n' | sort)
	have=$(tr ' ' '\n' <<<"$LAB_BATCHES" | sort)
	[[ -n $want ]] || { echo "lab-pass.sh --batches: nothing"; return 1; }
	echo "lab-pass.sh defines: $(paste -sd ' ' <<<"$want")"
	echo "LAB_BATCHES:         $(paste -sd ' ' <<<"$have")"
	diff <(echo "$want") <(echo "$have") |
		sed -n 's/^< /not in LAB_BATCHES: /p; s/^> /not in lab-pass.sh: /p'
	[[ $want == "$have" ]]
}

checks() {
	local b=$LAB_BATCHES upid kpid
	((quick)) && b="a"
	begin checks
	step "lab batches all in the gate" batches_listed
	((fail)) && finish checks
	# the lab and write tests below use userspace/build's tools; build
	# them first, or a fresh worktree starts the lab before the
	# userspace side has built them (2026-12-10: every lab step failed
	# at once in a new worktree)
	step "make tools" make -s tools
	((fail)) && finish checks
	# the userspace checks on the E-cores (ucpus), side by side with the
	# kernel work on the cores the caller allows
	(
		taskset -cp "$ucpus" "$BASHPID" >/dev/null
		# first, it takes seconds: every 1.1 and 1.2 image is there
		# and the strict checker says of it what it said before
		v1x_part checks -
		step "make quality" make -s quality
		# without these folders 28 cases skip themselves in silence
		# (found 2026-12-30: they had never run in a gate)
		step "images for the unit tests" ls -L "$C/w20steps/exp726_step01.raw" \
			"$C/ea/exp087_after.raw" "$w1x/exp581_step01.raw"
		step "make test" env REFS_RSET_1X="$rset1x" REFS_FSCK_DIR="$C" \
			REFS_W20_DIR="$C/w20steps" REFS_EA_DIR="$C/ea" \
			REFS_W1X_DIR="$w1x" make -s test
		# to compare with the last gate: more of them is less tested
		((dry)) || echo "- note unit test cases that skipped themselves: $(grep -c '^ *ok .*# SKIP' "$G/make_test.log")" >>"$report"
		step "make itest" make -s itest
		# release 1.5: disk images (spec 021: qemu-img conversions and
		# the Windows-made images of cache/vhdx)
		step "make itest-containers" make -s itest-containers
		((quick)) || step "make itest-large" make -s itest-large
		# log replay against Windows' own replays (spec 041/046), read-only
		# and read-write, with the strict check on every replayed state
		step "itest-replay (R1)" tests/lab/itest-replay.sh
		step "itest-replay (read-write)" tests/lab/itest-replay.sh --rw
		# release 2.4 (2.0.0-beta5, specs 050 to 055): every step of
		# tests/lab/w24/steps on its lab images through the core
		# executor (errnos, strict after every commit, the manifests'
		# read back; czkeep, snaprows.py, trunc-tail.py where the
		# README names them); images from REFS_CACHE and the lab
		# captures in /mnt/vm/linux-refs/exp (EXP-875 to EXP-900)
		step "lab steps 2.4 (w24)" env REFS_CACHE="$C" JOBS="$workers" \
			tests/lab/w24/gate-steps.sh userspace/build "$G/w24-steps"
		# release 2.7 (2.0.0-beta8, spec 058): every kind of damage
		# fsck.refs repairs, on Windows-made volumes of each version
		step "fsck.refs: damage, repair, undo" env CACHE="$C" RSET_1X="$rset1x" JOBS="$workers" \
			tests/lab/fsck-damage.sh "$G/fsck-damage"
		step "3.14 with the flag of refsutil leak" env CACHE="$C" JOBS="$workers" \
			tests/lab/flag8-write.sh "$G/leak-flag"
		# 2.0.0-beta9 (spec 059): new 1.1 and 1.2 volumes, written by us;
		# sparse images of up to 5 TiB, which f2fs does not take
		step "mkfs 1.1 and 1.2, then files" env JOBS="$workers" \
			tests/lab/mkfs-1x-write.sh "${TMPDIR:-/tmp}"
		((dry)) || step "no test left out" skipped_in "$G"/make_*test*.log
	) &
	upid=$!
	use_kernels 6.18-builtin {$REFS_K618,7.0.14,$REFS_K73,7.4}-{builtin,module} \
		$REFS_K618-{kasan,fuzz,perf,lockdep,nowrite} $REFS_K73-nowrite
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
			echo "lab $REFS_K618 kasan|env REFS_NEED_LAB_IMAGES=1 REFS_APPEND=panic_on_warn=1 tests/kernel/lab-pass.sh $K/$REFS_K618-kasan/arch/x86/boot/bzImage $b"
			for v in $REFS_K618 7.0.14 $REFS_K73 7.4; do
				echo "lab $v builtin|env REFS_NEED_LAB_IMAGES=1 tests/kernel/lab-pass.sh $K/$v-builtin/arch/x86/boot/bzImage $b"
			done
			for v in $REFS_K618 7.0.14 $REFS_K73 7.4; do
				echo "lab $v module|env REFS_NEED_LAB_IMAGES=1 REFS_MODULE=$K/$v-module/fs/refs/refs.ko tests/kernel/lab-pass.sh $K/$v-module/arch/x86/boot/bzImage a"
			done
			# spec 039 FR-004: the kernel write tests on every
			# kernel built (the write part runs them on the
			# 6.18.x module, KASAN and lockdep kernels)
			for v in 6.18 $REFS_K618 7.0.14 $REFS_K73 7.4; do
				echo "kernel write itest $v builtin|env REFS_NEED_LAB_IMAGES=1 tests/kernel/write-itest.sh $K/$v-builtin/arch/x86/boot/bzImage"
			done
			for v in 7.0.14 $REFS_K73 7.4; do
				echo "kernel write itest $v module|env REFS_NEED_LAB_IMAGES=1 REFS_MODULE=$K/$v-module/fs/refs/refs.ko tests/kernel/write-itest.sh $K/$v-module/arch/x86/boot/bzImage"
			done
			echo "kernel write gates $REFS_K73 nowrite|env REFS_MODULE=$K/$REFS_K73-nowrite/fs/refs/refs.ko tests/kernel/write-gate-itest.sh $K/$REFS_K73-nowrite/arch/x86/boot/bzImage --nowrite"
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

# use_kernels NAME...: the part boots them; finish() looks at them again
use_kernels() {
	booted+=("$@")
}

# need_kernels "VERSION VARIANT..."...: those not built from this driver are
# built; for the parts that boot kernels another part has made
need_kernels() {
	local v x todo
	for v; do
		todo=
		for x in ${v#* }; do
			use_kernels "${v%% *}-$x"
			kernel_current "${v%% *}-$x" && continue
			todo+=" $x"
		done
		[[ -z $todo ]] || kernels "${v%% *}$todo"
	done
}

# Every kernel built (or the "VERSION VARIANT..." lists given): the
# versions side by side, each version's builds one after the other (they
# share its source tree)
kernels() {
	local v
	# nowrite: the module without CONFIG_REFS_FS_WRITE (spec 038 T028)
	(($#)) || set -- "6.18 builtin" "$REFS_K618 builtin module kasan fuzz perf lockdep nowrite" \
		"7.0.14 builtin module" "$REFS_K73 builtin module nowrite" \
		"7.4 builtin module"
	for v; do
		(
			# shellcheck disable=SC2086 # v is words
			set -- $v
			local ver=$1 var
			shift
			for var; do
				# with SSPACES_DIR only the -dm kernel would be
				# built, and the part would boot an old one
				step "build $ver $var" env -u SSPACES_DIR JOBS="$bjobs" \
					tests/kernel/build-kernel.sh "$ver" "$var"
			done
		) &
	done
	wait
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

# spec 044 FR-026: the core sequence fuzzer for qtime seconds on the
# harness CPUs, after the segment's harnesses (never beside one); seeds
# n * 10,000,000 upward (FR-021); segment 1 runs the corpus first
wfuzz_core() {	# wfuzz_core N [NAME]: as segment N, results in wfuzz/NAME
	local n=$1 d=$G/wfuzz/${2:-segment-$1} corpus=()
	((n == 1)) && corpus=(--corpus "$repo/tests/lab/wfuzz/corpus")
	if ((dry)); then
		echo "wfuzz: would run $qtime s, $workers workers on CPUs $ucpus, seeds $((n * 10000000)).., $qcuts cuts per run, versions $qversions of $qrset ${corpus[*]}"
		return 0
	fi
	mkdir -p "$d"
	WFUZZ_CPUS=$ucpus "$repo/tests/lab/wfuzz/wfuzz.sh" run --out "$d" \
		--rset "$qrset" --versions "$qversions" --seconds "$qtime" \
		--workers "$workers" --first-seed $((n * 10000000)) --cuts "$qcuts" \
		"${corpus[@]}" \
		>"$d/run.log" 2>&1
	local rc=$?
	sed -n '/^wfuzz: /,$p' "$d/run.log"
	return $rc
}

segment() {	# segment N, or: segment short
	local n=$1 corpus total upid h rng ustat run name=segment-$1
	if [[ $n == short ]]; then
		n=1 name=short run=$SHORT
		[[ $shortset == write ]] && run=${WRITE_HARNESSES# }
	else
		run=${HARNESSES[n - 1]:-}
	fi
	((n >= 1 && n <= SEGMENTS)) || { echo "release-gate: segment 1 to $SEGMENTS"; exit 2; }
	begin "$name"
	step "build harnesses and tools" make -s -C userspace -j"$bjobs" fuzz-build tools
	# the parts before built them, unless another work tree did since
	need_kernels "$REFS_K618 kasan fuzz"
	((fail)) && finish "$name"
	# the kernel campaign: the corpus + COUNT per kernel, fixed seeds per
	# commit (KASAN 1.., fuzz kernel 1000001..). The fuzz_open corpus grows
	# while the harnesses run (segment 2 runs fuzz_open), so it is frozen
	# once per commit: every segment computes its chunks from the same
	# total and the campaigns read the same inputs.
	freeze_corpus
	corpus=$(find "$G/corpus-fuzz_open" -type f | wc -l)
	total=$((corpus + count))
	if [[ $name == short ]]; then
		rng=$(short_chunks "$corpus" "$count")
	else
		rng=$(chunks_of "$n" "$total")
	fi
	echo "- kernel campaign chunks $rng of each kernel's $(((total + 23) / 24)) ($(chunk_images "$rng" "$corpus" "$count"))" >>"$report"
	# every harness and the writer fuzzer run, whatever an earlier one
	# found (the beta3 gate lost ~4.5 h to reruns of harnesses a first
	# finding had kept from running); one line per step in .status
	ustat=$G/$name-userspace.status
	# --resume: what was ok stays, in this file and with its lines in the log
	if [[ -n $before && -f $ustat ]]; then
		sed -i '/^ok /!d' "$ustat"
	else
		: >"$ustat"
		: >"$G/$name-userspace.log"
	fi
	(
		bad=()
		for h in $run; do
			grep -q "^ok $h " "$ustat" && continue
			put_aside "$G/userspace/$h"
			t0=$(date +%s)
			if uharness "$h"; then
				echo "ok $h $(($(date +%s) - t0))" >>"$ustat"
			else
				echo "finding $h $(($(date +%s) - t0))" >>"$ustat"
				bad+=("$h")
			fi
		done
		if ! grep -q '^ok wfuzz ' "$ustat"; then
			put_aside "$G/wfuzz/$name"
			t0=$(date +%s)
			wfuzz_core "$n" "$name"
			rc=$?
			echo "$( ((rc)) && echo finding || echo ok) wfuzz $(($(date +%s) - t0)) $rc" >>"$ustat"
			((rc)) && bad+=("writer fuzzer")
		fi
		if ! grep -q '^ok wfuzz1x ' "$ustat"; then
			put_aside "$G/wfuzz/$name-1x"
			t0=$(date +%s)
			v1x_fuzz_core "$n" "$name"
			rc=$?
			echo "$( ((rc)) && echo finding || echo ok) wfuzz1x $(($(date +%s) - t0)) $rc" >>"$ustat"
			((rc)) && bad+=("writer fuzzer 1.x")
		fi
		((${#bad[@]} == 0)) || { echo "findings: ${bad[*]}"; exit 1; }
	) >>"$G/$name-userspace.log" 2>&1 &
	upid=$!
	step "kernel campaign (KASAN kernel)" tests/kernel/campaign.sh \
		--corpus-dir "$G/corpus-fuzz_open" \
		--count "$count" --seed 1 --chunks "$rng" --vms "$vms" \
		"$K/$REFS_K618-kasan/arch/x86/boot/bzImage" "$G/campaign-kasan" &
	local kpid=$!
	step "kernel campaign (fuzz kernel)" tests/kernel/campaign.sh \
		--corpus-dir "$G/corpus-fuzz_open" \
		--count "$count" --seed 1000001 --chunks "$rng" --vms "$vms" \
		"$K/$REFS_K618-fuzz/arch/x86/boot/bzImage" "$G/campaign-fuzz"
	wait "$kpid" || fail=1
	wait "$upid"
	ustatus "$name" "$run" "$ustat" >>"$report" || fail=1
	sed 's/^/  /' "$G/$name-userspace.log" >>"$report"
	finish "$name"
}

# ustatus PART HARNESSES FILE: the report lines of the userspace steps of
# PART (segment-N or short) from FILE (one "ok|finding NAME SECONDS [EXIT]"
# line per step); a step without a line did not run (the subshell died) and
# fails too. Ends with the list of findings and the rerun that covers them;
# exit 1 for any of them.
ustatus() {
	local part=$1 run=$2 f=$3 h r t x bad=()
	for h in $run wfuzz wfuzz1x; do
		read -r r _ t x < <(awk -v h="$h" '$2 == h' "$f" | tail -1)
		local name=$h dir=$G/userspace/$h
		[[ $h == wfuzz ]] && name="writer fuzzer" dir=$G/wfuzz/$part
		[[ $h == wfuzz1x ]] && name="writer fuzzer 1.x" dir=$G/wfuzz/$part-1x
		case $r in
		ok) echo "- ok   userspace $name (${t} s)" ;;
		finding) echo "- FAIL userspace $name (a finding${x:+, exit $x}, $dir, ${t} s)"
			bad+=("$h") ;;
		*) echo "- FAIL userspace $name (did not run, $G/$part-userspace.log)"
			bad+=("$h") ;;
		esac
	done
	((${#bad[@]})) || return 0
	local hs=() wf=''
	for h in "${bad[@]}"; do
		if [[ $h == wfuzz* ]]; then wf+=" --$h"; else hs+=("$h"); fi
	done
	if [[ $part == short ]]; then
		echo "- findings in short: ${bad[*]}; after the fix: release-gate.sh short"
		return 1
	fi
	echo "- findings in segment ${part#segment-}: ${bad[*]}; after the fix: release-gate.sh rerun segment ${part#segment-} --from $commit$wf${hs[*]:+ ${hs[*]}}"
	return 1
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
	# spec 044 FR-028: the writer fuzzer's model, executor and corpus too
	# (refs-wstep is in userspace/tests: named here)
	git diff --exit-code -I '^VERSION [?]= ' "$prev" HEAD -- fs userspace \
		':!userspace/tests' fuzz tests/kernel/campaign.sh \
		scripts/kernel-integrate.sh tests/lab/w20/step.py tests/crash \
		tests/lab/wfuzz tests/kernel/step-flat.py \
		userspace/tests/refs_wstep.c userspace/tests/refs_wstep.h \
		userspace/tests/refs-wstep.c >/dev/null || return 1
	echo "carried over from gate commit $prev (fs, userspace apart from its unit tests, fuzz, the campaign and the writer fuzzer unchanged since, apart from the version)"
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
	# refs-fuse, then the kernel half on the 6.18.x module kernel (not
	# KASAN), one test VM per image
	REFS_MODULE="$K/$REFS_K618-module/fs/refs/refs.ko" \
		tests/perf/wbench.sh --out "$out" --bounds tests/perf/write-bounds.txt \
		--kernel "$K/$REFS_K618-module/arch/x86/boot/bzImage" \
		"$rset/3.4-4k/seed.raw:3.4" "$rset/3.7-4k/seed.raw:3.7" \
		"$rset/3.14-4k/seed.raw:3.14" || return 1
	# stored by write() once every step passed (never by a failed part)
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
	# wfuzz.py prefers refs-wstep-asan; make tools does not build it, and
	# the 2.2 gate's write part ran one older than the code (044 F5 back)
	step "build the ASan core executor" make -s -C userspace \
		build/refs-wstep-asan
	step "build the crashlog refs-fuse" nice -n 19 ionice -c3 \
		make -s -C userspace -j"$bjobs" B=build/crashlog \
		CFLAGS="-O2 -g -DREFS_TEST_WRITE_LOG" tools
	# 1.1 and 1.2 (scripts/gate-v1x.sh): their seeds and builds
	step "1.x seed set" v1x_seeds
	step "1.x build the crashlog refs-fuse" v1x_tools
	# the NBD logged device of kernel-crash.sh (the 039 trial on a fresh
	# work tree failed every kernel crash step without it)
	step "build logdev" make -s -C tests/crash
	# the kernels this part uses (write runs before checks from 2.3; a
	# kernel already built is only brought up to date)
	use_kernels $REFS_K618-{module,kasan,lockdep,nowrite}
	kernels "$REFS_K618 module kasan lockdep nowrite"
	grep -q '^- FAIL' "$report" && { fail=1; finish write; }
	# spec 044 FR-020, FR-027: the writer fuzzer's corpus first, on the
	# core executor, refs-fuse and (below, after the crash runs) the kernel
	step "wfuzz corpus (core executor)" env WFUZZ_CPUS="$ucpus" \
		tests/lab/wfuzz/wfuzz.sh corpus tests/lab/wfuzz/corpus \
		--rset "$rset" --out "$W/wfuzz-corpus" --workers "$workers"
	# every corpus step's seed image is there (a missing round-trip set
	# folder named here, not an empty --image for fuse-e2e.sh below)
	step "wfuzz corpus seeds" python3 -I tests/lab/wfuzz/wfuzz.py \
		list-corpus tests/lab/wfuzz/corpus --rset "$rset"
	while IFS=$'\t' read -r f img v prof; do
		step "wfuzz corpus fuse $(basename "$f")" tests/lab/w21/fuse-e2e.sh \
			--image "$img" --version "$v" --mnt "$mnt/e" --step "$f" --profile "$prof" \
			--out "$W/wfuzz-corpus-fuse/$(basename "$f" .step)"
	done < <(python3 -I tests/lab/wfuzz/wfuzz.py list-corpus \
		tests/lab/wfuzz/corpus --rset "$rset")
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
	# spec 044 FR-027: step format v2, each run recorded by the crashlog
	# build and checked at every commit and at qcuts seeded cuts
	step "fuse random sequences ($fmin min)" taskset -c "$ucpus" nice -n 19 ionice -c3 \
		tests/lab/w21/fuse-fuzz.sh --mntdir "$mnt/z" --out "$W/fuse-fuzz" \
		--workers "$workers" --minutes "$fmin" --format v2 --cuts "$qcuts" \
		--first-seed 50000000 --corpus tests/lab/w21/fuse-corpus.txt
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
	v1x_part fuse "$mnt/c"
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
	# the kernel: the write itests (038) on the 6.18.x module and on the
	# KASAN and lockdep kernels (panic_on_warn), the step files of the set
	# (029 B, the Linux side), then the crash runs and the soak on KASAN
	for k in module kasan lockdep; do
		bz=$K/$REFS_K618-$k/arch/x86/boot/bzImage
		local env=(env REFS_APPEND=panic_on_warn=1)
		[[ $k == module ]] && env=(env REFS_MODULE="$K/$REFS_K618-module/fs/refs/refs.ko")
		step "kernel write itest $k" "${env[@]}" REFS_NEED_LAB_IMAGES=1 \
			tests/kernel/write-itest.sh "$bz"
		# the KUnit suites ran in that step; they take 5 to 13 minutes of
		# each boot on KASAN, so the next steps of a slow kernel skip them
		[[ $k == module ]] ||
			env=(env REFS_NO_KUNIT=1 REFS_APPEND="kunit.enable=0 panic_on_warn=1")
		step "kernel write gates $k" "${env[@]}" tests/kernel/write-gate-itest.sh "$bz"
		# release 2.4 (spec 018, 051, 052, F-WR-135): symlinks, FIFOs,
		# sockets, device nodes, reparse points, integrity and
		# punch/zero range through the kernel, on module and KASAN
		[[ $k == lockdep ]] ||
			step "kernel wsl itest $k" "${env[@]}" tests/kernel/write-wsl-itest.sh "$bz"
		step "kernel step files $k" "${env[@]}" tests/kernel/write-step-itest.sh \
			"$bz" --mnt "$mnt/k" --set "$rset" --out "$W/kernel-step-$k" --keep
		# long mixed sequences (029 E) through the kernel: the 3000
		# operation steps of 038 T025 (--kseq), on KASAN
		[[ $k == kasan ]] && ! ((quick)) &&
			step "kernel sequences $k" "${env[@]}" tests/kernel/write-step-itest.sh \
				"$bz" --mnt "$mnt/k" --set "$kseq" --out "$W/kernel-seq-$k"
	done
	# the read-only build (FR-021): every request for writing refused,
	# nothing written (spec 038 T028, spec 042 FR-004)
	step "kernel write gates nowrite" env \
		REFS_MODULE="$K/$REFS_K618-nowrite/fs/refs/refs.ko" \
		tests/kernel/write-gate-itest.sh \
		"$K/$REFS_K618-nowrite/arch/x86/boot/bzImage" --nowrite
	bz=$K/$REFS_K618-kasan/arch/x86/boot/bzImage
	# spec 042 FR-020, SC-006: the five stale views on writable mounts
	step "kernel stale views kasan" env REFS_APPEND=panic_on_warn=1 \
		tests/kernel/stale-views.sh "$bz" --out "$W/stale-views"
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
	# spec 058 T094: a volume `refsutil leak /a` repaired (checkpoint flags
	# 0x268A), written by the kernel driver
	step "kernel crash 3.14 leak flag cuts" \
		tests/lab/w21/cut-accept.sh "$W/kernel-crash/leak-flag-cuts" -- \
		env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh "$bz" \
		--image "${FLAG8:-/mnt/vm/linux-refs-work/ckpt-0x268a}/exp404-objtab.after.raw" \
		--version 3.14 --cuts "$cuts" --seed 1 --out "$W/kernel-crash/leak-flag-cuts"
	# spec 059: the kernel driver on new 1.1 and 1.2 volumes of mkfs.refs
	step "kernel crash on new 1.x volumes" tests/lab/mkfs-1x-kernel.sh \
		"$bz" "$W/kernel-crash/mkfs-1x" "$(((cuts + 3) / 4))"
	# spec 044 FR-008, FR-027: the corpus, then kfuzz sequences of step
	# format v2 per version on the KASAN kernel (one VM boot each; seeds
	# 60,000,000 upward, FR-021), judged as the crash runs are, with the
	# errno rule of the writer fuzzer's model
	while IFS=$'\t' read -r f img v prof; do
		step "kernel wfuzz corpus $(basename "$f")" \
			tests/lab/w21/cut-accept.sh "$W/kernel-wfuzz-corpus/$(basename "$f" .step)" -- \
			env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh "$bz" \
			--image "$img" --version "$v" --step "$f" --cuts "$qcuts" \
			--profile "$prof" --seed 1 --out "$W/kernel-wfuzz-corpus/$(basename "$f" .step)"
	done < <(python3 -I tests/lab/wfuzz/wfuzz.py list-corpus \
		tests/lab/wfuzz/corpus --rset "$rset")
	local kops=1000 kcuts=40 kprof=(mixed held namespace data links streams)
	((quick)) && kops=200 kcuts=$qcuts
	local vi=0
	for f in 3.4-4k:3.4 3.7-4k:3.7 3.14-4k:3.14; do
		vi=$((vi + 1))
		for ((r = 1; r <= kfuzz; r++)); do
			k=$((60000000 + vi * 1000 + r))
			step "kernel fuzz ${f%%:*} $r" \
				tests/lab/w21/cut-accept.sh "$W/kernel-fuzz/${f%%:*}-$r" -- \
				env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh "$bz" \
				--image "$rset/${f%%:*}/seed.raw" --version "${f#*:}" \
				--format v2 --profile "${kprof[$(((r - 1) % ${#kprof[@]}))]}" \
				--prefix "wf$k" --ops "$kops" --cuts "$kcuts" --seed "$k" \
				--out "$W/kernel-fuzz/${f%%:*}-$r"
		done
	done
	v1x_part kernel -
	step "kernel soak" tests/soak/kernel-soak.sh "$bz" --out "$W/kernel-soak" \
		--time "$soak" "${imgs[@]}"
	# spec 044 FR-030 (Q-004 (a)): the fuzz images of the Windows sample,
	# per version the final image of one passing core sequence and one
	# refs-fuse sequence; the fuzz runs' cut images join cut-sample.sh's
	# 10 % (fuse-fuzz keeps no passing run: the kernel fuzz runs above)
	vi=0
	for v in 3.4 3.7 3.14; do
		vi=$((vi + 1))
		step "Windows sample: core sequence $v" env WFUZZ_CPUS="$ucpus" \
			tests/lab/wfuzz/wfuzz.sh run --out "$W/winsample/core-run-$v" \
			--rset "$rset" --runs 1 --first-seed $((70000000 + vi)) \
			--versions "$v" --profiles mixed --workers 1 \
			--save-final "$W/winsample"
		step "Windows sample: refs-fuse sequence $v" tests/lab/w21/fuse-e2e.sh \
			--image "$rset/$v-4k/seed.raw" --version "$v" --mnt "$mnt/e" \
			--format v2 --profile mixed --prefix "wf$((71000000 + vi))" \
			--seed $((71000000 + vi)) --ops 300 --keep \
			--out "$W/winsample/fuse-$v"
	done
	{
		echo
		echo "Windows sample of the writer fuzzer (spec 044 FR-030, manual):"
		find "$W/winsample" -name final.raw -o -name volume.raw 2>/dev/null |
			sort | sed 's/^/  /'
		echo "  and the cut images of $W/kernel-fuzz/*/cuts in the $wsample % cut sample"
		echo "  (tests/lab/w21/cut-sample.sh --percent $wsample RUN:SEED...)"
	} >>"$report"
	# alone at the end, on the P-cores (spec 039 FR-006)
	step "write speed (baseline 2.1)" wperf
	grep -q '^- FAIL' "$report" && fail=1
	# the baseline (committed with the release, T018) only when the whole
	# part passed on a clean, full run: a failed part leaves the tree as it
	# was
	if ((!fail && !quick && !dirty && !dry && !trial)) && [[ -s $G/wperf/summary.json ]]; then
		step "store the write baseline 2.1" \
			tests/perf/save-baseline.sh --write --replace 2.1 "$G/wperf"
	fi
	finish write
}

spaces() {
	local ss=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces} v
	begin spaces
	echo "linux-storage-spaces: $(git -C "$ss" log --oneline -1)" >>"$report"
	export SSPACES_DIR=$ss
	step "linux-storage-spaces tools" make -s -C "$ss" tools
	step "make itest-spaces" make -s itest-spaces
	need_kernels "$REFS_K618 builtin module kasan" "$REFS_K73 builtin"
	step "kernel driver on the exported spaces" tests/lab/itest-spaces-kernel.sh
	use_kernels $REFS_K618-{builtin,module,kasan}-dm $REFS_K73-builtin-dm
	for v in "$REFS_K618 builtin" "$REFS_K618 module" "$REFS_K618 kasan" "$REFS_K73 builtin"; do
		# shellcheck disable=SC2086 # v is words
		step "build $v dm" env JOBS="$bjobs" tests/kernel/build-kernel.sh $v
	done
	grep -q '^- FAIL' "$report" ||
		step "dm-sspaces (itest-spaces-dm)" tests/lab/itest-spaces-dm.sh
	grep -q '^- FAIL' "$report" && fail=1
	finish spaces
}

# the linux-storage-spaces checkout and commit the spaces parts use
sspaces_dir() { echo "${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces}"; }
sspaces_rev() { git -C "$(sspaces_dir)" rev-parse --short=12 HEAD 2>/dev/null; }
# spaces-rw passed on this commit with the linux-storage-spaces of now
spaces_rw_current() {
	[[ -f $G/spaces-rw.passed &&
		$(cat "$G/spaces-rw.sspaces" 2>/dev/null) == "$(sspaces_rev)" ]]
}

# spec 056: ReFS writing on Storage Spaces (TR-004, TR-001 Linux side,
# TR-010, TR-011); never carried (carry refuses it)
spaces_rw() {
	local ss v S
	ss=$(sspaces_dir)
	S=$G/spaces-rw
	begin spaces-rw
	echo "linux-storage-spaces: $(git -C "$ss" log --oneline -1)" >>"$report"
	export SSPACES_DIR=$ss
	step "linux-storage-spaces tools" make -s -C "$ss" tools
	# the tool's own help (the man page escapes its hyphens: \-\-read\-write)
	# (into a variable first: with pipefail an early grep -q exit would
	# fail the pipeline)
	local help
	help=$("$ss/build/sspaces-setup" --help 2>&1)
	if ((!dry)) && [[ $help != *--read-write* ]]; then
		echo "- FAIL linux-storage-spaces at $ss has no --read-write (2.0.0-beta1 or later needed)" >>"$report"
		fail=1
		finish spaces-rw
	fi
	((dry)) || sspaces_rev >"$G/spaces-rw.sspaces"
	use_kernels $REFS_K618-{module,kasan}-dm
	for v in "$REFS_K618 module" "$REFS_K618 kasan"; do
		# shellcheck disable=SC2086 # v is words
		step "build $v dm" env JOBS="$bjobs" tests/kernel/build-kernel.sh $v
	done
	((fail)) && finish spaces-rw
	step "tools" make -s -C userspace tools
	# no VM, nothing written: the verdicts, read-only exports unchanged
	step "spaces read-write verdicts (itest-spaces-rw --host)" \
		tests/lab/itest-spaces-rw.sh --host
	((dry || resume)) || rm -rf "$S"
	((dry)) || mkdir -p "$S/mnt"
	for v in module kasan; do
		step "kernel writer on the spaces, $REFS_K618 $v (itest-spaces-rw)" \
			tests/lab/itest-spaces-rw.sh --mnt "$S/mnt" --out "$S/$v" \
			--variant "$REFS_K618-$v" --seed "$srseed" --ops "$srops"
	done
	# spec 056 T079 (TR-006): copy= views in the VM, a damaged page served
	# from another copy, every image unchanged (the KASAN dm kernel built
	# above; needs a trial run first, owner rule)
	step "copy= views, $REFS_K618 kasan (copies-itest)" \
		tests/kernel/copies-itest.sh "$K/$REFS_K618-kasan-dm/arch/x86/boot/bzImage"
	{
		echo
		echo "Manual steps (spec 056; the part cannot pass them itself):"
		echo "  TR-001 Windows round trips of the written members, for each pool in $S/module:"
		echo "    tests/lab/w20/wincheck.sh --members POOLDIR/m*.raw --pool-version N"
		find "$S/module" -mindepth 1 -maxdepth 1 -type d ! -name steps ! -name 'logs-*' \
			2>/dev/null | sort | sed 's/^/    /'
		echo "  TR-002 crash cuts on mirrors: $srcuts per layout and path on Server 2025,"
		echo "    $((srcuts < 20 ? srcuts : 20)) on each other version (tests/crash/crash-run.sh --members ... --logs ...),"
		echo "    10 % of the cut images to Windows"
		echo "  TR-003 error paths: thin ENOSPC, differing copies (tests/lab/spaces-flip.py),"
		echo "    a copy that fails writes"
	} >>"$report"
	grep -q '^- FAIL' "$report" && fail=1
	finish spaces-rw
}

# spec 043 (2.2): refs-upgrade, the plan's gate parts upg-unit to upg-style.
# The lab inputs come as the scripts' own arguments (word-split):
# UPG_REFUSAL_ARGS for refusals.sh (--source NAME=IMAGE, --corpus IMAGE),
# UPG_PAIRS a pairs.sh manifest, UPG_CKPT_PAIRS the SOURCE:CAPTURE pairs of
# ckpt-oracle.sh, UPG_ROUNDTRIP_ARGS and UPG_STATES_ARGS for the Windows
# parts, which run only with UPG_WINDOWS=1 (they take the VM lock; else the
# report names them as the manual RE-lab step). The scripts exit 77 when
# the shipped tool refuses a step for a part not written yet (an open gap;
# none since F-WR-126): that fails the part.
upgrade() {
	local s t=tests/upgrade
	begin upgrade
	for s in refs_upgrade_opts refs_upgrade_run refs_upgrade_crash; do
		step "upg-unit $s" env TMPDIR="${TMPDIR:-/tmp}" REFS_TEST_SUITES=$s \
			nice -n 19 userspace/build/refs-kunit
	done
	step "upg-unit exit codes" $t/exit-codes.sh userspace/build
	step "upg-unit old records" $t/old-records.sh userspace/build
	# shellcheck disable=SC2086 # the arguments are words
	step "upg-refuse and upg-check" $t/refusals.sh ${UPG_REFUSAL_ARGS:-}
	step "upg-journal (a Windows 3.4 source with the journal on)" $t/journal.sh
	step "upg-oracle" $t/pairs.sh "${UPG_PAIRS:-$PWD/tests/upgrade/pairs-lab.txt}"
	# the checkpoint pairs default to the oracle manifest's SOURCE:CAPTURE pairs
	[[ -n ${UPG_CKPT_PAIRS:-} ]] || UPG_CKPT_PAIRS=$(grep -v '^#' "${UPG_PAIRS:-$PWD/tests/upgrade/pairs-lab.txt}" |
		awk 'NF == 3 { printf "%s:%s ", $2, $3 }')
	# shellcheck disable=SC2086 # the pairs are words
	step "upg-oracle checkpoint fields" $t/ckpt-oracle.sh ${UPG_CKPT_PAIRS:-}
	# spec 048 and G-10: U4 to U13 run in the shipped build since U-8 to
	# U-11 are facts (F-WR-126); every difference must be on the allowed list
	step "upg-oracle 048" $t/pairs.sh "${UPG_PAIRS_048:-$PWD/tests/upgrade/pairs-lab-048.txt}"
	step "upg-oracle G-10" $t/pairs.sh "${UPG_PAIRS_G10:-$PWD/tests/upgrade/pairs-lab-g10.txt}"
	# shellcheck disable=SC2046 # the pairs are words
	step "upg-oracle 048 and G-10 checkpoint fields" $t/ckpt-oracle.sh \
		$(grep -hv '^#' "${UPG_PAIRS_048:-$PWD/tests/upgrade/pairs-lab-048.txt}" \
			"${UPG_PAIRS_G10:-$PWD/tests/upgrade/pairs-lab-g10.txt}" |
			awk 'NF == 3 { printf "%s:%s ", $2, $3 }')
	if [[ ${UPG_WINDOWS:-0} == 1 ]]; then
		# shellcheck disable=SC2086 # the arguments are words
		step "upg-roundtrip" $t/roundtrip.sh ${UPG_ROUNDTRIP_ARGS:-}
		# shellcheck disable=SC2086 # the arguments are words
		step "upg-states" $t/states.sh ${UPG_STATES_ARGS:-}
	else
		echo "- manual upg-roundtrip and upg-states: the RE lab runs $t/roundtrip.sh and $t/states.sh (or UPG_WINDOWS=1)" >>"$report"
	fi
	step "upg-fuzz fuzz_upgrade_opts" uharness fuzz_upgrade_opts
	step "upg-fuzz fuzz_upgrade_class" uharness fuzz_upgrade_class
	step "upg-style man page" tests/tools/refs-upgrade-man-test.sh userspace/build
	finish upgrade
}

# The fuzz rules of userspace/Makefile: from "# Fuzzing:" to fuzz-build,
# as "FIRST LAST" in the file of commit REV
fuzz_rules_of() {
	git show "$1:userspace/Makefile" 2>/dev/null |
		awk '/^# Fuzzing:/ { a = NR } a && /^fuzz-build:/ { print a, NR; exit }'
}

# makefile_fuzz_only REV: every change of userspace/Makefile since REV lies
# in its fuzz rules (on both sides)
makefile_fuzz_only() {
	local olo ohi lo hi
	read -r olo ohi < <(fuzz_rules_of "$1")
	read -r lo hi < <(fuzz_rules_of HEAD)
	[[ -n $olo && -n $lo ]] || return 1
	git diff -U0 "$1" HEAD -- userspace/Makefile |
		awk -v olo="$olo" -v ohi="$ohi" -v lo="$lo" -v hi="$hi" '
		function out(s, l, h,   p, a, c) {
			p = split(substr(s, 2), a, ",")
			c = p > 1 ? a[2] : 1
			return a[1] < l || (c > 0 ? a[1] + c - 1 : a[1]) > h
		}
		/^@@/ { if (out($2, olo, ohi) || out($3, lo, hi)) bad = 1 }
		END { exit bad }'
}

# changes_since REV: git diff --stat REV HEAD and the changed files outside
# the test paths (tests/, fuzz/, docs/, fs/refs/tests/, userspace/tests/,
# the fuzz rules of userspace/Makefile), for a carried or rerun report
changes_since() {
	local f outside=()
	echo
	echo "Changes since $1 (git diff --stat $1 HEAD):"
	echo
	git diff --stat "$1" HEAD | sed 's/^/    /'
	while read -r f; do
		case $f in
		tests/* | fuzz/* | docs/* | fs/refs/tests/* | userspace/tests/*) continue ;;
		userspace/Makefile) makefile_fuzz_only "$1" && continue ;;
		esac
		outside+=("$f")
	done < <(git diff --name-only "$1" HEAD)
	echo
	if ((${#outside[@]})); then
		echo "Changed outside the test paths (tests/, fuzz/, docs/, fs/refs/tests/, userspace/tests/, the fuzz rules of userspace/Makefile):"
		printf '  %s\n' "${outside[@]}"
	else
		echo "Nothing changed outside the test paths (tests/, fuzz/, docs/, fs/refs/tests/, userspace/tests/, the fuzz rules of userspace/Makefile)."
	fi
}

refuse() {	# refuse MESSAGE: a rerun or carry that may not run
	echo "release-gate: $*" >&2
	exit 2
}

gate_of() {	# gate_of REV: the gate folder of commit REV
	local prev
	prev=$(git rev-parse --short=12 "$1^{commit}" 2>/dev/null) ||
		refuse "unknown commit $1"
	echo "/mnt/vm/linux-refs-gate/$prev"
}

# rerun segment N --from REV [--wfuzz] [--wfuzz1x] [HARNESS ...]: the failed steps of
# segment N again on this commit; the steps that passed on REV are carried
rerun() {
	local n rev='' wf=0 wf1=0 names=() run=() h prev PG ulog slog
	[[ ${1:-} == segment ]] || refuse "rerun segment N --from REV [--wfuzz] [--wfuzz1x] [HARNESS ...]"
	n=${2:-}
	[[ $n =~ ^[1-9][0-9]*$ ]] || refuse "rerun: segment 1 to $SEGMENTS"
	((n <= SEGMENTS)) || refuse "rerun: segment 1 to $SEGMENTS"
	shift 2
	while (($#)); do
		case $1 in
		--from) rev=${2:-}; shift ;;
		--wfuzz) wf=1 ;;
		--wfuzz1x) wf1=1 ;;
		--*) refuse "rerun: unknown option $1" ;;
		*) names+=("$1") ;;
		esac
		shift
	done
	[[ -n $rev ]] || refuse "rerun: --from REV is required"
	PG=$(gate_of "$rev") || exit 2
	prev=${PG##*/}
	[[ -f $PG/segment-$n.md ]] || refuse "rerun: $PG/segment-$n.md does not exist"
	for h in "KASAN kernel" "fuzz kernel"; do
		grep -qF -- "- ok   kernel campaign ($h)" "$PG/segment-$n.md" ||
			refuse "rerun: the kernel campaign ($h) did not pass in $PG/segment-$n.md"
	done
	[[ -f $PG/segment-$n-userspace.log ]] || refuse "rerun: $PG/segment-$n-userspace.log does not exist"
	for h in "${names[@]}"; do
		[[ " ${HARNESSES[n - 1]} " == *" $h "* ]] ||
			refuse "rerun: $h is not a harness of segment $n (${HARNESSES[n - 1]})"
	done
	# every harness of the segment either runs again or passed on REV
	for h in ${HARNESSES[n - 1]}; do
		if [[ " ${names[*]} " == *" $h "* ]]; then
			run+=("$h")
		elif ! grep -qxE "$h: [0-9]+ runs, no findings" "$PG/segment-$n-userspace.log"; then
			refuse "rerun: $h did not pass in $PG/segment-$n-userspace.log; name it to run it again"
		fi
	done
	# the writer fuzzer: its own line (from 2.3), or before 2.3 the one
	# userspace line of all harnesses and the writer fuzzer
	((wf)) || grep -qE '^- ok   (userspace writer fuzzer \(|userspace .*, writer fuzzer$|writer fuzzer \(carried)' \
		"$PG/segment-$n.md" ||
		refuse "rerun: the writer fuzzer of segment $n did not pass on $prev; give --wfuzz"
	# before 2.0.0-beta7 no segment ran it on 1.x: then it runs now
	((wf1)) || grep -qE '^- ok   .*writer fuzzer 1\.x \(' "$PG/segment-$n.md" ||
		refuse "rerun: the writer fuzzer on 1.x of segment $n did not pass on $prev; give --wfuzz1x"
	((${#run[@]} || wf || wf1)) || refuse "rerun: nothing to run (name the harnesses or give --wfuzz, --wfuzz1x)"

	begin "segment-$n"
	{
		echo "Carried from gate commit $prev: the kernel campaigns and the userspace steps that passed there; rerun on $commit: ${run[*]}$( ((wf)) && echo " writer fuzzer")$( ((wf1)) && echo " writer fuzzer 1.x")"
		echo
		echo "Carried from $prev ($PG/segment-$n.md, $PG/segment-$n-userspace.log):"
		grep -E '^- (ok   kernel campaign |kernel campaign (chunks|corpus))' "$PG/segment-$n.md" |
			sed "s/\$/ (carried from $prev)/"
		for h in ${HARNESSES[n - 1]}; do
			[[ " ${run[*]} " == *" $h "* ]] && continue
			echo "- ok   $(grep -xE "$h: [0-9]+ runs, no findings" "$PG/segment-$n-userspace.log" | tail -1) (carried from $prev)"
		done
		if ((!wf)); then
			echo "- ok   writer fuzzer (carried from $prev)"
			# not the block of 1.x (seeds 57,000,000 upward)
			awk '/^wfuzz: .*seeds 57/ { p = 0; next } /^wfuzz: / { p = 1; print "  " $0; next } p && /^  / { print "  " $0; next } { p = 0 }' \
				"$PG/segment-$n-userspace.log"
		fi
		if ((!wf1)); then
			echo "- ok   writer fuzzer 1.x (carried from $prev)"
			awk '/^wfuzz: .*seeds 57/ { p = 1; print "  " $0; next } p && /^  / { print "  " $0; next } { p = 0 }' \
				"$PG/segment-$n-userspace.log"
		fi
		echo
		echo "Rerun on $commit:"
	} >>"$report"
	# one build at a time for reruns side by side (the same work tree)
	step "segment-$n build harnesses and tools" \
		flock "$G/.build.lock" make -s -C userspace -j"$bjobs" fuzz-build tools
	((fail)) && finish "segment-$n"
	ulog=$G/segment-$n-rerun-userspace.log
	: >"$ulog"
	for h in "${run[@]}"; do
		# a fresh output folder: findings of an earlier run stay aside
		((dry)) || [[ ! -e $G/userspace/$h ]] ||
			mv "$G/userspace/$h" "$G/userspace/$h.old-$(date +%Y%m%d-%H%M%S)"
		step "segment-$n rerun $h" uharness "$h"
		slog=$G/$(echo "segment-$n rerun $h" | tr ' /' '__').log
		cat "$slog" >>"$ulog"
		sed 's/^/  /' "$slog" >>"$report"
	done
	# a finding above does not stop the others (as in the segment)
	if ((wf)); then
		((dry)) || [[ ! -e $G/wfuzz/segment-$n ]] ||
			mv "$G/wfuzz/segment-$n" "$G/wfuzz/segment-$n.old-$(date +%Y%m%d-%H%M%S)"
		step "segment-$n rerun writer fuzzer" wfuzz_core "$n"
		slog=$G/$(echo "segment-$n rerun writer fuzzer" | tr ' /' '__').log
		cat "$slog" >>"$ulog"
		sed 's/^/  /' "$slog" >>"$report"
	fi
	if ((wf1)); then
		((dry)) || [[ ! -e $G/wfuzz/segment-$n-1x ]] ||
			mv "$G/wfuzz/segment-$n-1x" "$G/wfuzz/segment-$n-1x.old-$(date +%Y%m%d-%H%M%S)"
		step "segment-$n rerun writer fuzzer 1.x" v1x_fuzz_core "$n" "segment-$n"
		slog=$G/$(echo "segment-$n rerun writer fuzzer 1.x" | tr ' /' '__').log
		cat "$slog" >>"$ulog"
		sed 's/^/  /' "$slog" >>"$report"
	fi
	changes_since "$prev" >>"$report"
	finish "segment-$n"
}

# carry PART --from REV --reason TEXT [--note FILE]: PART passed on REV
carry() {
	local p=${1:-} rev='' reason='' note='' PG prev
	case $p in
	spaces-rw) refuse "carry: spaces-rw is never carried (spec 056): run it on this commit" ;;
	checks | spaces | write | upgrade | segment-[1-4]) ;;
	*) refuse "carry checks|spaces|write|upgrade|segment-N --from REV --reason TEXT [--note FILE]" ;;
	esac
	shift
	while (($#)); do
		case $1 in
		--from) rev=${2:-}; shift ;;
		--reason) reason=${2:-}; shift ;;
		--note) note=${2:-}; shift ;;
		*) refuse "carry: unknown argument $1" ;;
		esac
		shift
	done
	[[ -n $rev && -n $reason ]] || refuse "carry: --from REV and --reason TEXT are required"
	[[ -z $note || -r $note ]] || refuse "carry: cannot read the note $note"
	PG=$(gate_of "$rev") || exit 2
	prev=${PG##*/}
	if [[ ! -f $PG/$p.passed ]]; then
		[[ $p == write && -n $note ]] ||
			refuse "carry: $PG/$p.passed does not exist$([[ $p == write ]] && echo " (write: or give --note FILE)")"
	fi
	begin "$p"
	{
		echo "Carried from gate commit $prev: $reason"
		echo
		if [[ -f $PG/$p.passed ]]; then
			echo "- ok   $p passed on $prev ($PG/$p.md) (carried from $prev)"
		else
			echo "- ok   $p on $prev by the note below (carried from $prev; $PG/$p.passed does not exist)"
		fi
		if [[ -n $note ]]; then
			echo
			echo "Note ($note):"
			echo
			sed 's/^/    /' "$note"
		fi
		changes_since "$prev"
	} >>"$report"
	finish "$p"
}

# trial PART [N] | trial NAME...: a part, or harnesses and writer fuzzer
# runs, at their gate length in $G/trial (G set above); never passed
trial() {
	local a h n k mnt
	if [[ ${1:-} == v1x:list ]]; then
		for a in checks fuse kernel; do v1x_names "$a" | sed "s/^/v1x:/"; done
		return 0
	fi
	[[ -n ${1:-} ]] || refuse "trial write|checks|spaces|spaces-rw|upgrade|short|segment N, or trial HARNESS|wfuzz[:N]|wfuzz1x[:N]|v1x:NAME|w24steps|wsl:module|wsl:kasan..."
	case $1 in
	write | checks | spaces | upgrade) "$1"; return ;;
	spaces-rw) spaces_rw ;;	# it exits
	segment) segment "${2:?trial segment N}" ;;	# it exits
	short) segment short ;;	# it exits
	esac
	for a; do	# every name checked before anything runs
		case $a in
		wfuzz | wfuzz:[1-4] | wfuzz1x | wfuzz1x:[1-4]) ;;	# SEGMENTS
		v1x:checks | v1x:fuse | v1x:kernel) ;;
		v1x:*)	{ v1x_names checks; v1x_names fuse; v1x_names kernel; } |
				grep -xF -- "${a#v1x:}" >/dev/null ||	# reads all: pipefail
				refuse "trial: no 1.x step ${a#v1x:} (trial v1x:list)" ;;
		w24steps | wsl:module | wsl:kasan) ;;	# 2.4's gate steps
		fuzz_*) [[ -f fuzz/$a.c || -d fuzz/corpus/$a ]] ||
			refuse "trial: no harness $a (fuzz/$a.c)" ;;
		*) refuse "trial: $a is not a part, a harness (fuzz_*), wfuzz[:N], wfuzz1x[:N], v1x:NAME, w24steps or wsl:module|kasan" ;;
		esac
	done
	begin trial
	echo "Trial of: $*" >>"$report"
	# the 2.4 steps need the tools only (no harness build)
	n="fuzz-build tools"
	[[ " $* " =~ \ (fuzz_|wfuzz) ]] || n=tools
	# shellcheck disable=SC2086 # n is words
	step "build harnesses and tools" \
		flock "$G/.build.lock" make -s -C userspace -j"$bjobs" $n
	if [[ " $* " == *" v1x:"* ]]; then
		step "1.x seed set" v1x_seeds
		step "1.x build the crashlog refs-fuse" v1x_tools
		step "build logdev" make -s -C tests/crash
		mnt=$(mktemp -d "${TMPDIR:-/tmp}/refs-gate-v1x.XXXXXX") || exit 2
		trap 'fusermount3 -u -q "$mnt" 2>/dev/null; rmdir "$mnt" 2>/dev/null' EXIT
	fi
	[[ " $* " == *" v1x:k"[cefk]* || " $* " == *" wsl:kasan"* ]] &&
		need_kernels "$REFS_K618 kasan"
	[[ " $* " == *" wsl:module"* ]] && need_kernels "$REFS_K618 module"
	((fail)) && finish trial
	for a; do
		if [[ $a == v1x:* ]]; then
			case $a in
			v1x:checks | v1x:fuse | v1x:kernel) v1x_part "${a#v1x:}" "$mnt" ;;
			*) v1x_step "${a#v1x:}" "$mnt" ;;
			esac
			continue
		fi
		if [[ $a == w24steps ]]; then
			h="trial lab steps 2.4 (w24)"
			rm -rf "$G/w24-steps"
			step "$h" env REFS_CACHE="$C" JOBS="$workers" \
				tests/lab/w24/gate-steps.sh userspace/build "$G/w24-steps"
		elif [[ $a == wsl:* ]]; then
			k=${a#wsl:}
			h="trial kernel wsl itest $k"
			if [[ $k == module ]]; then
				step "$h" env REFS_MODULE="$K/$REFS_K618-module/fs/refs/refs.ko" \
					tests/kernel/write-wsl-itest.sh "$K/$REFS_K618-module/arch/x86/boot/bzImage"
			else
				step "$h" env REFS_APPEND=panic_on_warn=1 \
					tests/kernel/write-wsl-itest.sh "$K/$REFS_K618-kasan/arch/x86/boot/bzImage"
			fi
		elif [[ $a == wfuzz1x* ]]; then
			n=1
			[[ $a == wfuzz1x:* ]] && n=${a#wfuzz1x:}
			((dry)) || [[ ! -e $G/wfuzz/segment-$n-1x ]] ||
				mv "$G/wfuzz/segment-$n-1x" "$G/wfuzz/segment-$n-1x.old-$(date +%Y%m%d-%H%M%S)"
			h="trial writer fuzzer 1.x $n"
			step "$h" v1x_fuzz_core "$n" "segment-$n"
		elif [[ $a == wfuzz* ]]; then
			n=1
			[[ $a == wfuzz:* ]] && n=${a#wfuzz:}
			((dry)) || [[ ! -e $G/wfuzz/segment-$n ]] ||
				mv "$G/wfuzz/segment-$n" "$G/wfuzz/segment-$n.old-$(date +%Y%m%d-%H%M%S)"
			h="trial writer fuzzer $n"
			step "$h" wfuzz_core "$n"
		else
			((dry)) || [[ ! -e $G/userspace/$a ]] ||
				mv "$G/userspace/$a" "$G/userspace/$a.old-$(date +%Y%m%d-%H%M%S)"
			h="trial $a"
			step "$h" uharness "$a"
		fi
		sed 's/^/  /' "$G/$(echo "$h" | tr ' /' '__').log" >>"$report"
	done
	finish trial
}

status() {
	local p ok=1 why from
	echo "release gate for commit $commit$( ((dirty)) && echo " (uncommitted changes)")"
	for p in write checks spaces spaces-rw upgrade segment-1 segment-2 segment-3 segment-4; do
		if [[ $p == spaces-rw && -f $G/$p.passed ]] && ! spaces_rw_current; then
			# never carried, also not across linux-storage-spaces commits
			echo "  $p: passed with linux-storage-spaces $(cat "$G/spaces-rw.sspaces" 2>/dev/null), now $(sspaces_rev): run again"
			ok=0
		elif [[ -f $G/$p.passed ]]; then
			from=$(sed -n 's/^Carried from gate commit \([0-9a-f]*\):.*/\1/p' "$G/$p.md" 2>/dev/null | head -1)
			echo "  $p: passed${from:+ (carried from $from)}"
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
	# a fix release's part: whether it stands in for the segments is the
	# owner's decision, so it does not make the gate pass
	[[ -f $G/short.md ]] &&
		echo "  short: $([[ -f $G/short.passed ]] && echo passed || tail -1 "$G/short.md")"
	((ok)) && echo "GATE PASSED" || echo "gate not passed yet"
	((ok))
}

# ready [PART...]: what would stop each part, without running anything
ready() {
	local p text wrong=0
	(($#)) || set -- write checks spaces spaces-rw upgrade segment-{1..4}
	for p; do
		if text=$(part_ready "$p"); then
			echo "$p: ready"
		else
			echo "$p: NOT ready"
			wrong=1
		fi
		[[ -z $text ]] || echo "  ${text//$'\n'/$'\n'  }"
	done
	return $wrong
}

# nothing may stop a part in its last hour that can be seen before its first
case $part in
checks | spaces | spaces-rw | write | upgrade | segment | short)
	name=$part
	[[ $part == segment ]] && name=segment-${2:-}
	if ((!quick && !dry && !unready)) && ! out=$(part_ready "$name"); then
		echo "release-gate: $name is not ready (--unready runs it all the same):" >&2
		echo "  ${out//$'\n'/$'\n'  }" >&2
		exit 2
	fi ;;
esac

case $part in
ready) ready "${@:2}" ;;
checks) checks ;;
spaces) spaces ;;
spaces-rw) spaces_rw ;;
write) write ;;
upgrade) upgrade ;;
segment) segment "${2:?segment N}" ;;
short) segment short ;;
status) status ;;
rerun) rerun "${@:2}" ;;
carry) carry "${@:2}" ;;
trial) trial "${@:2}" ;;
all)	# write, checks, the others, then the segments, back to back, up to
	# the first failure
	for p in write checks spaces spaces-rw upgrade "segment 1" "segment 2" "segment 3" "segment 4"; do
		if [[ -f $G/${p/ /-}.passed ]] &&
			{ [[ $p != spaces-rw ]] || spaces_rw_current; }; then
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
*) echo "usage: release-gate.sh [options] write|checks|spaces|spaces-rw|upgrade|short|segment N|all|status"
   echo "       release-gate.sh [options] ready [write|checks|spaces|spaces-rw|upgrade|short|segment-N ...]"
   echo "       release-gate.sh [options] rerun segment N --from REV [--wfuzz] [--wfuzz1x] [HARNESS ...]"
   echo "       release-gate.sh [options] trial write|checks|spaces|spaces-rw|upgrade|short|segment N"
   echo "       release-gate.sh [options] trial HARNESS|wfuzz[:N]|wfuzz1x[:N]|v1x:NAME|w24steps|wsl:module|wsl:kasan ..."
   echo "       release-gate.sh [options] carry checks|spaces|write|upgrade --from REV --reason TEXT [--note FILE]"
   exit 2 ;;
esac
