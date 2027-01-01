#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# kernel-crash.sh: 029 part F on the kernel writer (spec 038 T026), the
# kernel's form of fuse-crash.sh. A copy of SEED is served by logdev
# (tests/crash, an NBD server that records every write and flush of the
# guest); the QEMU test VM (tests/kernel/run.sh, the disk as ::rw=step
# ::nbd) mounts it read-write and runs a generated step file (029 part B,
# step-flat.py, init.c step_disk(), commit=5). Each operation's result
# line reaches the host on the serial console and is stamped with the
# host's clock as it arrives (never before the operation returned), which
# is the clock of logdev's log: ops.json in run-step.py's form. Then
# crash-run.sh cuts the log at seeded points, replays each cut onto the
# seed and checks: the strict checker, the reader, and per operation the
# old or the new state (every operation whose fsync or sync returned
# before the cut: new). With --kill QEMU is killed (SIGKILL) at a seeded
# operation instead of the clean unmount, and the image as the kill left
# it is checked the same way (one cut: all of the log). The summary sorts
# failed cuts: "prefix" (only files of data operations whose size at the
# cut is 0 or whole pages: buffered data not written back yet, the kernel
# form of 037's Open 2), "lost" (an fsynced or synced operation missing:
# must be 0), "other".
#
# --poison N (T007, FR-006): logdev fails every write and flush after
# the first N writes with EIO (a device that went bad): the mount must
# turn read-only (logged), the operations after it fail, every file still
# reads, the unmount works, and the image as the device kept it is
# checked as a cut of all of the log.
#
# --pending (T010, F-WR-082): no step file; the init writes /p/held and
# /p/kept, opens /p/held, unlinks it, syncs, and QEMU is killed before
# the last close. The image must pass the strict checker and the reader
# must show /p/held again with its content (a crash brings the file
# back), /p/kept unchanged.
#
# --format v2 [--profile P] (spec 044 T017, the kernel executor of the
# writer fuzzer): the step is step format v2 (held handles, fallocate,
# attributes, renameat2, refusals; the init's v2 runner), and every
# operation must end as the model of the writer fuzzer says (wfuzz.py
# errno_check(): ok or the rule's errno; EOPNOTSUPP counted as not
# supported yet; "refusals" in the summary). --step FILE runs a given
# step (a corpus step of tests/lab/wfuzz/corpus) instead of a generated
# one.
#
# ReFS 1.1 and 1.2 (spec 057 T085): V is 1.1 or 1.2 and SEED a volume that
# Windows wrote (roundtrip-set.sh --v1x); crash-run.sh also checks the payload
# words of every cut.
#
# Usage: kernel-crash.sh BZIMAGE --image SEED --version V --out DIR
#                        [--seed N] [--ops M] [--cuts K] [--loss L]
#                        [--prefix P] [--kill | --pending | --poison N]
#                        [--format v1|v2] [--profile P] [--step FILE]
#        kernel-crash.sh --classify OUT   (sort an earlier run's cuts again)
# REFS_MODULE and REFS_APPEND pass through to run.sh (KUnit is switched
# off for these boots). Takes the VM lock through run.sh.
# Exit status: 0 every cut passed, 1 a cut failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
w20=$repo/tests/lab/w20
tools=${REFS_TOOLS:-$repo/userspace/build}
logdev=${REFS_LOGDEV:-$repo/tests/crash/build/logdev}
bz=${1:-}
shift || true
image='' version='' out='' seed=1 ops='' cuts=50 loss=tear prefix='' kill=0
pending=0 poison='' format=v1 profile=mixed given=''
py=(python3 -I)

die() { echo "kernel-crash: $*" >&2; exit 2; }

# Sort the violations of every cut of OUT: "lost" = an fsynced or synced
# operation missing (always a failure); "prefix" = only files whose size
# at the cut is 0 or a whole number of pages (buffered data of a create,
# write, append or sparse not yet written back at the cut, the kernel's
# form of 037's Open 2), and operations "half done" only because they
# touch such a file (a rename over it, its delete); "unsynced-earlier" =
# every path in a state it legally had after an operation not durable at
# the cut (opstate.py legal_paths(), owner 2026-12-12, specs/044
# plan.md Part G: an earlier content of the same file, or what a rename or
# move not durable puts on its target); "other" = the rest. Where the
# judge wrote its legal-state verdict (the "unsynced-earlier:" line), a
# cut passes only when every path is legal, so "prefix" needs it too.
classify() {
	"${py[@]}" - "$1/cuts" <<'PY' >"$1/classes.txt"
import glob, json, os, re, sys
tot = {"prefix": 0, "unsynced-earlier": 0, "lost": 0, "other": 0, "clean": 0}
for d in sorted(glob.glob(os.path.join(sys.argv[1], "cut-*"))):
    try:
        lines = open(d + "/ops.txt").read().splitlines()
    except OSError:
        continue
    # no summary: the judge stopped with an error and said nothing about
    # this cut, which is no pass
    if not any(l.startswith("summary (") for l in lines):
        tot["other"] += 1
        print(os.path.basename(d), "other (not judged)")
        continue
    v = [l for l in lines if l.startswith("VIOLATION")]
    if not v:
        tot["clean"] += 1
        continue
    legal = [l for l in lines if l.startswith("unsynced-earlier: ")]
    legal = None if not legal else legal[-1].endswith(": every path legal")
    try:
        m = json.load(open(d + "/observed.json"))
        ents = m["entries"] if isinstance(m, dict) else m
        size = {e["path"].strip("/"): e.get("size", 0) for e in ents}
    except (OSError, ValueError, KeyError):
        size = {}
    def pageish(p):
        return p in size and size[p] % 4096 == 0
    cls, short = "prefix", set()
    for l in v:
        n = re.match(r"VIOLATION: path (\S+) matches no state", l)
        if n:
            if not pageish(n.group(1)):
                cls = "other"
            short.add(n.group(1))
    for l in v:
        if "returned before a sync or fsync" in l:
            cls = "lost"
            break
        h = re.match(r"VIOLATION: op \d+ \((\S+) .*half done, paths (.*)$", l)
        if h:
            ps = h.group(2).strip().split(", ")
            if not any(p in short for p in ps):
                cls = "other"
        elif not l.startswith("VIOLATION: path "):
            cls = "other"
    if cls != "lost" and legal is not None:
        if not legal:
            cls = "other"
        elif cls == "other":
            cls = "unsynced-earlier"
    tot[cls] += 1
    print(os.path.basename(d), cls)
print("classes: clean %(clean)d, prefix %(prefix)d, unsynced-earlier "
      "%(unsynced-earlier)d, lost %(lost)d, other %(other)d" % tot)
PY
}

# kernel-crash.sh --classify OUT: sort the cuts of an earlier run again
if [[ $bz == --classify ]]; then
	classify "${1:?}" && tail -1 "$1/classes.txt"
	exit
fi


while (($#)); do
	case $1 in
	--image) image=${2:?}; shift ;;
	--version) version=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	--cuts) cuts=${2:?}; shift ;;
	--loss) loss=${2:?}; shift ;;
	--prefix) prefix=${2:?}; shift ;;
	--kill) kill=1 ;;
	--pending) pending=1 ;;
	--poison) poison=${2:?}; shift ;;
	--format) format=${2:?}; shift ;;
	--profile) profile=${2:?}; shift ;;
	--step) given=${2:?}; shift ;;
	-h | --help) sed -n '3,58p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
[[ -f $bz && -f $image && -n $out ]] || die "see --help"
# a VM is done with 40 operations in 0.1 s, before the kill can come (11 of 12
# kills of the 2.0.0-beta7 gate landed after the step)
[[ -n $ops ]] || ops=$( ((kill)) && echo 1000 || echo 40)
((pending)) || [[ -n $version ]] || die "--version"
[[ -x $logdev ]] || die "$logdev missing (make -C tests/crash)"
mkdir -p "$out" || die "cannot make $out"
out=$(cd "$out" && pwd)
rm -rf "$out/vm" "$out/steps"
mkdir -p "$out/vm" "$out/steps"
work=$out/work.img
base=$out/seed.img	# writable: replay.py copies it with its mode
rm -f "$work" "$base" "$out/run.wlog" "$out/stamps.txt"
cp --sparse=always "$image" "$work" && chmod u+w "$work" &&
	cp --sparse=always "$image" "$base" && chmod u+w "$base" ||
	die "copy failed"

# the console log run.sh writes (REFS_LOG_DIR/vm-<kernel build>.log)
kname=$(basename "$(dirname "$(dirname "$(dirname "$(dirname "$bz")")")")")
console=$out/vm/vm-$kname.log
ldpid='' stpid=''
cleanup() {
	[[ -n $stpid ]] && kill "$stpid" 2>/dev/null
	[[ -n $ldpid ]] && { kill "$ldpid" 2>/dev/null; wait "$ldpid" 2>/dev/null; }
	[[ -n ${sockdir:-} ]] && rm -rf "$sockdir"
}
trap cleanup EXIT

# Stamp the console's REFS-OP lines with the host clock; kill QEMU (the
# process whose serial file is this console log) at op KILLAT, or at
# REFS-KILLME. Writes "NS SERIAL INDEX RESULT" lines. Runs in the
# background; stpid is its PID. A kernel message printed into the middle
# of a REFS-OP line is taken out and the line joined again
# (tests/crash/conslines.py): such a line was lost or misread before.
stamper() {
	"${py[@]}" - "$console" "$1" "$2" "$repo/tests/crash" <<'PY' >"$out/stamps.txt" &
import os, signal, subprocess, sys, time
log, killat, delay = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
sys.path.insert(0, sys.argv[4])
import conslines
join = conslines.Joiner()
def qemu_pids():
    ps = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True,
                        text=True).stdout
    return [int(l.split()[0]) for l in ps.splitlines()
            if "qemu-system" in l and "file:" + log in l]
while not os.path.exists(log):
    time.sleep(0.01)
pos, buf = 0, b""
while True:
    with open(log, "rb") as f:
        f.seek(pos)
        data = f.read()
    if not data:
        time.sleep(0.002)
        continue
    now = time.time_ns()
    pos += len(data)
    buf += data
    *lines, buf = buf.split(b"\n")
    for idx, raw in enumerate(lines):
        line = join.feed(raw.decode(errors="replace"))
        if line is None:
            continue
        m = conslines.op_result(line)
        if m:
            print(now, m[0], m[1], m[2], flush=True)
        if (m and killat >= 0 and m[1] >= killat) or \
           (killat == -2 and "REFS-KILLME" in line):
            time.sleep(delay)
            for p in qemu_pids():
                os.kill(p, signal.SIGKILL)
            killed = time.time_ns()
            # the results the VM printed during the delay: those
            # operations returned before the kill; stamped with the
            # kill's time (never before they returned), so a refusal
            # among them is known to the check (a fast VM may finish
            # the whole step before the kill lands)
            time.sleep(0.2)
            with open(log, "rb") as f:
                f.seek(pos)
                rest = b"\n".join(lines[idx + 1:] + [buf]) + f.read()
            for raw in rest.split(b"\n"):
                line = join.feed(raw.decode(errors="replace"))
                m = conslines.op_result(line) if line is not None else None
                if m:
                    print(killed, m[0], m[1], m[2])
            print("killed", killed, flush=True)
            sys.exit(0)
PY
	stpid=$!
}

if ((pending)); then
	stamper -2 0.2
	REFS_LOG_DIR=$out/vm REFS_NO_KUNIT=1 VM_TIMEOUT=${VM_TIMEOUT:-300} \
		REFS_APPEND="kunit.enable=0 ${REFS_APPEND:-}" \
		"$repo/tests/kernel/run.sh" "$bz" "$work::rw=pend" >"$out/run.txt" 2>&1
	wait "$stpid" 2>/dev/null
	stpid=
	fail=0
	grep -q '^killed' "$out/stamps.txt" || { echo "kernel-crash: QEMU was not killed"; fail=1; }
	grep -q 'REFS-TEST: ok rwpend0: open, unlink, sync' "$console" ||
		{ echo "kernel-crash: the init's steps failed"; fail=1; }
	"$tools/refs-info" --check --strict "$work" >"$out/strict.txt" 2>&1 ||
		{ echo "kernel-crash: strict checker failed"; fail=1; }
	rm -rf "$out/x"
	if "$tools/refs-extract" "$work" / "$out/x" >"$out/extract.txt" 2>&1 &&
		"${py[@]}" - "$out/x" <<'PY'
import sys
def pat(off, n, seed):
    return bytes(((off + i) * seed + 3) & 0xff for i in range(n))
d = sys.argv[1]
held = bytearray(pat(0, 20000, 47))
ok = open(d + "/p/kept", "rb").read() == pat(0, 3000, 53)
got = open(d + "/p/held", "rb").read()
# the 1-byte write after the unlink was fsynced: new or (not durable
# before the kill's sync) old
ok = ok and (got == bytes(held) or got == b"x" + bytes(held[1:]))
sys.exit(not ok)
PY
	then
		echo "kernel-crash: /p/held came back with its content"
	else
		echo "kernel-crash: FAIL: /p/held or /p/kept missing or wrong"
		fail=1
	fi
	rm -rf "$out/x"
	printf '%s pending-delete kill: %s\n' "$(basename "$image")" \
		"$( ((fail)) && echo FAIL || echo pass)" | tee "$out/summary.txt"
	rm -f "$work" "$base"
	exit $fail
fi

p=${prefix#@}
if [[ -n $given ]]; then
	cp "$given" "$out/step.txt" || die "no step $given"
else
	v2=()
	[[ $format == v2 ]] && v2=(--format v2 --profile "$profile")
	"${py[@]}" "$w20/step.py" gen --seed "$seed" --ops "$ops" \
		--version "$version" ${p:+--prefix "$p"} "${v2[@]}" \
		>"$out/step.txt" || die "step gen failed"
	[[ $prefix == @* ]] && sed -i "\\|^mkdir */$p\$|d" "$out/step.txt"
fi
"${py[@]}" "$repo/tests/kernel/step-flat.py" "$out/step.txt" \
	>"$out/steps/rwstep0.ops" || die "step-flat failed"

# a short socket path (sun_path)
sockdir=$(mktemp -d /tmp/claude-kc.XXXXXX) || die "mktemp"
sock=$sockdir/nbd.sock
"$logdev" --socket "$sock" --once ${poison:+--fail-after "$poison"} "$work" \
	"$out/run.wlog" >"$out/logdev.txt" 2>&1 &
ldpid=$!
for _ in $(seq 50); do
	[[ -S $sock ]] && break
	sleep 0.1
done
[[ -S $sock ]] || die "logdev did not start: $(cat "$out/logdev.txt")"
nops=$(wc -l <"$out/steps/rwstep0.ops")
killat=-1 delay=0
if ((kill)); then
	# a seeded operation in the middle 80 %, then 0 to 0.02 s more
	read -r killat delay < <(awk -v s="$seed" -v n="$nops" 'BEGIN { srand(s);
		printf "%d %.3f\n", int(n * 0.1 + rand() * n * 0.8), rand() * 0.02 }')
fi
stamper "$killat" "$delay"
REFS_LOG_DIR=$out/vm REFS_NO_KUNIT=1 VM_TIMEOUT=${VM_TIMEOUT:-600} \
	REFS_STEP_DIR=$out/steps REFS_APPEND="kunit.enable=0 ${REFS_APPEND:-}" \
	"$repo/tests/kernel/run.sh" "$bz" "$sock::rw=step::nbd" >"$out/run.txt" 2>&1
rc=$?
kill "$stpid" 2>/dev/null
wait "$stpid" 2>/dev/null
stpid=
wait "$ldpid" 2>/dev/null
ldpid=
if ((kill)); then
	grep -q '^killed' "$out/stamps.txt" || die "QEMU was not killed (op $killat)"
	late=$((nops - $(grep -c rwstep0 "$out/stamps.txt")))
	((late > 0)) || die "the kill came after the last operation"
	echo "killed before the last $late of $nops operations"
	cuts=0
elif [[ -n $poison ]]; then
	cuts=0
	pbad=0
	nw=$("${py[@]}" "$repo/tests/crash/replay.py" info "$out/run.wlog" |
		awk '$1 == "writes" { print $2 }')
	if ((nw < poison)); then
		# the run needed fewer writes: the device never failed
		echo "poison not reached ($nw writes)" >"$out/poison.txt"
	elif ! grep -q 'writing stopped, the mount is read-only now' "$console"; then
		echo "kernel-crash: poison: no read-only line"
		pbad=1
	fi
	grep -q 'REFS-TEST: ok rwstep0: read back after the steps' "$console" ||
		{ echo "kernel-crash: poison: the read-back failed"; pbad=1; }
	grep -q 'REFS-TEST: ok rwstep0: step umount' "$console" ||
		{ echo "kernel-crash: poison: the unmount failed"; pbad=1; }
	grep -m1 'REFS-INFO: rwstep0: read back' "$console" >>"$out/poison.txt"
	grep -qE 'Kernel panic|Oops|BUG:|KASAN|UBSAN|WARNING: CPU|possible (circular|recursive) locking' "$console" &&
		{ echo "kernel-crash: poison: kernel report"; pbad=1; }
	((pbad)) && echo "poison checks: FAIL" >>"$out/poison.txt"
else
	((rc == 0)) || die "the VM run failed: $(grep -m3 -E 'FAIL|report|did not' "$out/run.txt")"
fi
# ops.json in run-step.py's form, end_ns from the stamps
# (--poison: only the operations before the first EIO or EROFS; a sync
# after the device failed returns 0 without making anything durable)
"${py[@]}" - "$out/step.txt" "$out/stamps.txt" "$out/ops.json" "$w20" "${poison:+1}" \
	"$repo/tests/crash" <<'PY' ||
import json, sys
sys.path.insert(0, sys.argv[4])
sys.path.insert(0, sys.argv[6])
import conslines
import step as steplib
st = steplib.read_step(sys.argv[1])
try:
    with open(sys.argv[2]) as f:
        lines = f.readlines()
    ends = conslines.stamped_results(lines)
except ValueError as e:
    sys.exit("kernel-crash: %s" % e)
if sys.argv[5]:
    bad = [i for i in ends if ends[i][1] in ("EIO", "EROFS")]
    if bad:
        ends = {i: v for i, v in ends.items() if i < min(bad)}
recs = [{"index": i, "op": op["op"],
         "args": {k: v for k, v in op.items() if k != "op"},
         "end_ns": ends[i][0], "return": ends[i][1]}
        for i, op in enumerate(st["ops"]) if i in ends]
part = conslines.stamped_partial(lines, st)
for r in recs:
    if r["index"] in part:
        r["partial"] = [steplib.format_op(part[r["index"]])]
json.dump(recs, open(sys.argv[3], "w"), indent=1)
sys.exit(not recs)
PY
	die "no operation results"
# only a run of all steps ends with the unmount
ended=()
((kill)) || [[ -n $poison ]] || ended=(--unmounted)
"$repo/tests/crash/crash-run.sh" --image "$base" --log "$out/run.wlog" \
	--out "$out/cuts" --cuts "$cuts" --seed "$seed" --loss "$loss" \
	--step "$out/step.txt" --ops "$out/ops.json" --version "$version" \
	--tools "$tools" --data-in-place --no-readonly "${ended[@]}" \
	>"$out/crash.txt" 2>&1
rc=$?
classify "$out"
# step v2: every refusal as its expect= says (spec 044 FR-003); the
# header is the first "step" line, as fuse-e2e.sh takes it (corpus steps
# begin with comments)
if grep -m1 '^step ' "$out/step.txt" | grep -q '^step v2' &&
	[[ -z $poison ]]; then
	"${py[@]}" - "$out/step.txt" "$out/ops.json" "$out/cuts/before.json" \
		"$version" "$profile" "$repo/tests/lab/wfuzz" <<'PY' >"$out/refusals.txt"
import json, sys
sys.path.insert(0, sys.argv[6])
import wfuzz
st = wfuzz.steplib.read_step(sys.argv[1])
recs = json.load(open(sys.argv[2]))
res = {r["index"]: r["return"] for r in recs}
unfollowed = []
bad = wfuzz.errno_check(st, sys.argv[4], sys.argv[3], res, sys.argv[5],
                        unfollowed, wfuzz.opstate.partials(recs))
print("\n".join(bad + ["checked up to " + u for u in unfollowed]))
print("refusals: %s" % ("FAIL, %d operation(s)" % len(bad) if bad else "ok"))
sys.exit(1 if bad else 0)
PY
	(($? == 0)) || rc=1
fi
rm -f "$work" "$base"
n=$(grep -c '^cut ' "$out/crash.txt")
bad=$(grep -c '^cut .*FAIL' "$out/crash.txt")
if [[ -n $poison ]] && grep -q FAIL "$out/poison.txt"; then
	rc=1
fi
printf '%s v%s seed=%s %s: %s ops run, %s cuts, %s failed; %s%s\n' \
	"$(basename "$image")" "$version" "$seed" \
	"$( ((kill)) && echo "kill@op$killat" || { [[ -n $poison ]] &&
		echo "poison@$poison ($(sed 's/.*: //' "$out/poison.txt" | tr '\n' ' '))"; } ||
		echo "log/$loss")" \
	"$(grep -c rwstep0 "$out/stamps.txt")" "$n" "$bad" \
	"$(tail -1 "$out/classes.txt")$([[ -f $out/refusals.txt ]] &&
		echo "; $(tail -1 "$out/refusals.txt")")" \
	"$( ((rc == 2)) && echo " (harness error, see crash.txt)")" | tee "$out/summary.txt"
exit $rc
