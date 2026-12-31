#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fuse-e2e.sh: one end-to-end run of refs-fuse read-write (spec 037,
# T017/T020 local part): a copy of SEED is mounted with -o
# rw,experimental_write, a generated step file (029 part B) runs through
# the step executor, the volume is unmounted, then checked:
#   strict   refs-info --check --strict: no error
#   leak     no more leaked-cluster warnings (F-WR-038) than the seed has
#   live     the read-only FUSE mount equals what the rw mount showed
#            just before the unmount (scan.py of both)
#   reader   the userspace reader (refs-extract of the whole volume)
#            equals the read-only FUSE mount
#   model    the step model (only the operations that returned ok) equals
#            the read-only FUSE mount (streams not compared; the manifests
#            hold the named streams as refs-fuse's user.* xattrs show them,
#            so expected.json carries the seed files' existing streams)
#
# Usage: fuse-e2e.sh --image SEED --version V --mnt DIR --out DIR
#                    [--seed N] [--ops M] [--commit S] [--max-size B]
#                    [--prefix DIR] [--step FILE] [--tools DIR] [--keep]
#                    [--evict] [--no-overwrite]
# --prefix: every path of the generated step below this new top folder;
# @DIR: below the existing folder /DIR instead (its files then give a new
# file's security descriptor, 034 T014)
# --evict: the read-only mounts make the kernel forget every unused inode
# after every 40th lookup, in the middle of the scans (--tools must be
# the test build, userspace/build/test: REFS_FUSE_EVICT_EVERY): every
# name of a file must keep one st_ino.
# --no-overwrite: step.py gen --no-overwrite (a corpus seed's old step).
# --format v2 [--profile P] (spec 044): a step of format v2; then also
#   errno   every operation ended as the writer fuzzer's model says (ok, or
#           the rule's errno; EOPNOTSUPP counted; wfuzz.py errno_check())
#   and with P fullvol ENOSPC is right for every operation, and the files of
#   those that got it are left out of the model's comparison
# REFS_WRITE_LOG (with --tools of the crashlog build) records the rw
# mount's writes for crash-run.sh (fuse-fuzz.sh --cuts).
# --mnt must be an empty directory the caller owns (it is unmounted at the
# end, also after a failure). Results: OUT/summary.txt (one line),
# OUT/ops.json, OUT/*.json manifests, OUT/fuse.log; OUT/volume.raw is the
# written image (removed unless --keep).
# Exit status: 0 every check passed, 1 a check failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
w20=$repo/tests/lab/w20
tools=${REFS_TOOLS:-$repo/userspace/build}
image='' version='' mnt='' out='' seed=1 ops=40 commit=5 maxsize='' step='' keep=0 prefix=''
evict=0 noow='' format=v1 profile=mixed
py=(python3 -I)

die() { echo "fuse-e2e: $*" >&2; exit 2; }

while (($#)); do
	case $1 in
	--image) image=${2:?}; shift ;;
	--version) version=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	--commit) commit=${2:?}; shift ;;
	--max-size) maxsize=${2:?}; shift ;;
	--step) step=${2:?}; shift ;;
	--prefix) prefix=${2:?}; shift ;;
	--tools) tools=${2:?}; shift ;;
	--keep) keep=1 ;;
	--evict) evict=1 ;;
	--no-overwrite) noow=--no-overwrite ;;
	--format) format=${2:?}; shift ;;
	--profile) profile=${2:?}; shift ;;
	-h | --help) sed -n '3,40p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
[[ -f $image && -n $version && -d $mnt && -n $out ]] || die "see --help"
for t in refs-fuse refs-info refs-extract; do
	[[ -x $tools/$t ]] || die "$tools/$t missing"
done
mkdir -p "$out" || die "cannot make $out"
vol=$out/volume.raw
pid=

umount_now() {
	if findmnt -n "$mnt" >/dev/null 2>&1; then
		fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"
	fi
	if [[ -n $pid ]]; then
		wait "$pid" 2>/dev/null
		pid=
	fi
}
trap umount_now EXIT

# mount VOL in the foreground (background job), wait for it
mount_fs() {
	local every=
	[[ $1 == ro* ]] && ((evict)) && every=40
	REFS_FUSE_EVICT_EVERY=$every \
		"$tools/refs-fuse" -f -o "$1" "$vol" "$mnt" >>"$out/fuse.log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		findmnt -n "$mnt" >/dev/null 2>&1 && return 0
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	echo "fuse-e2e: mount ($1) failed" >&2
	pid=
	return 1
}

cp --sparse=always "$image" "$vol" && chmod u+w "$vol" || die "copy failed"
: >"$out/fuse.log"
if [[ -z $step ]]; then
	step=$out/step.txt
	p=${prefix#@}
	v2=()
	[[ $format == v2 ]] && v2=(--format v2 --profile "$profile")
	"${py[@]}" "$w20/step.py" gen --seed "$seed" --ops "$ops" \
		--version "$version" ${maxsize:+--max-size "$maxsize"} \
		${p:+--prefix "$p"} $noow "${v2[@]}" >"$step" ||
		die "step gen failed"
	if [[ $prefix == @* ]]; then	# the folder exists: no mkdir of it
		sed -i "\\|^mkdir */$p\$|d" "$step"
	fi
fi

fail=0
note() { echo "$*" >>"$out/checks.txt"; }
: >"$out/checks.txt"

# before: the read-only view
mount_fs ro,streams=xattr || exit 2
"${py[@]}" "$w20/scan.py" --streams xattr "$mnt" >"$out/before.json" || die "scan failed"
umount_now

# the run
mount_fs "rw,experimental_write,streams=xattr,commit=$commit" || exit 1
t0=$(date +%s.%N)
"${py[@]}" "$w20/run-step.py" "$step" "$mnt" --keep-going --streams xattr \
	--ops-json "$out/ops.json" >"$out/run.txt" 2>&1
t1=$(date +%s.%N)
"${py[@]}" "$w20/scan.py" --streams xattr "$mnt" >"$out/live.json" || fail=1
umount_now
[[ -s $out/live.json ]] || { note "live: scan failed"; fail=1; }

# strict checker
if "$tools/refs-info" --check --strict "$vol" >"$out/strict.txt" 2>&1; then
	note "strict: clean"
else
	note "strict: FAILED"
	fail=1
fi
# leaked clusters (spec 039 FR-001: refsutil leak reports 0 and 0 where
# nothing is freed): the strict checker's leak warnings (F-WR-038) may not
# outnumber the seed's
leak=$(grep -c 'F-WR-038.*leaked' "$out/strict.txt")
if ((leak)); then
	sleak=$("$tools/refs-info" --check --strict "$image" 2>&1 |
		grep -c 'F-WR-038.*leaked')
	if ((leak > sleak)); then
		note "leak: FAILED ($leak leaked runs, the seed $sleak)"
		fail=1
	fi
fi
grep -q "Clean payload: *yes" "$out/strict.txt" || {
	note "clean payload: missing"
	fail=1
}

# read-only FUSE view after
mount_fs ro,streams=xattr || { note "ro mount after: FAILED"; exit 1; }
"${py[@]}" "$w20/scan.py" --streams xattr "$mnt" >"$out/after.json" || fail=1
umount_now

# userspace reader
rm -rf "$out/extract"
if "$tools/refs-extract" "$vol" / "$out/extract" >"$out/extract.txt" 2>&1 &&
   "${py[@]}" "$w20/scan.py" "$out/extract" >"$out/reader.json"; then
	:
else
	note "reader: extract FAILED"
	fail=1
fi
rm -rf "$out/extract"

# the model of the operations that returned ok
W20=$w20 WFUZZ=$repo/tests/lab/wfuzz PROFILE=$profile "${py[@]}" - "$step" \
	"$out/ops.json" "$out/before.json" "$out/live.json" \
	"$out/after.json" "$out/reader.json" "$version" "$out/expected.json" \
	>>"$out/checks.txt" 2>&1 <<'PY'
import json, sys, os, re
sys.path.insert(0, os.environ["W20"])
import step as steplib
stepf, opsf, bef, livef, aftf, readf, ver, expf = sys.argv[1:9]
recs = json.load(open(opsf))
lines = [l for l in open(stepf).read().splitlines()]
head = [l for l in lines if l.startswith("step ")]
body = [l for l in lines if l.strip() and not l.startswith("step ")
        and not l.lstrip().startswith("#")]
ok = {r["index"] for r in recs if r["return"] in ("ok", "unsupported")}
# a compound op refused after its first system call: what took effect
part = {r["index"]: r["partial"] for r in recs if r.get("partial")}
recs_by = {r["index"]: r["return"] for r in recs}
kept = []
for i, l in enumerate(body):
    # an operation that returned ok changed the volume: the model applies
    # it, also where the step predicted a refusal (expect=; the errno
    # rule below judges that), instead of skipping it as refused
    if recs_by.get(i) == "ok":
        l = re.sub(r"\s+expect=\S+", "", l)
    kept += [l] if i in ok else part.get(i, [])
filt = expf + ".step"
with open(filt, "w") as f:
    f.write("\n".join(head + kept) + "\n")
st = steplib.read_step(filt)
unknown = None
try:
    m = steplib.load_manifest(bef, steplib.RULES[ver](), other_ok=True)
    m.apply_step(st)
    # the end of the step: run-step.py exits and refs-fuse unmounts with
    # every file closed, so a handle the step left held is closed and a
    # file deleted while held goes at that last close (034 FR-027); the
    # same rule as wfuzz.py judge() (corpus 0004-held-delete-at-finish)
    m.close_held()
    want = m.manifest()
    if os.environ.get("PROFILE") == "fullvol":
        # a call that ran out of space may leave a part of its work, which
        # the model does not know: those files are left out
        sys.path.insert(0, os.environ["WFUZZ"])
        from wfuzz import opstate
        unknown = opstate.Unknown()
        opstate.build_history(steplib.read_step(stepf), bef, ver, recs_by,
                              unknown, opstate.partials(recs))
except (steplib.ModelError, steplib.StepError) as e:
    # the ops that returned ok no longer form a valid sequence for the
    # model: a refused op changed what a later op meets (e.g. a delete of
    # a read-only file, which Linux allows and the model refuses)
    print("model: skipped: diverged at %s" % e)
    want = False
    unknown = None
json.dump(want, open(expf, "w"), indent=1)
live, after, reader = (json.load(open(p)) if os.path.getsize(p) else None
                       for p in (livef, aftf, readf))
def no_ro(man):
    """refs-extract does not carry the read-only attribute into modes"""
    if man:
        for e in man["entries"]:
            e["attributes"] = [a for a in e.get("attributes", [])
                               if a != "readonly"]
    return man


bad = 0
after_nr = no_ro(json.loads(json.dumps(after))) if after else None
reader = no_ro(reader)
for name, a, b in (("live", live, after), ("reader", reader, after_nr),
                   ("model", want, after)):
    if a is False:
        continue
    if a is None or b is None:
        print("%s: no manifest" % name); bad = 1; continue
    if name == "model" and unknown is not None:
        a, b = (dict(m, entries=[e for e in m["entries"]
                                 if not unknown.has(e["path"])])
                for m in (a, b))
        if unknown.names():
            print("not known: %s" % ", ".join(unknown.names()))
    d = steplib.compare_manifests(a, b, ignore_streams=True)
    print("%s: %s" % (name, "equal" if not d else "%d differences: %s"
                      % (len(d), "; ".join(d[:5]))))
    bad |= bool(d)
if head and head[0].startswith("step v2"):
    # spec 044 FR-003: every operation as the rules say
    sys.path.insert(0, os.environ["WFUZZ"])
    import wfuzz
    full = steplib.read_step(stepf)
    unfollowed = []
    mism = wfuzz.errno_check(full, ver, bef,
                             {r["index"]: r["return"] for r in recs},
                             os.environ.get("PROFILE", "mixed"), unfollowed,
                             wfuzz.opstate.partials(recs))
    print("errno: %s" % ("ok" if not mism else "%d differences: %s"
                         % (len(mism), "; ".join(mism[:3]))))
    for u in unfollowed:
        print("errno: checked up to %s" % u)
    bad |= bool(mism)
res = {}
for r in recs:
    res[r["return"]] = res.get(r["return"], 0) + 1
print("ops: " + ", ".join("%s %d" % kv for kv in sorted(res.items())))
for r in recs:
    if r["return"] not in ("ok", "unsupported"):
        print("refused: op %d %s %s" % (r["index"], r["op"], r["return"]))
sys.exit(bad)
PY
[[ ${PIPESTATUS[0]:-$?} -eq 0 ]] || true
grep -q "^live: equal" "$out/checks.txt" &&
	grep -q "^reader: equal" "$out/checks.txt" &&
	grep -qE "^model: (equal|skipped)" "$out/checks.txt" || fail=1
grep -q "^errno: [0-9]" "$out/checks.txt" && fail=1
model=$(grep -q "^model: skipped" "$out/checks.txt" && echo " model-skipped")
commits=$(grep -o '[0-9]* commit(s)' "$out/fuse.log" | head -1)
printf '%s v%s seed=%s %s %s %.1fs %s\n' "$(basename "$image")" "$version" \
	"$seed" "$(grep '^ops:' "$out/checks.txt")" "${commits:-0 commits}" \
	"$(echo "$t1 - $t0" | bc)" "$( ((fail)) && echo FAIL || echo pass)$model" \
	>"$out/summary.txt"
cat "$out/summary.txt"
((keep)) || rm -f "$vol"
exit $fail
