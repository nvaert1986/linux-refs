#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# journal-run.sh: the Linux side of the journal-on round trip and the wrap
# run (spec 036 T020, T021; spec 039 FR-001 5, T009) through refs-fuse
# read-write. SEED must have the change journal on (the lab's w20 journal
# step images: 3.7 exp233, 3.14 exp234).
#   1. round trip: fuse-e2e.sh with a generated step file on a copy of SEED
#      (strict checker, reader, live view and step model, as every step
#      run); then the journal still walks (refs-usn), it grew, and its
#      USNs rise.
#   2. wrap: on the volume of 1, a loop of create, write, rename and unlink
#      through refs-fuse (commit=5, a file fsynced after every batch, so
#      each batch is a commit) until the journal's oldest record is no
#      longer USN 0 (the journal wrapped, F-WR-047 (2): First follows
#      Next; read beside the mount, a commit after a wrap shows as "the
#      journal has wrapped": the reader places the records only with the
#      clean unmount's journal state), then one batch more; after the
#      unmount: the strict checker
#      clean, the journal walks with rising USNs from First, its newest
#      records are the loop's names, and the reader reads the volume.
# The Windows side (Healthy, readjournal equal to the model, Windows' next
# record after our Next USN, Windows' listing of every record) stays the
# RE lab's manual step; the kept volumes are its input.
#
# Usage: journal-run.sh --image SEED --version V --mnt DIR --out DIR
#                       [--seed N] [--ops M] [--batch B] [--max-batches K]
# --mnt: an empty directory the caller owns. Results: OUT/e2e/ (fuse-e2e),
# OUT/wrap/{volume.raw,usn-before.txt,usn-after.json,strict.txt,
# extract/}, OUT/summary.txt. Tools from REFS_TOOLS (default
# userspace/build). Invented names only.
# Exit status: 0 every check passed, 1 a check failed, 2 usage or setup.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
image='' version='' mnt='' out='' seed=39500 ops=300 batch=2000 maxb=400
py=(python3 -I)

die() { echo "journal-run: $*" >&2; exit 2; }

while (($#)); do
	case $1 in
	--image) image=${2:?}; shift ;;
	--version) version=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	--batch) batch=${2:?}; shift ;;
	--max-batches) maxb=${2:?}; shift ;;
	-h | --help) sed -n '3,32p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
[[ -f $image && -n $version && -d $mnt && -n $out ]] || die "see --help"
for t in refs-fuse refs-info refs-usn refs-extract; do
	[[ -x $tools/$t ]] || die "$tools/$t missing"
done
mkdir -p "$out/wrap" || die "cannot make $out"
fail=0
note() { echo "$*" | tee -a "$out/summary.txt"; }
: >"$out/summary.txt"

# the journal of VOL: "COUNT NEXT" from refs-usn's summary line
usn_count() {
	"$tools/refs-usn" "$1" 2>&1 >/dev/null |
		sed -n 's/^refs-usn: \([0-9]*\) records, next USN \([0-9]*\).*/\1 \2/p'
}

# the walk: rising USNs; prints "FIRST LAST COUNT" (exit 1 if not rising)
usn_walk() {
	"$tools/refs-usn" --json "$1" >"$2" 2>/dev/null || return 1
	"${py[@]}" -c '
import json, sys
u = [json.loads(l)["usn"] for l in open(sys.argv[1]) if l.strip()]
ok = bool(u) and all(a < b for a, b in zip(u, u[1:]))
print(u[0] if u else -1, u[-1] if u else -1, len(u))
sys.exit(0 if ok else 1)' "$2"
}

read -r n0 next0 < <(usn_count "$image")
[[ -n ${n0:-} ]] || die "$image: no change journal (refs-usn)"

# 1. the round trip with a generated step file
"$here/fuse-e2e.sh" --image "$image" --version "$version" --mnt "$mnt" \
	--seed "$seed" --ops "$ops" --keep --out "$out/e2e" >"$out/e2e.txt" 2>&1
rc=$?
if ((rc)); then
	note "FAIL round trip: fuse-e2e.sh exit $rc ($out/e2e/checks.txt)"
	fail=1
fi
vol=$out/e2e/volume.raw
[[ -f $vol ]] || { note "FAIL round trip: no volume kept"; exit 1; }
read -r n1 next1 < <(usn_count "$vol")
if walk=$(usn_walk "$vol" "$out/e2e/usn.json") && ((next1 > next0 && n1 > n0)); then
	note "ok   round trip: journal $n0 -> $n1 records, next USN $next0 -> $next1, USNs rise"
else
	note "FAIL round trip: journal $n0 -> ${n1:-?} records, next USN $next0 -> ${next1:-?} (walk: ${walk:-failed})"
	fail=1
fi

# 2. the wrap run on that volume
w=$out/wrap
cp --sparse=always "$vol" "$w/volume.raw" || die "copy failed"
vol=$w/volume.raw
usn_count "$vol" >"$w/usn-before.txt"
"$tools/refs-fuse" -f -o rw,experimental_write,commit=5 "$vol" "$mnt" \
	>"$w/fuse.log" 2>&1 &
pid=$!
trap 'fusermount3 -u "$mnt" 2>/dev/null; wait $pid 2>/dev/null' EXIT
for _ in $(seq 50); do
	findmnt -n "$mnt" >/dev/null 2>&1 && break
	sleep 0.1
done
findmnt -n "$mnt" >/dev/null 2>&1 || die "mount failed ($w/fuse.log)"
mkdir "$mnt/wrapjr" || die "mkdir on the mount failed"
b=0 wrapped=0 extra=0
while ((b < maxb)); do
	"${py[@]}" -c '
import os, sys
d, b, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for i in range(b * n, (b + 1) * n):
    a = os.path.join(d, "note%07d.txt" % i)
    c = os.path.join(d, "kept%07d.txt" % i)
    with open(a, "w") as f:
        f.write("line %d\n" % i)
    os.rename(a, c)
    os.unlink(c)
with open(os.path.join(d, "mark.txt"), "w") as f:
    f.write("batch %d\n" % b)
    f.flush()
    os.fsync(f.fileno())' "$mnt/wrapjr" "$b" "$batch" || {
		note "FAIL wrap: batch $b failed on the mount"
		fail=1
		break
	}
	b=$((b + 1))
	# the last commit, read beside the mount (read-only)
	first=$("$tools/refs-usn" --json "$vol" 2>/dev/null | head -1 |
		sed -n 's/^{"usn":\([0-9]*\),.*/\1/p')
	echo "$(date +%T) batch $b first USN ${first:-?} $(usn_count "$vol")" >>"$w/progress.txt"
	if ((wrapped)); then
		extra=1
		break
	fi
	[[ -n $first && $first -gt 0 ]] && wrapped=1
	# a session's commit after a wrap: the reader places the records
	# only with the clean unmount's journal state (refs-usn says so)
	msg=$("$tools/refs-usn" "$vol" 2>&1 >/dev/null)
	[[ $msg == *'journal has wrapped'* ]] && wrapped=1
done
fusermount3 -u "$mnt" || fail=1
wait "$pid" || { note "FAIL wrap: refs-fuse exit status"; fail=1; }
trap - EXIT
if ((!wrapped || !extra)); then
	note "FAIL wrap: no wrap after $b batches of $batch"
	fail=1
fi
if "$tools/refs-info" --check --strict "$vol" >"$w/strict.txt" 2>&1; then
	note "ok   wrap: strict checker clean"
else
	note "FAIL wrap: strict checker ($w/strict.txt)"
	fail=1
fi
read -r n2 next2 < <(usn_count "$vol")
if walk=$(usn_walk "$vol" "$w/usn-after.json"); then
	read -r first2 _ _ <<<"$walk"
	last=$(tail -1 "$w/usn-after.json")
	if ((first2 > 0)) && [[ $last == *'"name":"mark.txt"'* || $last == *'"name":"kept'* ||
				 $last == *'"name":"note'* ]]; then
		note "ok   wrap: $b batches, $n2 records from USN $first2, next USN $next2, USNs rise"
	else
		note "FAIL wrap: first USN $first2, newest record not the loop's"
		fail=1
	fi
else
	note "FAIL wrap: the journal does not walk with rising USNs ($w/usn-after.json)"
	fail=1
fi
# the loop's records: every iteration the wrap left whole (from the first
# that starts with its create) has the records the writer's rules give
# for create, rename and unlink (F-WR-032, F-WR-060): its create first,
# the rename's three records, and a last record that closes it (a delete,
# or the hard link change of a name deleted while open, F-USN-010). The
# write handle's close record may come later, or merge into the delete:
# FUSE sends the release after close(2) returned, so the rename and the
# unlink can come first.
if loop=$("${py[@]}" -c '
import json, re, sys
need = ["rename_old_name", "rename_new_name", "rename_new_name|close"]
it = {}
for line in open(sys.argv[1]):
    r = json.loads(line)
    m = re.fullmatch(r"(note|kept)(\d{7})\.txt", r["name"])
    if m:
        it.setdefault(int(m.group(2)), []).append(r["reasons"])
idx = sorted(it)
while idx and it[idx[0]][:1] != ["file_create"]:
    idx.pop(0)
def ok(rs):
    last = rs[-1].split("|")
    return (rs[0] == "file_create" and all(rs.count(n) == 1 for n in need)
            and "close" in last and
            ("file_delete" in last or "hard_link_change" in last))
bad = [i for i in idx if not ok(it[i])]
print(len(idx), len(bad), bad[0] if bad else -1,
      "/".join(it[bad[0]]) if bad else "")
sys.exit(0 if idx and not bad else 1)' "$w/usn-after.json"); then
	note "ok   wrap: the loop's records as the rules give (${loop%% *} iterations)"
else
	note "FAIL wrap: the loop's records (iterations, wrong, first wrong, its records: $loop)"
	fail=1
fi
if "$tools/refs-extract" "$vol" / "$w/extract" >"$w/extract.txt" 2>&1; then
	note "ok   wrap: the reader extracts the volume"
else
	note "FAIL wrap: refs-extract ($w/extract.txt)"
	fail=1
fi
((fail)) && echo "journal-run: FAILED ($out/summary.txt)" || echo "journal-run: passed"
exit $fail
