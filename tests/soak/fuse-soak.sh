#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fuse-soak.sh: soak runs of refs-fuse read-write (spec 037): stress-ng's
# file system stressors, then fio with crc32c verification
# (tests/soak/soak-args.sh), each for SECONDS on a mounted copy of every
# IMAGE; then the volume is unmounted and checked:
#   poison   no "writing stopped" line in refs-fuse's log
#   stress   every stress-ng failure is a refusal 2.1 makes on purpose
#   fio      fio passed (no verify error)
#   strict   refs-info --check --strict: no error, the clean payload
#   reader   refs-extract of the whole volume reads every file, and equals
#            the read-only FUSE mount and the last view of the rw mount
#
# Usage: fuse-soak.sh --out DIR [--time SECONDS] [--jobs N] [--seed N]
#                     IMAGE:VERSION...
# Runs N images at once (default 6; the stressors are 8 processes and fio
# 2 each), on CPUs 12 to 19 (REFS_SOAK_CPUS), nice 19, idle I/O class.
# Mount points under DIR (an existing scratch folder: FUSE mounts only
# there). Results:
# DIR/<n>-<image>/{summary.txt,stress.log,fio.log,fuse.log,...};
# DIR/summary.txt one line per image.
# Exit status: 0 every image passed, 1 one failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
w20=$repo/tests/lab/w20
tools=${REFS_TOOLS:-$repo/userspace/build}
out='' secs=600 jobs=6 seed=1234
py=(python3 -I)
run=(taskset -c "${REFS_SOAK_CPUS:-12-19}" nice -n 19 ionice -c3)
# shellcheck source=tests/soak/soak-args.sh
. "$here/soak-args.sh"

die() { echo "fuse-soak: $*" >&2; exit 2; }
while (($#)); do
	case $1 in
	--out) out=${2:?}; shift ;;
	--time) secs=${2:?}; shift ;;
	--jobs) jobs=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	-h | --help) sed -n '3,24p' "$0"; exit 0 ;;
	-*) die "unknown option $1" ;;
	*) break ;;
	esac
	shift
done
[[ -n $out && $# -gt 0 ]] || die "usage: fuse-soak.sh --out DIR IMAGE:VERSION..."
for t in refs-fuse refs-info refs-extract; do
	[[ -x $tools/$t ]] || die "$tools/$t missing"
done
command -v stress-ng >/dev/null && command -v fio >/dev/null ||
	die "stress-ng and fio needed"
mkdir -p "$out" || die "cannot make $out"

# soak_one N IMAGE VERSION: one image, its results in $out/N-<name>
soak_one() {
	# not local: the EXIT trap of the subshell uses them
	n=$1 image=$2 version=$3
	o=$out/$n-$(basename "$(dirname "$image")")-$(basename "$image" .raw)
	vol=$o/volume.raw mnt=$o/mnt pid='' fail=0 why=()

	mkdir -p "$o" "$mnt"
	umount_now() {
		if findmnt -n "$mnt" >/dev/null 2>&1; then
			fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"
		fi
		[[ -n $pid ]] && wait "$pid" 2>/dev/null
		pid=
	}
	trap umount_now EXIT
	mount_fs() {
		"${run[@]}" "$tools/refs-fuse" -f -o "$1" "$vol" "$mnt" \
			>>"$o/fuse.log" 2>&1 &
		pid=$!
		for _ in $(seq 100); do
			findmnt -n "$mnt" >/dev/null 2>&1 && return 0
			kill -0 "$pid" 2>/dev/null || break
			sleep 0.1
		done
		pid=
		return 1
	}
	cp --sparse=always "$image" "$vol" && chmod u+w "$vol" ||
		{ echo "$n $image: copy failed" >"$o/summary.txt"; return 1; }
	: >"$o/fuse.log"
	mount_fs "rw,experimental_write,streams=xattr,commit=5" ||
		{ echo "$n $image: mount failed" >"$o/summary.txt"; return 1; }
	mkdir -p "$mnt/soak/fio"
	mapfile -t sargs < <(soak_stress "$mnt/soak" "$secs" "$seed")
	(cd "$o" && "${run[@]}" stress-ng "${sargs[@]}") >"$o/stress.log" 2>&1
	echo "stress-ng exit $?" >>"$o/stress.log"
	mapfile -t fargs < <(soak_fio "$mnt/soak/fio" "$secs" "$seed")
	"${run[@]}" fio "${fargs[@]}" >"$o/fio.log" 2>&1 ||
		{ fail=1; why+=(fio); }
	soak_fio_files "$o/fio.log" || { fail=1; why+=(fio-files); }
	"${py[@]}" "$w20/scan.py" --streams xattr "$mnt" >"$o/live.json" 2>"$o/scan.err" ||
		{ fail=1; why+=(live-scan); }
	umount_now
	grep -q 'writing stopped' "$o/fuse.log" && { fail=1; why+=(poisoned); }
	soak_expected "$o/stress.log" >"$o/stress-bad.txt" ||
		{ fail=1; why+=(stress); }
	"$tools/refs-info" --check --strict "$vol" >"$o/strict.txt" 2>&1 ||
		{ fail=1; why+=(strict); }
	grep -q 'Clean payload: *yes' "$o/strict.txt" || { fail=1; why+=(payload); }
	mount_fs ro,streams=xattr || { fail=1; why+=(ro-mount); }
	"${py[@]}" "$w20/scan.py" --streams xattr "$mnt" >"$o/after.json" 2>>"$o/scan.err" ||
		{ fail=1; why+=(ro-scan); }
	umount_now
	rm -rf "$o/extract"
	if "$tools/refs-extract" "$vol" / "$o/extract" >"$o/extract.txt" 2>&1; then
		"${py[@]}" "$w20/scan.py" "$o/extract" >"$o/reader.json" ||
			{ fail=1; why+=(reader-scan); }
	else
		fail=1
		why+=(reader)
	fi
	rm -rf "$o/extract"
	# files unlinked while open whose delete stayed refused: back after
	# the unmount, as after a crash (F-WR-082; refs-fuse logs how many)
	stay=$(grep -oE '[0-9]+ file\(s\) unlinked while open were still open at unmount' \
		"$o/fuse.log" | grep -oE '^[0-9]+' | tail -1)
	STAY=${stay:-0} W20=$w20 "${py[@]}" - "$o/live.json" "$o/after.json" "$o/reader.json" \
		>"$o/compare.txt" 2>&1 <<'PY' || { fail=1; why+=(compare); }
import json, os, sys
sys.path.insert(0, os.environ["W20"])
import step as steplib
def load(p):
    return json.load(open(p)) if os.path.exists(p) and os.path.getsize(p) else None
live, after, reader = (load(p) for p in sys.argv[1:4])
def no_ro(man):
    """refs-extract does not carry the read-only attribute into modes"""
    man = json.loads(json.dumps(man))
    for e in man["entries"]:
        e["attributes"] = [a for a in e.get("attributes", []) if a != "readonly"]
    return man
bad = 0
for name, a, b, streams in (("live", live, after, True),
                            ("reader", reader, after, False)):
    if a is None or b is None:
        print("%s: no manifest" % name); bad = 1; continue
    if name == "reader":
        a, b = no_ro(a), no_ro(b)
    d = steplib.compare_manifests(a, b, ignore_streams=not streams)
    if name == "live":
        # at most STAY files the rw mount hid and the unmount kept
        stay = [x for x in d if x.startswith("extra: ")][:int(os.environ.get("STAY", "0"))]
        d = [x for x in d if x not in stay]
        for x in stay:
            print("live: kept at the unmount (unlinked while open): %s" % x[7:])
    print("%s: %s" % (name, "equal" if not d else "%d differences: %s"
                      % (len(d), "; ".join(d[:5]))))
    bad |= bool(d)
sys.exit(bad)
PY
	rm -f "$vol"
	local refused
	refused=$(grep -oE 'errno=[0-9]+' "$o/stress.log" | sort | uniq -c |
		awk '{ printf "%s%s x%s", sep, $2, $1; sep=", " }')
	printf '%s %s v%s %s (%s) stress-ng refusals: %s\n' "$n" \
		"$(basename "$(dirname "$image")")/$(basename "$image")" "$version" \
		"$( ((fail)) && echo FAIL || echo pass)" "${why[*]:-all checks}" \
		"${refused:-none}" >"$o/summary.txt"
	return $fail
}

n=0
running=0
for arg in "$@"; do
	image=${arg%:*}
	version=${arg##*:}
	[[ -f $image && $version =~ ^3\.(4|7|14)$ ]] || die "bad image $arg"
	n=$((n + 1))
	while ((running >= jobs)); do
		wait -n
		running=$((running - 1))
	done
	(soak_one "$n" "$image" "$version") &
	running=$((running + 1))
done
wait
cat "$out"/*/summary.txt | sort -n >"$out/summary.txt"
cat "$out/summary.txt"
grep -q ' FAIL ' "$out/summary.txt" && exit 1
exit 0
