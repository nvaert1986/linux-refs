#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# kernel-soak.sh: soak runs of the kernel writer (spec 038) in the test VM:
# copies of every IMAGE attached as ::rw=soak disks of one VM; in the guest
# all of them at once run stress-ng's file system stressors and then fio
# with crc32c verification (tests/soak/soak-args.sh), each for SECONDS.
# The host's stress-ng and fio go into the initramfs with the libraries
# ldd names (run.sh REFS_SOAK_ROOT). After the VM, per image:
#   soak     the mount, every command and the unmount ran; every stress-ng
#            failure is a refusal 2.1 makes on purpose; fio passed
#   strict   refs-info --check --strict: no error, the clean payload
#   reader   refs-extract of the whole volume reads every file, and equals
#            the read-only refs-fuse mount of it
# run.sh's own checks (no kernel report: KASAN, lockdep, oops, hang)
# count as well; KUnit is off at this boot (kunit.enable=0).
#
# Usage: kernel-soak.sh BZIMAGE --out DIR [--time SECONDS] [--seed N]
#                       IMAGE:VERSION...
# The VM runs on CPUs 12 to 19 (REFS_VM_CPUS), nice 19, idle I/O class,
# under the lab VM lock (run.sh); the image copies go to DIR (on /mnt/vm),
# a read-only FUSE mount point to REFS_SOAK_MNT (default the scratch folder
# of the session that runs it, via TMPDIR).
# Exit status: 0 everything passed, 1 a check failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
w20=$repo/tests/lab/w20
tools=${REFS_TOOLS:-$repo/userspace/build}
py=(python3 -I)
# shellcheck source=tests/soak/soak-args.sh
. "$here/soak-args.sh"

die() { echo "kernel-soak: $*" >&2; exit 2; }
bz=${1:-}
[[ -f $bz ]] || die "usage: kernel-soak.sh BZIMAGE --out DIR IMAGE:VERSION..."
shift
out='' secs=600 seed=1234
while (($#)); do
	case $1 in
	--out) out=${2:?}; shift ;;
	--time) secs=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	-*) die "unknown option $1" ;;
	*) break ;;
	esac
	shift
done
[[ -n $out && $# -gt 0 ]] || die "no --out or no image"
for t in refs-fuse refs-info refs-extract; do
	[[ -x $tools/$t ]] || die "$tools/$t missing"
done
mkdir -p "$out" || die "cannot make $out"

# the initramfs part: the programs, their libraries, the loader, the cmds
root=$out/root
rm -rf "$root"
mkdir -p "$root/soak/bin" "$root/soak/lib" "$root/lib64"
for prog in stress-ng fio; do
	bin=$(command -v "$prog") || die "$prog missing"
	cp "$bin" "$root/soak/bin/$prog"
	ldd "$bin" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }' |
		while read -r lib; do cp -L "$lib" "$root/soak/lib/"; done
done
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/" || die "no loader"
{
	mapfile -t a < <(soak_stress "@D/soak" "$secs" "$seed")
	(IFS=$'\t'; echo "/soak/bin/stress-ng	${a[*]}")
	# --thread: the test kernel has no System V shared memory
	mapfile -t a < <(soak_fio "@D/soak/fio" "$secs" "$seed")
	(IFS=$'\t'; echo "/soak/bin/fio	${a[*]}	--thread")
} >"$root/soak/cmds"

disks=() names=() versions=()
i=0
for arg in "$@"; do
	image=${arg%:*}
	version=${arg##*:}
	[[ -f $image && $version =~ ^3\.(4|7|14)$ ]] || die "bad image $arg"
	name=$i-$(basename "$(dirname "$image")")
	cp --sparse=always "$image" "$out/$name.raw" && chmod u+w "$out/$name.raw" ||
		die "copy of $image failed"
	disks+=("$out/$name.raw::rw=soak")
	names+=("$name")
	versions+=("$version")
	i=$((i + 1))
done

# the VM: twice the soak time, the boot and KUnit, the unmounts
log=$out/run.txt
# no KUnit at this boot (the itests run it); a warning is a failure; a
# task blocked for 8 minutes is a hang (the default 120 s also fires on a
# writeback that is only slow under KASAN), with every CPU's stack
REFS_NO_KUNIT=1 REFS_APPEND="kunit.enable=0 panic_on_warn=1 sysctl.kernel.hung_task_timeout_secs=480 sysctl.kernel.hung_task_all_cpu_backtrace=1 ${REFS_APPEND:-}" \
	REFS_SOAK_ROOT=$root REFS_VM_CPUS=${REFS_VM_CPUS:-12-19} \
	REFS_VM_MEM=${REFS_VM_MEM:-4096} VM_TIMEOUT=$((2 * secs + 900)) \
	REFS_LOG_DIR=$out \
	nice -n 19 ionice -c3 "$repo/tests/kernel/run.sh" "$bz" "${disks[@]}" \
	>"$log" 2>&1
vmrc=$?
listing=$(ls "$out"/vm-*.log.listing 2>/dev/null | head -1)
fail=$vmrc
mnt=${REFS_SOAK_MNT:-${TMPDIR:-/tmp}/kernel-soak-mnt.$$}
mkdir -p "$mnt"
for idx in "${!names[@]}"; do
	name=${names[idx]} vol=$out/${names[idx]}.raw why=()
	serial=rwsoak$idx
	grep "^SOAKLOG $serial 0: " "$listing" | sed "s/^SOAKLOG $serial 0: //" \
		>"$out/$name.stress.log"
	grep "^SOAKLOG $serial 1: " "$listing" | sed "s/^SOAKLOG $serial 1: //" \
		>"$out/$name.fio.log"
	grep -q "{\"soak\":\"$serial\",\"umount\":0}" "$listing" ||
		why+=(unmount)
	grep -q "{\"soak\":\"$serial\",\"cmd\":0,.*\"status\":[0-9]}" "$listing" ||
		why+=(stress-ng-ran)
	grep -q "{\"soak\":\"$serial\",\"cmd\":1,.*\"status\":0}" "$listing" ||
		why+=(fio)
	soak_fio_files "$out/$name.fio.log" || why+=(fio-files)
	soak_expected "$out/$name.stress.log" >"$out/$name.stress-bad.txt" ||
		why+=(stress)
	"$tools/refs-info" --check --strict "$vol" >"$out/$name.strict.txt" 2>&1 ||
		why+=(strict)
	grep -q 'Clean payload: *yes' "$out/$name.strict.txt" || why+=(payload)
	rm -rf "$out/$name.extract"
	if "$tools/refs-extract" "$vol" / "$out/$name.extract" \
		>"$out/$name.extract.txt" 2>&1; then
		"${py[@]}" "$w20/scan.py" "$out/$name.extract" >"$out/$name.reader.json" ||
			why+=(reader-scan)
	else
		why+=(reader)
	fi
	rm -rf "$out/$name.extract"
	"$tools/refs-fuse" -f -o ro,streams=xattr "$vol" "$mnt" >"$out/$name.fuse.log" 2>&1 &
	fpid=$!
	for _ in $(seq 100); do
		findmnt -n "$mnt" >/dev/null 2>&1 && break
		sleep 0.1
	done
	"${py[@]}" "$w20/scan.py" "$mnt" >"$out/$name.after.json" || why+=(ro-scan)
	fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"
	wait "$fpid" 2>/dev/null
	W20=$w20 "${py[@]}" - "$out/$name.reader.json" "$out/$name.after.json" \
		>"$out/$name.compare.txt" 2>&1 <<'PY' || why+=(compare)
import json, os, sys
sys.path.insert(0, os.environ["W20"])
import step as steplib
a, b = (json.load(open(p)) for p in sys.argv[1:3])
for man in (a, b):
    for e in man["entries"]:
        e["attributes"] = [x for x in e.get("attributes", []) if x != "readonly"]
d = steplib.compare_manifests(a, b, ignore_streams=True)
print("reader: " + ("equal" if not d else "%d differences: %s" % (len(d), "; ".join(d[:5]))))
sys.exit(bool(d))
PY
	refused=$(grep -oE 'errno=[0-9]+' "$out/$name.stress.log" | sort | uniq -c |
		awk '{ printf "%s%s x%s", sep, $2, $1; sep=", " }')
	((${#why[@]})) && fail=1
	printf '%s v%s %s (%s) stress-ng refusals: %s\n' "$name" \
		"${versions[idx]}" "$( ((${#why[@]})) && echo FAIL || echo pass)" \
		"${why[*]:-all checks}" "${refused:-none}"
	rm -f "$vol"
done >"$out/summary.txt"
rmdir "$mnt" 2>/dev/null
rm -rf "$root"
tail -5 "$log" >>"$out/summary.txt"
cat "$out/summary.txt"
exit $((fail ? 1 : 0))
