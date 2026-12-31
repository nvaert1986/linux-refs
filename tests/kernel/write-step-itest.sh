#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# write-step-itest.sh: the 029 step files through the kernel writer (spec
# 038 write itest). For each folder of a round-trip set (default
# /mnt/vm/linux-refs-w21/roundtrip-2: the lab's w20 step images and the
# mkfs.refs volumes, 3.4, 3.7, 3.14 at 4 and 64 KiB) a copy of its seed
# is attached writable (run.sh ::rw=step) and the init runs its step file
# (step-flat.py; init.c step_disk(): a read-write mount, commit=5, the
# operations as run-step.py does them, one result line each). After the
# VM, per volume: refs-info --check --strict with the clean payload; the
# read-only refs-fuse mount (scan.py --streams xattr) equals the reader
# (refs-extract) and the step model of the operations that returned ok
# (step-check.py, streams not compared); the result counts next to the
# refs-fuse run of the same set.
#
# Usage: tests/kernel/write-step-itest.sh BZIMAGE --mnt DIR [--set DIR]
#        [--out DIR [--keep]]
# --mnt: an empty directory for the read-only FUSE mounts (unmounted with
# fusermount3 -u). REFS_MODULE and REFS_APPEND pass through to run.sh;
# tools from REFS_TOOLS (default userspace/build). Results in OUT
# (default a temporary folder, removed): OUT/<folder>/{ops,expected,after,
# reader}.json, checks.txt; OUT/summary.txt. --keep (with --out): the
# written volume stays as OUT/<folder>/volume.raw, with step.txt,
# before.json and summary.txt (the round-trip layout, roundtrip-set.sh
# --kernel). Exit status: 0 passed, 1 not.
set -uo pipefail
# the boot runs every KUnit suite first: on a loaded machine that alone
# came near run.sh's default of 300 s (spec 039 trial)
export VM_TIMEOUT=${VM_TIMEOUT:-900}
bz=${1:?usage: write-step-itest.sh BZIMAGE --mnt DIR [--set DIR] [--out DIR]}
shift
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
w20=$repo/tests/lab/w20
set_dir=/mnt/vm/linux-refs-w21/roundtrip-2 mnt='' out='' keep=0
while (($#)); do
	case $1 in
	--mnt) mnt=${2:?}; shift ;;
	--set) set_dir=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--keep) keep=1 ;;
	*) echo "write-step-itest: unknown argument $1"; exit 2 ;;
	esac
	shift
done
[[ -d $mnt && -d $set_dir ]] || { echo "write-step-itest: --mnt DIR and a set"; exit 2; }
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work wstep.XXXXXX)
trap 'findmnt -n "$mnt" >/dev/null 2>&1 && fusermount3 -u "$mnt"; rm -rf "$work"' EXIT
[[ -n $out ]] || out=$work/out
mkdir -p "$work/steps" "$out"
args=()
names=()
imgs=()
i=0
for d in "$set_dir"/*/; do
	n=$(basename "$d")
	[[ -f $d/step-run/step.txt && -e $d/seed.raw ]] || continue
	# a volume with 4096-byte sectors on a disk with such: run.sh goes by
	# the folder's name
	img=$work/$n.raw
	[[ $(od -An -tu4 -j32 -N4 "$d/seed.raw" | tr -d ' ') != 4096 ]] ||
		img=$work/4kn/$n.raw
	mkdir -p "$(dirname "$img")"
	cp --sparse=always "$(readlink -f "$d/seed.raw")" "$img" &&
		chmod u+w "$img" || exit 1
	python3 -I "$repo/tests/kernel/step-flat.py" "$d/step-run/step.txt" \
		>"$work/steps/rwstep$i.ops" || exit 1
	args+=("$img::rw=step")
	names+=("$n")
	imgs+=("$img")
	i=$((i + 1))
done
fail=0
REFS_STEP_DIR=$work/steps "$repo/tests/kernel/run.sh" "$bz" "${args[@]}" \
	>"$out/run.txt" 2>&1 || fail=1
grep -E '^run:' "$out/run.txt" | grep -v 'entries equal'
log=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$out/run.txt" | head -1).listing
[[ -f $log ]] || { echo "write-step-itest: no listing of the VM"; exit 1; }
: >"$out/summary.txt"
for i in "${!names[@]}"; do
	n=${names[i]}
	o=$out/$n
	mkdir -p "$o"
	ver=${n#mkfs-}
	ver=${ver%-*}
	img=${imgs[i]}
	bad=0
	if "$tools/refs-info" --check --strict "$img" >"$o/strict.txt" 2>&1; then
		echo "strict: clean" >"$o/checks.txt"
	else
		echo "strict: FAILED" >"$o/checks.txt"
		bad=1
	fi
	grep -q "Clean payload: *yes" "$o/strict.txt" ||
		{ echo "clean payload: missing" >>"$o/checks.txt"; bad=1; }
	: >"$o/after.json"
	if "$tools/refs-fuse" -o ro,streams=xattr "$img" "$mnt" >"$o/fuse.log" 2>&1; then
		python3 -I "$w20/scan.py" --streams xattr "$mnt" >"$o/after.json"
		fusermount3 -u "$mnt"
	fi
	rm -rf "$work/x"
	: >"$o/reader.json"
	"$tools/refs-extract" "$img" / "$work/x" >/dev/null 2>&1 &&
		python3 -I "$w20/scan.py" "$work/x" >"$o/reader.json"
	rm -rf "$work/x"
	python3 -I "$repo/tests/kernel/step-check.py" \
		"$set_dir/$n/step-run/step.txt" "$log" "rwstep$i" "$ver" \
		"$set_dir/$n/step-run/before.json" "$o/after.json" "$o/reader.json" \
		"$o" >>"$o/checks.txt" 2>&1 || bad=1
	if ((keep)); then
		# the round-trip layout (roundtrip-set.sh --kernel)
		mv "$img" "$o/volume.raw"
		cp "$set_dir/$n/step-run/step.txt" "$set_dir/$n/step-run/before.json" "$o/"
		printf 'seed.raw v%s seed=%s ops: %s kernel %s\n' "$ver" \
			"$(sed -n '1s/.* seed=\([0-9]*\).*/\1/p' "$o/step.txt")" \
			"$(sed -n 's/^ops: //p' "$o/checks.txt")" \
			"$( ((bad)) && echo FAIL || echo pass)" >"$o/summary.txt"
	fi
	fuse=$(sed 's/.*ops: \(.*\) [0-9]* commit.*/\1/' "$set_dir/$n/step-run/summary.txt")
	printf '%s v%s kernel %s | refs-fuse %s | %s\n' "$n" "$ver" \
		"$(sed -n 's/^ops: //p' "$o/checks.txt")" "$fuse" \
		"$( ((bad)) && echo FAIL || echo pass)" | tee -a "$out/summary.txt"
	((bad)) && { grep -v '^refused' "$o/checks.txt" | sed 's/^/    /'; fail=1; }
done
exit $fail
