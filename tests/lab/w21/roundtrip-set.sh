#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# roundtrip-set.sh: a round-trip input set for the RE lab (spec 037,
# T018 to T020) from the current tools: for each of the 12 version and
# cluster folders of an earlier set (PREV), the same seed and the same
# step file run again through fuse-e2e.sh (--keep, manifests with the
# named streams: scan.py --streams xattr) into OUT/<folder>/step-run, and
# tool-sequences.sh into OUT/<folder>/tools. The w20 seeds stay symlinks
# into the lab cache; the mkfs seeds are copied from PREV (mkfs.refs gives
# each volume a new serial, so a new run would not be the same seed).
#
# With --kernel BZIMAGE (spec 038, round-trip set 3) the step files run
# through the kernel writer instead: the 12 seeds are attached to one
# test VM (tests/kernel/write-step-itest.sh --keep, ::rw=step, commit=5),
# each folder's step-run/ gets volume.raw, ops.json, expected.json,
# before.json, after.json (read-only refs-fuse mount), reader.json,
# checks.txt, strict.txt and summary.txt (no live.json: the VM has no
# scanner); tools/ from tests/kernel/tool-seq-itest.sh --keep (the tool
# sequences as the init's system calls, a second VM): volume.raw,
# checks.txt, strict.txt, diff-after.txt. REFS_MODULE and REFS_APPEND
# pass through to run.sh.
#
# Usage: roundtrip-set.sh --prev DIR --out DIR --mnt DIR [--kernel BZIMAGE]
# Results: OUT/summary.txt, one line per run. Exit status: 0 every run
# passed, 1 a run failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
prev='' out='' mnt='' kernel=''
while (($#)); do
	case $1 in
	--kernel) kernel=${2:?}; shift ;;
	--prev) prev=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	-h | --help) sed -n '3,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "roundtrip-set: unknown argument: $1" >&2; exit 2 ;;
	esac
	shift
done
[[ -d $prev && -n $out && -d $mnt ]] || { echo "roundtrip-set: see --help" >&2; exit 2; }
[[ $(cd "$prev" && pwd) != $(mkdir -p "$out" && cd "$out" && pwd) ]] ||
	{ echo "roundtrip-set: OUT must differ from PREV" >&2; exit 2; }

# FOLDER VERSION [mkfs]
sets=(
	"3.4-4k 3.4" "3.7-4k 3.7" "3.14-4k 3.14"
	"3.4-64k 3.4" "3.7-64k 3.7" "3.14-64k 3.14"
	"mkfs-3.4-4k 3.4 mkfs" "mkfs-3.7-4k 3.7 mkfs" "mkfs-3.14-4k 3.14 mkfs"
	"mkfs-3.4-64k 3.4 mkfs" "mkfs-3.7-64k 3.7 mkfs" "mkfs-3.14-64k 3.14 mkfs"
)
fail=0
: >"$out/summary.txt"
if [[ -n $kernel ]]; then
	# the seeds in OUT first (write-step-itest.sh reads OUT as its set)
	for s in "${sets[@]}"; do
		read -r name ver cl <<<"$s"
		mkdir -p "$out/$name/step-run"
		rm -f "$out/$name/seed.raw"
		if [[ -n ${cl:-} ]]; then
			cp --sparse=always "$prev/$name/seed.raw" "$out/$name/seed.raw" ||
				{ echo "roundtrip-set: $name: seed copy failed" >&2; exit 2; }
		else
			ln -s "$(readlink -f "$prev/$name/seed.raw")" "$out/$name/seed.raw"
		fi
		cp "$prev/$name/step-run/step.txt" "$prev/$name/step-run/before.json" \
			"$out/$name/step-run/"
		cp "$prev/$name/step-run/summary.txt" "$out/$name/step-run/fuse-summary.txt"
	done
	# write-step-itest.sh's refs-fuse column reads step-run/summary.txt
	for s in "${sets[@]}"; do
		read -r name _ <<<"$s"
		cp "$out/$name/step-run/fuse-summary.txt" "$out/$name/step-run/summary.txt"
	done
	run=$out/.kernel-run
	rm -rf "$run"
	"$repo/tests/kernel/write-step-itest.sh" "$kernel" --mnt "$mnt" \
		--set "$out" --out "$run" --keep >"$out/kernel-run.txt" 2>&1 || fail=1
	for s in "${sets[@]}"; do
		read -r name _ <<<"$s"
		if [[ -f $run/$name/volume.raw ]]; then
			rm -f "$out/$name/step-run/fuse-summary.txt"
			mv "$run/$name"/* "$out/$name/step-run/"
			echo "$name step-run: $(cat "$out/$name/step-run/summary.txt")" >>"$out/summary.txt"
		else
			echo "$name step-run: FAIL (no volume)" >>"$out/summary.txt"
			fail=1
		fi
	done
	mv "$run/run.txt" "$out/kernel-vm.txt" 2>/dev/null
	rm -rf "$run"
	"$repo/tests/kernel/tool-seq-itest.sh" "$kernel" --set "$out" --mnt "$mnt" \
		--keep >"$out/kernel-tools.txt" 2>&1 || fail=1
	for s in "${sets[@]}"; do
		read -r name _ <<<"$s"
		if grep -q 'passed' "$out/$name/tools/checks.txt" 2>/dev/null; then
			echo "$name tools: pass" >>"$out/summary.txt"
		else
			echo "$name tools: FAIL" >>"$out/summary.txt"
			fail=1
		fi
	done
	exit $fail
fi
for s in "${sets[@]}"; do
	read -r name ver cl <<<"$s"
	src=$prev/$name
	dst=$out/$name
	mkdir -p "$dst"
	rm -f "$dst/seed.raw"
	if [[ -n ${cl:-} ]]; then
		cp --sparse=always "$src/seed.raw" "$dst/seed.raw" ||
			{ echo "$name: seed copy failed" >>"$out/summary.txt"; fail=1; continue; }
	else
		ln -s "$(readlink -f "$src/seed.raw")" "$dst/seed.raw"
	fi
	sd=$(sed -n '1s/.* seed=\([0-9]*\).*/\1/p' "$src/step-run/step.txt")
	"$here/fuse-e2e.sh" --image "$dst/seed.raw" --version "$ver" \
		--mnt "$mnt" --out "$dst/step-run" --step "$src/step-run/step.txt" \
		--seed "${sd:-0}" --keep >/dev/null 2>&1 || fail=1
	cp "$src/step-run/step.txt" "$dst/step-run/step.txt"
	echo "$name step-run: $(cat "$dst/step-run/summary.txt" 2>/dev/null)" >>"$out/summary.txt"
	if "$repo/tests/lab/steps/037/tool-sequences.sh" --image "$dst/seed.raw" \
		--mnt "$mnt" --out "$dst/tools" >/dev/null 2>&1; then
		echo "$name tools: pass" >>"$out/summary.txt"
	else
		echo "$name tools: FAIL ($(grep -c FAIL "$dst/tools/checks.txt") checks)" >>"$out/summary.txt"
	fi
done
exit $fail
