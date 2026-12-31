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
# With --v1x (spec 057 T088) nothing runs: OUT becomes the seed set of the
# writer fuzzer (wfuzz.py --rset OUT --versions 1.1,1.2) for ReFS 1.x, which
# mkfs.refs does not make: volumes Windows Server 2012 and 2012 R2 wrote,
# from the lab results in LAB (default /mnt/vm/linux-refs/exp), which are
# only read. The folders are named as those of 3.x, VERSION-CLUSTER-WHAT;
# seed.raw is a link to a capture, or a sparse copy with its changes put in
# (the .bdiff files) and its SHA-256 compared. Needs refs-info, refs-extract,
# rb-imgcat and refs-wstep of REFS_TOOLS (default userspace/build).
# --check instead looks whether every folder of the set is in OUT with a
# volume of its version, and names what is missing: wfuzz.py and the tests
# take what they find, so the release gate asks this first. The round trips
# of these volumes with Windows are v1x-windows.sh.
#
# Usage: roundtrip-set.sh --prev DIR --out DIR --mnt DIR [--kernel BZIMAGE]
#        roundtrip-set.sh --v1x --out DIR [--lab LAB | --check]
# Results: OUT/summary.txt, one line per run. Exit status: 0 every run
# passed, 1 a run failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
prev='' out='' mnt='' kernel='' v1x=0 check=0 lab=/mnt/vm/linux-refs/exp
while (($#)); do
	case $1 in
	--kernel) kernel=${2:?}; shift ;;
	--prev) prev=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--mnt) mnt=${2:?}; shift ;;
	--v1x) v1x=1 ;;
	--check) check=1 ;;
	--lab) lab=${2:?}; shift ;;
	-h | --help) sed -n '3,/^# passed, 1/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "roundtrip-set: unknown argument: $1" >&2; exit 2 ;;
	esac
	shift
done

# FOLDER EXPERIMENT STEP: what the volume holds ("inner": the ReFS volume of
# the 4Kn disk image /inner.vhdx in the capture; "filled": then filled by our
# own writer until less than 4 MiB may be taken; "top=/DIR": the fuzzer's
# runs go below this folder of the volume, top.txt)
v1x_sets=(
	"1.1-64k-fresh EXP-911 step00" "1.2-64k-fresh EXP-910 step00"
	# ten steps of renames, moves, replaces and deletes
	"1.1-64k-moved EXP-641 s10" "1.2-64k-moved EXP-562 s10"
	# integrity streams: files, folders, truncated and overwritten
	"1.1-64k-integ EXP-580 s6" "1.2-64k-integ EXP-564 s6"
	# 600 names in one folder, then most of them deleted
	"1.1-64k-leaves EXP-585 s6" "1.2-64k-leaves EXP-569 s6"
	# the 226 code units whose order is not that of 3.x (F-V1X-057)
	"1.1-64k-pairs EXP-919 s2" "1.2-64k-pairs EXP-921 s2"
	# names in mixed case, made-up separators (F-V1X-057 (c))
	"1.1-64k-case EXP-923 s2" "1.2-64k-case EXP-922 s2"
	# table 0x0D over several pages (F-V1X-044), 100 GiB
	"1.1-64k-large EXP-917 s5" "1.2-64k-large EXP-916 s5"
	# 4096-byte sectors
	"1.1-64k-4kn EXP-674 s5 inner" "1.2-64k-4kn EXP-673 s5 inner"
	# nearly full but for what is held back (F-V1X-058)
	"1.1-64k-fullvol EXP-911 step00 filled" "1.2-64k-fullvol EXP-910 step00 filled"
	# an active change journal (F-V1X-048); a small volume Windows filled
	"1.1-64k-journal EXP-913 s5" "1.2-64k-journal EXP-912 s5"
	"1.1-64k-journal-ns EXP-911 s5" "1.2-64k-journal-ns EXP-920 s5"
	"1.1-64k-journal-full EXP-915 s2" "1.2-64k-journal-full EXP-924 s2"
	# below a folder with integrity every new file has checksums, without
	# and with a journal; the same volumes as "integ" and "journal"
	"1.1-64k-sums EXP-580 s6 top=/int" "1.2-64k-sums EXP-564 s6 top=/int"
	"1.1-64k-journal-sums EXP-913 s5 top=/I"
	"1.2-64k-journal-sums EXP-912 s5 top=/I"
)

# the capture STEP of folder EXP into OUT: step00.raw with the changes of
# every step up to it, in the order the lab made them
v1x_rebuild() { # v1x_rebuild EXP STEP OUT
	python3 -I - "$1" "$2" "$3" <<'EOF'
import hashlib
import os
import re
import struct
import subprocess
import sys

exp, step, out = sys.argv[1:]
names = sorted((n[:-len(".raw.bdiff")] for n in os.listdir(exp)
                if n.endswith(".raw.bdiff")),
               key=lambda n: (bool(re.fullmatch(r"s\d+", n)),
                              int(re.sub(r"\D", "", n) or 0)))
if step not in names:
    sys.exit("%s has no %s" % (exp, step))
subprocess.run(["cp", "--sparse=always", os.path.join(exp, "step00.raw"),
                out], check=True)
os.chmod(out, 0o600)
with open(out, "r+b") as img:
    for n in names[:names.index(step) + 1]:
        with open(os.path.join(exp, n + ".raw.bdiff"), "rb") as f:
            head = f.read(24)
            if head[:6] != b"BDIFF1":
                sys.exit("%s of %s is not a BDIFF1 file" % (n, exp))
            for _ in range(struct.unpack_from("<Q", head, 16)[0]):
                rec = f.read(8 + 4096)
                img.seek(struct.unpack_from("<Q", rec)[0])
                img.write(rec[8:])
sums = {}
for n in ("steps.sha256", "rawdiffs.sha256"):
    if os.path.exists(os.path.join(exp, n)):
        with open(os.path.join(exp, n), encoding="utf-8") as f:
            sums.update((x.split()[1].lstrip("*"), x.split()[0]) for x in f
                        if len(x.split()) == 2)
want = sums.get(step + ".raw")
with open(out, "rb") as f:
    got = hashlib.file_digest(f, "sha256").hexdigest()
if want != got:
    sys.exit("%s of %s: SHA-256 %s, want %s" % (step, exp, got, want))
EOF
}

v1x_fill() { # v1x_fill IMAGE DIR: DIR/seed.raw, IMAGE with files of no content
	local mb n=0

	for mb in 1024 256 64 16 4; do
		for _ in 1 2 3 4; do
			n=$((n + 1))
			printf 'create\t/filler%d\t0\t%d\n' "$n" "$n"
			printf 'falloc\t/filler%d\t%d\t0\n' "$n" $((mb << 20))
		done
	done >"$2/ops.flat"
	echo sync >>"$2/ops.flat"
	"$tools/refs-wstep" --image "$1" \
		--ops "$2/ops.flat" --out "$2/exec" --no-listing \
		--save-image "$2/seed.raw" >&2
}

v1x_seed() { # v1x_seed EXP STEP KIND DIR
	local exp=$lab/$1 step=$2 dst=$4 w=$4/work cap=$4/work/capture.raw start size

	if [[ $3 == top=* ]]; then	# the folder last: it is the finished seed
		v1x_seed "$1" "$2" '' "$4" && echo "${3#top=}" >"$dst/top.txt"
		return
	fi
	if [[ $3 == filled ]]; then
		v1x_fill "$exp/$step.raw" "$w" || return 1
	elif [[ -f $exp/$step.raw && -z $3 ]]; then
		ln -s "$exp/$step.raw" "$dst/seed.raw"
		return
	else
		v1x_rebuild "$exp" "$step" "$cap" || return 1
		[[ -n $3 ]] || mv "$cap" "$w/seed.raw"
	fi
	if [[ $3 == inner ]]; then	# as tests/lab/k4n-extract.sh
		"$tools/refs-extract" "$cap" /inner.vhdx "$w/x" >&2 &&
			"$tools/rb-imgcat" -o "$w/disk" "$w/x/inner.vhdx" >&2 || return 1
		read -r start size < <("$tools/refs-info" --partitions "$w/disk" |
			awk '/ ReFS [0-9]/ { print $2, $3; exit }')
		[[ -n ${start:-} && -n ${size:-} ]] ||
			{ echo "no ReFS partition in inner.vhdx" >&2; return 1; }
		dd if="$w/disk" of="$w/seed.raw" bs=4096 skip=$((start / 4096)) \
			count=$((size / 4096)) conv=sparse status=none || return 1
	fi
	chmod 0400 "$w/seed.raw" && mv "$w/seed.raw" "$dst/seed.raw"
}

if ((v1x && check)); then
	[[ -n $out ]] || { echo "roundtrip-set: see --help" >&2; exit 2; }
	bad=0
	for s in "${v1x_sets[@]}"; do
		read -r name _ _ kind <<<"$s"
		if [[ ${kind:-} == top=* && $(cat "$out/$name/top.txt" 2>/dev/null) != "${kind#top=}" ]]; then
			echo "$name: no top.txt with ${kind#top=} in $out/$name"
			bad=$((bad + 1))
			continue
		fi
		# F-VBR-002 and the version bytes at 0x28 and 0x29
		got=$(od -An -tx1 -N42 "$out/$name/seed.raw" 2>/dev/null |
			tr -d ' \n')
		want=0${name%%.*}0${name:2:1}
		[[ ${got:6:8} == 52654653 && ${got:80:4} == "$want" ]] && continue
		echo "$name: no ReFS ${name%%-*} volume at $out/$name/seed.raw"
		bad=$((bad + 1))
	done
	echo "roundtrip-set: $((${#v1x_sets[@]} - bad)) of ${#v1x_sets[@]} 1.x seeds in $out"
	exit $((bad > 0))
fi
if ((v1x)); then
	[[ -n $out && -d $lab ]] || { echo "roundtrip-set: see --help" >&2; exit 2; }
	mkdir -p "$out" || exit 2
	lab=$(cd "$lab" && pwd)
	bad=0
	: >"$out/summary.txt"
	for s in "${v1x_sets[@]}"; do
		read -r name exp step kind <<<"$s"
		dst=$out/$name
		mkdir -p "$dst"
		if [[ -e $dst/seed.raw ]]; then
			echo "$name seed: there already" >>"$out/summary.txt"
			continue
		fi
		rm -rf "$dst/work"
		mkdir "$dst/work"
		if v1x_seed "$exp" "$step" "${kind:-}" "$dst" 2>"$dst/work/err.txt"; then
			echo "$name seed: $exp $step" >>"$out/summary.txt"
			rm -rf "$dst/work"
		else
			echo "$name seed: FAIL ($(tail -1 "$dst/work/err.txt"))" >>"$out/summary.txt"
			bad=1
		fi
	done
	cat "$out/summary.txt"
	exit $bad
fi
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
