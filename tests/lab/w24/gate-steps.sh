#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Release 2.4 (2.0.0-beta5) gate: every step of steps/README.md on its lab
# image(s) through run-steps.sh, with the extra checks the README names
# (czkeep after the compressed steps, snaprows.py for snaplab-s2/s3,
# trunc-tail.py for trunc-tail and trunc-tail-ext, integ-off-314 on the
# integ-on result of exp384_step01).
#
# Usage: gate-steps.sh BUILD OUT [NAME...]
#
# BUILD  userspace build (refs-wstep, refs-info, refs-cat, rb-tdump,
#        librefs.a for czkeep)
# OUT    a new folder: one folder and one .log per run, summary.txt
# NAME   only the runs whose name starts with NAME (default: all)
#
# Images: REFS_CACHE (default ~/Projects/linux-refs-images/cache) and the
# lab captures in REFS_EXP (default /mnt/vm/linux-refs/exp, EXP-875 to
# EXP-900). JOBS runs at a time (default 4). The results (sparse
# final.img files) are deleted after a passing run unless KEEP is set.
# Exit status 0 when every run passed.
set -uo pipefail
B=$(realpath "${1:?usage: gate-steps.sh BUILD OUT [NAME...]}")
OUT=${2:?usage: gate-steps.sh BUILD OUT [NAME...]}
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(cd "$HERE/../../.." && pwd)
S=$HERE/steps
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
X=${REFS_EXP:-/mnt/vm/linux-refs/exp}
JOBS=${JOBS:-4}
mkdir -p "$OUT"
OUT=$(realpath "$OUT")

# czkeep (test tooling, not built by make)
cc -std=gnu11 -D_GNU_SOURCE -I"$TOP/fs/refs" -I"$TOP/userspace" -O1 \
	-o "$OUT/czkeep" "$HERE/czkeep.c" "$B/librefs.a" \
	-llz4 -lzstd -lz -lcrypto -lpthread || { echo "gate-steps: czkeep build failed"; exit 1; }

rs() {	# rs STEP IMAGE RUN [MANIFEST]: run-steps.sh into OUT/RUN
	rm -rf "${OUT:?}/$3"
	"$HERE/run-steps.sh" "$B" "$2" "$S/$1" "$OUT/$3" ${4:+"$4"}
}

ck() {	# ck BEFORE RUN: czkeep of the compressed steps
	"$OUT/czkeep" "$1" "$OUT/$2/final.img"
}

# one function per run; each prints its own log, exit 0 = pass
r_snap-314() { rs snap-314 "$C/snapshots/exp112_snap.raw" snap-314 "$C/snapshots/exp112_snap.manifest.json"; }
r_snap-37() { rs snap-37 "$C/snapshots/exp113_snap.raw" snap-37 "$C/snapshots/exp113_snap.manifest.json"; }
r_snap-314-64k() { rs snap-314-64k "$C/snapshots/exp114_snap.raw" snap-314-64k "$C/snapshots/exp114_snap.manifest.json"; }
snaplab() {	# snaplab sN EXP
	local e=$X/EXP-$2 run=snaplab-$1-$2
	rs "snaplab-$1" "$e/s1.raw" "$run" "$e/s1.manifest.json" &&
	python3 -I "$HERE/snaprows.py" --build "$B" --before "$e/s1.raw" \
		--ours "$OUT/$run/final.img" --win "$e/$1.raw" \
		--journal "$e/$1.journal.json" --ops "$S/snaplab-$1.ops" \
		--manifest "$e/$1.manifest.json"
}
for e in 875 876 877 878; do
	eval "r_snaplab-s2-$e() { snaplab s2 $e; }"
	eval "r_snaplab-s3-$e() { snaplab s3 $e; }"
done
r_cz-314() { rs cz-314 "$C/compression/exp056_after.raw" cz-314 "$C/compression/exp056_after.manifest.json" &&
	ck "$C/compression/exp056_after.raw" cz-314; }
r_cz-314b() { rs cz-314b "$C/compression/exp079_after.raw" cz-314b "$C/compression/exp079_after.manifest.json" &&
	ck "$C/compression/exp079_after.raw" cz-314b; }
r_punch-sparse-382() { rs punch-sparse "$C/w20steps/exp382_step03.raw" punch-sparse-382 "$C/w20steps/exp382_step03.manifest.json"; }
r_punch-sparse-383() { rs punch-sparse "$C/w20steps/exp383_step03.raw" punch-sparse-383 "$C/w20steps/exp383_step03.manifest.json"; }
r_punch-sparse-384() { rs punch-sparse "$C/w20steps/exp384_step03.raw" punch-sparse-384 "$C/w20steps/exp384_step03.manifest.json"; }
r_integ-on-382() { rs integ-on "$C/w20steps/exp382_step01.raw" integ-on-382 "$C/w20steps/exp382_step01.manifest.json"; }
r_integ-on-383() { rs integ-on "$C/w20steps/exp383_step01.raw" integ-on-383 "$C/w20steps/exp383_step01.manifest.json"; }
# integ-off-314 runs on this result: kept until it ran
r_integ-on-384() { rs integ-on "$C/w20steps/exp384_step01.raw" integ-on-384 "$C/w20steps/exp384_step01.manifest.json" &&
	rs integ-off-314 "$OUT/integ-on-384/final.img" integ-off-314; }
r_integ-off-382() { rs integ-off "$C/w20steps/exp382_step02.raw" integ-off-382 "$C/w20steps/exp382_step02.manifest.json"; }
r_integ-off-383() { rs integ-off "$C/w20steps/exp383_step02.raw" integ-off-383 "$C/w20steps/exp383_step02.manifest.json"; }
for s in 2 3 4 5; do
	eval "r_integ-off-314w-s$s() { rs integ-off-314w \"\$C/w20steps/exp384_step0$s.raw\" integ-off-314w-s$s \"\$C/w20steps/exp384_step0$s.manifest.json\"; }"
done
r_ea-314() { rs ea-314 "$C/ea/exp087_after.raw" ea-314 "$C/ea/exp087_after.manifest.json"; }
r_rp-314() { rs rp-314 "$C/reparse/exp082_after.raw" rp-314 "$C/reparse/exp082_after.manifest.json"; }
r_rp-37() { rs rp-37 "$C/reparse/exp083_after.raw" rp-37 "$C/reparse/exp083_after.manifest.json"; }
# without MANIFEST (README: refs-cat cannot read encrypted data)
r_efs-314() { rs efs-314 "$C/efs/exp078_after.raw" efs-314; }
r_slink-314() { rs slink-314 "$C/reparse/exp082_after.raw" slink-314 "$C/reparse/exp082_after.manifest.json"; }
r_slink-34() { rs slink-34 "$C/4kn/exp131_after.raw" slink-34 "$C/4kn/exp131_after.manifest.json"; }
r_slink-37() { rs slink-37 "$C/reparse/exp083_after.raw" slink-37 "$C/reparse/exp083_after.manifest.json"; }
r_dedup-314() { rs dedup-314 "$X/EXP-880/s2.raw" dedup-314 "$X/EXP-880/s2.manifest.json"; }
r_czint-314() { rs czint-314 "$X/EXP-883/s2.raw" czint-314 "$X/EXP-883/s2.manifest.json" &&
	ck "$X/EXP-883/s2.raw" czint-314; }
# without MANIFEST: EXP-893's manifests are empty (no scan: reads make
# containers hot, F-FEAT-059)
r_czf-314() { rs czf-314 "$X/EXP-893/s2.raw" czf-314 &&
	ck "$X/EXP-893/s2.raw" czf-314; }
r_zero-314() { rs zero-314 "$X/EXP-889/s1.raw" zero-314 "$X/EXP-889/s1.manifest.json"; }
r_zero-37() { rs zero-37 "$X/EXP-891/s1.raw" zero-37 "$X/EXP-891/s1.manifest.json"; }
r_zero-34() { rs zero-34 "$X/EXP-892/s1.raw" zero-34 "$X/EXP-892/s1.manifest.json"; }
ttail() {	# ttail EXP 4k|64k CUT EXT
	local e=$X/EXP-$1 run=trunc-tail-$1
	rs "trunc-tail-$2" "$e/s1.raw" "$run" "$e/s1.manifest.json" &&
	rs "trunc-tail-ext-$2" "$OUT/$run/final.img" "$run-ext" &&
	python3 -I "$HERE/trunc-tail.py" --build "$B" --before "$e/s1.raw" \
		--ours "$OUT/$run/final.img" --win "$e/s2.raw" --cut "$3" \
		--files a1,a2,a3,a4,a6 --ext "$OUT/$run-ext/final.img" --size "$4"
}
r_trunc-tail-896() { ttail 896 4k 9192 16384; }
r_trunc-tail-897() { ttail 897 64k 132072 262144; }
r_trunc-tail-898() { ttail 898 4k 9192 16384; }
r_trunc-tail-899() { ttail 899 4k 9192 16384; }

runs=$(declare -F | sed -n 's/^declare -f r_//p')
if (($#)); then
	sel=
	for r in $runs; do
		for p; do [[ $r == "$p"* ]] && { sel+=" $r"; break; }; done
	done
	runs=$sel
fi
[[ -n ${runs// } ]] || { echo "gate-steps: no run matches $*"; exit 2; }

one() {	# one RUN: its log, a summary line, the results removed on a pass
	local r=$1 t0 rc
	t0=$(date +%s)
	"r_$r" >"$OUT/$r.log" 2>&1
	rc=$?
	if ((rc)); then
		echo "FAIL $r (exit $rc, $(($(date +%s) - t0)) s, $OUT/$r.log)" >>"$OUT/summary.txt"
	else
		echo "ok   $r ($(($(date +%s) - t0)) s)" >>"$OUT/summary.txt"
		[[ -n ${KEEP:-} ]] || rm -f "$OUT/$r/final.img" "$OUT/$r-ext/final.img"
		[[ -n ${KEEP:-} || $r != integ-on-384 ]] || rm -f "$OUT/integ-off-314/final.img"
	fi
}
: >"$OUT/summary.txt"
for r in $runs; do
	while (($(jobs -rp | wc -l) >= JOBS)); do wait -n; done
	one "$r" &
done
wait
sort -k2 "$OUT/summary.txt"
! grep -q '^FAIL' "$OUT/summary.txt"
