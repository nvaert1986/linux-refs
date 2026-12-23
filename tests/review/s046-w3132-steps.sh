#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046: writing ReFS 3.1 and 3.2 (Server 2016 and Windows 10 1703
# volumes).
#  - the shipped switch writes 3.1 and 3.2 volumes (on since 2026-12-15),
#    without the test switch (REFS_TEST_WRITE_OLD);
#  - mkdir writes (F-WR-131 W-2b) and the volume stays writable; at 64
#    KiB Windows' own formats refuse it (container 0 budget);
#  - v2 steps of the fuzzer's model (mkdir and rmdir included since
#    F-WR-131, the folders the seed has as parents) through the core executor,
#    strict-clean after every commit, on mkfs.refs 3.1 and 3.2 volumes and
#    on Windows' own (the RE's EXP-840 s1 and EXP-841 s1 when they are
#    there);
#  - a file the writer creates has Windows' record bytes (rb-tdump
#    --record against EXP-840 s1's A/f1.txt, s046-w3132-records.py);
#  - the namespace rows of a move on into a third folder and back, and the
#    form of a record tree past one index page, against Windows' own steps
#    (F-WR-132 (a), (b): EXP-863, EXP-864).
# The images are only read; the volume copies lie in a temporary folder.
# Exit: 0 pass, 1 a finding, 77 no tools.
set -u
# the lab's content rules, not in the public source
[[ -f $(dirname "$0")/../lab/verify/labcontent.py ]] || { echo "no Windows lab files"; exit 77; }
B=${1:-userspace/build/test}
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
wstep=$repo/userspace/build/refs-wstep
mkfs=$repo/userspace/build/mkfs.refs
tdump=$repo/userspace/build/rb-tdump
[[ -x $wstep && -x $mkfs && -x $tdump ]] || exit 77
tmp=$(mktemp -d "${TMPDIR:-/tmp}/s046b.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
seeds=()
for v in 3.1 3.2; do
	"$mkfs" -V $v -q --size $((1984 * 1048576)) "$tmp/m$v.raw" || exit 1
	seeds+=("$v:$tmp/m$v.raw:")
done
[[ -f $X/EXP-840/s1.raw ]] &&
	seeds+=("3.1:$X/EXP-840/s1.raw:/A,/B,/C,/C/sub,/C/sub2")
[[ -f $X/EXP-841/s1.raw ]] &&
	seeds+=("3.2:$X/EXP-841/s1.raw:/A,/B,/C,/C/sub,/C/sub2")
printf 'create\t/x\t100\ts\nmkdir\t/d\ncreate\t/y\t0\ts\ncommit\n' > "$tmp/one.flat"
for s in "${seeds[@]}"; do
	IFS=: read -r ver img dirs <<<"$s"
	# the shipped switch: written, mkdir included (F-WR-131 W-2b)
	if ! env -u REFS_TEST_WRITE_OLD "$wstep" --image "$img" --ops "$tmp/one.flat" \
			--out "$tmp/off" > "$tmp/off.txt" 2>&1 ||
	   grep -q '"index":[0-3],"errno":[1-9]' "$tmp/off/ops.json"; then
		echo "$img: the shipped switch did not write $ver as expected" >&2
		cat "$tmp/off.txt" "$tmp/off/ops.json" >&2
		fail=1
	fi
	rm -rf "$tmp/off"
	for seed in 101 102; do
		st=$tmp/s$seed.step
		python3 -I "$repo/tests/lab/w20/step.py" gen --seed $seed --ops 100 \
			--version "$ver" --format v2 --profile mixed --dirs "$dirs" \
			> "$st" || { fail=1; continue; }
		if ! env -u REFS_TEST_WRITE_OLD python3 -I "$repo/tests/lab/wfuzz/wfuzz.py" \
				step "$st" --image "$img" --version "$ver" \
				--wstep "$wstep" --out "$tmp/o$seed" > "$tmp/r.txt" 2>&1; then
			echo "$img seed $seed:" >&2
			tail -5 "$tmp/r.txt" >&2
			fail=1
		fi
		rm -rf "$tmp/o$seed"
	done
done
# the record of a new file against Windows' own (F-WR-087 byte map)
if [[ -f $X/EXP-840/s1.raw ]]; then
	printf 'create\t/A/n1.txt\t1000\ts\nsync\n' > "$tmp/rec.flat"
	if ! env -u REFS_TEST_WRITE_OLD "$wstep" --image "$X/EXP-840/s1.raw" \
			--ops "$tmp/rec.flat" --out "$tmp/rec" \
			--save-image "$tmp/rec.raw" > /dev/null 2>&1 ||
	   ! python3 -I "$here/s046-w3132-records.py" "$tdump" "$tmp/rec.raw" \
			/A/n1.txt "$X/EXP-840/s1.raw" /A/f1.txt > "$tmp/cmp.txt"; then
		echo "record of a new 3.1 file differs from Windows':" >&2
		cat "$tmp/cmp.txt" >&2
		fail=1
	fi
fi
# fuzz seed 36212: a folder renamed, then in the same transaction the
# delete of a file moved out of it reads the folder's own record (its
# leaf rewritten by the rename): commit first, no bad checksum
T=$'\t'
printf '%s\n' "mkdir${T}/w" "mkdir${T}/w/d16" "create${T}/w/d16/f22${T}1${T}s" \
	"move${T}/w/d16/f22${T}/w/f21${T}0" "rename${T}/w/f21${T}/w/f23" \
	"rename${T}/w/d16${T}/w/d24" "delete${T}/w/f23" sync > "$tmp/f36212.flat"
for v in 3.1 3.2; do
	rm -rf "$tmp/f36212"
	if ! "$wstep" --image "$tmp/m$v.raw" --ops "$tmp/f36212.flat" \
			--out "$tmp/f36212" > /dev/null 2>&1 ||
	   grep -q '"errno":[1-9]' "$tmp/f36212/ops.json"; then
		echo "$v: fuzz seed 36212's step failed" >&2
		fail=1
	fi
done
# fuzz seed 37434: an overwrite (open with O_TRUNC, then the write) whose
# write needs a commit first on 3.1/3.2 leaves the emptied file committed
# for a moment; every crash cut is one of the step's states
cat > "$tmp/f37434.step" <<'STEP'
step v2 seed=37434 gen=2
mkdir   /wf37434
mkdir   /wf37434/d1
create  /wf37434/d1/f2 size=1 pattern=lab seed=362697
trunc   /wf37434/d1/f2 size=0
trunc   /wf37434/d1/f2 size=1
commit
overwrite /wf37434/d1/f2 size=1 seed=592800
STEP
for v in 3.1 3.2; do
	if ! env -u REFS_TEST_WRITE_OLD python3 -I "$repo/tests/lab/wfuzz/wfuzz.py" \
			step "$tmp/f37434.step" --image "$tmp/m$v.raw" --version "$v" \
			--wstep "$wstep" --cuts 64 --out "$tmp/o37434" > "$tmp/r.txt" 2>&1; then
		echo "$v: fuzz seed 37434's step:" >&2
		tail -5 "$tmp/r.txt" >&2
		fail=1
	fi
	rm -rf "$tmp/o37434"
done
# F-WR-132 W-14 on mkfs.refs -I volumes (4 KiB): a folder below the
# integrity root, a file in it and one in the root, a move, an append, a
# named stream; a file's record root +0x16 is its own checksum type (1),
# a moved file keeps it, a folder's own record keeps 0
printf '%s\n' "mkdir${T}/d" "create${T}/d/f${T}5000${T}s" "create${T}/f${T}100${T}s" \
	commit "move${T}/d/f${T}/g${T}0" "append${T}/g${T}4096${T}t" \
	"xset${T}/g${T}s1${T}3000${T}u" sync > "$tmp/w14.flat"
r16() {	# IMAGE PATH
	"$tdump" "$1" --record "$2" | awk '$1 == "rec" { print substr($NF, 45, 4) }'
}
for v in 3.1 3.2; do
	rm -rf "$tmp/w14" "$tmp/w14.raw" "$tmp/i$v.raw"
	"$mkfs" -V $v -I -q --size $((1984 * 1048576)) "$tmp/i$v.raw" || exit 1
	if ! "$wstep" --image "$tmp/i$v.raw" --ops "$tmp/w14.flat" --out "$tmp/w14" \
			--save-image "$tmp/w14.raw" > /dev/null 2>&1 ||
	   grep -q '"errno":[1-9]' "$tmp/w14/ops.json" ||
	   [[ $(r16 "$tmp/w14.raw" /f) != 0100 || $(r16 "$tmp/w14.raw" /g) != 0100 ||
	      $(r16 "$tmp/w14.raw" /d) != 0000 ]]; then
		echo "$v: W-14 step on an integrity volume failed" >&2
		fail=1
	fi
	rm -f "$tmp/w14.raw" "$tmp/i$v.raw"
done
# F-WR-131 against Windows' own steps of the RE's lib b4w5 (EXP-851 to 856):
# a mkdir'd folder record and its leaf (W-2b), the namespace rows after
# Windows' own rmdir, move back, replace across folders and rmdir of a
# folder holding only a forwarding row (W-4b, W-4c)
w2b() {	# EXP
	[[ -f $X/$1/step00.raw && -f $X/$1/s1.raw ]] || return 0
	printf 'mkdir\t/D01\nsync\n' > "$tmp/mk.flat"
	rm -rf "$tmp/mk" "$tmp/mk.raw"
	if ! "$wstep" --image "$X/$1/step00.raw" --ops "$tmp/mk.flat" \
			--out "$tmp/mk" --save-image "$tmp/mk.raw" > /dev/null 2>&1 ||
	   ! python3 -I "$here/s046-w2b-folder.py" "$tdump" "$tmp/mk.raw" /D01 \
			"$X/$1/s1.raw" /D01 > "$tmp/cmp.txt"; then
		echo "$1: mkdir'd folder differs from Windows' D01:" >&2
		cat "$tmp/cmp.txt" >&2
		fail=1
	fi
	rm -f "$tmp/mk.raw"
}
w4() {	# EXP BASE STEP OPS...
	local e=$1 b=$2 st=$3
	shift 3
	[[ -f $X/$e/$b.raw && -f $X/$e/$st.raw ]] || return 0
	printf '%s\n' "$@" sync > "$tmp/w4.flat"
	rm -rf "$tmp/w4" "$tmp/w4.raw"
	if ! "$wstep" --image "$X/$e/$b.raw" --ops "$tmp/w4.flat" \
			--out "$tmp/w4" --save-image "$tmp/w4.raw" > /dev/null 2>&1 ||
	   grep -q '"errno":[1-9]' "$tmp/w4/ops.json"; then
		echo "$e $st: an operation failed" >&2
		fail=1
		return
	fi
	"$tdump" "$tmp/w4.raw" > "$tmp/o.td"
	"$tdump" "$X/$e/$st.raw" > "$tmp/w.td"
	if ! python3 -I "$here/s046-w4-rows.py" "$tmp/o.td" "$tmp/w.td" \
			> "$tmp/cmp.txt"; then
		echo "$e $st: rows differ from Windows':" >&2
		cat "$tmp/cmp.txt" >&2
		fail=1
	fi
	rm -f "$tmp/w4.raw"
}
for e in EXP-851 EXP-852; do
	w2b $e
done
# 64 KiB (EXP-853, EXP-854): Windows' format leaves 79 pages in container
# 0, fewer than the budget keeps for one change and one delete (86), so
# under the 3.1 to 3.3 page rule (refs_alloc_open(), F-WR-130 follow-up)
# the mkdir is refused with ENOSPC before it starts
for e in EXP-853 EXP-854; do
	[[ -f $X/$e/step00.raw ]] || continue
	printf 'mkdir\t/D01\nsync\n' > "$tmp/mk.flat"
	rm -rf "$tmp/mk"
	"$wstep" --image "$X/$e/step00.raw" --ops "$tmp/mk.flat" \
		--out "$tmp/mk" > /dev/null 2>&1
	if ! grep -q '"index":0,"errno":28,"start_ns":[0-9]*,"why":"cont0"' \
			"$tmp/mk/ops.json"; then
		echo "$e: the mkdir was not refused by the container 0 budget" >&2
		cat "$tmp/mk/ops.json" >&2
		fail=1
	fi
done
for e in EXP-851 EXP-852; do
	w4 $e s2 s3 "append${T}/B/g.txt${T}500${T}s" "rmdir${T}/P/Q"
	w4 $e s3 s4 "rename${T}/B/f.txt${T}/A/f.txt" \
		"rename${T}/B/g.txt${T}/A/g.txt" "rmdir${T}/P" "rmdir${T}/D20"
	w4 $e s4 s5 "rename${T}/B/x.txt${T}/A/x.txt" \
		"create${T}/A/h.txt${T}300${T}s" "rename${T}/ro/rb${T}/ro/rb2" \
		"rename${T}/ro/rc${T}/ro/sub/rc" "rename${T}/ro/re${T}/ro/plain_e"
done
for e in EXP-855 EXP-856; do
	w4 $e s5 s7 "rmdir${T}/B"
	w4 $e s7 s8 "delete${T}/A/x.txt"
done
# F-WR-132 (a) against Windows' own steps of the RE's lib b4w8 (EXP-863 3.1,
# EXP-864 3.2): a move on into a third folder, in two steps and in one, a
# move from the third folder back to the origin, the delete of a file
# still forwarded
for e in EXP-863 EXP-864; do
	w4 $e s2 s3 "rename${T}/B/m1.txt${T}/C/m1.txt" \
		"rename${T}/A/m2.txt${T}/B/m2.txt" \
		"rename${T}/B/m2.txt${T}/C/m2.txt" "append${T}/C/m1.txt${T}4096${T}s"
	w4 $e s1 s3 "rename${T}/A/m1.txt${T}/B/m1.txt" \
		"rename${T}/B/m1.txt${T}/C/m1.txt" \
		"rename${T}/A/m2.txt${T}/B/m2.txt" \
		"rename${T}/B/m2.txt${T}/C/m2.txt" "append${T}/C/m1.txt${T}4096${T}s"
	w4 $e s3 s4 "rename${T}/C/m1.txt${T}/A/m1.txt"
	w4 $e s4 s5 "delete${T}/C/m2.txt"
done
# F-WR-132 (b): 300 named streams of 5,000 bytes on K\k.bin (s3 to s4 of
# the same runs): the record tree grows to level 3 in Windows' form
# (s046-w3a-tree.py; the counts per page follow page area and differ)
w3a() {	# EXP
	[[ -f $X/$1/s3.raw && -f $X/$1/s4.raw ]] || return 0
	for i in $(seq 1 300); do
		printf 'xset\t/K/k.bin\tst%04d\t5000\tw%d\n' "$i" "$i"
	done > "$tmp/k.flat"
	echo sync >> "$tmp/k.flat"
	rm -rf "$tmp/k" "$tmp/k.raw"
	if ! "$wstep" --image "$X/$1/s3.raw" --ops "$tmp/k.flat" \
			--out "$tmp/k" --save-image "$tmp/k.raw" > /dev/null 2>&1 ||
	   grep -q '"errno":[1-9]' "$tmp/k/ops.json"; then
		echo "$1: the streams did not write" >&2
		fail=1
		return
	fi
	"$tdump" "$tmp/k.raw" --rtree /K/k.bin > "$tmp/o.rt"
	"$tdump" "$X/$1/s4.raw" --rtree /K/k.bin > "$tmp/w.rt"
	if ! python3 -I "$here/s046-w3a-tree.py" "$tmp/o.rt" "$tmp/w.rt" \
			> "$tmp/cmp.txt" ||
	   ! grep -q "^  level 3: 1 node" "$tmp/cmp.txt"; then
		echo "$1: the record tree differs from Windows' form:" >&2
		cat "$tmp/cmp.txt" >&2
		fail=1
	fi
	rm -f "$tmp/k.raw"
}
for e in EXP-863 EXP-864; do
	w3a $e
done
exit $fail
