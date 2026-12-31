#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# write-itest.sh: the kernel writer in the test VM (spec 038). Fresh
# mkfs.refs volumes (3.4, 3.7, 3.14 at 4 KiB and 64 KiB) are attached
# writable twice: as rw=keep (the init's write checks without a change:
# the opt-in, the refusals of FR-001 and FR-002, statfs, fsync, syncfs,
# the remount rules, unmount; afterwards byte-identical, FR-003,
# F-WR-011) and as rw (the same, then namespace changes: mkdir, create,
# rename, unlink, rmdir, then file data: writes, fsync, truncate, a
# sparse file; afterwards the clean payload, refs-info --check --strict
# and refs-extract's tree and content: /a/f4, /c/big, /c/mm, /c/sparse,
# /c/mx: 12 extents moved there from the root, F-REC-008, then back home
# and over new names in /c and the root, F-WR-123, F-WR-124; on 3.7 and
# 3.14 a move over a name of a linked file).
# Then three 1152 MiB volumes: rw=frz (T022: files, FIFREEZE, the device
# copied by the init to the next disk, FITHAW, one more file; the copy
# must be a clean volume with the files of before the freeze), rw=fill
# (T018: write(2) until ENOSPC, then fsync 0, delete, a new file), and a
# copy of the lab's data-digest image exp220_rmw.source.raw as rw=int
# (T017, F-WR-052: three writes into the bad unit fail with EIO; the
# image stays byte-identical).
# 2.2: three more fresh volumes (3.4, 3.7, 3.14) as rw=p16, the 1.6
# features on a writable mount (checkpoint=older refused, file handles
# across the writer, label ioctls, the new file's security descriptor,
# an idmapped mount of the read-write mount, no error events);
# afterwards strict clean with /q/p16/f2 and /q/p16/g only.
# 2.0.0-beta7: names that differ only in case, on 3.1, 3.4, 3.7 and 3.14 as
# rw=case, in a VM of their own (the first one is full; no KUnit there,
# its log in LOGDIR/case): the second name is refused with EEXIST by
# create, mkdir, link and rename (init.c case_checks()); afterwards strict
# clean with exactly the names the init left.
# In the same VM 3.4, 3.7 and 3.14 at 64 KiB as rw=small: small pieces of
# data on a nearly full volume; all that is accepted reaches it (small-rw.h).
# In that VM also 3.4, 3.7 and 3.14, and 3.7 and 3.14 upgraded from 3.4, as
# rw=long: folder names of 97 and 255 characters (F-WR-138), and rmdir of a
# folder from before the upgrade as the first change of a mount (also with
# the wrong counts of an older refs-upgrade); afterwards
# strict clean with the names the init left.
# spec 057 T083: copies of the lab's 1.1 and 1.2 images in a third VM (log in
# LOGDIR/v1x): rw=keep and rw=frz as above, rw=v1case as rw=case, rw=v1x (the
# steps of v1x-rw.h; compared with the same steps in a folder, v1x-check.sh),
# rw=v1full (no cluster left for data), rw=v1err (the disk refuses writes;
# the image stays as it is) and, not shut down cleanly
# (tests/crash/unclean1x.py), rw=v1cut and rw=v1torn (the steps of rw=v1x
# again) and rw=v1bad (refused, unchanged).
#
# Usage: tests/kernel/write-itest.sh BZIMAGE
# REFS_MODULE (the module variant) and REFS_APPEND pass through to run.sh;
# tools from REFS_TOOLS (default userspace/build). A case whose lab image is
# not there is left out and named; with REFS_NEED_LAB_IMAGES=1 (the release
# gate) that is a failure. Takes the VM lock through run.sh. Exit status: 0 passed, 1 not.
set -uo pipefail
# the boot runs every KUnit suite first: on a loaded machine that alone
# came near run.sh's default of 300 s (spec 039 trial, 283 s on 7.3.5)
export VM_TIMEOUT=${VM_TIMEOUT:-900}
bz=${1:?usage: write-itest.sh BZIMAGE}
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
upgtest=$repo/userspace/build/refs-upgrade.test
make -s -C "$repo/userspace" build/refs-upgrade.test || exit 1
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work witest.XXXXXX)
trap 'rm -rf "$work"' EXIT
skipped() {	# skipped WHAT: no lab image for it
	if [[ ${REFS_NEED_LAB_IMAGES:-0} == 1 ]]; then
		echo "write-itest: FAIL $*: missing"
		exit 1
	fi
	echo "write-itest: $* skipped"
}
args=()
names=()
for v in 3.4 3.7 3.14; do
	for c in 4096 65536; do
		n=v$v-c$c
		"$tools/mkfs.refs" -q -V "$v" -c "$c" --size $((2 << 30)) \
			"$work/$n.raw" || { echo "write-itest: mkfs $n failed"; exit 1; }
		cp --sparse=always "$work/$n.raw" "$work/$n.before"
		cp --sparse=always "$work/$n.raw" "$work/$n.chg"
		args+=("$work/$n.raw::rw=keep" "$work/$n.chg::rw")
		names+=("$n")
	done
done
# T022 freeze (and its copy disk), T018 fill to ENOSPC, T017 the
# lab's data-digest image (when the cache has it)
small=$((1152 << 20))
for n in frz fill; do
	"$tools/mkfs.refs" -q -V 3.14 -c 4096 --size $small "$work/$n.raw" ||
		{ echo "write-itest: mkfs $n failed"; exit 1; }
done
# T018: Total Reserved (F-WR-096) of the fill volume before the VM
resv() {
	"$tools/refs-info" --check --strict "$1" 2>/dev/null |
		sed -n 's/^ *Total Reserved: *\([0-9]*\) clusters.*/\1/p'
}
fill_resv=$(resv "$work/fill.raw")
truncate -s $small "$work/copy.raw"
args+=("$work/frz.raw::rw=frz" "$work/copy.raw::rw=copy" "$work/fill.raw::rw=fill")
rmw=${REFS_W20_DIR:-$HOME/Projects/linux-refs-images/cache/w20steps}/exp220_rmw.source.raw
if [[ -f $rmw ]]; then
	cp --sparse=always "$rmw" "$work/int.raw" && chmod u+w "$work/int.raw" || exit 1
	args+=("$work/int.raw::rw=int")
else
	skipped "no $rmw, integrity case"
fi
# F-USN-010: names deleted while a file is open, on the lab's journal
# step images (3.7: exp233, 3.14: exp234)
w20=${REFS_W20_DIR:-$HOME/Projects/linux-refs-images/cache/w20steps}
for u in 7:233 14:234; do
	if [[ -f $w20/exp${u#*:}_step01.raw ]]; then
		cp --sparse=always "$w20/exp${u#*:}_step01.raw" "$work/usn${u%%:*}.raw" &&
			chmod u+w "$work/usn${u%%:*}.raw" || exit 1
		args+=("$work/usn${u%%:*}.raw::rw=usn${u%%:*}")
	else
		skipped "no exp${u#*:}_step01.raw, journal case"
	fi
done
# 2.2: the 1.6 features on a writable mount (init.c p16_checks())
p16=()
for v in 3.4 3.7 3.14; do
	"$tools/mkfs.refs" -q -V "$v" -c 4096 --size $((2 << 30)) \
		"$work/p16-v$v.raw" || { echo "write-itest: mkfs p16-v$v failed"; exit 1; }
	args+=("$work/p16-v$v.raw::rw=p16")
	p16+=("p16-v$v")
done
# 1.1 and 1.2 (spec 057): a fixed VHD holds a raw disk
v1x=()
for v in 1.1 1.2; do
	src=$(ls "${REFS_V1X_DIR:-$HOME/Projects/linux-refs-images/cache}/refs-$v"/base_*.vhd 2>/dev/null | head -1)
	[[ -n $src ]] || { skipped "no ReFS $v image, its cases"; continue; }
	# the init mounts whole disks: only the volume, the last partition
	read -r first count < <(sfdisk -d "$src" 2>/dev/null |
		sed -n 's/.*start= *\([0-9]*\), size= *\([0-9]*\),.*/\1 \2/p' | tail -1)
	[[ -n ${count:-} ]] &&
		dd if="$src" of="$work/v$v.before" bs=1M conv=sparse status=none \
			iflag=skip_bytes,count_bytes skip=$((first * 512)) \
			count=$((count * 512)) &&
		truncate -s $((count * 512)) "$work/v$v.before" ||
		{ echo "write-itest: no volume in $src"; exit 1; }
	v1x+=("$v")
done
fail=0
"$repo/tests/kernel/run.sh" "$bz" "${args[@]}" | tee "$work/run.txt" || fail=1
log=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$work/run.txt" | head -1)
# T019: statfs of the kernel's read-write mount against refs-fuse's on
# the same (unchanged) volume, both without dirty data
mkdir -p "$work/fmnt"
k=0
for n in "${names[@]}"; do
	# from the listing (a kernel message can split the console line);
	# the console line as a fallback
	kern=$(grep -a -o -m1 "\"disk\":\"rwkeep$k\",\"statfs\":\[[0-9]*,[0-9]*,[0-9]*\]" \
		"$log.listing" 2>/dev/null | tr -c '0-9\n' ' ' | awk '{ print $2 * $4 }')
	[[ -n $kern ]] || kern=$(grep -a -o -m1 "rwkeep$k: statfs [0-9]* [0-9]* [0-9]*" "$log" |
		awk '{ print $3 * $5 }')
	k=$((k + 2))
	fuse=
	cp --sparse=always "$work/$n.before" "$work/$n.fuse"
	if "$tools/refs-fuse" -o rw,experimental_write "$work/$n.fuse" "$work/fmnt" \
		>/dev/null 2>&1; then
		fuse=$(python3 -I -c 'import os, sys; s = os.statvfs(sys.argv[1]); print(s.f_bsize * s.f_bfree)' \
			"$work/fmnt")
		fusermount3 -u "$work/fmnt"
	fi
	rm -f "$work/$n.fuse"
	if [[ -n $kern && $kern == "$fuse" ]]; then
		echo "write-itest: $n: statfs free bytes equal to refs-fuse ($kern)"
	else
		echo "write-itest: FAIL $n: statfs free bytes kernel ${kern:-none}, refs-fuse ${fuse:-none}"
		fail=1
	fi
done
# names in another case: the VM, then the volumes
cases=()
for v in 3.1 3.4 3.7 3.14; do
	# 3.1 is only made at some sizes, this is one
	"$tools/mkfs.refs" -q -V "$v" -c 4096 --size 2080374784 \
		"$work/case-v$v.raw" || { echo "write-itest: mkfs case-v$v failed"; exit 1; }
	cases+=("$work/case-v$v.raw::rw=case")
done
# small data on nearly full volumes, where a piece takes a whole cluster
for v in 3.4 3.7 3.14; do
	"$tools/mkfs.refs" -q -V "$v" -c 65536 --size 2G \
		"$work/small-v$v.raw" || { echo "write-itest: mkfs small-v$v failed"; exit 1; }
	cases+=("$work/small-v$v.raw::rw=small")
done
# long folder names; "up": folders made on 3.4, then the volume upgraded
rep() { printf "%${2}s" '' | tr ' ' "$1"; }	# rep CHAR COUNT
for v in 3.4 3.7 3.14; do
	"$tools/mkfs.refs" -q -V "$v" -c 4096 --size 2G "$work/long-v$v.raw" ||
		{ echo "write-itest: mkfs long-v$v failed"; exit 1; }
	cases+=("$work/long-v$v.raw::rw=long")
done
"$tools/mkfs.refs" -q -V 3.4 -c 4096 --size 2G "$work/long-34.raw" ||
	{ echo "write-itest: mkfs long-34 failed"; exit 1; }
# in the foreground: the volume is clean when the program ends, which is
# after fusermount3 has returned
"$tools/refs-fuse" -f -o rw "$work/long-34.raw" "$work/fmnt" &
fuse=$!
for ((i = 0; i < 100; i++)); do
	mountpoint -q "$work/fmnt" && break
	sleep 0.1
done
mountpoint -q "$work/fmnt" && mkdir "$work/fmnt/old" "$work/fmnt/$(rep o 200)"
made=$?
fusermount3 -u "$work/fmnt"
if ! wait "$fuse" || ((made)); then
	echo "write-itest: no folders to upgrade"
	exit 1
fi
for v in 3.7 3.14; do
	cp --sparse=always "$work/long-34.raw" "$work/long-up$v.raw" &&
		"$tools/refs-upgrade" -y -q --to "$v" "$work/long-up$v.raw" ||
		{ echo "write-itest: upgrade to $v failed"; exit 1; }
	cases+=("$work/long-up$v.raw::rw=long")
	# with the counts refs-upgrade wrote before 2.0.0-beta7: the first
	# commit has to correct them, or an rmdir finds too few and fails
	cp --sparse=always "$work/long-34.raw" "$work/long-old$v.raw" &&
		REFS_TEST_UPG_CLOCK=1 "$upgtest" -y -q --no-check --to "$v" \
			"$work/long-old$v.raw" ||
		{ echo "write-itest: upgrade to $v, old counts, failed"; exit 1; }
	"$tools/refs-info" --check --strict "$work/long-old$v.raw" 2>/dev/null |
		grep -q 'wrong count of metadata clusters' ||
		{ echo "write-itest: FAIL long-old$v: its counts are right"; exit 1; }
	cases+=("$work/long-old$v.raw::rw=long")
done
REFS_LOG_DIR=${REFS_LOG_DIR:-/mnt/vm/linux-refs-logs}/case REFS_NO_KUNIT=1 \
	REFS_APPEND="kunit.enable=0 ${REFS_APPEND:-}" \
	"$repo/tests/kernel/run.sh" "$bz" "${cases[@]}" || fail=1
for ((i = 0; i < 300; i++)); do
	printf 'n%03d%s\n' "$i" "$( ((i % 3 == 2)) && echo c || echo B)"
	case $((i % 3)) in
	0) printf 'x%03d\n' "$i" ;;
	1) printf 'N%03dC\n' "$i" ;;
	2) printf 'y%03d\n' "$i" ;;
	esac
done | LC_ALL=C sort >"$work/case.want"
for v in 3.1 3.4 3.7 3.14; do
	img=$work/case-v$v.raw
	"$tools/refs-ls" "$img" /d 2>/dev/null | LC_ALL=C sort >"$work/case.got"
	if "$tools/refs-info" --check --strict "$img" >"$work/strict" 2>&1 &&
		grep -q "Clean payload: *yes" "$work/strict" &&
		cmp -s "$work/case.want" "$work/case.got"; then
		echo "write-itest: case-v$v.raw: strict clean, the $(wc -l <"$work/case.want") names expected"
	else
		echo "write-itest: FAIL case-v$v.raw: strict checker, payload or names"
		grep -v '^ ' "$work/strict" | grep -i -m5 -E 'error|fail|S[0-9]'
		diff "$work/case.want" "$work/case.got" | head -6
		fail=1
	fi
done
# spec 057 T083: 1.1 and 1.2
strict_clean() {
	if "$tools/refs-info" --check --strict "$work/$1" >"$work/strict" 2>&1 &&
		grep -q "Clean payload: *yes" "$work/strict"; then
		echo "write-itest: $1: strict clean, clean payload"
	else
		echo "write-itest: FAIL $1: strict checker or payload"
		grep -v '^ ' "$work/strict" | grep -i -m5 -E 'error|fail|S[0-9]'
		fail=1
	fi
}
unchanged() {
	if cmp "$work/$1" "$work/$2"; then
		echo "write-itest: $1: unchanged"
	else
		echo "write-itest: FAIL $1: changed"
		fail=1
	fi
}
for v in 3.4 3.7 3.14; do
	strict_clean "small-v$v.raw"
	rm -f "$work/small-v$v.raw"
done
printf '%s\n' k255 k97 "$(rep l 97)" "$(rep l 255)" | LC_ALL=C sort >"$work/long.want"
for n in v3.4 v3.7 v3.14 up3.7 up3.14 old3.7 old3.14; do
	strict_clean "long-$n.raw"
	"$tools/refs-ls" "$work/long-$n.raw" / 2>/dev/null |
		grep -v 'System Volume Information' | LC_ALL=C sort >"$work/long.got"
	if cmp -s "$work/long.want" "$work/long.got"; then
		echo "write-itest: long-$n.raw: the long and the short names expected"
	else
		echo "write-itest: FAIL long-$n.raw: names"
		diff "$work/long.want" "$work/long.got" | cut -c1-120 | head -6
		fail=1
	fi
	rm -f "$work/long-$n.raw"
done
disks=()
for v in "${v1x[@]}"; do
	for k in keep v1x v1full v1err frz v1case; do
		cp --sparse=always "$work/v$v.before" "$work/v$v-$k.raw" || exit 1
		disks+=("$work/v$v-$k.raw::rw=$k")
		[[ $k == frz ]] || continue
		truncate -s "$(stat -c %s "$work/v$v.before")" "$work/v$v-copy.raw"
		disks+=("$work/v$v-copy.raw::rw=copy")
	done
	for k in cut:mark torn:torn bad:page; do
		cp --sparse=always "$work/v$v.before" "$work/v$v-v1${k%:*}.raw" &&
			"$repo/tests/crash/unclean1x.py" "${k#*:}" "$work/v$v-v1${k%:*}.raw" ||
			exit 1
		disks+=("$work/v$v-v1${k%:*}.raw::rw=v1${k%:*}")
	done
	cp --sparse=always "$work/v$v-v1bad.raw" "$work/v$v-v1bad.before" || exit 1
done
if ((${#disks[@]})); then
	REFS_LOG_DIR=${REFS_LOG_DIR:-/mnt/vm/linux-refs-logs}/v1x REFS_NO_KUNIT=1 \
		REFS_APPEND="kunit.enable=0 ${REFS_APPEND:-}" \
		"$repo/tests/kernel/run.sh" "$bz" "${disks[@]}" | tee "$work/run.txt" ||
		fail=1
	log=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$work/run.txt" | head -1)
fi
k=0
for v in "${v1x[@]}"; do
	unchanged "v$v-keep.raw" "v$v.before"
	unchanged "v$v-v1err.raw" "v$v.before"
	unchanged "v$v-v1bad.raw" "v$v-v1bad.before"
	# statfs: what the checker counts, less what Windows holds back (FR-023)
	held=2140
	[[ $v == 1.2 ]] && held=6640
	want=$("$tools/refs-info" --check --strict "$work/v$v.before" 2>/dev/null |
		awk -v h=$held '/Allocator rows:/ { print $(NF - 2) - h }')
	kern=$(grep -a -o -m1 "\"disk\":\"rwkeep$k\",\"statfs\":\[[0-9]*,[0-9]*,[0-9]*\]" \
		"$log.listing" 2>/dev/null | tr -c '0-9\n' ' ' | awk '{ print $4 }')
	k=$((k + 10))
	if [[ -n $kern && $kern == "$want" ]]; then
		echo "write-itest: v$v: statfs shows $kern clusters, without the $held held back"
	else
		echo "write-itest: FAIL v$v: statfs shows ${kern:-none} clusters, not ${want:-none}"
		fail=1
	fi
	for d in v1x v1full frz copy v1case v1cut v1torn; do
		strict_clean "v$v-$d.raw"
	done
	for d in v1x v1cut v1torn; do
		"$repo/tests/kernel/v1x-check.sh" "$tools" "$work/v$v-$d.raw" "$work" ||
			fail=1
	done
	"$tools/refs-ls" "$work/v$v-v1case.raw" /d 2>/dev/null | LC_ALL=C sort >"$work/case.got"
	cmp "$work/case.want" "$work/case.got" ||
		{ echo "write-itest: FAIL v$v-v1case.raw: names"; fail=1; }
	got=$("$tools/refs-ls" "$work/v$v-copy.raw" /f 2>/dev/null | sort | tr '\n' ' ')
	got+=$("$tools/refs-ls" "$work/v$v-frz.raw" /f 2>/dev/null | sort | tr '\n' ' ')
	if [[ $got == "a z a b z " ]]; then
		echo "write-itest: v$v: the copy of the freeze and the file after the thaw"
	else
		echo "write-itest: FAIL v$v: frozen copy and thawed volume: $got"
		fail=1
	fi
done
# the frozen copy: clean, with the files of before the freeze; the
# volumes after the VM: strict clean
for img in copy frz fill; do
	if "$tools/refs-info" --check --strict "$work/$img.raw" >"$work/strict" 2>&1 &&
		grep -q "Clean payload: *yes" "$work/strict"; then
		echo "write-itest: $img.raw: strict clean, clean payload"
	else
		echo "write-itest: FAIL $img.raw: strict checker or payload"
		grep -v '^ ' "$work/strict" | grep -i -m5 -E 'error|fail|S[0-9]'
		fail=1
	fi
done
# T018: the fill never took from Total Reserved: the same figure after
# the fill, its deletes and the new file (F-WR-096 writer rule)
after_resv=$(resv "$work/fill.raw")
if [[ -n $fill_resv && $fill_resv == "$after_resv" ]]; then
	echo "write-itest: fill.raw: Total Reserved untouched ($fill_resv clusters)"
else
	echo "write-itest: FAIL fill.raw: Total Reserved ${fill_resv:-none} before, ${after_resv:-none} after"
	fail=1
fi
rm -rf "$work/x"
if "$tools/refs-extract" "$work/copy.raw" / "$work/x" >/dev/null 2>&1 &&
	[[ -f $work/x/f/a && -f $work/x/f/z && ! -e $work/x/f/b ]] &&
	python3 -I - "$work/x" <<'PY'
import sys
def pat(off, n, seed):
    return bytes(((off + i) * seed + 3) & 0xff for i in range(n))
d = sys.argv[1]
sys.exit(not (open(d + "/f/a", "rb").read() == pat(0, 50000, 31) and
              open(d + "/f/z", "rb").read() == pat(0, 300000, 41)))
PY
then
	echo "write-itest: copy.raw: the files of before the freeze"
else
	echo "write-itest: FAIL copy.raw: tree or content"
	fail=1
fi
rm -rf "$work/x"
if "$tools/refs-extract" "$work/frz.raw" / "$work/x" >/dev/null 2>&1 &&
	[[ $(stat -c %s "$work/x/f/b" 2>/dev/null) == 7000 ]]; then
	echo "write-itest: frz.raw: the file written after the thaw"
else
	echo "write-itest: FAIL frz.raw: no f/b after the thaw"
	fail=1
fi
rm -rf "$work/x"
if [[ -f $work/int.raw ]]; then
	if cmp -s "$work/int.raw" "$rmw"; then
		echo "write-itest: int.raw: unchanged"
	else
		echo "write-itest: FAIL int.raw: changed"
		fail=1
	fi
fi
for n in "${p16[@]}"; do
	img=$work/$n.raw
	rm -rf "$work/x"
	if "$tools/refs-info" --check --strict "$img" >"$work/strict" 2>&1 &&
		grep -q "Clean payload: *yes" "$work/strict" &&
		"$tools/refs-extract" "$img" / "$work/x" >/dev/null 2>&1 &&
		[[ $(cat "$work/x/q/p16/f2" 2>/dev/null) == p16 &&
		   -f $work/x/q/p16/g && ! -s $work/x/q/p16/g &&
		   $(find "$work/x/q/p16" -mindepth 1 -printf '%P\n' | sort | tr '\n' ' ') == "f2 g " &&
		   ! -e $work/x/p16 ]]; then
		echo "write-itest: $n.raw: strict clean, /q/p16/f2 and /q/p16/g"
	else
		echo "write-itest: FAIL $n.raw: strict checker, payload or tree"
		grep -v '^ ' "$work/strict" | grep -i -m5 -E 'error|fail|S[0-9]'
		fail=1
	fi
	rm -rf "$work/x"
done
# the journal records (F-USN-010): hard link and delete records of the
# names the init used, in order; 3.14 ends with the nameless delete
usn_want7=("hard_link_change|close tm/kb1" "hard_link_change|close tm/kc1"
	"hard_link_change tm/ka1" "hard_link_change|close tm/kb1"
	"hard_link_change|close tm/ke1" "hard_link_change tm/ke1"
	"hard_link_change|close tm/kd1" "hard_link_change|close tm/kz1"
	"hard_link_change tm/ky1" "file_delete|hard_link_change|close tm/kz1"
	"file_delete|close tm/kp1" "hard_link_change tm/kb1"
	"hard_link_change|close tm/kc1")
usn_want14=("hard_link_change|close tm/jb1" "hard_link_change|close tm/ja1"
	"hard_link_change|close tm/jz1" "hard_link_change|close tm/jy1"
	"hard_link_change|close tm/jz1")
# per-handle reasons (F-WR-032, F-WR-060 part 2, F-USN-008), the same on
# both versions: each file's create through its open, then one handle
usn_cr() { printf '%s\n' "file_create tm/$1" "data_extend|file_create tm/$1" \
	"data_extend|file_create|close tm/$1"; }
usn_two() { printf '%s\n' "$2 tm/$1" "$2|close tm/$1"; }
usn_wwant() {
	usn_cr wc1
	usn_cr wt1
	printf '%s\n' "data_truncation tm/wt1" "data_extend|data_truncation tm/wt1" \
		"data_extend|data_truncation|close tm/wt1"
	usn_cr wa1; usn_two wa1 data_extend
	usn_cr wo1; usn_two wo1 data_overwrite
	usn_cr we1; usn_two we1 "data_overwrite|data_extend"
	usn_cr wf1; usn_two wf1 data_truncation
	usn_cr wp1; usn_two wp1 data_truncation
	usn_cr wm1; usn_two wm1 data_overwrite
	usn_cr wx1; usn_two wx1 data_extend
}
for v in 7 14; do
	img=$work/usn$v.raw
	[[ -f $img ]] || continue
	if "$tools/refs-info" --check --strict "$img" >"$work/strict" 2>&1 &&
		grep -q "Clean payload: *yes" "$work/strict"; then
		echo "write-itest: usn$v.raw: strict clean, clean payload"
	else
		echo "write-itest: FAIL usn$v.raw: strict checker or payload"
		grep -v '^ ' "$work/strict" | grep -i -m5 -E 'error|fail|S[0-9]'
		fail=1
	fi
	"$tools/refs-usn" "$img" 2>/dev/null >"$work/usn$v.txt"
	awk '$4 ~ /^tm\/[jk][a-z]1$/ && $3 ~ /hard_link|delete/ { print $3, $4 }' \
		"$work/usn$v.txt" >"$work/usn$v.got"
	declare -n want=usn_want$v
	printf '%s\n' "${want[@]}" >"$work/usn$v.want"
	if cmp -s "$work/usn$v.got" "$work/usn$v.want" &&
		{ [[ $v == 7 ]] ||
		  tail -1 "$work/usn$v.txt" | awk '{ exit !(NF == 3 && $3 == "file_delete|close") }'; }; then
		echo "write-itest: usn$v.raw: F-USN-010 records as stated ($(wc -l <"$work/usn$v.got"))"
	else
		echo "write-itest: FAIL usn$v.raw: journal records"
		diff "$work/usn$v.want" "$work/usn$v.got" | head -10
		tail -2 "$work/usn$v.txt"
		fail=1
	fi
	unset -n want
	awk '$4 ~ /^tm\/w[a-z]1$/ { print $3, $4 }' "$work/usn$v.txt" \
		>"$work/usnw$v.got"
	usn_wwant >"$work/usnw$v.want"
	if cmp -s "$work/usnw$v.got" "$work/usnw$v.want"; then
		echo "write-itest: usn$v.raw: per-handle records as stated ($(wc -l <"$work/usnw$v.got"))"
	else
		echo "write-itest: FAIL usn$v.raw: per-handle records"
		diff "$work/usnw$v.want" "$work/usnw$v.got" | head -20
		fail=1
	fi
done
for n in "${names[@]}"; do
	if cmp -s "$work/$n.raw" "$work/$n.before"; then
		echo "write-itest: $n: unchanged"
	else
		echo "write-itest: FAIL $n: changed without a change"
		fail=1
	fi
	for img in "$work/$n.raw" "$work/$n.chg"; do
		if "$tools/refs-info" --check --strict "$img" >"$work/strict" 2>&1; then
			echo "write-itest: $(basename "$img"): strict clean"
		else
			echo "write-itest: FAIL $(basename "$img"): strict checker"
			grep -v '^ ' "$work/strict" | grep -i -m5 -E 'error|fail|S[0-9]'
			fail=1
		fi
	done
	grep -q "Clean payload: *yes" "$work/strict" ||
		{ echo "write-itest: FAIL $n.chg: no clean payload"; fail=1; }
	rm -rf "$work/x"
	if "$tools/refs-extract" "$work/$n.chg" / "$work/x" >/dev/null 2>&1; then
		got=$(cd "$work/x" && find . -mindepth 1 -printf '%y %p %s\n' | sort |
			grep -v -e '^. ./\$' -e 'System Volume Information' | tr '\n' ';')
		want='d ./a 0;d ./c 0;f ./a/f4 10000;f ./c/big 200000;f ./c/mm 8192;f ./c/mx 1445888;f ./c/sparse 1048576;'
		got=$(echo "$got" | sed 's/d \(\S*\) [0-9]*;/d \1 0;/g')
		if [[ $got == "$want" ]] && python3 -I - "$work/x" <<'PY'
import hashlib, sys
def pat(off, n, seed):
    return bytes(((off + i) * seed + 3) & 0xff for i in range(n))
f4 = pat(0, 10000, 7)
big = bytearray(pat(0, 300 << 10, 11))
big[100000:105000] = pat(100000, 5000, 13)
big = bytes(big[:200000])
mm = bytearray(pat(0, 8192, 23))
mm[1000:4000] = pat(1000, 3000, 29)
sp = bytearray(1 << 20)
sp[512 << 10:(512 << 10) + 4096] = pat(512 << 10, 4096, 17)
mx = bytearray(11 * (128 << 10) + 4096)
for i in range(12):
    mx[i * (128 << 10):i * (128 << 10) + 4096] = pat(i * (128 << 10), 4096, 31)
d = sys.argv[1]
for name, want in (("a/f4", f4), ("c/big", big), ("c/sparse", bytes(sp)),
                   ("c/mm", bytes(mm)), ("c/mx", bytes(mx))):
    if open(d + "/" + name, "rb").read() != want:
        print("write-itest: content of", name, "differs")
        sys.exit(1)
PY
		then
			echo "write-itest: $n.chg: tree and content as expected"
		else
			echo "write-itest: FAIL $n.chg: tree $got, expected $want"
			fail=1
		fi
	else
		echo "write-itest: FAIL $n.chg: refs-extract"
		fail=1
	fi
done
exit $fail
