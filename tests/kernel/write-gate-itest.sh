#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# write-gate-itest.sh: the mount gates of the kernel writer in the test VM
# (spec 038 T003, FR-001, FR-002). One VM, one disk per refusal, each
# mounted read-only first, remounted read-write with experimental_write
# (reconfigure; an alias of rw since 2.2, spec 042), which must fail with
# the mount staying read-only, then mounted read-write with
# experimental_write (fill_super), which must fail too (init.c
# gate_checks()):
#   unclean   an unclean volume whose replay is still refused: the
#             cut c3437b-2019 (REPLAY_LAB_DIR/suff22/cut, a 3.4 volume
#             upgraded to 3.7, VBR flags 0x06; FR-021 replays no
#             upgrade to 3.7, G-16; since 2.3 it replays g16u314): at the
#             mount spec 041's read-write replay refuses ("volume not
#             shut down cleanly; log replay refused: REASON", REASON the
#             tools' own, refs-ls --replay), and at the remount "the
#             volume needs its redo log replayed: unmount it and mount it
#             with -o rw" (spec 042 FR-013, with 041 FR-005's reason)
#   version   the lab's ReFS 3.1 base image: "not supported yet"
#   rodev     a fresh mkfs.refs volume attached read-only (the block
#             layer refuses to open it for writing: EACCES, no line of
#             ours)
#   path31    3.1 upgraded to 3.7 by Server 2022 (q108u b31-srv2022, VBR
#             flags 0x0A): "a 3.1 or 3.2 volume upgraded to 3.7"
#   w11       3.4 upgraded to 3.14 by Windows 11 (q108u b34-w11,
#             checkpoint flags 0x602): "a Windows 11 upgrade to 3.14"
#   vbrflags  3.7 upgraded to 3.14 by Server 2025 after its first mount
#             (upgrade series up37-314.m1, VBR
#             flags 0xA6, the allow-list): "unknown VBR flags 0xa6"
#   cstate    3.3 upgraded to 3.7 (up33-37.m1, the allow-list): 0x201
#             is a state of 3.3's layout (F-WR-130), which an upgrade
#             leaves on a newer version (spec 048 FR-015): "writing a
#             volume upgraded from 3.3 (container state 0x201)", the
#             same line as refs-fuse's
# Afterwards: every image byte-identical to its source, and the kernel's
# log names the reason twice (the remount and the mount; rodev: the
# block layer refuses both, EACCES).
# Two volumes must pass instead. w11ckpt (Q-119 (b), owner decision
# 2026-12-14; init.c gate_pass(), rw=gatepass): a 3.14 volume Windows 11
# mounted read-write last (the Q-118 round trip's win11 step,
# REFS_GATE_Q119), its checkpoint in Windows 11's layout (self offset 0xE0,
# F-CKPT-052): the remount to read-write writes /q119k/g, a read-write
# mount reads it back; afterwards the image has changed, is shut down
# cleanly, refs-info --check --strict is clean, the newest checkpoint is
# still in Windows 11's layout and the tools read the file back. And
# (spec 041 FR-002, FR-005; init.c gate_checks(), rw=gatereplay):
#   replay    Windows' unclean 3.14 capture exp044_cut (cache/unclean),
#             whose replay the tools perform: the remount is refused as
#             for unclean, then the read-write mount (-o rw, without
#             unverified=replay) replays the log and mounts; the kernel
#             walks it and unmounts it cleanly. Afterwards the image has
#             changed, is shut down cleanly, refs-info --check --strict
#             is clean, and both the kernel's listing (listing-check.py)
#             and the tools' listing and data of the copy
#             (manifest-check.py, extract-check.py) equal Windows'
#             replayed manifest (cache/replayed), as replay-itest.sh rw. The images of the Q-108 paths are
# copies (REFS_GATE_Q108U, REFS_GATE_UPGRADE, REFS_GATE_Q119); the cases whose image is
# missing are skipped and named. The other allow-list refusals and the
# log position stay KUnit cases (refs_wgate, refs_wallow); a metadata
# checksum other than CRC-64 has no image (a changed VBR field makes the
# volume unreadable too), KUnit as well. nocsum, force_version and the
# missing opt-in are write-itest.sh cases (fill_super and remount).
#
# --nowrite (spec 038 T028, FR-021): BZIMAGE and REFS_MODULE are a build
# without CONFIG_REFS_FS_WRITE (build-kernel.sh VERSION nowrite): every
# disk must be refused with "read-write: built without write support
# (CONFIG_REFS_FS_WRITE)" instead of its own reason (rodev: the block
# layer, as above), and stay unchanged.
#
# Usage: tests/kernel/write-gate-itest.sh BZIMAGE [--nowrite]
# REFS_MODULE and REFS_APPEND pass through to run.sh; the refused unclean
# image is REFS_GATE_UNCLEAN (default: REPLAY_LAB_DIR's
# suff22/cut/c3437b-2019.after.raw,
# REPLAY_LAB_DIR default /mnt/vm/linux-refs), the replayed one
# REFS_GATE_REPLAY with Windows' manifest REFS_GATE_REPLAY_MANIFEST
# (default: the cache's exp044_cut). --nowrite refuses both the same
# way. Exit status: 0 passed, 1 not, 2 setup.
set -uo pipefail
# the boot runs every KUnit suite first: on a loaded machine that alone
# came near run.sh's default of 300 s (spec 039 trial)
export VM_TIMEOUT=${VM_TIMEOUT:-900}
bz=${1:?usage: write-gate-itest.sh BZIMAGE [--nowrite]}
nowrite=0
[[ ${2:-} == --nowrite ]] && nowrite=1
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
lab=${REPLAY_LAB_DIR:-/mnt/vm/linux-refs}
unclean=${REFS_GATE_UNCLEAN:-$lab/suff22/cut/c3437b-2019.after.raw}
replay=${REFS_GATE_REPLAY:-$C/unclean/exp044_cut.raw}
replay_man=${REFS_GATE_REPLAY_MANIFEST:-$C/replayed/exp044_cut.replayed.manifest.json}
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work wgate.XXXXXX)
trap 'rm -rf "$work"' EXIT
for t in refs-info refs-ls refs-extract refs-cat mkfs.refs; do
	[[ -x $tools/$t ]] || { echo "write-gate-itest: no $tools/$t"; exit 2; }
done
# the tools' verdict on the replay of $1, with the kernel's default (no
# unverified=replay): "ok" or the reason of the refusal
verdict() {
	local rc r
	"$tools/refs-ls" -R --json --replay "$1" >/dev/null 2>"$work/verdict"
	rc=$?
	r=$(grep -o 'log replay refused: .*' "$work/verdict" | head -1)
	if ((rc == 0)); then
		echo ok
	elif [[ -n $r ]]; then
		echo "${r#log replay refused: }"
	else
		echo "tools-fail: $(head -1 "$work/verdict")"
	fi
}
for c in "unclean|$unclean" "replay|$replay"; do
	IFS='|' read -r n src <<<"$c"
	[[ -f $src ]] || { echo "write-gate-itest: no $n image ($src)"; exit 2; }
	cp --sparse=always "$src" "$work/$n.raw" && chmod u+w "$work/$n.raw" || exit 2
	"$tools/refs-info" "$work/$n.raw" | grep -q 'Shut down cleanly: *no' ||
		{ echo "write-gate-itest: the $n image is clean"; exit 2; }
done
[[ -f $replay_man ]] || { echo "write-gate-itest: no manifest $replay_man"; exit 2; }
unclean_why=$(verdict "$work/unclean.raw")
case $unclean_why in
ok | tools-fail*)
	echo "write-gate-itest: the tools do not refuse the replay of $unclean: $unclean_why"
	exit 2
	;;
esac
replay_why=$(verdict "$work/replay.raw")
[[ $replay_why == ok ]] ||
	{ echo "write-gate-itest: the tools do not replay $replay: $replay_why"; exit 2; }
# a version the writer has no tables for: 3.5 (a capped upgrade); 3.1 is
# written since 2026-12-15 (spec 046)
cp --sparse=always "$C/capped/exp070_after.raw" "$work/version.raw" &&
	chmod u+w "$work/version.raw" || exit 2
"$tools/mkfs.refs" -q -V 3.14 -c 4096 --size $((1152 << 20)) "$work/rodev.raw" || exit 2
names=(unclean replay version rodev)
files=("$work/unclean.raw" "$work/replay.raw" "$work/version.raw" "$work/rodev.raw")
want=("read-write refused: volume not shut down cleanly; log replay refused: $unclean_why"
	"" "read-write refused: not supported yet: writing ReFS 3.5" "")
# the remount's own line where it differs from the mount's (spec 042 FR-013)
remount_why="the volume needs its redo log replayed: unmount it and mount it with -o rw (log replay needs a fresh read-write mount)"
wantre=("$remount_why" "$remount_why" "" "")
q108u=${REFS_GATE_Q108U:-/mnt/vm/linux-refs/w20run/q108u}
upg=${REFS_GATE_UPGRADE:-/mnt/vm/linux-refs/upgrade}
q119=${REFS_GATE_Q119:-/mnt/vm/linux-refs-w21/roundtrip-5/kernel/3.14-4k/step-run/win11/after.raw}
for c in \
	"path31|$q108u/b31-srv2022/after.raw|not supported yet: writing a 3.1 or 3.2 volume upgraded to 3.7 (boot sector flags 0xa)" \
	"w11|$q108u/b34-w11/after.raw|not supported yet: writing a Windows 11 upgrade to 3.14 (checkpoint flags 0x602)" \
	"vbrflags|$upg/up37-314.m1.raw|not supported yet: unknown VBR flags 0xa6" \
	"cstate|$upg/up33-37.m1.raw|not supported yet: writing a volume upgraded from 3.3 (container state 0x201)" \
	"w11ckpt|$q119|"; do
	IFS='|' read -r n src w <<<"$c"
	if [[ ! -f $src ]]; then
		echo "write-gate-itest: $n: skipped (no $src)"
		continue
	fi
	cp --sparse=always "$src" "$work/$n.raw" && chmod u+w "$work/$n.raw" || exit 2
	names+=("$n")
	files+=("$work/$n.raw")
	want+=("${w:+read-write refused: $w}")
	wantre+=("")
done
if ((nowrite)); then
	# every disk is refused, the replay one too (rodev: the block layer)
	for i in "${!want[@]}"; do
		[[ ${names[i]} != rodev ]] &&
			want[i]="read-write: built without write support (CONFIG_REFS_FS_WRITE)"
		wantre[i]=""
	done
fi
for f in "${files[@]}"; do
	cp --sparse=always "$f" "$f.before"
done
args=()
for i in "${!files[@]}"; do
	if [[ ${names[i]} == rodev ]]; then
		args+=("${files[i]}::rw=gatero")
	elif [[ ${names[i]} == replay ]] && ((!nowrite)); then
		args+=("${files[i]}::rw=gatereplay")
	elif [[ ${names[i]} == w11ckpt ]] && ((!nowrite)); then
		args+=("${files[i]}::rw=gatepass")
	else
		args+=("${files[i]}::rw=gate")
	fi
done
fail=0
"$repo/tests/kernel/run.sh" "$bz" "${args[@]}" >"$work/run.txt" 2>&1 || fail=1
grep -E '^run:' "$work/run.txt"
log=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$work/run.txt" | head -1)

letters=abcdefghijklmnopqrstuvwxyz

# the replayed copy $1 (disk $2, serial $3): the remount refused, the
# replay logged, the image changed, clean, strict clean, and the kernel's
# and the tools' views equal to Windows' replayed manifest (as
# replay-itest.sh rw); prints the result, status 1 on a failure
replay_check() {
	local f=$1 d=$2 s=$3 r="" bad=0
	if cmp -s "$f" "$f.before"; then
		r+="image UNCHANGED, "
		bad=1
	else
		r+="image changed, "
	fi
	if ! grep -a "refs: ${d}[0-9]*: " "$log" | grep -qF -- "$remount_why"; then
		r+="no remount refusal \"$remount_why\", "
		bad=1
	fi
	if ! grep -a "refs: ${d}[0-9]*: " "$log" | grep -qF -- "log replay: window"; then
		r+="no \"log replay: window\" line, "
		bad=1
	fi
	if ! "$tools/refs-info" "$f" 2>/dev/null | grep -q 'Shut down cleanly: *yes'; then
		r+="not shut down cleanly, "
		bad=1
	fi
	if ! "$tools/refs-info" --check --strict "$f" >"$work/strict" 2>&1; then
		r+="strict checker: $(grep -v '^ ' "$work/strict" | tail -1), "
		bad=1
	fi
	if python3 -I "$repo/tests/kernel/listing-check.py" --rw --disk "$s" "$replay_man" \
		"$log.listing" >"$work/kc" 2>&1; then
		r+="kernel listing: $(tail -1 "$work/kc"), "
	else
		r+="kernel listing differs: $(head -3 "$work/kc" | paste -sd ' ' -), "
		bad=1
	fi
	rm -rf "$work/ours"
	if "$tools/refs-ls" -R --json "$f" >"$work/ls.json" 2>/dev/null &&
		"$tools/refs-extract" "$f" / "$work/ours" >/dev/null 2>&1 &&
		python3 -I "$repo/tests/lab/manifest-check.py" "$replay_man" \
			"$work/ls.json" >"$work/mc" 2>&1 &&
		python3 -I "$repo/tests/lab/extract-check.py" "$replay_man" \
			"$work/ours" >>"$work/mc" 2>&1; then
		r+="the tools' listing and data equal Windows'"
	else
		r+="the tools' view differs: $(head -2 "$work/mc" 2>/dev/null | paste -sd ' ' -)"
		bad=1
	fi
	rm -rf "$work/ours"
	((bad)) && r="FAIL: $r"
	echo "$r"
	return $bad
}
# the written copy $1 of w11ckpt (serial $2): the init's checks passed, the
# image changed, clean, strict clean, the newest checkpoint still in Windows
# 11's layout, /q119k/g as written; prints the result, status 1 on a failure
pass_check() {
	local f=$1 s=$2 r="" bad=0 l c
	if grep -a "REFS-TEST: FAIL $s: " "$log" | grep -q .; then
		r+="init: $(grep -a "REFS-TEST: FAIL $s: " "$log" | head -2 | paste -sd ' ' -), "
		bad=1
	fi
	if cmp -s "$f" "$f.before"; then
		r+="image UNCHANGED, "
		bad=1
	else
		r+="image changed, "
	fi
	if ! "$tools/refs-info" "$f" 2>/dev/null | grep -q 'Shut down cleanly: *yes'; then
		r+="not shut down cleanly, "
		bad=1
	fi
	if ! "$tools/refs-info" --check --strict "$f" >"$work/strict" 2>&1; then
		r+="strict checker: $(grep -v '^ ' "$work/strict" | tail -1), "
		bad=1
	fi
	l=$("$tools/refs-info" "$f" | sed -n 's/^  Copy: *[01], LCN \([0-9]*\), clock.*/\1/p' | head -1)
	c=$("$tools/refs-info" "$f" | sed -n 's/^  Cluster size: *\([0-9]*\)$/\1/p' | head -1)
	if [[ -z $l || -z $c ||
	      $(od -A n -t x4 -j $((l * c + 0x58)) -N 4 "$f" | tr -d ' ') != 000000e0 ]]; then
		r+="newest checkpoint not in Windows 11's layout, "
		bad=1
	fi
	if [[ $("$tools/refs-cat" "$f" /q119k/g 2>/dev/null | sha256sum | cut -c1-64) != \
	      $(python3 -I -c 'import sys; sys.stdout.buffer.write(bytes((i * 5 + 3) & 0xFF for i in range(100000)))' |
		sha256sum | cut -c1-64) ]]; then
		r+="/q119k/g does not read back"
		bad=1
	else
		r+="/q119k/g reads back"
	fi
	((bad)) && r="FAIL: $r"
	echo "$r"
	return $bad
}
for i in "${!names[@]}"; do
	f=${files[i]}
	d=vd${letters:i:1}
	if [[ ${names[i]} == w11ckpt ]] && ((!nowrite)); then
		r=$(pass_check "$f" "rwgatepass$i") || fail=1
		info=$(grep -a "REFS-INFO: rwgatepass$i: " "$log" |
			sed "s/.*REFS-INFO: rwgatepass$i: //" | paste -sd ';' -)
		echo "write-gate-itest: w11ckpt: $info; $r"
		continue
	fi
	if [[ ${names[i]} == replay ]] && ((!nowrite)); then
		r=$(replay_check "$f" "$d" "rwgatereplay$i") || fail=1
		info=$(grep -a "REFS-INFO: rwgatereplay$i: " "$log" |
			sed "s/.*REFS-INFO: rwgatereplay$i: //" | paste -sd ';' -)
		echo "write-gate-itest: replay: $info; $r"
		continue
	fi
	if cmp -s "$f" "$f.before"; then
		r="unchanged"
	else
		r="CHANGED"
		fail=1
	fi
	line=$(grep -a -m1 "refs: ${d}[0-9]*: " "$log" | sed 's/^\[[ 0-9.]*\] //')
	info=$(grep -a "REFS-INFO: rwgate[a-z]*$i: " "$log" | sed "s/.*REFS-INFO: rwgate[a-z]*$i: //" |
		paste -sd ';' -)
	if [[ -n ${want[i]} ]]; then
		nl=$(grep -a "refs: ${d}[0-9]*: " "$log" | grep -cF -- "${want[i]}")
		need=2
		[[ -n ${wantre[i]} ]] && need=1
		if ((nl < need)); then
			r+=", $nl log lines with \"${want[i]}\" ($need wanted: remount, mount)"
			fail=1
		fi
	fi
	if [[ -n ${wantre[i]} ]]; then
		nl=$(grep -a "refs: ${d}[0-9]*: " "$log" | grep -cF -- "${wantre[i]}")
		if ((nl < 1)); then
			r+=", no log line with \"${wantre[i]}\" (the remount)"
			fail=1
		fi
	fi
	echo "write-gate-itest: ${names[i]}: $info; image $r; log: ${line:-none}"
done
exit $fail
