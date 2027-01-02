#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# v1x-refusals.sh: every refusal of the ReFS 1.1 and 1.2 writer (spec 057
# T090, SC-002). Three kinds of steps, on both versions:
#   op    one operation on a volume Windows made: the errno and, where the
#         writer says something, its message; not one write to the volume
#   mount a volume that is not taken for writing: the same; next to the volumes
#         not shut down cleanly that are refused one that is written (FR-009)
#   case  damage and shapes no Windows volume here has: a named case of
#         refs-kunit, which makes them and checks that nothing changed
# At the end one run asks for all refused operations and then for one that is
# allowed: that one is done and the strict checker finds no error, so a refusal
# leaves nothing behind in the mount either. The volumes are compared byte for
# byte with what they were.
#
# The open questions of the spec: OQ-32 is refused (cases). OQ-09, OQ-33 to
# OQ-35 and OQ-37 have a safe choice and no refusal: nothing to ask for here.
# mkfs.refs makes 1.1 and 1.2 since 2.0.0-beta9 (spec 059): it is asked for a
# 1.x version there is not (--mkfs).
#
# Two renames over a name in another case were refusals until spec 060 (FR-007,
# F-WR-144): they have to be done now, with no error for the strict checker.
#
# Usage: v1x-refusals.sh --rset DIR --bin DIR --out DIR [--mkfs FILE]
# --rset: the 1.x set of roundtrip-set.sh (1.1-64k-fresh, ...), only read;
# --bin: the directory of refs-wstep and refs-kunit; --out: made, the volumes
# (about 5 MB) and the logs go there; --mkfs: a mkfs.refs that must refuse
# to make 1.3.
# Exit status: 0 all refused as they should, 1 one was not, 2 usage or setup.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
rset='' bin='' out='' mkfs=''

die() { echo "v1x-refusals: $*" >&2; exit 2; }

while (($#)); do
	case $1 in
	--rset) rset=${2:?}; shift ;;
	--bin) bin=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--mkfs) mkfs=${2:?}; shift ;;
	-h | --help) sed -n '3,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
	shift
done
[[ -d $rset && -n $out ]] || die "see --help"
[[ -x $bin/refs-wstep && -x $bin/refs-kunit ]] || die "no refs-wstep or refs-kunit in $bin"
mkdir -p "$out" || die "cannot make $out"

declare -A NR=([OK]=0 [EPERM]=1 [ENOENT]=2 [EEXIST]=17
	[ENOTDIR]=20 [EISDIR]=21 [EINVAL]=22 [EFBIG]=27 [ENOSPC]=28 [EROFS]=30
	[ENOTEMPTY]=39 [EOPNOTSUPP]=95)
fail=0 n=0
WYNN_UP=$'\xC7\xB7'	# U+01F7, of a case pair 1.x maps otherwise (F-V1X-042)
WYNN_LOW=$'\xC6\xBF'	# U+01BF: 2012 R2 may not open it, 1.2 takes no new one

bad() { echo "FAIL $*"; fail=1; }

wstep() {	# wstep IMAGE NAME [ARG...]: the ops are in $out/NAME.ops
	local img=$1 name=$2
	shift 2
	rm -rf "${out:?}/$name.d"
	env -u REFS_TEST_WRITE_OLD "$bin/refs-wstep" --image "$img" \
		--ops "$out/$name.ops" --out "$out/$name.d" "$@" \
		>"$out/$name.log" 2>&1
}

field() {	# field FILE KEY: a number
	sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p" "$1" | head -n 1
}

errno_of() {	# errno_of DIR: of its only operation
	sed -n 's/.*"errno":\([0-9]*\).*/\1/p' "$1/ops.json" | tail -n 1
}

# op FR IMAGE ERRNO OP [MESSAGE]
op() {
	local fr=$1 img=$2 want=$3 line=$4 msg=${5:-} got ev
	((n++))
	printf '%s\n' "$line" >"$out/op.ops"
	printf '%s\n' "$line" >>"$out/all-$ver-$(basename "$img" .raw).ops"
	wstep "$img" op --no-listing
	got=$(errno_of "$out/op.d") ev=$(field "$out/op.d/result.json" events)
	line=${line//$'\t'/ }
	if [[ $got != "${NR[$want]}" ]]; then
		bad "$ver $fr: $line: errno ${got:-none}, $want expected"
	elif [[ $ev != 0 ]]; then
		bad "$ver $fr: $line: ${ev:-?} writes and flushes"
	elif [[ -n $msg ]] && ! grep -qF -- "$msg" "$out/op.log"; then
		bad "$ver $fr: $line: no message \"$msg\""
	else
		echo "ok   $ver $fr: $line: $want"
	fi
}

# mount FR IMAGE ERRNO MESSAGE
mount_() {
	local fr=$1 img=$2 want=$3 msg=$4 res=$out/op.d/result.json
	((n++))
	printf 'mkdir\t/no\n' >"$out/op.ops"
	rm -f "$out/op.wlog"
	wstep "$img" op --no-listing --log "$out/op.wlog"
	if ! grep -q '"status":"start"' "$res" ||
	   [[ $(field "$res" errno) != "${NR[$want]}" ]]; then
		bad "$ver $fr: mount of $(basename "$img"): $(head -c 200 "$res")"
	elif [[ -s $out/op.wlog ]]; then
		bad "$ver $fr: mount of $(basename "$img"): something was written"
	elif ! grep -qF -- "$msg" "$out/op.log"; then
		bad "$ver $fr: mount of $(basename "$img"): no message \"$msg\""
	else
		echo "ok   $ver $fr: mount of $(basename "$img"): $want"
	fi
}

# written FR IMAGE: taken for writing: a folder and a file, strictly clean after
written() {
	local fr=$1 img=$2 last
	((n++))
	printf 'mkdir\t/after\ncreate\t/after/file\t100000\t1\n' >"$out/w.ops"
	wstep "$img" w
	last=$(tail -n 1 "$out/w.d/checks.jsonl")
	if [[ $(grep -c '"errno":0' "$out/w.d/ops.json") != 2 ||
	      $last != *'"errors":0,'* || $last != *'"read_errors":0,'* ]]; then
		bad "$ver $fr: $(basename "$img") written: $(head -c 200 "$out/w.d/result.json") $last"
	else
		echo "ok   $ver $fr: $(basename "$img"): written, no error after"
	fi
}

# replaced IMAGE SOURCE TARGET NAME: a rename over TARGET given in another case
# is done; the folder then lists the name as given and not the old one, NAME
replaced() {
	local img=$1 src=$2 dst=$3 old=$4 last
	((n++))
	printf 'rename\t%s\t%s\n' "$src" "$dst" >"$out/rep.ops"
	wstep "$img" rep
	last=$(tail -n 1 "$out/rep.d/checks.jsonl")
	if [[ $(errno_of "$out/rep.d") != 0 || $last != *'"errors":0,'* ||
	      $last != *'"read_errors":0,'* || $last != *"\"path\":\"${dst#/}\""* ||
	      $last == *"\"path\":\"${old#/}\""* || $last == *"\"path\":\"${src#/}\""* ]]; then
		bad "$ver spec 060 FR-007: rename $src $dst: $(head -c 300 <<<"$last")"
	else
		echo "ok   $ver spec 060 FR-007: rename $src $dst replaces $old"
	fi
}

# unclean SEED HOW: unclean-$ver.raw, as after a cut (unclean1x.py)
unclean() {
	cp --sparse=always "$1" "$out/unclean-$ver.raw" &&
		chmod u+w "$out/unclean-$ver.raw" &&
		python3 -I "$here/../../crash/unclean1x.py" "$2" \
			"$out/unclean-$ver.raw" || die "no unclean volume of $1"
}

# cases FR SUITE CASE...
cases() {
	local fr=$1 suite=$2 c
	shift 2
	for c; do
		((n++))
		REFS_TEST_SUITES=$suite REFS_TEST_CASES=$c "$bin/refs-kunit" \
			>"$out/case.log" 2>&1
		if grep -qE "^ *ok [0-9]+ $c\$" "$out/case.log" &&
		   ! grep -q '^ *not ok' "$out/case.log"; then
			echo "ok   both $fr: case $c"
		else
			bad "both $fr: case $c ($suite)"
			cp "$out/case.log" "$out/case-$c.log"
		fi
	done
}

# prepare IMAGE FROM: the operations on stdin, all of them done
prepare() {
	cat >"$out/prep.ops"
	wstep "$2" prep --no-listing --save-image "$1" ||
		die "the volume $1 was not made ($out/prep.log)"
	grep -q '"errno":[1-9]' "$out/prep.d/ops.json" &&
		die "an operation for $1 failed ($out/prep.d/ops.json)"
	cp --sparse=always "$1" "$1.was" || die "no copy of $1"
	rm -f "$out/all-$ver-$(basename "$1" .raw).ops"
}

T=$'\t'
for ver in 1.1 1.2; do
	seed=$rset/$ver-64k-fresh/seed.raw
	[[ -f $seed ]] || die "no $seed"
	f=$out/files-$ver.raw
	printf '%b' 'mkdir\t/r\nmkdir\t/r/dir\nmkdir\t/r/empty\nmkdir\t/r/full\n' \
		'create\t/r/full/x\t0\t1\ncreate\t/r/file\t100000\t1\n' \
		'create\t/r/other\t10\t1\ncreate\t/r/ro\t10\t1\nsetattr\t/r/ro\t1\n' \
		'create\t/r/holes\t400000\t1\nspflag\t/r/holes\t1\n' \
		'punch\t/r/holes\t65536\t65536\n' | prepare "$f" "$seed"

	# volumes that are not taken
	# a volume as a power cut leaves it: cut after the first commit
	printf 'mkdir\t/cut\n' >"$out/cut.ops"
	wstep "$f" cut --no-listing --every-commit || die "no volume to cut"
	ev=$(sed -n '/"kind":"commit"/p' "$out/cut.d/checks.jsonl" |
	     sed -n 's/.*"events":\([0-9]*\).*/\1/p')
	wstep "$f" cut --no-listing --save-cut "$ev:$out/unclean-$ver.raw" ||
		die "no cut volume"
	# without a change journal that is written, and clean afterwards; the
	# writer finds the last checkpoint whole (T097)
	python3 -I - "$here/../../crash" "$out/unclean-$ver.raw" <<'PY' ||
import sys
sys.path.insert(0, sys.argv[1])
import payload1x as p
sys.exit(p.newest(p.slots(sys.argv[2]))["payload"] != p.UNCLEAN)
PY
		die "the cut volume is a clean one"
	written FR-009 "$out/unclean-$ver.raw"
	# the same with an active journal, and with a last checkpoint that is
	# not whole: refused
	j=$rset/$ver-64k-journal/seed.raw
	[[ -f $j ]] || die "no $j"
	unclean "$j" mark
	mount_ FR-009 "$out/unclean-$ver.raw" EROFS \
		"not shut down cleanly with an active change journal"
	unclean "$f" page
	mount_ FR-009 "$out/unclean-$ver.raw" EROFS \
		"not shut down cleanly whose last checkpoint is not whole"
	rm -f "$out/unclean-$ver.raw"

	# FR-033, FR-034
	op FR-033 "$f" EPERM "link$T/r/file$T/r/second"
	if [[ $ver == 1.2 ]]; then
		op FR-034 "$f" EINVAL "create$T/r/a$WYNN_LOW${T}0${T}1"
		op FR-034 "$f" EINVAL "mkdir$T/r/a$WYNN_LOW"
		op FR-034 "$f" EINVAL "rename$T/r/file$T/r/a$WYNN_LOW"
		op FR-034 "$f" EINVAL "move$T/r/file$T/r/dir/a$WYNN_LOW${T}0"
	fi
	for x in 'end.' 'end ' 'a:b' 'a*b' 'NUL'; do
		op FR-034 "$f" EINVAL "create$T/r/$x${T}0${T}1"
		op FR-034 "$f" EINVAL "mkdir$T/r/$x"
		op FR-034 "$f" EINVAL "rename$T/r/file$T/r/$x"
	done
	op FR-034 "$f" EPERM "delete$T/r/ro"
	op FR-034 "$f" EPERM "rename$T/r/file$T/r/ro"
	op FR-034 "$f" EPERM "append$T/r/ro${T}5${T}1"
	op FR-034 "$f" EPERM "trunc$T/r/ro${T}0"
	op FR-034 "$f" EPERM "settime$T/r/ro${T}1000${T}2000"

	# names that are there: what rename(2) refuses, and another case
	op FR-029 "$f" EEXIST "create$T/r/FILE${T}0${T}1"
	op FR-029 "$f" EEXIST "mkdir$T/r/Dir"
	op FR-029 "$f" ENOTEMPTY "rmdir$T/r/full"
	op FR-029 "$f" ENOTEMPTY "rename$T/r/dir$T/r/full"
	op FR-029 "$f" ENOTDIR "rename$T/r/dir$T/r/file"
	op FR-029 "$f" EISDIR "rename$T/r/file$T/r/dir"
	op FR-029 "$f" EINVAL "rename$T/r/dir$T/r/dir/in"
	replaced "$f" /r/other /r/FILE /r/file
	replaced "$f" /r/dir /r/EMPTY /r/empty

	# FR-023, FR-039, FR-042 to FR-044
	op FR-023 "$f" ENOSPC "falloc$T/r/file${T}1000000000000${T}0"
	if [[ $ver == 1.1 ]]; then
		op FR-039 "$f" EOPNOTSUPP "spflag$T/r/holes${T}0"
		op FR-042 "$f" EOPNOTSUPP "xset$T/r/file${T}s${T}10${T}1"
	else
		op FR-042 "$f" EFBIG "xset$T/r/file${T}s${T}131073${T}1"
		op FR-034 "$f" EPERM "xset$T/r/ro${T}s${T}10${T}1"
	fi
	for x in /r/file /r/dir; do
		op FR-043 "$f" EINVAL "attrib$T$x${T}524288"
		op FR-043 "$f" EINVAL "attrib$T$x${T}1048576"
		op FR-044 "$f" EOPNOTSUPP "easet$T$x${T}LAB${T}10${T}1${T}0"
		op FR-044 "$f" EOPNOTSUPP "eadel$T$x${T}LAB"
		op FR-044 "$f" EOPNOTSUPP "rpset$T$x${T}24${T}1"
		op FR-044 "$f" EOPNOTSUPP "rpdel$T$x"
	done
	op FR-044 "$f" EOPNOTSUPP "symlink$T/r/link"
	op FR-044 "$f" EOPNOTSUPP "slink$T/r/link${T}file"
	op FR-044 "$f" EOPNOTSUPP "mknod$T/r/node"

	# FR-041: files with integrity; on and off, holes and the sparse flag
	i=$rset/$ver-64k-integ/seed.raw
	[[ -f $i ]] || die "no $i"
	op FR-041 "$i" EOPNOTSUPP "integ$T/int/a20k${T}0"
	op FR-041 "$i" EOPNOTSUPP "integ$T/int/a4k${T}1"
	op FR-041 "$i" EOPNOTSUPP "punch$T/int/a20k${T}0${T}65536"
	op FR-041 "$i" EOPNOTSUPP "spflag$T/int/a20k${T}1"
	[[ $ver == 1.2 ]] &&
		op FR-041 "$i" EOPNOTSUPP "xset$T/int/a20k${T}s${T}10${T}1"

	# every refusal in one mount, then something that is allowed
	((n++))
	all=all-$ver-$(basename "$f" .raw)
	refused=$(wc -l <"$out/$all.ops")
	printf 'mkdir\t/r/after%s\n' "$WYNN_UP" >>"$out/$all.ops"
	wstep "$f" "$all"
	got=$(grep -c '"errno":[1-9]' "$out/$all.d/ops.json")
	last=$(tail -n 1 "$out/$all.d/checks.jsonl")
	if [[ $got != "$refused" || $(errno_of "$out/$all.d") != 0 ||
	      $last != *'"errors":0,'* || $last != *'"read_errors":0,'* ]]; then
		bad "$ver all in one mount: $got of $refused refused; $last"
	else
		echo "ok   $ver all $refused refusals in one mount, then a new folder"
	fi
	((n++))
	if cmp -s "$f" "$f.was"; then
		echo "ok   $ver $(basename "$f"): byte for byte what it was"
	else
		bad "$ver $(basename "$f") has changed"
	fi
	rm -f "$f.was"
done

if [[ -n $mkfs ]]; then
	((n++))
	truncate -s 1G "$out/mkfs.raw"
	before=$(sha256sum <"$out/mkfs.raw")
	if "$mkfs" -V 1.3 "$out/mkfs.raw" >"$out/mkfs.log" 2>&1 ||
	   ! grep -qi 'version' "$out/mkfs.log" ||
	   [[ $before != "$(sha256sum <"$out/mkfs.raw")" ]]; then
		bad "FR-050: mkfs.refs -V 1.3 ($out/mkfs.log)"
	else
		echo "ok   FR-050: mkfs.refs refuses version 1.3"
	fi
	rm -f "$out/mkfs.raw"
fi

# damage and shapes for which there is no volume here
cases FR-009 refs_wgate wgate_v1x_unclean wgate_v1x_torn
cases "FR-002, FR-054, FR-056, FR-057" refs_wgate wgate_v1x_form wgate_v1x_roots
cases "FR-053, FR-055" refs_wgate wgate_v1x_entry
cases "FR-053, FR-055" refs_w1x_ext w1x_ext_refused w1x_ext_summary_refused
cases "FR-018, FR-052, OQ-32" refs_w1x_steps w1x_sparse_limits w1x_stream_refused
cases "FR-018, FR-052, OQ-32" refs_w1x_alloc settle_deep
cases FR-021 refs_w1x_alloc alloc_budget settle_run_budget
cases FR-021 refs_w1x_session w1x_refused
cases FR-022 refs_w1x_alloc alloc_new_range
cases FR-023 refs_w1x_steps w1x_data_full
cases FR-024 refs_w1x_ckpt w1x_ckpt_refusals
cases "FR-030 to FR-034" refs_w1x_steps w1x_create_refused w1x_ns_refused \
	w1x_over_refused w1x_ns_mixed_ids
cases FR-044 refs_w1x_steps w1x_ns_reparse w1x_setinfo_reparse
cases FR-051 refs_w1x_alloc alloc_used_free alloc_damage
cases FR-051 refs_w1x_own own_damage
cases FR-051 refs_w1x_steps w1x_over_free w1x_data_damage w1x_sums_damage
echo "# $n steps"
exit $fail
