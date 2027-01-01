#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fsck-damage.sh: damaged volumes for fsck.refs, one kind of damage each, and
# their repair (spec 058 T090): the images the run on Windows (T091) starts from.
#
# Usage: fsck-damage.sh DIR [KIND...]
#        fsck-damage.sh --seeds      the volumes it starts from
#
#   DIR     a new or old folder with room for the images (about 4 GiB with
#           KEEP=1): DIR/results.tsv, and with KEEP=1 DIR/VERSION-CS-KIND.img,
#           the repaired volume, and .undo, its undo file
#   KIND    only these (rb-damage --list); kinds joined by "+" all go into one
#           volume, in this order, less those the version does not have. Three
#           sets hold every kind, for Windows three runs per version, and more
#           only where one fails: "fields", "pages" and "start". Not all in
#           one: a bad table hides who owns clusters, and then wrong counts of
#           free space are not repaired
#
# For each seed below, all of them made by Windows, and each kind: a copy is
# damaged (rb-damage), the check must find it and write nothing, the repair
# must leave nothing of it and only the files of before, and the undo must have
# every byte back. A kind the version does not have is "none". The repairs are
# those that are switched on (refs_fsck_can()); a new kind that still waits for
# its proof on Windows needs REFS_TEST_FSCK_ALL=1.
#
# Environment: CACHE (../linux-refs-images/cache), RSET_1X (the 1.x seeds of
# tests/lab/w21/roundtrip-set.sh), JOBS (4), KEEP (0).
# Exit status: 0 all ok or none, 1 one failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
bin=$repo/userspace/build
CACHE=${CACHE:-$repo/../linux-refs-images/cache}
RSET_1X=${RSET_1X:-/mnt/vm/linux-refs-w21/wfuzz-1x}
export KEEP=${KEEP:-0} bin CACHE here

# VERSION-CLUSTER SIZE, volume: with folders, files of more names, streams
seeds="1.1-64k $RSET_1X/1.1-64k-moved/seed.raw
1.2-64k $RSET_1X/1.2-64k-moved/seed.raw
3.1-4k upgrade31/exp050_before.raw
3.2-4k upgrade32/exp126_before.raw
3.3-4k upgrade32/exp129_before.raw
3.4-4k forensics/exp140_step03.raw
3.4-64k forensics/exp141_step03.raw
3.7-4k w20steps/exp188_step04.raw
3.14-4k forensics/exp144_step03.raw
3.14-64k forensics/exp145_step03.raw"

usage() { sed -n '/^# Usage:/,/^# Exit/p' "$0" | sed 's/^# \{0,1\}//'; }

same() { python3 -I "$here/same-image.py" "$1" "$2" >/dev/null; }

# NAME SEED KIND: one line of results.tsv
one() {
	local name=$1 seed=$2 kind=$3 id=$1-$3 img out rc what verdict=ok why=
	local base k

	# what the write core would not open or change any more comes last
	case $kind in
	fields) kind=size+links+rows+parent-row+leak+cont+count ;;
	pages) kind=integ+upcase+systwin+objtab+parent-page+supb+ckpt+vbr-copy ;;
	start) kind=inuse+vbr ;;
	esac
	img=$dir/$id.img
	rm -f "$img" "$img.bad" "$dir/$id.undo"
	cp --sparse=always "$seed" "$img" && chmod u+w "$img" || return 2
	what='' rc=1
	for k in ${kind//+/ }; do
		# the status of rb-damage, not of grep: xargs' bash has no pipefail
		out=$(set -o pipefail; "$bin/rb-damage" "$k" "$img" 2>&1 | grep -v 'refs: warning')
		case $? in
		0) what+="${what:+; }$out" rc=0 ;;
		1) [[ $kind == *+* ]] || what=$out ;;
		*) what=$out rc=2; break ;;
		esac
	done
	if ((rc)); then
		rm -f "$img"
		((rc == 1)) && verdict=none || verdict=FAILED
		printf '%s\t%s\t%s\t%s\n' "$name" "$kind" "$verdict" "$what"
		return
	fi
	base=$("$bin/fsck.refs" -n "$seed" 2>&1 | grep -E '^(No damage|Errors)')
	cp --sparse=always "$img" "$img.bad"
	out=$("$bin/fsck.refs" -n "$img" 2>&1)
	[[ $out != *"No damage found"* ]] || why+="; the check finds nothing"
	same "$img" "$img.bad" || why+="; the check wrote"
	out=$("$bin/fsck.refs" --repair -y \
	      --undo-file "$dir/$id.undo" "$img" 2>&1)
	rc=$?
	((rc == 1)) || why+="; the repair exits with $rc: $(grep -E '^(Not repaired|This volume|The repair)' <<<"$out" | head -1)"
	out=$("$bin/fsck.refs" -n "$img" 2>&1 | grep -E '^(No damage|Errors)')
	[[ $out == "$base" ]] || why+="; after the repair: $out (before: $base)"
	if [[ -e $dir/$id.undo ]]; then
		cp --sparse=always "$img" "$img.back"
		"$bin/fsck.refs" --undo "$dir/$id.undo" "$img.back" >/dev/null 2>&1
		same "$img.back" "$img.bad" || why+="; the undo is not exact"
	fi
	[[ -z $why ]] || verdict=FAILED
	rm -f "$img.bad" "$img.back"
	((KEEP)) || rm -f "$img" "$dir/$id.undo"
	printf '%s\t%s\t%s\t%s\n' "$name" "$3" "$verdict" "$what$why"
}
export -f one same

[[ ${1:-} == -h || ${1:-} == --help ]] && { usage; exit 0; }
[[ ${1:-} == --seeds ]] && { echo "$seeds"; exit 0; }
[[ $# -ge 1 ]] || { usage >&2; exit 2; }
dir=$1
shift
export dir
for t in rb-damage fsck.refs; do
	[[ -x $bin/$t ]] || { echo "fsck-damage: $bin/$t: make it first" >&2; exit 2; }
done
mkdir -p "$dir" || exit 2
kinds=("$@")
((${#kinds[@]})) || mapfile -t kinds < <("$bin/rb-damage" --list | cut -d' ' -f1
	printf '%s\n' fields pages start)
while read -r name seed; do
	[[ $seed == /* ]] || seed=$CACHE/$seed
	[[ -r $seed ]] || { echo "fsck-damage: $seed: not there" >&2; exit 2; }
	for kind in "${kinds[@]}"; do
		printf '%s %s %s\n' "$name" "$seed" "$kind"
	done
done <<<"$seeds" >"$dir/jobs"
# shellcheck disable=SC2016 # the inner shell expands it
xargs -P "${JOBS:-4}" -L 1 bash -c 'one "$@"' _ <"$dir/jobs" >"$dir/results.new"
sort -V "$dir/results.new" >"$dir/results.tsv"
rm -f "$dir/results.new" "$dir/jobs"
cut -f3 "$dir/results.tsv" | sort | uniq -c
! grep -P '\tFAILED\t' "$dir/results.tsv"
