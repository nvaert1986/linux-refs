#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fsck-windows.sh: does Windows accept what fsck.refs repaired (spec 058
# T091, FR-030)? Each volume goes to the Windows of its version.
#
# Usage: fsck-windows.sh prepare DIR     no Windows: the volumes and the tools
#        fsck-windows.sh run DIR [NAME...]
#        fsck-windows.sh list DIR        what still has to run
#
#   prepare  DIR/NAME.img (fsck-damage.sh: sets fields, pages and start of ten
#            Windows-made volumes, damaged and repaired), NAME.json (every file
#            as our reader finds it on the volume before the damage), one more
#            written by us with checkpoint flag 0x8 (flag8-write.sh), and DIR/tools, so that the source may change while Windows runs
#   run      per volume, one Windows start: its health, every file read and
#            compared with NAME.json, files written, refsutil (3.x), mounted
#            again; then compare.py and our own check on what came back: the
#            damage must not be back, and Windows must not have dropped a table
#   NAME     VERSION-SET, as 3.4-4k-pages; a row that is ok is not run again
#            (FORCE=1 runs it)
#
# UNTIL (HH:MM): starts no volume from that time on. DIR/results.tsv: time,
# name, verdict, folder, what failed. Runs one VM at a time under the lab's lock
# (wincheck.sh).
# Exit status: 0 all ok, 1 one failed, 2 usage or setup, 3 stopped by UNTIL.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
bin=$repo/userspace/build
CACHE=${CACHE:-$repo/../linux-refs-images/cache}
WINCHECK=${WINCHECK:-$here/w20/wincheck.sh}
SETS=(fields pages start)

die() { echo "fsck-windows: $*" >&2; exit 2; }
usage() { sed -n '/^# Usage:/,/^# Exit/p' "$0" | sed 's/^# \{0,1\}//'; }

# IMAGE OUT: every file of the volume, in the form of the Windows scan
listing() {
	local mnt rc
	case $("$bin/refs-info" "$1" 2>/dev/null | grep -m1 -o 'ReFS [0-9.]*\|[Vv]ersion: *[0-9.]*' | grep -o '[0-9.]*$') in
	1.*) python3 -I "$here/w20/listing.py" --tools "$bin" "$1" >"$2"; return ;;
	esac
	mnt=$(mktemp -d "$dir/mnt.XXXXXX") || return 1
	"$bin/refs-fuse" -o ro "$1" "$mnt" &&
		python3 -I "$here/w20/scan.py" "$mnt" >"$2"
	rc=$?
	fusermount3 -u "$mnt" && rmdir "$mnt"
	return $rc
}

names() { for i in "$dir"/*.img; do basename "$i" .img; done | sort -V; }
ok_before() {
	[[ -z ${FORCE:-} && -s $results ]] &&
		awk -F'\t' -v n="$1" '$2 == n { v = $3 } END { exit v != "ok" }' "$results"
}
row() { # NAME VERDICT DIR WHAT
	[[ -s $results ]] || printf 'time\tname\tverdict\tdir\twhat\n' >"$results"
	printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$@" | tee -a "$results"
}

one() { # NAME: one Windows start
	local n=$1 out=$dir/runs/$1 what='' left
	rm -rf -- "${out:?}"
	mkdir -p "$out"
	echo "== $n $(date +%T)"
	if ! "$WINCHECK" "$dir/$n.img" --expected "$dir/$n.json" --out "$out" \
		</dev/null >"$out/wincheck.log" 2>&1; then
		what="Windows: $(tail -1 "$out/wincheck.log" | cut -c1-200)"
	elif ! python3 -I "$here/w20/compare.py" "$out" --before "$dir/$n.img" \
		--build "$bin" >"$out/compare.log" 2>&1; then
		what="compare.py: $(tail -1 "$out/compare.log" | cut -c1-200)"
	fi
	if [[ -f $out/after.raw ]]; then
		"$bin/fsck.refs" -n "$out/after.raw" >"$out/fsck.txt" 2>&1
		"$bin/refs-info" "$out/after.raw" >"$out/info.txt" 2>&1
		left=$(grep -E '^(ERROR|Warning): ' "$out/fsck.txt" | grep -v ': Unusual, but not an error' | paste -sd';' | cut -c1-300)
		[[ -z $left ]] || what+="${what:+; }our check afterwards: $left"
	fi
	[[ -z $what ]] || { row "$n" FAILED "$out" "$what"; return 1; }
	row "$n" ok "$out" ''
	rm -f -- "$out/after.raw"
}

cmd=${1:-}
case $cmd in
-h | --help) usage; exit 0 ;;
prepare | run | list) ;;
*) usage >&2; exit 2 ;;
esac
dir=${2:-}
[[ -n $dir ]] || { usage >&2; exit 2; }
shift 2
mkdir -p "$dir" && dir=$(cd "$dir" && pwd) || exit 2
results=$dir/results.tsv

case $cmd in
prepare)
	KEEP=1 CACHE=$CACHE "$here/fsck-damage.sh" "$dir" "${SETS[@]}" || exit 1
	mv -- "$dir/results.tsv" "$dir/damage.tsv"
	rm -rf -- "${dir:?}/tools"
	mkdir -p "$dir/tools/userspace/build" || exit 2
	cp -R "$repo/tests" "$repo/scripts" "$dir/tools/" || exit 2
	for t in "$bin"/refs-* "$bin/fsck.refs"; do
		[[ -f $t && -x $t && $t != *kunit* ]] && cp -- "$t" "$dir/tools/userspace/build/"
	done
	while read -r name seed; do
		[[ $seed == /* ]] || seed=$CACHE/$seed
		listing "$seed" "$dir/seed.json" || die "$seed cannot be listed"
		for s in "${SETS[@]}"; do
			[[ ! -e $dir/$name-$s.img ]] || cp -- "$dir/seed.json" "$dir/$name-$s.json"
		done
	done < <("$here/fsck-damage.sh" --seeds)
	rm -f -- "$dir/seed.json"
	# spec 058 T094: repaired and written by us, with the flag Windows set
	KEEP=1 CACHE=$CACHE "$here/flag8-write.sh" "$dir/flag8" || exit 1
	mv -- "$dir/flag8/windows.img" "$dir/3.14-4k-flag8.img"
	listing "$dir/3.14-4k-flag8.img" "$dir/3.14-4k-flag8.json" || die "flag8 cannot be listed"
	rm -rf -- "${dir:?}/flag8"
	echo "prepared: $(names | wc -l) volumes in $dir"
	;;
list)
	for n in $(names); do ok_before "$n" || echo "$n"; done
	;;
run)
	bad=0
	for n in $(names); do
		(($#)) && [[ " $* " != *" $n "* ]] && continue
		ok_before "$n" && continue
		if [[ -n ${UNTIL:-} && ! $(date +%H:%M) < $UNTIL ]]; then
			echo "fsck-windows: $UNTIL reached, $n and later not run" >&2
			exit 3
		fi
		one "$n" || bad=1
	done
	exit $bad
	;;
esac
