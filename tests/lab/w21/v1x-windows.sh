#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# v1x-windows.sh: the Windows runs of ReFS 1.x writing (spec 057 T087, T091 to
# T093), one command each. Everything lies below one folder, DIR; "prepare"
# makes it without a Windows, with a copy of the scripts and the tools, so
# that the source tree may change while Windows runs.
#
# Usage: v1x-windows.sh prepare DIR [--rset SET] [--unclean]
#        v1x-windows.sh cuts DIR [NAME...]
#        v1x-windows.sh roundtrip VERSION DIR [--linux fuse|kernel:BZIMAGE] [NAME...]
#        v1x-windows.sh second DIR [NAME...]
#        v1x-windows.sh starts DIR
#
#   prepare    DIR/tools (scripts and test build), DIR/cuts (v1x-cuts.py; with
#              --unclean v1x-unclean.py, T097: volumes that were not shut down
#              cleanly, two of them by Windows, and then written by us; only
#              "cuts" runs in such a DIR)
#   cuts       T087: each cut image on its own Windows: healthy, every file
#              as our reader finds it, files written, mounted again, and a
#              clean payload in both checkpoints at the end. Both versions.
#   roundtrip  T091 (1.2), T092 (1.1): w20/sequence.sh, TURNS turns of Linux
#              and Windows on each seed below; the last volume stays
#   second     T093: Windows Server 2025 on a copy of each 1.2 volume that
#              "roundtrip 1.2" left; never 1.1, and nothing goes back
#   starts     how often each command starts Windows
#   NAME       only these (cuts.tsv column 1; VERSION-SEED; for "second"
#              DRIVER/1.2-SEED)
#   --rehearse anywhere: no Windows, rehearse-wincheck.py in its place;
#              results go to DIR/rehearsal
#
# SEED (57000), OPS (30), TURNS (3): the steps of the round trips. A row that
# is ok is not run again; FORCE=1 runs it again. DIR/results.tsv: time,
# part, name, verdict, MiB of the volume that came back, folder, what failed.
# Runs one VM at a time (wincheck.sh waits for the lab's lock). Stops when the
# file system of DIR is used to DISK_FULL (88) percent; a volume that takes
# more than MAX_MIB (512) on the disk fails: the copies must be sparse.
# Exit status: 0 all ok, 1 a row failed, 2 usage or setup, 3 no room.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
tools=$repo/userspace/build/test
w20=$repo/tests/lab/w20
TURNS=${TURNS:-3}
export DISK_FULL=${DISK_FULL:-88} MAX_MIB=${MAX_MIB:-512}
export REFS_INFO=$tools/refs-info REFS_TOOLS=$tools
rset=/mnt/vm/linux-refs-w21/wfuzz-1x
# the seeds of the round trips, all of them Windows' own volumes: new; renamed
# and moved files; integrity streams; one folder with 600 names, then 300;
# 4096-byte sectors; an active change journal (its lists are compared too)
SEEDS=(fresh moved integ leaves 4kn journal)

die() { echo "v1x-windows: $*" >&2; exit 2; }
usage() { sed -n '/^# Usage:/,/^# Exit/p' "$0" | sed 's/^# \{0,1\}//'; }

rehearse=0 linux=fuse maker=v1x-cuts.py args=()
while (($#)); do
	case $1 in
	-h | --help) usage; exit 0 ;;
	--rehearse) rehearse=1 ;;
	--unclean) maker=v1x-unclean.py ;;
	--rset) rset=${2:?}; shift ;;
	--linux) linux=${2:?}; shift ;;
	-*) usage >&2; exit 2 ;;
	*) args+=("$1") ;;
	esac
	shift
done
set -- "${args[@]}"
cmd=${1:-}
version=
case $cmd in
prepare | cuts | second | starts) shift ;;
roundtrip)
	version=${2:-}
	[[ $version == 1.1 || $version == 1.2 ]] || { usage >&2; exit 2; }
	shift 2
	;;
*) usage >&2; exit 2 ;;
esac
dir=${1:-}
[[ -n $dir ]] || { usage >&2; exit 2; }
shift
case $linux in
fuse | kernel:*) driver=${linux%%:*} ;;
*) die "--linux fuse or kernel:BZIMAGE" ;;
esac
[[ $cmd == prepare ]] || [[ -s $dir/cuts/cuts.tsv ]] ||
	die "$dir is not prepared (v1x-windows.sh prepare $dir)"
[[ $cmd == prepare || -x $tools/refs-fuse ]] ||
	die "no test build in $tools (it is made by: v1x-windows.sh prepare)"
mkdir -p "$dir" || exit 2
dir=$(cd "$dir" && pwd)

res=$dir
export WINCHECK=${WINCHECK:-$w20/wincheck.sh}
if ((rehearse)); then
	res=$dir/rehearsal
	WINCHECK=$here/rehearse-wincheck.py
	export REHEARSAL_LOG=$res/starts.log
	mkdir -p "$res"
fi
results=$res/results.tsv

mib() { echo $(($(du -sB1 -- "$1" | cut -f1) >> 20)); }
room() {
	local used
	used=$(df --output=pcent "$dir" | tail -1 | tr -dc 0-9)
	((used < DISK_FULL)) ||
		{ echo "v1x-windows: $dir is on a file system that is $used % full: stopped" >&2; exit 3; }
}
wanted() { # wanted NAME [CHOSEN...]
	local n=$1 a
	shift
	(($#)) || return 0
	for a in "$@"; do [[ $a == "$n" ]] && return 0; done
	return 1
}
done_already() { # done_already PART NAME
	[[ -z ${FORCE:-} && -s $results ]] &&
		awk -F'\t' -v p="$1" -v n="$2" '$2 == p && $3 == n { v = $4 }
			END { exit v != "ok" }' "$results"
}
bad=0
row() { # row PART NAME VERDICT MIB DIR WHAT
	[[ -s $results ]] || printf 'time\tpart\tname\tverdict\tmib\tdir\twhat\n' >"$results"
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$@" | tee -a "$results"
	[[ $3 == ok ]] || bad=1
}

# one volume, one start: PART NAME IMAGE EXPECTED OUT [wincheck options]
one() {
	local part=$1 name=$2 image=$3 expected=$4 out=$5 what='' v=ok m=-
	shift 5
	room
	rm -rf -- "${out:?}"
	mkdir -p "$out"
	echo "== $part $name $(date +%T)"
	if ! "$WINCHECK" "$image" --expected "$expected" --out "$out" "$@" \
		</dev/null >"$out/wincheck.log" 2>&1; then
		what="Windows: $(tail -1 "$out/wincheck.log" | cut -c1-200)"
	elif ! python3 -I "$w20/compare.py" "$out" --before "$image" \
		--build "$tools" >"$out/compare.log" 2>&1; then
		what="compare.py $(tail -1 "$out/compare.log")"
	elif ! grep -q 'clean payload \[True, True\]' "$out/native.txt"; then
		what="no clean payload: $(tail -1 "$out/native.txt")"
	fi
	if [[ -f $out/after.raw ]]; then
		m=$(mib "$out/after.raw")
		((m <= MAX_MIB)) || what="${what:+$what; }after.raw takes $m MiB"
	fi
	[[ -z $what ]] || v=FAILED
	row "$part" "$name" "$v" "$m" "$out" "$what"
	[[ $v != ok ]] || rm -f -- "$out/after.raw"
}

case $cmd in
prepare)
	room
	# the tools of this source, not of an older one
	nice -n 19 make -s -C "$repo/userspace" -j"${JOBS:-4}" B=build/test \
		CFLAGS="-O2 -g -DREFS_TEST_HOOKS" tools || die "the build failed"
	rm -rf -- "${dir:?}/tools"
	mkdir -p "$dir/tools/userspace/build/test" "$dir/tools/fs/refs"
	cp -R "$repo/tests" "$repo/scripts" "$dir/tools/" || exit 2
	# run.sh builds the init of the test VM with these
	cp "$repo"/fs/refs/*.h "$dir/tools/fs/refs/" &&
		cp "$repo"/userspace/refs_sha256.[ch] "$dir/tools/userspace/" || exit 2
	for t in "$tools"/refs-*; do
		[[ -f $t && -x $t ]] && cp "$t" "$dir/tools/userspace/build/test/"
	done
	for v in 1.1 1.2; do
		for s in "${SEEDS[@]}"; do
			[[ -e $rset/$v-64k-$s/seed.raw ]] || die "no seed $rset/$v-64k-$s"
		done
	done
	[[ $maker != v1x-cuts.py ]] || echo "$rset" >"$dir/rset"
	python3 -I "$here/$maker" --rset "$rset" --out "$dir/cuts" \
		--tools "$tools" || exit 1
	for i in "$dir"/cuts/*.raw; do
		(($(mib "$i") <= MAX_MIB)) || die "$i takes $(mib "$i") MiB"
	done
	echo "prepared: $(wc -l <"$dir/cuts/cuts.tsv") cut images, $(mib "$dir") MiB in $dir"
	"$0" starts "$dir"
	;;
cuts)
	while IFS=$'\t' read -r name _ _ _ _ _ image expected <&3; do
		wanted "$name" "$@" || continue
		done_already cuts "$name" && continue
		one cuts "$name" "$image" "$expected" "$res/runs/cuts/$name"
	done 3<"$dir/cuts/cuts.tsv"
	;;
roundtrip)
	rset=$(cat "$dir/rset") || die "$dir was prepared with --unclean: only cuts"
	k=${SEED:-57000}
	for s in "${SEEDS[@]}"; do
		k=$((k + 100))
		name=$version-$s
		wanted "$name" "$@" || continue
		done_already "roundtrip-$driver" "$name" && continue
		room
		out=$res/roundtrip/$driver/$name
		rm -rf -- "${out:?}"
		mkdir -p "$out"
		u=()
		[[ $s == journal ]] && u=(--usn)
		echo "== roundtrip $name ($driver) $(date +%T)"
		"$w20/sequence.sh" "$rset/$version-64k-$s/seed.raw" --steps "$TURNS" \
			--seed $((k + ${version#1.} * 10)) --ops "${OPS:-30}" --linux "$linux" \
			--tools "$tools" --out "$out" "${u[@]}" </dev/null 2>&1 |
			tee "$out/log.txt"
		rc=${PIPESTATUS[0]}
		if ((rc == 0)); then
			row "roundtrip-$driver" "$name" ok "$(mib "$(cat "$out/last")")" "$out" ""
		else
			row "roundtrip-$driver" "$name" FAILED - "$out" \
				"$(tail -1 "$out/log.txt" | cut -c1-200)"
			((rc != 3)) || exit 3
		fi
	done
	;;
second)
	n=0
	for last in "$res"/roundtrip/*/1.2-*/last; do
		[[ -s $last ]] || continue
		name=${last%/last}
		name=${name#"$res"/roundtrip/}
		wanted "$name" "$@" || continue
		n=$((n + 1))
		done_already second "$name" && continue
		image=$(cat "$last")
		one second "$name" "$image" "$(dirname "$image")/linux-after.json" \
			"$res/runs/second/${name//\//-}" --vm srv2025
	done
	((n)) || die "nothing to read: run roundtrip 1.2 first"
	;;
starts)
	c=$(wc -l <"$dir/cuts/cuts.tsv")
	n=${#SEEDS[@]}
	me=$dir/tools/tests/lab/w21/v1x-windows.sh
	[[ -x $me ]] || me=$0
	printf '%s\t%s\n' "starts of Windows" command "$c" "$me cuts $dir"
	[[ -s $dir/rset ]] || exit 0
	printf '%s\t%s\n' \
		$((n * TURNS)) "$me roundtrip 1.2 $dir" \
		$((n * TURNS)) "$me roundtrip 1.1 $dir" \
		"$n" "$me second $dir	(once more after the kernel's)" \
		$((n * TURNS)) "$me roundtrip 1.2 $dir --linux kernel:BZIMAGE	(and $((n * TURNS)) of the test VM)" \
		$((n * TURNS)) "$me roundtrip 1.1 $dir --linux kernel:BZIMAGE	(and $((n * TURNS)) of the test VM)"
	;;
esac
exit $bad
