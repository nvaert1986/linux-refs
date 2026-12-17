#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# itest-replay.sh: the log replay (spec 041 T024, T035, T038, SC-003) on
# the replay oracles: unclean lab images whose replay Windows did, each
# compared with what Windows left.
#
#   cache/unclean exp044 to exp046 (live and cut) against the manifests
#     of Windows' replay (cache/replayed, EXP-146 to EXP-151);
#   q22dm dm34/dm37/dm314 base, mid and tail (F-LOG-018: unchanged, a
#     damaged middle entry, a damaged last entry) against the manifests
#     of Windows' mount;
#   trep EXP-235, EXP-242, EXP-249 (F-WR-062), suff22/up2 ew34 (an empty
#     window) and suff22/g16 g16n34,
#     g16n37, g16n314, g16u314 (F-LOG-019 third pass) against Windows'
#     replayed images, read with the same reader;
#   the same g16n34, g16n37, g16n314 cuts against Windows' state at the
#     discard checkpoint (gNN.disc.raw, F-LOG-019 fourth pass), before the
#     changes of the mount that followed.
#
# R1 (the default): refs-ls --replay, then the listing (manifest-check.py
# or listing-compare.py) and every file's data (refs-extract --replay,
# extract-check.py or a comparison with the files of Windows' image). The
# image must stay byte for byte as it was (SHA-256).
# --rw: the read-write replay through refs-fuse -o rw on a copy (in
# REPLAY_TMP, default build/replay-tmp, deleted after each image), then
# the same comparisons on the copy and a clean unmount.
# Both modes: refs-info --check --strict on the replayed state (R1: of the
# replay, --rw: of the written copy) must find no error, for every case
# that is not refused (a named stream whose stream set the replay left
# unreadable gives equal listings and data, but strict errors).
# A refused replay is reported with its reason and is no failure; a
# replay that runs and differs from Windows is. --rw refusals that
# replay-cases.sh documents (refuse_rw: the case and its rule) are counted
# apart as documented.
#
#   F-LOG-019 seventh pass (W-9): the 3.1, 3.2 and 3.3 cuts EXP-813 to
#     EXP-827 against Windows' replayed images.
#
# Record sizes: Windows sets a file record's sizes (F-REC-017, F-REC-018)
# from its data stream when the file is opened, not at replay or mount
# (F-LOG-019 "EXP-824", V), and its replayed images were taken after a
# scan that opened every file. The listings compare the sizes the reader
# reports, which are the data stream's when both record sizes are 0
# (refs_ns.c stream_sizes()), so a record that still says 0 there is
# equal to Windows' (EXP-824's big\L105.bin).
#
# Not checkable (replay-cases.sh nocheck, with the fact that says so):
# the listing may differ only by an allocated size that Windows trimmed
# after its replay (listing-compare.py --trimmed-alloc); the data must
# still be equal and refs-info --strict must find no error (as on every
# case). Counted apart from the reproduced ones.
#
# REPLAY_ONLY (a bash regular expression) limits the run to the cases
# whose name matches.
#
# Usage: tests/lab/itest-replay.sh [--rw] [TOOLS_DIR]
# Exit status: 0 no failure, 1 a failure, 77 no oracle found.
set -uo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
rw=0
if [[ ${1:-} == --rw ]]; then
	rw=1
	shift
fi
B=${1:-$repo/userspace/build}
# shellcheck source=tests/lab/common.sh
. "$repo/tests/lab/common.sh"
cache=${LAB_CACHE_DIR:?}
lab=${REPLAY_LAB_DIR:-/mnt/vm/linux-refs}
tmp=${REPLAY_TMP:-$repo/build/replay-tmp}
mkdir -p "$tmp"
work=$(mktemp -d "$tmp/run.XXXXXX")
trap 'fusermount3 -uz "$work/mnt" 2>/dev/null; rm -rf "$work"' EXIT
mkdir -p "$work/mnt"
mode=R1
((rw)) && mode=rw

n=0 ok=0 nc=0 refused=0 documented=0 fails=0 strict=0
declare -A why

# the oracles: cases=("name|image|kind|oracle" ...)
# shellcheck source=tests/lab/replay-cases.sh
. "$repo/tests/lab/replay-cases.sh"

# the files of an image (or, with --replay, of its replay) into $2
extract() {
	rm -rf "$2"
	"$B/refs-extract" "${@:3}" "$1" / "$2" >/dev/null 2>&1
}

# the read-write replay of $1 through refs-fuse; the copy in $work/rw.raw
rw_replay() {
	local _
	cp --sparse=always "$1" "$work/rw.raw" && chmod u+w "$work/rw.raw" ||
		return 2
	"$B/refs-fuse" -o rw,unverified=replay "$work/rw.raw" "$work/mnt" \
		2>"$work/err" || return 1
	fusermount3 -u "$work/mnt" 2>/dev/null || fusermount3 -uz "$work/mnt"
	# the daemon ends after its clean unmount
	for _ in $(seq 1 120); do
		pgrep -f "[r]efs-fuse -o rw,unverified=replay $work/rw.raw" \
			>/dev/null || return 0
		sleep 0.5
	done
	return 3
}

# refs-info --check --strict finds no error: of the copy (--rw) or of
# the replay (R1)
strict_ok() {
	if ((rw)); then
		"$B/refs-info" --check --strict "$work/rw.raw" \
			>"$work/strict" 2>&1
	else
		"$B/refs-info" --check --strict --replay --unverified replay \
			"$1" >"$work/strict" 2>&1
	fi
}

# the strict result of the last strict_ok(), for the report
strict_text() {
	grep -o '[0-9]* errors, [0-9]* warnings' "$work/strict" | tail -1
}

check() {
	local name=$1 img=$2 kind=$3 oracle=$4 rc r before after
	local fact=${nocheck[$name]:-} lc=() lr=0 cr
	before=$(sha256sum "$img" | cut -d' ' -f1)
	if ((rw)); then
		rw_replay "$img"
		rc=$?
		if ((rc == 0)); then
			"$B/refs-ls" -R --json "$work/rw.raw" >"$work/ls.json" \
				2>>"$work/err" || rc=4
			grep -q 'Shut down cleanly: *yes' \
				<("$B/refs-info" "$work/rw.raw" 2>/dev/null) || rc=5
		fi
	else
		"$B/refs-ls" -R --json --replay --unverified replay "$img" \
			>"$work/ls.json" 2>"$work/err"
		rc=$?
	fi
	after=$(sha256sum "$img" | cut -d' ' -f1)
	if [[ $before != "$after" ]]; then
		echo "itest-replay: FAIL $name: the image changed"
		fails=$((fails + 1))
		return
	fi
	# --rw: the writer may refuse the version before any replay (3.1 and
	# 3.2, spec 046 W-1 to W-4): a refusal too
	if ((rc == 1)) || { ((rw)) && grep -qE '(log replay|read-write) refused' "$work/err"; }; then
		r=$(grep -oE '(log replay|read-write) refused: .*' "$work/err" | head -1)
		if [[ -z $r ]]; then
			echo "itest-replay: FAIL $name: exit 1 without a refusal"
			sed 's/^/    /' "$work/err" | head -4
			fails=$((fails + 1))
		else
			r=${r%%; use -o ro to read}
			if ((rw)) && [[ ${refuse_rw[$name]:-} == cont0 &&
			      $r == *"format-time metadata container"* ]]; then
				echo "itest-replay: $name: documented refusal (replay-cases.sh refuse_rw): $r"
				documented=$((documented + 1))
			else
				echo "itest-replay: $name: $r"
			fi
			refused=$((refused + 1))
			r=${r#log replay refused: }
			why[$r]=$((${why[$r]:-0} + 1))
		fi
		return
	fi
	if ((rc != 0)); then
		echo "itest-replay: FAIL $name: $mode exit $rc"
		sed 's/^/    /' "$work/err" | head -6
		fails=$((fails + 1))
		return
	fi
	if ! strict_ok "$img"; then
		echo "itest-replay: FAIL $name: $mode refs-info --check --strict: $(strict_text)"
		grep -E '^ *(error|Result)' "$work/strict" | sed 's/^/    /' | head -6
		fails=$((fails + 1))
		rm -f "$work/rw.raw"
		return
	fi
	strict=$((strict + 1))
	if ((rw)); then
		extract "$work/rw.raw" "$work/ours"
	else
		extract "$img" "$work/ours" --replay --unverified replay
	fi
	if [[ $kind == manifest ]]; then
		python3 -I "$repo/tests/lab/manifest-check.py" "$oracle" \
			"$work/ls.json" >"$work/mc" &&
			python3 -I "$repo/tests/lab/extract-check.py" "$oracle" \
				"$work/ours" >>"$work/mc"
	else
		[[ -n $fact ]] && lc=(--trimmed-alloc "$fact")
		"$B/refs-ls" -R --json "$oracle" >"$work/theirs.json" 2>/dev/null &&
			{
				python3 -I "$repo/tests/lab/listing-compare.py" \
					"${lc[@]}" "$work/ls.json" \
					"$work/theirs.json" >"$work/mc"
				lr=$?
				((lr == 0 || (lr == 3 && ${#lc[@]})))
			} &&
			extract "$oracle" "$work/theirs" &&
			diff -rq "$work/ours" "$work/theirs" >>"$work/mc"
	fi
	cr=$?
	if ((cr == 0 && lr == 3)); then
		echo "itest-replay: $name: not checkable ($fact): $(grep -c '^not checkable' "$work/mc") allocated size(s); data equal, refs-info --strict: $(strict_text)"
		nc=$((nc + 1))
	elif ((cr == 0)); then
		echo "itest-replay: $name: reproduced ($(grep -o 'window.*' "$work/err" | head -1); strict: $(strict_text))"
		ok=$((ok + 1))
	else
		echo "itest-replay: FAIL $name: the replayed volume differs from Windows'"
		sed 's/^/    /' "$work/mc" | head -6
		fails=$((fails + 1))
	fi
	rm -rf "$work/ours" "$work/theirs" "$work/rw.raw"
}

for c in "${cases[@]}"; do
	IFS='|' read -r name img kind oracle <<<"$c"
	[[ -f $img && -f $oracle ]] || continue
	[[ -z ${REPLAY_ONLY:-} || $name =~ $REPLAY_ONLY ]] || continue
	n=$((n + 1))
	check "$name" "$img" "$kind" "$oracle"
done
if ((n == 0)); then
	echo "itest-replay: no replay oracles in $cache or $lab"
	exit 77
fi
echo "itest-replay: $mode reproduced $ok of $n replayed oracle images; $nc not checkable; $refused refused ($documented documented); $fails failures; refs-info --check --strict clean on $strict"
for r in "${!why[@]}"; do
	echo "itest-replay:   refused ${why[$r]}x: $r"
done
((fails == 0))
