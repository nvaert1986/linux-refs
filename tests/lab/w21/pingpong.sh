#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# pingpong.sh: Linux and Windows change the same ReFS volume in turn, round
# after round. One model follows both sides; after every turn every file is
# compared with it, and Windows has to mount again what it changed itself.
# For the faults a checker of our own cannot see (it may share the writer's
# wrong idea), that need a filled volume, or that show when Windows writes on.
#
# One round:
#   Linux    a random step through refs-fuse on a copy of the volume; then
#            refs-info --check --strict, and every file and named stream as our
#            reader finds them against the model
#   Windows  (wincheck.sh, one session) mounts it read-only and hashes every
#            file against the model, mounts it for writing, event logs,
#            refsutil salvage -D and leak; its own random step; every file
#            again; then offline, a SECOND mount, every file and the event logs
#            once more (--again); compare.py judges the run
#   Linux    the strict checker and our reader on what Windows left
# With --fill, round 0 is a turn of Windows that fills the volume to PERCENT.
# After that the turns empty the volume (most large files go), fill it to
# PERCENT + 10, and change it, in a cycle of three, so both sides do each.
# Large files are often whole 64 MiB areas or one cluster more or less.
#
# Usage: pingpong.sh --image IMG --version V --out DIR --rounds N [--seed S]
#                    [--ops K] [--fill PERCENT] [--start linux|windows]
#                    [--big-max MIB] [--max-grow MIB] [--tools DIR]
#                    [--dry-windows] [--keep]
#        pingpong.sh --resume --out DIR [--rounds N] [--retry]
#        pingpong.sh --short --out DIR [--rounds N] [--size MIB]
#                    [--cluster 4096|65536] [any option of a run]
#   --image    a raw partition image (3.4, 3.7 or 3.14); it is only read
#   --ops      small random operations per turn (default 60); the large ones
#              come on top
#   --fill     default 70, 0: no round 0
#   --start    who begins each round (default linux)
#   --big-max  the largest file, default 1/16 of the volume, at most 512
#   --max-grow the most one turn after round 0 adds (default: no limit)
#   --dry-windows
#              refs-fuse runs Windows' steps: tries out this script, says
#              nothing about Windows
#   --keep     keep the volumes of every round (default: the last good one)
#   --resume   go on after the last good round (after a power off, a signal,
#              or with a higher --rounds); a round that was cut off starts again
#   --retry    with --resume: do a failed round again (its folder is kept as
#              roundN.failed-*)
#   --short    three new volumes of mkfs.refs, ReFS 3.4, 3.7 and 3.14, 4096 MiB
#              each, 10 rounds each, in DIR/3.4, DIR/3.7 and DIR/3.14; a failure
#              on one does not stop the others. The same command with --resume
#              goes on with it.
# The VM lock is wincheck.sh's: it waits for it and holds it for one session of
# Windows, so other VMs can run while Linux has its turn. DIR has to be on
# /mnt/vm (wincheck.sh); one volume needs up to five times its size there.
# WINCHECK=PROGRAM: instead of wincheck.sh. WINCHECK_TIMEOUT=SECONDS (3600).
#
# DIR: rounds.tsv (a line per round), state.json, good-N.raw (the volume after
# the last good round) and good-N.json (its manifest), steps/ (what both sides
# did), roundN/ (steps, ops.json, manifests, Windows' run; of a failed round also
# the volumes, before.raw the one before it, and reason.txt).
# Columns: linux and windows are part:done/operations, used_pct is after each
# turn, restarts how often the round was cut off.
# Exit status: 0 every round passed, 1 one failed or could not run, 2 usage,
# 128 + N stopped by signal N (--resume goes on).
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../../.." && pwd)
py=(python3 -I "$here/pingpong.py")

usage() {
	sed -n '/^# pingpong.sh:/,/^# 128 + N/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

short=0 resume=0 out='' size=4096 cluster=4096 rounds=''
tools=${REFS_TOOLS:-$repo/userspace/build}
args=()
(($#)) || { usage >&2; exit 2; }
while (($#)); do
	case $1 in
	-h | --help) usage; exit 0 ;;
	--short) short=1 ;;
	--size) size=${2:?}; shift ;;
	--cluster) cluster=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--tools) tools=${2:?}; shift ;;
	--rounds) rounds=${2:?}; shift ;;
	--resume) resume=1 ;;
	*) args+=("$1") ;;
	esac
	shift
done
[[ -n $out ]] || { echo "pingpong: --out is needed (see --help)" >&2; exit 2; }
if ((!short)); then
	((!resume)) || args+=(--resume)
	exec "${py[@]}" --out "$out" --tools "$tools" ${rounds:+--rounds "$rounds"} "${args[@]}"
fi

[[ $size =~ ^[0-9]+$ && $cluster =~ ^(4096|65536)$ ]] ||
	{ echo "pingpong: --size MIB, --cluster 4096 or 65536" >&2; exit 2; }
for a in "${args[@]}"; do
	[[ $a != --image && $a != --version ]] ||
		{ echo "pingpong: --short makes its own volumes" >&2; exit 2; }
done
mkdir -p "$out" || exit 2
bad=0
for v in 3.4 3.7 3.14; do
	d=$out/$v
	a=(--out "$d" --tools "$tools")
	if ((resume)) && [[ -f $d/config.json ]]; then
		a+=(--resume)
	else
		if [[ ! -f $out/$v.img ]] &&
			! "$tools/mkfs.refs" -q -V "$v" -c "$cluster" --size "${size}M" "$out/$v.img"; then
			echo "ReFS $v: no volume: FAILED"
			bad=1
			continue
		fi
		a+=(--image "$out/$v.img" --version "$v")
		rounds=${rounds:-10}
	fi
	echo "ReFS $v:"
	"${py[@]}" "${a[@]}" ${rounds:+--rounds "$rounds"} "${args[@]}"
	rc=$?
	((rc < 2)) || exit "$rc"
	((rc == 0)) || bad=1
done
for v in 3.4 3.7 3.14; do
	printf 'ReFS %s: %s rounds passed, %s failed (%s)\n' "$v" \
		"$(grep -c $'\tpass\t' "$out/$v/rounds.tsv" 2>/dev/null)" \
		"$(grep -c $'\tFAIL\t' "$out/$v/rounds.tsv" 2>/dev/null)" "$out/$v/rounds.tsv"
done
exit "$bad"
