#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# cut-sample.sh: the Windows sample of a crash run's cut images (spec 038
# T026, spec 039 FR-001 4: about 10 % of the cuts mounted by Windows in
# the RE lab). For each RUN (an output folder of kernel-crash.sh or
# fuse-crash.sh: RUN/run.wlog, RUN/cuts/cut-N/) a seeded choice of PERCENT
# of its cuts (at least one) is replayed again onto SEED with the cut's
# own parameters (RUN/cuts/cut-N/replay.json: cut, seed, loss), giving the
# same image byte for byte (replay.py), as a plain raw image:
#   OUT/<run>/cut-N.raw        the volume as the power cut left it
#   OUT/<run>/cut-N.json       our reader's manifest of it, written as
#                              after.json is (a read-only refs-fuse mount,
#                              scan.py --streams xattr: named streams and
#                              the readonly attribute): what Windows
#                              should show
#   OUT/<run>/cut-N.ops.txt    per operation old or new state (opstate.py)
#   OUT/<run>/cut-N.strict.txt refs-info --check --strict
# and one line per cut in OUT/README.cuts.txt (run, cut, events, what the
# replay kept, strict, class: clean or prefix, the state summary).
# Only the cut images are mounted (read-only, refs-fuse), never the write
# log. REFS_TOOLS: refs-fuse (default userspace/build).
#
# Usage: cut-sample.sh --out DIR [--percent P] [--seed S] RUN:SEED...
# Exit status: 0 done, 1 a replay or check differed from the run, 2 usage.
set -uo pipefail
repo=$(cd "$(dirname "$0")/../../.." && pwd)
py=(python3 -I)
tools=${REFS_TOOLS:-$repo/userspace/build}
mnt=
fpid=
umount_cut() {
	[[ -n $mnt ]] && findmnt -n "$mnt" >/dev/null 2>&1 &&
		{ fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"; }
	[[ -n $fpid ]] && wait "$fpid" 2>/dev/null
	fpid=
}
trap 'umount_cut; [[ -n $mnt ]] && rmdir "$mnt" 2>/dev/null' EXIT
# manifest IMAGE OUT LOG: OUT from a read-only refs-fuse mount of IMAGE
# with the named streams as xattrs, as fuse-e2e.sh writes after.json
manifest() {
	local i ret=1
	"$tools/refs-fuse" -f -o ro,streams=xattr "$1" "$mnt" 2>>"$3" &
	fpid=$!
	for ((i = 0; i < 100; i++)); do
		findmnt -n "$mnt" >/dev/null 2>&1 && { ret=0; break; }
		kill -0 "$fpid" 2>/dev/null || break
		sleep 0.1
	done
	((ret == 0)) && { "${py[@]}" "$repo/tests/lab/w20/scan.py" --streams xattr \
		"$mnt" >"$2" 2>>"$3" || ret=1; }
	umount_cut
	return $ret
}
out='' pct=10 sseed=1
while (($#)); do
	case $1 in
	--out) out=${2:?}; shift ;;
	--percent) pct=${2:?}; shift ;;
	--seed) sseed=${2:?}; shift ;;
	-h | --help) sed -n '3,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	--*) echo "cut-sample: unknown argument $1" >&2; exit 2 ;;
	*) break ;;
	esac
	shift
done
[[ -n $out && $# -gt 0 ]] || { echo "cut-sample: see --help" >&2; exit 2; }
mkdir -p "$out" || exit 2
[[ -x $tools/refs-fuse ]] || { echo "cut-sample: $tools/refs-fuse missing" >&2; exit 2; }
mnt=$(mktemp -d "$out/.mnt.XXXXXX") || exit 2
fail=0
for rs in "$@"; do
	run=${rs%%:*} seed=${rs#*:}
	name=$(basename "$run")
	[[ -f $run/run.wlog && -d $run/cuts && -f $seed ]] ||
		{ echo "cut-sample: $name: no log, cuts or seed" >&2; fail=1; continue; }
	mkdir -p "$out/$name"
	cp --sparse=always "$seed" "$out/$name/.seed.img" && chmod u+w "$out/$name/.seed.img" ||
		exit 2
	cls=$run/classes.txt
	mapfile -t pick < <("${py[@]}" - "$run/cuts" "$pct" "$sseed" "$name" <<'PY'
import glob, os, random, sys, zlib
cuts = sorted(int(os.path.basename(d)[4:])
              for d in glob.glob(os.path.join(sys.argv[1], "cut-*"))
              if os.path.isfile(os.path.join(d, "replay.json")))
k = max(1, (len(cuts) * int(sys.argv[2]) + 99) // 100)
rng = random.Random(int(sys.argv[3]) * 1000003 + zlib.crc32(sys.argv[4].encode()))
for c in sorted(rng.sample(cuts, min(k, len(cuts)))):
    print(c)
PY
	)
	for n in "${pick[@]}"; do
		d=$run/cuts/cut-$n
		read -r cut cseed loss < <("${py[@]}" -c '
import json, sys
j = json.load(open(sys.argv[1]))
print(j["cut"], j["seed"], j["loss"])' "$d/replay.json")
		img=$out/$name/cut-$n.raw
		if ! "${py[@]}" "$repo/tests/crash/replay.py" cut "$out/$name/.seed.img" \
			"$run/run.wlog" --out "$img" --cut "$cut" --seed "$cseed" \
			--loss "$loss" >"$out/$name/cut-$n.replay.json" 2>/dev/null; then
			echo "cut-sample: $name cut $n: replay failed" >&2
			fail=1
			continue
		fi
		# the same image as the run checked: its replay record must match
		cmp -s <("${py[@]}" -c 'import json,sys; print(sorted(json.load(open(sys.argv[1])).items()))' "$d/replay.json") \
			<("${py[@]}" -c 'import json,sys; print(sorted(json.load(open(sys.argv[1])).items()))' "$out/$name/cut-$n.replay.json") ||
			{ echo "cut-sample: $name cut $n: replay differs from the run" >&2; fail=1; }
		if ! manifest "$img" "$out/$name/cut-$n.json" "$out/$name/cut-$n.fuse.log"; then
			echo "cut-sample: $name cut $n: no manifest (refs-fuse, see cut-$n.fuse.log)" >&2
			rm -f "$out/$name/cut-$n.json"
			fail=1
		fi
		cp "$d/ops.txt" "$out/$name/cut-$n.ops.txt" 2>/dev/null
		cp "$d/strict.txt" "$out/$name/cut-$n.strict.txt" 2>/dev/null
		c=$(awk -v c="cut-$n" '$1 == c { print $2 }' "$cls" 2>/dev/null)
		st=$(sed -n 's/^ *Result: *//p' "$d/strict.txt" 2>/dev/null | tail -1)
		printf '%s cut-%s: events %s, %s; strict %s; class %s; %s\n' \
			"$name" "$n" "$cut" \
			"$("${py[@]}" -c 'import json,sys; j=json.load(open(sys.argv[1])); print("durable %(durable_writes)d, pending %(pending_writes)d, dropped %(dropped)d, torn %(torn)d" % j)' "$d/replay.json")" \
			"${st:-?}" "${c:-clean}" \
			"$(grep '^summary' "$d/ops.txt" 2>/dev/null | tail -1)" >>"$out/README.cuts.txt"
	done
	rm -f "$out/$name/.seed.img"
done
exit $fail
