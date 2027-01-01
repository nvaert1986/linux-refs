#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# pingpong-test.sh: tests/lab/w21/pingpong.sh without a Windows
# (--dry-windows, small new volumes of mkfs.refs): rounds that pass, more
# rounds with --resume, a round cut off by SIGKILL with the volume mounted and
# one just before it was recorded, and faults planted through PINGPONG_HOOK
# that have to be found: a byte changed and a file deleted behind the model's
# back, a byte changed in the image Windows left, a volume the strict checker
# refuses, a Windows run that fails or does not start.
# Run by "make test"; skipped (exit 0) without the tools, FUSE or the lab's
# content rules (tests/lab/verify, not in the public source). The volumes go
# to REFS_LAB_TMP (default TMPDIR), about 100 MB.
# Usage: pingpong-test.sh [BUILD]    (default userspace/build/test)
# Exit status: 0 all passed (or skipped), 1 a test failed.
set -u
cd "$(dirname "$0")/../.." || exit 1
B=$(realpath "${1:-userspace/build/test}")
P=$PWD/tests/lab/w21/pingpong.sh
if [[ ! -x $B/refs-fuse || ! -x $B/mkfs.refs || ! -c /dev/fuse ||
      ! -f tests/lab/verify/labcontent.py ]] || ! command -v fusermount3 >/dev/null; then
	echo "pingpong-test: skipped (tools, /dev/fuse, fusermount3 or the lab files missing)"
	exit 0
fi
tmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/pingpong-test.XXXXXX") || exit 1
fails=0
# shellcheck disable=SC2329 # called through the EXIT trap
cleanup() {
	local m
	for m in "$tmp"/*/mnt; do
		! mountpoint -q "$m" || fusermount3 -uz "$m"
	done
	rm -rf "$tmp"
}
trap cleanup EXIT
fail() {
	echo "pingpong-test: FAIL: $*"
	fails=$((fails + 1))
}
small=(--ops 15 --fill 0 --big-max 4 --max-grow 8)
"$B/mkfs.refs" -q -V 3.14 --size 2048M "$tmp/v.img" || exit 1

# play NAME WANT OPTION...: a run in $tmp/NAME has to end with status WANT
play() {
	local name=$1 want=$2 rc
	shift 2
	# the group: bash says "Killed" there and not in the test's output
	{
		"$P" --out "$tmp/$name" --tools "$B" "$@" >"$tmp/$name.log" 2>&1
		rc=$?
	} 2>/dev/null
	((rc == want)) || fail "$name: exit $rc, want $want: $(tail -2 "$tmp/$name.log")"
}
new() { # new NAME WANT ROUNDS SEED OPTION...
	local name=$1 want=$2 n=$3 seed=$4
	shift 4
	play "$name" "$want" --image "$tmp/v.img" --version 3.14 --rounds "$n" \
		--seed "$seed" "${small[@]}" "$@"
}
# row NAME ROUND COLUMN: a field of rounds.tsv
row() {
	awk -F'\t' -v r="$2" -v c="$3" 'NR > 1 && $1 == r { print $c }' "$tmp/$1/rounds.tsv"
}
# found NAME ROUND TEXT: that round failed, for that reason, and is all there
found() {
	local d=$tmp/$1/round$2
	[[ $(row "$1" "$2" 2) == FAIL ]] || fail "$1: round $2 is not marked FAIL"
	grep -q -- "$3" "$d/reason.txt" 2>/dev/null ||
		fail "$1: the reason is not '$3': $(cat "$d/reason.txt" 2>&1)"
	[[ -s $d/before.raw && -s $d/linux.raw && -s $d/linux.step ]] ||
		fail "$1: the volumes or the step of the failed round are missing"
}
hook() { # hook NAME: a hook program from stdin; $1 POINT, $2 ROUND, $3 PATH
	{ echo '#!/bin/bash'; cat; } >"$tmp/$1.hook"
	chmod +x "$tmp/$1.hook"
	export PINGPONG_HOOK=$tmp/$1.hook
}

# --- rounds that pass, then one more
new good 0 2 1 --dry-windows
play good 0 --resume --rounds 3
[[ $(grep -c $'\tpass\t' "$tmp/good/rounds.tsv") == 3 ]] || fail "good: not 3 rounds passed"
[[ -s $tmp/good/good-3.raw && ! -e $tmp/good/good-2.raw ]] || fail "good: not the last volume only"
new good 2 2 1 --dry-windows	# a run is there

# --- cut off: with the volume mounted, then after the last check
hook killed <<'E2'
if [[ $1 == "$(cat "$0.at")" && $2 == 2 ]]; then echo never >"$0.at"; kill -9 "$PPID"; fi
E2
for at in linux-mounted round-done; do
	echo "$at" >"$tmp/killed.hook.at"
	new "cut-$at" 137 2 2 --dry-windows
	play "cut-$at" 0 --resume
	[[ $(row "cut-$at" 2 2) == pass && $(row "cut-$at" 2 11) == 1 ]] ||
		fail "cut-$at: round 2 is not marked as started again"
done
cmp -s "$tmp/cut-linux-mounted/good-2.json" "$tmp/cut-round-done/good-2.json" ||
	fail "the files after a cut are not those of the same seed"

# --- planted faults
hook byte <<'E2'
[[ $1 == linux-mounted && $2 == 1 && ! -e $0.done ]] || exit 0
touch "$0.done"
f=$(find "$3/pp" -type f -size +1k -perm -u=w | sort | head -1)
[[ -n $f ]] && printf X | dd of="$f" bs=1 seek=700 conv=notrunc status=none
E2
new byte 1 2 3 --dry-windows
found byte 1 "after Linux: our reader against the model: 1 differences.*sha256"
play byte 1 --resume		# it stays stopped
play byte 0 --resume --retry
[[ $(row byte 1 2) == pass ]] || fail "byte: --retry did not replace the failed round"

hook gone <<'E2'
[[ $1 == windows-mounted && $2 == 2 ]] || exit 0
f=$(find "$3/pp" -type f -links 1 -perm -u=w | sort | head -1)
[[ -n $f ]] && rm -f "$f"
E2
new gone 1 3 4 --dry-windows
found gone 2 "Windows after its step: 1 differences: missing: pp/"
[[ -z $(row gone 3 2) ]] || fail "gone: it went on after the failure"

# a data byte in the image Windows left: only our reader can see it
hook flip <<'E2'
[[ $1 == windows-written ]] || exit 0
python3 -I - "$3" "$(dirname "$3")/../windows.step" <<'PY'
import os, sys
sys.path[:0] = ["tests/lab/w20", "tests/lab/verify"]
import labcontent, step
ops = step.read_step(sys.argv[2])["ops"]
last = [o for o in ops if o["op"] == "create" and o["size"] > 1 << 20][-1]
want = labcontent.content(str(last["seed"]), last["path"][1:], 4096, 32)
with open(sys.argv[1], "r+b") as f:
    pos, end = 0, os.fstat(f.fileno()).st_size
    while pos < end:
        try:
            pos = os.lseek(f.fileno(), pos, os.SEEK_DATA) & ~4095
        except OSError:
            break
        f.seek(pos)
        block = f.read(1 << 20)
        at = block.find(want)
        if at >= 0:
            f.seek(pos + at)
            f.write(b"X")
            sys.exit(0)
        pos += len(block)
sys.exit("the file is not in the image")
PY
E2
new flip 1 1 5 --dry-windows
found flip 1 "after Windows: our reader against the model: 1 differences.*sha256"

hook damage <<'E2'
[[ $1 == linux-written ]] || exit 0
read -r cluster lcn < <("$REFS_TEST_INFO" --json "$3" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
print(d["cluster_size"], next(r["lcn"] for r in d["roots"] if r["index"] == 8))')
printf XXXXXXXX | dd of="$3" bs=1 seek=$((cluster * lcn + 256)) conv=notrunc status=none
E2
REFS_TEST_INFO=$B/refs-info new damage 1 1 6 --dry-windows
found damage 1 "after Linux: strict check: "
unset PINGPONG_HOOK

# --- a Windows run that does not start, and one with an error event
WINCHECK=/bin/false new nowin 1 2 7
found nowin 1 "Windows: wincheck.sh exit 1"
cat >"$tmp/event.prog" <<'E2'
#!/bin/bash
while (($# > 1)); do [[ $1 == --out ]] && out=$2; [[ $1 == --again ]] && again=1; shift; done
[[ -n ${again:-} ]] && mkdir -p "$out" && cat >"$out/result.json" <<'J'
{"complete": true, "stages": {}, "errors": [{"step": "systemlog-again", "message": "ReFS event 133 level 2"}]}
J
exit 1
E2
chmod +x "$tmp/event.prog"
WINCHECK=$tmp/event.prog new event 1 2 8
found event 1 "Windows: wincheck.sh exit 1: systemlog-again: ReFS event 133"

# --- the short version: the three versions, Windows first
play short 0 --short --rounds 1 --size 2048 --start windows "${small[@]}" --dry-windows
[[ $(cat "$tmp"/short/3.*/rounds.tsv | grep -c $'\tpass\t') == 3 ]] ||
	fail "short: not every version passed: $(cat "$tmp/short.log")"

[[ -z ${PINGPONG_SHOW:-} ]] || cat "$tmp"/*.log
if ((fails)); then
	echo "pingpong-test: $fails FAILED"
	exit 1
fi
echo "pingpong-test: all passed"
