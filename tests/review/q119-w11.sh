#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Q-119 (2.0.0-beta4), on the lab images, through the build in $1:
#  - the writer on Windows 11's checkpoint layout (F-CKPT-052 "Windows
#    11's layout", F-WR-125 "Q-119 (b)", owner decision 2026-12-14): the
#    Windows 11 after-images of round-trip set 5 (Server 2025 volumes
#    Windows 11 mounted read-write last; REFS_Q119_GATE, colon-separated,
#    or the lab's four) are written by refs-fuse -o rw on a copy: folders,
#    files, a rename, a delete; the unmount shuts them down cleanly, the
#    newest checkpoint is still in Windows 11's layout (self offset 0xE0),
#    the log is left as it was (the 0x38 form; refs-info --strict: 0
#    errors, the S15 warning about it), and every new file reads back;
#  - the replay (redolog.md "Replay of a 0x38 log on 3.14", Q-119 (a)):
#    EXP-836, a cut of a volume Windows 11 formatted and wrote, with its
#    log in the 0x38 form, is replayed in memory (it needs unverified=replay
#    for G-28's in-place 0x03, a D row); the listing and every file equal
#    Windows 11's own replay of the same cut, except what Windows 11 made
#    after its replay ($RECYCLE.BIN) and the allocation of the one file it
#    trimmed after the replay (H). Without unverified=replay the refusal
#    names that rule, not an upgrade.
# Exit: 0 clean, 1 a difference, 77 no lab images, python3 or FUSE.
set -u
B=${1:-userspace/build/test}
R5=/mnt/vm/linux-refs-w21/roundtrip-5
gates=${REFS_Q119_GATE:-$R5/kernel/3.14-4k/step-run/win11/after.raw:$R5/kernel/3.14-64k/step-run/win11/after.raw:$R5/fuse/3.14-4k/step-run/win11/after.raw:$R5/fuse/3.14-64k/step-run/win11/after.raw}
exp=${REFS_Q119_EXP836:-/mnt/vm/linux-refs/exp/EXP-836}
command -v python3 >/dev/null || exit 77
[[ -f $exp/cut.raw && -f $exp/cut.replayed.raw ]] || exit 77
tmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/q119.XXXXXX")
m=$tmp/m
mkdir -p "$m"
pid=
trap 'mountpoint -q "$m" && fusermount3 -u "$m"; [[ -n $pid ]] && wait "$pid"; rm -rf "$tmp"' EXIT
fails=0
fail() {
	echo "q119: FAIL: $*"
	fails=1
}

# the self offset of the newest checkpoint of image $1 (F-CKPT-006)
newest_self() {
	local l c
	l=$("$B/refs-info" "$1" 2>/dev/null |
		sed -n 's/^  Copy: *[01], LCN \([0-9]*\), clock.*/\1/p' | head -1)
	c=$("$B/refs-info" "$1" 2>/dev/null |
		sed -n 's/^  Cluster size: *\([0-9]*\)$/\1/p' | head -1)
	[[ -n $l && -n $c ]] || return 1
	od -A n -t x4 -j $((l * c + 0x58)) -N 4 "$1" | tr -d ' '
}

# invented content: $1 bytes of a counting pattern
pattern() {
	python3 -I -c '
import sys
n = int(sys.argv[1])
sys.stdout.buffer.write(bytes((i * 7 + i // 251) & 0xFF for i in range(n)))' "$1"
}

# the writer on Windows 11's layout
nimg=0
if [[ -x $B/refs-fuse && -c /dev/fuse ]] && command -v fusermount3 >/dev/null; then
	pattern 200000 >"$tmp/a.bin"
	pattern 3000 >"$tmp/b.txt"
	IFS=: read -r -a list <<<"$gates"
	for src in "${list[@]}"; do
		[[ -f $src ]] || continue
		nimg=$((nimg + 1))
		img=$tmp/gate.raw
		cp --sparse=always "$src" "$img" && chmod u+w "$img" || exit 77
		[[ $(newest_self "$img") == 000000e0 ]] ||
			{ fail "$src: not Windows 11's checkpoint layout"; continue; }
		"$B/refs-fuse" -f -o rw "$img" "$m" >"$tmp/fuse" 2>&1 &
		pid=$!
		for _ in $(seq 50); do
			mountpoint -q "$m" && break
			kill -0 "$pid" 2>/dev/null || break
			sleep 0.1
		done
		if ! mountpoint -q "$m"; then
			wait "$pid"
			pid=
			fail "$src: refs-fuse -o rw: $(cat "$tmp/fuse")"
			continue
		fi
		{ mkdir "$m/q119" && cp "$tmp/a.bin" "$m/q119/a.bin" &&
		  cp "$tmp/b.txt" "$m/q119/b.txt" && mkdir "$m/q119/sub" &&
		  mv "$m/q119/b.txt" "$m/q119/sub/c.txt" &&
		  echo gone >"$m/q119/d.tmp" && rm "$m/q119/d.tmp"; } ||
			fail "$src: a write failed"
		fusermount3 -u "$m"
		wait "$pid" || fail "$src: refs-fuse exit status $?"
		pid=
		"$B/refs-info" "$img" 2>/dev/null | grep -q 'Shut down cleanly: *yes' ||
			fail "$src: not shut down cleanly"
		[[ $(newest_self "$img") == 000000e0 ]] ||
			fail "$src: the newest checkpoint left Windows 11's layout"
		"$B/refs-info" --check --strict "$img" >"$tmp/strict" 2>&1 ||
			fail "$src: strict: $(grep -E '^  error' "$tmp/strict" | head -3)"
		grep -q 'warning .*S15 F-LOG-004 .*0x38 form on 3.14' "$tmp/strict" ||
			fail "$src: the 0x38 log not left as it was (no S15 warning)"
		[[ $("$B/refs-cat" --sha256 "$img" /q119/a.bin 2>/dev/null | cut -c1-64) == \
		   $(sha256sum <"$tmp/a.bin" | cut -c1-64) ]] ||
			fail "$src: /q119/a.bin does not read back"
		[[ $("$B/refs-cat" --sha256 "$img" /q119/sub/c.txt 2>/dev/null | cut -c1-64) == \
		   $(sha256sum <"$tmp/b.txt" | cut -c1-64) ]] ||
			fail "$src: /q119/sub/c.txt does not read back"
		"$B/refs-ls" "$img" /q119 2>/dev/null | grep -q 'd\.tmp' &&
			fail "$src: /q119/d.tmp still there"
		rm -f "$img"
	done
	echo "q119: writer: $nimg Windows 11 image(s) written and shut down cleanly in Windows 11's layout"
else
	echo "q119: writer: skipped (no FUSE)"
fi

# the replay: refused without unverified=replay, naming the D rule
"$B/refs-ls" -R --replay "$exp/cut.raw" >/dev/null 2>"$tmp/r0.err" &&
	fail "replay: ran without unverified=replay"
grep -q 'log replay refused: log replay rules not verified yet' "$tmp/r0.err" ||
	fail "replay: another refusal: $(head -1 "$tmp/r0.err")"
grep -q 'upgraded\|Q-119' "$tmp/r0.err" &&
	fail "replay: classed as an upgrade or a 0x38 log: $(head -1 "$tmp/r0.err")"
"$B/refs-ls" -R --json --replay --unverified replay "$exp/cut.raw" \
	>"$tmp/ours.json" 2>"$tmp/r1.err" ||
	fail "replay: refs-ls: $(head -2 "$tmp/r1.err")"
"$B/refs-ls" -R --json "$exp/cut.replayed.raw" >"$tmp/win.json" 2>/dev/null ||
	fail "replay: Windows 11's replayed image does not list"
python3 -I - "$tmp/ours.json" "$tmp/win.json" <<'EOF' || fail "replay: listing differs"
import json, sys
a = {e["path"]: e for e in json.load(open(sys.argv[1]))}
b = {e["path"]: e for e in json.load(open(sys.argv[2]))}
bad = []
for p in sorted(set(a) ^ set(b)):
    if not (p == "$RECYCLE.BIN" or p.startswith("$RECYCLE.BIN/")) or p in a:
        bad.append("only in one: " + p)
trim = 0
for p in sorted(set(a) & set(b)):
    for k in ("type", "size", "attributes", "link_count", "times", "streams",
              "file_number", "dir_id", "alloc_size"):
        if a[p].get(k) != b[p].get(k):
            # H: Windows trims one new file's allocation after its replay
            if k == "alloc_size" and a[p]["type"] != "dir" and trim == 0 and \
               a[p]["alloc_size"] > b[p]["alloc_size"] >= a[p]["size"]:
                trim += 1
                continue
            bad.append("%s %s: %r against %r" % (p, k, a[p].get(k), b[p].get(k)))
for x in bad[:10]:
    print("q119:", x)
print("q119: replay: %d entries equal Windows 11's replay" % len(a))
sys.exit(1 if bad else 0)
EOF
mkdir -p "$tmp/xo" "$tmp/xw"
"$B/refs-extract" --replay --unverified replay "$exp/cut.raw" / "$tmp/xo" \
	>/dev/null 2>&1 || fail "replay: refs-extract --replay"
"$B/refs-extract" "$exp/cut.replayed.raw" / "$tmp/xw" >/dev/null 2>&1 ||
	fail "replay: refs-extract of Windows 11's image"
rm -rf "$tmp/xw/\$RECYCLE.BIN"
diff -r "$tmp/xo" "$tmp/xw" >"$tmp/diff" 2>&1 ||
	fail "replay: data differs: $(head -3 "$tmp/diff")"
exit $fails
