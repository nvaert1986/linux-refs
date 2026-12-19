#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-fuse-stale-test.sh: the five stale views on writable mounts (spec
# 042 FR-020, T016) through refs-fuse: tests/kernel/stale-views.c, the
# guest program of the kernel's test (tests/kernel/stale-views.sh), runs on
# refs-fuse -o rw mounts of fresh mkfs.refs volumes of 3.4, 3.7 and 3.14;
# on 3.14 once more with REFS_FUSE_EVICT_EVERY (the kernel forgets nodes
# in the middle of the sequences) and once with -o wsl (case 7 alone:
# chmod and chown into WSL's EAs while commits run). Each run must report "0 failed", and
# every volume must be strict clean afterwards. Run by "make test" with
# the test build; skipped (exit 0) without refs-fuse, /dev/fuse,
# fusermount3 or a C compiler. Invented names and contents only.
# Exit status: 0 all passed (or skipped), 1 a test failed.
set -u
B="${1:-userspace/build/test}"
F="$B/refs-fuse"
repo=$(cd "$(dirname "$0")/../.." && pwd)
if [[ ! -x "$F" || ! -c /dev/fuse ]] || ! command -v fusermount3 >/dev/null ||
	! command -v cc >/dev/null; then
	echo "refs-fuse-stale-test: skipped (refs-fuse, /dev/fuse, fusermount3 or cc missing)"
	exit 0
fi
tmp=$(mktemp -d)
m=$tmp/m
mkdir -p "$m"
pid=
fails=0

stop() {
	if mountpoint -q "$m"; then
		fusermount3 -u "$m" 2>/dev/null || fusermount3 -uz "$m"
	fi
	[[ -n $pid ]] && wait "$pid" 2>/dev/null
	pid=
}

cleanup() {
	stop
	rm -rf "$tmp"
}
trap cleanup EXIT

fail() {
	echo "refs-fuse-stale-test: FAIL: $*"
	fails=$((fails + 1))
}

cc -O2 -Wall -o "$tmp/stale-views" "$repo/tests/kernel/stale-views.c" ||
	{ fail "build of stale-views.c"; exit 1; }

# run VERSION [wsl] [ENV...]: a fresh volume, refs-fuse -o rw (with wsl:
# -o rw,wsl and the program's case 7 alone), the program
run() {
	local v=$1 img=$tmp/v.raw o=rw sw=0
	shift
	if [[ ${1:-} == wsl ]]; then
		o=rw,wsl sw=1
		shift
	fi
	rm -f "$img"
	"$B/mkfs.refs" -q -V "$v" -c 4096 --size $((2 << 30)) "$img" ||
		{ fail "$v: mkfs.refs"; return; }
	env "$@" "$F" -f -o "$o" "$img" "$m" >"$tmp/log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		mountpoint -q "$m" && break
		sleep 0.1
	done
	mountpoint -q "$m" || { fail "$v: mount: $(cat "$tmp/log")"; pid=; return; }
	STALE_VIEWS_WSL=$sw timeout 300 "$tmp/stale-views" "$m" 4 >"$tmp/out" 2>&1
	stop
	if ! grep -q '^stale-views: [0-9]* checks, 0 failed$' "$tmp/out"; then
		fail "$v $*: $(grep -E 'FAIL|checks|setup' "$tmp/out" | head -8)"
	fi
	"$B/refs-info" --check --strict "$img" >"$tmp/strict" 2>&1 &&
		grep -q 'Clean payload: *yes' "$tmp/strict" ||
		fail "$v $*: strict checker: $(grep -v '^ ' "$tmp/strict" | head -5)"
}

run 3.4
run 3.7
run 3.14
run 3.14 REFS_FUSE_EVICT_EVERY=7
run 3.14 wsl

if ((fails)); then
	echo "refs-fuse-stale-test: $fails failed"
	exit 1
fi
echo "refs-fuse-stale-test: all passed"
