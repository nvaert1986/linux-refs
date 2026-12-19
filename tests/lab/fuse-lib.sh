# SPDX-License-Identifier: GPL-2.0-only
#
# fuse-lib.sh: the FUSE mount pass of the lab runs (spec 007 T008, T009),
# sourced by itest.sh and itest-large.sh. The daemon runs in the
# foreground (-f) in the background with its stderr in a log, so a crash
# shows as a dead process and a sanitizer report (REFS_FUSE= an ASan/UBSan
# build) as a log line. Needs $B and $tmp; sets FUSE_SKIP when refs-fuse,
# /dev/fuse or fusermount3 is missing.

REFS_FUSE="${REFS_FUSE:-$B/refs-fuse}"
FUSE_SKIP=
if [[ ! -x "$REFS_FUSE" || ! -c /dev/fuse ]] || ! command -v fusermount3 >/dev/null; then
	FUSE_SKIP=1
fi
fuse_pid=

# fuse_mount IMAGE MOUNTPOINT LOG [OPTIONS...]: 0 once mounted
fuse_mount() {
	local img=$1 m=$2 log=$3 i
	shift 3
	mkdir -p "$m"
	"$REFS_FUSE" -f "$@" "$img" "$m" 2>"$log" &
	fuse_pid=$!
	for ((i = 0; i < 200; i++)); do
		mountpoint -q "$m" && return 0
		kill -0 "$fuse_pid" 2>/dev/null || return 1
		sleep 0.05
	done
	return 1
}

# fuse_umount MOUNTPOINT LOG: unmount, wait for the daemon; 1 when it
# had died, did not exit, or logged a sanitizer report
fuse_umount() {
	local m=$1 log=$2 ret=0 i
	if mountpoint -q "$m"; then
		fusermount3 -u "$m" 2>/dev/null || { fusermount3 -uz "$m"; ret=1; }
	else
		ret=1
	fi
	for ((i = 0; i < 200; i++)); do
		kill -0 "$fuse_pid" 2>/dev/null || break
		sleep 0.05
	done
	kill -0 "$fuse_pid" 2>/dev/null && { kill "$fuse_pid"; ret=1; }
	wait "$fuse_pid" 2>/dev/null || ret=1
	grep -qE 'ERROR: AddressSanitizer|ERROR: LeakSanitizer|runtime error:' "$log" &&
		ret=1
	return $ret
}

# fuse_check IMAGE MANIFEST NAME TAG: the whole tree through the mount
# point against the manifest (paths, types, sizes, times, link targets on
# drive D, hard links as one inode, every file's SHA-256; no streams: spec
# 009); prints a FAIL line and returns 1 on any difference
fuse_check() {
	local img=$1 man=$2 name=$3 tag=$4 m="$tmp/fuse-$3" log="$tmp/fuse-$3.log"
	[[ -n "$FUSE_SKIP" ]] && return 0
	# FUSE_OPTS: more mount options (spec 017: pfx=, pfx_pass_file=)
	if ! fuse_mount "$img" "$m" "$log" -o "driveletter=D${FUSE_OPTS:+,$FUSE_OPTS}"; then
		echo "$tag: FAIL refs-fuse mount of $name:"
		sed 's/^/    /' "$log" | head -6
		fuse_umount "$m" "$log"
		return 1
	fi
	# the mount shows stream snapshots (spec 014): checked as such
	python3 -I tests/lab/extract-check.py --driveletter D --snapshots \
		--sockets shown --wsl-types shown \
		"$man" "$m" >"$tmp/fc" 2>&1
	local ok=$?
	# spec 009: the stream folder and the xattrs
	if ((ok == 0)) && ! python3 -I tests/lab/mapping-check.py "$man" "$m" \
		>"$tmp/fc" 2>&1; then
		ok=1
	fi
	if ! fuse_umount "$m" "$log"; then
		echo "$tag: FAIL refs-fuse daemon of $name (died, hung or a sanitizer report):"
		grep -E 'ERROR|runtime error|SUMMARY' "$log" | head -6 | sed 's/^/    /'
		ok=1
	fi
	if ((ok)); then
		echo "$tag: FAIL refs-fuse tree of $name:"
		sed 's/^/    /' "$tmp/fc" | head -8
		return 1
	fi
	return 0
}
