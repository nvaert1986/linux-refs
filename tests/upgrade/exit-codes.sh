#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# exit-codes.sh: the exit codes and messages of refs-upgrade on image files
# (spec 043 T004, FR-001 to FR-004, FR-008, FR-014): 0 done, 1 refused,
# 2 usage, 3 I/O. Image files in a temporary directory only; no block device,
# no root, no VM. Uses the test build of refs-upgrade and the shipped build;
# both run every step since F-WR-126 (the test build also on volumes of the
# marker MKFSTEST when a step has an open gap; none has one now).
#
# Usage: exit-codes.sh [BUILD_DIR]       (default userspace/build)
# One line per check. Exit 0 all passed, 1 the first failed check, 77 a
# needed binary is missing.

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="${1:-$UPG_REPO/userspace/build}"
TOOL="$B/refs-upgrade.test"
SHIPPED="$B/refs-upgrade"
upg_need_bins "$TOOL" "$SHIPPED" "$B/mkfs.refs.test" "$B/refs-info"
command -v setsid >/dev/null || upg_skip "setsid is missing"
command -v flock >/dev/null || upg_skip "flock is missing"
upg_tmpdir

checks=0
fail() {
	printf 'exit-codes: FAIL: %s\n' "$*"
	exit 1
}
pass() {
	checks=$((checks + 1))
	printf 'exit-codes: ok: %s\n' "$*"
}

RC=0
# run TOOL ARGS...: RC, $TMP/out, $TMP/err; stdin is /dev/null.
run() {
	local t=$1
	shift
	RC=0
	"$t" "$@" >"$TMP/out" 2>"$TMP/err" </dev/null || RC=$?
}

# say what a failed check printed
shown() {
	head -c 600 "$TMP/err" "$TMP/out" 2>/dev/null | tr '\n' ' '
}

# expect DESC WANT_RC TEXT TOOL ARGS...: TEXT (fixed string, may be empty) is
# in stdout or stderr.
expect() {
	local desc=$1 want=$2 text=$3
	shift 3
	run "$@"
	[[ $RC == "$want" ]] || fail "$desc: exit $RC, wanted $want: $(shown)"
	if [[ -n "$text" ]] && ! grep -qF -- "$text" "$TMP/out" "$TMP/err"; then
		fail "$desc: no '$text' in: $(shown)"
	fi
	pass "$desc"
}

# the warning after a run whose records keep the old form (Windows does not
# read such files from a read-only disk): on stdout of the last run, or not
WARNING="warning: Windows may not read some files while the disk is read-only"
warned() {
	grep -qF -- "$WARNING" "$TMP/out" || fail "$1: no warning about a read-only disk: $(shown)"
	pass "$1: the warning about a read-only disk"
}
not_warned() {
	! grep -qF -- "$WARNING" "$TMP/out" "$TMP/err" || fail "$1: a warning about a read-only disk"
	pass "$1: no warning about a read-only disk"
}

SRC34="$TMP/src34.img"
SRC37="$TMP/src37.img"
upg_mkimg "$B" 3.4 "$SRC34"
upg_mkimg "$B" 3.7 "$SRC37"
work="$TMP/work.img"
fresh() { # a fresh copy of the 3.4 (or $1) source
	upg_copy "${1:-$SRC34}" "$work"
}

# --- usage: exit 2 -------------------------------------------------------
STEPS="U1 3.4 to 3.7 (Server 2022), U2 3.4 to 3.14 (Server 2025), U3 3.7 to 3.14 (Server 2025), U4 3.1 to 3.4 (Server 2019)"
expect "no arguments" 2 "" "$TOOL"
expect "missing --to lists the steps" 2 "$STEPS" "$TOOL" "$SRC34"
for bad in 3.5 3.13 3.15 3.14.0 14; do
	expect "bad --to $bad lists the steps" 2 "$STEPS" "$TOOL" --to "$bad" "$SRC34"
done
expect "--help" 0 "usage: refs-upgrade" "$TOOL" --help
expect "--version" 0 "refs-upgrade" "$TOOL" --version
expect "nonexistent target" 2 "No such file" "$TOOL" -y --to 3.14 "$TMP/missing.img"
expect "an unknown option" 2 "" "$TOOL" --frobnicate --to 3.14 "$SRC34"

# --- --check writes nothing ----------------------------------------------
fresh
expect "--check on a 3.4 image would run" 0 "would run" "$TOOL" --check --to 3.14 "$work"
upg_same "$SRC34" "$work" || fail "--check changed the image"
pass "--check left the image byte-identical"
not_warned "--check"
expect "-n is --check" 0 "would run" "$TOOL" -n --to 3.14 "$work"
upg_same "$SRC34" "$work" || fail "-n changed the image"
pass "-n left the image byte-identical"
grep -q "records: none converted" "$TMP/out" || fail "the change list has no records line"
pass "the change list ends with the records line"

# --- no terminal ----------------------------------------------------------
# setsid -w: no controlling terminal, so /dev/tty cannot be opened
RC=0
setsid -w "$TOOL" --to 3.14 "$work" >"$TMP/out" 2>"$TMP/err" </dev/null || RC=$?
[[ $RC == 1 ]] || fail "no terminal: exit $RC, wanted 1: $(shown)"
grep -qF "no terminal to ask; pass -y" "$TMP/err" || fail "no terminal: wrong message: $(shown)"
upg_same "$SRC34" "$work" || fail "the run without a terminal changed the image"
pass "no terminal and no -y: exit 1, image unchanged"

# --- a real run, twice -------------------------------------------------------
expect "-y --to 3.14 on 3.4" 0 "the volume is 3.14" "$TOOL" -y --to 3.14 "$work"
warned "3.4 to 3.14"
[[ "$(upg_version "$work" "$B")" == 3.14 ]] || fail "the image is not 3.14 after the run"
pass "the image reads as 3.14"
expect "second run says already" 0 "already 3.14" "$TOOL" -y --to 3.14 "$work"
not_warned "a second run"
cp -- "$work" "$TMP/after.img"
run "$TOOL" -y --to 3.14 "$work"
upg_same "$TMP/after.img" "$work" || fail "the second run changed the image"
pass "the second run changed nothing"
expect "--check on the result" 0 "already 3.14" "$TOOL" --check --to 3.14 "$work"
expect "the same 3.14 result with --to 3.7" 1 "no step from 3.14 to 3.7" "$TOOL" -y --to 3.7 "$work"
grep -qF "nothing was written" "$TMP/err" || fail "a refusal does not end with 'nothing was written'"
pass "refusals end with 'nothing was written'"

# -q prints nothing on success
fresh
run "$TOOL" -y -q --to 3.14 "$work"
[[ $RC == 0 ]] || fail "-q: exit $RC: $(shown)"
[[ ! -s "$TMP/out" && ! -s "$TMP/err" ]] || fail "-q printed: $(shown)"
pass "-q prints nothing on success"

# U1, 3.4 to 3.7: the backup VBR is written too
fresh
expect "U1 3.4 to 3.7" 0 "the volume is 3.7" "$TOOL" -y --to 3.7 "$work"
warned "3.4 to 3.7"
[[ "$(upg_version "$work" "$B")" == 3.7 ]] || fail "the image is not 3.7 after U1"
pass "the image reads as 3.7"

# the 3.7 source to 3.14 (U3)
upg_copy "$SRC37" "$work"
expect "U3 3.7 to 3.14" 0 "the volume is 3.14" "$TOOL" -y --to 3.14 "$work"
warned "3.7 to 3.14"

# G-10: U1's result (3.7, VBR flags 0x06) to 3.14 is U13; the shipped build
# runs it since U-11 is a fact (F-WR-126: the container root words are not
# required)
fresh
expect "U1 for U13's source" 0 "the volume is 3.7" "$TOOL" -y --to 3.7 "$work"
cp --sparse=always -- "$work" "$TMP/u1.img"
expect "U13 --check" 0 "would run" "$SHIPPED" --check --to 3.14 "$work"
upg_same "$TMP/u1.img" "$work" || fail "U13 --check changed the image"
pass "U13 --check left the image byte-identical"
expect "U13 3.7 (from 3.4) to 3.14, the shipped build" 0 "the volume is 3.14" "$SHIPPED" -y --to 3.14 "$work"
expect "U13's result again" 0 "already 3.14: upgraded (U13" "$TOOL" -y --to 3.14 "$work"
rm -f -- "$TMP/u1.img"

# --stop-after, then a plain run finishes it
for n in 1 3 4 5; do
	fresh
	run "$TOOL" -y -q --stop-after "$n" --to 3.14 "$work"
	[[ $RC == 0 ]] || fail "--stop-after $n: exit $RC: $(shown)"
	expect "a plain run after --stop-after $n" 0 "" "$TOOL" -y --to 3.14 "$work"
	[[ "$(upg_version "$work" "$B")" == 3.14 ]] || fail "after --stop-after $n and a plain run: not 3.14"
done
fresh
run "$TOOL" -y -q --stop-after 3 --to 3.14 "$work"
fresh
expect "--stop-after 3 says so" 0 "stopped after line 3" "$TOOL" -y --stop-after 3 --to 3.14 "$work"
not_warned "a run stopped on request"
expect "--check on a half-done upgrade" 0 "rest of the upgrade would run" "$TOOL" --check --to 3.14 "$work"

# --- the shipped build takes the steps (F-WR-126) -------------------------------
fresh
expect "the shipped --check on U2" 0 "would run" "$SHIPPED" --check --to 3.14 "$work"
upg_same "$SRC34" "$work" || fail "the shipped --check changed the image"
pass "the shipped --check left the image byte-identical"
expect "the shipped build runs U2" 0 "the volume is 3.14" "$SHIPPED" -y --to 3.14 "$work"
fresh
expect "the shipped build runs U1" 0 "the volume is 3.7" "$SHIPPED" -y --to 3.7 "$work"
upg_copy "$SRC37" "$work"
expect "the shipped build runs U3" 0 "the volume is 3.14" "$SHIPPED" -y --to 3.14 "$work"

# 64 KiB clusters (G-7): taken on 512-byte sectors, refused on 4096
upg_mkimg "$B" 3.4 "$TMP/k64.img" -c 65536
expect "64 KiB clusters, --check" 0 "would run" "$TOOL" --check --to 3.7 "$TMP/k64.img"
expect "64 KiB clusters" 0 "the volume is 3.14" "$TOOL" -y --to 3.14 "$TMP/k64.img"
upg_mkimg "$B" 3.4 "$TMP/k64n.img" -c 65536 --sector-size 4096
expect "64 KiB clusters on 4096-byte sectors" 1 "G-7" "$TOOL" -y --to 3.14 "$TMP/k64n.img"

# --- refusals: exit 1 ----------------------------------------------------------

upg_mkimg "$B" 3.14 "$TMP/n314.img"
expect "3.14 to 3.14" 1 "no step from 3.14 to 3.14" "$TOOL" -y --to 3.14 "$TMP/n314.img"
expect "3.14 to 3.7" 1 "no step from 3.14 to 3.7" "$TOOL" -y --to 3.7 "$TMP/n314.img"
expect "3.7 to 3.7" 1 "no step from 3.7 to 3.7" "$TOOL" -y --to 3.7 "$SRC37"

# --- spec 048 T003: the --to values from 3.1 to 3.3 sources ---------------
for t in 3.2 3.3; do
	expect "--to $t is no target (FR-002)" 2 "3.2 and 3.3 are not targets" "$TOOL" --to "$t" "$SRC34"
done
for v in 3.1 3.2 3.3; do
	rm -f -- "$TMP/old.img"
	upg_mkimg "$B" "$v" "$TMP/old.img"
	for t in 3.4 3.7 3.14; do
		upg_copy "$TMP/old.img" "$work"
		expect "$v to $t: --check of the shipped build" 0 "nothing was written" "$SHIPPED" --check --to "$t" "$work"
		upg_same "$TMP/old.img" "$work" || fail "$v to $t: --check changed the image"
		expect "$v to $t: the shipped build (U-8 to U-10 answered)" 0 "" "$SHIPPED" -y -q --to "$t" "$work"
		expect "$v to $t: already done" 0 "already 3.${t#3.}" "$TOOL" -y --to "$t" "$work"
	done
	for t in 3.5 3.8 3.13; do
		expect "$v to $t lists the steps" 2 "U4 3.1 to 3.4 (Server 2019)" "$TOOL" --to "$t" "$TMP/old.img"
	done
done

# U-1 (7) (F-WR-126 "Server 2019 to 3.4"): Server 2019 writes the backup VBR
# last and does not rewrite it when it finishes a cut upgrade; a volume at
# 3.4 in everything but that copy is finished by writing it
rm -f -- "$TMP/old.img"
upg_mkimg "$B" 3.1 "$TMP/old.img"
upg_copy "$TMP/old.img" "$work"
expect "U4 for the backup VBR case" 0 "the volume is 3.4" "$SHIPPED" -y --to 3.4 "$work"
# to 3.4 nothing converts the records afterwards (F-WR-086)
not_warned "3.1 to 3.4"
cp --sparse=always -- "$work" "$TMP/u4.img"
last=$(($(stat -c %s "$TMP/old.img") / 512 - 1))
dd if="$TMP/old.img" of="$work" bs=512 skip="$last" seek="$last" count=1 conv=notrunc status=none
expect "a 3.4 volume with the 3.1 backup VBR, --check" 0 "the backup VBR at the volume's last sector" "$SHIPPED" --check --to 3.4 "$work"
expect "the backup VBR written (U-1 (7))" 0 "the volume is 3.4" "$SHIPPED" -y --to 3.4 "$work"
upg_same "$TMP/u4.img" "$work" || fail "the finished volume differs from U4's own result"
pass "the finished volume equals U4's own result"
rm -f -- "$TMP/u4.img" "$TMP/old.img"

# fixed content (random bytes now and then look like a partition table)
python3 -I -c 'import sys; sys.stdout.buffer.write((b"not a refs volume\n" * 61681)[:1048576])' >"$TMP/junk.img"
expect "not a ReFS volume" 1 "no ReFS volume" "$TOOL" -y --to 3.14 "$TMP/junk.img"

# busy: another process holds the image locked (a second open description)
fresh
exec 8<"$work"
flock -x 8
expect "image in use" 1 "in use" "$TOOL" -y --to 3.14 "$work"
exec 8<&-
upg_same "$SRC34" "$work" || fail "a refused run (in use) changed the image"
pass "the busy image is unchanged"

printf 'exit-codes: all %d checks passed\n' "$checks"
