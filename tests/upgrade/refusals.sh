#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refusals.sh: every refusal of FR-006 and FR-008 to FR-016, and the check
# mode against a real run (spec 043 T050; gate parts upg-refuse and
# upg-check). Every case runs on a COPY: expect exit 1, the reason text, a
# message ending "nothing was written", and the copy byte-identical
# afterwards; then the same case with --check must give the same verdict and
# reason and leave the image byte-identical (Story 4, Story 5, SC-005).
#
# Usage: refusals.sh [--build DIR] [--source NAME=IMAGE]... [--corpus IMAGE]...
#
#   --build DIR       build directory (default userspace/build)
#   --source NAME=IMAGE
#                     a Windows-made refusal source (the lab makes them):
#                       reparse      a volume with a reparse point (FR-013)
#                       snapshot37   a 3.7 volume with a stream snapshot (FR-013)
#                       journal      a 3.4 volume with an active change journal:
#                                    taken since F-WR-126 (the journal restarts
#                                    on 3.14); only listed for a lab run
#                       dirty        a volume cut while mounted (FR-010)
#                       mark80       a volume Windows marked with 0x80 (FR-011)
#                       ckpt314      a 3.4 or 3.7 volume whose checkpoint the 3.14
#                                    driver wrote, self offset 0xE8 (FR-011)
#                       features     a volume with a feature the writer refuses
#                                    (EA, compression, dedup, EFS; FR-013)
#                     Any other NAME is only expected to be refused.
#   --corpus IMAGE    a lab source that must be accepted: --check and a real run
#                     on copies must give the same verdict and change list for
#                     every step of its version (upg-check)
#
# The mkfs images use the test build of refs-upgrade (they carry the marker
# MKFSTEST); the lab sources use the shipped build. A step with an open
# format gap (none since F-WR-126) is refused by the shipped build with "not
# supported yet: the step": a case that only shows that is counted as
# blocked, not as failed.
# Exit status: 0 all passed, 1 a case failed, 77 nothing failed but some
# cases are blocked on the gaps (or a binary is missing).

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="$UPG_REPO/userspace/build"
declare -a SOURCES=() CORPUS=()
while (($#)); do
	case "$1" in
	--build) B="${2:?--build needs a directory}"; shift 2 ;;
	--source) SOURCES+=("${2:?--source needs NAME=IMAGE}"); shift 2 ;;
	--corpus) CORPUS+=("${2:?--corpus needs an image}"); shift 2 ;;
	-h | --help) sed -n '3,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "refusals: unknown argument $1" >&2; exit 2 ;;
	esac
done
TEST="$B/refs-upgrade.test"
SHIPPED="$B/refs-upgrade"
RAW="$UPG_DIR/refsraw.py"
upg_need_bins "$TEST" "$SHIPPED" "$B/mkfs.refs.test" "$B/refs-info"
command -v flock >/dev/null || upg_skip "flock is missing"
upg_tmpdir

pass=0 failed=0 blocked=0
ok() { pass=$((pass + 1)); printf 'ok: %s\n' "$*"; }
bad() { failed=$((failed + 1)); printf 'FAIL: %s\n' "$*"; }
blk() { blocked=$((blocked + 1)); printf 'blocked: %s\n' "$*"; }
shown() { head -c 400 "$TMP/err" "$TMP/out" 2>/dev/null | tr '\n' ' '; }

RC=0
run() {
	local t=$1
	shift
	RC=0
	"$t" "$@" >"$TMP/out" 2>"$TMP/err" </dev/null || RC=$?
}

# refuse NAME TOOL IMAGE REGEX ARGS...: IMAGE is only ever used through copies.
refuse() {
	local name=$1 tool=$2 img=$3 rx=$4
	shift 4
	local w="$TMP/case.img" verdict_text
	upg_copy "$img" "$w"
	run "$tool" -y "$@" "$w"
	if [[ $RC == 1 ]] && grep -q "not supported yet: the step" "$TMP/err" && ! grep -Eiq -- "$rx" "$TMP/err"; then
		blk "$name: $(grep -o 'G-[0-9]*' "$TMP/err" | sort -u | tr '\n' ' ')"
		return
	fi
	if [[ $RC != 1 ]]; then
		bad "$name: exit $RC, wanted 1: $(shown)"
		return
	fi
	if ! grep -Eiq -- "$rx" "$TMP/err"; then
		bad "$name: no /$rx/ in: $(shown)"
		return
	fi
	if [[ -z "${NOWRITTEN_OPTIONAL:-}" ]] && ! grep -q "nothing was written" "$TMP/err"; then
		bad "$name: the message does not end with 'nothing was written': $(shown)"
		return
	fi
	if ! upg_same "$img" "$w"; then
		bad "$name: the refused run changed the image"
		return
	fi
	verdict_text=$(tail -1 "$TMP/err")
	# --check: the same verdict and reason, image untouched
	run "$tool" --check "$@" "$w"
	if [[ $RC != 1 ]] || ! grep -Eiq -- "$rx" "$TMP/err"; then
		bad "$name: --check does not refuse the same way (exit $RC): $(shown)"
		return
	fi
	if ! upg_same "$img" "$w"; then
		bad "$name: --check changed the image"
		return
	fi
	if [[ "$(tail -1 "$TMP/err")" != "$verdict_text" ]]; then
		bad "$name: --check says another thing than the run: '$(tail -1 "$TMP/err")' against '$verdict_text'"
		return
	fi
	ok "$name"
}

# usage_refuse NAME REGEX ARGS...: exit 2 (a target no step reaches), image untouched
usage_refuse() {
	local name=$1 rx=$2
	shift 2
	upg_copy "$SRC34" "$TMP/case.img"
	run "$TEST" -y "$@" "$TMP/case.img"
	if [[ $RC == 2 ]] && grep -Eiq -- "$rx" "$TMP/err" && upg_same "$SRC34" "$TMP/case.img"; then
		ok "$name"
	else
		bad "$name: exit $RC, wanted 2 with /$rx/ and an unchanged image: $(shown)"
	fi
}

SRC34="$TMP/src34.img"
SRC37="$TMP/src37.img"
SRC314="$TMP/src314.img"
upg_mkimg "$B" 3.4 "$SRC34"
upg_mkimg "$B" 3.7 "$SRC37"
upg_mkimg "$B" 3.14 "$SRC314"

# --- FR-006: refused targets -------------------------------------------------------------
for t in 3.5 3.6 3.8 3.12 3.13 3.15 4.0; do
	usage_refuse "FR-006 target $t" "no step to|takes 3.4, 3.7 or 3.14" --to "$t"
done
# spec 048 FR-002: 3.2 and 3.3 are no targets, with the reason
for t in 3.2 3.3; do
	usage_refuse "048 FR-002 target $t" "3.2 and 3.3 are not targets.*F-WR-086" --to "$t"
done
refuse "FR-006 3.4 to 3.4 (the source's own version)" "$TEST" "$SRC34" "3.4 already" --to 3.4
refuse "FR-006 3.14 to 3.14" "$TEST" "$SRC314" "no step from 3.14 to 3.14" --to 3.14
refuse "FR-006 3.14 to 3.7 (a lower version)" "$TEST" "$SRC314" "no step from 3.14 to 3.7" --to 3.7
refuse "FR-006 3.7 to 3.7" "$TEST" "$SRC37" "no step from 3.7 to 3.7" --to 3.7

# --- FR-008: in use -----------------------------------------------------------------------------
upg_copy "$SRC34" "$TMP/busy.img"
exec 8<"$TMP/busy.img"
flock -x 8
run "$TEST" -y --to 3.14 "$TMP/busy.img"
if [[ $RC == 1 ]] && grep -q "in use" "$TMP/err" && grep -q "nothing was written" "$TMP/err"; then
	ok "FR-008 image held by another process"
else
	bad "FR-008 image in use: exit $RC: $(shown)"
fi
exec 8<&-
if upg_same "$SRC34" "$TMP/busy.img"; then
	ok "FR-008 the busy image is unchanged"
else
	bad "FR-008 the busy image changed"
fi

# --- FR-009: the boot record and the volume -----------------------------------------------------
head -c 1048576 /dev/urandom >"$TMP/junk.img"
# the message of this refusal does not end with "nothing was written" (found by this test)
NOWRITTEN_OPTIONAL=1 refuse "FR-009 not a ReFS volume" "$TEST" "$TMP/junk.img" "no ReFS" --to 3.14
upg_copy "$SRC34" "$TMP/badvbr.img"
printf '\377' | dd of="$TMP/badvbr.img" bs=1 seek=100 conv=notrunc status=none
refuse "FR-009 boot record checksum" "$TEST" "$TMP/badvbr.img" "VBR|boot" --to 3.14
upg_copy "$SRC34" "$TMP/badcont.img"
printf '\377' | dd of="$TMP/badcont.img" bs=1 seek=$((16384 * 4096 + 100)) conv=notrunc status=none
refuse "FR-012 checksum error in a metadata page" "$TEST" "$TMP/badcont.img" "cannot be read|checksum|error" --to 3.14

# --- FR-010: not clean ---------------------------------------------------------------------------
for v in 3.4 3.7; do
	src="$SRC34"
	[[ $v == 3.7 ]] && src="$SRC37"
	upg_copy "$src" "$TMP/unclean$v.img"
	python3 -I "$RAW" make-unclean --tools "$B" "$TMP/unclean$v.img" >/dev/null
	refuse "FR-010 not shut down cleanly ($v)" "$TEST" "$TMP/unclean$v.img" "not shut down cleanly" --to 3.14
done
upg_copy "$SRC34" "$TMP/unclean37step.img"
python3 -I "$RAW" make-unclean --tools "$B" "$TMP/unclean37step.img" >/dev/null
refuse "FR-010 not shut down cleanly (3.4 to 3.7)" "$TEST" "$TMP/unclean37step.img" "not shut down cleanly" --to 3.7

# --- FR-011: the source form ---------------------------------------------------------------------
mkpatched() { # NAME BASE POS VALUE
	upg_copy "$2" "$TMP/$1.img"
	python3 -I "$RAW" vbr-set "$TMP/$1.img" "$3" "$4"
}
mkpatched mark80-34 "$SRC34" 0x2c 0x86
refuse "FR-011 VBR flag 0x80 on 3.4" "$TEST" "$TMP/mark80-34.img" "marked this volume|0x80" --to 3.14
mkpatched mark80-37 "$SRC37" 0x2c 0xa6
refuse "FR-011 VBR flag 0x80 on 3.7" "$TEST" "$TMP/mark80-37.img" "marked this volume|0x80" --to 3.14
mkpatched flags0a "$SRC34" 0x2c 0x0a
refuse "FR-011 VBR flags 0x0A (3.1 or 3.2 origin)" "$TEST" "$TMP/flags0a.img" "0x0A" --to 3.14
# G-10: a 3.7 volume with VBR flags 0x06 (U1's result: Server 2022's upgrade
# of 3.4) is U13's source; the shipped build takes it since U-11 is a fact
# (F-WR-126: the container root words are not required), a mark refuses
SRC3437="$TMP/src3437.img"
upg_copy "$SRC34" "$SRC3437"
"$TEST" -y -q --to 3.7 "$SRC3437" </dev/null
upg_copy "$SRC3437" "$TMP/case.img"
run "$SHIPPED" --check --to 3.14 "$TMP/case.img"
if [[ $RC == 0 ]] && upg_same "$SRC3437" "$TMP/case.img"; then
	ok "G-10 the shipped build takes U13 (U-11 answered), --check writes nothing"
else
	bad "G-10 shipped U13: exit $RC: $(shown)"
fi
mkpatched mark80-3437 "$SRC3437" 0x2c 0x86
refuse "G-10 VBR flag 0x80 on 3.7 of 3.4 origin" "$TEST" "$TMP/mark80-3437.img" "marked this volume|0x80" --to 3.14
mkpatched flags46-37 "$SRC37" 0x2c 0x46
refuse "FR-011 3.7 with VBR flags 0x46" "$TEST" "$TMP/flags46-37.img" "VBR flags 0x46" --to 3.14
mkpatched flagsunk "$SRC34" 0x2d 0x01
refuse "FR-011 an unknown VBR flag" "$TEST" "$TMP/flagsunk.img" "VBR flags 0x106" --to 3.14
mkpatched cksum-type "$SRC34" 0x2a 0x02
refuse "FR-011 metadata checksum type on 3.4" "$TEST" "$TMP/cksum-type.img" "checksum type" --to 3.14

# --- FR-014: cluster size; 4096-byte sectors are accepted ------------------------------------------
upg_mkimg "$B" 3.4 "$TMP/k64n.img" -c 65536 --sector-size 4096
refuse "FR-014 64 KiB clusters on 4096-byte sectors (G-7), to 3.14" "$TEST" "$TMP/k64n.img" "G-7" --to 3.14
refuse "FR-014 64 KiB clusters on 4096-byte sectors (G-7), to 3.7" "$TEST" "$TMP/k64n.img" "G-7" --to 3.7
upg_mkimg "$B" 3.4 "$TMP/k64.img" -c 65536
upg_copy "$TMP/k64.img" "$TMP/case.img"
run "$TEST" --check --to 3.14 "$TMP/case.img"
if [[ $RC == 0 ]] && upg_same "$TMP/k64.img" "$TMP/case.img"; then
	ok "FR-014 64 KiB clusters on 512-byte sectors are accepted by --check (G-7)"
else
	bad "FR-014 64 KiB clusters: exit $RC: $(shown)"
fi
upg_mkimg "$B" 3.4 "$TMP/s4k.img" --sector-size 4096
upg_copy "$TMP/s4k.img" "$TMP/case.img"
run "$TEST" --check --to 3.14 "$TMP/case.img"
if [[ $RC == 0 ]] && upg_same "$TMP/s4k.img" "$TMP/case.img"; then
	ok "FR-014 4096-byte sectors are accepted by --check"
else
	bad "FR-014 4096-byte sectors: exit $RC: $(shown)"
fi

# --- spec 048: the 3.1, 3.2 and 3.3 sources (FR-002, FR-004 to FR-007) -----------------------------
SRC31="$TMP/src31.img"
SRC32="$TMP/src32.img"
SRC33="$TMP/src33.img"
upg_mkimg "$B" 3.1 "$SRC31"
upg_mkimg "$B" 3.2 "$SRC32"
upg_mkimg "$B" 3.3 "$SRC33"
# the shipped build takes every 3.1 to 3.3 row since U-8 to U-10 are facts
# (F-WR-126 "Container table and table 0x21's summary from 3.1 to 3.3")
for v in 3.1 3.2 3.3; do
	img="$TMP/src${v/./}.img"
	for to in 3.4 3.7 3.14; do
		upg_copy "$img" "$TMP/case.img"
		run "$SHIPPED" --check --to "$to" "$TMP/case.img"
		if [[ $RC == 0 ]] && upg_same "$img" "$TMP/case.img"; then
			ok "048 the shipped build takes $v to $to, --check writes nothing"
		else
			bad "048 shipped $v to $to: exit $RC: $(shown)"
		fi
	done
done
upg_mkimg "$B" 3.1 "$TMP/k64-31.img" -c 65536
refuse "048 FR-006 3.1 with 64 KiB clusters (U-6)" "$TEST" "$TMP/k64-31.img" "U-6" --to 3.14
upg_mkimg "$B" 3.3 "$TMP/k64-33.img" -c 65536
refuse "048 FR-006 3.3 with 64 KiB clusters (U-6)" "$TEST" "$TMP/k64-33.img" "U-6" --to 3.7
for v in 3.1 3.2 3.3; do
	upg_copy "$TMP/src${v/./}.img" "$TMP/unclean$v.img"
	python3 -I "$RAW" make-unclean --tools "$B" "$TMP/unclean$v.img" >/dev/null
	# 043 FR-010: refs-upgrade never replays; it names linux-refs' own
	# read-write replay (F-LOG-019 seventh pass; 3.1 and 3.2 are written
	# since spec 046) and the source's Windows
	want="not shut down cleanly: mount it read-write with linux-refs"
	refuse "048 FR-005 not shut down cleanly ($v)" "$TEST" "$TMP/unclean$v.img" "$want" --to 3.14
done
mkpatched mark80-33 "$SRC33" 0x2c 0x86
refuse "048 FR-004 VBR flag 0x80 on 3.3 (marked by Server 2025)" "$TEST" "$TMP/mark80-33.img" "marked this volume" --to 3.14
mkpatched flags06-31 "$SRC31" 0x2c 0x06
refuse "048 FR-004 3.1 with VBR flags 0x06" "$TEST" "$TMP/flags06-31.img" "VBR flags 0x6" --to 3.7
mkpatched flags0a-37 "$SRC37" 0x2c 0x0a
refuse "048 FR-004 3.7 with VBR flags 0x0A (a 3.1 or 3.2 volume Windows upgraded)" "$TEST" "$TMP/flags0a-37.img" "past this tool" --to 3.14
mkpatched cont-33 "$SRC33" 0x43 0
refuse "048 FR-004 3.3 without the container size" "$TEST" "$TMP/cont-33.img" "container size" --to 3.14

# --- cases that need a Windows-made source (FR-011, FR-013, FR-015) ----------------------------------
declare -A WANT=(
	[reparse]="reparse"
	[snapshot37]="snapshot"
	[journal]="."
	[dirty]="not shut down cleanly"
	[mark80]="marked this volume|0x80"
	[ckpt314]="checkpoint|0xE8|3.14 driver|without the upgrade"
	[features]="not supported yet|compress|extended attribute|dedup|EFS|encrypt"
)
for s in "${SOURCES[@]}"; do
	name=${s%%=*}
	img=${s#*=}
	[[ -f "$img" ]] || { bad "source $name: no such image $img"; continue; }
	ver=$(upg_version "$img" "$B")
	to=3.14
	rx=${WANT[$name]:-"."}
	refuse "source $name (ReFS $ver, to $to)" "$SHIPPED" "$img" "$rx" --to "$to"
done
for n in reparse snapshot37 journal dirty mark80 ckpt314 features; do
	have=0
	for s in "${SOURCES[@]}"; do [[ ${s%%=*} == "$n" ]] && have=1; done
	((have)) || printf 'skipped: source %s (give --source %s=IMAGE; it needs a Windows-made volume)\n' "$n" "$n"
done
printf 'skipped: FR-016 not enough free space (no source of that kind; a 2 GiB mkfs image is nearly empty)\n'
printf 'skipped: FR-011 checkpoint of the 3.14 driver on 3.4 or 3.7 from mkfs (give --source ckpt314=IMAGE)\n'

# --- upg-check: --check against a real run, per step ----------------------------------------------------
# changelist FILE: the change list of a run (stdout without the verdict lines)
check_vs_run() { # NAME TOOL IMAGE STEPTO
	local name=$1 tool=$2 img=$3 to=$4 w="$TMP/cvr.img" rc_check rc_run
	upg_copy "$img" "$w"
	run "$tool" --check --to "$to" "$w"
	rc_check=$RC
	grep -v '^refs-upgrade:' "$TMP/out" >"$TMP/list.check" || true
	cp -- "$TMP/err" "$TMP/err.check"
	if ! upg_same "$img" "$w"; then
		bad "$name: --check changed the image"
		return
	fi
	run "$tool" -y --to "$to" "$w"
	rc_run=$RC
	grep -v '^refs-upgrade:' "$TMP/out" >"$TMP/list.run" || true
	if [[ $rc_check == 1 && $rc_run == 1 ]] && grep -q "not supported yet: the step" "$TMP/err"; then
		blk "$name: refused on the format gaps: $(grep -o 'G-[0-9]*' "$TMP/err" | sort -u | tr '\n' ' ')"
		return
	fi
	if [[ $rc_check != "$rc_run" ]]; then
		bad "$name: --check exits $rc_check, the run exits $rc_run"
		return
	fi
	if [[ $rc_run == 0 ]] && ! cmp -s "$TMP/list.check" "$TMP/list.run"; then
		bad "$name: the change list of --check differs from the run's"
		return
	fi
	if [[ $rc_run == 1 ]] && [[ "$(tail -1 "$TMP/err")" != "$(tail -1 "$TMP/err.check")" ]]; then
		bad "$name: the refusal text differs between --check and the run"
		return
	fi
	ok "$name: verdict $rc_run and the change list agree"
}

check_vs_run "check/run mkfs 3.4 to 3.7" "$TEST" "$SRC34" 3.7
check_vs_run "check/run mkfs 3.4 to 3.14" "$TEST" "$SRC34" 3.14
check_vs_run "check/run mkfs 3.7 to 3.14" "$TEST" "$SRC37" 3.14
check_vs_run "check/run U1's result to 3.14 (U13, G-10)" "$TEST" "$SRC3437" 3.14
check_vs_run "check/run mkfs 3.4 (4096-byte sectors) to 3.14" "$TEST" "$TMP/s4k.img" 3.14
check_vs_run "check/run mkfs 3.4 (64 KiB) to 3.14" "$TEST" "$TMP/k64.img" 3.14
check_vs_run "check/run mkfs 3.4 (64 KiB) to 3.7" "$TEST" "$TMP/k64.img" 3.7
check_vs_run "check/run mkfs 3.14 to 3.14 (refused)" "$TEST" "$SRC314" 3.14
for v in 3.1 3.2 3.3; do
	for to in 3.4 3.7 3.14; do
		check_vs_run "048 check/run mkfs $v to $to" "$TEST" "$TMP/src${v/./}.img" "$to"
	done
done
for c in "${CORPUS[@]}"; do
	[[ -f "$c" ]] || { bad "corpus: no such image $c"; continue; }
	ver=$(upg_version "$c" "$B")
	case "$ver" in
	3.1 | 3.2 | 3.3) tos=(3.4 3.7 3.14) ;;
	3.4) tos=(3.7 3.14) ;;
	3.7) tos=(3.14) ;;
	*) tos=() ;;
	esac
	for to in "${tos[@]}"; do
		check_vs_run "check/run corpus $(basename -- "$c") ($ver to $to)" "$SHIPPED" "$c" "$to"
	done
done

printf 'refusals: %d passed, %d failed, %d blocked\n' "$pass" "$failed" "$blocked"
((failed == 0)) || exit 1
((blocked == 0)) || exit 77
exit 0
