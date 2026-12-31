#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# old-records.sh: the records refs-upgrade leaves in the form of the version
# before (F-REC-083, F-WR-126) are counted by the strict checker. Windows does
# not read the files of such a volume from a read-only disk, after its own
# upgrade neither (2026-12-27), and nothing of ours said that the volume differs
# from one whose files Windows has opened since the upgrade. No lab image, no root,
# no VM.
#
# Usage: old-records.sh [BUILD]     default userspace/build
#
# Exit status: 0 passed, 1 a check failed, 77 a binary is missing.

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="${1:-$UPG_REPO/userspace/build}"
upg_need_bins "$B/refs-upgrade.test" "$B/refs-info" "$B/mkfs.refs.test" "$B/refs-wstep"
upg_tmpdir

fail() {
	printf 'old-records: FAIL: %s\n' "$*"
	exit 1
}

steps() { # IMAGE OUT OP...: the writer runs the operations (a|b|c)
	local img=$1 out=$2
	shift 2
	printf '%s\n' "$@" | tr '|' '\t' >"$TMP/ops"
	rm -rf -- "$TMP/w"
	"$B/refs-wstep" --image "$img" --ops "$TMP/ops" --out "$TMP/w" --no-listing \
		--save-image "$out" >/dev/null 2>"$TMP/w.err" ||
		fail "refs-wstep: $(tail -1 "$TMP/w.err")"
	# it exits 0 when an operation was refused
	if grep -q '"errno":[^0]' "$TMP/w/ops.json"; then
		fail "refs-wstep: $(grep -m1 '"errno":[^0]' "$TMP/w/ops.json")"
	fi
}

old() { # IMAGE: "FILES FOLDERS" of the old form, "-" when none is reported
	"$B/refs-info" --check --strict "$1" >"$TMP/info" 2>&1 || true
	grep -q "Result: *0 errors, 0 warnings" "$TMP/info" ||
		fail "$1: $(grep -m1 -E '^ *(ERROR|WARN|error|warning) ' "$TMP/info" || tail -1 "$TMP/info")"
	sed -n 's/.*S18 F-REC-083 *\([0-9]*\) file and \([0-9]*\) folder records .*/\1 \2/p' \
		"$TMP/info" | grep . || echo -
}

for s in 3.4:3.7 3.4:3.14 3.7:3.14; do
	from=${s%:*} to=${s#*:}
	upg_mkimg "$B" "$from" "$TMP/new.img"
	steps "$TMP/new.img" "$TMP/src.img" "mkdir|/a" "mkdir|/a/b" "create|/a/f|100|1" \
		"create|/a/b/g|9000|2" "create|/h|0|3"
	[[ "$(old "$TMP/src.img")" == - ]] || fail "$from: old records on the source"
	upg_copy "$TMP/src.img" "$TMP/up.img"
	"$B/refs-upgrade.test" -y -q --to "$to" "$TMP/up.img" || fail "$s: refs-upgrade exit $?"
	got=$(old "$TMP/up.img")
	[[ "$got" == "3 2" ]] || fail "$s: 3 files and 2 folders keep the old form, reported: $got"
	# the writer converts what it changes: the file and the folder it is in
	steps "$TMP/up.img" "$TMP/wr.img" "settime|/a/f|1893456000000000000|1893542400000000000"
	got=$(old "$TMP/wr.img")
	[[ "$got" == "2 1" ]] || fail "$s: after a change to a/f: $got, not 2 1"
	printf 'old-records: ok: %s to %s\n' "$from" "$to"
	rm -f -- "$TMP"/*.img
done
