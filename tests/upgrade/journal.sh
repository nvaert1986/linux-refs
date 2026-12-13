#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# journal.sh: an active change journal through the steps (spec 043 T013,
# FR-015; F-WR-126 "An active change journal"). On a copy of a Windows-made
# 3.4 source with the journal on (default: the lab cache's EXP-232 step 3,
# Server 2019): U1 keeps the journal (the same records, the same Next USN);
# U2 restarts it (a new journal ID, First/Next/W/E 0: no record listed,
# Next USN 0) and the files read the same. The shipped refs-upgrade, no root,
# no VM; the source is never written.
#
# Usage: journal.sh [--build DIR] [SOURCE]
# Exit status: 0 passed, 1 a check failed, 77 no source or a binary missing.

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="$UPG_REPO/userspace/build"
if [[ ${1:-} == --build ]]; then
	B="${2:?--build needs a directory}"
	shift 2
fi
SRC="${1:-$HOME/Projects/linux-refs-images/cache/w20steps/exp232_step03.raw}"
[[ -f "$SRC" ]] || upg_skip "no source image $SRC (the lab cache)"
upg_need_bins "$B/refs-upgrade" "$B/refs-usn" "$B/refs-ls" "$B/refs-info"
upg_tmpdir

fail() {
	printf 'journal: FAIL: %s\n' "$*"
	exit 1
}

usn_tail() { # IMAGE: the summary line of refs-usn
	"$B/refs-usn" "$1" 2>&1 | tail -1
}

upg_copy "$SRC" "$TMP/src.img"
chmod u+w "$TMP/src.img"
[[ "$(upg_version "$TMP/src.img" "$B")" == 3.4 ]] || upg_skip "$SRC is not ReFS 3.4"
before=$("$B/refs-usn" "$TMP/src.img" 2>&1 | wc -l)
((before > 1)) || upg_skip "$SRC has no change journal records"
"$B/refs-ls" -R -l "$TMP/src.img" >"$TMP/src.ls"

# U1 (Server 2022): the journal is kept
upg_copy "$TMP/src.img" "$TMP/u1.img"
"$B/refs-upgrade" -q -y --to 3.7 "$TMP/u1.img" || fail "U1: refs-upgrade exit $?"
"$B/refs-usn" "$TMP/u1.img" >"$TMP/u1.usn" 2>&1
"$B/refs-usn" "$TMP/src.img" >"$TMP/src.usn" 2>&1
cmp -s "$TMP/src.usn" "$TMP/u1.usn" || fail "U1: the journal changed"
printf 'journal: ok: U1 keeps the journal (%d lines)\n' "$before"

# U2 (Server 2025): the journal restarts
upg_copy "$TMP/src.img" "$TMP/u2.img"
"$B/refs-upgrade" -q -y --time 134400000000000000 --to 3.14 "$TMP/u2.img" ||
	fail "U2: refs-upgrade exit $?"
[[ "$(usn_tail "$TMP/u2.img")" == *"0 records, next USN 0"* ]] ||
	fail "U2: the journal did not restart: $(usn_tail "$TMP/u2.img")"
printf 'journal: ok: U2 restarts the journal (no record, next USN 0)\n'
"$B/refs-ls" -R -l "$TMP/u2.img" >"$TMP/u2.ls"
cmp -s "$TMP/src.ls" "$TMP/u2.ls" || fail "U2: the listing differs from the source's"
"$B/refs-info" --check --strict "$TMP/u2.img" >"$TMP/u2.strict" 2>&1 ||
	fail "U2: the strict check failed: $(tail -3 "$TMP/u2.strict")"
printf 'journal: ok: U2 lists the same files and passes the strict check\n'
exit 0
