#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# roundtrip.sh: the Windows round trip of an upgraded volume (spec 043 T045,
# SC-001, plan block I.5, gate part upg-roundtrip). The owner runs it, it
# needs the lab VMs (wincheck.sh takes the VM lock and starts the VM of the
# target version: srv2022 for 3.7, srv2025 for 3.14). It never touches the
# original image: wincheck.sh attaches a copy.
#
#   1. wincheck.sh U(S) --unread --step STEPFILE: the target Windows scans the
#      volume read-only (only recorded: from a read-only disk it does not read
#      a file whose record still has the old form, after its own upgrade
#      neither, seen on 2026-12-27; Server 2022 gives error 793, Server 2025
#      "file not found"), reads every file on it mounted for writing,
#      scans it read-only again (has to pass), checks events and refsutil,
#      applies the step file, scans again, dismounts cleanly (exit 0 = no
#      failed stage);
#   2. the events of the first mount: none of 133, 135, 138, 182 (SC-001);
#      refsutil salvage -D exits 0; refsutil leak exits 0 on U1 (3.7 results;
#      on 3.14 results it stops at the object table on Windows' own results
#      too, F-WR-125 Q-107 (4): not checked);
#   3. our reader on U(S): refs-ls -R --json equals Windows' manifest-ro.json
#      (every file equal on Windows and on linux-refs);
#   4. our reader on Windows' result after.raw: refs-info --check --strict is
#      clean, refs-ls -R --json equals Windows' manifest-after.json;
#   5. a writer step on Windows' result, only with --writer-step FILE (see
#      below); otherwise "skipped: no --writer-step (the writer converts
#      the old records it changes, spec 045)".
#
# Usage: roundtrip.sh [--build DIR] [--out DIR] [--writer-step FILE] [--dry-run]
#                     UPGRADED_IMAGE STEPFILE
#
#   UPGRADED_IMAGE  U(S): the result of refs-upgrade (shipped build; an image
#                   made by the test build carries MKFSTEST and is refused)
#   STEPFILE        a step file of format v1 (tests/lab/w20/step.py gen --version 3.7|3.14)
#   --out DIR       result directory (default /mnt/vm/linux-refs/w20run/upg-<UTC>-<name>)
#   --writer-step FILE
#                   a step file for the 2.2 writer: the command in the environment
#                   variable WRITER_STEP is run as  $WRITER_STEP IMAGE_COPY FILE
#                   on a copy of after.raw, and wincheck.sh checks the copy again
#   --dry-run       print what would run and exit 0; starts nothing
#
# Exit status: 0 all checks passed, 1 a check failed, 2 usage, 77 a needed
# binary is missing.

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="$UPG_REPO/userspace/build"
OUT=""
WSTEP=""
DRY=0
args=()
while (($#)); do
	case "$1" in
	--build) B="${2:?--build needs a directory}"; shift 2 ;;
	--out) OUT="${2:?--out needs a directory}"; shift 2 ;;
	--writer-step) WSTEP="${2:?--writer-step needs a file}"; shift 2 ;;
	--dry-run) DRY=1; shift ;;
	-h | --help) sed -n '3,41p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
	-*) echo "roundtrip: unknown option $1" >&2; exit 2 ;;
	*) args+=("$1"); shift ;;
	esac
done
((${#args[@]} == 2)) || { echo "roundtrip: need UPGRADED_IMAGE and STEPFILE (see --help)" >&2; exit 2; }
IMG="${args[0]}"
STEP="${args[1]}"
[[ -f "$IMG" ]] || { echo "roundtrip: no such image $IMG" >&2; exit 2; }
[[ -f "$STEP" ]] || { echo "roundtrip: no such step file $STEP" >&2; exit 2; }
[[ -z "$WSTEP" || -f "$WSTEP" ]] || { echo "roundtrip: no such writer step file $WSTEP" >&2; exit 2; }
WINCHECK="$UPG_REPO/tests/lab/w20/wincheck.sh"
MCHECK="$UPG_REPO/tests/lab/manifest-check.py"
upg_need_bins "$B/refs-info" "$B/refs-ls" "$WINCHECK"
command -v jq >/dev/null || upg_skip "jq is missing"

ver=$(upg_version "$IMG" "$B")
case "$ver" in
3.7) vm=srv2022 leak=1 ;;
3.14) vm=srv2025 leak=0 ;;
*) echo "roundtrip: $IMG is ReFS ${ver:-?}; an upgrade result is 3.7 or 3.14" >&2; exit 2 ;;
esac
if upg_has_marker "$IMG"; then
	echo "roundtrip: $IMG carries the marker MKFSTEST (made by a test build); Windows never gets it" >&2
	exit 2
fi
base=$(basename -- "$IMG")
[[ -n "$OUT" ]] || OUT="/mnt/vm/linux-refs/w20run/upg-$(date -u +%Y%m%dT%H%M%SZ)-${base%.*}"
WIN="$OUT/win"

if ((DRY)); then
	echo "roundtrip (dry run): ReFS $ver, the VM would be $vm, results in $OUT"
	echo "  $WINCHECK $IMG --unread --step $STEP --out $WIN"
	echo "  check events 133 135 138 182 absent; salvage exit 0; leak exit 0 on 3.7: $leak"
	echo "  $B/refs-ls -R --json $IMG | $MCHECK $WIN/manifest-ro.json"
	echo "  $B/refs-info --check --strict $WIN/after.raw; refs-ls -R --json after.raw | $MCHECK $WIN/manifest-after.json"
	if [[ -n "$WSTEP" ]]; then
		echo "  \$WRITER_STEP COPY-OF-after.raw $WSTEP; $WINCHECK COPY --out $OUT/win-writer"
	else
		echo "  skipped: no --writer-step (the writer converts the old records it changes, spec 045)"
	fi
	exit 0
fi

findmnt /mnt/vm >/dev/null 2>&1 || { echo "roundtrip: /mnt/vm is not mounted; mount it first (nothing was started)" >&2; exit 77; }
mkdir -p -- "$OUT"
pass=0 failed=0
ok() { pass=$((pass + 1)); printf 'ok: %s\n' "$*"; }
bad() { failed=$((failed + 1)); printf 'FAIL: %s\n' "$*"; }

# 1. the Windows run
if "$WINCHECK" "$IMG" --unread --step "$STEP" --out "$WIN"; then
	ok "the Windows check on $vm (mount, events, refsutil, step, clean dismount)"
else
	bad "the Windows check on $vm failed (see $WIN/result.json and $WIN/guest.log)"
fi
if [[ ! -s "$WIN/result.json" ]]; then
	bad "no result.json; the rest cannot be checked"
	printf 'roundtrip: %d ok, %d failed\n' "$pass" "$failed"
	exit 1
fi
printf 'note: read-only, before anything opened a file: %s\n' \
	"$(jq -r '.stages["unread-ro"].data | if .readable then "every file read" else .error end' "$WIN/result.json" | head -c 200)"

# 2. events and refsutil
n=$(jq '[.stages.systemlog.data.events[]? | select(.id == 133 or .id == 135 or .id == 138 or .id == 182)] | length' "$WIN/result.json")
if [[ "$n" == 0 ]]; then
	ok "no ReFS event 133, 135, 138 or 182"
else
	bad "$n ReFS events of 133, 135, 138 or 182 (jq '.stages.systemlog.data.events' $WIN/result.json)"
fi
if jq -e '.stages.refsutil.data.salvage | (.exit_code == 0 and (.timed_out | not))' "$WIN/result.json" >/dev/null; then
	ok "refsutil salvage -D is clean"
else
	bad "refsutil salvage -D is not clean"
fi
if ((leak)); then
	if jq -e '.stages.refsutil.data.leak | (.exit_code == 0 and (.timed_out | not))' "$WIN/result.json" >/dev/null; then
		ok "refsutil leak is clean (3.7 result)"
	else
		bad "refsutil leak is not clean on the 3.7 result"
	fi
else
	echo "skipped: refsutil leak on a 3.14 result (it stops at the object table on Windows' own results too)"
fi

# 3. our reader on U(S) against Windows' scan
"$B/refs-ls" -R --json "$IMG" >"$OUT/ours-before.json"
if python3 -I "$MCHECK" "$WIN/manifest-ro.json" "$OUT/ours-before.json" >"$OUT/manifest-before.txt" 2>&1; then
	ok "linux-refs lists U(S) as Windows' read-only scan does"
else
	bad "U(S): refs-ls against manifest-ro.json differs ($OUT/manifest-before.txt)"
fi
if "$B/refs-info" --check --strict "$IMG" >"$OUT/strict-before.txt" 2>&1; then
	ok "refs-info --check --strict on U(S)"
else
	bad "refs-info --check --strict on U(S) ($OUT/strict-before.txt)"
fi

# 4. our reader on Windows' result
if [[ -s "$WIN/after.raw" ]]; then
	if "$B/refs-info" --check --strict "$WIN/after.raw" >"$OUT/strict-after.txt" 2>&1; then
		ok "refs-info --check --strict on Windows' result"
	else
		bad "refs-info --check --strict on Windows' result ($OUT/strict-after.txt)"
	fi
	"$B/refs-ls" -R --json "$WIN/after.raw" >"$OUT/ours-after.json"
	if python3 -I "$MCHECK" --dir-time-slack 10 "$WIN/manifest-after.json" "$OUT/ours-after.json" \
		>"$OUT/manifest-after.txt" 2>&1; then
		ok "linux-refs lists Windows' result as its scan after the step does"
	else
		bad "Windows' result: refs-ls against manifest-after.json differs ($OUT/manifest-after.txt)"
	fi
else
	bad "no after.raw"
fi

# 5. the writer step
if [[ -z "$WSTEP" ]]; then
	echo "skipped: no --writer-step (the writer converts the old records it changes, spec 045)"
elif [[ -z "${WRITER_STEP:-}" ]]; then
	bad "--writer-step given but the environment variable WRITER_STEP (the command that applies a step file to an image) is not set"
else
	upg_copy "$WIN/after.raw" "$OUT/writer.raw"
	if "$WRITER_STEP" "$OUT/writer.raw" "$WSTEP" >"$OUT/writer.log" 2>&1; then
		if "$WINCHECK" "$OUT/writer.raw" --out "$OUT/win-writer"; then
			ok "Windows checks the volume after the 2.2 writer's step"
		else
			bad "Windows rejects the volume after the writer's step ($OUT/win-writer)"
		fi
	else
		bad "the writer step failed ($OUT/writer.log)"
	fi
fi

printf 'roundtrip: %d ok, %d failed (results in %s)\n' "$pass" "$failed" "$OUT"
((failed == 0))
