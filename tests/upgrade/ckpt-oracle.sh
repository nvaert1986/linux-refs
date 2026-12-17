#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# ckpt-oracle.sh: the checkpoint form oracle (spec 043 T029, gate part
# upg-oracle). For each pair (a source image, the image the target Windows
# made of it by its own upgrade) it runs refs-upgrade on a copy of the source
# and compares the form fields of both checkpoints of our result with Windows':
#   +0x50 format version, +0x54 version, +0x58 self offset, +0x5C reference
#   size, +0x78 flags, +0x88 payload offset, +0x8C payload length, +0x90 root
#   count, +0x94 and +0x98 (root list form), +0xA4 and +0xA8 (extra area and
#   its first byte), the root offsets, the self reference's checksum type
#   and length, and the payload bytes. Clocks, log positions and page places
#   (LCNs) are not compared (FR-029). The two checkpoints are compared by
#   role (newest, older); the places come from refs-info --json.
# Windows' captures are only read.
#
# Usage: ckpt-oracle.sh [--build DIR] [--tool PATH] SOURCE:WINDOWS_CAPTURE...
#
#   SOURCE:WINDOWS_CAPTURE   the source image S and Windows' upgrade capture of
#                            it (for example upgrade/nos34-314: the source
#                            rebuilt by T041, and its capture); the step is
#                            taken from the two versions: 3.4 to 3.7 (U1),
#                            3.4 to 3.14 (U2), 3.7 to 3.14 (U3, or U13 from
#                            VBR flags 0x06, G-10)
#   --tool PATH              the refs-upgrade to run (default: the shipped build; the
#                            test build only works on mkfs images, which have no
#                            Windows capture: only for testing this script)
#   --test-build             refs-upgrade.test with REFS_UPG_ORACLE=1: a step
#                            with an open gap runs on the copy too (spec 048)
#
# The shipped build refuses a step with an open format gap (none since
# F-WR-126; "not supported yet: the step"); the script then prints "blocked"
# and exits 77.
# Exit status: 0 every pair equal, 1 a difference, 2 usage, 77 blocked or a
# binary is missing.

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="$UPG_REPO/userspace/build"
TOOL=""
ORACLE=0
declare -a PAIRS=()
while (($#)); do
	case "$1" in
	--build) B="${2:?--build needs a directory}"; shift 2 ;;
	--tool) TOOL="${2:?--tool needs a path}"; shift 2 ;;
	--test-build) ORACLE=1; shift ;;
	-h | --help) sed -n '3,35p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
	-*) echo "ckpt-oracle: unknown option $1" >&2; exit 2 ;;
	*) PAIRS+=("$1"); shift ;;
	esac
done
if [[ -z "$TOOL" ]]; then
	TOOL="$B/refs-upgrade"
	((ORACLE)) && TOOL="$B/refs-upgrade.test"
fi
upg_need_bins "$TOOL" "$B/refs-info"
((${#PAIRS[@]})) || { echo "ckpt-oracle: no pairs (SOURCE:WINDOWS_CAPTURE, see --help)" >&2; exit 2; }
upg_tmpdir

same=0 differ=0 blocked=0
for pair in "${PAIRS[@]}"; do
	src=${pair%%:*}
	win=${pair#*:}
	if [[ ! -f "$src" || ! -f "$win" || "$src" == "$pair" ]]; then
		echo "ckpt-oracle: bad pair '$pair' (needs two existing files)" >&2
		exit 2
	fi
	from=$(upg_version "$src" "$B")
	to=$(upg_version "$win" "$B")
	step=$(upg_step_of "$from" "$to" "$(upg_vbr_flags "$src" "$B")")
	if [[ -z "$step" ]]; then
		echo "FAIL: $(basename -- "$src"): no step from ${from:-?} to ${to:-?}"
		differ=$((differ + 1))
		continue
	fi
	w="$TMP/ours.img"
	upg_copy "$src" "$w"
	rc=0
	REFS_UPG_ORACLE=$ORACLE "$TOOL" -y -q --to "$to" "$w" >"$TMP/up.log" 2>&1 </dev/null || rc=$?
	if ((rc == 1)) && grep -q "not supported yet: the step" "$TMP/up.log"; then
		echo "blocked: $step $(basename -- "$src"): $(grep -oE '[GU]-[0-9]+' "$TMP/up.log" | sort -u | tr '\n' ' ')"
		blocked=$((blocked + 1))
		continue
	fi
	if ((rc != 0)); then
		echo "FAIL: $step $(basename -- "$src"): refs-upgrade exit $rc: $(head -c 300 "$TMP/up.log" | tr '\n' ' ')"
		differ=$((differ + 1))
		continue
	fi
	if python3 -I "$UPG_DIR/refsraw.py" ckpt-compare --tools "$B" "$w" "$win" >"$TMP/cmp.txt"; then
		echo "ok: $step $(basename -- "$src"): both checkpoints have Windows' form"
		same=$((same + 1))
	else
		echo "FAIL: $step $(basename -- "$src"): the checkpoint form differs from Windows':"
		sed 's/^/    /' "$TMP/cmp.txt"
		differ=$((differ + 1))
	fi
done
printf 'ckpt-oracle: %d equal, %d different, %d blocked\n' "$same" "$differ" "$blocked"
((differ == 0)) || exit 1
((blocked == 0)) || exit 77
exit 0
