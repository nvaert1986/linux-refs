#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# pairs.sh: the oracle compare over a corpus (spec 043 T044, Story 2, gate
# part upg-oracle). For every pair of a manifest: U(S) = refs-upgrade on a
# copy of the source S; W(S) = the image the target Windows made of the same
# source (the owner makes it with "wincheck.sh --mount-only"; U3 mounted
# twice); then compare.py --step ... U(S) W(S). Never starts a VM, never
# writes a source or a Windows capture: only copies are touched.
#
# Usage: pairs.sh [--build DIR] [--tool PATH] [--out DIR] [--no-hash] MANIFEST
#        pairs.sh [options] --pair STEP:SOURCE:WINDOWS ...
#
#   MANIFEST   text file, one pair per line, blank lines and # comments allowed:
#                  STEP  SOURCE-IMAGE  WINDOWS-CAPTURE
#              STEP is U1 to U13 (spec 043, 048; U13 G-10). Relative paths are taken from the
#              manifest's directory. The Windows capture is the after.raw of
#              a "wincheck.sh --mount-only" run on a copy of the source.
#   --pair     the same as one manifest line, STEP:SOURCE:WINDOWS
#   --tool     the refs-upgrade to run (default: the shipped build; a step
#              with an open format gap is refused, which exits 77)
#   --test-build  run refs-upgrade.test with REFS_UPG_ORACLE=1, which runs a
#              step with an open gap on the copy too (spec 048); its result
#              is compared and deleted, never given to Windows
#   --out      keep U(S) and the reports here (default: a temporary directory)
#   --no-hash  do not compare file data hashes
#
# One line per pair; a summary at the end. Exit status: 0 every pair has no
# difference outside the allowed list (FR-029), 1 a difference or a failed
# upgrade, 77 only blocked pairs (the shipped tool refuses on the gaps, or
# with --test-build every difference waits for an open question of
# compare.py's OPEN_GAPS) and no failure, or a missing binary.

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="$UPG_REPO/userspace/build"
TOOL=""
ORACLE=0
OUT=""
HASH=()
manifest=""
declare -a PAIRS=()
while (($#)); do
	case "$1" in
	--build) B="${2:?--build needs a directory}"; shift 2 ;;
	--tool) TOOL="${2:?--tool needs a path}"; shift 2 ;;
	--test-build) ORACLE=1; shift ;;
	--out) OUT="${2:?--out needs a directory}"; shift 2 ;;
	--no-hash) HASH=(--no-hash); shift ;;
	--pair) PAIRS+=("${2:?--pair needs STEP:SOURCE:WINDOWS}"); shift 2 ;;
	-h | --help) sed -n '3,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
	-*) echo "pairs: unknown option $1" >&2; exit 2 ;;
	*) manifest="$1"; shift ;;
	esac
done
if [[ -z "$TOOL" ]]; then
	TOOL="$B/refs-upgrade"
	((ORACLE)) && TOOL="$B/refs-upgrade.test"
fi
upg_need_bins "$TOOL" "$B/refs-info" "$B/refs-ls" "$B/refs-cat" "$B/rb-tdump"
command -v python3 >/dev/null || upg_skip "python3 is missing"
if [[ -n "$manifest" ]]; then
	[[ -f "$manifest" ]] || { echo "pairs: no such manifest $manifest" >&2; exit 2; }
	mdir="$(cd "$(dirname "$manifest")" && pwd)"
	while read -r step src win rest; do
		[[ -z "$step" || "$step" == \#* ]] && continue
		[[ -n "$win" && -z "$rest" ]] || { echo "pairs: bad manifest line: $step $src $win $rest" >&2; exit 2; }
		[[ "$src" == /* ]] || src="$mdir/$src"
		[[ "$win" == /* ]] || win="$mdir/$win"
		PAIRS+=("$step:$src:$win")
	done <"$manifest"
fi
((${#PAIRS[@]})) || { echo "pairs: no pairs (give a manifest or --pair)" >&2; exit 2; }

upg_tmpdir
if [[ -n "$OUT" ]]; then
	mkdir -p -- "$OUT"
else
	OUT="$TMP/out"
	mkdir -p -- "$OUT"
fi

pass=0 failed=0 blocked=0 gapped=0
n=0
for pair in "${PAIRS[@]}"; do
	n=$((n + 1))
	IFS=: read -r step src win <<<"$pair"
	label="$step $(basename -- "$src")"
	# the step table of spec 043 and 048: source and target per row
	case "$step" in
	U1) from=3.4 to=3.7 ;; U2) from=3.4 to=3.14 ;; U3) from=3.7 to=3.14 ;;
	U4) from=3.1 to=3.4 ;; U5) from=3.2 to=3.4 ;; U6) from=3.3 to=3.4 ;;
	U7) from=3.1 to=3.7 ;; U8) from=3.2 to=3.7 ;; U9) from=3.3 to=3.7 ;;
	U10) from=3.1 to=3.14 ;; U11) from=3.2 to=3.14 ;; U12) from=3.3 to=3.14 ;;
	U13) from=3.7 to=3.14 ;;
	*) echo "FAIL: $pair: unknown step"; failed=$((failed + 1)); continue ;;
	esac
	if [[ ! -f "$src" || ! -f "$win" ]]; then
		echo "FAIL: $label: missing image ($src, $win)"
		failed=$((failed + 1))
		continue
	fi
	have=$(upg_version "$src" "$B")
	if [[ "$have" != "$from" ]]; then
		echo "FAIL: $label: the source is $have, step $step needs $from"
		failed=$((failed + 1))
		continue
	fi
	u="$OUT/$n-$step-$(basename -- "$src")"
	upg_copy "$src" "$u"
	rc=0
	REFS_UPG_ORACLE=$ORACLE "$TOOL" -y -q --to "$to" "$u" >"$OUT/$n.upgrade.log" 2>&1 </dev/null || rc=$?
	if ((rc == 1)) && grep -q "not supported yet: the step" "$OUT/$n.upgrade.log"; then
		echo "blocked: $label: $(grep -oE '[GU]-[0-9]+' "$OUT/$n.upgrade.log" | sort -u | tr '\n' ' ')"
		blocked=$((blocked + 1))
		rm -f -- "$u"
		continue
	fi
	if ((rc != 0)); then
		echo "FAIL: $label: refs-upgrade exit $rc: $(head -c 300 "$OUT/$n.upgrade.log" | tr '\n' ' ')"
		failed=$((failed + 1))
		continue
	fi
	crc=0
	python3 -I "$UPG_DIR/compare.py" --step "$step" --tools "$B" "${HASH[@]}" \
		--report "$OUT/$n.compare.txt" "$u" "$win" >/dev/null 2>"$OUT/$n.compare.err" || crc=$?
	if ((crc == 0)); then
		echo "ok: $label: no difference outside FR-029 ($(grep -c '^  allowed' "$OUT/$n.compare.txt") allowed)"
		pass=$((pass + 1))
	elif ((crc == 3)); then
		echo "gap: $label: only differences that wait for $(grep -oE 'open U-[0-9]+' "$OUT/$n.compare.txt" | sort -u | sed 's/open //' | tr '\n' ' ')($(grep -c '^  FAIL' "$OUT/$n.compare.txt") keys)"
		gapped=$((gapped + 1))
	else
		echo "FAIL: $label: compare exit $crc (see $OUT/$n.compare.txt)"
		head -c 1500 "$OUT/$n.compare.txt" 2>/dev/null | grep -E '^  FAIL|^compare' | head -12 || true
		cat "$OUT/$n.compare.err" 2>/dev/null | head -3 || true
		failed=$((failed + 1))
	fi
done
printf 'pairs: %d ok, %d failed, %d blocked, %d open gaps\n' "$pass" "$failed" "$blocked" "$gapped"
((failed == 0)) || exit 1
((blocked + gapped == 0)) || exit 77
exit 0
