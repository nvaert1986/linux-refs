#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# strict-check.sh: `refs-info --strict` on the image sets of spec 029
# SC-004 (tests/lab/strict-sets.conf): clean images give no error and no
# warning, Windows' unclean images no error, every must-find image an
# error of its check.
#
# Usage: strict-check.sh BUILD_DIR [CACHE_DIR [SETS_FILE]]
# Exit: 0 all present images as expected, 1 a difference.
set -u
B="${1:?build dir}"
cache="${2:-$HOME/Projects/linux-refs-images/cache}"
sets="${3:-$(dirname "$0")/strict-sets.conf}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0 ok=0 skipped=0

# expected TAG EXIT ERRORS WARNINGS: the result in $tmp/out fits TAG
expected() {
	local tag=$1 e=$2 errs=$3 warns=$4

	case $tag in
	clean)
		[[ $errs == 0 && $warns == 0 && $e == 0 ]] ;;
	unclean)
		[[ $errs == 0 && $e == 0 ]] ;;
	must-find:*)
		jq -e --arg c "${tag#must-find:}" \
			'.strict.findings[] | select(.severity == "error" and .check == $c)' \
			"$tmp/out" >/dev/null && [[ $e == 1 ]] ;;
	warn:*)
		[[ $errs == 0 ]] && jq -e --arg c "${tag#warn:}" \
			'.strict.findings[] | select(.severity == "warning" and .check == $c)' \
			"$tmp/out" >/dev/null ;;
	*)
		echo "strict-check: unknown tag $tag"
		false ;;
	esac
}

while read -r tag path; do
	[[ -z $tag || $tag == \#* ]] && continue
	[[ $path == /* ]] || path="$cache/$path"
	if [[ ! -e $path ]]; then
		skipped=$((skipped + 1))
		continue
	fi
	"$B/refs-info" --strict --json "$path" >"$tmp/out" 2>/dev/null
	e=$?
	if [[ $e == 2 ]] || ! jq -e .strict "$tmp/out" >/dev/null 2>&1; then
		echo "strict-check: FAIL $path: did not run (exit $e)"
		fails=$((fails + 1))
		continue
	fi
	errs=$(jq '.strict.errors' "$tmp/out")
	warns=$(jq '.strict.warnings' "$tmp/out")
	if expected "$tag" "$e" "$errs" "$warns"; then
		ok=$((ok + 1))
	else
		echo "strict-check: FAIL $tag $path: exit $e, $errs errors, $warns warnings"
		jq -r '.strict.findings[] | select(.severity != "info") |
			"    \(.severity) \(.check) \(.fact) \(.text)"' "$tmp/out" | head -5
		fails=$((fails + 1))
	fi
done <"$sets"

echo "strict-check: $ok as expected, $fails failed, $skipped not present"
((fails == 0))
