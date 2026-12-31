#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# test-wfuzz.sh: the writer fuzzer's tests that need no VM (spec 044):
# step format v2 and the model (tests/lab/w20/test_step_v2.py), the core
# executor and the loop on fresh mkfs.refs volumes (test_wfuzz.py), then a
# few seeds of the loop itself; then the scripts around the Windows runs of
# ReFS 1.x with a stand-in for Windows (test_v1x_windows.py, skipped without
# the test build and the seed set). Part of make test.
# Usage: tests/lab/wfuzz/test-wfuzz.sh    (TMPDIR for the scratch folder)
# Exit status: 0 passed, 1 a test failed.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/wfuzz-test.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
fail=0
for t in "$repo/tests/lab/w20/test_step_v2.py" "$here/test_wfuzz.py" \
	"$here/../w21/test_v1x_windows.py"; do
	if TMPDIR=$work python3 -I "$t" >"$work/out.txt" 2>&1; then
		echo "ok   $(basename "$t")"
	else
		echo "FAIL $(basename "$t")"
		tail -30 "$work/out.txt"
		fail=1
	fi
done
exit $fail
