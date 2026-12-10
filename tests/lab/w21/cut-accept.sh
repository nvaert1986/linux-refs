#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# cut-accept.sh: a crash run (fuse-crash.sh or kernel-crash.sh) judged
# by the rule specs 037 and 038 accepted: no cut may lose an fsynced or
# synced operation ("lost") or show anything else unexplained ("other");
# cuts that only miss buffered data not written back yet ("prefix": files
# of data operations at size 0 or a whole number of pages, 037 Open 2, the
# kernel's form in the 038 notes) are counted and reported, not failed.
# The crash tools themselves fail on any failed cut; the release gate's
# write part (spec 039) runs them through this.
#
# Usage: cut-accept.sh OUT -- COMMAND...   (COMMAND writes OUT/cuts)
# Exit status: 0 passed (by the rule above), 1 failed, 2 usage or a
# harness error of COMMAND.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: cut-accept.sh OUT -- COMMAND...}
[[ ${2:-} == -- && $# -ge 3 ]] || { echo "usage: cut-accept.sh OUT -- COMMAND..."; exit 2; }
shift 2
log=$(mktemp) || exit 2
"$@" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
# the tool's own failure messages (a kill not landed, a pending-delete or
# poison check) are failures whatever the cuts say
msgs=$(grep -E '^(kernel|fuse)-crash: ' "$log" | grep -v 'came back with its content')
rm -f "$log"
((rc == 1)) || exit "$rc"
[[ -z $msgs ]] || { echo "cut-accept: failed: $msgs"; exit 1; }
[[ -d $out/cuts ]] || { echo "cut-accept: no $out/cuts"; exit 1; }
# every cut's strict checker, reader and replay must have passed
if grep -qE '(strict|reader|replay)=FAIL' "$out/cuts/report.txt" 2>/dev/null; then
	echo "cut-accept: failed: a cut failed the strict checker, the reader or the replay"
	exit 1
fi
"$here/kernel-crash.sh" --classify "$out" >/dev/null 2>&1
line=$(tail -1 "$out/classes.txt" 2>/dev/null)
echo "cut-accept: $line"
if [[ $line =~ lost\ 0,\ other\ 0$ ]]; then
	echo "cut-accept: passed (prefix cuts only: buffered data not written back, 037 Open 2)"
	exit 0
fi
exit 1
