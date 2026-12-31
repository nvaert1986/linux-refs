#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# kunit-count.sh: the KUnit suites in the console log of a test VM, for
# run.sh. The init's lines and the kernel's share one console: a kernel
# line can start in the middle of an init line ("REFS-INFO: hosti[   36.84]
# ok 28 refs_nsparent"), so a result counts wherever its timestamp stands.
# The suites' own lines have one space after the timestamp, the lines of
# their cases more.
#
# Usage: tests/kernel/kunit-count.sh LOG
# Prints "PASSED FAILED RESULTS ANNOUNCED": the driver's suites (refs_*)
# that passed and failed, the results of every suite, and how many suites
# the kernel said it runs ("1..N", one line for the built-in suites and one
# per module; "-" when it announced none).
# Exit status: 0 (also when results are missing: the caller compares), 2
# usage.
set -uo pipefail
[[ -r ${1:-} ]] || { echo "usage: kunit-count.sh LOG" >&2; exit 2; }
LC_ALL=C awk '
{
	line = $0
	while (match(line, /\[ *[0-9]+\.[0-9]+\] /)) {
		line = substr(line, RSTART + RLENGTH)
		if (line ~ /^ok [0-9]+ /) {
			all++
			if (line ~ /^ok [0-9]+ refs_/)
				ok++
		} else if (line ~ /^not ok [0-9]+ /) {
			all++
			if (line ~ /^not ok [0-9]+ refs_/)
				bad++
		} else if (match(line, /^1\.\.[0-9]+/)) {
			want += substr(line, 4, RLENGTH - 3)
			told = 1
		}
	}
}
END { print ok + 0, bad + 0, all + 0, told ? want + 0 : "-" }' "$1"
