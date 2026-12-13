#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-upgrade-man-test.sh: man/refs-upgrade.8 renders without warnings and
# its option list equals the one of "refs-upgrade --help" (spec 043 T048):
# every long option the help prints is in the page, and the hidden test
# options (--seed, --time, --stop-after) are not.
# Usage: refs-upgrade-man-test.sh BUILD_DIR
# Exit status: 0 all passed, 1 a test failed, 77 man is not installed.

set -euo pipefail

build=${1:?usage: refs-upgrade-man-test.sh BUILD_DIR}
here=$(cd "$(dirname "$0")" && pwd)
page=$here/../../man/refs-upgrade.8
fails=0

fail() {
	echo "refs-upgrade-man-test: FAIL: $*"
	fails=$((fails + 1))
}

command -v man >/dev/null 2>&1 || {
	echo "refs-upgrade-man-test: man not installed, skipped"
	exit 77
}

warn=$(MANWIDTH=80 man --warnings -l "$page" 2>&1 >/dev/null || true)
[[ -z "$warn" ]] || fail "man warnings: $warn"

text=$(MANWIDTH=200 man -l "$page" 2>/dev/null | col -bx)
grep -q "^NAME" <<<"$text" || fail "the page does not render"

opts=$("$build/refs-upgrade" --help | grep -o -- '--[a-z][a-z-]*' | sort -u)
[[ -n "$opts" ]] || fail "no long option in --help"
for o in $opts; do
	grep -qF -- "$o" <<<"$text" || fail "$o is in --help but not in the page"
done
for o in --seed --time --stop-after; do
	! grep -qF -- "$o" <<<"$text" || fail "hidden option $o is in the page"
	! grep -qF -- "$o" <<<"$("$build/refs-upgrade" --help)" ||
		fail "hidden option $o is in --help"
done

if ((fails)); then
	echo "refs-upgrade-man-test: $fails failed"
	exit 1
fi
echo "refs-upgrade-man-test: all passed"
