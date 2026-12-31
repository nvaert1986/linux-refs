#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# The version number in every file that has one. The first
# line of RELEASE-NOTES.md decides ("# linux-refs VERSION ..."); the tools
# (userspace/Makefile), the module (MODULE_VERSION) and every page in man/
# follow it. Nothing is committed.
#
# Usage: scripts/set-version.sh [--check] [DIR]	(make set-version, check-version)
# --check: change nothing. DIR: the source tree (default this one).
# Exit status: 0 all the same, 1 they differ, 2 usage.
set -uo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/gate-ready.sh
. "$repo/scripts/gate-ready.sh"
check=0
[[ ${1:-} == --check ]] && { check=1; shift; }
(($# < 2)) && [[ ${1:-} != -* ]] ||
	{ echo "usage: set-version.sh [--check] [DIR]" >&2; exit 2; }
cd "${1:-$repo}" || exit 2

if ((!check)); then
	v=$(sed -n '1s/^# linux-refs \([^ ]*\) .*/\1/p' RELEASE-NOTES.md)
	[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+[0-9]+)?$ ]] ||
		{ echo "RELEASE-NOTES.md: no version in the first line"; exit 1; }
	sed -i "s/^VERSION ?= .*/VERSION ?= $v/" userspace/Makefile &&
		sed -i "s/^MODULE_VERSION(\".*\");\$/MODULE_VERSION(\"$v\");/" \
			fs/refs/refs_module.c &&
		sed -i "s/^\(\.TH .*\"linux-refs \)[^\"]*\"/\1$v\"/" man/*.[1-8] || exit 1
fi
# read back: a line in another form was not changed and shows here
versions_agree . || exit 1
echo "version $(sed -n 's/^VERSION ?= //p' userspace/Makefile) everywhere"
