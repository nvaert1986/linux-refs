#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046 SC-006, T003: no writer file tests the version for 4 (minor, or since
# spec 057 the key: vkey, refs_wver_key(v)) for a
# record, namespace or allocator rule; those ask the version's record form
# (refs_wver_rf34()) or its table row. Allowed: the per-version tables
# (refs_wver.c, refs_wpolicy_allow.c, refs_alloc_cls.c) and the code that
# only runs on a 3.4 source or a format (refs-upgrade's conversions in
# refs_wconv.c, refs_wckpt.c and refs_alloc_map.c' refs_alloc_upg_rows();
# mkfs in refs_alloc_fmt.c, refs_alloc_sum.c, refs_alloc_row.c'
# refs_arow_make_bitmap()). The check runs on a planted copy first.
# Exit: 0 pass, 1 a finding.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
allowed=" refs_wver.c refs_wpolicy_allow.c refs_alloc_cls.c refs_wconv.c refs_wckpt.c refs_alloc_map.c refs_alloc_fmt.c refs_alloc_sum.c refs_alloc_row.c "
re='(minor|vkey|refs_wver_key\([^()]*\))[[:space:]]*[!=]=[[:space:]]*4([^0-9x]|$)'

# the writer's files: refs_w*.c and refs_alloc*.c of one folder
check() {
	local dir=$1 f bad=0

	for f in "$dir"/refs_w*.c "$dir"/refs_alloc*.c; do
		[[ -f $f ]] || continue
		[[ $allowed == *" ${f##*/} "* ]] && continue
		if grep -nE "$re" "$f"; then
			echo "$f: a version test outside the tables" >&2
			bad=1
		fi
	done
	return $bad
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/s046g.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
for t in 'minor == 4' 'vkey == 4' 'refs_wver_key(v) != 4'; do
	cp "$repo"/fs/refs/refs_wns.c "$tmp"/
	printf '\nstatic int planted(void)\n{\n\treturn %s;\n}\n' "$t" \
		>> "$tmp"/refs_wns.c
	if check "$tmp" > /dev/null 2>&1; then
		echo "s046-minor-gate: the planted $t was not found" >&2
		exit 1
	fi
done
check "$repo"/fs/refs || exit 1
exit 0
