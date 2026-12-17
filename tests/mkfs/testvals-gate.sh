#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# testvals-gate.sh: the test values file of mkfs.refs
# (userspace/tests/refs_mkfs_testvals.c) and the grep gate of spec 040 T045,
# extended (spec 047 T026):
#  - every entry of refs_mkfs_testvals_table names its gap ID;
#  - the test build (mkfs.refs.test) holds every id and value of the table;
#  - no shipped binary (every tool of the build directory that is not a test
#    build, a fuzzer or a sanitizer build, and librefs.a) holds any of them;
#  - no source of a shipped build (userspace/*.c, *.h, tools/, the core)
#    names them;
#  - the detector itself finds a needle in a binary that carries one.
#
# Usage: testvals-gate.sh [build dir, default userspace/build]
# Exit status: 0 all passed, 1 a test failed, 77 no test build.

set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
B="${1:-$repo/userspace/build}"
src=$repo/userspace/tests/refs_mkfs_testvals.c
tmp=$(mktemp -d "${TMPDIR:-/tmp}/testvals-gate.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fails=0

fail() {
	echo "testvals-gate: FAIL: $*"
	fails=$((fails + 1))
}

[[ -x "$B/mkfs.refs.test" ]] || { echo "testvals-gate: $B/mkfs.refs.test not built"; exit 77; }

# the table: "gap<TAB>id<TAB>value" per entry (the MARKER macro resolved)
python3 -I - "$src" > "$tmp/table" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
macros = dict(re.findall(r'#define\s+(\w+)\s+"([^"]*)"', text))
body = text.split("refs_mkfs_testvals_table[] = {", 1)[1].split("};", 1)[0]
for m in re.finditer(r'\{\s*"([^"]*)"\s*,\s*"([^"]*)"\s*,\s*(NULL|"[^"]*"|\w+)\s*\}', body):
    v = m.group(3)
    v = "" if v == "NULL" else v.strip('"') if v.startswith('"') else macros[v]
    print(f"{m.group(1)}\t{m.group(2)}\t{v}")
PY
[[ -s "$tmp/table" ]] || fail "no entries read from the table"
: > "$tmp/needles"
while IFS=$'\t' read -r gap id value; do
	[[ $gap =~ ^([0-9]{3}-T[0-9]{3}|F-[A-Z]+-[0-9]{3}|M-[0-9]+)$ ]] ||
		fail "entry $id: no valid gap ID ('$gap')"
	[[ -n $id ]] && echo "$id" >> "$tmp/needles"
	[[ -n $value ]] && echo "$value" >> "$tmp/needles"
done < "$tmp/table"
sort -u -o "$tmp/needles" "$tmp/needles"
nneedles=$(wc -l < "$tmp/needles")

# the test build holds all of them
while read -r n; do
	grep -aq -- "$n" "$B/mkfs.refs.test" || fail "the test build has no '$n'"
done < "$tmp/needles"

# the detector: a file with a needle is found, a file without is not
head -1 "$tmp/needles" > "$tmp/probe-yes"
echo none > "$tmp/probe-no"
grep -aqFf "$tmp/needles" "$tmp/probe-yes" || fail "the detector missed a needle"
! grep -aqFf "$tmp/needles" "$tmp/probe-no" || fail "the detector found a needle in a clean file"

# shipped binaries: everything in the build directory that is not a test
# build, a fuzzer, a sanitizer build or a directory
nfiles=0
for f in "$B"/*; do
	[[ -f "$f" ]] || continue
	case "${f##*/}" in
	*.test | *-asan | fuzz_* | fuzz-image | refs-kunit | dbg*) continue ;;
	esac
	nfiles=$((nfiles + 1))
	if grep -aqFf "$tmp/needles" "$f"; then
		fail "a shipped build holds a test value: $f: $(grep -aoFf "$tmp/needles" "$f" | head -1)"
	fi
done
((nfiles)) || fail "no shipped binary found in $B"

# sources of the shipped build and the packaging
# (a string literal that holds a needle; a comment may name it)
sed 's/[][\\.*^$/]/\\&/g; s/^/"[^"]*/' "$tmp/needles" > "$tmp/patterns"
hits=$(grep -rnf "$tmp/patterns" "$repo/userspace" "$repo/packaging" \
	--include='*.c' --include='*.h' --include='*.in' --include='*.spec' \
	--include='*.install' --include='control' --include='PKGBUILD' \
	--exclude-dir=tests --exclude-dir=build --exclude-dir=fuzz 2>/dev/null || true)
[[ -z "$hits" ]] || fail "a source of a shipped build names a test value: $(head -2 <<<"$hits")"

# the gate fails on a shipped binary that holds a test value (a copy of the
# test build stands in for a shipped tool)
if [[ -z "${TESTVALS_GATE_INNER:-}" ]]; then
	mkdir "$tmp/bad"
	cp "$B/mkfs.refs.test" "$tmp/bad/mkfs.refs.test"
	cp "$B/mkfs.refs.test" "$tmp/bad/mkfs.refs"
	if TESTVALS_GATE_INNER=1 "$0" "$tmp/bad" > "$tmp/inner.txt" 2>&1; then
		fail "the gate passed a shipped tool that holds test values"
	fi
fi

echo "testvals-gate: $(wc -l < "$tmp/table") entries, $nneedles needles, $nfiles shipped binaries, $fails failed"
((fails == 0))
