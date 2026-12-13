#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fuzz_wseq crash cuts with a torn checkpoint (2.2 gate, segment 4, w-fix11).
# A torn cut keeps the first sector of a checkpoint write (the new clock at
# +0x60) and leaves the rest of the slot old; only the self checksum makes
# the reader take the other copy (F-CKPT-002, F-CSUM-013). Built with
# REFS_FUZZING (checksums never reject) the harness read such a mix and the
# strict checker failed (S2 F-WR-015, S8 F-WR-034) on images that the
# kernel driver, refs-fuse and refs-info --strict read clean.
#  - the build rule of fuzz_wseq has no -DREFS_FUZZING;
#  - with clang and libFuzzer: fuzz_wseq, built as the gate builds it, runs
#    every regress-torn-ckpt-* input of fuzz/corpus/fuzz_wseq without a
#    finding.
# Exit: 0 pass, 1 a finding, 77 no clang (the build rule is still checked).
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/w11.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT

rule=$(make -s -n -B -C "$repo/userspace" B="$tmp/b" "$tmp/b/fuzz_wseq" 2>/dev/null |
	sed -e ':a' -e '/\\$/N; s/\\\n//; ta' | grep -e '-fsanitize=fuzzer')
if [[ -z $rule ]]; then
	echo "w11: no build rule of fuzz_wseq"
	exit 1
fi
if [[ $rule == *-DREFS_FUZZING* ]]; then
	echo "w11: fuzz_wseq is built with REFS_FUZZING (checksums never reject)"
	exit 1
fi
echo "w11: fuzz_wseq builds with the checksums on"

printf 'int LLVMFuzzerTestOneInput(const char *d, long n) { return 0; }\n' >"$tmp/probe.c"
clang -fsanitize=fuzzer,address -o "$tmp/probe" "$tmp/probe.c" 2>/dev/null || exit 77
if ! make -s -C "$repo/userspace" B="$tmp/b" "$tmp/b/fuzz_wseq" >"$tmp/build.log" 2>&1; then
	tail -20 "$tmp/build.log"
	exit 1
fi
mapfile -t inputs < <(find "$repo/fuzz/corpus/fuzz_wseq" -name 'regress-torn-ckpt-*' | sort)
((${#inputs[@]})) || { echo "w11: no regress-torn-ckpt inputs"; exit 1; }
rc=0
for f in "${inputs[@]}"; do
	if (cd "$tmp" && TMPDIR=$tmp "$tmp/b/fuzz_wseq" "$f") >"$tmp/run.log" 2>&1; then
		echo "w11: $(basename "$f"): pass"
	else
		echo "w11: $(basename "$f"): FAILED"
		tail -15 "$tmp/run.log"
		rc=1
	fi
done
exit "$rc"
