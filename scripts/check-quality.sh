#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# check-quality.sh: quality gate for the C sources (spec 002, T010).
#   - checkpatch.pl --strict on every C source and header
#   - kernel-doc warnings on every C source and header
#   - an SPDX-License-Identifier in every source, header, script and Makefile
#   - sparse on the kernel module, when sparse is installed (make C=2)
#   - the tools and refs-fuse built once with link-time optimisation
#     (-O2 -flto=auto, as Arch packages and LTO users build them): gcc
#     sees across files there and warns where a normal build does not
# KDIR selects the kernel tree whose scripts are used.
#
# Exit status: 0 all checks pass, 1 a check failed.

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
KDIR="${KDIR:-/lib/modules/$(uname -r)/build}"
# The build directory may be the source tree itself or link to it.
if [[ -d "$KDIR/source" ]]; then
	ksrc=$(readlink -f "$KDIR/source")
else
	ksrc=$(readlink -f "$KDIR")
fi
fail=0

mapfile -t csrc < <(find fs userspace fuzz -name '*.[ch]' -not -path '*/build/*' \
	-not -name '*.mod.c' | sort)

echo "== checkpatch --strict (${#csrc[@]} files)"
# Documented per-file exceptions (nothing else is ignored):
#   fs/refs/refs_env.h       defines the kernel type names and __printf() for
#                            userspace from <stdint.h> and the compiler
#                            attribute: PREFER_KERNEL_TYPES,
#                            PREFER_DEFINED_ATTRIBUTE_MACRO
#   userspace/kunit/test.h   kunit_test_suite() pastes its argument into a
#                            function name (as the kernel's KUnit does), so
#                            it cannot be parenthesised: MACRO_ARG_PRECEDENCE
#   fuzz/*.c                 libFuzzer prescribes the entry point name
#                            LLVMFuzzerTestOneInput: CAMELCASE
#   userspace/tools/*.c,     print u64 with the C99 <inttypes.h> macros
#   userspace/refs_tool.c    PRIu64/PRIx64/PRIu32: CAMELCASE
#   userspace/refs_codec.c,  libzstd's API names (ZSTD_createDCtx, ...),
#   userspace/refs_qcow2.c   and zlib's (inflateInit2, ...): CAMELCASE
#   userspace/tests/refs_efs_key_test.c  OpenSSL's API names
#                            (X509_get_serialNumber, ...): CAMELCASE
#   userspace/tools/refs-extract.c  also ENOSYS: renameat2() returns it
#                            where the call is missing (seccomp, gVisor,
#                            WSL1), the one meaning checkpatch allows, but
#                            it flags every use (review R3)
run_checkpatch() {
	"$ksrc/scripts/checkpatch.pl" --strict --no-tree --terse --show-types "$@" 2>&1 |
		grep -E ':[0-9]+: (ERROR|WARNING|CHECK):' || true
}
cp_out=""
for f in "${csrc[@]}"; do
	case "$f" in
	fs/refs/refs_env.h)
		cp_out+=$(run_checkpatch --ignore PREFER_KERNEL_TYPES,PREFER_DEFINED_ATTRIBUTE_MACRO -f "$f") ;;
	userspace/kunit/test.h)
		cp_out+=$(run_checkpatch --ignore MACRO_ARG_PRECEDENCE -f "$f") ;;
	userspace/tools/refs-extract.c)
		cp_out+=$(run_checkpatch --ignore CAMELCASE,ENOSYS -f "$f") ;;
	fuzz/*.c | userspace/tools/*.c | userspace/refs_tool.c | \
	userspace/refs_codec.c | userspace/refs_qcow2.c | \
	userspace/tests/refs_efs_key_test.c)
		cp_out+=$(run_checkpatch --ignore CAMELCASE -f "$f") ;;
	*)
		cp_out+=$(run_checkpatch -f "$f") ;;
	esac
done
if [[ -n "$cp_out" ]]; then
	echo "$cp_out"
	fail=1
else
	echo "clean"
fi

echo "== kernel-doc"
kd_out=$("$ksrc/scripts/kernel-doc" -none -Wall "${csrc[@]}" 2>&1)
if [[ -n "$kd_out" ]]; then
	echo "$kd_out"
	fail=1
else
	echo "clean"
fi

echo "== SPDX"
mapfile -t allsrc < <(find fs userspace fuzz scripts -type f \
	\( -name '*.[ch]' -o -name '*.sh' -o -name '*.py' -o -name 'Makefile' \
	-o -name 'Kbuild' \) -not -path '*/build/*' -not -name '*.mod.c' | sort)
allsrc+=(Makefile)
missing=$(grep -L 'SPDX-License-Identifier: GPL-2.0-only' "${allsrc[@]}" || true)
if [[ -n "$missing" ]]; then
	echo "missing or different SPDX line:"
	echo "$missing"
	fail=1
else
	echo "clean (${#allsrc[@]} files)"
fi

echo "== mkfs test build"
# spec 040: the test build of mkfs.refs (userspace/tests/refs_mkfs_testvals.c:
# test options and the MKFSTEST marker) is never in the library a shipped
# tool links, and the test tool is never installed
tv_out=$(grep -nE '^(LIB_SRC|LIB_EXTRA_W|CORE_SRC)[^#]*testvals' userspace/Makefile || true)
# (the gate script below, which make test runs too, is no build of it)
tv_out+=$(grep -nE 'mkfs\.refs\.test|testvals' Makefile packaging -r 2>/dev/null |
	grep -v 'tests/mkfs/testvals-gate\.sh' || true)
if [[ -n "$tv_out" ]]; then
	echo "the mkfs test build reaches a shipped build:"
	echo "$tv_out"
	fail=1
else
	echo "clean"
fi
# spec 047 T026: the entries of the test values file (with their gap IDs) are
# in no shipped binary and no shipped source (exit 77: no test build yet)
tests/mkfs/testvals-gate.sh userspace/build || [[ $? == 77 ]] || fail=1

echo "== manual pages"
# man --warnings (groff) and mandoc's lint on every page (spec 006 FR-041)
man_out=""
for f in man/*.1 man/*.5 man/*.8; do
	man_out+=$(LC_ALL=C.UTF-8 MANWIDTH=80 man --warnings=all -l "$f" 2>&1 >/dev/null)
	if command -v mandoc >/dev/null; then
		man_out+=$(mandoc -T lint -W warning "$f" 2>&1)
	fi
done
if [[ -n "$man_out" ]]; then
	echo "$man_out"
	fail=1
else
	echo "clean ($(ls man/*.1 man/*.5 man/*.8 | wc -l) pages)"
fi

echo "== sparse"
if command -v sparse >/dev/null; then
	# Only findings in our own files count. Older sparse releases (0.6.4)
	# misread newer kernel headers and warn inside them; those lines are
	# counted and shown as a note, not as failures. The build includes the
	# KUnit tests (REFS_KUNIT=y): sparse checks them too, and the refs.ko
	# left behind is the test module that scripts/kunit-host.sh expects.
	sp_all=$(make -s -C "$KDIR" M="$PWD/fs/refs" C=2 REFS_KUNIT=y modules 2>&1 |
		grep -E 'warning|error' || true)
	sp_out=$(grep -v "^$ksrc/" <<<"$sp_all" | grep -v '^$' || true)
	sp_hdr=$(grep -c "^$ksrc/" <<<"$sp_all" || true)
	if [[ -n "$sp_out" ]]; then
		echo "$sp_out"
		fail=1
	else
		echo "clean ($(sparse --version 2>&1); $sp_hdr warnings inside kernel headers ignored)"
	fi
else
	echo "skipped (emerge dev-util/sparse to enable)"
fi

echo "== LTO build"
# 1.5.0: the Arch package build (LTO by default) failed on a warning a
# normal build never shows; build directory userspace/build/lto (ignored)
# without the caller's MAKEFLAGS: make -jN quality made make itself warn
lto_out=$(env -u MAKEFLAGS -u MFLAGS make -s -C userspace -j"$(nproc)" \
	B=build/lto CFLAGS="-O2 -flto=auto" LDFLAGS="-flto=auto" tools 2>&1 | grep -E 'warning|error' || true)
if [[ -n "$lto_out" ]]; then
	echo "$lto_out" | head -20
	fail=1
else
	echo "clean ($(gcc -dumpfullversion 2>/dev/null || echo cc), -O2 -flto=auto)"
fi

((fail)) && echo "RESULT: FAILED" || echo "RESULT: OK"
exit "$fail"
