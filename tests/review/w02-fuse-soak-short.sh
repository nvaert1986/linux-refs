#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# W-02 (2.0.0-beta3 gate): refs-fuse read-write died with SIGSEGV as soon
# as stress-ng started in the fuse soak: FS_IOC_GETFLAGS (spec 090, lsattr)
# walked the stream of a file handle that had none (a read-write handle
# opens it at the first read, a commit closes it). A short run of the
# soak itself (tests/soak/fuse-soak.sh: stress-ng, then fio with
# verification, then the strict checker and the readers) on copies of the
# 3.4, 3.7 and 3.14 round trip seeds, through the build in $1; the full
# length soak stays a release gate step.
# REFS_SOAK_SEEDS: the round trip set (default the lab's roundtrip-2),
# REFS_SOAK_TIME: seconds per stage (default 15), REFS_SOAK_CPUS: the CPUs
# (default 12-19).
# Exit: 0 clean, 1 a failed check, 77 no seeds, refs-fuse, /dev/fuse,
# fusermount3, stress-ng or fio.
set -u
# the lab's content rules, not in the public source
[[ -f $(dirname "$0")/../lab/verify/labcontent.py ]] || { echo "no Windows lab files"; exit 77; }
root=$(cd "$(dirname "$0")/../.." && pwd)
B=${1:-userspace/build/test}
src=${REFS_SOAK_SEEDS:-/mnt/vm/linux-refs-w21/roundtrip-2}
for t in refs-fuse refs-info refs-extract; do
	[[ -x $B/$t ]] || exit 77
done
[[ -c /dev/fuse ]] || exit 77
for c in fusermount3 stress-ng fio; do
	command -v "$c" >/dev/null || exit 77
done
args=()
for v in 3.4 3.7 3.14; do
	[[ -f $src/$v-4k/seed.raw ]] || exit 77
	args+=("$src/$v-4k/seed.raw:$v")
done
B=$(cd "$B" && pwd)
tmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/w02-soak.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

REFS_TOOLS=$B "$root/tests/soak/fuse-soak.sh" --out "$tmp/out" \
	--time "${REFS_SOAK_TIME:-15}" --jobs 3 "${args[@]}" >"$tmp/log" 2>&1
rc=$?
cat "$tmp/log"
grep -h 'Segmentation fault' "$tmp/log" && rc=1
exit $((rc ? 1 : 0))
