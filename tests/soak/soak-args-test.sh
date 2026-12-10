#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# soak-args-test.sh: the fio job of the soak runs (tests/soak/soak-args.sh)
# gives each of its two jobs a file of its own, also when fio runs in a
# folder that holds the soak runs' folder layout (soak/fio, as the mount
# root of the kernel soak does). Regression: with the job name "soak" fio
# took the folder of that name as a reason to use the job name as the
# file of both jobs, and their verify reads raced each other's writes.
# Exit 0 pass, 1 fail, 77 skipped (no fio).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/soak/soak-args.sh
. "$here/soak-args.sh"
command -v fio >/dev/null || { echo "soak-args-test: no fio, skipped"; exit 77; }
t=$(mktemp -d) || exit 1
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/soak/fio"
mapfile -t a < <(soak_fio "$t/soak/fio" 1 1234)
(cd "$t" && fio "${a[@]}" --size=1M --thread) >"$t/fio.log" 2>&1 ||
	{ echo "soak-args-test: fio failed"; tail -5 "$t/fio.log"; exit 1; }
n=$(find "$t/soak/fio" -type f | wc -l)
[[ $n -eq 2 ]] || { echo "soak-args-test: $n files, want 2"; exit 1; }
soak_fio_files "$t/fio.log" || { echo "soak-args-test: layout lines"; exit 1; }
echo "soak-args-test: pass"
