#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# wfuzz.sh: the writer fuzzer (spec 044) on the E-cores: CPUs 12 to 19
# (WFUZZ_CPUS), nice 19, ionice idle, at most 8 workers (wfuzz.py checks).
# The arguments are wfuzz.py's (run, repro, step, corpus; --help).
# Scratch below --out: on /mnt/vm it must be mounted (refs_workvol_check).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=
prev=
for a in "$@"; do
	[[ $prev == --out ]] && out=$a
	prev=$a
done
if [[ $out == /mnt/vm/* ]]; then
	# shellcheck source=tests/kernel/workvol.sh
	. "$repo/tests/kernel/workvol.sh"
	refs_workvol_check wfuzz || exit 2
fi
exec taskset -c "${WFUZZ_CPUS:-12-19}" nice -n 19 ionice -c3 \
	python3 -I "$here/wfuzz.py" "$@"
