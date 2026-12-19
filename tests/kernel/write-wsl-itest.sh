#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# write-wsl-itest.sh: the kernel writer's beta5 paths (spec 018, 051, 052,
# F-WR-135) in the test VM: symlink(2) in Windows and LX form, mkfifo, a
# socket, mknod of device nodes (3.14; EOPNOTSUPP on 3.4 and 3.7),
# system.refs_reparse on an empty folder, system.refs_integrity, and
# fallocate punch and zero range on plain, sparse and integrity files
# (init.c wsl_checks()). Fresh volumes of 3.4, 3.7 and 3.14 at 4 KiB and
# 64 KiB; read back after a remount in the VM, then refs-info --check
# --strict on each image.
#
# Usage: tests/kernel/write-wsl-itest.sh BZIMAGE
# REFS_MODULE and REFS_APPEND pass through to run.sh; tools from REFS_TOOLS
# (default userspace/build). Exit status: 0 passed, 1 not.
set -uo pipefail
export VM_TIMEOUT=${VM_TIMEOUT:-1200}
bz=${1:?usage: write-wsl-itest.sh BZIMAGE}
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work wsltest.XXXXXX)
[[ -n ${KEEP_WORK:-} ]] || trap 'rm -rf "$work"' EXIT
args=()
names=()
for v in 3.4 3.7 3.14; do
	for c in 4096 65536; do
		n=v$v-c$c
		"$tools/mkfs.refs" -q -V "$v" -c "$c" --size $((1152 << 20)) \
			"$work/$n.raw" || { echo "write-wsl-itest: mkfs $n failed"; exit 1; }
		args+=("$work/$n.raw::rw=wsl${v/./}")
		names+=("$n")
	done
done
fail=0
"$repo/tests/kernel/run.sh" "$bz" "${args[@]}" | tee "$work/run.txt" || fail=1
grep -a "REFS-TEST: \(ok\|FAIL\) rwwsl\|REFS-INFO: rwwsl" "$(sed -n 's/.*(console: \(.*\))$/\1/p' "$work/run.txt" | head -1)" \
	>"${WSL_OUT:-$work/lines.txt}" 2>/dev/null
for n in "${names[@]}"; do
	img=$work/$n.raw
	if "$tools/refs-info" --check --strict "$img" >"$work/strict" 2>&1 &&
		grep -q "Clean payload: *yes" "$work/strict"; then
		echo "write-wsl-itest: $n.raw: strict clean, clean payload"
	else
		echo "write-wsl-itest: FAIL $n.raw: strict checker or payload"
		grep -v '^ ' "$work/strict" | grep -i -m8 -E 'error|fail|S[0-9]'
		fail=1
	fi
	"$tools/refs-ls" "$img" / 2>&1 | head -40 >"$work/ls-$n.txt"
	[[ -n ${KEEP_WORK:-} ]] && echo "write-wsl-itest: kept $work"
done
exit $fail
