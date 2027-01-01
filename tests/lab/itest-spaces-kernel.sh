#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# itest-spaces-kernel.sh: the kernel driver on ReFS on Storage Spaces
# (spec 019 T002). Every lab pool of linux-storage-spaces (and the
# degraded and replaced pools also with their stale member) is served by
# its sspaces-export over nbd and copied with qemu-img into a sparse image,
# which is what the kernel driver reads on /dev/nbdX; tests/kernel/run.sh
# then attaches the images read-only to a test VM, mounts and walks each
# volume with the driver and compares it with the pool's manifest.
#
# Usage: tests/lab/itest-spaces-kernel.sh [VARIANT...]
#   VARIANT  a build of tests/kernel/build-kernel.sh, as VERSION-KIND
#            (default: 6.18.x-builtin 6.18.x-module 6.18.x-kasan
#            7.3.x-builtin); module builds load fs/refs/refs.ko
#   SSPACES_DIR, SSPACES_CACHE as for itest-spaces.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
# shellcheck source=tests/kernel/kernels.sh
. tests/kernel/kernels.sh
ss=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces}
dir=${SSPACES_CACHE:-/mnt/vm/linux-storage-spaces/cache}/spaces
work=${SSPACES_WORK:-/mnt/vm/linux-storage-spaces/work}/refs-kernel
kernels=${REFS_KERNEL_DIR:-/mnt/vm/linux-refs-kernels}/build
sock=$(mktemp -u "${XDG_RUNTIME_DIR:-/tmp}/refs-spaces-XXXXXX.sock")
variants=("$@")
[ ${#variants[@]} -eq 0 ] &&
	variants=("$REFS_K618-builtin" "$REFS_K618-module" "$REFS_K618-kasan" "$REFS_K73-builtin")
mkdir -p "$work"
fails=0

# 1. the spaces over nbd, into images (once for every kernel)
args=()
export_one() {	# NAME MANIFEST DISKS...
	local name=$1 man=$2 img=$work/$1.img pid i
	shift 2
	rm -f "$img" "$sock"
	"$ss/build/sspaces-export" --socket "$sock" --once "$@" 2>"$work/export.err" &
	pid=$!
	for i in $(seq 20); do [ -S "$sock" ] && break; sleep 0.5; done
	if qemu-img convert -f raw -O raw "nbd+unix:///?socket=$sock" \
		"$img" 2>/dev/null; then
		args+=("$img::manifest=$man")
	elif grep -q "(Q-0\|outside the facts\|dirty regions; its copies may differ\|choose one with --space" "$work/export.err"; then
		# refused by design (as in itest-spaces.sh): POOL-030's dirty
		# region, POOL-032's two spaces
		echo "skip $name: refused by sspaces-export: $(head -1 "$work/export.err")"
		kill "$pid" 2>/dev/null
	else
		echo "itest-spaces-kernel: FAIL export of $name"
		fails=$((fails + 1))
		kill "$pid" 2>/dev/null
	fi
	wait "$pid" 2>/dev/null
}
for p in "$dir"/pool[0-9][0-9][0-9]; do
	n=${p##*/}
	disks=("$p"/disk*.raw)
	stale=("$p"/stale-disk*.raw)
	export_one "$n" "$p/manifest.json" "${disks[@]}"
	[ -e "${stale[0]}" ] &&
		export_one "$n-stale" "$p/manifest.json" "${disks[@]}" "${stale[@]}"
done
echo "itest-spaces-kernel: ${#args[@]} spaces exported"

# 2. every kernel variant, 18 images per VM
for v in "${variants[@]}"; do
	bz=$kernels/$v/arch/x86/boot/bzImage
	# 900 s per VM as tests/kernel/lab-pass.sh: the KASAN kernel runs the
	# KUnit suites (about 280 s in 2.0) before the 18 images
	env=(VM_TIMEOUT=900)
	[[ $v == *-module ]] && env+=(REFS_MODULE="$kernels/$v/fs/refs/refs.ko")
	[[ $v == *-kasan ]] && env+=(REFS_APPEND="panic_on_warn=1")
	for ((i = 0; i < ${#args[@]}; i += 18)); do
		if env "${env[@]}" tests/kernel/run.sh "$bz" \
			"${args[@]:i:18}" >"$work/$v-$i.log" 2>&1; then
			echo "ok   $v: spaces $i to $((i + 17))"
		else
			echo "FAIL $v: spaces $i to $((i + 17)) (log $work/$v-$i.log)"
			grep -E "FAIL|BUG|KASAN" "$work/$v-$i.log" | head -5 |
				sed 's/^/     /'
			fails=$((fails + 1))
		fi
	done
done
rm -f "$work"/*.img
echo "itest-spaces-kernel: $fails failures"
[ "$fails" -eq 0 ]
