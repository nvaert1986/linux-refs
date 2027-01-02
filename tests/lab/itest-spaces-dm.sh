#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# itest-spaces-dm.sh: ReFS on Storage Spaces through dm-sspaces (spec 020
# T003). Every lab pool of linux-storage-spaces (the degraded and replaced
# pools also with their stale member) has its member images attached
# read-only to a test VM; the init sets each space up with sspaces-setup,
# maps its ReFS partition and walks it with the kernel driver; run.sh
# compares every listing with the pool's manifest. As many spaces per VM
# as 24 member disks allow.
#
# Usage: tests/lab/itest-spaces-dm.sh [VARIANT...]
#   VARIANT  a device-mapper build of tests/kernel/build-kernel.sh (with
#            SSPACES_DIR), as VERSION-KIND (default: 6.18.x-builtin
#            6.18.x-module 6.18.x-kasan 7.3.x-builtin; the folder is
#            VERSION-KIND-dm); module builds load fs/refs/refs.ko
#   SSPACES_DIR (default ~/Projects/linux-storage-spaces), SSPACES_CACHE;
#   REFS_KERNEL_DIR as for build-kernel.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
# shellcheck source=tests/kernel/kernels.sh
. tests/kernel/kernels.sh
export SSPACES_DIR=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces}
dir=${SSPACES_CACHE:-/mnt/vm/linux-storage-spaces/cache}/spaces
work=${SSPACES_WORK:-/mnt/vm/linux-storage-spaces/work}/refs-dm
kernels=${REFS_KERNEL_DIR:-/mnt/vm/linux-refs-kernels}/build
variants=("$@")
[ ${#variants[@]} -eq 0 ] &&
	variants=("$REFS_K618-builtin" "$REFS_K618-module" "$REFS_K618-kasan" "$REFS_K73-builtin")
mkdir -p "$work"
fails=0

# 1. the spaces, packed into VMs of at most 24 member disks
batches=0
members=25
add() {	# NAME MANIFEST DISKS...
	local line="$1 $2" n=$(($# - 2))
	shift 2
	if ((members + n > 24)); then
		batches=$((batches + 1))
		: >"$work/spaces-$batches.txt"
		members=0
	fi
	echo "$line $*" >>"$work/spaces-$batches.txt"
	members=$((members + n))
}
rm -f "$work"/spaces-*.txt
for p in "$dir"/pool[0-9][0-9][0-9]; do
	n=${p##*/}
	disks=("$p"/disk*.raw)
	stale=("$p"/stale-disk*.raw)
	# refused by design, as in itest-spaces.sh: a mirror's dirty regions
	# after a power cut (POOL-030), a pool with two spaces (POOL-032)
	why=$("$SSPACES_DIR/build/sspaces-setup" --table "${disks[@]}" 2>&1 >/dev/null)
	if grep -q "dirty regions; its copies may differ\|choose one with --space\|more than one virtual disk" <<<"$why"; then
		echo "skip $n: refused by sspaces-setup: $why"
		continue
	fi
	add "$n" "$p/manifest.json" "${disks[@]}"
	[ -e "${stale[0]}" ] &&
		add "$n-stale" "$p/manifest.json" "${disks[@]}" "${stale[@]}"
done
echo "itest-spaces-dm: $(cat "$work"/spaces-*.txt | wc -l) spaces in $batches VMs"

# 2. every kernel variant
for v in "${variants[@]}"; do
	kb=$kernels/$v-dm
	# 900 s per VM as tests/kernel/lab-pass.sh and itest-spaces-kernel.sh:
	# the KASAN kernel runs the KUnit suites (about 280 s in 2.0) first
	env=(VM_TIMEOUT=1800)
	[[ $v == *-module ]] && env+=(REFS_MODULE="$kb/fs/refs/refs.ko")
	[[ $v == *-kasan ]] && env+=(REFS_APPEND="panic_on_warn=1")
	for ((b = 1; b <= batches; b++)); do
		if env "${env[@]}" REFS_SPACES="$work/spaces-$b.txt" \
			REFS_LOG_DIR="$work/logs-$v-$b" \
			tests/kernel/run.sh "$kb/arch/x86/boot/bzImage" \
			>"$work/$v-$b.log" 2>&1; then
			echo "ok   $v: VM $b ($(grep -c ': ok\|: [0-9]* entries' "$work/$v-$b.log") spaces)"
		else
			echo "FAIL $v: VM $b (log $work/$v-$b.log)"
			grep -E "FAIL|BUG|KASAN|run:" "$work/$v-$b.log" | head -8 |
				sed 's/^/     /'
			fails=$((fails + 1))
		fi
	done
done
echo "itest-spaces-dm: $fails failures"
[ "$fails" -eq 0 ]
