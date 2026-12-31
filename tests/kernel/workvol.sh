# SPDX-License-Identifier: GPL-2.0-only
# shellcheck shell=bash
#
# workvol.sh: sourced by every script that writes to the work volume
# /mnt/vm (VM work disks, logs, kernel builds, gate results, extracted
# trees). The work volume carries a marker file, /mnt/vm/.linux-refs-workvol
# (created once with touch). Without it nothing is written: an unmounted
# /mnt/vm would fill the root file system and hide the results under the
# volume once it is mounted (2026-11-23), and after a reboot the NVMe names
# can swap, so another partition can end up on /mnt/vm (the EFI partition,
# 2026-11-24). A machine where /mnt/vm is a plain directory gets the same
# marker in that directory.
#
# refs_workvol_check NAME [PATH...]: exits 2 with a message when a PATH (by
# default /mnt/vm) lies on /mnt/vm and /mnt/vm has no marker; paths
# elsewhere (moved there with the scripts' variables) pass.

refs_workvol_check() {
	local name=$1 p w=/mnt/vm src
	shift
	(($#)) || set -- "$w"
	for p in "$@"; do
		[[ $p == "$w" || $p == "$w"/* ]] || continue
		[[ -e $w/.linux-refs-workvol ]] && return 0
		if mountpoint -q "$w"; then
			src=$(findmnt -n -o SOURCE,FSTYPE "$w" 2>/dev/null)
			echo "$name: $w holds $src, which is not the work volume (no $w/.linux-refs-workvol)" >&2
			echo "$name: mount the work volume instead (by UUID: the NVMe names can change after a reboot)" >&2
		else
			echo "$name: $w is not mounted: mount the work volume first" >&2
			echo "$name: (if $w is meant to be a plain directory: touch $w/.linux-refs-workvol)" >&2
		fi
		exit 2
	done
	return 0
}

# refs_source_id REPO: a sum over the driver and the options of the test
# kernels in the work tree REPO, written into each kernel that is built from
# them (build-kernel.sh) and asked for by the release gate: all work trees
# share the kernels' folder, so a kernel there may hold another driver.
refs_source_id() {
	(cd "$1" && git ls-files -z -- fs/refs tests/kernel/config \
		tests/kernel/build-kernel.sh scripts/kernel-integrate.sh |
		xargs -0 sha256sum | sha256sum | cut -c1-16)
}
