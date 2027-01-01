#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# mkfs-1x-kernel.sh - spec 059: the kernel driver writes on new ReFS 1.1 and
# 1.2 volumes of mkfs.refs
#
# Usage: mkfs-1x-kernel.sh BZIMAGE DIR [CUTS]
#
# Per version five volumes: 512 MiB, 3 GiB, 100 GiB, 3 GiB with 4096-byte sectors
# and 3 GiB with integrity and a label. On each a run of 80 operations in the
# test VM (kernel-crash.sh), then CUTS power cuts of it (default 40), each
# checked by the strict checker and the reader. DIR/NAME stays only when the
# volume failed. Exit status: 0 all passed, 1 one failed, 2 usage or setup.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
mkfs=$repo/userspace/build/mkfs.refs

[[ $# -ge 2 && -f $1 ]] || { sed -n '/^# Usage:/,/^# volume/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
bz=$1 cuts=${3:-40}
mkdir -p "$2" && dir=$(cd "$2" && pwd) || exit 2
[[ -x $mkfs ]] || { echo "mkfs-1x-kernel: $mkfs: not built" >&2; exit 2; }

bad=0
while read -r name ver size opts; do
	d=$dir/$name
	rm -rf -- "${d:?}"
	mkdir -p "$d" || exit 2
	read -ra o <<<"$opts"
	truncate -s "$size" "$d/new.img"
	if "$mkfs" -q -V "$ver" "${o[@]}" "$d/new.img" &&
		"$here/w21/cut-accept.sh" "$d" -- env \
		REFS_APPEND=panic_on_warn=1 "$here/w21/kernel-crash.sh" "$bz" \
		--image "$d/new.img" --version "$ver" --cuts "$cuts" \
		--seed 1 --ops 80 --out "$d" </dev/null >"$dir/$name.log" 2>&1; then
		echo "ok   $name: $(tail -1 "$dir/$name.log" | cut -c1-150)"
		rm -rf -- "${d:?}"
	else
		echo "FAIL $name: $(tail -1 "$dir/$name.log" | cut -c1-200)"
		bad=1
	fi
done <<'LIST'
1.1-512m 1.1 512M
1.1-3g 1.1 3G
1.1-100g 1.1 100G
1.1-3g-4kn 1.1 3G --sector-size 4096
1.1-3g-integ 1.1 3G -L KernelVolume -I
1.2-512m 1.2 512M
1.2-3g 1.2 3G
1.2-100g 1.2 100G
1.2-3g-4kn 1.2 3G --sector-size 4096
1.2-3g-integ 1.2 3G -L KernelVolume -I
LIST
exit $bad
