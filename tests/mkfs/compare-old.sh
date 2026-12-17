#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# compare-old.sh: spec 047 T029 [LAB]. For every Windows format capture of
# ReFS 3.1, 3.2 and 3.3 (the RE track's EXP folders on /mnt/vm, read only)
# the test build makes a volume of the same version, cluster size,
# partition size, label and integrity setting into a sparse file in TMPDIR,
# and compare-old.py compares the two through the reader (rb-tdump). The
# captures are expected values only, never a source of a value of mkfs.
#
# Usage: compare-old.sh BUILD_DIR [EXP_NUMBER...]
# Exit: 0 no fact difference on any present capture, 1 one or more, 77 no
# capture present.
set -u
B="${1:?build dir}"
shift
exp="${EXP_DIR:-/mnt/vm/linux-refs/exp}"
here=$(dirname "$0")
list=("$@")
if [[ ${#list[@]} == 0 ]]; then
	list=(405 422 439 $(seq 510 541) $(seq 543 548) 596 606 616 638 639 640
	      727 728 731 732 735 736 739 740 743 744 747 748 798 799 800 801
	      802 803)
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
bad=0 ok=0 seen=0
for n in "${list[@]}"; do
	d="$exp/EXP-$n"
	[[ -r $d/step00.raw && -r $d/meta.json ]] || continue
	seen=$((seen + 1))
	ver=$(jq -r .refs_version "$d/meta.json")
	cs=$(jq -r .cluster_size "$d/meta.json")
	size=$(jq -r .partition_size "$d/meta.json")
	label=$(jq -r '.format_options.label // ""' "$d/meta.json")
	integ=$(jq -r '.format_options.integrity // ""' "$d/meta.json")
	args=(-q -V "$ver" -c "$cs" --size "$size" --seed "$n" --no-check)
	[[ -n $label ]] && args+=(-L "$label")
	[[ $integ == on ]] && args+=(-I)
	rm -f "$tmp/v.img"
	if ! "$B/mkfs.refs.test" "${args[@]}" "$tmp/v.img" >"$tmp/mk" 2>&1; then
		echo "EXP-$n $ver $cs: mkfs refused: $(head -1 "$tmp/mk")"
		bad=$((bad + 1))
		continue
	fi
	if python3 "$here/compare-old.py" "$B/rb-tdump" "$tmp/v.img" \
		"$d/step00.raw" >"$tmp/out"; then
		ok=$((ok + 1))
		echo "EXP-$n $ver $cs $size: no fact difference ($(grep -E '^(gap|free):' "$tmp/out" | tr '\n' ' '))"
	else
		bad=$((bad + 1))
		echo "EXP-$n $ver $cs $size: FACT DIFFERENCES"
		sed -n '/^fact:/,/^gap:/p' "$tmp/out" | head -20
	fi
done
echo "compare-old: $ok without fact difference, $bad with, of $seen captures"
((seen)) || exit 77
((bad == 0))
