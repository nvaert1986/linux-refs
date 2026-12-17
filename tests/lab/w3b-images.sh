#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046 W-3b: test-build images with dense 0x120 stream table leaves for
# the Windows acceptance test (Server 2016 for 3.1, Windows 10 1703 for
# 3.2; F-WR-131 W-3b "the acceptance test with writer images stays
# open"). Each image is a copy of Windows' own fresh format (the RE's
# EXP-851 to EXP-854 step00) with pairs of files made by alternate
# one-cluster appends (eNNNN and fNNNN, NNNN extents each), written by
# refs-wstep (the shipped build writes them since the W-3b lift). Every image is checked with refs-info
# --strict and its stream tables are listed (rb-tdump --stream).
#
# Usage: w3b-images.sh OUT_DIR
set -eu
out=${1:?usage: w3b-images.sh OUT_DIR}
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
B=$repo/userspace/build
mkdir -p "$out"
gen() {
	local cs=$1 n i
	shift
	for n in "$@"; do
		printf 'create\t/e%04d\t0\ts\ncreate\t/f%04d\t0\ts\n' "$n" "$n"
		for i in $(seq 1 "$n"); do
			printf 'append\t/e%04d\t%d\ts\nappend\t/f%04d\t%d\ts\n' \
				"$n" "$cs" "$n" "$cs"
		done
		printf 'commit\n'
	done
	printf 'sync\n'
}
one() {
	local name=$1 exp=$2 cs=$3 f
	shift 3
	gen "$cs" "$@" > "$out/$name.ops"
	rm -rf "$out/$name.run" "$out/$name.raw"
	"$B/refs-wstep" --image "$X/$exp/step00.raw" \
		--ops "$out/$name.ops" --out "$out/$name.run" \
		--save-image "$out/$name.raw" > "$out/$name.log" 2>&1
	if grep -q '"errno":[1-9]' "$out/$name.run/ops.json"; then
		echo "$name: an operation failed" >&2
		return 1
	fi
	"$B/refs-info" --strict "$out/$name.raw" > "$out/$name.strict.txt" 2>&1
	{
		for f in "$@"; do
			printf '/e%04d\n' "$f"
			"$B/rb-tdump" "$out/$name.raw" --stream "$(printf '/e%04d' "$f")"
		done
	} > "$out/$name.tables.txt"
	"$B/refs-ls" -l "$out/$name.raw" / > "$out/$name.manifest.txt"
	for f in "$@"; do
		for p in e f; do
			printf '%s  /%s%04d\n' "$("$B/refs-cat" "$out/$name.raw" \
				"$(printf '/%s%04d' "$p" "$f")" | sha256sum | cut -c1-64)" \
				"$p" "$f"
		done
	done > "$out/$name.content.sha256"
	rm -rf "$out/$name.run"
}
one w3b-3.1-4k EXP-851 4096 6 40 100 200 400 1000
one w3b-3.2-4k EXP-852 4096 6 40 100 200 400 1000
one w3b-3.1-64k EXP-853 65536 6 100 250
one w3b-3.2-64k EXP-854 65536 6 100 250
