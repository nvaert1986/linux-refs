#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# replay-cases.sh: the replay oracles of spec 041, sourced by
# tests/lab/itest-replay.sh and tests/kernel/replay-itest.sh: sets the
# array cases, one "name|image|kind|oracle" per image Windows replayed
# (kind: manifest, Windows' replayed manifest; image, Windows' replayed
# volume). Needs $cache (the lab cache) and $lab (the lab folder on
# /mnt/vm); images that are not there are left to the caller to skip.
# shellcheck disable=SC2034,SC2154
cases=()
for raw in "$cache"/unclean/exp04[4-6]_*.raw; do
	name=$(basename "$raw" .raw)
	cases+=("$name|$raw|manifest|$cache/replayed/$name.replayed.manifest.json")
done
for v in 34 37 314; do
	for k in base mid tail; do
		d=$lab/q22dm/dm$v-$k
		cases+=("dm$v-$k|$d.src.raw|manifest|$d.m1.manifest.json")
	done
done
for e in 235 242 249; do
	d=$lab/trep/EXP-$e
	cases+=("trep$e|$d/cut.raw|image|$d/trep.after.raw")
done
# an empty window (F-WR-062 "An empty window")
cases+=("ew34|$lab/suff22/up2/ew34.raw|image|$lab/suff22/up2/ew34.after.raw")
for g in g16n34 g16n37 g16n314 g16u314; do
	d=$lab/suff22/g16/$g
	cases+=("$g|$d.cut.raw|image|$d.after.raw")
done
for g in g16n34 g16n37 g16n314; do
	d=$lab/suff22/g16/$g
	cases+=("$g-disc|$d.cut.raw|image|$d.disc.raw")
done
