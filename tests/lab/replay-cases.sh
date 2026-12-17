#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# replay-cases.sh: the replay oracles of spec 041, sourced by
# tests/lab/itest-replay.sh and tests/kernel/replay-itest.sh: sets the
# array cases, one "name|image|kind|oracle" per image Windows replayed
# (kind: manifest, Windows' replayed manifest; image, Windows' replayed
# volume). Needs $cache (the lab cache) and $lab (the lab folder on
# /mnt/vm); images that are not there are left to the caller to skip.
# The 3.1 to 3.3 pairs of F-LOG-019's seventh pass (EXP-813 to EXP-827)
# are read from $lab/exp, else from the RE archive (REPLAY_ARCHIVE_DIR,
# default /mnt/vm/linux-refs-re-archive/exp, a link to the lab disk's
# re-archive/exp folder).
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
# F-LOG-019 seventh pass (W-9): 3.1 (EXP-813 to 817), 3.2 (818 to 822),
# 3.3 (823 to 827), each Windows' replay of its own cut
arch=${REPLAY_ARCHIVE_DIR:-/mnt/vm/linux-refs-re-archive/exp}
for e in $(seq 813 827); do
	d=$lab/exp/EXP-$e
	[[ -f $d/cut.raw ]] || d=$arch/EXP-$e
	cases+=("w9-$e|$d/cut.raw|image|$d/cut.replayed.raw")
done
# What an oracle cannot check, by case: the fact that says so. EXP-814
# (3.1, delete of large files) is "not checkable" (F-LOG-019 seventh
# pass): big\L121.bin, created by the window's last entries, keeps the
# runs its 0x06 records map past its size (allocated 82,837,504 for a
# 64 MiB file, rows 0x40 past the valid data, F-LOG-012), which Windows
# trimmed after its replay (as F-LOG-019's Q-119 runs saw, H); the same
# window logs that trim (a 0x07 of the tail past 64 MiB) for each of the
# other files when it was closed. The listing may differ only there
# (listing-compare.py --trimmed-alloc, the rule tests/review/q119-w11.sh
# applies to EXP-836); the data and refs-info --strict are still required.
declare -A nocheck=([w9-814]=F-LOG-019)
# Documented refusals of the read-write replay (--rw), by case: the rule
# that refuses it. 3.1 to 3.3 at every cluster size (beta4, RE 2026-12-16:
# Server 2016 fails on metadata outside the format-time container, cause
# open, also at 4 KiB with the container's checksum parity right): the
# writer places metadata pages only in the format-time metadata container
# (refs_alloc_open()). In these cuts Windows itself filled that container
# so far (0x18
# to 0x6B8 free clusters) that the replay's pages have no room there, so
# it refuses before writing anything; R1 (in memory, nothing written)
# still replays them. w9-813 and w9-816 are 3.1 at 4 KiB.
declare -A refuse_rw=([w9-813]=cont0 [w9-816]=cont0 [w9-818]=cont0
		      [w9-821]=cont0 [w9-826]=cont0)
