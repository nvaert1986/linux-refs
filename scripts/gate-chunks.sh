# SPDX-License-Identifier: GPL-2.0-only
# shellcheck shell=bash
#
# gate-chunks.sh: which chunks of the kernel campaign (campaign.sh, 24
# images each: first the corpus inputs, then the mutated volumes) a part of
# release-gate.sh runs. Sourced by release-gate.sh and by
# tests/tools/gate-chunks-test.sh.

GATE_CHUNK=24	# campaign.sh CHUNK

# chunks_of N TOTAL: the range of segment N of SEGMENTS (default 4) in a
# campaign of TOTAL images; the segments together run every chunk once
chunks_of() {
	local n=$1 total=$2 seg=${SEGMENTS:-4} nch first last
	nch=$(((total + GATE_CHUNK - 1) / GATE_CHUNK))
	first=$(((n - 1) * nch / seg))
	last=$((n * nch / seg - 1))
	echo "$first-$last"
}

# short_chunks CORPUS COUNT: the ranges of part "short", a quarter of the
# corpus inputs and a quarter of the mutated volumes (rounded up). The first
# quarter of the whole campaign would be corpus inputs only. The one chunk
# with both, if any, is left to the segments.
short_chunks() {
	local corpus=$1 count=$2 nch cor mut r=''
	nch=$(((corpus + count + GATE_CHUNK - 1) / GATE_CHUNK))
	cor=$(((corpus + GATE_CHUNK - 1) / GATE_CHUNK))
	mut=$((nch - cor))
	((cor)) && r=0-$(((cor + 3) / 4 - 1))
	((mut)) && r+=${r:+,}$cor-$((cor + (mut + 3) / 4 - 1))
	echo "$r"
}

# chunk_images RANGES CORPUS COUNT: what those chunks hold, for the report
chunk_images() {
	local corpus=$2 count=$3 part a b c=0 m=0 lo hi
	for part in ${1//,/ }; do
		a=$((${part%-*} * GATE_CHUNK))
		b=$(((${part#*-} + 1) * GATE_CHUNK))
		((b > corpus + count)) && b=$((corpus + count))
		hi=$((b < corpus ? b : corpus))
		((hi > a)) && c=$((c + hi - a))
		lo=$((a > corpus ? a : corpus))
		((b > lo)) && m=$((m + b - lo))
	done
	echo "$c of $corpus corpus inputs, $m of $count mutated volumes"
}
