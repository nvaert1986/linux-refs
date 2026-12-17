#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# re-volumes.sh: spec 047 T030. Makes the test-build (MKFSTEST) volumes of
# ReFS 3.1, 3.2 and 3.3 that the RE track mounts on Server 2016, Windows 10
# 1703 and 1709: one sparse volume image (no partition table, as the format
# captures) per version, cluster size and size where every item of FR-008
# is V, plus 2 GiB with 4096-byte sectors. Each is checked with
# `refs-info --strict`; README.txt lists version, size, cluster and sector
# size, SHA-256 and the strict result.
#
# Usage: re-volumes.sh BUILD_DIR OUT_DIR
set -eu
B="${1:?build dir}"
out="${2:?output dir}"
mkdir -p "$out"
cont=$((64 << 20))
# version cluster containers sector: the captured sizes of every layout form
# (refs_mkfs_old.c old_caps[], F-WR-103 M-6), 2 GiB also with 4096-byte
# sectors
cells=(
	"3.1 4096 10 512" "3.1 4096 31 512" "3.1 4096 79 512" "3.1 4096 159 512"
	"3.1 4096 317 512" "3.1 4096 477 512" "3.1 4096 637 512"
	"3.1 65536 15 512" "3.1 65536 31 512" "3.1 65536 79 512"
	"3.1 65536 159 512" "3.1 4096 31 4096"
	"3.2 4096 10 512" "3.2 4096 31 512" "3.2 4096 79 512" "3.2 4096 159 512"
	"3.2 4096 477 512" "3.2 4096 637 512"
	"3.2 65536 15 512" "3.2 65536 31 512" "3.2 65536 79 512"
	"3.2 65536 159 512" "3.2 4096 31 4096"
	"3.3 4096 14 512" "3.3 4096 31 512" "3.3 4096 159 512" "3.3 4096 317 512"
	"3.3 4096 477 512" "3.3 4096 637 512"
	"3.3 65536 15 512" "3.3 65536 31 512" "3.3 65536 159 512"
	"3.3 65536 317 512" "3.3 4096 31 4096"
)
readme="$out/README.txt"
{
	echo "mkfs.refs test-build volumes of ReFS 3.1, 3.2 and 3.3 (spec 047, linux-refs"
	echo "$(git -C "$(dirname "$0")" rev-parse --abbrev-ref HEAD 2>/dev/null) $(git -C "$(dirname "$0")" rev-parse --short HEAD 2>/dev/null))."
	echo "Volume images without a partition table (as the RE format captures), sparse."
	echo "The test build marks every volume: label MKFSTEST and the end of row 0x520;"
	echo "M-7 (1) is answered (F-WR-127): format's pages lie where mkfs puts them (first"
	echo "fit), not where Windows' format puts them; whether Server 2016, 1703 and"
	echo "1709 accept that is what these volumes test (F-WR-127 \"Where format puts"
	echo "its pages\"). Only the captured sizes, where every layout item of FR-008 is"
	echo "V (the reserved containers as in Windows' own format of that size)."
	echo
	echo "file  version  bytes  cluster  sector  sha256  strict(errors/warnings)"
} >"$readme"
for c in "${cells[@]}"; do
	read -r ver cs n sec <<<"$c"
	f="refs${ver/./}-c$((cs / 1024))k-$((n * 64))m"
	[[ $sec == 4096 ]] && f="$f-4kn"
	f="$f.img"
	rm -f "$out/$f"
	"$B/mkfs.refs.test" -q -V "$ver" -c "$cs" --sector-size "$sec" \
		--size $((n * cont)) "$out/$f"
	"$B/refs-info" --strict --json "$out/$f" >"$out/$f.strict.json" || true
	e=$(jq .strict.errors "$out/$f.strict.json")
	w=$(jq .strict.warnings "$out/$f.strict.json")
	sum=$(sha256sum "$out/$f" | cut -d' ' -f1)
	echo "$f  $ver  $((n * cont))  $cs  $sec  $sum  $e/$w" >>"$readme"
	echo "$f: strict $e errors, $w warnings"
done
du -sh --apparent-size "$out" | sed 's/^/apparent: /'
du -sh "$out" | sed 's/^/on disk: /'
