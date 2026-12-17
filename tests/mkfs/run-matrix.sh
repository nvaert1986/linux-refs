#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# run-matrix.sh: the image matrix of mkfs.refs (spec 040 T067, spec 047
# T028): every version at 4 and 64 KiB clusters, 512 and 4096 byte sectors
# and the sizes of the format grid (3.1 to 3.3: captured sizes of each
# layout form), made by the test build, then opened by refs-info and
# refs-ls and checked with "refs-info --check --strict": zero findings, no
# error and no warning. Also the same options twice with --seed and --time
# must give the same bytes (T050). Image files in a temporary directory.
#
# Usage: run-matrix.sh [build dir] [sizes in MiB, default "1024 1152 1280 2048 3000 10240 40960"]
# (1152 is the 18 container minimum, 1280 and 3000 are not on the grid)
# The build dir holds mkfs.refs.test, refs-info and refs-ls.
# Exit status: 0 all passed, 1 a cell failed.

set -u
B="${1:-userspace/build}"
SIZES="${2:-1024 1152 1280 2048 3000 10240 40960}"
tool="$B/mkfs.refs.test"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/mkfs-matrix.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fails=0
cells=0

fail() {
	echo "run-matrix: FAIL: $*"
	fails=$((fails + 1))
}

for ver in 3.4 3.7 3.14; do
	for cs in 4096 65536; do
		for size in $SIZES; do
			# 960 MiB (15 containers) works on 3.7 only (F-WR-066)
			if [[ $size == 1024 && $ver != 3.7 ]]; then
				continue
			fi
			for ss in 512 4096; do
				if [[ $ss == 4096 && $size != 2048 ]]; then
					continue
				fi
				img="$tmp/v.img"
				rm -f "$img"
				cells=$((cells + 1))
				cell="$ver cluster $cs ${size}M sector $ss"
				if [[ $size == 1024 ]]; then
					extra="--min-containers 15"
				else
					extra=""
				fi
				if ! "$tool" -V "$ver" -c "$cs" --size $((size * 1048576)) \
				     --sector-size "$ss" $extra -q --seed 7 --time 133000000000000000 "$img" \
				     >"$tmp/out" 2>&1; then
					fail "$cell: mkfs: $(head -2 "$tmp/out")"
					continue
				fi
				"$B/refs-info" --check --strict "$img" >"$tmp/info" 2>&1 || \
					fail "$cell: refs-info: $(grep -iE 'error|fail|S[0-9]+' "$tmp/info" | head -3)"
				if grep -qiE 'warning' "$tmp/info" && \
				   ! grep -qiE '0 warnings|warnings: 0' "$tmp/info"; then
					fail "$cell: warnings: $(grep -iE 'warning' "$tmp/info" | head -3)"
				fi
				"$B/refs-ls" -R "$img" >"$tmp/ls" 2>&1 || fail "$cell: refs-ls: $(head -2 "$tmp/ls")"
				# over the volume just made: refused without -f, done with it
				if "$tool" -V "$ver" -c "$cs" --sector-size "$ss" $extra -q "$img" \
				   >"$tmp/out" 2>&1; then
					fail "$cell: a second format went over the first without -f"
				fi
				if ! "$tool" -V "$ver" -c "$cs" --sector-size "$ss" $extra -q -f "$img" \
				     >"$tmp/out" 2>&1; then
					fail "$cell: -f over the first volume: $(head -2 "$tmp/out")"
				elif ! "$B/refs-info" --check --strict "$img" >"$tmp/info" 2>&1; then
					fail "$cell: refs-info after -f: $(grep -iE 'error|fail' "$tmp/info" | head -3)"
				fi
			done
		done
	done
done

# 3.1, 3.2, 3.3 (spec 047 T028): the test build at captured sizes of every
# form of F-WR-103 (the minimum, 2 GiB, 5 GiB with the control blocks at E,
# 10 GiB, 20 GiB, 3.3's 30 GiB form, 40 GiB with 3.3's control blocks
# behind the log), 4096-byte sectors at 2 GiB; strict check clean
for ver in 3.1 3.2 3.3; do
	for cs in 4096 65536; do
		if [[ $ver == 3.3 ]]; then
			old_sizes="896 1984 10176 20288"
		else
			old_sizes="640 1984 5056 10176"
		fi
		[[ $cs == 4096 ]] && old_sizes+=" 30528 40768"
		for size in $old_sizes; do
			for ss in 512 4096; do
				[[ $ss == 4096 && $size != 1984 ]] && continue
				img="$tmp/v.img"
				rm -f "$img"
				cells=$((cells + 1))
				cell="$ver cluster $cs ${size}M sector $ss"
				if ! "$tool" -V "$ver" -c "$cs" --size $((size * 1048576)) \
				     --sector-size "$ss" -q --seed 7 --time 133000000000000000 "$img" \
				     >"$tmp/out" 2>&1; then
					fail "$cell: mkfs: $(head -2 "$tmp/out")"
					continue
				fi
				"$B/refs-info" --check --strict "$img" >"$tmp/info" 2>&1 || \
					fail "$cell: refs-info: $(grep -iE 'error|fail|S[0-9]+' "$tmp/info" | head -3)"
				grep -q "0 errors, 0 warnings" "$tmp/info" ||
					fail "$cell: findings: $(grep -E 'Result' "$tmp/info")"
				"$B/refs-ls" -R "$img" >"$tmp/ls" 2>&1 || fail "$cell: refs-ls: $(head -2 "$tmp/ls")"
			done
		done
	done
done

# the shipped tool keeps the 18 container minimum: 17 containers are refused and
# the test options do not exist there; it makes every Server version
if [[ -x "$B/mkfs.refs" ]]; then
	"$B/mkfs.refs" -V 3.7 --size $((17 * 64 * 1048576)) -q "$tmp/small.img" >"$tmp/out" 2>&1
	[[ $? == 1 ]] && grep -q "minimum is 18 containers" "$tmp/out" ||
		fail "17 containers: $(head -2 "$tmp/out")"
	"$B/mkfs.refs" -V 3.7 --size $((17 * 64 * 1048576)) --min-containers 13 -q \
		"$tmp/small.img" >"$tmp/out" 2>&1
	[[ $? == 2 ]] || fail "--min-containers was accepted by the shipped tool"
	"$B/mkfs.refs" -V 3.7 --seed 1 --size 2147483648 -q "$tmp/small.img" >"$tmp/out" 2>&1
	[[ $? == 2 ]] || fail "--seed was accepted by the shipped tool"
	[[ ! -e "$tmp/small.img" ]] || fail "a refused run created the image"
	# every Server version is made by the shipped tool (Q-100): strict check
	# clean, no test marker; the Windows 11 oracle is refused, nothing written
	for ver in 3.4 3.7 3.14; do
		for cs in 4096 65536; do
			rm -f "$tmp/ship.img"
			if ! "$B/mkfs.refs" -V "$ver" -c "$cs" --size 2147483648 -q \
			     "$tmp/ship.img" >"$tmp/out" 2>&1; then
				fail "shipped $ver $cs: $(head -2 "$tmp/out")"
				continue
			fi
			"$B/refs-info" --check --strict "$tmp/ship.img" >"$tmp/info" 2>&1 ||
				fail "shipped $ver $cs: refs-info: $(grep -iE 'error|fail' "$tmp/info" | head -3)"
			! head -c $((128 << 20)) "$tmp/ship.img" | grep -aq MKFSTEST ||
				fail "shipped $ver $cs: the image holds the test marker"
		done
	done
	# 3.1 to 3.3 (spec 047, M-7 (1) answered 2026-12-14): the shipped tool
	# formats the captured size, strict check clean, no test marker; a size
	# with an H item is still refused and nothing is written
	for ver in 3.1 3.2 3.3; do
		rm -f "$tmp/ship.img"
		if ! "$B/mkfs.refs" -V "$ver" --size 2080374784 -q "$tmp/ship.img" \
		     >"$tmp/out" 2>&1; then
			fail "shipped $ver: $(head -2 "$tmp/out")"
			continue
		fi
		"$B/refs-info" --check --strict "$tmp/ship.img" >"$tmp/info" 2>&1 ||
			fail "shipped $ver: refs-info: $(grep -iE 'error|fail' "$tmp/info" | head -3)"
		! head -c $((128 << 20)) "$tmp/ship.img" | grep -aq MKFSTEST ||
			fail "shipped $ver: the image holds the test marker"
		rm -f "$tmp/ship.img"
		"$B/mkfs.refs" -V "$ver" --size 2214592512 -q "$tmp/ship.img" \
			>"$tmp/out" 2>&1
		[[ $? == 1 ]] &&
			grep -q "not supported yet: 3.${ver#3.} at" "$tmp/out" ||
			fail "shipped $ver at an H size: $(head -2 "$tmp/out")"
		[[ ! -e "$tmp/ship.img" ]] || fail "the refused $ver run created the image"
	done
	rm -f "$tmp/ship.img"
	"$B/mkfs.refs" -V 3.14 --oracle win11 --size 2147483648 -q "$tmp/ship.img" \
		>"$tmp/out" 2>&1
	[[ $? == 1 ]] && grep -q "not supported yet" "$tmp/out" ||
		fail "--oracle win11: $(head -2 "$tmp/out")"
	[[ ! -e "$tmp/ship.img" ]] || fail "the refused win11 run created the image"
	rm -f "$tmp/ship.img"
fi

# reproducible: same options, seed and time give the same bytes (T050)
for ver in 3.1 3.3 3.4 3.7 3.14; do
	for n in 1 2; do
		rm -f "$tmp/r$n.img"
		"$tool" -V "$ver" --size 2147483648 -q --seed 5 --time 133000000000000000 \
			"$tmp/r$n.img" >"$tmp/out" 2>&1 || fail "$ver: repeat $n: $(head -2 "$tmp/out")"
	done
	cmp -s "$tmp/r1.img" "$tmp/r2.img" || fail "$ver: two runs with one seed differ"
done

echo "run-matrix: $cells cells, $fails failed"
[[ $fails == 0 ]]
