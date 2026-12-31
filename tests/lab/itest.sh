#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# itest.sh: integration tests of spec 003 on the lab images (T018, T019):
# the refs_lab KUnit suite (open, values, full walk, lookups, fallbacks)
# and refs-info --check --json on every image. Read-only; with
# --verify-images the SHA256 of every image is compared with its metadata
# afterwards (FR-094).
#
# Usage: itest.sh [--verify-images] [cache dir]
set -uo pipefail
B=userspace/build
verify=0
[[ "${1:-}" == --verify-images ]] && { verify=1; shift; }
cache="${1:-$HOME/Projects/linux-refs-images/cache}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
# spec 007: the FUSE mount pass (REFS_FUSE= another build)
. tests/lab/fuse-lib.sh
fuse_arg=()
[[ -z "$FUSE_SKIP" ]] && fuse_arg=(--fuse "$REFS_FUSE")

# spec 006 SC-001: the tools find the volume without --offset; the one ReFS
# partition they would pick starts at the offset in the image's metadata
part_ok() {	# IMAGE OFFSET
	"$B/refs-ls" --partitions "$1" 2>/dev/null |
		awk -v o="$2" '/ ReFS [0-9]/ { n++; if ($2 == o) f++ }
			END { exit !(n == 1 && f == 1) }'
}

# spec 006 SC-002: the whole tree of IMAGE through refs-extract (streams,
# links on drive D as on the lab volumes) against the manifest
extract_ok() {	# IMAGE MANIFEST NAME
	local x="$tmp/x-$3"
	if ! "$B/refs-extract" --streams --driveletter D "$1" / "$x" \
		>"$tmp/xo" 2>"$tmp/err" ||
		! python3 -I tests/lab/extract-check.py --driveletter D --streams \
			"$2" "$x" >"$tmp/xc"; then
		echo "itest: FAIL refs-extract of $3:"
		sed 's/^/    /' "$tmp/xc" "$tmp/err" | head -12
		fails=$((fails + 1))
	fi
	rm -rf "$x"
}

tests/lab/itest-images.sh "$cache" >"$tmp/images.base" || exit 1
# add each image's lookup paths (spec 004) as a sixth column and its data
# streams (spec 005) as a seventh
while read -r vhd off ver cs dataset; do
	tsv="$tmp/$(basename "$vhd" .vhd).tsv"
	dtsv="$tmp/$(basename "$vhd" .vhd).data.tsv"
	python3 -I tests/lab/manifest-tsv.py "${vhd%.vhd}.manifest.json" >"$tsv" ||
		exit 1
	python3 -I tests/lab/manifest-data-tsv.py "${vhd%.vhd}.manifest.json" \
		>"$dtsv" || exit 1
	echo "$vhd $off $ver $cs $dataset $tsv $dtsv"
done <"$tmp/images.base" >"$tmp/images" 
n=$(wc -l <"$tmp/images")
((n)) || { echo "itest: no images in $cache"; exit 1; }
echo "itest: $n images"

REFS_LAB_LIST="$tmp/images" REFS_TEST_SUITES=refs_lab "$B/refs-kunit" ||
	fails=$((fails + 1))

while read -r vhd off ver cs dataset tsv; do
	name=$(basename "$vhd" .vhd)
	part_ok "$vhd" "$off" ||
		{ echo "itest: FAIL partition of $name"; fails=$((fails + 1)); }
	# spec 004: the whole tree against the manifest, through refs-ls
	if ! "$B/refs-ls" -R --json "$vhd" >"$tmp/ls.json" 2>"$tmp/err" ||
		! python3 -I tests/lab/manifest-check.py "${vhd%.vhd}.manifest.json" \
			"$tmp/ls.json" >"$tmp/mc"; then
		echo "itest: FAIL refs-ls tree of $name:"
		sed 's/^/    /' "$tmp/mc" "$tmp/err" | head -12
		fails=$((fails + 1))
	fi
	# spec 005: refs-cat on a sample of files and every stream and snapshot
	if ! python3 -I tests/lab/refs-cat-check.py "$B/refs-cat" \
		"${vhd%.vhd}.manifest.json" "$vhd" auto >"$tmp/rc"; then
		echo "itest: FAIL refs-cat on $name:"
		sed 's/^/    /' "$tmp/rc" | head -6
		fails=$((fails + 1))
	fi
	extract_ok "$vhd" "${vhd%.vhd}.manifest.json" "$name"
	fuse_check "$vhd" "${vhd%.vhd}.manifest.json" "$name" itest ||
		fails=$((fails + 1))
	if ! "$B/refs-info" --check --json "$vhd" >"$tmp/j" 2>"$tmp/err"; then
		echo "itest: FAIL refs-info --check on $name"
		fails=$((fails + 1))
		continue
	fi
	python3 -I - "$tmp/j" "$ver" "$cs" "$dataset" <<'PY' || { echo "itest: FAIL values of $name"; fails=$((fails + 1)); }
import json, sys
j = json.load(open(sys.argv[1]))
ver, cs, dataset = sys.argv[2], int(sys.argv[3]), sys.argv[4]
# F-OBJ-001
base = {"3.1": 71, "3.2": 71, "3.3": 71, "3.4": 71, "3.7": 72, "3.14": 74}
ok = (j["version"] == ver and j["cluster_size"] == cs and
      j["sectors"] == 4063232 and j["containers"] == 31 and
      j["check"]["failures"] == 0 and j["check"]["warnings"] == 0 and
      all(j["check"]["pairs_same"]) and j["check"]["backup_vbr_same"] and
      (dataset != "base" or ver not in base or j["objects"] == base[ver]))
sys.exit(0 if ok else 1)
PY
done <"$tmp/images"

# spec 009 options of refs-fuse on one 3.14 image: streams=xattr (no
# folder), streams=none (neither), streamdir= (another folder name)
for vhd in "$cache"/refs-3.14/base_c4k_*.vhd; do
	[[ -f "$vhd" && -z "$FUSE_SKIP" ]] || continue
	for o in "streams=xattr|--mode xattr" "streams=none|--mode none" \
		"streamdir=.alt-streams|--folder .alt-streams"; do
		m="$tmp/fuse-opt"
		if ! fuse_mount "$vhd" "$m" "$tmp/fuse-opt.log" -o "driveletter=D,${o%%|*}"; then
			echo "itest: FAIL refs-fuse mount with ${o%%|*}"
			fails=$((fails + 1))
			continue
		fi
		# shellcheck disable=SC2086 # the check's options are words
		if ! python3 -I tests/lab/mapping-check.py ${o#*|} \
			"${vhd%.vhd}.manifest.json" "$m" >"$tmp/oc" 2>&1; then
			echo "itest: FAIL refs-fuse with ${o%%|*}:"
			sed 's/^/    /' "$tmp/oc" | head -6
			fails=$((fails + 1))
		fi
		fuse_umount "$m" "$tmp/fuse-opt.log" || fails=$((fails + 1))
	done
	break
done

# spec 006 T010: a damaged integrity file is reported and removed, the
# rest extracted (a sparse copy of a 4 KiB and a 64 KiB features image)
for vhd in "$cache"/refs-3.14/features_c4k_*.vhd "$cache"/refs-3.7/features_c64k_*.vhd; do
	[[ -f "$vhd" ]] || continue
	mkdir -p "$tmp/dmg"
	if ! python3 -I tests/lab/extract-damage.py "${fuse_arg[@]}" "$B/refs-cat" \
		"$B/refs-extract" "$vhd" "${vhd%.vhd}.manifest.json" "$tmp/dmg" \
		>"$tmp/dm"; then
		echo "itest: FAIL damaged extraction of $(basename "$vhd" .vhd):"
		sed 's/^/    /' "$tmp/dm" | head -6
		fails=$((fails + 1))
	fi
	rm -rf "$tmp/dmg"
done

# spec 005 T018: volumes upgraded in place (cache/upgrade; cache/upgrade31
# from 3.1, F-V31-013; cache/upgrade32 from 3.2 and 3.3, F-V32-010,
# spec 022), and the 3.14
# volume with 4096-byte sectors (cache/4kn, F-VBR-008): raw partitions,
# the offset in each meta.json; no failures, the whole tree and every file
# and stream equal to the manifest
for raw in "$cache"/upgrade/*.raw "$cache"/upgrade31/*.raw \
	"$cache"/upgrade32/*.raw "$cache"/4kn/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	off=$(jq -r .partition_offset "${raw%.raw}.meta.json")
	# the plain 3.1 volumes of upgrade31 ("before") read from 1.1 on
	# (spec 011 T007), 3.2 of upgrade32 from 1.5 (spec 022); their
	# container size is the 3.1 default
	if [[ $(jq -r .refs_version "${raw%.raw}.meta.json") == 3.[12] ]] &&
		! "$B/refs-info" --json "$raw" | grep -q '"container_size_default":true'; then
		echo "itest: FAIL $name: no 3.1 container size default"
		fails=$((fails + 1))
	fi
	part_ok "$raw" "$off" ||
		{ echo "itest: FAIL partition of $name"; fails=$((fails + 1)); }
	if ! "$B/refs-info" --check --json "$raw" >"$tmp/j" \
		2>"$tmp/err" ||
		! python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["check"]
sys.exit(c["failures"] != 0 or c["warnings"] != 0)' "$tmp/j"; then
		echo "itest: FAIL refs-info --check on image $name"
		fails=$((fails + 1))
	fi
	if ! "$B/refs-ls" -R --json "$raw" >"$tmp/ls.json" 2>"$tmp/err" ||
		! python3 -I tests/lab/manifest-check.py "${raw%.raw}.manifest.json" \
			"$tmp/ls.json" >"$tmp/mc"; then
		echo "itest: FAIL refs-ls tree of upgrade image $name:"
		sed 's/^/    /' "$tmp/mc" "$tmp/err" | head -12
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/refs-cat-check.py "$B/refs-cat" \
		"${raw%.raw}.manifest.json" "$raw" auto --all >"$tmp/rc"; then
		echo "itest: FAIL data of upgrade image $name:"
		sed 's/^/    /' "$tmp/rc" | head -6
		fails=$((fails + 1))
	fi
	extract_ok "$raw" "${raw%.raw}.manifest.json" "$name"
	fuse_check "$raw" "${raw%.raw}.manifest.json" "$name" itest ||
		fails=$((fails + 1))
done

# 3.5 on 4096-byte sectors (cache/4kn35, EXP-157, F-VBR-036): at 3.5
# Windows cannot open files written before the upgrade (F-V3X-014), so the
# manifest is the one written before it; a reader returns their data. The
# file written after the upgrade is in expected.json
for raw in "$cache"/4kn35/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	if ! "$B/refs-info" --check --json "$raw" >"$tmp/j" 2>"$tmp/err" ||
		! python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["check"]
sys.exit(c["failures"] != 0 or c["warnings"] != 0)' "$tmp/j"; then
		echo "itest: FAIL refs-info --check on image $name"
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/refs-cat-check.py "$B/refs-cat" \
		"${raw%.raw}.manifest.json" "$raw" 0 --all >"$tmp/rc"; then
		echo "itest: FAIL old files of $name:"
		sed 's/^/    /' "$tmp/rc" | head -6
		fails=$((fails + 1))
	fi
	while read -r path want; do
		got=$("$B/refs-cat" --sha256 "$raw" "/$path" 2>/dev/null)
		[[ ${got%% *} == "$want" ]] ||
			{ echo "itest: FAIL $name: /$path"; fails=$((fails + 1)); }
	done < <(jq -r '.new_files[] | "\(.path) \(.sha256)"' \
		"${raw%.raw}.expected.json")
done

# ReFS 1.1 and 1.2 (spec 016 T011): the Server 2012 and 2012 R2 lab VHDs
# (cache/refs-1.1, cache/refs-1.2) and the 1.x volumes moved to newer
# Windows (cache/move1x, EXP-061 to EXP-065, EXP-111: VBR 1.1 with 1.2
# checkpoints among them): refs-info --check clean, the whole tree, every
# file and stream, extraction and refs-fuse equal to the manifest
for img in "$cache"/refs-1.1/*.vhd "$cache"/refs-1.2/*.vhd "$cache"/move1x/*.raw; do
	[[ -f "$img" ]] || continue
	base=${img%.*}
	name=$(basename "$base")
	if ! "$B/refs-info" --check --json "$img" >"$tmp/j" 2>"$tmp/err" ||
		! python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["check"]
sys.exit(c["failures"] != 0 or c["warnings"] != 0)' "$tmp/j"; then
		echo "itest: FAIL refs-info --check on 1.x image $name"
		fails=$((fails + 1))
	fi
	if ! "$B/refs-ls" -R --json "$img" >"$tmp/ls.json" 2>"$tmp/err" ||
		! python3 -I tests/lab/manifest-check.py "$base.manifest.json" \
			"$tmp/ls.json" >"$tmp/mc"; then
		echo "itest: FAIL refs-ls tree of 1.x image $name:"
		sed 's/^/    /' "$tmp/mc" "$tmp/err" | head -12
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/refs-cat-check.py "$B/refs-cat" \
		"$base.manifest.json" "$img" auto --all >"$tmp/rc"; then
		echo "itest: FAIL data of 1.x image $name:"
		sed 's/^/    /' "$tmp/rc" | head -6
		fails=$((fails + 1))
	fi
	extract_ok "$img" "$base.manifest.json" "$name"
	fuse_check "$img" "$base.manifest.json" "$name" itest ||
		fails=$((fails + 1))
done

# One mount per image, all its files in it: no two files may share an inode
# (their identity), which the checks above miss, as each compares one file
# at a time with a reader that needs none. EXP-912 (1.2) and EXP-913 (1.1):
# moved files with the folder and number of another file (F-V1X-053). What
# cannot be read (encrypted, damaged on purpose) the other checks judge.
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
idl=()
for d in "$cache"/refs-* "$cache"/{move1x,upgrade,upgrade31,upgrade32,4kn} \
	"$cache"/{win11,compression,snapshots,reparse,ea,efs} \
	"$X"/EXP-912 "$X"/EXP-913; do
	if [[ -d "$d" ]]; then
		idl+=("$d")
	else
		echo "itest: skip identity check, no $d"
	fi
done
if [[ -z "$FUSE_SKIP" ]] && ((${#idl[@]})) &&
	! python3 -I tests/lab/identity-check.py -j 8 --quiet --allow UNREAD \
		--build "$B" "${idl[@]}" >"$tmp/id"; then
	echo "itest: FAIL identity of files:"
	grep -v '^skip' "$tmp/id" | head -20 | sed 's/^/    /'
	fails=$((fails + 1))
fi

# Windows 11 (cache/win11, Dev Drive, F-VBR-034): the VHDs through the
# tools only (the lab suite's values are those of the server images; the
# object 0xE140 is absent there, F-OBJ-017): check, partition, tree, every
# file and stream, extraction
for vhd in "$cache"/win11/refs-*/*.vhd; do
	[[ -f "$vhd" ]] || continue
	name=win11-$(basename "$vhd" .vhd)
	off=$(jq -r .partition_offset "${vhd%.vhd}.meta.json")
	part_ok "$vhd" "$off" ||
		{ echo "itest: FAIL partition of $name"; fails=$((fails + 1)); }
	if ! "$B/refs-info" --check --json "$vhd" >"$tmp/j" 2>"$tmp/err" ||
		! python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["check"]
sys.exit(c["failures"] != 0 or c["warnings"] != 0)' "$tmp/j"; then
		echo "itest: FAIL refs-info --check on $name"
		fails=$((fails + 1))
	fi
	if ! "$B/refs-ls" -R --json "$vhd" >"$tmp/ls.json" 2>"$tmp/err" ||
		! python3 -I tests/lab/manifest-check.py "${vhd%.vhd}.manifest.json" \
			"$tmp/ls.json" >"$tmp/mc"; then
		echo "itest: FAIL refs-ls tree of $name:"
		sed 's/^/    /' "$tmp/mc" "$tmp/err" | head -12
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/refs-cat-check.py "$B/refs-cat" \
		"${vhd%.vhd}.manifest.json" "$vhd" auto --all >"$tmp/rc"; then
		echo "itest: FAIL data of $name:"
		sed 's/^/    /' "$tmp/rc" | head -6
		fails=$((fails + 1))
	fi
	extract_ok "$vhd" "${vhd%.vhd}.manifest.json" "$name"
	fuse_check "$vhd" "${vhd%.vhd}.manifest.json" "$name" itest ||
		fails=$((fails + 1))
done

# compressed data (cache/compression, spec 013; F-FEAT-034 to F-FEAT-037):
# every file reads equal to the manifest through refs-cat, refs-extract
# and refs-fuse; nothing is refused (the images' refused_files records
# what 1.0 refused). EFS (cache/efs, F-FEAT-041): every file reads equal
# or is refused as not supported, never wrong or "damaged", the
# encrypted files refused (refused_files)
for raw in "$cache"/compression/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	extract_ok "$raw" "${raw%.raw}.manifest.json" "$name"
	fuse_check "$raw" "${raw%.raw}.manifest.json" "$name" itest ||
		fails=$((fails + 1))
done
for raw in "$cache"/compression/*.raw "$cache"/efs/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	want=0
	[[ $raw == */efs/* ]] &&
		want=$(jq -r '.refused_files // 0' "${raw%.raw}.meta.json")
	if ! "$B/refs-info" --check --json "$raw" >"$tmp/j" 2>"$tmp/err" ||
		! python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["check"]
sys.exit(c["failures"] != 0)' "$tmp/j"; then
		echo "itest: FAIL refs-info --check on image $name"
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/compression-check.py --refused "$want" \
		"$B/refs-cat" "${raw%.raw}.manifest.json" "$raw" >"$tmp/cc"; then
		echo "itest: FAIL refused-data image $name:"
		sed 's/^/    /' "$tmp/cc" | head -8
		fails=$((fails + 1))
	fi
done

# EFS decryption (spec 017 T009; F-FEAT-043 to F-FEAT-047): an image with
# test keys in its meta (EXP-078, invented data) read with the user's key
# through refs-cat, refs-extract and refs-fuse equals the manifest, with
# nothing refused; the recovery agent's key matches no file. Only when the
# tools are built with OpenSSL.
if "$B/refs-cat" --help 2>&1 | grep -q -- --pfx; then
	for raw in "$cache"/efs/*.raw; do
		meta="${raw%.raw}.meta.json"
		name=$(basename "$raw" .raw)
		# the key that opens the most files (tests/lab/efs-keys.json)
		user=$(jq -r --arg n "$name" '.[$n] // {} | to_entries |
			map(select(.value != null)) | max_by(.value) | .key // empty' \
			tests/lab/efs-keys.json)
		[[ -n "$user" ]] || continue
		man="${raw%.raw}.manifest.json"
		jq -r .test_keys.password "$meta" >"$tmp/pfxpass"
		key=(--cat-arg=--pfx "--cat-arg=$cache/efs/$user"
		     --cat-arg=--pfx-pass-file "--cat-arg=$tmp/pfxpass")
		if ! python3 -I tests/lab/compression-check.py --refused 0 \
			"${key[@]}" "$B/refs-cat" "$man" "$raw" >"$tmp/cc"; then
			echo "itest: FAIL EFS decryption of $name:"
			sed 's/^/    /' "$tmp/cc" | head -8
			fails=$((fails + 1))
		fi
		# every test key of the image (tests/lab/efs-keys.json): the
		# files it opens read equal, the others are refused (spec 017
		# T010: users, recovery agents, version 4 files)
		while read -r k want; do
			if [[ $want == null ]]; then
				if "$B/refs-cat" --pfx "$cache/efs/$k" \
					--pfx-pass-file "$tmp/pfxpass" "$raw" / \
					>/dev/null 2>&1; then
					echo "itest: FAIL $name: key $k should not load"
					fails=$((fails + 1))
				fi
				continue
			fi
			if ! python3 -I tests/lab/compression-check.py --refused 0 \
				--any-denied --equal "$want" \
				--cat-arg=--pfx "--cat-arg=$cache/efs/$k" \
				--cat-arg=--pfx-pass-file "--cat-arg=$tmp/pfxpass" \
				"$B/refs-cat" "$man" "$raw" >"$tmp/cc"; then
				echo "itest: FAIL EFS key $k on $name:"
				sed 's/^/    /' "$tmp/cc" | head -8
				fails=$((fails + 1))
			fi
		done < <(jq -r --arg n "$name" '.[$n] // {} | to_entries[] |
			"\(.key) \(.value)"' tests/lab/efs-keys.json)
		x="$tmp/x-$name"
		if ! "$B/refs-extract" --streams --driveletter D \
			--pfx "$cache/efs/$user" --pfx-pass-file "$tmp/pfxpass" \
			"$raw" / "$x" >"$tmp/xo" 2>"$tmp/err" ||
			! python3 -I tests/lab/extract-check.py --driveletter D \
				--streams "$man" "$x" >"$tmp/xc"; then
			echo "itest: FAIL refs-extract --pfx of $name:"
			sed 's/^/    /' "$tmp/xc" "$tmp/err" | head -12
			fails=$((fails + 1))
		fi
		rm -rf "$x"
		FUSE_OPTS="pfx=$cache/efs/$user,pfx_pass_file=$tmp/pfxpass" \
			fuse_check "$raw" "$man" "$name-pfx" itest ||
			fails=$((fails + 1))
	done
else
	echo "itest: EFS decryption skipped (tools built without OpenSSL)"
fi

# reparse points other than links (cache/reparse, F-REC-090, spec 009
# T011): extracted and mounted against the manifest; through the mount
# every one has its raw buffer as system.refs_reparse
for raw in "$cache"/reparse/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	extract_ok "$raw" "${raw%.raw}.manifest.json" "$name"
	fuse_check "$raw" "${raw%.raw}.manifest.json" "$name" itest ||
		fails=$((fails + 1))
done

# extended attributes (cache/ea, EXP-087, EXP-088, EXP-096, EXP-103): every
# file and folder reads equal to the manifest, including a subdirectory
# with EAs, whose reference carries its EA size (F-NS-017, Q-038); the EAs
# themselves through refs-fuse (mapping-check) and refs-extract --xattrs
# (spec 015 T005: user.refs_ea.<NAME>, into $tmp, which must take values
# of up to 65,000 bytes: tmpfs or XFS, not ext4 or f2fs)
for raw in "$cache"/ea/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	extract_ok "$raw" "${raw%.raw}.manifest.json" "$name"
	fuse_check "$raw" "${raw%.raw}.manifest.json" "$name" itest ||
		fails=$((fails + 1))
	x="$tmp/xa-$name"
	if ! "$B/refs-extract" --xattrs "$raw" / "$x" >"$tmp/xo" 2>"$tmp/err" ||
		! python3 -I tests/lab/extract-check.py --eas user.refs_ea. \
			"${raw%.raw}.manifest.json" "$x" >"$tmp/xc"; then
		echo "itest: FAIL refs-extract --xattrs of $name:"
		sed 's/^/    /' "$tmp/xc" "$tmp/err" | head -12
		fails=$((fails + 1))
	fi
	rm -rf "$x"
done

# stream snapshots (cache/snapshots, EXP-112 to EXP-114, spec 014): every
# live file equal (F-FEAT-060, F-FEAT-064), every snapshot through
# refs-fuse (mapping-check: FOLDER/<path>/:snapshots/<name>) and through
# refs-extract --snapshots
for raw in "$cache"/snapshots/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	extract_ok "$raw" "${raw%.raw}.manifest.json" "$name"
	fuse_check "$raw" "${raw%.raw}.manifest.json" "$name" itest ||
		fails=$((fails + 1))
	x="$tmp/sn-$name"
	if ! "$B/refs-extract" --streams --snapshots "$raw" / "$x" >"$tmp/xo" 2>"$tmp/err" ||
		! python3 -I tests/lab/extract-check.py --streams --snapshots \
			"${raw%.raw}.manifest.json" "$x" >"$tmp/xc"; then
		echo "itest: FAIL refs-extract --snapshots of $name:"
		sed 's/^/    /' "$tmp/xc" "$tmp/err" | head -12
		fails=$((fails + 1))
	fi
	rm -rf "$x"
done

# the versions between 3.4 and 3.14 (cache/capped, F-V3X-011, F-V3X-013):
# 3.4 volumes upgraded by the 3.14 driver to a capped minor (3.5, 3.9,
# 3.10, 3.12); every file reads equal, nothing refused. Images without a
# manifest of their own (mid, the 3.5 after) use the before manifest
for raw in "$cache"/capped/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	man=${raw%.raw}.manifest.json
	[[ -f "$man" ]] || man=$(dirname "$raw")/${name%_*}_before.manifest.json
	if ! "$B/refs-info" --check --json "$raw" >"$tmp/j" 2>"$tmp/err" ||
		! python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["check"]
sys.exit(c["failures"] != 0)' "$tmp/j"; then
		echo "itest: FAIL refs-info --check on capped image $name"
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/compression-check.py --refused 0 \
		"$B/refs-cat" "$man" "$raw" >"$tmp/cc"; then
		echo "itest: FAIL capped image $name:"
		sed 's/^/    /' "$tmp/cc" | head -8
		fails=$((fails + 1))
	fi
done

# volumes not shut down cleanly (cache/unclean, F-CKPT-046, F-CKPT-047):
# refs-info --check without failures, and every path the guest wrote reads
# as one confirmed state, the one the documented rules give
for raw in "$cache"/unclean/*.raw; do
	[[ -f "$raw" ]] || continue
	name=$(basename "$raw" .raw)
	# ReFS 1.x captures (EXP-066, EXP-110) since 1.2 (spec 016); the
	# note in exp066_*.expected.json predates F-V1X-026 (the last renames
	# are missing), its per-path states are right
	if ! "$B/refs-info" --check --json "$raw" >"$tmp/j" 2>"$tmp/err" ||
		! python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["check"]
sys.exit(c["failures"] != 0 or c["warnings"] != 0)' "$tmp/j"; then
		echo "itest: FAIL refs-info --check on unclean image $name"
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/unclean-check.py "$B/refs-cat" "$raw" \
		"${raw%.raw}.expected.json" >"$tmp/uc"; then
		echo "itest: FAIL unclean image $name:"
		sed 's/^/    /' "$tmp/uc" | head -6
		fails=$((fails + 1))
	fi
	# release 1.5 F1 (F-CKPT-049, 3.4 to 3.14): the older checkpoint,
	# clean, every path one confirmed state, none later than the newest
	case $(jq -r .refs_version "${raw%.raw}.meta.json") in
	3.[4-9] | 3.1[0-4]) ;;
	*) continue ;;
	esac
	if ! "$B/refs-info" --check --checkpoint older "$raw" >"$tmp/ck" \
		2>&1 || ! grep -q '0 failures, 0 warnings' "$tmp/ck"; then
		echo "itest: FAIL refs-info --check --checkpoint older on $name"
		fails=$((fails + 1))
	fi
	if ! python3 -I tests/lab/unclean-check.py --older "$B/refs-cat" \
		"$raw" "${raw%.raw}.expected.json" >"$tmp/uc"; then
		echo "itest: FAIL older checkpoint of unclean image $name:"
		sed 's/^/    /' "$tmp/uc" | head -6
		fails=$((fails + 1))
	fi
	# release 1.5 F3 (spec 026, F-LOG-007): the redo log names every file
	# changed after the checkpoint (3.4, 3.7, 3.14)
	case $(jq -r .refs_version "${raw%.raw}.meta.json") in
	3.4 | 3.7 | 3.14)
		if ! python3 -I tests/lab/log-check.py "$B/refs-log" "$raw" \
			"${raw%.raw}.expected.json" >"$tmp/lc"; then
			echo "itest: FAIL redo log of unclean image $name:"
			sed 's/^/    /' "$tmp/lc" | head -6
			fails=$((fails + 1))
		fi ;;
	esac
done

# release 1.5: the unclean captures after Windows replayed their redo log
# (cache/replayed, EXP-146 to EXP-151; the R1 oracles of spec 026): clean
# volumes made by Windows, read like any other
for raw in "$cache"/replayed/*.replayed.raw; do
	[[ -f $raw ]] || continue
	name=$(basename "$raw" .raw)
	man=${raw%.raw}.manifest.json
	if ! "$B/refs-info" --check "$raw" 2>&1 | grep -q '0 failures, 0 warnings' ||
		! "$B/refs-ls" -R --json "$raw" >"$tmp/ls.json" 2>"$tmp/err" ||
		! python3 -I tests/lab/manifest-check.py "$man" "$tmp/ls.json" \
			>"$tmp/mc" ||
		! python3 -I tests/lab/refs-cat-check.py "$B/refs-cat" "$man" \
			"$raw" auto --all >"$tmp/rc"; then
		echo "itest: FAIL replayed image $name:"
		sed 's/^/    /' "$tmp/mc" "$tmp/rc" | head -6
		fails=$((fails + 1))
	fi
done

# release 1.5 F2 (spec 025): refs-recover on the stepped captures of
# cache/forensics (EXP-140 to EXP-145, F-FOR-005, F-FOR-006): never wrong
# data called complete or unverified, every deleted file with a row found
for raw in "$cache"/forensics/*.raw; do
	[[ -f $raw ]] || continue
	name=$(basename "$raw" .raw)
	if ! python3 -I tests/lab/recover-check.py "$B/refs-recover" "$raw" \
		"${raw%.raw}.expected.json" >"$tmp/rc"; then
		echo "itest: FAIL refs-recover on $name:"
		sed 's/^/    /' "$tmp/rc" | head -6
		fails=$((fails + 1))
	fi
done

# release 1.5 F4 (spec 027, F-USN-001 to F-USN-006): the change journal
# of cache/usn (EXP-152 3.4, EXP-153 3.7, EXP-154/155 3.14 4K/64K, EXP-156
# wrapped) equals Windows' fsutil usn readjournal, record by record
if compgen -G "$cache/usn/*.usn.csv" >/dev/null; then
	if ! python3 -I tests/lab/usn-check.py --tool "$B/refs-usn" \
		"$cache/usn" >"$tmp/uc"; then
		echo "itest: FAIL change journal (usn-check):"
		grep -v '^ok' "$tmp/uc" | sed 's/^/    /' | head -8
		fails=$((fails + 1))
	fi
fi

# release 1.5 F1: on a cleanly shut down volume the older checkpoint holds
# the same files (F-CKPT-049): the base images of 3.4, 3.7 and 3.14
for vhd in "$cache"/refs-3.4/base_*.vhd "$cache"/refs-3.7/base_*.vhd \
	"$cache"/refs-3.14/base_*.vhd; do
	[[ -f $vhd ]] || continue
	name=$(basename "$vhd" .vhd)
	if ! "$B/refs-ls" -R --json --checkpoint older "$vhd" >"$tmp/ls.json" \
		2>"$tmp/err" ||
		! python3 -I tests/lab/manifest-check.py "${vhd%.vhd}.manifest.json" \
			"$tmp/ls.json" >"$tmp/mc"; then
		echo "itest: FAIL older checkpoint tree of $name:"
		sed 's/^/    /' "$tmp/mc" "$tmp/err" | head -6
		fails=$((fails + 1))
	fi
done

# spec 029 FR-009: refs-info --strict on the image sets of SC-004
# (tests/lab/strict-sets.conf; images not present are skipped)
if ! tests/lab/strict-check.sh "$B" "$cache" >"$tmp/sc"; then
	echo "itest: FAIL strict checks (strict-check):"
	grep -v '^strict-check: [0-9]* as expected' "$tmp/sc" | sed 's/^/    /' | head -8
	fails=$((fails + 1))
fi

if ((verify)); then
	cut -d' ' -f1 "$tmp/images" |
		nice -n 19 ionice -c3 xargs -P "$(nproc)" -n1 sha256sum >"$tmp/sums"
	while read -r got vhd; do
		want=$(jq -r .image_sha256 "${vhd%.vhd}.meta.json")
		[[ "$got" == "$want" ]] || { echo "itest: FAIL $vhd changed"; fails=$((fails + 1)); }
	done <"$tmp/sums"
	echo "itest: image checksums verified ($(wc -l <"$tmp/sums") images)"
fi

if ((fails)); then
	echo "itest: $fails failed"
	exit 1
fi
echo "itest: all passed"
