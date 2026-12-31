# SPDX-License-Identifier: GPL-2.0-only
# shellcheck shell=bash
# shellcheck disable=SC2154 # the variables are those of release-gate.sh
#
# gate-ready.sh: what must be right before a part of release-gate.sh starts.
# Each of these once cost a gate hours or a wrong pass: a part ran on a tree
# with changes, a segment on 11 of 37 seed volumes (2026-12-22), a write part
# on the kernels of the release before (2026-12-22), and tests that had been
# skipped for a missing image looked like passed ones.
#
# Sourced by release-gate.sh. Every function takes its input as arguments or
# from the gate's variables, prints what is wrong, and returns 1 for it.

# the seed volumes of the core writer fuzzer, for versions 3.1 to 3.14
QSEEDS="3.1-c10 3.1-cont0 3.1-mkfs4k 3.1-mkfs64k 3.1-mkfsI4k 3.1-w840 3.1-w840s1 3.1-w851s5 3.1-w853s5k64 3.1-w863s3"
QSEEDS+=" 3.2-mkfs4k 3.2-mkfs64k 3.2-mkfsI4k 3.2-w841 3.2-w841s1 3.2-w852s5 3.2-w854s5k64 3.2-w864s3"
QSEEDS+=" 3.3-mkfs4k 3.3-mkfs64k 3.3-w439 3.4-4k 3.4-64k mkfs-3.4-4k mkfs-3.4-64k"
QSEEDS+=" 3.7-4k 3.7-64k 3.7-upg34 3.7-upg34q mkfs-3.7-4k mkfs-3.7-64k"
QSEEDS+=" 3.14-4k 3.14-64k 3.14-upg34 3.14-upg34q mkfs-3.14-4k mkfs-3.14-64k"
# the folders of the round-trip set: with a step file, and seeds only
RSEEDS="3.4-4k 3.4-64k 3.7-4k 3.7-64k 3.14-4k 3.14-64k mkfs-3.4-4k mkfs-3.4-64k mkfs-3.7-4k mkfs-3.7-64k mkfs-3.14-4k mkfs-3.14-64k"
RSEEDS_ONLY="3.7-upg34 3.7-upg34q 3.14-upg34 3.14-upg34q"
KSEEDS="3.4-4k 3.7-4k 3.14-4k mkfs-3.14-64k"
# review tests that may be skipped: their images are gone (the q120 images of
# g10e-sd-hash.sh since 2026-12-17)
SKIPS_KNOWN="tests/review/g10e-sd-hash.sh"

# seeds_there DIR FILE FOLDER...: DIR/FOLDER/FILE is there for every FOLDER
seeds_there() {
	local dir=$1 file=$2 f bad=0
	shift 2
	for f; do
		[[ -s $dir/$f/$file ]] && continue
		echo "missing: $dir/$f/$file"
		bad=1
	done
	return $bad
}

# the 3.x seeds of PART
part_seeds() {
	local bad=0
	# shellcheck disable=SC2086 # lists of words
	case $1 in
	write)
		seeds_there "$rset" seed.raw $RSEEDS $RSEEDS_ONLY || bad=1
		seeds_there "$rset" step-run/step.txt $RSEEDS || bad=1
		seeds_there "$kseq" seed.raw $KSEEDS || bad=1
		seeds_there "$kseq" step-run/step.txt $KSEEDS || bad=1 ;;
	segment-* | short)
		seeds_there "$qrset" seed.raw $QSEEDS || bad=1 ;;
	esac
	case $1 in
	write | checks | segment-* | short)
		v1x_seeds >"$tmpready" || { grep -v ': ok$' "$tmpready"; bad=1; } ;;
	esac
	return $bad
}

# versions_agree [DIR]: the version of the release notes is that of the
# tools, the module and every manual page
versions_agree() {
	local d=${1:-.} want f v other=()
	want=$(sed -n '1s/^# linux-refs \([^ ]*\) .*/\1/p' "$d/RELEASE-NOTES.md")
	[[ -n $want ]] || { echo "RELEASE-NOTES.md: no version in the first line"; return 1; }
	for f in userspace/Makefile fs/refs/refs_module.c "$d"/man/*.[1-8]; do
		f=${f#"$d"/}
		v=$(sed -n -e 's/^VERSION ?= *//p' \
			-e 's/^MODULE_VERSION("\(.*\)");$/\1/p' \
			-e 's/^\.TH .*"linux-refs \([^"]*\)".*/\1/p' "$d/$f" | head -1)
		[[ $v == "$want" ]] || other+=("$f ${v:-none},")
	done
	((${#other[@]})) || return 0
	v=${other[*]}
	echo "version $want in RELEASE-NOTES.md, but: ${v%,}"
	return 1
}

# switches_agree [DIR]: the release notes name every version whose writing is
# switched off (refs_wver.c), and no other. The steps for it run through the
# test switch, so they pass on a version no user can write.
switches_agree() {
	local d=${1:-.} v bad=0 off
	off=$(sed -n 's/^\t{ REFS_WVER_\(.\)\(.\), [A-Z0-9_]*, false,.*/\1.\2/p' \
		"$d/fs/refs/refs_wver.c")
	for v in 1.1 1.2; do
		# the notes of this release only
		if sed '2,$ { /^# linux-refs /,$d }' "$d/RELEASE-NOTES.md" |
			grep -qF "ReFS $v stays read-only"; then
			[[ $off == *"$v"* ]] && continue
			echo "RELEASE-NOTES.md: ReFS $v stays read-only, but its switch is on"
		else
			[[ $off == *"$v"* ]] || continue
			echo "writing ReFS $v is switched off, RELEASE-NOTES.md does not say so"
		fi
		bad=1
	done
	return $bad
}

# tree_changes: the changes a part would test and no commit has. The write
# baseline the write part stores is its output, read by no part; a new file
# counts where a test or a build would find it.
tree_changes() {
	git status --porcelain --untracked-files=no -- . \
		':!tests/perf/baseline/*-write.*'
	git status --porcelain --untracked-files=all -- fs userspace fuzz \
		scripts tests ':!tests/perf/baseline/*-write.*' | grep '^??'
}

# room_for PART DIR: GiB free on the volume of DIR. The 2.0.0-beta6 gate kept
# 20 GiB of spaces-rw and 5 of write; both have more while they run.
room_for() {
	local need=10 free
	case $1 in
	write) need=20 ;;
	spaces-rw) need=30 ;;
	esac
	free=$(df -BG --output=avail "$2" | tail -1 | tr -dc 0-9)
	((free >= need)) && return 0
	echo "$2: $free GiB free, $1 needs $need"
	return 1
}

# kernel_current VARIANT-FOLDER: the kernel was built from the driver of this
# tree. All work trees share the folder of the kernels.
kernel_current() {
	local have
	[[ -s $K/$1/arch/x86/boot/bzImage ]] || { echo "$1: not built"; return 1; }
	have=$(cat "$K/$1/refs-source" 2>/dev/null)
	[[ $have == "$(refs_source_id "$repo")" ]] ||
		{ echo "$1: built from another driver (${have:-no record})"; return 1; }
}

# skipped_in LOG...: the tests "make test" and "make itest" left out, apart
# from the known ones, which are only named
skipped_in() {
	local t bad=0
	while read -r t; do
		if [[ " $SKIPS_KNOWN " == *" $t "* ]]; then
			echo "$t: skipped, known"
		else
			echo "$t: skipped"
			bad=1
		fi
	done < <(sed -n 's/^\(tests\/[^ ]*\): skipped.*/\1/p' "$@" | sort -u)
	return $bad
}

# part_ready PART: everything above for PART
part_ready() {
	local n bad=0
	n=$(tree_changes)
	[[ -z $n ]] || { echo "uncommitted changes:"; echo "$n" | head -20; bad=1; }
	versions_agree || bad=1
	switches_agree || bad=1
	tmpready=$(mktemp)
	part_seeds "$1" || bad=1
	rm -f "$tmpready"
	if [[ $1 == spaces-rw ]]; then
		n=$("$(sspaces_dir)/build/sspaces-setup" --help 2>&1)
		[[ $n == *--read-write* ]] ||
			{ echo "$(sspaces_dir): no --read-write; set SSPACES_DIR to a 2.x tree"; bad=1; }
	fi
	room_for "$1" "$G" || bad=1
	return $bad
}
