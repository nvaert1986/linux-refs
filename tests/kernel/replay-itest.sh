#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# replay-itest.sh: the log replay of spec 041 in the kernel driver, in the
# test VMs (T027, T033), on the replay oracles of tests/lab/itest-replay.sh
# (tests/lab/replay-cases.sh: Windows' unclean captures and cuts, each with
# the volume or the manifest Windows left after its own replay):
#   r1  each image attached read-only and mounted with
#       ro,replay,unverified=replay (R1: the replay into memory); the
#       kernel's listing (path, type, size, SHA-256 of every file) against
#       Windows' replayed manifest (listing-check.py) or the tools' view of
#       Windows' replayed volume (older-check.py --plain); the image is
#       attached read-only, so it cannot change
#   rw  each image copied, attached writable and mounted read-write with
#       unverified=replay (the read-write replay at the mount, spec 042's
#       flow), walked by the kernel and unmounted cleanly; the kernel's
#       listing as above; after the VM the copy must be clean
#       (refs-info), pass refs-info --check --strict without an error and
#       equal Windows' result by the tools' listing and the data of every
#       file
# A volume whose replay the tools refuse (refs-ls --replay --unverified
# replay) must be refused by the kernel too, with the tools' reason: R1
# "log replay refused: REASON", read-write "read-write refused: volume not
# shut down cleanly; log replay refused: REASON; mount with -o ro to
# read", and a refused copy must stay byte-identical to its image.
# The read-write refusals replay-cases.sh documents (refuse_rw, rule
# cont0: 3.1 to 3.3, the replay's pages do not fit in the format-time
# metadata container) replay in R1 but must be refused read-write with
# that rule's reason, the copy unchanged (as tests/lab/itest-replay.sh
# --rw counts them: documented).
#
# Usage: tests/kernel/replay-itest.sh BZIMAGE [r1|rw|both]
# Run it once per kernel variant: REFS_MODULE (the module variant) and
# REFS_APPEND (the KASAN variant: panic_on_warn=1) pass through to run.sh,
# which takes the VM lock. The kernel needs CONFIG_REFS_FS_WRITE (the
# replay is a write transaction). The tools (REFS_TOOLS, default
# userspace/build) must be the same source as the kernel. Images:
# LAB_CACHE_DIR (tests/lab/lab.conf) and REPLAY_LAB_DIR (default
# /mnt/vm/linux-refs); copies in /mnt/vm/linux-refs-work, REPLAY_BATCH
# images per VM (default 8; each rw copy takes the image's used space).
# Exit status: 0 passed, 1 not, 2 setup, 77 no oracle found.
set -uo pipefail
export VM_TIMEOUT=${VM_TIMEOUT:-1800}
bz=${1:?usage: replay-itest.sh BZIMAGE [r1|rw|both]}
modes=${2:-both}
case $modes in
r1 | rw) ;;
both) modes="r1 rw" ;;
*) echo "usage: replay-itest.sh BZIMAGE [r1|rw|both]"; exit 2 ;;
esac
repo=$(cd "$(dirname "$0")/../.." && pwd)
B=${REFS_TOOLS:-$repo/userspace/build}
# shellcheck source=tests/lab/common.sh
. "$repo/tests/lab/common.sh"
cache=${LAB_CACHE_DIR:?}
lab=${REPLAY_LAB_DIR:-/mnt/vm/linux-refs}
batch=${REPLAY_BATCH:-8}
# shellcheck source=tests/lab/replay-cases.sh
. "$repo/tests/lab/replay-cases.sh"
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work replay.XXXXXX)
trap 'rm -rf "$work"' EXIT
for t in refs-ls refs-info refs-extract refs-cat; do
	[[ -x $B/$t ]] || { echo "replay-itest: no $B/$t"; exit 2; }
done

# the tools' verdict per image: "ok", or the reason of the refusal
names=() imgs=() kinds=() oracles=() verdict=()
for c in "${cases[@]}"; do
	IFS='|' read -r name img kind oracle <<<"$c"
	[[ -f $img && -f $oracle ]] || continue
	"$B/refs-ls" -R --json --replay --unverified replay "$img" \
		>/dev/null 2>"$work/err"
	rc=$?
	r=$(grep -o 'log replay refused: .*' "$work/err" | head -1)
	if ((rc == 0)); then
		v=ok
	elif [[ -n $r ]]; then
		v=${r#log replay refused: }
	else
		echo "replay-itest: $name: the tools fail without a refusal:"
		sed 's/^/    /' "$work/err" | head -4
		v=tools-fail
	fi
	names+=("$name")
	imgs+=("$img")
	kinds+=("$kind")
	oracles+=("$oracle")
	verdict+=("$v")
done
if ((${#names[@]} == 0)); then
	echo "replay-itest: no replay oracles in $cache or $lab"
	exit 77
fi

fail=0
declare -A tally

# the kernel's listing of disk $1 against oracle $3 of kind $2
klisting() {
	if [[ $2 == manifest ]]; then
		python3 -I "$repo/tests/kernel/listing-check.py" ${5:+--rw} --disk "$1" "$3" \
			"$4" >"$work/kc" 2>&1
	else
		python3 -I "$repo/tests/kernel/older-check.py" --plain --disk "$1" \
			"$B" "$3" "$4" >"$work/kc" 2>&1
	fi
}

# the copy $1 against oracle $3 of kind $2 with the tools (as
# tests/lab/itest-replay.sh --rw); $4 the case's name, for what its oracle
# cannot check (replay-cases.sh nocheck); refs-info --check --strict
# must find no error on every copy
tcheck() {
	local copy=$1 kind=$2 oracle=$3 fact=${nocheck[$4]:-} lc=() lr=0
	grep -q 'Shut down cleanly: *yes' <("$B/refs-info" "$copy" 2>/dev/null) ||
		{ echo "not shut down cleanly"; return 1; }
	"$B/refs-info" --check --strict "$copy" >"$work/check" 2>&1 ||
		{ echo "refs-info --check --strict: $(grep 'Result' "$work/check" | paste -sd ' ')"; return 1; }
	"$B/refs-ls" -R --json "$copy" >"$work/ls.json" 2>/dev/null ||
		{ echo "refs-ls failed"; return 1; }
	rm -rf "$work/ours" "$work/theirs"
	"$B/refs-extract" "$copy" / "$work/ours" >/dev/null 2>&1
	if [[ $kind == manifest ]]; then
		python3 -I "$repo/tests/lab/manifest-check.py" "$oracle" \
			"$work/ls.json" >"$work/mc" 2>&1 &&
			python3 -I "$repo/tests/lab/extract-check.py" "$oracle" \
				"$work/ours" >>"$work/mc" 2>&1
	else
		[[ -n $fact ]] && lc=(--trimmed-alloc "$fact")
		"$B/refs-ls" -R --json "$oracle" >"$work/theirs.json" 2>/dev/null &&
			{
				python3 -I "$repo/tests/lab/listing-compare.py" \
					"${lc[@]}" "$work/ls.json" \
					"$work/theirs.json" >"$work/mc" 2>&1
				lr=$?
				((lr == 0 || (lr == 3 && ${#lc[@]})))
			} &&
			"$B/refs-extract" "$oracle" / "$work/theirs" >/dev/null 2>&1 &&
			diff -rq "$work/ours" "$work/theirs" >>"$work/mc" 2>&1
	fi
	local rc=$?
	rm -rf "$work/ours" "$work/theirs"
	((rc == 0)) || { echo "differs from Windows' result: $(head -2 "$work/mc" | paste -sd ' ')"; return 1; }
	if ((lr == 3)); then
		echo "not checkable ($fact): $(grep -c '^not checkable' "$work/mc") allocated size(s)"
	fi
	return 0
}

letters=abcdefghijklmnopqrstuvwxyz
# the start of the kernel's line for a documented cont0 refusal (rw)
cont0_want="read-write refused: volume not shut down cleanly; log replay refused: 3.1 to 3.3: the replay needs metadata pages outside the format-time container (Server 2016 fails there"

# documented i: the case of index i is a documented read-write refusal
# (replay-cases.sh refuse_rw) in this mode
documented() {
	[[ $mode == rw && ${refuse_rw[${names[$1]}]:-} == cont0 ]]
}

# one VM for the images $@ (indexes into the arrays) in mode $mode
vm_batch() {
	local args=() files=() i j k d log ok line want copy r
	for i in "$@"; do
		if [[ $mode == r1 ]]; then
			if [[ ${verdict[i]} == ok ]]; then
				if [[ ${kinds[i]} == manifest ]]; then
					args+=("${imgs[i]}::replay::manifest=${oracles[i]}")
				else
					args+=("${imgs[i]}::replay::oracle=${oracles[i]}")
				fi
			else
				args+=("${imgs[i]}::replay=ref")
			fi
			files+=("${imgs[i]}")
		else
			copy=$work/${names[i]}.raw
			cp --sparse=always "${imgs[i]}" "$copy" && chmod u+w "$copy" ||
				{ echo "replay-itest: cannot copy ${names[i]}"; return 2; }
			if [[ ${verdict[i]} == ok ]] && ! documented "$i"; then
				args+=("$copy::rw=replay")
			else
				args+=("$copy::rw=replayref")
			fi
			files+=("$copy")
		fi
	done
	"$repo/tests/kernel/run.sh" "$bz" "${args[@]}" >"$work/run.txt" 2>&1
	r=$?
	grep -E '^run:' "$work/run.txt" | grep -v '^run: img[0-9]*replay' | sed 's/^/    /'
	((r)) && fail=1
	log=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$work/run.txt" | head -1)
	k=0
	for i in "$@"; do
		d=vd${letters:k:1}
		ok=1
		if [[ ${verdict[i]} != ok ]] || documented "$i"; then
			if [[ $mode == r1 ]]; then
				want="log replay refused: ${verdict[i]}"
			else
				want="read-write refused: volume not shut down cleanly; log replay refused: ${verdict[i]}"
				documented "$i" && want=$cont0_want
				cmp -s "${files[k]}" "${imgs[i]}" ||
					{ echo "replay-itest: FAIL ${names[i]} ($mode): the refused copy changed"; ok=0; }
			fi
			line=$(grep -a "refs: ${d}[0-9]*: " "$log" | grep -aF -m1 -- "$want")
			if [[ -z $line ]]; then
				echo "replay-itest: FAIL ${names[i]} ($mode): no kernel line \"$want\""
				grep -a -m2 "refs: ${d}[0-9]*: " "$log" | sed 's/^/    /'
				ok=0
			fi
			if ((ok)) && documented "$i"; then
				echo "replay-itest: ${names[i]} ($mode): documented refusal (replay-cases.sh refuse_rw): ${refuse_rw[${names[i]}]}"
				tally[$mode documented]=$((${tally[$mode documented]:-0} + 1))
			elif ((ok)); then
				echo "replay-itest: ${names[i]} ($mode): refused as the tools: ${verdict[i]}"
				tally[$mode refused]=$((${tally[$mode refused]:-0} + 1))
			fi
		else
			j=img${k}replay
			rwflag=
			[[ $mode == rw ]] && j=rwreplay$k && rwflag=1
			if ! klisting "$j" "${kinds[i]}" "${oracles[i]}" "$log.listing" ${rwflag:+rw}; then
				echo "replay-itest: FAIL ${names[i]} ($mode): the kernel's listing:"
				sed 's/^/    /' "$work/kc" | head -6
				ok=0
			fi
			if [[ $mode == rw ]] && ! r=$(tcheck "${files[k]}" "${kinds[i]}" "${oracles[i]}" "${names[i]}"); then
				echo "replay-itest: FAIL ${names[i]} (rw): the copy: $r"
				ok=0
			fi
			((ok)) && echo "replay-itest: ${names[i]} ($mode): equal to Windows' replay ($(cat "$work/kc"))"
			((ok)) && tally[$mode equal]=$((${tally[$mode equal]:-0} + 1))
		fi
		((ok)) || { fail=1; tally[$mode failed]=$((${tally[$mode failed]:-0} + 1)); }
		[[ $mode == rw ]] && rm -f "${files[k]}"
		k=$((k + 1))
	done
	return 0
}

for mode in $modes; do
	idx=()
	for i in "${!names[@]}"; do
		[[ ${verdict[i]} == tools-fail ]] && { fail=1; continue; }
		idx+=("$i")
		if ((${#idx[@]} == batch)); then
			vm_batch "${idx[@]}" || exit 2
			idx=()
		fi
	done
	((${#idx[@]})) && { vm_batch "${idx[@]}" || exit 2; }
	echo "replay-itest: $mode: ${tally[$mode equal]:-0} equal to Windows, ${tally[$mode refused]:-0} refused as the tools, ${tally[$mode documented]:-0} documented read-write refusals, ${tally[$mode failed]:-0} failed, of ${#names[@]} images"
done
exit $fail
