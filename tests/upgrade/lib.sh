# SPDX-License-Identifier: GPL-2.0-only
# shellcheck shell=bash
#
# lib.sh: helpers shared by the refs-upgrade test scripts (spec 043, block I).
# Source this file; do not execute it. The caller sets "set -euo pipefail".
#
# A script that needs a binary which is not built exits 77 (skipped).

UPG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC2034 # used by the scripts that source this file
UPG_REPO="$(cd "$UPG_DIR/../.." && pwd)"
# The image parameters of every mkfs test image: invented, reproducible.
UPG_SEED=5
UPG_TIME=133000000000000000

upg_say() {
	printf '%s\n' "$*"
}

# upg_skip REASON: nothing can run here, exit 77.
upg_skip() {
	printf '%s: skipped: %s\n' "$(basename -- "$0")" "$*" >&2
	exit 77
}

# upg_need_bins BIN...: every one must be an executable file, else exit 77.
upg_need_bins() {
	local b
	for b in "$@"; do
		[[ -x "$b" ]] || upg_skip "missing binary $b (build it first)"
	done
}

# upg_tmpdir: make the scratch directory TMP (removed on exit).
upg_tmpdir() {
	TMP=$(mktemp -d "${TMPDIR:-/tmp}/refs-upgrade-test.XXXXXX")
	# shellcheck disable=SC2064
	trap "rm -rf -- '$TMP'" EXIT
}

# upg_mkimg BUILD VERSION OUT [mkfs options...]: a 2 GiB test image.
upg_mkimg() {
	local build=$1 ver=$2 out=$3
	shift 3
	"$build/mkfs.refs.test" -V "$ver" --size 2G --seed "$UPG_SEED" \
		--time "$UPG_TIME" -q "$@" "$out"
}

# upg_copy SRC DST: a sparse copy, writable even when SRC is read-only.
upg_copy() {
	cp --sparse=always -- "$1" "$2" && chmod u+w -- "$2"
}

# upg_same A B: the two files are byte for byte equal.
upg_same() {
	cmp -s -- "$1" "$2"
}

# upg_version IMAGE BUILD: the ReFS version of an image ("3.4", ...).
upg_version() {
	"$2/refs-info" --json "$1" | sed -n 's/^{"version":"\([0-9.]*\)".*/\1/p'
}

# upg_vbr_flags IMAGE BUILD: the boot sector flags of an image, in decimal.
upg_vbr_flags() {
	"$2/refs-info" --json "$1" | sed -n 's/.*"vbr_flags":\([0-9]*\).*/\1/p'
}

# upg_step_of FROM TO [VBRFLAGS]: the step name U1 to U13 (spec 043, 048;
# U13 is 3.7 to 3.14 from a source with VBR flags 0x06, G-10) or empty.
upg_step_of() {
	case "$1>$2" in
	3.4\>3.7) echo U1 ;;
	3.4\>3.14) echo U2 ;;
	3.7\>3.14) if [[ "${3:-}" == 6 ]]; then echo U13; else echo U3; fi ;;
	3.1\>3.4) echo U4 ;;
	3.2\>3.4) echo U5 ;;
	3.3\>3.4) echo U6 ;;
	3.1\>3.7) echo U7 ;;
	3.2\>3.7) echo U8 ;;
	3.3\>3.7) echo U9 ;;
	3.1\>3.14) echo U10 ;;
	3.2\>3.14) echo U11 ;;
	3.3\>3.14) echo U12 ;;
	esac
}

# upg_has_marker IMAGE: the image carries the marker MKFSTEST of the test build
# of mkfs.refs in its first 128 MiB (such an image never goes to Windows). No
# "grep -q": it would leave early, head would die of SIGPIPE and pipefail would
# turn the answer into "no".
upg_has_marker() {
	head -c $((128 << 20)) "$1" | grep -a MKFSTEST >/dev/null
}
