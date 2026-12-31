#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# build-kernel.sh: a minimal test kernel with the ReFS driver (spec 008
# T004). Downloads linux-VERSION.tar.xz and its signature from kernel.org
# once, checks the signature (a keyring of its own, keys from kernel.org's
# WKD; the user's ~/.gnupg is not touched), unpacks a tree per version,
# adds fs/refs with scripts/kernel-integrate.sh, and builds bzImage (and
# modules for the module variant) from tinyconfig plus the fragments in
# tests/kernel/config/. Low priority. Everything on /mnt/vm.
#
# Usage: tests/kernel/build-kernel.sh VERSION
#        [builtin|module|kasan|fuzz|perf|lockdep|nowrite]
# nowrite (spec 038 T028, FR-021): the module variant without the writer
# (CONFIG_REFS_FS_WRITE not set), the read-only driver of 1.x.
# Prints the path of the bzImage on success; refs-source beside the kernel's
# .config names the driver it was built from (refs_source_id() in workvol.sh).
#
# With SSPACES_DIR set (a linux-storage-spaces checkout, spec 020 T001) the
# kernel gets device-mapper as well (config/dm.config), goes to
# build/VERSION-VARIANT-dm, and linux-storage-spaces' dm-sspaces.ko is built
# out of tree against it (a copy of its dm/ in the build folder).
set -euo pipefail
ver=${1:?usage: build-kernel.sh VERSION [builtin|module|kasan|fuzz|perf|lockdep|nowrite]}
variant=${2:-builtin}
repo=$(cd "$(dirname "$0")/../.." && pwd)
K=${REFS_KERNEL_DIR:-/mnt/vm/linux-refs-kernels}
# shellcheck source=tests/kernel/workvol.sh
. "$repo/tests/kernel/workvol.sh"
refs_workvol_check build-kernel "$K"
src=$K/src
tree=$K/tree/linux-$ver
out=$K/build/$ver-$variant
sspaces=${SSPACES_DIR:-}
[[ -n $sspaces ]] && out=$out-dm
jobs=${JOBS:-$(nproc)}
log() { echo "build-kernel: $*" >&2; }

case $variant in
builtin) frags=() ;;
module | kasan | perf | lockdep) frags=("$repo/tests/kernel/config/$variant.config") ;;
# the KASAN kernel with checksum mismatches accepted (spec 010 T001)
fuzz) frags=("$repo/tests/kernel/config/kasan.config"
	     "$repo/tests/kernel/config/fuzz.config") ;;
nowrite) frags=("$repo/tests/kernel/config/module.config"
		"$repo/tests/kernel/config/nowrite.config") ;;
*) log "unknown variant $variant"; exit 2 ;;
esac
if [[ -n $sspaces ]]; then
	[[ -f $sspaces/dm/Kbuild ]] ||
		{ log "SSPACES_DIR: no dm/Kbuild in $sspaces"; exit 2; }
	frags+=("$repo/tests/kernel/config/dm.config")
fi

mkdir -p "$src" "$K/tree" "$K/build"
tarball=$src/linux-$ver.tar.xz
if [[ ! -f $tarball ]]; then
	base=https://cdn.kernel.org/pub/linux/kernel/v${ver%%.*}.x
	log "downloading linux-$ver"
	curl -fsSL -o "$tarball.part" "$base/linux-$ver.tar.xz"
	curl -fsSL -o "$src/linux-$ver.tar.sign" "$base/linux-$ver.tar.sign"
	mv "$tarball.part" "$tarball"
fi
# the signature covers the uncompressed tar
export GNUPGHOME=$K/gnupg
if [[ ! -d $GNUPGHOME ]]; then
	mkdir -m 700 "$GNUPGHOME"
	gpg --batch --quiet --auto-key-locate clear,wkd \
		--locate-keys torvalds@kernel.org gregkh@kernel.org >/dev/null
fi
if [[ ! -f $src/linux-$ver.verified ]]; then
	xz -dc "$tarball" | gpg --batch --verify "$src/linux-$ver.tar.sign" - \
		2>"$src/linux-$ver.gpg.log" ||
		{ log "signature check failed:"; cat "$src/linux-$ver.gpg.log" >&2; exit 1; }
	grep -q 'Good signature' "$src/linux-$ver.gpg.log" ||
		{ log "no good signature"; exit 1; }
	touch "$src/linux-$ver.verified"
	log "signature good: $(grep -o 'from "[^"]*"' "$src/linux-$ver.gpg.log" | head -1)"
fi
if [[ ! -d $tree ]]; then
	log "unpacking linux-$ver"
	tar -xJf "$tarball" -C "$K/tree"
fi
"$repo/scripts/kernel-integrate.sh" "$tree" >&2

mkdir -p "$out"
# which driver this kernel holds; none while it is being built
rm -f "$out/refs-source"
source_id=$(refs_source_id "$repo")
make -s -C "$tree" O="$out" tinyconfig >&2
"$tree/scripts/kconfig/merge_config.sh" -m -O "$out" "$out/.config" \
	"$repo/tests/kernel/config/base.config" "${frags[@]}" >/dev/null
# panic on a hung task: a bool up to 6.18, a count of hung tasks since
# 7.0 (a boot parameter would come after the built-in KUnit suites)
if grep -A1 '^config BOOTPARAM_HUNG_TASK_PANIC' "$tree/lib/Kconfig.debug" |
	grep -q '^\s*int'; then
	"$tree/scripts/config" --file "$out/.config" --set-val BOOTPARAM_HUNG_TASK_PANIC 1
else
	"$tree/scripts/config" --file "$out/.config" --enable BOOTPARAM_HUNG_TASK_PANIC
fi
make -s -C "$tree" O="$out" olddefconfig >&2
# every option the fragments ask for must have survived olddefconfig (a
# later fragment overrides an earlier one: base REFS_FS=y, module =m)
cat "$repo/tests/kernel/config/base.config" "${frags[@]}" |
	grep -E '^(CONFIG_[A-Z0-9_]+=.*|# CONFIG_[A-Z0-9_]+ is not set)$' |
	tac | awk '{ s = $0; sub(/^# /, "", s); sub(/[= ].*/, "", s) }
		!seen[s]++' |
	while read -r want; do
		grep -qxF -- "$want" "$out/.config" ||
			echo "$want"
	done >"$out/.config.missing"
# a requested option that did not survive is an error, not a warning: a
# KASAN kernel without KASAN once passed as one (spec 010 T001)
if [[ -s $out/.config.missing ]]; then
	log "error: requested options not in the final configuration:"
	sed 's/^/    /' "$out/.config.missing" >&2
	exit 1
fi
targets=bzImage
[[ $variant == module || $variant == nowrite || -n $sspaces ]] &&
	targets="bzImage modules"
log "building $ver-$variant ($targets) with -j$jobs"
nice -n 19 ionice -c3 make -s -C "$tree" O="$out" -j"$jobs" $targets \
	KCFLAGS=-Werror >&2
if [[ -n $sspaces ]]; then
	rm -rf "$out/sspaces"
	mkdir -p "$out/sspaces"
	cp "$sspaces"/dm/Kbuild "$sspaces"/dm/*.[ch] "$out/sspaces/"
	log "building dm-sspaces.ko from $sspaces"
	nice -n 19 ionice -c3 make -s -C "$out" M="$out/sspaces" -j"$jobs" \
		modules KCFLAGS=-Werror >&2
	[[ -f $out/sspaces/dm-sspaces.ko ]] ||
		{ log "no dm-sspaces.ko"; exit 1; }
fi
echo "$source_id" >"$out/refs-source"
echo "$out/arch/x86/boot/bzImage"
