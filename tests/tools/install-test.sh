#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# install-test.sh: make install and make uninstall into a staging
# directory (spec 006 T012, FR-042): with PREFIX and DESTDIR exactly the
# tools (refs-fuse with libfuse 3.10+), mkfs.refs and refs-upgrade, their
# manual pages and refs(5) are installed, the installed tools
# run, and uninstall removes exactly those files. Run by "make test".
# Exit status: 0 all passed, 1 a test failed.

set -u
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

fail() {
	echo "install-test: FAIL: $*"
	fails=$((fails + 1))
}

tools="refs-cat refs-extract refs-info refs-log refs-ls refs-recover refs-usn"
# refs-fuse where libfuse 3.10 or later is found (spec 007)
pkg-config --atleast-version=3.10 fuse3 2>/dev/null && tools="$tools refs-fuse"
want=$( { for t in $tools; do
		echo "opt/refs/bin/$t"
		echo "opt/refs/share/man/man1/$t.1"
	done
		echo "opt/refs/sbin/mkfs.refs"
		echo "opt/refs/share/man/man8/mkfs.refs.8"
		echo "opt/refs/share/man/man5/refs.5"
		echo "opt/refs/sbin/fsck.refs"
		echo "opt/refs/share/man/man8/fsck.refs.8"
		echo "opt/refs/sbin/refs-upgrade"
		echo "opt/refs/share/man/man8/refs-upgrade.8"; } | sort)

make -s install PREFIX=/opt/refs DESTDIR="$tmp" >"$tmp.log" 2>&1 ||
	fail "make install: $(tail -3 "$tmp.log")"
got=$(cd "$tmp" && find . -type f -printf '%P\n' | sort)
[[ "$got" == "$want" ]] || fail "installed files: $got"
for t in $tools; do
	"$tmp/opt/refs/bin/$t" --version | grep -q "^$t (linux-refs) " ||
		fail "$t does not run"
	[[ $(stat -c %a "$tmp/opt/refs/bin/$t") == 755 ]] || fail "$t mode"
	MANWIDTH=80 man -l "$tmp/opt/refs/share/man/man1/$t.1" 2>/dev/null |
		grep -q "^NAME" || fail "$t.1 does not render"
done
# mkfs.refs (spec 040): sbin and man8
"$tmp/opt/refs/sbin/mkfs.refs" --version | grep -q "^mkfs.refs (linux-refs) " ||
	fail "mkfs.refs does not run"
[[ $(stat -c %a "$tmp/opt/refs/sbin/mkfs.refs") == 755 ]] || fail "mkfs.refs mode"
MANWIDTH=80 man -l "$tmp/opt/refs/share/man/man8/mkfs.refs.8" 2>/dev/null |
	grep -q "^NAME" || fail "mkfs.refs.8 does not render"
# the kernel driver's mount options (spec 042): man5
MANWIDTH=80 man -l "$tmp/opt/refs/share/man/man5/refs.5" 2>/dev/null |
	grep -q "^NAME" || fail "refs.5 does not render"
# mkfs -t refs finds it in sbin (spec 040 T071); the wrapper keeps -V for
# itself, so the long form carries the version
PATH="$tmp/opt/refs/sbin:$PATH" mkfs -t refs -- -n --fs-version 3.7 \
	--size 2147483648 "$tmp/mkfs-probe.img" 2>&1 | grep -q "ReFS 3.7" ||
	fail "mkfs -t refs does not find mkfs.refs"
[[ ! -e "$tmp/mkfs-probe.img" ]] || fail "mkfs -n created the image"
# an existing file next to them is left alone
echo keep >"$tmp/opt/refs/bin/other-tool"
make -s uninstall PREFIX=/opt/refs DESTDIR="$tmp" >"$tmp.log" 2>&1 ||
	fail "make uninstall"
got=$(cd "$tmp" && find . -type f -printf '%P\n')
[[ "$got" == "opt/refs/bin/other-tool" ]] || fail "after uninstall: $got"
rm -f "$tmp.log"

if ((fails)); then
	echo "install-test: $fails failed"
	exit 1
fi
echo "install-test: all passed"
