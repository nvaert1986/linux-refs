#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# refs-fuse-ea-test.sh: extended attributes through refs-fuse (spec 050
# T013, T014): setxattr, getxattr, listxattr and removexattr of
# system.refs_ea.<NAME> on a fresh 3.14 volume at 4 and 64 KiB (names
# upper-cased, set order, EEXIST, ENODATA, EINVAL, the last EA removed),
# a folder with children, -o wsl chmod writing $LXMOD, the refusal on 3.7
# (EOPNOTSUPP, nothing written), lists in Windows' padded form (the
# shipped default) and unpadded (REFS_TEST_EA_PAD=1, a form Windows also
# accepts, F-FEAT-054). After each session the strict checker (its S18
# checks the EA pairs). Run by "make test" with the test build;
# skipped (exit 0) without refs-fuse, /dev/fuse, fusermount3 or python3.
# Invented names and values only.
# Exit status: 0 all passed (or skipped), 1 a test failed.

set -u
B="${1:-userspace/build/test}"
F="$B/refs-fuse"
if [[ ! -x "$F" || ! -c /dev/fuse ]] || ! command -v fusermount3 >/dev/null ||
   ! command -v python3 >/dev/null; then
	echo "refs-fuse-ea-test: skipped (refs-fuse, /dev/fuse, fusermount3 or python3 missing)"
	exit 0
fi
tmp=$(mktemp -d)
itmp=$(mktemp -d "${REFS_LAB_TMP:-${TMPDIR:-/tmp}}/refs-fuse-ea.XXXXXX")
m=$tmp/m
mkdir -p "$m"
pid=
fails=0

stop() {
	if mountpoint -q "$m"; then
		fusermount3 -u "$m" 2>/dev/null || fusermount3 -uz "$m"
	fi
	[[ -n $pid ]] && wait "$pid" 2>/dev/null
	pid=
}

cleanup() {
	stop
	rm -rf "$tmp" "$itmp"
}
trap cleanup EXIT

fail() {
	echo "refs-fuse-ea-test: FAIL: $*"
	fails=$((fails + 1))
}

# start IMAGE OPTIONS [pad1]: refs-fuse in the foreground, its log in
# $tmp/log; EA lists padded to 8 (the default) or, with "pad1", unpadded
start() {
	if [[ ${3:-} == pad1 ]]; then
		REFS_TEST_EA_PAD=1 "$F" -f -o "$2" "$1" "$m" >"$tmp/log" 2>&1 &
	else
		env -u REFS_TEST_EA_PAD "$F" -f -o "$2" "$1" "$m" >"$tmp/log" 2>&1 &
	fi
	pid=$!
	for _ in $(seq 50); do
		mountpoint -q "$m" && return 0
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	pid=
	fail "mount $2: $(cat "$tmp/log")"
	return 1
}

strict() {
	"$B/refs-info" --check --strict "$1" >"$tmp/strict" 2>&1 ||
		fail "$2: strict checker: $(grep -v '^ ' "$tmp/strict" | head -5)"
}

# x OP PATH NAME [VALUE] [FLAGS]: one xattr call; prints ok or the errno name
x() {
	python3 -I - "$@" <<'PY'
import errno, os, sys
op, path = sys.argv[1], sys.argv[2]
name = sys.argv[3] if len(sys.argv) > 3 else ""
full = "system.refs_ea." + name
try:
    if op == "set":
        flags = {"": 0, "create": os.XATTR_CREATE,
                 "replace": os.XATTR_REPLACE}[sys.argv[5] if len(sys.argv) > 5 else ""]
        os.setxattr(path, full, sys.argv[4].encode(), flags)
    elif op == "del":
        os.removexattr(path, full)
    elif op == "get":
        print(os.getxattr(path, full).decode(errors="replace"))
        sys.exit(0)
    elif op == "list":
        print(" ".join(n[len("system.refs_ea."):] for n in os.listxattr(path)
                       if n.startswith("system.refs_ea.")))
        sys.exit(0)
    print("ok")
except OSError as e:
    print("EOPNOTSUPP" if e.errno == errno.EOPNOTSUPP else
          errno.errorcode.get(e.errno, str(e.errno)))
PY
}

# want WHAT GOT EXPECTED
want() {
	[[ "$2" == "$3" ]] || fail "$1: got '$2', expected '$3'"
}

for cl in 4096 65536; do
	img=$itmp/ea-$cl.raw
	"$B/mkfs.refs" -q -V 3.14 -c "$cl" --size 1207959552 "$img" ||
		{ fail "mkfs 3.14 $cl"; continue; }
	start "$img" rw || continue
	mkdir "$m/d" && echo body >"$m/d/f" && echo child >"$m/d/c" ||
		fail "$cl: files"
	want "$cl set" "$(x set "$m/d/f" user.Lower one)" ok
	want "$cl set 2" "$(x set "$m/d/f" Zeta two)" ok
	want "$cl change" "$(x set "$m/d/f" USER.LOWER three)" ok
	want "$cl list" "$(x list "$m/d/f")" "ZETA USER.LOWER"
	want "$cl get" "$(x get "$m/d/f" user.lower)" three
	want "$cl create" "$(x set "$m/d/f" zeta x create)" EEXIST
	want "$cl replace" "$(x set "$m/d/f" none x replace)" ENODATA
	want "$cl remove missing" "$(x del "$m/d/f" none)" ENODATA
	want "$cl bad name" "$(x set "$m/d/f" "tab	name" x)" EINVAL
	want "$cl folder" "$(x set "$m/d" folder.ea value)" ok
	want "$cl folder list" "$(x list "$m/d")" FOLDER.EA
	stop
	strict "$img" "$cl first session"
	start "$img" rw || continue
	want "$cl reread" "$(x list "$m/d/f")" "ZETA USER.LOWER"
	echo more >>"$m/d/f" && mv "$m/d/f" "$m/d/g" || fail "$cl: data, rename"
	want "$cl kept" "$(x get "$m/d/g" zeta)" two
	want "$cl remove" "$(x del "$m/d/g" zeta)" ok
	want "$cl remove last" "$(x del "$m/d/g" user.lower)" ok
	want "$cl empty" "$(x list "$m/d/g")" ""
	stop
	strict "$img" "$cl second session"
	# the unpadded form (F-FEAT-054: Windows accepts it), then padded again
	start "$img" rw pad1 || continue
	want "$cl pad1 set" "$(x set "$m/d/g" more x)" ok
	want "$cl pad1 last remove" "$(x del "$m/d" folder.ea)" ok
	stop
	strict "$img" "$cl third session"
	start "$img" rw || continue
	want "$cl pad1 reread" "$(x get "$m/d/g" more)" x
	want "$cl pad8 remove" "$(x del "$m/d/g" more)" ok
	stop
	strict "$img" "$cl fourth session"
	# -o wsl: chmod writes WSL's mode (spec 050 FR-019)
	start "$img" rw,wsl || continue
	chmod 640 "$m/d/g" || fail "$cl: chmod with wsl"
	want "$cl wsl list" "$(x list "$m/d/g")" '$LXMOD'
	stop
	strict "$img" "$cl wsl session"
	start "$img" ro,wsl || continue
	want "$cl wsl mode" "$(stat -c %a "$m/d/g")" 640
	stop
done

# 3.7: refused, nothing written (FR-001, SC-004)
img=$itmp/ea-37.raw
if "$B/mkfs.refs" -q -V 3.7 --size 1207959552 "$img"; then
	start "$img" rw && {
		echo body >"$m/f" || fail "3.7: file"
		stop
		sum=$(sha256sum <"$img")
		start "$img" rw && {
			want "3.7 set" "$(x set "$m/f" user.x one)" EOPNOTSUPP
			stop
		}
		[[ $(sha256sum <"$img") == "$sum" ]] ||
			fail "3.7: the refused set changed the image"
	}
else
	fail "mkfs 3.7"
fi

if ((fails)); then
	echo "refs-fuse-ea-test: $fails failed"
	exit 1
fi
echo "refs-fuse-ea-test: all passed"
