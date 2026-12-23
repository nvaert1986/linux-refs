#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# copies-spaces-itest.sh - copy= on real per-copy views of a Storage
# Spaces mirror (spec 056 T079, TR-006): linux-storage-spaces' dm-sspaces
# with `sspaces-setup --read-write --copy-views` in a test VM.
#
#  1. sparse copies of the lab pool's members (never the cache originals);
#  2. the space read on the host (readspace), a metadata page that the
#     listing needs found by flipping one byte at a time (refs-ls), and
#     that page located in ONE member and one byte of it flipped there:
#     one copy damaged;
#  3. the VM (run.sh REFS_SPACES_RW, step "copies"): the space set up
#     read-write with views, the ReFS partition mounted read-only and
#     then read-write (experimental_write: mount(2) cannot pass rw) with
#     copy= on the views' partitions, each walked; the read-write mount
#     must be writable and commit one file. The volume must be one the
#     writer accepts: Windows' own lab volumes are refused for writing
#     (checkpoint flags 0x2680, an open RE question), so use a pool made
#     by tests/lab/w20/mkfs-space.sh (SSPACES_CACHE);
#  4. the report line in the console, and the damaged byte still damaged
#     in its member (nothing repaired).
#
# Usage: tests/lab/copies-spaces-itest.sh BZIMAGE [POOL]
#   BZIMAGE: a 6.18.64 dm kernel built with SSPACES_DIR (dm-sspaces.ko
#   beside it); POOL: default pool002 (two-way); pool003 is three-way.
#   SSPACES_DIR (default ~/Projects/linux-storage-spaces-w20),
#   SSPACES_CACHE (default /mnt/vm/linux-storage-spaces/cache), COPIES_WORK.
set -u
bz=${1:?usage: copies-spaces-itest.sh BZIMAGE [POOL]}
pool=${2:-pool002}
repo=$(cd "$(dirname "$0")/../.." && pwd)
export SSPACES_DIR=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces-w20}
ss=$SSPACES_DIR
cache=${SSPACES_CACHE:-/mnt/vm/linux-storage-spaces/cache}/spaces/$pool
B=$repo/userspace/build
# COPIES_WORK: where the member copies go (a written pool is fully
# allocated: keep /mnt/vm at 85 % or less, use the USB lab area)
work=$(mktemp -d -p "${COPIES_WORK:-/mnt/vm/linux-refs-work}" spcopies.XXXXXX) || exit 1
fails=0
fail() {
	echo "copies-spaces-itest: FAIL: $*"
	fails=$((fails + 1))
}

make -s -C "$ss" tools build/readspace >/dev/null ||
	{ echo "copies-spaces-itest: cannot build linux-storage-spaces"; exit 2; }
for d in "$cache"/disk*.raw; do
	cp --sparse=always "$d" "$work/" && chmod u+w "$work/$(basename "$d")" || exit 1
done
members=("$work"/disk*.raw)
"$ss/build/readspace" "$work/space.img" "${members[@]}" >/dev/null ||
	{ echo "copies-spaces-itest: readspace failed"; exit 1; }
# the ReFS partition: from the lab manifest, else the space's first GPT
# partition (a pool made by tests/lab/w20/mkfs-space.sh has no manifest)
if [[ -f $cache/manifest.json ]]; then
	poff=$(python3 -I -c 'import json, sys
print(json.load(open(sys.argv[1]))["volume"]["partition_offset"])' "$cache/manifest.json")
else
	poff=$(python3 -I -c 'import struct, sys
f = open(sys.argv[1], "rb"); f.seek(512)
h = f.read(92); assert h[:8] == b"EFI PART"
f.seek(struct.unpack_from("<Q", h, 72)[0] * 512)
print(struct.unpack_from("<Q", f.read(128), 32)[0] * 512)' "$work/space.img")
fi

# a page the listing needs below the root: one byte flipped at +0x200 of
# a page that starts with the page signature makes refs-ls -R fail while
# the root still lists; then back
found=$(python3 -I - "$work/space.img" "$poff" "$B/refs-ls" <<'EOF'
import os, subprocess, sys
img, poff, ls = sys.argv[1], int(sys.argv[2]), sys.argv[3]
fd = os.open(img, os.O_RDWR)
size = os.fstat(fd).st_size
pos = poff
cands = []
while pos < size and len(cands) < 4000:
    try:
        d = os.lseek(fd, pos, os.SEEK_DATA)
    except OSError:
        break
    h = os.lseek(fd, d, os.SEEK_HOLE)
    c = (d - poff + 4095) // 4096 * 4096 + poff
    while c < h:
        if os.pread(fd, 4, c) == b"MSB+":
            cands.append(c)
        c += 4096
    pos = h
for c in cands:
    b = os.pread(fd, 1, c + 0x200)
    os.pwrite(fd, bytes([b[0] ^ 1]), c + 0x200)
    r = subprocess.run([ls, "-R", "--offset", str(poff), img],
                       capture_output=True)
    # the volume and its root must still open: the VM finds the ReFS
    # partition by a mount without views
    top = subprocess.run([ls, "--offset", str(poff), img],
                         capture_output=True)
    os.pwrite(fd, b, c + 0x200)
    if r.returncode != 0 and b"bad checksum" in r.stderr and \
            top.returncode == 0:
        print(c)
        break
EOF
)
[[ -n $found ]] || { echo "copies-spaces-itest: no page found to damage"; exit 1; }
# the page's bytes in one member: that copy gets the flipped byte
where=$(python3 -I - "$work/space.img" "$found" "${members[@]}" <<'EOF'
import os, sys
img, off, members = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
page = os.pread(os.open(img, os.O_RDONLY), 16384, off)
for m in members:
    fd = os.open(m, os.O_RDWR)
    size = os.fstat(fd).st_size
    pos = 0
    while pos < size:
        try:
            d = os.lseek(fd, pos, os.SEEK_DATA)
        except OSError:
            break
        h = os.lseek(fd, d, os.SEEK_HOLE)
        at = d
        while at < h:
            n = min(64 << 20, h - at)
            buf = os.pread(fd, n + 16384, at)
            i = buf.find(page)
            if i >= 0:
                p = at + i + 0x200
                b = os.pread(fd, 1, p)
                os.pwrite(fd, bytes([b[0] ^ 1]), p)
                print(m, p, b[0] ^ 1)
                sys.exit(0)
            at += n
        pos = h
sys.exit(1)
EOF
) || { echo "copies-spaces-itest: the page is in no member"; exit 1; }
read -r dmember doff dbyte <<<"$where"
echo "copies-spaces-itest: space offset $found (volume offset $((found - poff))) damaged in $(basename "$dmember") at $doff"
rm -f "$work/space.img"

steps=$work/steps
# COPIES_STEP=diff: the same damage without views (spec 056 T035, FR-012)
step=${COPIES_STEP:-copies}
mkdir -p "$steps"
: >"$steps/$step.ops"	# run.sh wants a step file; "copies" runs none
line="$pool $step"
for m in "${members[@]}"; do line+=" $m"; done
echo "$line" >"$work/spaces-rw.txt"
log=$work/run.log
# a module kernel (VERSION-module-dm): the driver is loaded from its build
kb=$(dirname "$(dirname "$(dirname "$(dirname "$bz")")")")
[[ $kb == *-module-dm && -f $kb/fs/refs/refs.ko ]] && export REFS_MODULE=$kb/fs/refs/refs.ko
VM_TIMEOUT=${VM_TIMEOUT:-1500} REFS_STEP_DIR=$steps REFS_SPACES_RW=$work/spaces-rw.txt \
	"$repo/tests/kernel/run.sh" "$bz" >"$log" 2>&1
rc=$?
console=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$log" | head -1)
src=${console:-$log}
((rc == 0)) || fail "run.sh exit $rc: $(tail -5 "$log")"
if [[ $step == diff ]]; then
	wants=("diff: a mount (read-write, or read-only after" "diff: the read gives EIO"
		"diff: a remount to read-write is refused" "diff: the mount stays read-only")
else
	wants=("copies: views of the space" "copies: read-only mount with"
		"copies: read-only walk" "copies: read-write mount with"
		"copies: read-write mount is writable" "copies: read-write walk"
		"copies: a file written and synced")
fi
for want in "${wants[@]}"; do
	# run.sh fails when the init counted a failed check; the console
	# lines can be split by kernel messages, so a missing line is a note
	grep -aq "REFS-TEST: ok $pool: ${want:0:36}" "$src" "$log" ||
		echo "copies-itest: note: \"$want\" not seen whole (a kernel line split it); run.sh's result counts it"
done
# the line of the damaged page itself (the KUnit suites log others)
[[ $step == diff ]] || grep -aq "page at volume offset $((found - poff)) .*; served from copy [0-9], nothing repaired" "$src" ||
	fail "no report line for volume offset $((found - poff))"
[[ $step == diff ]] || grep -aq "reads served from another copy" "$src" || fail "no unmount line"
# FR-012 without views: a clean refusal, no oops, no stopped writer
if [[ $step == diff ]]; then
	# the console from the step on (the KUnit suites before it log
	# their own poisoned writers on purpose)
	tail_=$(awk '/step diff/ { f = 1 } f' "$src")
	grep -aq "read-write refused" <<<"$tail_" || fail "no read-write refusal line"
	grep -aqE "Oops|BUG:|KASAN:|writing stopped" <<<"$tail_" &&
		fail "an oops or a stopped writer: $(grep -aE 'Oops|BUG:|KASAN:|writing stopped' <<<"$tail_" | head -2)"
fi
grep -aq "REFS-TEST: FAIL" "$src" "$log" && fail "a check of the init failed"
grep -ah "REFS-TEST: $pool: copies: [0-9]* entries\|volume offset $((found - poff)) .*served from copy" "$src" | sort -u | head -6
now=$(python3 -I -c 'import os, sys
print(os.pread(os.open(sys.argv[1], os.O_RDONLY), 1, int(sys.argv[2]))[0])' "$dmember" "$doff")
[[ $now == "$dbyte" ]] || fail "the damaged byte changed (a repair): $now, was $dbyte"
if ((fails)); then
	echo "copies-spaces-itest: $fails failure(s) (kept: $work)"
	exit 1
fi
rm -rf "$work"
echo "copies-spaces-itest: ok"
