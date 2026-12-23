#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# beta6 item 2 (docs/spec/beta6-child-page-design.md): refs-efs restore of
# sparse files whose stream table needs child pages. Windows' raw streams
# of the 2 MiB sparse x/sp.bin of EXP-807 (4 KiB) and EXP-808 (64 KiB) are
# shortened or grown with header-only chunk records (F-FEAT-071 record
# layout; a last partial chunk as refs_efsraw_data_hdr() forms it), then
# restored into a fresh 3.14 volume: strict clean, the same stream backed
# up, and the table shape read with rb-tdump --stream against the facts:
# 4 KiB (F-FEAT-076 (a)): 138 rows level 0 (flags 0x0E), 139 rows one leaf
# (0x0C) under a level-1 root (0x07), 3,999 rows 15 leaves, 11,839 rows
# level 2 with one inner page of 47 children (0x0D, base 0xF6, F-FEAT-079
# (c)) over leaves of 248; 12,000 clusters pass the 48-page trial bound and
# are refused. 64 KiB (F-FEAT-077): 138 rows level 0; 139 and 577 rows are
# refused (Windows keeps them in a level-0 root, which the writer cannot
# build yet); 578 rows one leaf under a level-1 root. Every refusal leaves
# the volume unchanged.
# Usage: b6-efs-restore-large.sh [BUILD_DIR]
# Exit: 0 clean, 1 a difference, 77 no lab image.
set -u
root=$(cd "$(dirname "$0")/../.." && pwd)
b=${1:-$root/userspace/build/test}
exp=${REFS_EXP:-/mnt/vm/linux-refs/exp}
img4=$exp/EXP-807/s1.raw
img64=$exp/EXP-808/s1.raw
efs=$b/refs-efs
[[ -x $efs ]] || efs=$root/userspace/build/refs-efs
td=$b/rb-tdump
[[ -x $td ]] || td=$root/userspace/build/rb-tdump
[[ -r $img4 && -r $img64 && -x $efs && -x $td && -x $b/mkfs.refs &&
   -x $b/refs-info ]] || exit 77
command -v python3 >/dev/null || exit 77
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/gen"
cat >"$tmp/gen/grow.py" <<'PY'
# grow.py IN OUT CHUNKS [PARTIAL]: IN's records, its data records cut to
# CHUNKS full chunks (then PARTIAL clusters of one more, 4 KiB) or grown
# with header-only records cloned from its first 512-byte one
import struct, sys
src = open(sys.argv[1], 'rb').read()
n = int(sys.argv[3])
part = int(sys.argv[4]) if len(sys.argv) > 4 else 0
GURE = 'GURE'.encode('utf-16-le')
pos, recs = 20, []
while pos + 8 <= len(src):
    ln = struct.unpack_from('<I', src, pos)[0]
    if ln < 8 or pos + ln > len(src):
        break
    recs.append((pos, ln))
    pos += ln
data = [(p, l) for p, l in recs if src[p + 4:p + 12] == GURE and
        l >= 0x30 and struct.unpack_from('<I', src, p + 0x18)[0] == 0x1F0]
assert data
for i, (p, l) in enumerate(data):
    assert struct.unpack_from('<Q', src, p + 0x10)[0] == i * 0x10000
    assert struct.unpack_from('<I', src, p + 0x1C)[0] == 0x10000
hdr = next((p, l) for p, l in data if l == 512)
h = bytearray(src[hdr[0]:hdr[0] + 512])
end = data[-1][0] + data[-1][1]
if n < len(data):
    out = bytearray(src[:data[n][0]])
    if part:
        # per-cluster form: PART entries, then the EXTD block after them
        cnt = struct.unpack_from('<H', h, 0x2A)[0]
        ext = bytes(h[0x2C + 4 * cnt:0x2C + 4 * cnt + 12])
        assert ext[:4] == b'EXTD'
        struct.pack_into('<Q', h, 0x10, n * 0x10000)
        struct.pack_into('<I', h, 0x1C, part * 4096)
        struct.pack_into('<I', h, 0x20, part * 4096)
        struct.pack_into('<H', h, 0x2A, part)
        h[0x2C:0x2C + 4 * cnt + 12] = bytes(4 * cnt + 12)
        h[0x2C + 4 * part:0x2C + 4 * part + 12] = ext
        out += h
else:
    out = bytearray(src[:end])
    for i in range(len(data), n):
        struct.pack_into('<Q', h, 0x10, i * 0x10000)
        out += h
out += src[end:]
open(sys.argv[2], 'wb').write(out)
PY
"$efs" backup "$img4" /x/sp.bin "$tmp/sp4.raw" 2>/dev/null &&
"$efs" backup "$img64" /x/sp.bin "$tmp/sp64.raw" 2>/dev/null ||
	{ echo "b6e: backup of sp.bin failed"; exit 1; }
fail=0
# the shape as "LEVEL ROOTROWS INNER IFLAGS IBASE LEAVES ROWS"
shape() {
	"$td" "$1" --stream /big.bin | awk '
		$2 == 0 { lvl = $4; rr = $8 }
		$4 == 0 { lv++; rows += $8 }
		$2 > 0 && $4 > 0 { inn++; ifl = $6; ib = $10 }
		END { printf "%d %d %d %s %s %d %d\n", lvl, rr, inn, ifl ? ifl : "-",
			  ib ? ib : "-", lv, rows }'
}
# CS CHUNKS PARTIAL WANT: WANT the shape, or "refused"
while read -r cs n part want; do
	raw=$tmp/g.raw
	img=$tmp/v.img
	src=$tmp/sp4.raw
	[[ $cs = 65536 ]] && src=$tmp/sp64.raw
	python3 -I "$tmp/gen/grow.py" "$src" "$raw" "$n" "$part" ||
		{ echo "b6e: $cs $n: grow failed"; exit 1; }
	rm -f "$img"
	"$b/mkfs.refs" -q -V 3.14 -c "$cs" --size $((4 << 30)) "$img" || exit 1
	cp "$img" "$tmp/before.img"
	what="$cs $n+$part"
	if [[ $want = refused ]]; then
		if "$efs" restore "$img" /big.bin "$raw" 2>"$tmp/err"; then
			echo "b6e: $what: not refused"
			fail=1
		elif ! grep -q '(-95)' "$tmp/err"; then
			echo "b6e: $what: $(cat "$tmp/err")"
			fail=1
		elif ! cmp -s "$img" "$tmp/before.img"; then
			echo "b6e: $what: the volume changed"
			fail=1
		fi
	elif ! "$efs" restore "$img" /big.bin "$raw" 2>"$tmp/err"; then
		echo "b6e: $what: restore: $(cat "$tmp/err")"
		fail=1
	elif ! "$efs" backup "$img" /big.bin "$tmp/back.raw" 2>/dev/null ||
	     ! cmp -s "$raw" "$tmp/back.raw"; then
		echo "b6e: $what: the restored stream differs"
		fail=1
	elif [[ $(shape "$img") != "${want//_/ }" ]]; then
		echo "b6e: $what: shape $(shape "$img"), want ${want//_/ }"
		fail=1
	fi
	if ! "$b/refs-info" --check --strict "$img" 2>&1 |
	     grep -q "Result: *0 errors, 0 warnings"; then
		echo "b6e: $what: strict check"
		fail=1
	fi
	rm -f "$raw" "$img" "$tmp/before.img" "$tmp/back.raw"
done <<'CASES'
4096 8 10 0_138_0_-_-_1_138
4096 8 11 1_1_0_-_-_1_139
4096 250 0 1_15_0_-_-_15_3999
4096 740 0 2_1_1_0xd_0xf6_47_11839
4096 750 0 refused
65536 138 0 0_138_0_-_-_1_138
65536 139 0 refused
65536 577 0 refused
65536 578 0 1_1_0_-_-_1_578
CASES
((fail)) || echo "b6e: 9 restore shapes and refusals as the facts state"
exit $fail
