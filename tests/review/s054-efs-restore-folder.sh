#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 054 T010 (FR-010; F-FEAT-071, F-FEAT-072 F-2 and F-4): `refs-efs
# restore` of an encrypted folder's raw stream. On the cached lab image
# EXP-873 (4 KiB, change journal on) Windows encrypted the folder x\ef2
# with `cipher /e`, renamed it to x\ef2r (step s2), took its raw stream
# (OpenEncryptedFileRaw, 746 bytes: the header, the "10 19" name record
# and the metadata record only) and restored it as x\r-ef2
# (CREATE_FOR_IMPORT | CREATE_FOR_DIR).
#
# Checks:
#  1. our backup of x/ef2r and of x/r-ef2 are 746 bytes and equal;
#  2. restored into new mkfs.refs 3.14 images (4 KiB and 64 KiB: a folder
#     stream has no data record, so no cluster size), the new folder's
#     backup is the input again, its size and attributes equal those of
#     Windows' r-ef2, it is empty, and its record (restored under the
#     same name r-ef2) equals Windows' r-ef2 byte for byte outside the
#     ranges in REC_OK; the strict checker passes;
#  3. restored into a copy of the lab image, the journal's last four
#     records of the new folder are 0x100 (0x14), 0x8100 (0x10), 0x48100
#     (0x4010) and 0x80048100 (0x4010) (F-2), the same reasons and
#     attributes as Windows' first four records of r-ef2;
#  4. refusals, nothing written: the same path again (it exists), the
#     folder stream into the integrity folder x/ig; a file stream into the
#     restored (encrypted) folder is restored (F-FEAT-072 F-12; 4 KiB) and backs
#     up to its input.
# REC_OK, record value offsets (F-REC-009: standard information from
# +0x28): 28-47 the four times (F-REC-010 to F-REC-013), 50-57 the
# security reference (F-REC-016), 68-77 the USN and the journal ID
# (F-REC-019: 0 on the new image, which has no journal), f0-f7 the parent's
# object ID in the key of the folder's name row (0x701 for x on the lab
# image, 0x600 for the root of the new one). Set from the first run
# (2026-12-17): no other byte differs.
# REFS_EXP873 (default $exp/EXP-873/s3.raw) is the image.
# Usage: s054-efs-restore-folder.sh [BUILD_DIR]
# Exit: 0 pass, 1 a difference, 77 no cached image or no /mnt/vm scratch.
set -u
root=$(cd "$(dirname "$0")/../.." && pwd)
b=${1:-$root/userspace/build}
[[ $b = /* ]] || b=$root/$b
efs=$b/refs-efs
exp=${REFS_EXP:-/mnt/vm/linux-refs/exp}
img=${REFS_EXP873:-$exp/EXP-873/s3.raw}
[[ -x $efs && -r $img ]] || exit 77
findmnt /mnt/vm >/dev/null 2>&1 || exit 77
"$b/refs-ls" "$img" /x/r-ef2 >/dev/null 2>&1 || exit 77
tmp=$(mktemp -d /mnt/vm/refs-s054d-XXXXXX) || exit 77
trap 'rm -rf "$tmp"' EXIT

fail=0
REC_OK=${REFS_S054_REC_OK:-28-47,50-57,68-77,f0-f7}
# The bytes where two record dumps (rb-tdump --record) differ, outside the
# byte ranges ALLOWED (comma-separated, hex, "a-b" inclusive)
recdiff() {
	python3 -I - "$1" "$2" "$3" <<'PY'
import sys
def load(p):
    t = open(p).read().split()
    return bytes.fromhex(t[-1]) if t else b''
a, b = load(sys.argv[1]), load(sys.argv[2])
ok = set()
for r in sys.argv[3].split(','):
    lo, hi = (int(x, 16) for x in r.split('-'))
    ok.update(range(lo, hi + 1))
bad = [i for i in range(min(len(a), len(b))) if a[i] != b[i] and i not in ok]
if not a or len(a) != len(b) or bad:
    print('len %d/%d, first bytes %s' % (len(a), len(b),
          ' '.join('%#x' % i for i in bad[:8])))
PY
}
# size and attributes of PATH (no leading /) in IMAGE
attrs() {
	"$b/refs-ls" --json "$1" "/$(dirname "$2")" 2>/dev/null |
		grep -F "\"name\":\"$(basename "$2")\"," |
		sed -E 's/.*"size":([0-9]+),.*"attributes":([0-9]+),.*/\1 \2/'
}
# reason:attributes of the records of NAME in IMAGE's journal
usn() {
	"$b/refs-usn" --json "$1" 2>/dev/null |
		grep -F "\"name\":\"$2\"" |
		sed -E 's/.*"reason":([0-9]+),.*"attributes":([0-9]+),.*/\1:\2/'
}

# 1. the stream of the source and of Windows' restore
if ! "$efs" backup "$img" /x/ef2r "$tmp/a" 2>/dev/null ||
   ! "$efs" backup "$img" /x/r-ef2 "$tmp/b" 2>/dev/null; then
	echo "ef2r: backup failed"
	exit 1
fi
if [[ $(stat -c %s "$tmp/a") != 746 ]] || ! cmp -s "$tmp/a" "$tmp/b"; then
	echo "ef2r: $(stat -c %s "$tmp/a") bytes or differs from Windows' r-ef2"
	fail=1
fi

# 2. into new images of both cluster sizes
for cs in 4096 65536; do
	new=$tmp/new-$cs.img
	if ! "$b/mkfs.refs" -V 3.14 -c $cs -q --size 2147483648 "$new"; then
		echo "$cs: mkfs.refs failed"
		fail=1
		continue
	fi
	if ! "$efs" restore "$new" /r-ef2 "$tmp/a" 2>"$tmp/err"; then
		echo "$cs: restore: $(cat "$tmp/err")"
		fail=1
		rm -f "$new"
		continue
	fi
	if ! "$efs" backup "$new" /r-ef2 "$tmp/c" 2>/dev/null ||
	   ! cmp -s "$tmp/a" "$tmp/c"; then
		echo "$cs: the restored folder's stream differs"
		fail=1
	fi
	if [[ $(attrs "$new" r-ef2) != "$(attrs "$img" x/r-ef2)" ||
	      -z $(attrs "$img" x/r-ef2) ]]; then
		echo "$cs: size or attributes differ from Windows' r-ef2:" \
		     "$(attrs "$new" r-ef2) / $(attrs "$img" x/r-ef2)"
		fail=1
	fi
	if [[ -n $("$b/refs-ls" "$new" /r-ef2 2>/dev/null) ]]; then
		echo "$cs: the restored folder is not empty"
		fail=1
	fi
	if [[ $cs = 4096 ]]; then
		if ! "$b/rb-tdump" "$img" --record /x/r-ef2 >"$tmp/w" \
		     2>/dev/null ||
		   ! "$b/rb-tdump" "$new" --record /r-ef2 >"$tmp/o" \
		     2>/dev/null; then
			echo "$cs: record dump failed"
			fail=1
		else
			d=$(recdiff "$tmp/w" "$tmp/o" "$REC_OK")
			if [[ -n $d ]]; then
				echo "$cs: record differs from Windows' r-ef2: $d"
				fail=1
			fi
		fi
	fi
	# 4. refusal: the path exists; a file stream into the new
	# (encrypted) folder is allowed (F-FEAT-072 F-12; the lab's stream is
	# of a 4 KiB volume, which F-1 does not let into a 64 KiB one)
	if "$efs" restore "$new" /r-ef2 "$tmp/a" 2>/dev/null; then
		echo "$cs: a restore over an existing folder was not refused"
		fail=1
	fi
	"$efs" backup "$img" /x/r-e1.txt "$tmp/f" 2>/dev/null
	if [[ $cs = 4096 && -s $tmp/f ]] &&
	   { ! "$efs" restore "$new" /r-ef2/f.txt "$tmp/f" 2>/dev/null ||
	     ! "$efs" backup "$new" /r-ef2/f.txt "$tmp/g" 2>/dev/null ||
	     ! cmp -s "$tmp/f" "$tmp/g"; }; then
		echo "$cs: a restore into the encrypted folder failed"
		fail=1
	fi
	if ! "$b/refs-info" --strict "$new" 2>/dev/null |
	     grep -q "Result: *0 errors, 0 warnings"; then
		echo "$cs: strict check of the restored image"
		fail=1
	fi
	rm -f "$new" "$tmp/c" "$tmp/f" "$tmp/g" "$tmp/w" "$tmp/o"
done

# 3. the journal, on a copy of the lab image
cp --sparse=always "$img" "$tmp/j.img" && chmod u+w "$tmp/j.img"
if ! "$efs" restore "$tmp/j.img" /x/n-ef2 "$tmp/a" 2>"$tmp/err"; then
	echo "journal: restore: $(cat "$tmp/err")"
	fail=1
else
	got=$(usn "$tmp/j.img" n-ef2 | tail -n 4 | tr '\n' ' ')
	win=$(usn "$tmp/j.img" r-ef2 | head -n 4 | tr '\n' ' ')
	# 0x100:0x14 0x8100:0x10 0x48100:0x4010 0x80048100:0x4010
	if [[ $got != "256:20 33024:16 295168:16400 2147778816:16400 " ]]; then
		echo "journal of the folder restore: $got"
		fail=1
	fi
	if [[ $got != "$win" ]]; then
		echo "journal differs from Windows' r-ef2: $got / $win"
		fail=1
	fi
	if ! "$efs" backup "$tmp/j.img" /x/n-ef2 "$tmp/c" 2>/dev/null ||
	   ! cmp -s "$tmp/a" "$tmp/c"; then
		echo "journal: the restored folder's stream differs"
		fail=1
	fi
	# 4. the integrity folder x/ig refuses the folder stream
	if "$efs" restore "$tmp/j.img" /x/ig/n-ef2 "$tmp/a" 2>/dev/null; then
		echo "journal: a folder restore into x/ig was not refused"
		fail=1
	fi
	if ! "$b/refs-info" --strict "$tmp/j.img" 2>/dev/null |
	     grep -q "Result: *0 errors, 0 warnings"; then
		echo "journal: strict check after the restore"
		fail=1
	fi
fi
rm -f "$tmp/j.img" "$tmp/a" "$tmp/b" "$tmp/c"
exit $fail
