#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 054 T007 (F-FEAT-071, F-FEAT-072 F-1, F-11): `refs-efs backup` of an
# encrypted file on the cached lab images EXP-807 (4 KiB) and EXP-808
# (64 KiB). Windows encrypted each file with `cipher /e`, took its raw
# stream (ReadEncryptedFileRaw) and restored it as r-NAME
# (WriteEncryptedFileRaw), logging "restored N raw bytes". For the sparse
# sp.bin our stream must be N bytes and equal that of r-sp.bin; restored
# at 64 KiB it must give Windows' rows, size and attributes (at 4 KiB its
# 511 rows are refused: no table pages in a restore). For ns.txt (one
# named stream, F-5) our stream must be N bytes and equal that of
# r-ns.txt; its restore must give the input again and Windows' record of
# r-ns.txt byte for byte (the 0xB0 row with the encrypted bit and stream
# ID 0xF000, both stream tables and their rows) outside times, the USN,
# the security ID, LCNs and known slack (recdiff below); on a copy of
# EXP-804 s4 the journal must end as F-2 and F-8 say (0x248102, 0x248122,
# Close 0x80248122, attributes 0x4020). For every file
# that is not sparse and has no named stream, our stream of NAME must be N
# bytes and equal our stream of Windows' r-NAME byte for byte, and
# `refs-efs restore` of it into a new 3.14 image of the same cluster size
# must give a file whose stream is the input again, with the extent rows
# of Windows' r-NAME (F-FEAT-072 F-9: one row per 64 KiB chunk, VCN 0 a
# row of its own after the rest of its chunk; LCNs compared relative to
# the file's lowest). The same restores go into a copy of each lab image,
# which holds an encrypted file with a named stream: the files already
# there must stay as they were (spec 054 T009; the lab images themselves
# are never written).
# REFS_EXP804 (default $exp/EXP-804/s4.raw) is the journal image; the
# journal check is skipped when it is missing.
# Usage: s054-efs-backup-windows.sh [BUILD_DIR]
# Exit: 0 pass, 1 a difference, 77 no cached image or no /mnt/vm scratch.
set -u
root=$(cd "$(dirname "$0")/../.." && pwd)
b=${1:-$root/userspace/build}
[[ $b = /* ]] || b=$root/$b
efs=$b/refs-efs
exp=${REFS_EXP:-/mnt/vm/linux-refs/exp}
[[ -x $efs ]] || exit 77
[[ -r $exp/EXP-807/s1.raw && -r $exp/EXP-808/s1.raw ]] || exit 77
findmnt /mnt/vm >/dev/null 2>&1 || exit 77
tmp=$(mktemp -d /mnt/vm/refs-s054-XXXXXX) || exit 77
trap 'rm -rf "$tmp"' EXIT

fail=0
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
# times (+0x28 to +0x47), the USN (+0x50), the security ID (+0x80); the
# LCNs of the rows of both streams; at 4 KiB a stale row after the data
# rows (slack), at 64 KiB the padding after the $EFS row (slack, the same
# in a restore without a named stream)
ns_ok_4k=28-47,50-57,80-83,218-21f,230-237,248-257,778-77f
ns_ok_64k=28-47,50-57,80-83,218-21f,5dc-5df,778-77f
# size and attributes of PATH (no leading /) in IMAGE
attrs() {
	"$b/refs-ls" --json "$1" "/$(dirname "$2")" 2>/dev/null |
		grep -F "\"name\":\"$(basename "$2")\"," |
		sed -E 's/.*"size":([0-9]+),.*"attributes":([0-9]+),.*/\1 \2/'
}
for e in EXP-807 EXP-808; do
	img=$exp/$e/s1.raw
	n=0
	new=$tmp/$e.img
	cs=4096
	[[ $e = EXP-808 ]] && cs=65536
	if ! "$b/mkfs.refs" -V 3.14 -c $cs -q --size 2147483648 "$new"; then
		echo "$e: mkfs.refs failed"
		fail=1
		continue
	fi
	# "raw restore x\r-NAME : restored N raw bytes"
	while read -r name want; do
		n=$((n + 1))
		case $name in
		ns.txt)
			# a named stream (F-5): the backup equals Windows'
			# r-ns.txt; the restore gives the input again and
			# Windows' record of r-ns.txt (recdiff)
			ok=$ns_ok_4k
			[[ $cs = 65536 ]] && ok=$ns_ok_64k
			if ! "$efs" backup "$img" /x/ns.txt "$tmp/a" 2>/dev/null ||
			   ! "$efs" backup "$img" /x/r-ns.txt "$tmp/b" 2>/dev/null; then
				echo "$e $name: backup failed"
				fail=1
			elif [[ $(stat -c %s "$tmp/a") != "$want" ]]; then
				echo "$e $name: $(stat -c %s "$tmp/a") bytes, Windows $want"
				fail=1
			elif ! cmp -s "$tmp/a" "$tmp/b"; then
				echo "$e $name: differs from Windows' restore"
				fail=1
			elif ! "$efs" restore "$new" "/new-$name" "$tmp/a" 2>"$tmp/err"; then
				echo "$e $name: restore: $(cat "$tmp/err")"
				fail=1
			elif ! "$efs" backup "$new" "/new-$name" "$tmp/c" 2>/dev/null ||
			     ! cmp -s "$tmp/a" "$tmp/c"; then
				echo "$e $name: the restored file's stream differs"
				fail=1
			elif ! "$b/rb-tdump" "$img" --record /x/r-ns.txt \
			       >"$tmp/w" 2>/dev/null ||
			     ! "$b/rb-tdump" "$new" --record "/new-$name" \
			       >"$tmp/o" 2>/dev/null; then
				echo "$e $name: record dump failed"
				fail=1
			else
				d=$(recdiff "$tmp/w" "$tmp/o" "$ok")
				if [[ -n $d ]]; then
					echo "$e $name: record differs from Windows' r-ns.txt: $d"
					fail=1
				fi
			fi
			rm -f "$tmp/a" "$tmp/b" "$tmp/c" "$tmp/w" "$tmp/o"
			continue
			;;
		sp.bin)
			# sparse (F-1 sparse form): at 64 KiB the restore gives
			# Windows' rows (F-9: a 0x40 row per cluster without
			# data; LCNs not compared, Windows' spacing is not a
			# fact), attributes 0x4220 and the size; at 4 KiB its
			# 511 rows need table pages, so it is refused unchanged
			if ! "$efs" backup "$img" /x/sp.bin "$tmp/a" 2>/dev/null ||
			   ! "$efs" backup "$img" /x/r-sp.bin "$tmp/b" 2>/dev/null; then
				echo "$e $name: backup failed"
				fail=1
			elif [[ $(stat -c %s "$tmp/a") != "$want" ]]; then
				echo "$e $name: $(stat -c %s "$tmp/a") bytes, Windows $want"
				fail=1
			elif ! cmp -s "$tmp/a" "$tmp/b"; then
				echo "$e $name: differs from Windows' restore"
				fail=1
			elif [[ $cs = 4096 ]]; then
				if "$efs" restore "$new" "/new-$name" "$tmp/a" \
				   2>/dev/null; then
					echo "$e $name: 511 rows not refused"
					fail=1
				fi
			elif ! "$efs" restore "$new" "/new-$name" "$tmp/a" 2>"$tmp/err"; then
				echo "$e $name: restore: $(cat "$tmp/err")"
				fail=1
			elif ! "$efs" backup "$new" "/new-$name" "$tmp/c" 2>/dev/null ||
			     ! cmp -s "$tmp/a" "$tmp/c"; then
				echo "$e $name: the restored file's stream differs"
				fail=1
			elif [[ $("$efs" rows "$new" "/new-$name" 2>/dev/null |
				  sed 's/@[0-9]*//') != \
				$("$efs" rows "$img" "/x/r-$name" 2>/dev/null |
				  sed 's/@[0-9]*//') ]]; then
				echo "$e $name: extent rows differ from Windows' r-$name"
				fail=1
			elif [[ $(attrs "$new" "new-$name") != \
				$(attrs "$img" "x/r-$name") ||
				-z $(attrs "$img" "x/r-$name") ]]; then
				echo "$e $name: size or attributes differ from Windows' r-$name"
				fail=1
			fi
			rm -f "$tmp/a" "$tmp/b" "$tmp/c"
			continue
			;;
		edir-c1.txt) src=/x/edir/c1.txt ;;
		*) src=/x/$name ;;
		esac
		if ! "$efs" backup "$img" "$src" "$tmp/a" 2>/dev/null ||
		   ! "$efs" backup "$img" "/x/r-$name" "$tmp/b" 2>/dev/null; then
			echo "$e $name: backup failed"
			fail=1
		elif [[ $(stat -c %s "$tmp/a") != "$want" ]]; then
			echo "$e $name: $(stat -c %s "$tmp/a") bytes, Windows $want"
			fail=1
		elif ! cmp -s "$tmp/a" "$tmp/b"; then
			echo "$e $name: differs from Windows' restore"
			fail=1
		elif ! "$efs" restore "$new" "/new-$name" "$tmp/a" 2>"$tmp/err"; then
			echo "$e $name: restore: $(cat "$tmp/err")"
			fail=1
		elif ! "$efs" backup "$new" "/new-$name" "$tmp/c" 2>/dev/null ||
		     ! cmp -s "$tmp/a" "$tmp/c"; then
			echo "$e $name: the restored file's stream differs"
			fail=1
		elif [[ $("$efs" rows "$new" "/new-$name" 2>/dev/null) != \
			"$("$efs" rows "$img" "/x/r-$name" 2>/dev/null)" ]]; then
			# F-FEAT-072 F-9: Windows' rows, cluster 0 placed last
			echo "$e $name: extent rows differ from Windows' r-$name"
			fail=1
		fi
		rm -f "$tmp/a" "$tmp/b" "$tmp/c"
	done < <(sed -n 's/^raw restore x\\r-\([^ ]*\) : restored \([0-9]*\) raw bytes.*/\1 \2/p' \
		 "$exp/$e/log.txt")
	if [[ $n -ne 10 ]]; then
		echo "$e: $n restores in the log, 10 expected"
		fail=1
	fi
	# the same restores into a copy of the lab image (F-FEAT-072 F-5)
	cp --sparse=always "$img" "$tmp/copy.img" && chmod u+w "$tmp/copy.img"
	"$efs" rows "$img" /x/ns.txt >"$tmp/ns0" 2>/dev/null
	for name in s1.txt m1.bin p4097.bin; do
		"$efs" backup "$img" "/x/$name" "$tmp/a" 2>/dev/null
		if ! "$efs" restore "$tmp/copy.img" "/x/c-$name" "$tmp/a" \
		     2>"$tmp/err"; then
			echo "$e $name: restore into the lab copy: $(cat "$tmp/err")"
			fail=1
		elif ! "$efs" backup "$tmp/copy.img" "/x/c-$name" "$tmp/c" \
		     2>/dev/null || ! cmp -s "$tmp/a" "$tmp/c" ||
		     ! "$efs" backup "$tmp/copy.img" "/x/$name" "$tmp/d" \
		     2>/dev/null || ! cmp -s "$tmp/a" "$tmp/d"; then
			echo "$e $name: the lab copy's streams differ"
			fail=1
		fi
		rm -f "$tmp/a" "$tmp/c" "$tmp/d"
	done
	if ! "$efs" rows "$tmp/copy.img" /x/ns.txt 2>/dev/null |
	     cmp -s - "$tmp/ns0" || [[ ! -s $tmp/ns0 ]]; then
		echo "$e: ns.txt changed in the lab copy"
		fail=1
	fi
	rm -f "$tmp/copy.img"
	# the restores leave a volume the strict checker passes
	if ! "$b/refs-info" --strict "$new" 2>/dev/null |
	     grep -q "Result: *0 errors, 0 warnings"; then
		echo "$e: strict check of the restored image"
		fail=1
	fi
	rm -f "$new"
done
# the journal of a restore with a named stream (F-2, F-8) on a copy of
# EXP-804 s4 (4 KiB, a change journal): the last three records
j=${REFS_EXP804:-$exp/EXP-804/s4.raw}
if [[ -r $j ]]; then
	cp --sparse=always "$j" "$tmp/j.img" && chmod u+w "$tmp/j.img"
	if ! "$efs" backup "$exp/EXP-807/s1.raw" /x/ns.txt "$tmp/a" \
	     2>/dev/null ||
	   ! "$efs" restore "$tmp/j.img" /new-ns.txt "$tmp/a" 2>"$tmp/err"; then
		echo "EXP-804: restore of ns.txt: $(cat "$tmp/err")"
		fail=1
	else
		got=$("$b/refs-usn" --json "$tmp/j.img" 2>/dev/null |
		      grep -F '"name":"new-ns.txt"' | tail -n 3 |
		      sed -E 's/.*"reason":([0-9]+),.*"attributes":([0-9]+),.*/\1:\2/' |
		      tr '\n' ' ')
		# 0x248102, 0x248122 and 0x80248122, each with 0x4020
		if [[ $got != "2392322:16416 2392354:16416 2149876002:16416 " ]]; then
			echo "EXP-804: journal of the named stream restore: $got"
			fail=1
		fi
		if ! "$efs" backup "$tmp/j.img" /new-ns.txt "$tmp/c" \
		     2>/dev/null || ! cmp -s "$tmp/a" "$tmp/c"; then
			echo "EXP-804: the restored stream differs"
			fail=1
		fi
		if ! "$b/refs-info" --strict "$tmp/j.img" 2>/dev/null |
		     grep -q "Result: *0 errors, 0 warnings"; then
			echo "EXP-804: strict check after the restore"
			fail=1
		fi
	fi
	rm -f "$tmp/j.img" "$tmp/a" "$tmp/c"
fi
# F-FEAT-072 F-11 on EXP-885 (4 KiB) and EXP-886 (64 KiB): sparse files
# of 1,000,000 (data at 0, data in the last chunk), 70,000 and 100 bytes,
# one born in an encrypted folder, a plain one and a file that is not
# sparse with unwritten ranges (SetLength). Our backup of each original
# must be Windows' N bytes and equal our backup of Windows' r-NAME; the
# restore must give the stream again and Windows' size and attributes;
# the rows must be Windows' rows (LCNs not compared) at 64 KiB; at 4 KiB
# r-spc.bin has its two data clusters in two rows where ours has one (F-9:
# any split is read; not a fact which one Windows takes), and the
# 1,000,000-byte sparse files need 245 rows, more than one embedded table
# level: refused unchanged. ef\vdl.bin, not sparse, has unwritten 0x840
# rows (F-FEAT-072 F-13): they back up as 0 entries (F-11 flag 2) and
# restore as one 0x840 row per cluster, Windows' rows.
for e in EXP-885 EXP-886; do
	img=$exp/$e/s1.raw
	[[ -r $img && -r $exp/$e/log.txt ]] || continue
	cs=4096
	[[ $e = EXP-886 ]] && cs=65536
	new=$tmp/$e.img
	if ! "$b/mkfs.refs" -V 3.14 -c $cs -q --size 2147483648 "$new"; then
		echo "$e: mkfs.refs failed"
		fail=1
		continue
	fi
	n=0
	while read -r name want; do
		n=$((n + 1))
		src=/x/$name
		[[ $name = ef-* ]] && src=/x/ef/${name#ef-}
		rm -f "$tmp/a" "$tmp/b" "$tmp/c"
		if ! "$efs" backup "$img" "$src" "$tmp/a" 2>/dev/null ||
		   ! "$efs" backup "$img" "/x/r-$name" "$tmp/b" 2>/dev/null; then
			echo "$e $name: backup failed"
			fail=1
			continue
		elif [[ $(stat -c %s "$tmp/a") != "$want" ]]; then
			echo "$e $name: $(stat -c %s "$tmp/a") bytes, Windows $want"
			fail=1
			continue
		elif ! cmp -s "$tmp/a" "$tmp/b"; then
			echo "$e $name: differs from Windows' restore"
			fail=1
			continue
		fi
		big=0
		[[ $cs = 4096 && $want = 17172 ]] && big=1
		if [[ $big = 1 ]]; then
			if "$efs" restore "$new" "/new-$name" "$tmp/a" \
			   2>/dev/null; then
				echo "$e $name: 245 rows not refused"
				fail=1
			fi
			continue
		fi
		if ! "$efs" restore "$new" "/new-$name" "$tmp/a" 2>"$tmp/err"; then
			echo "$e $name: restore: $(cat "$tmp/err")"
			fail=1
		elif ! "$efs" backup "$new" "/new-$name" "$tmp/c" 2>/dev/null ||
		     ! cmp -s "$tmp/a" "$tmp/c"; then
			echo "$e $name: the restored file's stream differs"
			fail=1
		elif [[ $(attrs "$new" "new-$name") != \
			$(attrs "$img" "x/r-$name") ||
			-z $(attrs "$img" "x/r-$name") ]]; then
			echo "$e $name: size or attributes differ from Windows' r-$name"
			fail=1
		elif [[ $cs = 65536 || $name != spc.bin ]] &&
		     [[ $("$efs" rows "$new" "/new-$name" 2>/dev/null |
			  sed 's/@[0-9]*//') != \
			$("$efs" rows "$img" "/x/r-$name" 2>/dev/null |
			  sed 's/@[0-9]*//') ]]; then
			echo "$e $name: extent rows differ from Windows' r-$name"
			fail=1
		fi
	done < <(sed -n 's/^raw restore x\\r-\([^ ]*\) : restored \([0-9]*\) raw bytes.*/\1 \2/p' \
		 "$exp/$e/log.txt")
	if [[ $n -ne 7 ]]; then
		echo "$e: $n restores in the log, 7 expected"
		fail=1
	fi
	if ! "$b/refs-info" --strict "$new" 2>/dev/null |
	     grep -q "Result: *0 errors, 0 warnings"; then
		echo "$e: strict check of the restored image"
		fail=1
	fi
	rm -f "$new" "$tmp/a" "$tmp/b" "$tmp/c"
done
exit $fail
