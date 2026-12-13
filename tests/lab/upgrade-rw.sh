#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# upgrade-rw.sh: writer round trips on upgraded volumes with records
# nobody opened since (spec 045 SC-002): 3.4 upgraded to 3.7 or 3.14 and
# 3.7 upgraded to 3.14, by Windows or by refs-upgrade. Two executors:
#  1. the core executor (refs-wstep): one step that changes every old
#     record of the image, the strict checker and the reads after every
#     commit, the clean unmount and 8 crash cuts, each operation's errno;
#  2. refs-fuse on a sparse copy: the same kinds of change through the
#     VFS, then refs-info --strict on the result and, for a listing-made
#     plan, every touched file read back with refs-cat (size and SHA-256
#     as the VFS left it).
# The images are only read (the copy lies in OUT and is deleted).
#
# usage: upgrade-rw.sh BUILD OUT IMAGE VERSION [IMAGE VERSION ...]
#   BUILD    the tools (userspace/build)
#   OUT      scratch folder (the copies are removed at the end)
#   VERSION  3.7u or 3.14u (3.4 upgraded by Windows, F-WR-125), for the
#            report: the 044 judge cannot model the seed's files (it does
#            not know their bytes), so no model is used here; 3.7r or 3.14r
#            for a refs-upgrade result (spec 043 Open 1, spec 045 story 2)
#            or any other image whose files are not the fixed set below (a
#            3.7 volume upgraded to 3.14 by Windows, spec 045 Open 2):
#            its files come from the reader's listing (upgrade-rw-gen.py),
#            every user file and folder is changed, EOPNOTSUPP (an old
#            record the conversion does not cover, 045 FR-005) is counted;
#            a volume in a GPT partition is copied out first
# Exit: 0 every round trip clean, 1 a finding, 2 usage, 77 no image.
set -uo pipefail
[[ $# -ge 4 && $(( ($# - 2) % 2 )) -eq 0 ]] || {
	sed -n 3,31p "$0"; exit 2; }
build=$(cd "$1" && pwd); out=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out" && out=$(cd "$out" && pwd) || exit 2
rc=0

# Every old entry of the lab images nos34-37.m0 and nos34-314.m0 (tn, rl,
# sp, ns, hl, hm), each changed once or twice: the flat form of
# refs-wstep (tests/kernel/step-flat.py; xset is a named stream). The
# files of ns hold named streams in a page below the record; Windows
# moves some of them into a new page when it converts them (F-WR-129),
# which the writer refuses; on 3.14 a record that converts to more than
# the record writer edits (F-WR-114 part 2: 4,096 less the row's key at
# 16 KiB pages; F-WR-129's 3,856 bytes fit since G-30) is refused before any
# change instead of failing the truncate after its first one: EOPNOTSUPP
# is accepted on ns only.
flat=$out/upgrade-rw.flat
tab=$'\t'
sed "s/ \{1,\}/$tab/g" > "$flat" <<'EOF2'
write /tn/t1.txt 10 100 11
append /tn/t2.txt 5000 12
settime /tn/t3.txt 1893456000000000000 1893542400000000000
rename /rl/r2000.bin /rl/r2000x.bin
move /rl/r2100.bin /tn/r2100.bin 0
delete /rl/r2200.bin
trunc /rl/r2300.bin 100
overwrite /rl/r2400.bin 9000 13
xset /rl/r2500.bin s1 300 14
attrib /rl/r2600.bin 2
setattr /rl/r2700.bin 1
write /rl/r2800.bin 0 4096 15
trunc /rl/r2900.bin 20000
commit
create /rl/new1 7000 16
mkdir /tn/sub
create /tn/sub/f 100 17
move /rl/r3000.bin /tn/sub/r3000.bin 0
write /sp/a.bin 500000 8192 18
append /sp/b.bin 4096 19
trunc /sp/v.bin 5000000
rename /hl /hl2
create /hm/x 10 20
write /ns/n1000.bin 0 10 21
xset /ns/n2000.bin s 10 22
trunc /ns/n3000.bin 77
delete /ns/n3000.bin
rename /ns/multi.bin /ns/multi2.bin
settime /ns/n4000.bin 1924992000000000000 1925078400000000000
commit
EOF2

core() {
	local img=$1 d=$out/core-$2 ops=$3 any=$4
	rm -rf "$d" && mkdir -p "$d"
	"$build/refs-wstep" --image "$img" --ops "$ops" --out "$d" \
		--every-commit --cuts 8 > "$d/stdout.txt" 2>&1
	if ! python3 -I - "$ops" "$d" "$any" <<'EOF2'
import json, sys
ops = [l.split("\t") for l in open(sys.argv[1]).read().splitlines()]
d = sys.argv[2]
anywhere = sys.argv[3] == "1"
res = json.load(open(d + "/result.json"))
bad = []
if res.get("poisoned") or res.get("close_errno"):
    bad.append("poisoned or unmount failed: %r" % res)
done = refused = 0
gone = []   # folders whose mkdir was refused
for o in json.load(open(d + "/ops.json")):
    op = ops[o["index"]]
    if o["errno"] == 0:
        done += 1
    elif o["errno"] == 95 and (anywhere or op[1].startswith("/ns/")):
        refused += 1
        if op[0] == "mkdir":
            gone.append(op[1])
        if anywhere:
            print("  refused: " + " ".join(op))
    elif o["errno"] == 2 and any(op[1].startswith(g + "/") for g in gone):
        refused += 1
        print("  refused (its folder was): " + " ".join(op))
    else:
        bad.append("op %d %s: errno %d" % (o["index"], " ".join(op),
                                            o["errno"]))
checks = 0
for line in open(d + "/checks.jsonl"):
    c = json.loads(line)
    if c["kind"] == "before":
        continue
    checks += 1
    k = c.get("check", {})
    if k.get("errors") or k.get("read_errors") or not k.get("opened"):
        bad.append("%s %s: %s" % (c["kind"], c.get("n"), k.get("first")))
print("%d operations done, %d refused (EOPNOTSUPP), %d checks clean of %d"
      % (done, refused, checks - len([b for b in bad if not b.startswith("op ")]),
         checks))
for b in bad[:10]:
    print("  " + b)
sys.exit(1 if bad else 0)
EOF2
	then
		echo "core $2: FAIL"; rc=1; return
	fi
}

fuse() {
	local img=$1 n=$2 plan=$3 c=$out/fuse-$2.raw m=$out/mnt-$2 f
	command -v fusermount3 > /dev/null || { echo "fuse $n: skipped"; return; }
	[[ -x $build/refs-fuse ]] || { echo "fuse $n: skipped"; return; }
	if ! cp --sparse=always -- "$img" "$c" || ! chmod u+w "$c"; then
		rc=1; return
	fi
	mkdir -p "$m"
	if ! "$build/refs-fuse" -o rw "$c" "$m"; then
		echo "fuse $n: mount refused"; rc=1; rm -f "$c"; return
	fi
	f=0
	if [[ -n $plan ]]; then
		python3 -I "$here/upgrade-rw-gen.py" fuse "$m" "$plan" \
			"$out/expect-$n.json" || f=1
	else {
		printf 'more\n' >> "$m/tn/t1.txt" &&
		touch -d 2030-01-01 "$m/tn/t3.txt" &&
		mv "$m/rl/r2000.bin" "$m/rl/r2000y.bin" &&
		mv "$m/rl/r2100.bin" "$m/tn/" &&
		rm "$m/rl/r2200.bin" &&
		truncate -s 77 "$m/rl/r2300.bin" &&
		dd if=/dev/zero of="$m/rl/r2400.bin" bs=4096 count=3 \
			conv=notrunc status=none &&
		mkdir "$m/tn/fsub" && printf 'x\n' > "$m/tn/fsub/f" &&
		printf 'y\n' > "$m/hm/new" &&
		mv "$m/hl" "$m/hl3" &&
		dd if=/dev/zero of="$m/sp/a.bin" bs=4096 count=1 seek=200 \
			conv=notrunc status=none
	} || f=1
	fi
	# a desktop indexer may still look at a new mount: retry a few times
	for t in 1 2 3 4 5 0; do
		fusermount3 -u "$m" 2> /dev/null && break
		[[ $t -eq 0 ]] && { fusermount3 -u "$m"; f=1; break; }
		sleep 1
	done
	rmdir "$m"
	if [[ $f -ne 0 ]]; then
		echo "fuse $n: an operation failed"; rc=1
	elif ! "$build/refs-info" --strict "$c" > "$out/fuse-$n.strict" 2>&1; then
		echo "fuse $n: strict check failed"
		grep -E "error" "$out/fuse-$n.strict" | head -5; rc=1
	elif [[ -n $plan ]] && ! python3 -I "$here/upgrade-rw-gen.py" verify \
		"$build/refs-cat" "$c" "$out/expect-$n.json"; then
		echo "fuse $n: the data does not read back"; rc=1
	else
		echo "fuse $n: pass ($(grep -m1 'errors,' "$out/fuse-$n.strict" |
			sed 's/.*Result: *//'))"
	fi
	rm -f "$c"
}

i=0
while [[ $# -ge 2 ]]; do
	img=$1 ver=$2; shift 2
	i=$((i + 1))
	[[ -r $img ]] || { echo "$img: not found"; [[ $rc -eq 0 ]] && rc=77; continue; }
	echo "== $img ($ver)"
	if [[ $ver != *r ]]; then
		core "$img" "$i" "$flat" 0
		fuse "$img" "$i" ""
		continue
	fi
	# a refs-upgrade result: the volume alone, its listing, the operations
	read -r voff vlen < <(python3 -I "$here/upgrade-rw-gen.py" vol "$img") || {
		echo "$img: no ReFS volume"; rc=1; continue; }
	vol=$img
	if [[ $voff -ne 0 ]]; then
		vol=$out/vol-$i.raw
		dd if="$img" of="$vol" bs=1M iflag=skip_bytes,count_bytes \
			skip="$voff" count="$vlen" conv=sparse status=none || {
			rc=1; rm -f "$vol"; continue; }
	fi
	if ! "$build/refs-ls" -R --json "$vol" > "$out/listing-$i.json" ||
	   ! python3 -I "$here/upgrade-rw-gen.py" ops "$out/listing-$i.json" \
		"$out/ops-$i.flat" "$out/plan-$i.json"; then
		echo "$img: no listing"; rc=1
	else
		core "$vol" "$i" "$out/ops-$i.flat" 1
		fuse "$vol" "$i" "$out/plan-$i.json"
	fi
	[[ $vol != "$img" ]] && rm -f "$vol"
done
exit "$rc"
