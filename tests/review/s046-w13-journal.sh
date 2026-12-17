#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 046 W-13 (F-WR-132): writing 3.1 and 3.2 volumes whose change
# journal stream is unwritten (0x40) past its written front.
#  - on Windows' own volumes with a journal (the RE's EXP-857 to EXP-860
#    s1: 3.1 and 3.2 at 4 KiB and 64 KiB) 120 creates (300 at 64 KiB,
#    past the first cluster) commit one by one, strict-clean after every
#    commit; at 64 KiB every create is refused with ENOSPC instead (3.1 to
#    3.3 pages stay in container 0, refs_alloc_open(), and Windows' 8 GiB
#    format leaves 79 pages there, less than the writer's budget keeps
#    for one change and one delete: 86);
#  - the journal reads with our reader: the records in USN order, the old
#    ones kept, one per new operation step, Next USN after the last;
#  - the stream's rows are one written (0x50) row from VCN 0 of exactly
#    ceil(Next USN / cluster) clusters and the unwritten rest at the LCN
#    after it (the simplest form Windows makes);
#  - a journal whose unwritten part is more than one run (the q108u a-3.1
#    volume, 9 runs) is refused at the start (the facts state one run).
# The images are only read; the copies lie in a temporary folder.
# Exit: 0 pass, 1 a finding, 77 no tools or no images.
set -u
X=${REFS_EXP_DIR:-/mnt/vm/linux-refs/exp}
A=${REFS_Q108U_A31:-/mnt/vm/linux-refs/w20run/q108u/a-3.1/after.raw}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
wstep=$repo/userspace/build/refs-wstep
usn=$repo/userspace/build/refs-usn
tdump=$repo/userspace/build/rb-tdump
[[ -x $wstep && -x $usn && -x $tdump ]] || exit 77
tmp=$(mktemp -d "${TMPDIR:-/tmp}/s046w13.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
ran=0
# 120 creates at 4 KiB, 300 at 64 KiB (past the first 64 KiB cluster)
for k in 40 100; do
	python3 -I - $k > "$tmp/ops$k.flat" <<'PY'
import sys
for c in range(3):
    for i in range(int(sys.argv[1])):
        print(f"create\t/k{c}_{i:03d}_with_a_longer_name\t{100 + i}\ts")
    print("commit")
PY
done
for e in EXP-857:4096 EXP-858:4096 EXP-859:65536 EXP-860:65536; do
	IFS=: read -r exp cs <<<"$e"
	k=$((cs == 4096 ? 40 : 100))
	src=$X/$exp/s1.raw
	[[ -f $src ]] || continue
	ran=1
	out=$tmp/$exp
	"$usn" --json "$src" > "$tmp/before.json" 2>/dev/null || {
		echo "$exp: the source journal does not read" >&2
		fail=1
		continue
	}
	if ! "$wstep" --image "$src" --ops "$tmp/ops$k.flat" --out "$out" \
			--every-commit --save-image "$tmp/img.raw" \
			> "$tmp/w.txt" 2>&1; then
		echo "$exp: the writer failed" >&2
		tail -5 "$tmp/w.txt" >&2
		fail=1
		continue
	fi
	# 64 KiB: Windows' format leaves 79 pages in container 0, fewer than
	# the budget keeps for one change and one delete (86; 3.1 to 3.3
	# pages stay in container 0, F-WR-130 follow-up): every create
	# refused before it starts
	if ((cs != 4096)); then
		if python3 -I -c 'import json, sys
ops = [o for o in json.load(open(sys.argv[1]))]
creates = [o for o in ops if o["errno"] or o.get("why")]
bad = [o for o in creates if o["errno"] != 28 or o.get("why") != "cont0"]
sys.exit(1 if bad or len(creates) != len(ops) - 3 else 0)' "$out/ops.json"; then
			echo "$exp: refused as expected (container 0 budget)"
		else
			echo "$exp: not refused by the container 0 budget" >&2
			fail=1
		fi
		rm -f "$tmp/img.raw"
		continue
	fi
	"$usn" --json "$tmp/img.raw" > "$tmp/after.json" 2>"$tmp/usn.txt" || {
		echo "$exp: the journal does not read after the writes" >&2
		fail=1
		continue
	}
	"$tdump" "$tmp/img.raw" --journal > "$tmp/rows.txt" || {
		echo "$exp: no journal rows" >&2
		fail=1
		continue
	}
	if ! python3 -I - "$out/ops.json" "$out/checks.jsonl" "$tmp/before.json" \
			"$tmp/after.json" "$tmp/usn.txt" "$tmp/rows.txt" "$cs" "$k" <<'PY'
import json, re, sys
ops, checks, before, after, usntxt, rows, cs, k = sys.argv[1:]
cs = int(cs)
k = int(k) * 3
bad = []
for o in json.load(open(ops)):
    if o["errno"]:
        bad.append(f"op {o['index']} errno {o['errno']}")
n = 0
for line in open(checks):
    c = json.loads(line)
    if c["kind"] != "commit":
        continue
    n += 1
    ck = c["check"]
    if not ck["opened"] or ck["errors"] or ck["warnings"] or ck["leaks"]:
        bad.append(f"commit {c['n']}: {ck}")
if n < k:
    bad.append(f"{n} commits checked")
b = [json.loads(x) for x in open(before)]
a = [json.loads(x) for x in open(after)]
if a[:len(b)] != b:
    bad.append("the old records changed")
us = [r["usn"] for r in a]
if us != sorted(us) or len(set(us)) != len(us):
    bad.append("records out of order")
new = a[len(b):]
if len([r for r in new if "close" in r["reasons"]]) != k:
    bad.append(f"{len(new)} new records, not 3 per create")
m = re.search(r"next USN (\d+)", open(usntxt).read())
nxt = int(m.group(1)) if m else -1
last = a[-1]
if nxt <= last["usn"]:
    bad.append(f"next USN {nxt} not past the last record {last['usn']}")
rr = [l.split() for l in open(rows)]
need = -(-nxt // cs)
total = sum(int(r[2]) for r in rr)
if len(rr) != 2 or rr[0][1] != "0" or int(rr[0][2]) != need or \
   rr[0][4] != "0x50" or rr[1][4] != "0x40" or \
   int(rr[1][3], 16) != int(rr[0][3], 16) + need or \
   int(rr[1][1]) != need:
    bad.append(f"rows {rr}, want 0x50 x {need} then 0x40")
for x in bad:
    print(x)
sys.exit(1 if bad else 0)
PY
	then
		echo "$exp: finding (above)" >&2
		fail=1
	else
		echo "$exp: ok ($(head -1 "$tmp/rows.txt"); $(cat "$tmp/usn.txt"))"
	fi
	rm -rf "$out" "$tmp/img.raw"
done
if [[ -f $A ]]; then
	ran=1
	printf 'create\t/x\t100\ts\ncommit\n' > "$tmp/one.flat"
	if "$wstep" --image "$A" --ops "$tmp/one.flat" --out "$tmp/a31" \
			> "$tmp/a.txt" 2>&1 ||
	   ! grep -q '"errno":95' "$tmp/a31/result.json"; then
		echo "a-3.1: a journal of 9 unwritten runs was not refused" >&2
		cat "$tmp/a.txt" >&2
		fail=1
	else
		echo "a-3.1: refused as expected (9 unwritten runs)"
	fi
fi
[[ $ran = 1 ]] || exit 77
exit $fail
