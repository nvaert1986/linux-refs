#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Release 2.4 (specs 052, 053): run a flat step on a lab image with the
# core executor and check the result.
#
# Usage: run-steps.sh BUILD IMAGE STEP OUT [MANIFEST]
#
# BUILD    userspace build folder (refs-wstep, refs-cat, refs-info)
# IMAGE    the lab image (read only; the executor writes an overlay)
# STEP     steps/NAME (NAME.ops: refs-wstep's flat form, NAME.errno: the
#          errno each line must end with)
# OUT      a new folder: the executor's outputs and final.img (sparse)
# MANIFEST the image's manifest: with it, every file and snapshot is read
#          back byte-exact (snapcheck.py)
#
# With a STEP.digest file (one path per line, spec 053 C-3) every
# checksummed cluster of those files in final.img is checked against its
# digests (rb-tdump --digest; BUILD must hold rb-tdump).
#
# Checks: every operation's errno, the strict checker after every commit
# and at the end (refs-wstep), refs-info --strict on the saved image, and
# with MANIFEST snapcheck.py. Exit 0 when all pass.
set -eu
B=$1 IMG=$2 STEP=$3 OUT=$4 MAN=${5:-}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
"$B/refs-wstep" --image "$IMG" --ops "$STEP.ops" --out "$OUT" \
	--every-commit --save-image "$OUT/final.img" > "$OUT/wstep.out" 2>&1
python3 -I - "$OUT/ops.json" "$STEP.errno" "$OUT/checks.jsonl" <<'PY'
import json, sys
ops = json.load(open(sys.argv[1]))
want = [int(l) for l in open(sys.argv[2]) if l.strip()]
bad = 0
if len(ops) != len(want):
    print("run-steps: %d operations ran, %d expected" % (len(ops), len(want)))
    bad += 1
for o, w in zip(ops, want):
    if o["errno"] != w:
        print("run-steps: line %d: errno %d, want %d" % (o["index"] + 1, o["errno"], w))
        bad += 1
for l in open(sys.argv[3]):
    c = json.loads(l)
    if c.get("errors", 0) or not c.get("strict_run", True):
        print("run-steps: check %s after op %s: %s errors" % (c.get("kind"), c.get("op"), c.get("errors")))
        bad += 1
sys.exit(1 if bad else 0)
PY
"$B/refs-info" --strict "$OUT/final.img" > "$OUT/strict.txt" 2>&1 || {
	tail -5 "$OUT/strict.txt"; exit 1; }
grep -q "Result: *0 errors" "$OUT/strict.txt"
if [ -n "$MAN" ]; then
	python3 -I "$HERE/snapcheck.py" --orig "$IMG" --manifest "$MAN" \
		--result "$OUT/final.img" --ops "$STEP.ops" \
		--opsjson "$OUT/ops.json" --tool "$B/refs-cat"
fi
if [ -f "$STEP.digest" ]; then
	while read -r p; do
		[ -n "$p" ] || continue
		"$B/rb-tdump" "$OUT/final.img" --digest "$p" \
			>> "$OUT/digest.txt" 2>&1 || {
			tail -2 "$OUT/digest.txt"; exit 1; }
	done < "$STEP.digest"
fi
echo "run-steps: $(basename "$STEP") on $(basename "$IMG"): pass"
