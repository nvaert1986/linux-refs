#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check a step run of the kernel writer (spec 038 write itest).

Usage: step-check.py STEP LOG SERIAL VERSION BEFORE AFTER READER OUTDIR

LOG is the VM's listing (run.sh: the console log + ".listing"; its
{"step": SERIAL, "index": I, "result": R} lines, init.c step_disk()); BEFORE the seed's manifest, AFTER the manifest of a
read-only refs-fuse mount of the written volume, READER refs-extract's
(scan.py, as fuse-e2e.sh). Writes OUTDIR/ops.json (run-step.py's record
form) and OUTDIR/expected.json (the step model with only the operations
that returned ok or unsupported); prints "reader: ...", "model: ..." and
"ops: ..." lines. Streams are not compared (as fuse-e2e.sh).
Exit status: 0 reader and model equal (or the model skipped), 1 not.
"""
import errno
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "lab", "w20"))
import step as steplib  # noqa: E402


def no_ro(man):
    """refs-extract does not carry the read-only attribute into modes"""
    if man:
        for e in man["entries"]:
            e["attributes"] = [a for a in e.get("attributes", [])
                               if a != "readonly"]
    return man


def main():
    stepf, logf, serial, ver, bef, aft, readf, out = sys.argv[1:9]
    st = steplib.read_step(stepf)
    res = {}
    with open(logf, errors="replace") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict) or rec.get("step") != serial:
                continue
            r = rec["result"]
            if r.isdigit():
                r = errno.errorcode.get(int(r), "errno" + r)
            res[rec["index"]] = r
    recs = [{"index": i, "op": op["op"],
             "args": {k: v for k, v in op.items() if k != "op"},
             "return": res.get(i, "missing")}
            for i, op in enumerate(st["ops"])]
    json.dump(recs, open(os.path.join(out, "ops.json"), "w"), indent=1)
    bad = 0
    if any(r["return"] == "missing" for r in recs):
        print("ops: results missing from the log")
        bad = 1
    lines = open(stepf, encoding="utf-8").read().splitlines()
    head = [l for l in lines if l.startswith("step ")]
    body = [l for l in lines if l.strip() and not l.startswith("step ")
            and not l.lstrip().startswith("#")]
    ok = {r["index"] for r in recs if r["return"] in ("ok", "unsupported")}
    filt = os.path.join(out, "expected.json.step")
    with open(filt, "w") as f:
        # a compound op refused after its first system call (run-step.py)
        part = {r["index"]: r["partial"] for r in recs if r.get("partial")}
        # an overwrite is open(O_TRUNC) and a write: a write refused for
        # room (ENOSPC, e.g. 3.1's container 0 on a small space) leaves the
        # file truncated, as a shell's ">" does
        for r in recs:
            if (r["op"] == "overwrite" and r["return"] == "ENOSPC" and
                    r["index"] not in part):
                part[r["index"]] = [steplib.format_op(
                    {"op": "trunc", "path": r["args"]["path"], "size": 0})]
        kept = []
        for i, l in enumerate(body):
            kept += [l] if i in ok else part.get(i, [])
        f.write("\n".join(head + kept) + "\n")
    try:
        m = steplib.load_manifest(bef, steplib.RULES[ver]())
        m.apply_step(steplib.read_step(filt))
        want = m.manifest()
    except (steplib.ModelError, steplib.StepError) as e:
        print("model: skipped: diverged at %s" % e)
        want = False
    json.dump(want, open(os.path.join(out, "expected.json"), "w"), indent=1)
    after = json.load(open(aft)) if os.path.getsize(aft) else None
    reader = json.load(open(readf)) if os.path.getsize(readf) else None
    after_nr = no_ro(json.loads(json.dumps(after))) if after else None
    for name, a, b in (("reader", no_ro(reader), after_nr),
                       ("model", want, after)):
        if a is False:
            continue
        if a is None or b is None:
            print("%s: no manifest" % name)
            bad = 1
            continue
        d = steplib.compare_manifests(a, b, ignore_streams=True)
        print("%s: %s" % (name, "equal" if not d else "%d differences: %s"
                          % (len(d), "; ".join(d[:5]))))
        bad |= bool(d)
    cnt = {}
    for r in recs:
        cnt[r["return"]] = cnt.get(r["return"], 0) + 1
    print("ops: " + ", ".join("%s %d" % kv for kv in sorted(cnt.items())))
    for r in recs:
        if r["return"] not in ("ok", "unsupported"):
            print("refused: op %d %s %s" % (r["index"], r["op"], r["return"]))
    return bad


if __name__ == "__main__":
    sys.exit(main())
