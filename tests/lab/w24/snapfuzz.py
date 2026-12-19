#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Random changes of files with stream snapshots (spec 052 T014).

Usage: snapfuzz.py --build B --image IMG --manifest MAN --out DIR
                   [--seconds N] [--first-seed S] [--ops K] [--cuts C]
                   [--cluster BYTES] [--all-files] [--czkeep BIN]

--all-files takes every file of the image instead of the files with
snapshots (a compressed capture, spec 053 Story 2); --czkeep runs that
checker (tests/lab/w24/czkeep.c) on the image and each result.

Each seed makes a flat step of K random writes, appends, truncates,
extends, punches (cluster-aligned, mostly inside the file), commits and
creates of named streams named like snapshots, on the image's files
with snapshots, and runs it with refs-wstep on an overlay (the image is
never written): the strict checker after every commit, C crash cuts
(each strict-clean and readable, refs-wstep's rule), then snapcheck.py:
every snapshot of every file and every untouched file byte-exact
against the manifest, every changed file against the model of the
operations that returned 0. An errno other than 0, EOPNOTSUPP (a gap of
the spec) or EEXIST (a snapshot's name) fails the seed. Failing seeds
keep their folder; the summary counts the operations per kind and
errno. Exit 0 when every seed passed.
"""
import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OK_ERRNO = (0, 95, 17)
# refs-wstep splits a write into requests of 128 KiB as the FUSE kernel
# does (WS_CHUNK): a longer write refused in a later request keeps the
# earlier ones, so every write and append is one request here
CHUNK = 128 << 10


def gen(rng, files, k, cs, sparse):
    sizes = {p: s for p, s in files}
    names = sorted(sizes)
    ops = []
    for _ in range(k):
        p = rng.choice(names)
        sz = sizes[p]
        r = rng.random()
        seed = "s%d" % rng.randrange(1 << 30)
        if r < 0.32:
            off = rng.randrange(0, sz + 3 * cs + 1)
            n = min(CHUNK, rng.choice((1, 100, cs // 2, cs, 2 * cs + 7,
                                       rng.randrange(1, 200000))))
            ops.append(["write", "/" + p, off, n, seed])
            sizes[p] = max(sz, off + n)
        elif r < 0.40:
            n = min(CHUNK, rng.randrange(1, 3 * cs))
            ops.append(["append", "/" + p, n, seed])
            sizes[p] = sz + n
        elif r < 0.58:
            n = rng.choice((0, rng.randrange(0, sz + 1),
                            sz + rng.randrange(1, 4 * cs)))
            ops.append(["trunc", "/" + p, n])
            sizes[p] = n
        elif r < 0.78:
            # mostly short holes in sparse files (FR-009's shape)
            if sparse and rng.random() < 0.7:
                p = rng.choice(sparse)
                sz = sizes[p]
            nc = max(1, (sz + cs - 1) // cs)
            a = rng.randrange(0, nc)
            b = min(nc, a + rng.choice((1, 2, 4, rng.randrange(1, nc + 1))))
            ops.append(["punch", "/" + p, a * cs, (b - a) * cs])
        elif r < 0.90:
            ops.append(["commit"])
        else:
            ops.append(["xset", "/" + p, rng.choice(("s1", "S1", "Snap")),
                        64, seed])
    ops.append(["commit"])
    return ops


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seconds", type=int, default=600)
    ap.add_argument("--first-seed", type=int, default=1)
    ap.add_argument("--ops", type=int, default=40)
    ap.add_argument("--cuts", type=int, default=4)
    ap.add_argument("--cluster", type=int, default=4096)
    ap.add_argument("--all-files", action="store_true")
    ap.add_argument("--czkeep")
    a = ap.parse_args()
    man = json.load(open(a.manifest))
    files = [(e["path"], e["size"]) for e in man["entries"]
             if e["type"] == "file" and
             (a.all_files or
              any(s["type"] == "$SNAPSHOT" for s in e.get("streams", [])))]
    sparse = sorted(e["path"] for e in man["entries"]
                    if e["type"] == "file" and
                    e.get("attributes_raw", 0) & 0x200 and
                    any(s["type"] == "$SNAPSHOT"
                        for s in e.get("streams", [])))
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    seed = a.first_seed
    runs = fails = 0
    count = {}
    while time.time() - t0 < a.seconds:
        rng = random.Random(seed)
        ops = gen(rng, files, a.ops, a.cluster, sparse)
        d = os.path.join(a.out, str(seed))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "step.ops"), "w") as f:
            for o in ops:
                f.write("\t".join(str(x) for x in o) + "\n")
        r = subprocess.run([os.path.join(a.build, "refs-wstep"), "--image",
                            a.image, "--ops", os.path.join(d, "step.ops"),
                            "--out", d, "--every-commit", "--cuts",
                            str(a.cuts), "--cut-seed", str(seed),
                            "--save-image", os.path.join(d, "final.img")],
                           capture_output=True, text=True)
        why = None
        try:
            res = json.load(open(os.path.join(d, "result.json")))
            errs = [o["errno"] for o in
                    json.load(open(os.path.join(d, "ops.json")))]
        except (OSError, ValueError):
            res, errs = {}, []
            why = "no result: rc %d %s" % (r.returncode, r.stderr[-300:])
        if not why and (res.get("status") != "ran" or res.get("poisoned")):
            why = "result %s" % res
        for o, e in zip(ops, errs):
            count[(o[0], e)] = count.get((o[0], e), 0) + 1
            if not why and e not in OK_ERRNO:
                why = "%s ended with errno %d" % (o, e)
        if not why:
            for line in open(os.path.join(d, "checks.jsonl")):
                c = json.loads(line)
                if c.get("errors", 0) or c.get("failed"):
                    why = "check %s: %s" % (c.get("kind"), line[:300])
                    break
        if not why:
            r = subprocess.run([sys.executable, "-I",
                                os.path.join(HERE, "snapcheck.py"),
                                "--orig", a.image, "--manifest", a.manifest,
                                "--result", os.path.join(d, "final.img"),
                                "--ops", os.path.join(d, "step.ops"),
                                "--opsjson", os.path.join(d, "ops.json"),
                                "--tool", os.path.join(a.build,
                                                       "refs-cat")],
                               capture_output=True, text=True)
            if r.returncode:
                why = "snapcheck: " + r.stdout[-500:]
        if not why and a.czkeep:
            r = subprocess.run([a.czkeep, a.image,
                                os.path.join(d, "final.img")],
                               capture_output=True, text=True)
            if r.returncode:
                why = "czkeep: " + r.stdout[-500:]
        runs += 1
        if why:
            fails += 1
            print("seed %d FAILED: %s" % (seed, why), flush=True)
            with open(os.path.join(d, "why.txt"), "w") as f:
                f.write(why + "\n")
        else:
            shutil.rmtree(d)
        seed += 1
    print("snapfuzz: %d runs, %d failed, %.0f s" % (runs, fails,
                                                   time.time() - t0))
    for k in sorted(count):
        print("  %-7s errno %3d: %d" % (k[0], k[1], count[k]))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
