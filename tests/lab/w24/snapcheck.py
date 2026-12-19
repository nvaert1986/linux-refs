#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check a written copy of a lab image with stream snapshots (spec 052).

Usage: snapcheck.py --orig IMAGE --manifest MANIFEST --result IMAGE
                    --ops FLAT [--opsjson OPS.json] [--tool REFS_CAT]

The flat step (refs-wstep's form) was run on the original image and the
result saved. The check, read with refs-cat:
  - every file the step did not touch: its data and every snapshot equal
    the manifest (byte-exact by SHA-256);
  - every touched file: every snapshot equals the manifest (or, where a
    lab manifest has no snapshot hash, the original image), the live data
    equals a model: the original bytes with the step's operations that
    returned 0 (ops.json) applied (write, append, trunc, punch, create,
    overwrite, delete);
  - a deleted or renamed file is gone from its old name, a renamed,
    linked or new file reads as the model at its new name.
Exit 0 when all match; prints one line per mismatch and a summary.
"""
import argparse
import hashlib
import json
import subprocess
import sys

LAB = b"linux-refs-lab-v1\0"


def lab_bytes(seed, key, off, n):
    out = bytearray()
    block, skip = off // 32, off % 32
    while len(out) < n:
        d = hashlib.sha256(LAB + seed.encode() + b"\0" + key.encode() +
                           b"\0" + str(block).encode()).digest()
        out += d[skip:]
        skip = 0
        block += 1
    return bytes(out[:n])


def cat(tool, image, path, snap=None):
    cmd = [tool]
    if snap is not None:
        cmd += ["--snapshot", snap]
    cmd += [image, path]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode:
        return None
    return r.stdout


def sha_of(tool, image, path, snap=None):
    cmd = [tool, "--sha256"]
    if snap is not None:
        cmd += ["--snapshot", snap]
    cmd += [image, path]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        return None
    return r.stdout.split()[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--orig", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--result", required=True)
    ap.add_argument("--ops", required=True)
    ap.add_argument("--opsjson")
    ap.add_argument("--tool", default="refs-cat")
    a = ap.parse_args()

    man = json.load(open(a.manifest))
    entries = {e["path"]: e for e in man["entries"] if e["type"] == "file"}
    lines = [l.rstrip("\n").split("\t") for l in open(a.ops) if l.strip()]
    errnos = None
    if a.opsjson:
        errnos = [o["errno"] for o in json.load(open(a.opsjson))]
    model = {}
    gone = set()

    def live(p):
        if p not in model:
            data = cat(a.tool, a.orig, "/" + p)
            model[p] = bytearray(data if data is not None else b"")
        return model[p]

    for i, f in enumerate(lines):
        if errnos is not None and errnos[i] != 0:
            continue
        op = f[0]
        p = f[1][1:] if len(f) > 1 else None
        if op == "write":
            off, n, seed = int(f[2]), int(f[3]), f[4]
            b = live(p)
            if len(b) < off:
                b += bytes(off - len(b))
            b[off:off + n] = lab_bytes(seed, p, off, n)
        elif op == "append":
            n, seed = int(f[2]), f[3]
            b = live(p)
            b += lab_bytes(seed, p, len(b), n)
        elif op in ("create", "overwrite"):
            n, seed = int(f[2]), f[3]
            model[p] = bytearray(lab_bytes(seed, p, 0, n))
            gone.discard(p)
        elif op == "trunc":
            n = int(f[2])
            b = live(p)
            if n < len(b):
                del b[n:]
            else:
                b += bytes(n - len(b))
        elif op == "punch":
            off, n = int(f[2]), int(f[3])
            b = live(p)
            end = min(off + n, len(b))
            if off < end:
                b[off:end] = bytes(end - off)
        elif op in ("delete", "rmdir"):
            # rmdir: a folder renamed or moved by the step (modelled as a
            # name with no data) is gone again, not a new name to check
            gone.add(p)
            model.pop(p, None)
        elif op in ("rename", "move"):
            dst = f[2][1:]
            model[dst] = bytearray(live(p))
            model.pop(p, None)
            gone.add(p)
            gone.discard(dst)
        elif op == "link":
            dst = f[2][1:]
            model[dst] = bytearray(live(p))
            gone.discard(dst)
    bad = checked = 0
    for p, e in sorted(entries.items()):
        if p in gone:
            checked += 1
            if sha_of(a.tool, a.result, "/" + p) is not None:
                print("FAIL %s: still there after its delete" % p)
                bad += 1
            continue
        want = (hashlib.sha256(bytes(model[p])).hexdigest() if p in model
                else e["sha256"])
        got = sha_of(a.tool, a.result, "/" + p)
        checked += 1
        if got != want:
            print("FAIL %s: live %s, want %s" % (p, got, want))
            bad += 1
        for s in e.get("streams", []):
            name = s["name"]
            if s["type"] == "$SNAPSHOT":
                got = sha_of(a.tool, a.result, "/" + p, name)
            else:
                continue
            checked += 1
            # a lab manifest without snapshot hashes: as the image read it
            want = s["sha256"] or sha_of(a.tool, a.orig, "/" + p, name)
            if got != want or want is None:
                print("FAIL %s:%s: snapshot %s, want %s" %
                      (p, name, got, want))
                bad += 1
    for p in sorted(model):
        if p in entries or p in gone:
            continue
        checked += 1
        got = sha_of(a.tool, a.result, "/" + p)
        want = hashlib.sha256(bytes(model[p])).hexdigest()
        if got != want:
            print("FAIL %s: new name: %s, want %s" % (p, got, want))
            bad += 1
    print("snapcheck: %d checked, %d failed, %d files changed by the step"
          % (checked, bad, len(model)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
