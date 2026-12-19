#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""older-check.py - the tree a kernel test VM listed with the volume mounted
with checkpoint=older (1.6, spec 091 SC-001; tests/kernel/init.c, serial
ending in "older") against the tools' view of the same checkpoint: every
path, its type, every file's size and SHA-256 equal to
refs-ls -R --json --checkpoint older and refs-cat --sha256 --checkpoint
older. The stream folder is skipped (the spec 009 checks cover it).
usage: older-check.py [--plain] --disk imgN BUILD IMAGE LISTING
--plain (spec 041 T027): the tools read IMAGE as it is, without
--checkpoint older (a kernel R1 or read-write replay listing against the
volume Windows replayed).
Exit status: 0 equal, 1 differences (printed), 2 usage.
"""
import argparse
import json
import subprocess
import sys

SDIR = ".refs-streams"


def tool(build, *args):
    return subprocess.run([f"{build}/{args[0]}", *args[1:]],
                          capture_output=True, text=True, check=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("build")
    ap.add_argument("image")
    ap.add_argument("listing")
    a = ap.parse_args()
    ck = [] if a.plain else ["--checkpoint", "older"]
    r = tool(a.build, "refs-ls", "-R", "--json", *ck, a.image)
    if r.returncode:
        print(f"refs-ls {' '.join(ck)} failed: {r.stderr.strip()}")
        return 1
    want = {}
    for e in json.loads(r.stdout):
        p = e["path"].lstrip("/")
        # spec 018 FR-001: WSL's types as the kernel shows them
        t = {"dir": "d", "socket": "o", "fifo": "o", "chardev": "o",
             "blockdev": "o", "lxlink": "l"}.get(e["type"], "f")
        if e.get("reparse"):    # symlinks and junctions, dir ones too
            t = "l"
        want[p] = {"type": t, "size": e.get("size")}
    files = sorted(p for p, w in want.items() if w["type"] == "f")
    for i in range(0, len(files), 200):
        r = tool(a.build, "refs-cat", *ck, "--sha256",
                 a.image, *files[i:i + 200])
        for line in r.stdout.splitlines():
            h, _, p = line.partition("  ")
            if p.lstrip("/") in want:
                want[p.lstrip("/")]["sha256"] = h
    got = {}
    for line in open(a.listing, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            g = json.loads(line)
        except ValueError:
            continue
        if g.get("disk") == a.disk and "path" in g:
            got[g["path"]] = g
    got = {p: g for p, g in got.items()
           if p != SDIR and not p.startswith(SDIR + "/")}
    diffs = []
    for p in sorted(set(want) | set(got)):
        w, g = want.get(p), got.get(p)
        if not g:
            diffs.append(f"{p}: not listed by the kernel")
        elif not w:
            diffs.append(f"{p}: listed by the kernel only")
        elif "error" in g:
            diffs.append(f"{p}: errno {g['error']}")
        elif g["type"] != w["type"]:
            diffs.append(f"{p}: type {g['type']}, tools {w['type']}")
        elif w["type"] == "f":
            if g["size"] != w["size"]:
                diffs.append(f"{p}: size {g['size']}, tools {w['size']}")
            elif g.get("read_errno") is not None:
                diffs.append(f"{p}: read errno {g['read_errno']}")
            elif g.get("sha256") != w.get("sha256"):
                diffs.append(f"{p}: SHA-256 differs from the tools")
    if diffs:
        print(f"{len(diffs)} differences")
        for d in diffs[:10]:
            print(f"    {d}")
        return 1
    print(f"{len(want)} entries equal to the tools' "
          f"{'view of the image' if a.plain else 'older checkpoint'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
