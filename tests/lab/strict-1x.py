#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""strict-1x.py: refs-info --strict on every ReFS 1.1 and 1.2 image of the lab
(spec 057; a step of the release gate).

Usage: strict-1x.py BUILD_DIR [--list FILE] [--jobs N] [--tmp DIR] [--make]

FILE (default strict-1x.conf beside this script) has a line per image: the
version, what the checker must say ("clean", or "warn:" with every check that
warns, as warn:X2,X12) and the path below cache:, exp: or seeds: (REFS_CACHE,
REFS_LAB_EXP, REFS_RSET_1X).  An image may never give an error.  A
STEP.raw.bdiff holds the changes of a capture: it is put onto a copy of
step00.raw of its folder, after those listed before it.

Unlike strict-check.sh, which leaves out what is not there, this fails for an
image that is missing.  1.x images found and not in the list are named, but do
not fail: a new lab capture must not stop a release.  --make writes the list
from the images found to standard output.
Exit status: 0 every image as expected, 1 not, 2 usage.
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HOME = os.path.expanduser("~")
ROOTS = {
    "cache": os.environ.get("REFS_CACHE",
                            HOME + "/Projects/linux-refs-images/cache"),
    "exp": os.environ.get("REFS_LAB_EXP", "/mnt/vm/linux-refs/exp"),
    "seeds": os.environ.get("REFS_RSET_1X", "/mnt/vm/linux-refs-w21/wfuzz-1x"),
}


def real(path):
    root, _, rest = path.partition(":")
    return os.path.join(ROOTS[root], rest)


def version_of(path):
    """1.1 or 1.2 of a raw volume, else None."""
    try:
        with open(path, "rb") as f:
            b = f.read(64)
    except OSError:
        return None
    if len(b) == 64 and b[3:7] == b"ReFS" and b[0x28] == 1:
        return "1.%d" % b[0x29]
    return None


def strict(tool, image):
    """(the expectation the image meets, what was found) of one image."""
    r = subprocess.run([tool, "--strict", "--json", image],
                       capture_output=True, text=True)
    try:
        j = json.loads(r.stdout)
        s = j["strict"]
        found = [f for f in s["findings"] if f["severity"] != "info"]
    except (ValueError, KeyError, TypeError):
        return "not run", r.stderr.strip()[:200]
    text = "; ".join("%s %s %s" % (f["check"], f["fact"], f["text"])
                     for f in found[:3])
    if s["errors"] or r.returncode:
        return "%d errors" % s["errors"], text
    if not s["warnings"]:
        return "clean", text
    return "warn:" + ",".join(sorted({f["check"] for f in found},
                                     key=lambda c: (c[0], int(c[1:])))), text


def patch(image, bdiff):
    """The changed blocks of @bdiff (roundtrip-set.sh) into @image."""
    with open(bdiff, "rb") as f, open(image, "r+b") as out:
        head = f.read(24)
        if len(head) != 24 or head[:6] != b"BDIFF1":
            raise ValueError("not a BDIFF1 file")
        for _ in range(struct.unpack_from("<Q", head, 16)[0]):
            rec = f.read(8 + 4096)
            if len(rec) != 8 + 4096:
                raise ValueError("cut short")
            out.seek(struct.unpack_from("<Q", rec)[0])
            out.write(rec[8:])


def folder(tool, tmp, paths):
    """The results of the images of one folder, in order."""
    out, copy = [], None
    try:
        for p in paths:
            f = real(p)
            try:
                if not os.path.isfile(f):
                    out.append((p, "missing", ""))
                    continue
                if f.endswith(".bdiff"):
                    if copy is None:
                        fd, copy = tempfile.mkstemp(dir=tmp)
                        os.close(fd)
                        subprocess.run(["cp", "--sparse=always",
                                        os.path.dirname(f) + "/step00.raw",
                                        copy], check=True)
                        os.chmod(copy, 0o600)
                    patch(copy, f)
                    f = copy
                got, text = strict(tool, f)
                out.append((p, got, text))
            except (OSError, ValueError, subprocess.SubprocessError) as e:
                out.append((p, "not run", str(e)))
    finally:
        if copy:
            os.unlink(copy)
    return out


def found():
    """version, path of every 1.x image below the roots."""
    out = []
    for v in ("1.1", "1.2"):
        d = os.path.join(ROOTS["cache"], "refs-" + v)
        if os.path.isdir(d):
            out += [(v, "cache:refs-%s/%s" % (v, f))
                    for f in sorted(os.listdir(d)) if f.endswith(".vhd")]
    for root in ("cache", "exp", "seeds"):
        for d, dirs, files in os.walk(ROOTS[root]):
            dirs.sort()
            rel = os.path.relpath(d, ROOTS[root])
            raws = [(version_of(os.path.join(d, f)), f)
                    for f in sorted(files) if f.endswith(".raw")]
            raws = [(v, f) for v, f in raws if v]
            out += [(v, "%s:%s/%s" % (root, rel, f)) for v, f in raws]
            base = [v for v, f in raws if f == "step00.raw"]
            if base:
                # the captures of a run come after its preparation
                diffs = sorted((f for f in files if f.endswith(".raw.bdiff")),
                               key=lambda f: (bool(re.match(r"s\d", f)),
                                              int(re.sub(r"\D", "", f) or 0),
                                              f))
                out += [(base[0], "%s:%s/%s" % (root, rel, f)) for f in diffs]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("build")
    ap.add_argument("--list", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "strict-1x.conf"))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--tmp", help="for the copies (up to 4 GiB, sparse)")
    ap.add_argument("--make", action="store_true")
    args = ap.parse_args()
    tool = os.path.join(args.build, "refs-info")
    if not os.access(tool, os.X_OK) or args.jobs < 1:
        ap.error("no %s, or --jobs below 1" % tool)
    have = found()
    if args.make:
        want = [(v, None, p) for v, p in have]
    else:
        with open(args.list, encoding="utf-8") as f:
            want = [tuple(line.split(None, 2)) for line in
                    (x.strip() for x in f) if line and line[0] != "#"]
        if not want or any(len(w) != 3 or w[2].partition(":")[0] not in ROOTS
                           for w in want):
            ap.error("%s: a line is VERSION EXPECTATION ROOT:PATH" % args.list)
    groups = {}
    for _, _, p in want:
        groups.setdefault(os.path.dirname(p), []).append(p)
    tmp = tempfile.mkdtemp(prefix="strict-1x.", dir=args.tmp)
    try:
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
            res = [r for part in ex.map(lambda g: folder(tool, tmp, g),
                                        groups.values()) for r in part]
    finally:
        shutil.rmtree(tmp, True)
    got = {p: (g, text) for p, g, text in res}
    if args.make:
        for v, _, p in want:
            print(v, got[p][0].replace(" ", "-"), p)
        return 0
    bad, count = 0, {}
    for v, expect, p in want:
        g, text = got[p]
        if g == expect:
            count[v] = count.get(v, 0) + 1
        else:
            bad += 1
            print("strict-1x: FAIL %s: %s, expected %s%s"
                  % (p, g, expect, ": " + text if text else ""))
    listed = {p for _, _, p in want}
    extra = [p for _, p in have if p not in listed]
    for p in extra:
        print("strict-1x: not in the list: %s" % p)
    print("strict-1x: %s as expected, %d failed or missing, %d not in the "
          "list" % (", ".join("%s: %d" % kv for kv in sorted(count.items()))
                    or "none", bad, len(extra)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
