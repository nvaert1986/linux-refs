#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Spec 046 W-4b/W-4c: compare the namespace rows after the writer's
rmdir, move back or replace with Windows' own result of the same step
(F-WR-131 W-4b, W-4c).

Usage: s046-w4-rows.py OURS.tdump WIN.tdump

Both files are rb-tdump outputs. Compared: the keys of the object table
(root 0) and the parent-child table (root 4), the keys of every user
folder's table (objects 0x700 and up), the values of their 0x20 rows
(named and forwarding rows) and, of every record row (0x30 sub-type 1),
the standard information's +0x58 to +0x6F (number, original number and
folder; record +0x80 to +0x97). Times, LSNs, allocator and checkpoint
rows are not compared. Exit 0 when they agree, 1 otherwise, 2 on a
usage error.
"""
import sys


def load(path):
    t = {}
    with open(path) as f:
        for line in f:
            p = line.split()
            if len(p) < 4 or p[1] != "row":
                continue
            k = p[3][2:] if p[3].startswith("k=") else ""
            v = p[4][2:] if len(p) > 4 and p[4].startswith("v=") else ""
            t.setdefault(p[0], {})[k] = v
    return t


def user(name):
    return name.startswith("obj") and int(name[3:], 16) >= 0x700


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    o, w = load(argv[1]), load(argv[2])
    bad = 0
    names = sorted(set(n for n in list(o) + list(w)
                       if n in ("root0", "root4") or user(n)))
    for n in names:
        ok, wk = set(o.get(n, {})), set(w.get(n, {}))
        for k in sorted(ok - wk):
            print("%s: row %s only in ours" % (n, k))
            bad += 1
        for k in sorted(wk - ok):
            print("%s: row %s only in Windows'" % (n, k))
            bad += 1
        if not user(n):
            continue
        for k in sorted(ok & wk):
            ov, wv = o[n][k], w[n][k]
            if k.startswith("2000"):
                # a named row: u64 0, u16 12, u16 the name's bytes, the
                # name; the padding after it may hold Windows' leftovers
                if ov[:16] == "0" * 16 and len(ov) >= 24:
                    end = 2 * (12 + int(ov[22:24] + ov[20:22], 16))
                    ov, wv = ov[:end], wv[:end]
                if ov != wv:
                    print("%s: 0x20 row %s: ours %s, Windows %s"
                          % (n, k, ov, wv))
                    bad += 1
            elif k.startswith("30000100"):
                a, b = ov[2 * 0x80:2 * 0x98], wv[2 * 0x80:2 * 0x98]
                if a != b:
                    print("%s: record %s +0x80: ours %s, Windows %s"
                          % (n, k[:40], a, b))
                    bad += 1
    print("%d difference(s)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
