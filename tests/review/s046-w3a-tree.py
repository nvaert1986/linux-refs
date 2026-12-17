#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Spec 046 W-3a: the form of a 3.1/3.2 record tree past one index page
(F-WR-132 (b)), from rb-tdump --rtree output.

Usage: s046-w3a-tree.py RTREE [RTREE2]

Checks the stated form on each tree: the root holds two rows only at
level 1, else one row (empty key, flag 0x2), root node flags 0x3; index
pages flags 0x1, leaves 0x0; in every index page each row but the last
carries the last key of its child's subtree (flag 0); the last row has
flag 0x2 and the key of the row above it (empty under the last row of
each level). Prints the shape (level, then rows per node of that level).
With two trees, both must have the same form; the shapes are printed
side by side (the counts per page follow page area, which differs with
Windows' dead copies: not compared). Exit 0 when the form holds, 1
otherwise, 2 on a usage error.
"""
import sys


def load(path):
    nodes = []
    stack = []
    with open(path) as f:
        for line in f:
            p = line.split()
            if not p:
                continue
            if p[0] == "node":
                d = int(p[1])
                n = {"depth": d, "level": int(p[3]), "flags": int(p[5], 16),
                     "nrows": int(p[7]), "rows": [], "kids": [], "kn": None}
                del stack[d:]
                if stack:
                    stack[-1]["kids"].append(n)
                stack.append(n)
                nodes.append(n)
            elif p[0] == "irow":
                k = p[5][2:] if p[5].startswith("k=") else ""
                stack[int(p[1])]["rows"].append((int(p[4], 16), k))
            elif p[0] == "leaf":
                stack[int(p[1])]["kn"] = p[3][3:] if p[3].startswith("kn=") else ""
    return nodes


def last_key(n):
    while n["level"]:
        n = n["kids"][-1]
    return n["kn"]


def check(nodes, name):
    bad = []
    root = nodes[0]
    if root["flags"] != 0x3 and root["level"]:
        bad.append("root flags 0x%x" % root["flags"])
    if root["level"] > 1 and root["nrows"] != 1:
        bad.append("root of %d rows at level %d" % (root["nrows"],
                                                    root["level"]))
    if root["level"] == 1 and root["nrows"] > 2:
        bad.append("root of %d rows at level 1" % root["nrows"])

    def walk(n, above):
        if n is not root:
            want = 0x1 if n["level"] else 0x0
            if n["flags"] != want:
                bad.append("level %d node flags 0x%x" % (n["level"],
                                                         n["flags"]))
        if not n["level"]:
            return
        if len(n["kids"]) != n["nrows"] or not n["rows"]:
            bad.append("level %d node rows" % n["level"])
            return
        for i, (fl, k) in enumerate(n["rows"]):
            kid = n["kids"][i]
            if kid["level"] + 1 != n["level"]:
                bad.append("level %d child level" % n["level"])
            if i + 1 < len(n["rows"]):
                if fl != 0:
                    bad.append("level %d row %d flags 0x%x" %
                               (n["level"], i, fl))
                # an index row above leaves holds the leaves' separator
                # (F-WR-131, names cut); above index pages the child's
                # last key (F-WR-132 (b))
                if n["level"] > 1 and k != last_key(kid):
                    bad.append("level %d row %d key is not its child's "
                               "last key" % (n["level"], i))
                walk(kid, k)
            else:
                if fl != 0x2:
                    bad.append("level %d last row flags 0x%x" %
                               (n["level"], fl))
                if k != above:
                    bad.append("level %d last row key %s, above %s" %
                               (n["level"], k or "empty", above or "empty"))
                walk(kid, k)

    walk(root, "")
    for b in bad[:20]:
        print("%s: %s" % (name, b))
    return not bad


def shape(nodes):
    lv = {}
    for n in nodes:
        lv.setdefault(n["level"], []).append(n["nrows"])
    out = []
    for level in sorted(lv, reverse=True):
        r = lv[level]
        if level:
            out.append("level %d: %d node(s), rows %s" %
                       (level, len(r), " ".join(map(str, r))))
        else:
            out.append("level 0: %d leaves, rows %d to %d" %
                       (len(r), min(r), max(r)))
    return out


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    trees = [load(a) for a in argv[1:]]
    ok = all(check(t, a) for t, a in zip(trees, argv[1:]))
    if len(trees) == 2 and trees[0][0]["level"] != trees[1][0]["level"]:
        print("root levels differ: %d and %d" % (trees[0][0]["level"],
                                                 trees[1][0]["level"]))
        ok = False
    for t, a in zip(trees, argv[1:]):
        print("%s:" % a)
        for s in shape(t):
            print("  " + s)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
