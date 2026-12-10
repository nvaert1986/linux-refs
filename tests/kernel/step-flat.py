#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Flatten a 029 step file for the test VM's C executor (spec 038).

Usage: step-flat.py STEPFILE > OPS

One line per operation, fields separated by tabs, in the step's order
(the line number is the operation's index):

    mkdir P | create P SIZE SEED | write P OFF LEN SEED | append P LEN SEED
    trunc P SIZE | rename P DST | link P DST | sparse P SIZE SEED ZEROS
    setattr P READONLY | settime P ATIME MTIME | delete P | rmdir P
    fsync P | sync | xset P STREAM SIZE SEED | xdel P STREAM | unsupported

ZEROS is "off,len;off,len" or "-"; ATIME and MTIME are nanoseconds since
the epoch or "-" (keep). Operations on named streams are user.<STREAM>
xattr calls as run-step.py --streams xattr makes them (xset: the whole
content, up to 64 KiB, key PATH:STREAM; xdel: removexattr); the others
are "unsupported".
The content of create, write, append and sparse is the lab content
stream of (SEED, the path without its leading "/") as step.py defines it.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "lab", "w20"))
import step as steplib  # noqa: E402


def flat(op):
    name = op["op"]
    p = op.get("path")
    if "stream" in op or name == "stream":
        # as run-step.py --streams xattr (refs-fuse): user.<stream> up to
        # 64 KiB, the delete of a stream; the rest unsupported
        if name == "delete" and "stream" in op:
            return ["xdel", p, op["stream"]]
        if name == "stream" and op["size"] <= 65536:
            return ["xset", p, op["stream"], op["size"], op["seed"]]
        return ["unsupported"]
    if name in ("mkdir", "delete", "rmdir", "fsync"):
        return [name, p]
    if name in ("create", "overwrite"):
        return [name, p, op["size"], op["seed"]]
    if name == "write":
        return [name, p, op["off"], op["len"], op["seed"]]
    if name == "append":
        return [name, p, op["len"], op["seed"]]
    if name == "trunc":
        return [name, p, op["size"]]
    if name in ("rename", "link"):
        return [name, p, op["dst"]]
    if name == "sparse":
        z = ";".join("%d,%d" % (o, n) for o, n in op["zero"]) or "-"
        return [name, p, op["size"], op["seed"], z]
    if name == "setattr":
        return [name, p, int(op["readonly"])]
    if name == "settime":
        t = [steplib.parse_time(op[k]) if k in op else "-"
             for k in ("atime", "mtime")]
        return [name, p] + t
    if name == "sync":
        return [name]
    raise SystemExit("step-flat: unknown operation %s" % name)


def main():
    st = steplib.read_step(sys.argv[1])
    for op in st["ops"]:
        for f in flat(op):
            if "\t" in str(f) or "\n" in str(f):
                raise SystemExit("step-flat: a tab or newline in %r" % f)
        print("\t".join(str(f) for f in flat(op)))


if __name__ == "__main__":
    main()
