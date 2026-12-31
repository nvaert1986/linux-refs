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

Format v2 (spec 044) adds: move P DST FLAGS (1 RENAME_NOREPLACE, 2
RENAME_EXCHANGE) | falloc P SIZE MODE (0, or 3 punch hole with keep size)
| attrib P BITS (system.dos_attrib) | hold H P | close H | commit |
symlink P | mknod P | write_h H P OFF LEN SEED | append_h H P LEN SEED |
trunc_h H P SIZE | falloc_h H P SIZE (through held handle H; P is the name
the content key comes from); extend is trunc | easet P NAME SIZE SEED 0 |
rpset P SIZE SEED (refused on 1.x, spec 057 FR-044).  The expected errno of a
v2 line is not flattened: the caller compares.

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


def flat(op, core=False):
    """The fields of one line; @core: for refs-wstep, which also writes a
    named stream over 64 KiB (1.2 takes 128 KiB, spec 057 FR-042)."""
    name = op["op"]
    p = op.get("path")
    if "stream" in op or name == "stream":
        # as run-step.py --streams xattr (refs-fuse): user.<stream> up to
        # 64 KiB, the delete of a stream; the rest unsupported
        if name == "delete" and "stream" in op:
            return ["xdel", p, op["stream"]]
        if name == "stream" and (core or op["size"] <= 65536):
            return ["xset", p, op["stream"], op["size"], op["seed"]]
        return ["unsupported"]
    if "via" in op:
        h = op["via"]
        if name == "write":
            return ["write_h", h, p, op["off"], op["len"], op["seed"]]
        if name == "append":
            return ["append_h", h, p, op["len"], op["seed"]]
        if name in ("trunc", "extend"):
            return ["trunc_h", h, p, op["size"]]
        if name == "falloc":
            return ["falloc_h", h, p, op["size"]]
        raise SystemExit("step-flat: %s cannot act through a handle" % name)
    if name == "extend":
        return ["trunc", p, op["size"]]
    if name == "move":
        return [name, p, op["dst"],
                op.get("noreplace", 0) | 2 * op.get("exchange", 0)]
    if name == "falloc":
        return [name, p, op["size"], 3 if op.get("punch") else 0]
    if name == "attrib":
        return [name, p, op["bits"]]
    if name == "easet":
        return [name, p, op["name"], op["size"], op["seed"], 0]
    if name == "rpset":
        return [name, p, op["size"], op["seed"]]
    if name == "hold":
        return [name, op["h"], p]
    if name == "close":
        return [name, op["h"]]
    if name in ("commit",):
        return [name]
    if name in ("symlink", "mknod"):
        return [name, p]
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
