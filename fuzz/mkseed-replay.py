#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# mkseed-replay.py: seeds of fuzz_replay (spec 041 T040): invented redo
# batches in the form of F-LOG-004 and F-LOG-005 (the layout of
# fs/refs/tests/refs_mlog_build.c), framed as the harness reads them.
# Usage: mkseed-replay.py OUTDIR
import os
import struct
import sys

OBJ, DIR = 0xE030, 0x130


def up8(n):
    return (n + 7) & ~7


def record(op, flags, path=(), vals=()):
    fixed = 0x38
    n_p, n_v = len(path), len(vals)
    head = fixed + 8 * n_p + 8 * n_v
    body = b""
    ptab = b""
    vtab = b""
    at = head
    for holder, schema, key in path:
        e = struct.pack("<III", holder, schema, 0) + key
        ptab += struct.pack("<II", at, len(e))
        body += e + b"\0" * (up8(len(e)) - len(e))
        at += up8(len(e))
    for v in vals:
        vtab += struct.pack("<II", at, len(v))
        body += v + b"\0" * (up8(len(v)) - len(v))
        at += up8(len(v))
    rec = struct.pack("<IIIIII", at, op, n_p, fixed, n_v, fixed + 8 * n_p)
    rec += struct.pack("<QQ", 1, 1) + b"\0" * 4 + struct.pack("<I", flags)
    rec += b"\0" * (fixed - len(rec))
    return rec + ptab + vtab + body


def batch(*recs):
    b = b"".join(recs)
    return struct.pack("<II", len(b), 8) + b


def okey(i):
    return struct.pack("<QQ", 0, i)


def name_key(s):
    return struct.pack("<HH", 0x30, 1) + s.encode("utf-16-le")


def framed(flags, entries):
    out = bytes([flags, 0, 0])
    for e in entries:
        out += struct.pack("<H", len(e)) + e
    return out


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    d = (OBJ, DIR, okey(0x600))
    k1, k2 = name_key("one.txt"), name_key("two.txt")
    tx = batch(record(0x00, 1, [d]),
               record(0x01, 0, [d], [k1, b"\x11" * 16]),
               record(0x01, 0, [d], [k2, b"\x22" * 16, struct.pack("<I", 8)]),
               record(0x03, 2, [d], [k2, b"\x33" * 16, struct.pack("<I", 8)]))
    tx2 = batch(record(0x02, 3, [d], [k1]))
    seeds = {
        "rows-314": framed(1, [tx, tx2]),
        "rows-34": framed(0, [tx, tx2]),
        "gap-04": framed(1, [batch(record(0x04, 3, [d], [b"\0" * 8]))]),
        "flags": framed(1, [batch(record(0x01, 0x2003, [d], [k1, b"x"]))]),
        "nopath": framed(0, [batch(record(0x01, 3, [], [k1, b"x"]))]),
        "ctl": framed(5, [tx]),
        "raw": framed(3, [b"MLog" + b"\0" * 4092]),
    }
    for name, data in seeds.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
