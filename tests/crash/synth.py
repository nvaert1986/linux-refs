#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Make write logs by hand: for the tests of the crash harness (spec 029 F).

Usage:
  synth.py rewrite IMAGE LOG --off N --len L   write the bytes already there
  synth.py flip IMAGE LOG --off N              write one byte, bit-inverted

Each makes a log of one write followed by a flush (the same format as
userspace/refs_wlog.c) that crash-run.sh can replay on IMAGE: ``rewrite``
changes nothing, ``flip`` damages one byte.  The module's ``write_log`` is
what the unit tests use.  Python 3 standard library only.
"""

import argparse
import os
import struct
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import replay  # noqa: E402


def write_log(path, items, sector=512, image_size=0, t0=None, step_ns=1000):
    """Write a log.  items: ("write", off, data[, flags]), ("flush",) or
    ("mark", text).  Record times are t0, t0 + step_ns, ..."""
    t = int(time.time_ns()) if t0 is None else t0
    out = bytearray(replay.HDR.pack(replay.MAGIC, 1, sector, image_size, t))
    seq = 0
    for item in items:
        t += step_ns
        flags, off = 0, 0
        if item[0] == "write":
            kind, off, data = replay.T_WRITE, item[1], bytes(item[2])
            flags = item[3] if len(item) > 3 else 0
        elif item[0] == "flush":
            kind, data = replay.T_FLUSH, b""
        elif item[0] == "mark":
            kind, data = replay.T_MARK, item[1].encode()
        else:
            raise ValueError(item[0])
        head = struct.pack("<BBHIQQI", kind, flags, 0, len(data), off, t, seq)
        crc = zlib.crc32(data, zlib.crc32(head)) & 0xFFFFFFFF
        out += head + struct.pack("<I", crc) + data
        seq += 1
    with open(path, "wb") as f:
        f.write(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("rewrite", "flip"):
        p = sub.add_parser(name)
        p.add_argument("image")
        p.add_argument("log")
        p.add_argument("--off", type=int, required=True)
        p.add_argument("--len", type=int, default=1)
    args = ap.parse_args(argv)
    length = args.len if args.cmd == "rewrite" else 1
    with open(args.image, "rb") as f:
        f.seek(args.off)
        data = f.read(length)
    if len(data) != length:
        print("synth.py: range is past the end of the image", file=sys.stderr)
        return 2
    if args.cmd == "flip":
        data = bytes([data[0] ^ 0xFF])
    write_log(args.log, [("write", args.off, data), ("flush",)],
              image_size=os.path.getsize(args.image))
    return 0


if __name__ == "__main__":
    sys.exit(main())
