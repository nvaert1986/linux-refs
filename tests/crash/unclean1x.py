#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""unclean1x.py: make a cleanly unmounted ReFS 1.x volume look as after a cut
(spec 057 T097), for the tests of both drivers.

Usage: unclean1x.py mark|torn|page IMAGE
  mark   the newest checkpoint loses its clean mark, as after a commit
  torn   the next checkpoint was cut while it was written: its slot has the
         new clock and the old checksum
  page   as torn, and the root page of the last global table is damaged: the
         last checkpoint is not whole

IMAGE is a volume, or a disk with one ReFS volume; it is changed. Offsets:
F-V1X-009, F-V1X-010, F-V1X-028. Exit status: 0 done, 2 usage or no such volume.
"""
import mmap
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import payload1x  # noqa: E402
from payload1x import BLOCK, u32, u64  # noqa: E402

LAST_ROOT = 0x110


def change(path, how):
    with open(path, "r+b") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            vol = m.find(b"ReFS\0\0\0\0") - 3
        if vol < 0 or vol % 512:
            raise ValueError("%s: no ReFS volume" % path)

        def page(block):
            f.seek(vol + block * BLOCK)
            return bytearray(f.read(BLOCK))

        def put(block, off, data):
            f.seek(vol + block * BLOCK + off)
            f.write(data)

        sup = page(payload1x.SUPERBLOCK)
        at = u32(sup, 0x50)
        slots = [u64(sup, at), u64(sup, at + 8)]
        two = [payload1x.checkpoint(page(b), b) for b in slots]
        new = payload1x.newest(two)
        if new is None:
            raise ValueError("%s: no valid 1.x checkpoint" % path)
        ck = page(new["block"])
        if how == "mark":
            struct.pack_into("<II", ck, 0x48, *payload1x.UNCLEAN)
            ref = payload1x.self_ref(ck)
            struct.pack_into("<Q", ck, ref[0] + 0x10,
                             payload1x.self_sum(bytes(ck), *ref))
            put(new["block"], 0, ck)
            return
        other = slots[1] if two[0] is new else slots[0]
        put(other, 0x40, struct.pack("<Q", new["clock"] + 1))
        if how == "page":
            put(u64(ck, LAST_ROOT), 0x200, b"\xa5" * 16)


def main(argv):
    if len(argv) != 2 or argv[0] not in ("mark", "torn", "page"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        change(argv[1], argv[0])
    except (OSError, ValueError, struct.error) as e:
        print("unclean1x: %s" % e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
