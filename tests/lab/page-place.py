#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# page-place.py: where the metadata pages new in a step lie, per container
# position (spec 046 W-7, F-WR-130 "Metadata space"). A page is a cluster
# that starts with an MSB+ header (F-BTREE-001) carrying the volume's
# signature (F-BTREE-004); it is new in a step when its cluster held no
# such header before, or one with another clock (F-BTREE-005). Test tooling
# only: compares where our writer puts pages with where Windows did.
#
# Usage: page-place.py CLUSTER_SIZE CONTAINER_CLUSTERS VOLSIG IMAGE...
#   IMAGE... the images of the steps in order, the first the start state
# Prints one line per step: the container positions that got new pages,
# in ascending order, with the count, and the order positions were first
# used in (by the lowest new cluster of each position).

import mmap
import struct
import sys


def pages(path, cs, sig):
    out = {}
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        n = len(m) // cs
        for lcn in range(n):
            off = lcn * cs
            if m[off:off + 4] != b"MSB+":
                continue
            if struct.unpack_from("<I", m, off + 0x0C)[0] != sig:
                continue
            clock, = struct.unpack_from("<Q", m, off + 0x10)
            tid, = struct.unpack_from("<Q", m, off + 0x48)
            out[lcn] = (clock, tid)
        m.close()
    return out


def main():
    if len(sys.argv) < 6:
        print("usage: page-place.py CLUSTER_SIZE CONTAINER_CLUSTERS VOLSIG IMAGE...")
        return 2
    cs = int(sys.argv[1], 0)
    cc = int(sys.argv[2], 0)
    sig = int(sys.argv[3], 0)
    imgs = sys.argv[4:]
    # 4 KiB clusters: 16 KiB pages (F-BTREE-010), a header every 4 clusters
    prev = pages(imgs[0], cs, sig)
    for i, img in enumerate(imgs[1:], 1):
        cur = pages(img, cs, sig)
        per = {}
        first = {}
        for lcn, v in cur.items():
            if prev.get(lcn) == v:
                continue
            pos = lcn // cc
            per[pos] = per.get(pos, 0) + 1
            first[pos] = min(first.get(pos, lcn), lcn)
        listing = " ".join(f"{p}:{per[p]}" for p in sorted(per))
        print(f"step {i}: {sum(per.values())} new pages; per position {listing}")
        prev = cur
    return 0


if __name__ == "__main__":
    sys.exit(main())
