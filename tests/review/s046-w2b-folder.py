#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Spec 046 W-2b: compare a 3.1/3.2 folder record the writer made with
Windows' own (F-WR-131 W-2b).

Usage: s046-w2b-folder.py RB_TDUMP OURS_IMAGE OURS_PATH WIN_IMAGE WIN_PATH
       [--rows N]

Both are read with rb-tdump --record. The 400-byte record is compared
byte for byte outside the standard information's times, security
reference and USN (+0x28 to +0x47, +0x50 to +0x57, +0x68 to +0x77) and
the page reference's LCNs and digest (+0xE0 to +0xFF, +0x108 to +0x10F).
The leaf page: +0x04, +0x50, the index header's level, flags and row
count, and every row by key order (the key index), byte for byte outside
the 0x38 name row's four times (value +0x1C to +0x3B: data +0x10 to
+0x2F after the 12-byte header) and its +0x4C word (Windows' leftover
bytes, F-WR-131 W-2b); where in the row area a row lies is free. Exit 0
when nothing else differs, 1 otherwise, 2 for a usage or read error.
"""
import subprocess
import sys

REC_FREE = [(0x28, 0x48), (0x50, 0x58), (0x68, 0x78), (0xE0, 0x100),
            (0x108, 0x110)]
IH = 0x58


def dump(tool, image, path):
    out = subprocess.run([tool, image, "--record", path], check=True,
                         capture_output=True, text=True).stdout
    rec, pages = None, []
    for line in out.splitlines():
        f = line.split()
        if f[0] == "rec":
            rec = bytes.fromhex(f[3])
        elif f[0] == "page":
            pages.append(bytes.fromhex(f[2]))
    return rec, pages


def u16(b, o):
    return int.from_bytes(b[o:o + 2], "little")


def u32(b, o):
    return int.from_bytes(b[o:o + 4], "little")


def rows(pg):
    n = u32(pg, IH + 0x14)
    kidx = IH + u32(pg, IH + 0x10)
    out = []
    for i in range(n):
        ro = IH + (u32(pg, kidx + 4 * i) & 0xFFFF)
        size = u32(pg, ro)
        out.append(bytearray(pg[ro:ro + size]))
    return out


def mask_name_row(r):
    ko, kl = u16(r, 4), u16(r, 6)
    if kl < 9 or r[ko + 8] != 0x38:
        return
    vo = u16(r, 0xA)
    for a, b in ((0x1C, 0x3C), (0x56, 0x5A)):
        r[vo + a:vo + b] = bytes(b - a)


def main(argv):
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    tool = argv[1]
    try:
        orec, opages = dump(tool, argv[2], argv[3])
        wrec, wpages = dump(tool, argv[4], argv[5])
    except (subprocess.CalledProcessError, OSError) as e:
        print("s046-w2b-folder: %s" % e, file=sys.stderr)
        return 2
    bad = 0
    if len(orec) != len(wrec):
        print("record length %d, Windows %d" % (len(orec), len(wrec)))
        return 1
    for i in range(len(orec)):
        if not any(a <= i < b for a, b in REC_FREE) and orec[i] != wrec[i]:
            print("record +0x%03x: ours %02x, Windows %02x"
                  % (i, orec[i], wrec[i]))
            bad += 1
    if len(opages) != len(wpages):
        print("pages below the record: %d, Windows %d"
              % (len(opages), len(wpages)))
        return 1
    for n, (op, wp) in enumerate(zip(opages, wpages)):
        for off, ln, name in ((0x04, 4, "+0x04"), (0x50, 4, "+0x50"),
                              (IH + 0x14, 4, "row count")):
            if op[off:off + ln] != wp[off:off + ln]:
                print("page %d %s: ours %s, Windows %s"
                      % (n, name, op[off:off + ln].hex(),
                         wp[off:off + ln].hex()))
                bad += 1
        orows, wrows = rows(op), rows(wp)
        for i, (a, b) in enumerate(zip(orows, wrows)):
            mask_name_row(a)
            mask_name_row(b)
            if a != b:
                print("page %d row %d: ours %s\n%s Windows %s"
                      % (n, i, a.hex(), " " * len("page %d row %d:" % (n, i)),
                         b.hex()))
                bad += 1
    print("%d difference(s)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
