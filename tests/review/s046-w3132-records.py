#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Spec 046: compare a 3.1/3.2 record the writer made with Windows' own.

Usage: s046-w3132-records.py RB_TDUMP OURS_IMAGE OURS_PATH WIN_IMAGE WIN_PATH

Both records are read with rb-tdump --record. The 400-byte record is
compared byte for byte outside the standard information (+0x28 to +0xA7)
and the page reference's LCNs and digest (+0xE0 to +0xFF, +0x108 to
+0x10F), F-WR-087 "Byte map of the file record and its leaf page"; the
leaf page from its index header on (+0x58), outside the extent rows'
LCN field. Prints every other differing offset; exit 0 when there is
none, 1 otherwise, 2 for a usage or read error.
"""
import subprocess
import sys

REC_FREE = [(0x28, 0xA8), (0xE0, 0x100), (0x108, 0x110)]
# extent row flags (F-V31-012: 0x50; integrity 0xD0, 0x150; unwritten 0x40)
EXT_FLAGS = (0x40, 0x50, 0xD0, 0x150)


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


def free(off, ranges):
    return any(a <= off < b for a, b in ranges)


def main(argv):
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    tool = argv[1]
    try:
        orec, opages = dump(tool, argv[2], argv[3])
        wrec, wpages = dump(tool, argv[4], argv[5])
    except (subprocess.CalledProcessError, OSError) as e:
        print("s046-w3132-records: %s" % e, file=sys.stderr)
        return 2
    bad = 0
    if len(orec) != len(wrec):
        print("record length %d, Windows %d" % (len(orec), len(wrec)))
        return 1
    for i in range(len(orec)):
        if not free(i, REC_FREE) and orec[i] != wrec[i]:
            print("record +0x%03x: ours %02x, Windows %02x"
                  % (i, orec[i], wrec[i]))
            bad += 1
    if len(opages) != len(wpages):
        print("pages below the record: %d, Windows %d"
              % (len(opages), len(wpages)))
        return 1
    for n, (op, wp) in enumerate(zip(opages, wpages)):
        for off, name in ((0x04, "+0x04"), (0x50, "+0x50")):
            if op[off:off + 4] != wp[off:off + 4]:
                print("page %d %s: ours %s, Windows %s"
                      % (n, name, op[off:off + 4].hex(),
                         wp[off:off + 4].hex()))
                bad += 1
        lcn = set()
        for p in range(0x58, len(op) - 24, 8):
            if (int.from_bytes(op[p + 8:p + 10], "little") in EXT_FLAGS and
                    int.from_bytes(op[p + 10:p + 12], "little") == 0x18):
                lcn.update(range(p, p + 8))
        diff = [i for i in range(0x58, len(op))
                if op[i] != wp[i] and i not in lcn]
        # runs of differing bytes, shown as ranges (LCNs of extents and
        # the extent row's own fields are expected to differ)
        runs = []
        for i in diff:
            if runs and i <= runs[-1][1] + 1:
                runs[-1][1] = i
            else:
                runs.append([i, i])
        for a, b in runs:
            print("page %d +0x%04x..+0x%04x: ours %s, Windows %s"
                  % (n, a, b, op[a:b + 1].hex(), wp[a:b + 1].hex()))
        bad += len(runs)
    print("%d difference(s)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
