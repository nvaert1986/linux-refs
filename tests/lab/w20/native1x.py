#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""native1x.py: is a ReFS 1.x volume still native after a Windows step?

Usage: native1x.py SEED AFTER

Compares AFTER with SEED (spec 057 RT-3, FR-002): the boot sector and its
backup are byte for byte the same (Server 2012 R2 puts the backup into the last
sector of the volume, Server 2012 into the last one of the partition,
F-V1X-040; both are looked at), and both checkpoints
carry the format and version numbers they had, which are the volume's. A
driver of a newer Windows would raise one of them. Each argument is a raw
partition image, a raw GPT disk or a fixed VHD.

Prints one line per finding and one with the checkpoint clocks. Exit status:
0 native, 1 something changed, 2 an image cannot be read.
"""
import importlib.util
import os
import struct
import sys

_spec = importlib.util.spec_from_file_location(
    "wrapdisk", os.path.join(os.path.dirname(os.path.abspath(__file__)), "wrapdisk.py"))
wrapdisk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wrapdisk)

SECTOR = 512
BLOCK = 16384           # F-V1X-004
SUPERBLOCK = 30         # F-V1X-007


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def partition(f):
    """Byte offset and length of the partition with the ReFS volume: a raw
    image as a whole, else from the GPT."""
    f.seek(0)
    if f.read(SECTOR)[3:7] == b"ReFS":
        return 0, f.seek(0, os.SEEK_END)
    hdr, parts = wrapdisk.parse_gpt(f)
    basic = [p for p in parts if p["type"] == wrapdisk.BASIC_DATA]
    if not basic:
        raise ValueError("no Basic Data partition in the GPT")
    p = basic[0]
    return p["first"] * hdr["sector"], (p["last"] + 1 - p["first"]) * hdr["sector"]


def volume_offset(f):
    return partition(f)[0]


def read(path):
    """The parts of a 1.x volume that must stay as they are."""
    with open(path, "rb") as f:
        base, length = partition(f)

        def at(off, n):
            f.seek(base + off)
            b = f.read(n)
            if len(b) != n:
                raise ValueError("short read at %d" % off)
            return b

        vbr = at(0, SECTOR)
        if vbr[3:7] != b"ReFS":
            raise ValueError("no ReFS boot sector")
        if vbr[0x28] != 1:
            raise ValueError("ReFS %d.%d is not 1.x" % (vbr[0x28], vbr[0x29]))
        supb = at(SUPERBLOCK * BLOCK, BLOCK)
        off, count = u32(supb, 0x50), u32(supb, 0x54)
        if count != 2 or off + 16 > BLOCK:
            raise ValueError("odd checkpoint list in the superblock")
        ckpts = []
        for i in range(2):
            block = u64(supb, off + 8 * i)
            c = at(block * BLOCK, BLOCK)
            if u64(c, 0) != block:
                raise ValueError("checkpoint %d is not at block 0x%x" % (i, block))
            ckpts.append({"format": u32(c, 0x30), "version": (u16(c, 0x34), u16(c, 0x36)),
                          "clock": u64(c, 0x40), "payload": (u32(c, 0x48), u32(c, 0x4C))})
        sector = u32(vbr, 0x20)
        ends = (u64(vbr, 0x18) - 1) * sector, length - sector
        return {"vbr": vbr, "version": (vbr[0x28], vbr[0x29]), "ckpts": ckpts,
                "backup": [at(off, SECTOR) for off in ends]}


def compare(seed, after):
    """The list of what is no longer native (empty: all as it was)."""
    bad = []
    if after["vbr"] != seed["vbr"]:
        bad.append("the boot sector changed (version %d.%d, was %d.%d)" %
                   (after["version"] + seed["version"]))
    if after["backup"] != seed["backup"]:
        bad.append("the backup boot sector changed")
    for i, (s, a) in enumerate(zip(seed["ckpts"], after["ckpts"])):
        if a["format"] != s["format"]:
            bad.append("checkpoint %d: format 0x%x, was 0x%x" % (i, a["format"], s["format"]))
        if a["version"] != seed["version"]:
            bad.append("checkpoint %d: version %d.%d on a volume of %d.%d" %
                       ((i,) + a["version"] + seed["version"]))
    return bad


def main(argv):
    if len(argv) != 3:
        print("usage: native1x.py SEED AFTER", file=sys.stderr)
        return 2
    try:
        seed, after = read(argv[1]), read(argv[2])
    except (OSError, ValueError, struct.error) as e:
        print("native1x: %s" % e, file=sys.stderr)
        return 2
    bad = compare(seed, after)
    for b in bad:
        print("native1x: " + b)
    print("native1x: %d.%d, %d findings, clocks %s (were %s), clean payload %s" %
          (after["version"] + (len(bad), [c["clock"] for c in after["ckpts"]],
                               [c["clock"] for c in seed["ckpts"]],
                               [c["payload"] == (0x128, 0x20) for c in after["ckpts"]])))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
