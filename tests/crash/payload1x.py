#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""payload1x.py: the payload words of a ReFS 1.x volume after a power cut.

Usage: payload1x.py SEED IMAGE [--log LOG --cut N --ops OPS.json]
                               [--unmounted]

SEED is the volume before the writer ran, IMAGE a cut of its write log
(raw images that begin with the volume). The words are the offset and the
length of the payload in the two checkpoints (F-V1X-009, F-V1X-028), and
the rules are those of spec 057 CR-2, FR-027 and FR-056:

  - each valid checkpoint has 0/0 (unclean) or 0x128/0x20 (clean);
  - with a checkpoint newer than SEED's the newest one is unclean until the
    last operation ended (--ops, by the times of --log at --cut); then the
    unmount runs, and either form is right. Without --ops this holds up to
    the end of a log that does not end with an unmount;
  - without one it still has SEED's words;
  - after a clean unmount (--unmounted: the log ends with one; checked at
    the whole log only) both are valid and clean, with consecutive clocks.

A checkpoint is valid when its self checksum verifies (F-V1X-032, CRC-64 of
F-CSUM-010 and F-CSUM-013); a cut may leave one that is not. Nothing of the
writer or of the tools is used. Exit status: 0 right, or not ReFS 1.x (said
so); 1 wrong; 2 cannot be read. Python 3 standard library.
"""
import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import replay  # noqa: E402

BLOCK = 16384           # F-V1X-004
SUPERBLOCK = 30         # F-V1X-007
UNCLEAN = (0, 0)
CLEAN = (0x128, 0x20)


def _table():
    out = []
    for n in range(256):
        for _ in range(8):
            n = n >> 1 ^ (0x9A6C9329AC4BC9B5 if n & 1 else 0)
        out.append(n)
    return out


TABLE = _table()


def crc64(data):
    """F-CSUM-010"""
    c = 0xFFFFFFFFFFFFFFFF
    for b in data:
        c = TABLE[(c ^ b) & 0xFF] ^ c >> 8
    return c ^ 0xFFFFFFFFFFFFFFFF


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def self_ref(page):
    """(offset, length) of a checkpoint's self reference, or None"""
    off, length = u32(page, 0x38), u32(page, 0x3C)
    if length < 0x18 or off < 0x60 or off + length > BLOCK:
        return None
    return off, length


def self_sum(page, off, length):
    """The self checksum the page should have (F-CSUM-013)"""
    return crc64(page[:off] + bytes(length) + page[off + length:])


def checkpoint(page, block):
    """clock and payload words of a valid checkpoint, else None"""
    ref = self_ref(page)
    if u64(page, 0) != block or ref is None or \
            u64(page, ref[0] + 0x10) != self_sum(page, *ref):
        return None
    return {"block": block, "clock": u64(page, 0x40),
            "payload": (u32(page, 0x48), u32(page, 0x4C))}


def slots(path):
    """The two checkpoints (None: not valid), or None: not ReFS 1.x"""
    with open(path, "rb") as f:
        vbr = f.read(512)
        if vbr[3:11] != b"ReFS\0\0\0\0":
            raise ValueError("%s: no ReFS boot sector" % path)
        if vbr[0x28] != 1:
            return None

        def page(block):
            f.seek(block * BLOCK)
            b = f.read(BLOCK)
            if len(b) != BLOCK:
                raise ValueError("%s: short read at block 0x%x"
                                 % (path, block))
            return b

        supb = page(SUPERBLOCK)
        off, count = u32(supb, 0x50), u32(supb, 0x54)
        if count != 2 or off + 16 > BLOCK:
            raise ValueError("%s: odd checkpoint list in the superblock"
                             % path)
        out = []
        for i in range(2):
            block = u64(supb, off + 8 * i)
            out.append(checkpoint(page(block), block))
        return out


def newest(two):
    """The valid one with the larger clock, the first of equals"""
    found = [c for c in two if c]
    return max(found, key=lambda c: c["clock"]) if found else None


def words(c):
    return "0x%x/0x%x" % c["payload"] if c else "not valid"


def check(seed, image, ended=False, whole=False):
    """The list of what is wrong. @seed, @image: slots(); @ended: every
    operation returned before the cut; @whole: after the clean unmount."""
    was, now = newest(seed), newest(image)
    if was is None:
        raise ValueError("the seed has no valid checkpoint")
    if now is None:
        return ["no valid checkpoint"]
    bad = ["the checkpoint of clock %d has the payload words %s (FR-056)"
           % (c["clock"], words(c)) for c in image
           if c and c["payload"] not in (UNCLEAN, CLEAN)]
    if now["clock"] < was["clock"]:
        bad.append("the newest checkpoint has clock %d, the seed's %d"
                   % (now["clock"], was["clock"]))
    elif now["clock"] == was["clock"] and now["payload"] != was["payload"]:
        bad.append("no commit yet, and payload %s instead of the seed's %s"
                   % (words(now), words(was)))
    elif now["clock"] > was["clock"] and not ended and \
            now["payload"] != UNCLEAN:
        bad.append("after a commit, before the unmount: the newest "
                   "checkpoint (clock %d) has payload %s, not 0/0 (CR-2)"
                   % (now["clock"], words(now)))
    if whole:
        if [c and c["payload"] for c in image] != [CLEAN, CLEAN]:
            bad.append("after the clean unmount: payloads %s and %s, not "
                       "0x128/0x20 in both (CR-2)"
                       % (words(image[0]), words(image[1])))
        elif abs(image[0]["clock"] - image[1]["clock"]) != 1:
            bad.append("after the clean unmount: clocks %d and %d are not "
                       "consecutive (FR-027)"
                       % (image[0]["clock"], image[1]["clock"]))
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="payload words of a ReFS 1.x volume after a cut")
    ap.add_argument("seed")
    ap.add_argument("image")
    ap.add_argument("--log")
    ap.add_argument("--cut", type=int)
    ap.add_argument("--ops")
    ap.add_argument("--unmounted", action="store_true")
    a = ap.parse_args(argv)
    if (a.log is None) != (a.cut is None):
        ap.error("--log and --cut go together")
    try:
        seed, image = slots(a.seed), slots(a.image)
        if seed is None and image is None:
            print("payload: not ReFS 1.x")
            return 0
        if seed is None or image is None:
            print("payload: WRONG: one of the two is not ReFS 1.x")
            return 1
        whole, when = True, None
        if a.log is not None:
            log = replay.Log(a.log)
            whole = a.cut >= len(log.events)
            when = None if whole else log.events[a.cut].time_ns
        ended = whole or (a.unmounted and not a.ops)
        if a.ops and not whole:
            with open(a.ops, encoding="utf-8") as f:
                ends = [r["end_ns"] for r in json.load(f)
                        if r.get("end_ns") is not None]
            ended = not ends or max(ends) <= when
        bad = check(seed, image, ended, whole and a.unmounted)
    except (OSError, ValueError, KeyError, struct.error,
            replay.LogError) as e:
        print("payload: %s" % e, file=sys.stderr)
        return 2
    for b in bad:
        print("payload: WRONG: %s" % b)
    print("payload: %s; %s" % ("; ".join(
        "clock %s %s" % (c["clock"] if c else "-", words(c))
        for c in image), "wrong" if bad else "ok"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
