#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""A step file that fills a volume to ENOSPC (spec 038 T027, Story 4).

Usage: fullvol-step.py --seed N --version {3.4,3.7,3.14} --bytes VOLSIZE
                       [--mix OPS] > step.txt

The operations, in this order (029 step format v1, tests/lab/w20/step.py):

1. /mix: a generated mixed step of OPS operations (step.py gen --prefix
   mix: files, folders, writes, truncates, sparse files, renames,
   deletes, streams, read-only attributes, times; hard links on 3.7 and
   3.14 only, as the generator's rules say).
2. /frag: eight files grown by turns in 64 KiB appends, each append
   fsynced, so their clusters interleave (fragmented files).
3. /sparse: files with holes: a 4 KiB file truncated up to 64 MiB, a write
   at 48 MiB into an empty file, and step.py's sparse form (zeros written).
4. /fill: files of 16 MiB, then 1 MiB, 64 KiB and 4 KiB until the volume
   refuses them (more are asked for than fit: VOLSIZE x 1.15 in 16 MiB
   files). The kernel step runner deletes a file whose create failed with
   ENOSPC, so a refused create leaves nothing (the model has nothing).
5. On the full volume: three deletes, a rename, a hard link (3.7, 3.14),
   a folder and a truncate down; then 4 MiB, 64 KiB and 4 KiB files until
   ENOSPC again. The volume ends full.

All content is the lab content stream (invented data).
"""
import argparse
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "w20"))
import step as steplib  # noqa: E402

MIB = 1 << 20


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--version", choices=("3.4", "3.7", "3.14"), required=True)
    ap.add_argument("--bytes", type=int, required=True)
    ap.add_argument("--mix", type=int, default=300)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    links = a.version != "3.4"
    step = steplib.gen_step(a.seed, a.mix, a.version, prefix="mix")
    lines = [l for l in steplib.format_step(step).splitlines() if l.strip()]
    out = [lines[0]] + lines[1:]

    def seed():
        return rng.randrange(1, 1 << 20)

    out.append("mkdir /frag")
    for i in range(1, 9):
        out.append("create /frag/f%d size=0 pattern=lab seed=%d" % (i, seed()))
    for _ in range(64):
        for i in range(1, 9):
            out.append("append /frag/f%d len=65536 seed=%d" % (i, seed()))
            out.append("fsync /frag/f%d" % i)
    out.append("mkdir /sparse")
    out.append("create /sparse/t1 size=4096 pattern=lab seed=%d" % seed())
    out.append("trunc /sparse/t1 size=%d" % (64 * MIB))
    out.append("create /sparse/t2 size=0 pattern=lab seed=%d" % seed())
    out.append("write /sparse/t2 off=%d len=65536 seed=%d" % (48 * MIB, seed()))
    out.append("sparse /sparse/t3 size=%d zero=%d,%d seed=%d"
               % (8 * MIB, MIB, 4 * MIB, seed()))
    out.append("fsync /sparse/t2")
    out.append("mkdir /fill")
    n16 = (a.bytes * 115 // 100) // (16 * MIB) + 1
    plan = (("b", 16 * MIB, n16), ("m", MIB, 48), ("k", 65536, 64),
            ("s", 4096, 96))
    for tag, size, count in plan:
        for i in range(count):
            out.append("create /fill/%s%04d size=%d pattern=lab seed=%d"
                       % (tag, i, size, seed()))
    out.append("sync")
    out.append("delete /fill/b0001")
    out.append("delete /fill/b0002")
    out.append("delete /fill/m0003")
    out.append("rename /fill/b0004 /fill/r0004")
    if links:
        out.append("link /fill/b0005 /fill/l0005")
    out.append("mkdir /fill/after")
    out.append("trunc /fill/b0006 size=%d" % (3 * MIB))
    for tag, size, count in (("z", 4 * MIB, 24), ("y", 65536, 64),
                             ("x", 4096, 96)):
        for i in range(count):
            out.append("create /fill/after/%s%04d size=%d pattern=lab seed=%d"
                       % (tag, i, size, seed()))
    out.append("sync")
    sys.stdout.write("\n".join(out) + "\n")
    # the step must parse
    steplib.parse_text("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
