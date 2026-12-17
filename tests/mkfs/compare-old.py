#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""compare-old.py: spec 047 T029, the structural compare of a mkfs.refs 3.1
to 3.3 volume with a Windows format capture of the same version, size and
cluster size. Both images are read only through rb-tdump (the reader); the
capture is an expected value, never a source of a value of mkfs.

Every difference gets a class:
  fact    must be equal (the facts state the value at this size)
  free    the free list of spec 047 FR-021: random values, times, page
          places and what follows from them (page references, bitmaps, free
          counts, +0x16 hints, page counts), container IDs, the log position
          (Windows writes entries, mkfs none: the checkpoints and object
          +0x18, F-OBJ-009), the object value leftovers (F-WR-127), the test
          build's marker
  gap     a value of an open gap: M-7 (1) (tree shapes and page places, and
          container +0x28 on 3.2/3.3 where it follows them: F-WR-130's
          exact rule counts the live pages)

M-4 (roots 4, 6, 10, 11, the object values) is answered (F-WR-127 "The
other global roots at format"): those are facts now.

Usage: compare-old.py TDUMP OURS.img WINDOWS.raw
Exit: 0 no fact difference, 1 a fact difference, 2 usage or read error.
"""
import subprocess
import sys


def dump(tool, img):
    out = subprocess.run([tool, img], capture_output=True, text=True)
    if out.returncode:
        sys.exit("compare-old: %s: %s" % (img, out.stderr.strip()))
    return out.stdout.splitlines()


def parse(lines):
    d = {"vbr": None, "ckpt": None, "area": {}, "rows": {}, "count": {},
         "recs": {}}
    rec = None
    for ln in lines:
        w = ln.split()
        if w[0] == "vbr":
            d["vbr"] = ln
        elif w[0] == "ckpt":
            d["ckpt"] = dict(zip(w[1::2], w[2::2]))
        elif w[1] == "rootarea":
            d["area"][w[0]] = (w[2], w[4] if len(w) > 4 else "")
        elif w[1] == "row":
            k = w[3][2:]
            v = w[4][2:] if len(w) > 4 else ""
            d["rows"].setdefault(w[0], []).append((k, v, w[2]))
        elif w[1] == "rows":
            d["count"][w[0]] = ln
        elif w[0] == "record":
            rec = w[1][2:]
            d["recs"].setdefault(rec, [])
        elif w[0] == "recrow":
            d["recs"][rec].append((w[2][2:], w[3][2:] if len(w) > 3 else "",
                                   w[1]))
    return d


def u(h, off, n):
    """little-endian integer of n bytes at byte offset off of hex string h"""
    b = bytes.fromhex(h[2 * off:2 * (off + n)])
    return int.from_bytes(b, "little")


class Diff:
    def __init__(self):
        self.d = {"fact": [], "free": [], "gap": []}

    def add(self, cls, what):
        self.d[cls].append(what)


def cmp_ckpt(a, b, df):
    for k in ("lcn0", "lcn1", "flags", "ver", "fmt", "refsize", "payload"):
        if a.get(k) != b.get(k):
            df.add("fact", "checkpoint %s %s / %s" % (k, a.get(k), b.get(k)))
    for k in ("clock", "other", "copy"):
        if a.get(k) != b.get(k):
            df.add("fact", "checkpoint %s %s / %s" % (k, a.get(k), b.get(k)))
    if a.get("log") != b.get("log"):
        df.add("free", "checkpoint log position %s / %s (M-8: Windows wrote entries)"
               % (a.get("log"), b.get("log")))


def cmp_sum21(a, b, minor, df):
    # the index root 0x28 bytes, then table 0x21's area (F-WR-130)
    for off, name, cls in ((0x00, "+0x00", "fact"), (0x08, "+0x08 T", "fact"),
                           (0x10, "+0x10 free", "free"), (0x18, "+0x18", "fact"),
                           (0x20, "+0x20 metadata", "free"),
                           (0x28, "+0x28 R5", "fact"), (0x30, "+0x30 R6", "fact"),
                           (0x38, "+0x38", "fact"), (0x40, "+0x40", "fact"),
                           (0x48, "+0x48", "fact"), (0x50, "+0x50", "fact")):
        x, y = u(a, 0x28 + off, 8), u(b, 0x28 + off, 8)
        if x != y:
            if cls == "free" and abs(x - y) <= 64:
                cls = "free"
            elif cls == "free":
                cls = "fact"
            df.add(cls, "table 0x21 summary %s 0x%x / 0x%x" % (name, x, y))


def cmp_runs(tag, a, b, df):
    ka = [r[0] for r in a]
    kb = [r[0] for r in b]
    if ka != kb:
        df.add("fact", "%s row keys differ: %s / %s" % (tag, ka, kb))
        return
    for (k, va, _), (_, vb, _) in zip(a, b):
        # +0x12 flags, +0x14 bitmap offset, +0x15 row format: facts
        for off, n, name in ((0x12, 2, "flags"), (0x14, 1, "bitmap offset"),
                             (0x15, 1, "row format")):
            if u(va, off, n) != u(vb, off, n):
                # a reservation next to a checkpoint container: Windows
                # writes flags 0x2 there (F-WR-130 exception, H)
                exc = name == "flags" and u(va, off, n) == 6 and \
                    u(vb, off, n) == 2
                df.add("gap" if exc else "fact", "%s row %s %s %x / %x%s" %
                       (tag, k[:16], name, u(va, off, n), u(vb, off, n),
                        " (F-WR-130 exception, H)" if exc else ""))
        if len(va) != len(vb):
            df.add("fact", "%s row %s length %d / %d" %
                   (tag, k[:16], len(va) // 2, len(vb) // 2))
        if va[0x10 * 2:0x12 * 2] != vb[0x10 * 2:0x12 * 2] or \
           va[0x16 * 2:] != vb[0x16 * 2:]:
            df.add("free", "%s row %s free count, +0x16 or bits (pages)" %
                   (tag, k[:16]))


def cont_rows(rows):
    m = {}
    for k, v, _ in rows:
        start = u(v, len(v) // 2 - 16, 8)
        m[start] = v
    return m


def cmp_cont(a, b, minor, df, pages_a, pages_b):
    ma, mb = cont_rows(a), cont_rows(b)
    if sorted(ma) != sorted(mb):
        df.add("fact", "container table: other ranges")
        return
    # +0x20 follows the page places (M-7 (1)): only its sum is a fact
    sa = sum(u(ma[s], 0x20, 8) for s in ma)
    sb = sum(u(mb[s], 0x20, 8) for s in mb)
    if abs(sa - sb) > 64:
        df.add("fact", "container table: +0x20 sums %d / %d" % (sa, sb))
    for s in sorted(ma):
        va, vb = ma[s], mb[s]
        for off, n, name in ((0x10, 4, "+0x10"), (0x14, 4, "+0x14 state"),
                             (0x18, 8, "+0x18"), (0x4C, 4, "+0x4C")):
            if u(va, off, n) != u(vb, off, n):
                df.add("fact", "container at 0x%x %s 0x%x / 0x%x" %
                       (s, name, u(va, off, n), u(vb, off, n)))
        a20, b20 = u(va, 0x20, 8), u(vb, 0x20, 8)
        if a20 != b20:
            df.add("free", "container at 0x%x +0x20 %d / %d (page places)"
                   % (s, a20, b20))
        a28, b28 = u(va, 0x28, 8), u(vb, 0x28, 8)
        if a28 != b28:
            cls = "fact" if minor == 1 else \
                  ("free" if abs(a28 - b28) <= 64 else "gap")
            df.add(cls, "container at 0x%x +0x28 %d / %d%s" %
                   (s, a28, b28, "" if minor == 1 else
                    " (page places, M-7 (1))"))
        if u(va, 0, 8) != u(vb, 0, 8):
            df.add("free", "container at 0x%x ID %d / %d" %
                   (s, u(va, 0, 8), u(vb, 0, 8)))


def mask_rec(k, v):
    """a record row with the times, the page reference and padding zeroed"""
    b = bytearray.fromhex(v)
    if k[:4] == "2000":		# an ID row: the name, then free padding
        n = 12 + int.from_bytes(b[10:12], "little")
        b[n:] = bytes(len(b) - n)
        return bytes(b)
    if len(b) >= 0x48 and k[:4] in ("1000", "3000"):
        b[0x28:0x48] = bytes(0x20)		# the four times (F-WR-110)
        if len(b) == 400 and b[0xA8 + 0x0C] == 1:	# level 1: the reference
            b[0xE0:0x110] = bytes(0x30)
        elif len(b) > 0xA8:
            # the node body: where each row lies is free (the key index
            # orders them), the rows are compared one by one (recrow)
            b[0xA8:] = bytes(len(b) - 0xA8)
    return bytes(b)


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: compare-old.py TDUMP OURS.img WINDOWS.raw")
    tool, ours, win = sys.argv[1:]
    a, b = parse(dump(tool, ours)), parse(dump(tool, win))
    df = Diff()
    minor = int(a["vbr"].split()[2].split(".")[1])
    if a["vbr"] != b["vbr"]:
        df.add("fact", "VBR: %s / %s" % (a["vbr"], b["vbr"]))
    cmp_ckpt(a["ckpt"], b["ckpt"], df)
    # table 0x21: summary and rows; tables 0x20, 0x22: rows
    cmp_sum21(a["area"]["root1"][0], b["area"]["root1"][0], minor, df)
    for tag in ("root1", "root2", "root12"):
        cmp_runs(tag, a["rows"].get(tag, []), b["rows"].get(tag, []), df)
    cmp_cont(a["rows"].get("root7", []), b["rows"].get("root7", []), minor,
             df, 0, 0)
    if a["area"]["root7"][0][0x28 * 2:] != b["area"]["root7"][0][0x28 * 2:]:
        df.add("fact", "container table root data block differs")
    if a["rows"].get("root7") and \
       [r[1][32:] for r in a["rows"]["root7"]] != \
       [r[1][32:] for r in a["rows"]["root8"]]:
        df.add("fact", "roots 7 and 8 differ (ours)")
    # the schema table, both copies
    for tag in ("root3", "root9"):
        if a["rows"].get(tag) != b["rows"].get(tag):
            df.add("fact", "%s schema rows differ" % tag)
    # the other global roots: as 3.4, byte-equal (F-WR-127, M-4)
    for tag in ("root4", "root6", "root10", "root11"):
        if a["rows"].get(tag) != b["rows"].get(tag) or \
           a["area"].get(tag) != b["area"].get(tag):
            df.add("fact", "%s differs (F-WR-127)" % tag)
    # the object table: the same objects, 3.4's form (F-WR-127, M-4); +0x18
    # the log position (F-OBJ-009, Windows' log entries), leftovers after
    # the root reference free
    ka = [r[0] for r in a["rows"].get("root0", [])]
    kb = [r[0] for r in b["rows"].get("root0", [])]
    if ka != kb:
        df.add("fact", "objects differ: %s / %s" % (ka, kb))
    for (k, va, _), (_, vb, _) in zip(a["rows"].get("root0", []),
                                      b["rows"].get("root0", [])):
        pl = 8 * 2 if len(va) == 248 * 2 else 0	# the payload (F-OBJ-011)
        if va[:0x18 * 2] != vb[:0x18 * 2] or len(va) != len(vb) or \
           va[0xC8 * 2:0xC8 * 2 + pl] != vb[0xC8 * 2:0xC8 * 2 + pl]:
            df.add("fact", "object %s value header or payload" % k[16:24])
        if va[0x18 * 2:0x20 * 2] != vb[0x18 * 2:0x20 * 2]:
            df.add("free", "object %s log position (F-OBJ-009)" % k[16:24])
        if va[0x20 * 2:0xC8 * 2] != vb[0x20 * 2:0xC8 * 2] or \
           va[0xC8 * 2 + pl:] != vb[0xC8 * 2 + pl:]:
            df.add("free", "object %s root reference or leftovers" % k[16:24])
    # the small tables
    for tag in sorted(set(a["count"]) | set(b["count"])):
        if tag.startswith("root"):
            continue
        ca, cb = a["count"].get(tag, ""), b["count"].get(tag, "")
        if ca.split()[:3] != cb.split()[:3]:
            df.add("fact", "%s: %s / %s" % (tag, ca, cb))
        elif ca != cb:
            df.add("gap", "%s tree shape: %s / %s (M-7)" % (tag, ca, cb))
        ra, rb = a["rows"].get(tag, []), b["rows"].get(tag, [])
        if [r[0] for r in ra] != [r[0] for r in rb]:
            df.add("fact", "%s keys differ" % tag)
            continue
        for (k, va, fa), (_, vb, fb) in zip(ra, rb):
            if va == vb and fa == fb:
                continue
            if tag in ("obj500", "obj501"):
                df.add("free", "%s row %s (label marker or times)" % (tag, k))
            elif tag in ("obj520", "obj600"):
                ma, mb = mask_rec(k, va), mask_rec(k, vb)
                df.add("free" if ma == mb and fa == fb else "fact",
                       "%s row %s (%s)" % (tag, k[:24], "times, page references, padding"
                                          if ma == mb else "differs"))
            else:
                df.add("fact", "%s row %s differs" % (tag, k))
    # the rows inside the records (leaf pages or embedded)
    if sorted(a["recs"]) != sorted(b["recs"]):
        df.add("fact", "records differ")
    for rk in sorted(a["recs"]):
        ra, rb = a["recs"].get(rk, []), b["recs"].get(rk, [])
        if [r[0] for r in ra] != [r[0] for r in rb]:
            df.add("fact", "record %s rows differ" % rk[:24])
            continue
        for (k, va, fa), (_, vb, fb) in zip(ra, rb):
            if va == vb and fa == fb:
                continue
            # the 0x38 name rows: leftover bytes are free (F-WR-127)
            cls = "free" if k[16:20] == "3800" and len(va) == len(vb) \
                else "fact"
            df.add(cls, "record %s row %s differs" % (rk[:24], k[:24]))
    for cls in ("fact", "gap", "free"):
        print("%s: %d" % (cls, len(df.d[cls])))
        for w in df.d[cls][:40 if cls == "fact" else 12]:
            print("  " + w)
    return 1 if df.d["fact"] else 0


if __name__ == "__main__":
    sys.exit(main())
