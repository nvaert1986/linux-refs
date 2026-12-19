#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""F-WR-136 lab check: our truncate inside a cluster against Windows'.

Usage: trunc-tail.py --build B --before S1 --ours IMG --win S2 --cut N
                     --files a1,a2,... [--ext IMG2 --size N2]

B       userspace build (rb-tdump, refs-cat)
S1      the image before the cut (Windows' s1)
IMG     our result of the same cut (run-steps.sh's final.img)
S2      Windows' result (s2)
N       the size the files were cut to (inside a cluster)
IMG2    optional: IMG after growing the files back to N2 bytes

Per file (folder t), from the data rows of rb-tdump --layers and the
stored clusters:
 - plain (0x50): our clusters equal Windows' (VLCN, flags) and the cut
   cluster stays on its VLCN;
 - integrity (0xD0): the clusters before the cut one keep their VLCNs,
   the cut cluster is a new one-cluster row on a new VLCN, as Windows';
   every checksummed cluster matches its digests (rb-tdump --digest) in
   our image and in Windows';
 - the stored cut cluster (found by its kept bytes) holds zeros from the
   cut to its end, in ours and in Windows';
 - the file reads the same in ours and in Windows';
 - with IMG2: the first N bytes are the old data, the rest zeros.
Exit 0 when all pass.
"""
import argparse
import mmap
import subprocess
import sys


def run(*a):
    return subprocess.run(a, check=True, capture_output=True).stdout


def rows(td, img, path):
    out = run(td, img, "--layers", path).decode()
    r = []
    for line in out.splitlines():
        f = line.split()
        if f and f[0] == "lrow":
            r.append((int(f[2]), int(f[3]), int(f[4], 16), int(f[5], 16)))
    return r


def vlcn_of(r, vcn):
    for v, n, vl, fl in r:
        if v <= vcn < v + n:
            return vl + vcn - v, fl
    return None, None


def per_cluster(r):
    return sorted((v + i, vl + i, fl) for v, n, vl, fl in r for i in range(n))


def stored(img, head, cs):
    """Offsets (cluster aligned) of clusters starting with @head"""
    found = []
    with open(img, "rb") as fh:
        m = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        i = m.find(head)
        while i >= 0:
            if i % cs == 0:
                found.append((i, m[i:i + cs]))
            i = m.find(head, i + 1)
        m.close()
    return found


def main():
    ap = argparse.ArgumentParser()
    for a in ("build", "before", "ours", "win", "cut", "files"):
        ap.add_argument("--" + a, required=True)
    ap.add_argument("--ext")
    ap.add_argument("--size", type=int)
    o = ap.parse_args()
    td, cat = o.build + "/rb-tdump", o.build + "/refs-cat"
    cut = int(o.cut)
    bad = 0
    for name in o.files.split(","):
        path = "t/" + name
        b, u, w = (rows(td, x, path) for x in (o.before, o.ours, o.win))
        old = run(cat, o.before, "/" + path)
        size = len(old)
        # the cluster size from the rows: size over the clusters mapped
        nb = sum(n for _, n, _, _ in b)
        cs = 4096 if nb and size // nb <= 4096 else 65536
        k = cut // cs
        integ = any(fl == 0xD0 for _, _, _, fl in b)
        msg = []
        bv, _ = vlcn_of(b, k)
        uv, uf = vlcn_of(u, k)
        wv, wf = vlcn_of(w, k)
        if integ:
            for c in range(k):
                if vlcn_of(u, c)[0] != vlcn_of(b, c)[0]:
                    msg.append("cluster %d moved" % c)
            uk = [x for x in u if x[0] <= k < x[0] + x[1]]
            wk = [x for x in w if x[0] <= k < x[0] + x[1]]
            if uv == bv or wv == bv:
                msg.append("cut cluster not copied (ours %s win %s old %s)"
                           % (hex(uv or 0), hex(wv or 0), hex(bv or 0)))
            if not uk or uk[0][:2] != (k, 1) or not wk or wk[0][:2] != (k, 1):
                msg.append("cut row ours %s win %s" % (uk, wk))
            if uf != wf:
                msg.append("flags ours %s win %s" % (uf, wf))
            for img in (o.ours, o.win):
                d = run(td, img, "--digest", path).decode().strip()
                if " 0 bad" not in d and "bad 0" not in d:
                    msg.append("digest %s: %s" % (img, d))
        else:
            # per cluster: our writer merges contiguous runs (F-WR-054)
            if per_cluster(u) != per_cluster(w):
                msg.append("clusters differ")
            if uv != bv:
                msg.append("cut cluster moved")
        # the stored cut cluster: kept bytes, then zeros
        head = old[k * cs:cut]
        for img, tag in ((o.ours, "ours"), (o.win, "win")):
            hits = stored(img, head[:min(len(head), 512)], cs)
            live = [c for off, c in hits if c[:len(head)] == head]
            if not live:
                msg.append("%s: cut cluster not found" % tag)
            elif not any(c[len(head):] == bytes(cs - len(head))
                         for c in live):
                msg.append("%s: nonzero tail" % tag)
        if run(cat, o.ours, "/" + path) != run(cat, o.win, "/" + path):
            msg.append("data differs")
        if o.ext:
            e = run(cat, o.ext, "/" + path)
            if len(e) != o.size or e[:cut] != old[:cut] or \
                    e[cut:] != bytes(o.size - cut):
                msg.append("extend: bytes after the cut not zero")
        print("%s %s %s: %s" % (name, "integrity" if integ else "plain",
                                "rows ours %s win %s" % (u, w),
                                "; ".join(msg) if msg else "pass"))
        bad += bool(msg)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
