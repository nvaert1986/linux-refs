#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the writer's rows on files with stream snapshots with Windows'
(spec 052 S-3 to S-8, docs/format F-FEAT-073).

Usage: snaprows.py --build B --before IMG --ours IMG --win IMG
                   --journal WIN.journal.json --ops OPS [--manifest MAN]

B         the userspace build (rb-tdump, refs-cat, refs-usn)
--before  the lab image the step ran on (Windows' s1)
--ours    the writer's result of OPS on it (run-steps.sh's final.img)
--win     Windows' image after the same operations (s2 or s3)
--journal Windows' journal dump of that stage (the lab's sN.journal.json)
--ops     the step (refs-wstep's flat form); its files are compared
--manifest Windows' manifest of that stage: the reader's view of every
          compared file on --win must hash as Windows says (F-FEAT-060)

Per file, one line each:
  rows   the live element's rows (VCN+COUNT FLAGS KIND), ours then
         Windows'; KIND says where the LCN field points: vcn (its own
         start VCN), lower (a lower element's clusters at that VCN), kept
         (the live element's clusters before the step), new (other
         clusters). SAME when both lists are equal.
  lower  every element but the live one has the same rows in all three
         images (the writer never changes them).
  view   the live data of ours and Windows' are equal outside the ranges
         the step wrote (written data comes from the step's seeds).
  usn    the reasons of the journal records the step left for the file,
         ours then Windows'.
Exit status 0 when every lower and view line passes (rows and usn
differences are reported, not failed: the writer's forms may differ
where F-FEAT-073 says Windows' extra rows are not needed).
"""
import argparse
import hashlib
import json
import subprocess
import sys

LIVE = 0x1000


def run(args):
    return subprocess.run(args, check=False, capture_output=True)


def layers(tool, image, path):
    """{elem: [(vcn, n, vlcn, flags)]} of PATH's unnamed data, or None."""
    p = run([tool, image, "--layers", path])
    if p.returncode:
        return None
    idx, rows = {}, {}
    for line in p.stdout.decode().splitlines():
        f = line.split()
        if f[0] == "elem":
            idx[int(f[1])] = int(f[2], 16)
            rows[int(f[2], 16)] = []
        elif f[0] == "lrow":
            rows[idx[int(f[1])]].append((int(f[2]), int(f[3]),
                                         int(f[4], 16), int(f[5], 16)))
    return rows


def mapped(rows, vcn):
    for (v, n, l, fl) in rows:
        if v <= vcn < v + n:
            return l + (vcn - v)
    return None


def kinds(rows, before):
    lower = [r for e, rr in rows.items() if e != LIVE for r in rr]
    blive = before.get(LIVE, []) if before else []
    out = []
    for (v, n, l, fl) in rows.get(LIVE, []):
        if fl in (0x48, 0x60) and l == v:
            k = "vcn"
        elif mapped(lower, v) == l:
            k = "lower"
        elif mapped(blive, v) == l:
            k = "kept"
        else:
            k = "new"
        out.append("%d+%d %x %s" % (v, n, fl, k))
    return out


def cat(tool, image, path):
    p = run([tool, image, path])
    return p.stdout if p.returncode == 0 else None


def usn(tool, image, name):
    p = run([tool, "--json", image])
    recs = []
    for line in p.stdout.decode(errors="replace").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("name") == name:
            recs.append((r["usn"], r["reason"]))
    return recs


def win_usn(journal, path):
    want = path.replace("/", "\\").lstrip("\\")
    out = []
    for line in open(journal):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("op") != "usn case dump":
            continue
        for ln in r.get("lines", []):
            f = ln.split(",")
            if len(f) > 4 and f[0].isdigit() and \
               f[1].strip('"') == want.split("\\")[-1]:
                out.append(int(f[3], 16))
    return out


def main():
    ap = argparse.ArgumentParser()
    for a in ("build", "before", "ours", "win", "journal", "ops"):
        ap.add_argument("--" + a, required=True)
    ap.add_argument("--manifest")
    o = ap.parse_args()
    td = o.build + "/rb-tdump"
    ct = o.build + "/refs-cat"
    us = o.build + "/refs-usn"
    files, written, deleted = [], {}, set()
    for line in open(o.ops):
        f = line.rstrip("\n").split("\t")
        if len(f) < 2 or f[0] == "commit":
            continue
        if f[1] not in files:
            files.append(f[1])
        if f[0] == "write":
            written.setdefault(f[1], []).append((int(f[2]), int(f[3])))
        if f[0] == "delete":
            deleted.add(f[1])
    man = {}
    if o.manifest:
        for e in json.load(open(o.manifest))["entries"]:
            man["/" + e["path"].replace("\\", "/")] = e.get("sha256")
    # the records the step left: past the last one of the before image
    seen = {}
    bad = 0
    for path in files:
        name = path.rsplit("/", 1)[-1]
        if name not in seen:
            old = {u for u, _ in usn(us, o.before, name)}
            seen[name] = [r for u, r in usn(us, o.ours, name)
                          if u not in old]
        ours_r = ["%x" % r for r in seen[name]]
        win_r = ["%x" % r for r in win_usn(o.journal, path)]
        print("%s usn  %s | %s %s" % (path, " ".join(ours_r),
                                      " ".join(win_r),
                                      "SAME" if ours_r == win_r else "DIFF"))
        if path in deleted:
            gone = [cat(ct, im, path) is None for im in (o.ours, o.win)]
            print("%s delete ours %s win %s" % (path, gone[0], gone[1]))
            if not all(gone):
                bad += 1
            continue
        b = layers(td, o.before, path)
        u = layers(td, o.ours, path)
        w = layers(td, o.win, path)
        if u is None or w is None or b is None:
            print("%s rows unreadable (before %s ours %s win %s)" %
                  (path, b is not None, u is not None, w is not None))
            bad += 1
            continue
        ku, kw = kinds(u, b), kinds(w, b)
        print("%s rows %s %s" % (path, "SAME" if ku == kw else "DIFF",
                                 "" if ku == kw else
                                 "\n  ours: %s\n  win:  %s" %
                                 ("; ".join(ku), "; ".join(kw))))
        same_lower = all({e: r for e, r in x.items() if e != LIVE} ==
                         {e: r for e, r in b.items() if e != LIVE}
                         for x in (u, w))
        print("%s lower %s" % (path, "ok" if same_lower else "CHANGED"))
        if not same_lower:
            bad += 1
        du, dw = cat(ct, o.ours, path), cat(ct, o.win, path)
        if du is None or dw is None:
            print("%s view unreadable" % path)
            bad += 1
            continue
        if path in man and man[path] and \
           hashlib.sha256(dw).hexdigest() != man[path]:
            print("%s view: reader on Windows' image differs from its "
                  "manifest" % path)
            bad += 1
        mu, mw = bytearray(du), bytearray(dw)
        for off, ln in written.get(path, []):
            for m in (mu, mw):
                end = min(off + ln, len(m))
                if off < end:
                    m[off:end] = bytes(end - off)
        ok = mu == mw
        print("%s view %s (size ours %d win %d%s)" %
              (path, "ok" if ok else "DIFF", len(du), len(dw),
               ", written ranges masked" if path in written else ""))
        if not ok:
            bad += 1
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
