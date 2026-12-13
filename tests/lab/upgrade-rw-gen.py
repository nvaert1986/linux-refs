#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# upgrade-rw-gen.py: the operations of upgrade-rw.sh for a refs-upgrade
# result (spec 043 Open 1, spec 045 story 2), whose files are not the lab
# images' fixed set: they are taken from the reader's listing.
#
#   vol IMAGE         prints "OFFSET LENGTH" of the ReFS volume: 0 and the
#                     file size for a bare volume, else the first GPT
#                     partition holding one
#   ops LISTING FLAT PLAN
#                     from refs-ls -R --json LISTING: FLAT, the flat form
#                     of refs-wstep (every user file and folder changed
#                     once), and PLAN, the same kinds of change for the
#                     VFS (JSON)
#   fuse MOUNT PLAN [EXPECT]
#                     runs PLAN on a refs-fuse mount; prints the counts;
#                     with EXPECT writes there what every file it touched
#                     must hold afterwards (size and SHA-256, or gone)
#   verify REFSCAT IMAGE EXPECT
#                     reads those files from IMAGE with refs-cat and
#                     compares (the data written through the VFS reads
#                     back after the unmount)
#
# Test tooling only. Exit: 0, 1 an operation failed (other than
# EOPNOTSUPP, which the writer answers for an old record it does not
# convert, spec 045 FR-005), 2 usage.

import errno
import hashlib
import json
import os
import struct
import sys

SECTOR = 512


def is_refs(f, off):
    f.seek(off)
    return f.read(8)[3:7] == b"ReFS"


def vol(image):
    size = os.path.getsize(image)
    with open(image, "rb") as f:
        if is_refs(f, 0):
            print(0, size)
            return 0
        f.seek(SECTOR)
        hdr = f.read(92)
        if hdr[:8] != b"EFI PART":
            return 1
        lba, n, esz = struct.unpack_from("<QII", hdr, 72)
        for i in range(n):
            f.seek(lba * SECTOR + i * esz)
            e = f.read(esz)
            first, last = struct.unpack_from("<QQ", e, 32)
            if not first or not is_refs(f, first * SECTOR):
                continue
            print(first * SECTOR, (last - first + 1) * SECTOR)
            return 0
    return 1


def user(e):
    parts = e["path"].strip("/").split("/")
    return (e["path"] != "/" and not e.get("error") and
            not any(p.startswith("$") or p == "System Volume Information"
                    for p in parts))


def parent(p):
    return p.rsplit("/", 1)[0] or "/"


def join(d, n):
    return (d.rstrip("/") + "/" + n) if d != "/" else "/" + n


def ops(listing, flat_path, plan_path):
    ents = json.load(open(listing, encoding="utf-8"))
    for e in ents:
        e["path"] = "/" + e["path"].strip("/")
    ents = [e for e in ents if user(e)]
    files = sorted(e["path"] for e in ents
                   if e["type"] == "file" and e.get("link_count", 1) == 1 and
                   not e.get("reparse_tag"))
    # a junction or folder symlink is not a folder to write into
    dirs = sorted(e["path"] for e in ents
                  if e["type"] == "dir" and not e.get("reparse_tag"))
    if not files:
        return 1
    d0 = dirs[0] if dirs else "/"
    flat = []
    one = [
        lambda f: ["write", f, 10, 100, 11],
        lambda f: ["append", f, 5000, 12],
        lambda f: ["settime", f, 1893456000000000000, 1893542400000000000],
        lambda f: ["rename", f, f + ".r"],
        lambda f: ["move", f, join(next((d for d in dirs + ["/"]
                                         if d != parent(f)), "/"),
                                   f.rsplit("/", 1)[1] + ".m"), 0],
        lambda f: ["delete", f],
        lambda f: ["trunc", f, 100],
        lambda f: ["overwrite", f, 9000, 13],
        lambda f: ["xset", f, "s1", 300, 14],
        lambda f: ["attrib", f, 2],
        lambda f: ["setattr", f, 1],
        lambda f: ["write", f, 0, 4096, 15],
        lambda f: ["trunc", f, 20000],
    ]
    for i, f in enumerate(files):
        flat.append(one[i % len(one)](f))
    flat.append(["commit"])
    flat += [["create", join(d0, "upg-new1"), 7000, 16],
             ["mkdir", join(d0, "upg-sub")],
             ["create", join(d0, "upg-sub/f"), 100, 17],
             ["create", "/upg-new-root", 10, 18]]
    # every folder once more (its own record), the last one renamed
    for d in dirs[1:]:
        flat.append(["create", join(d, "upg-n"), 20, 19])
    if len(dirs) > 1:
        flat.append(["rename", dirs[-1], dirs[-1] + "2"])
    flat.append(["commit"])
    with open(flat_path, "w", encoding="utf-8") as o:
        for op in flat:
            o.write("\t".join(str(x) for x in op) + "\n")
    plan = []
    vfs = ["append", "utime", "rename", "move", "unlink", "truncate",
           "pwrite"]
    for i, f in enumerate(files):
        k = vfs[i % len(vfs)]
        if k == "move":
            dst = join(next((d for d in dirs + ["/"] if d != parent(f)), "/"),
                       f.rsplit("/", 1)[1] + ".v")
            plan.append([k, f, dst])
        elif k == "rename":
            plan.append([k, f, f + ".v"])
        else:
            plan.append([k, f])
    plan += [["mkdir", join(d0, "upg-fsub")], ["create", join(d0, "upg-fsub/f")],
             ["create", "/upg-vfs-new"]]
    for d in dirs[1:]:
        plan.append(["create", join(d, "upg-v")])
    json.dump(plan, open(plan_path, "w", encoding="utf-8"))
    print("%d files, %d folders: %d operations, %d VFS operations" %
          (len(files), len(dirs), len(flat), len(plan)))
    return 0


def after(mnt, op, exp):
    """What op leaves in the files it touches, from their bytes before"""
    k, p = op[0], mnt + op[1]

    def cur(path):
        with open(path, "rb") as f:
            return f.read()
    if k == "append":
        exp[op[1]] = cur(p) + b"more\n"
    elif k == "utime":
        exp[op[1]] = cur(p)
    elif k in ("rename", "move"):
        exp[op[2]] = cur(p)
        exp[op[1]] = None
    elif k == "unlink":
        exp[op[1]] = None
    elif k == "truncate":
        exp[op[1]] = cur(p)[:77].ljust(77, b"\0")
    elif k == "pwrite":
        b = bytearray(cur(p))
        if len(b) < 4 * 4096:
            b.extend(b"\0" * (4 * 4096 - len(b)))
        b[3 * 4096:4 * 4096] = b"\0" * 4096
        exp[op[1]] = bytes(b)
    elif k == "create":
        exp[op[1]] = b"x\n"


def run(mnt, op):
    k, p = op[0], mnt + op[1]
    if k == "append":
        with open(p, "ab") as f:
            f.write(b"more\n")
    elif k == "utime":
        os.utime(p, (1893456000, 1893456000))
    elif k in ("rename", "move"):
        os.rename(p, mnt + op[2])
    elif k == "unlink":
        os.unlink(p)
    elif k == "truncate":
        os.truncate(p, 77)
    elif k == "pwrite":
        fd = os.open(p, os.O_WRONLY)
        try:
            os.pwrite(fd, b"\0" * 4096, 3 * 4096)
        finally:
            os.close(fd)
    elif k == "mkdir":
        os.mkdir(p)
    elif k == "create":
        with open(p, "wb") as f:
            f.write(b"x\n")


def under(p, dirs):
    return any(p.startswith(d + "/") for d in dirs)


def fuse(mnt, plan_path, expect_path=None):
    done = refused = 0
    bad = []
    gone = []   # folders whose mkdir was refused
    exp = {}
    for op in json.load(open(plan_path, encoding="utf-8")):
        try:
            new = {}
            if op[0] != "mkdir":
                after(mnt, op, new)
            run(mnt, op)
            exp.update(new)
            done += 1
        except OSError as e:
            if e.errno == errno.EOPNOTSUPP:
                refused += 1
                print("  refused: " + " ".join(op))
                if op[0] == "mkdir":
                    gone.append(op[1])
            elif e.errno == errno.ENOENT and under(op[1], gone):
                refused += 1
                print("  refused (its folder was): " + " ".join(op))
            else:
                bad.append("%s: %s" % (" ".join(op), os.strerror(e.errno)))
    print("%d VFS operations done, %d refused (EOPNOTSUPP)" % (done, refused))
    for b in bad[:10]:
        print("  " + b)
    if expect_path:
        json.dump({p: None if b is None else
                   [len(b), hashlib.sha256(b).hexdigest()]
                   for p, b in exp.items()},
                  open(expect_path, "w", encoding="utf-8"))
    return 1 if bad else 0


def verify(refscat, image, expect_path):
    import subprocess
    bad = 0
    exp = json.load(open(expect_path, encoding="utf-8"))
    for p, want in sorted(exp.items()):
        r = subprocess.run([refscat, image, p], capture_output=True)
        if want is None:
            if r.returncode == 0:
                bad += 1
                print("  %s: still there" % p)
            continue
        got = [len(r.stdout), hashlib.sha256(r.stdout).hexdigest()]
        if r.returncode or got != want:
            bad += 1
            print("  %s: %s, %d bytes, want %d" % (
                p, "unreadable" if r.returncode else "other bytes",
                got[0], want[0]))
    print("%d files compared after the unmount, %d differ" % (len(exp), bad))
    return 1 if bad else 0


def main():
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "vol":
        return vol(a[1])
    if len(a) == 4 and a[0] == "ops":
        return ops(a[1], a[2], a[3])
    if len(a) in (3, 4) and a[0] == "fuse":
        return fuse(*a[1:])
    if len(a) == 4 and a[0] == "verify":
        return verify(*a[1:])
    print("usage: upgrade-rw-gen.py vol IMAGE | ops LISTING FLAT PLAN | "
          "fuse MOUNT PLAN [EXPECT] | verify REFSCAT IMAGE EXPECT")
    return 2


if __name__ == "__main__":
    sys.exit(main())
