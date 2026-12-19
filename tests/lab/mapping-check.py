#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""mapping-check.py - the Linux mapping of a mounted lab image (spec 009)
against its manifest: every named stream in the stream folder (a file's at
FOLDER/<path>/<stream>, a directory's own at FOLDER/<path>/:/<stream>) with
its size and SHA-256, every stream snapshot of a file at
FOLDER/<path>/:snapshots/<name> (spec 014), nothing else in the folder;
per entry the exact listxattr set (user.<stream> for streams
up to 64 KiB, system.refs_reparse for reparse points other than links,
system.refs_ea.<NAME> for every extended attribute, spec 015),
every user.* value, and system.dos_attrib, system.ntfs_attrib and
system.ntfs_attrib_be against the attributes Windows reported.

usage: mapping-check.py [--folder NAME] [--mode folder|xattr|none]
                        MANIFEST MOUNT
Exit status: 0 equal, 1 differences (printed), 2 usage.
"""
import argparse
import hashlib
import json
import os
import struct
import sys

XATTR_MAX = 65536
LINKS = ("symlink", "junction")


AF_UNIX = 0x80000023   # F-REC-088, F-REC-090
# WSL's tags on files (spec 018 FR-001, F-FEAT-058)
LX_TYPES = {0xA000001D: "lxlink", 0x80000024: "fifo",
            0x80000025: "chardev", 0x80000026: "blockdev"}


def lx_target(buf_hex):
    """LX_SYMLINK's target: u32 version 2, then UTF-8 (F-FEAT-058)"""
    b = bytes.fromhex(buf_hex or "")
    if len(b) < 13 or struct.unpack_from("<I", b, 8)[0] != 2:
        return None
    dlen = struct.unpack_from("<H", b, 4)[0]
    return b[12:8 + dlen].decode("utf-8", "surrogateescape")


def normalize(entries, wsl_types=True):
    """Type "reparse" (reparse points other than links) as file or dir"""
    for e in entries:
        if e["type"] == "reparse":
            kind = e.get("reparse_kind") or \
                ("dir" if "directory" in (e.get("attributes") or []) else "file")
            e["type"] = "dir" if kind == "dir" else "file"
            tag = int(str(e.get("reparse_tag") or 0), 0)
            # Windows' AF_UNIX sockets are Linux sockets (spec 018)
            if kind != "dir" and tag == AF_UNIX:
                e["type"] = "socket"
            # and WSL's types (FR-001), where the reader shows them
            elif kind != "dir" and tag in LX_TYPES and wsl_types:
                e["type"] = LX_TYPES[tag]
                if e["type"] == "lxlink":
                    e["lx_target"] = lx_target(e.get("reparse_buffer"))
            e["raw_reparse"] = e.get("reparse_buffer")
    return entries


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--folder", default=".refs-streams")
    ap.add_argument("--mode", default="folder",
                    choices=("folder", "xattr", "none"))
    ap.add_argument("manifest")
    ap.add_argument("mount")
    a = ap.parse_args()
    man = json.load(open(a.manifest, encoding="utf-8-sig"))
    excl = set(man.get("excluded", []))
    entries = normalize([e for e in man["entries"]
                         if e["path"].split("/")[0] not in excl])
    diffs = {}
    nstreams = nxattrs = nsnaps = 0

    def diff(kind, path, msg):
        diffs.setdefault(kind, []).append(f"{path}: {msg}")

    folder = os.path.join(a.mount, a.folder)
    want_files = set()
    want_dirs = {""}
    for e in entries:
        streams = [s for s in e.get("streams") or []
                   if s.get("type") != "$SNAPSHOT"]
        snaps = [s for s in e.get("streams") or []
                 if s.get("type") == "$SNAPSHOT"] if e["type"] != "dir" else []
        if e["type"] == "dir":
            want_dirs.add(e["path"])
        if streams or snaps:
            base = e["path"] + ("/:" if e["type"] == "dir" else "")
            want_dirs.add(base)
        if snaps:
            want_dirs.add(e["path"] + "/:snapshots")
        files = [(f"{e['path']}/{':/' if e['type'] == 'dir' else ''}{s['name']}", s, False)
                 for s in streams]
        files += [(f"{e['path']}/:snapshots/{s['name']}", s, True) for s in snaps]
        for rel, s, is_snap in files:
            want_files.add(rel)
            if a.mode != "folder":
                continue
            p = os.path.join(folder, rel)
            try:
                size = os.path.getsize(p)
                h = sha256_file(p) if s.get("sha256") else None
            except OSError as err:
                diff("stream", rel, str(err))
                continue
            if size != s["size"]:
                diff("stream size", rel, f"want {s['size']}, got {size}")
            elif h and h != s["sha256"]:
                diff("stream content", rel, "SHA-256 differs")
            if is_snap:
                nsnaps += 1
            else:
                nstreams += 1
        # xattrs (not on links: they belong to the link itself)
        if e["type"] in LINKS:
            continue
        p = os.path.join(a.mount, e["path"])
        want_x = set()
        if a.mode != "none":
            want_x = {"user." + s["name"] for s in streams
                      if s["size"] <= XATTR_MAX}
        try:
            got_x = set(os.listxattr(p, follow_symlinks=False))
        except OSError as err:
            diff("listxattr", e["path"], str(err))
            continue
        raw = e.get("raw_reparse")
        if raw is not None:
            want_x.add("system.refs_reparse")
            try:
                v = os.getxattr(p, "system.refs_reparse", follow_symlinks=False)
                if v.hex() != raw:
                    diff("reparse data", e["path"], "raw buffer differs")
            except OSError as err:
                diff("reparse data", e["path"], str(err))
        # the extended attributes, byte for byte (spec 015)
        for ea in e.get("eas") or []:
            n = "system.refs_ea." + ea["name"].upper()
            want_x.add(n)
            try:
                if os.getxattr(p, n, follow_symlinks=False).hex() != ea["value"].lower():
                    diff("ea", f"{e['path']} {n}", "value differs")
                else:
                    nxattrs += 1
            except OSError as err:
                diff("ea", f"{e['path']} {n}", str(err))
        if got_x != want_x:
            diff("listxattr", e["path"],
                 f"missing {sorted(want_x - got_x)}, extra {sorted(got_x - want_x)}")
        for s in streams:
            n = "user." + s["name"]
            if n not in want_x or not s.get("sha256"):
                continue
            try:
                v = os.getxattr(p, n, follow_symlinks=False)
            except OSError as err:
                diff("xattr", f"{e['path']} {n}", str(err))
                continue
            if hashlib.sha256(v).hexdigest() != s["sha256"]:
                diff("xattr content", f"{e['path']} {n}", "SHA-256 differs")
            nxattrs += 1
        attr = e.get("attributes_raw")
        if attr is None:
            continue
        try:
            dos = os.getxattr(p, "system.dos_attrib", follow_symlinks=False)
            nt = os.getxattr(p, "system.ntfs_attrib", follow_symlinks=False)
            be = os.getxattr(p, "system.ntfs_attrib_be",
                             follow_symlinks=False)
        except OSError as err:
            diff("attributes", e["path"], str(err))
            continue
        if dos != bytes([attr & 0xFF]) or nt != struct.pack("=I", attr) or \
                be != struct.pack(">I", attr):
            diff("attributes", e["path"],
                 f"want {attr:#x}, got {nt.hex()} / {be.hex()} / {dos.hex()}")

    # nothing else in the folder
    if a.mode == "folder":
        for root, dirs, files in os.walk(folder):
            rel = os.path.relpath(root, folder)
            rel = "" if rel == "." else rel
            if not rel:     # the manifest's excluded folders: not compared
                dirs[:] = [d for d in dirs if d not in excl]
            if rel not in want_dirs:
                diff("folder extra", rel, "folder not expected")
            for f in files:
                r = f"{rel}/{f}" if rel else f
                if r not in want_files:
                    diff("folder extra", r, "not a stream of the manifest")
    elif os.path.lexists(folder):
        diff("folder", a.folder, f"shown with mode {a.mode}")

    if not diffs:
        print(f"{nstreams} streams and {nsnaps} snapshots in the folder, "
              f"{nxattrs} stream xattrs, attributes of {len(entries)} "
              f"entries equal")
        return 0
    for kind, lines in sorted(diffs.items()):
        print(f"{len(lines)} x {kind}")
        for line in lines[:3]:
            print(f"    {line}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
