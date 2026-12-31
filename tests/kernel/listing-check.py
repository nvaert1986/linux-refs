#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""listing-check.py - the tree a kernel test VM listed (tests/kernel/init.c)
against the image's manifest (spec 008 T007): every path, the type
(symlinks and junctions are symlinks), file sizes, link counts, hard
links as one inode, the last-write time as mtime and the creation time
as the birth time; every file's SHA-256, holes (SEEK_DATA/SEEK_HOLE)
that read as zeros, and link targets on drive D (T008); nothing extra.
The manifest's excluded top-level folders are skipped. Spec 009: every
named stream in the stream folder (size and SHA-256; a directory's own
under ":"), nothing else there, and per entry the listed xattrs
(user.<stream> up to 64 KiB and system.refs_ea.<NAME> for the extended
attributes, with their SHA-256) and the three attribute
xattrs against the attributes Windows reported.

--refused N|any: exactly N (or any number of) files may be refused as not
supported (EOPNOTSUPP, compressed data); without it none may.
--damaged PATH: that file must fail with EIO; every other file reads.
--extra-hashes META: files the manifest lacks but META's "extra_hashes"
names (path: SHA-256; the capped 3.5 image, F-V3X-014) must be listed
with that content; their folders are accepted too.

usage: listing-check.py --disk imgN [--refused N|any] [--damaged PATH]
                        [--extra-hashes META] MANIFEST LISTING
Exit status: 0 equal, 1 differences (printed), 2 usage.
"""
import argparse
import errno
import hashlib
import json
import re
import struct
import sys

FILETIME_UNIX = 116444736000000000
DRIVE = "D"                     # init.c mounts with driveletter=D
SDIR = ".refs-streams"          # the stream folder (spec 009)
XATTR_MAX = 65536


def want_target(path, sub, relative):
    """The link target (spec 007 FR-013), as tests/lab/extract-check.py"""
    if relative:
        return sub.replace("\\", "/")
    m = re.match(r"^\\\?\?\\([A-Za-z]):(\\(.*))?$", sub)
    if m and m.group(1).upper() == DRIVE:
        rest = (m.group(3) or "").replace("\\", "/")
        return "../" * path.count("/") + (rest or ".")
    return sub


def ft_ts(ft):
    """FILETIME as [seconds, nanoseconds] (floor), as the VM lists them"""
    s, ns = divmod((ft - FILETIME_UNIX) * 100, 1000000000)
    return [s, ns]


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


def mapping(want, got, sgot, excl, diff, skip=frozenset()):
    """Spec 009: the stream folder and the xattrs (spec 014: and the
    snapshot files); returns the count of stream and snapshot files.
    Paths in @skip (files the manifest lacks, --extra-hashes) and below
    are not compared in the stream folder."""
    want_files, want_dirs, n = {}, {""}, 0
    for p, w in want.items():
        streams = [s for s in w.get("streams") or []
                   if s.get("type") != "$SNAPSHOT"]
        # stream snapshots: <file>/:snapshots/<name> (spec 014)
        snaps = [s for s in w.get("streams") or []
                 if s.get("type") == "$SNAPSHOT"] if w["type"] != "dir" else []
        if w["type"] == "dir":
            want_dirs.add(p)
        if streams or snaps:
            want_dirs.add(p + ("/:" if w["type"] == "dir" else ""))
        for s in streams:
            want_files[f"{p}/{':/' if w['type'] == 'dir' else ''}{s['name']}"] = s
        if snaps:
            want_dirs.add(p + "/:snapshots")
        for s in snaps:
            want_files[f"{p}/:snapshots/{s['name']}"] = s
        g = got.get(p)
        # links: the kernel lists no xattrs on a symlink (no listxattr)
        if not g or "xattrs" not in g or \
                w["type"] in ("symlink", "junction", "lxlink"):
            continue
        wx = {"user." + s["name"]: s for s in streams if s["size"] <= XATTR_MAX}
        # the EAs as system.refs_ea.<NAME> (spec 015), names upper case
        for ea in w.get("eas") or []:
            wx["system.refs_ea." + ea["name"].upper()] = {
                "sha256": hashlib.sha256(bytes.fromhex(ea["value"])).hexdigest()}
        gx = dict(g["xattrs"])
        if w.get("raw_reparse") is not None:
            raw = hashlib.sha256(bytes.fromhex(w["raw_reparse"])).hexdigest()
            if gx.pop("system.refs_reparse", None) != raw:
                diff("reparse data", p, "raw buffer differs or missing")
        if set(gx) != set(wx):
            diff("listxattr", p, f"missing {sorted(set(wx) - set(gx))}, "
                 f"extra {sorted(set(gx) - set(wx))}")
        for k, s in wx.items():
            if k in gx and s.get("sha256") and gx[k] != s["sha256"]:
                diff("xattr content", f"{p} {k}", "SHA-256 differs")
        attr = w.get("attributes_raw")
        if attr is not None:
            exp = [f"{attr & 0xFF:02x}", struct.pack("<I", attr).hex(),
                   struct.pack(">I", attr).hex()]
            if g.get("attrib") != exp:
                diff("attributes", p, f"want {exp}, got {g.get('attrib')}")
    for rel, s in sorted(want_files.items()):
        g = sgot.get(rel)
        if not g or g["type"] != "f":
            diff("stream", rel, "not in the stream folder")
        elif g["size"] != s["size"]:
            diff("stream size", rel, f"want {s['size']}, got {g['size']}")
        elif s.get("sha256") and g.get("sha256") != s["sha256"]:
            diff("stream content", rel, "SHA-256 differs")
        else:
            n += 1
    for rel, g in sorted(sgot.items()):
        if rel.split("/")[0] in excl:
            continue
        parts = rel.split("/")
        if any("/".join(parts[:i]) in skip for i in range(1, len(parts) + 1)):
            continue
        if g["type"] == "d" and rel not in want_dirs:
            diff("folder extra", rel, "folder not expected")
        elif g["type"] != "d" and rel not in want_files:
            diff("folder extra", rel, "not a stream of the manifest")
    return n


# ---------- 1.6 (specs 090, 093, 094); the fields only 1.6's init.c lists ----------

FS_COMPR_FL = 0x4
KNOWN_SHARED = ("3.4", "3.7", "3.14")   # F-WR-025, F-WR-046


def check_markers(p, w, g, diff, refused_ok, dedup_vol):
    """lsattr c, FIEMAP encoded and system.refs_compressed agree. A file
    refused as not supported (--refused; EFS-encrypted data) does not
    open, so it has no markers either: refs-ls --markers gives it
    markers_error -95 too. The dedup files of the manifest (F-FEAT-020):
    unique.bin shares nothing (its data is unique), half-shared.bin at
    least half (Q-113: counted in full), the others the whole file; on a
    volume with dedup files every other file shares nothing (as
    tests/lab/markers-check.sh)"""
    errs = [g[k] for k in ("flags_errno", "fiemap_errno", "markers_errno")
            if k in g]
    if errs:
        if (refused_ok and g.get("read_errno") == errno.EOPNOTSUPP and
                all(e == errno.EOPNOTSUPP for e in errs)):
            return
        diff("markers", p, "errno " + str(errs[0]))
        return
    fm = g["fiemap"]
    comp = bool(g["flags"] & FS_COMPR_FL)
    if comp != (fm["encoded"] > 0):
        diff("markers", p, f"lsattr c {comp}, FIEMAP encoded {fm['encoded']}")
    if g.get("x_compressed") != str(fm["encoded"]):
        diff("markers", p, f"system.refs_compressed {g.get('x_compressed')}"
             f", FIEMAP encoded {fm['encoded']}")
    xs = g.get("x_shared")
    if not isinstance(xs, str):
        return
    s, size = int(xs), g["size"]
    if s > fm["shared"]:
        diff("markers", p, f"system.refs_shared {xs} above FIEMAP "
             f"shared {fm['shared']}")
    name = p.rsplit("/", 1)[-1]
    if "dedup" not in (w.get("features") or []):
        ok, want = not dedup_vol or s == 0, "0"
    elif name == "unique.bin":
        ok, want = s == 0, "0 (unique data)"
    elif name == "half-shared.bin":
        ok, want = size // 2 <= s <= size, "at least half (Q-113)"
    else:
        ok, want = size <= s <= size + 65536, "the whole file"
    if not ok:
        diff("markers", p, f"system.refs_shared {s}, want {want}")


def check_handles(man, got, cold, diff, rw=False):
    """every entry's handle opens it at once; after drop_caches files
    still do, directories where the parent-child table is known. On a
    read-write mount (2.2, spec 094 IMPL-NOTES-2x) no handle resolves:
    every one must give ESTALE."""
    if not any("fh" in g for g in got.values()):
        return
    if rw:
        for p, g in sorted(got.items()):
            if "fh" in g and g["fh"] != -errno.ESTALE:
                diff("handle", p, f"result {g['fh']} on a read-write mount")
        for r in cold:
            if r["fh"] != -errno.ESTALE:
                diff("cold handle", r["cold"],
                     f"result {r['fh']} on a read-write mount")
        return
    for p, g in sorted(got.items()):
        if g.get("fh", 0) != 0:
            diff("handle", p, f"result {g['fh']}")
    known = (man.get("volume") or {}).get("refs_version") in KNOWN_SHARED
    for r in cold:
        p, res = r["cold"], r["fh"]
        if res == 0:
            continue
        # stream folder entries: handles only while cached
        if p == SDIR or p.startswith(SDIR + "/"):
            if res != -errno.ESTALE:
                diff("cold handle", p, f"result {res}")
            continue
        if r["type"] == "d" and not known and res == -errno.ESTALE:
            continue
        diff("cold handle", p, f"result {res}")


def check_other_case(got, oc, diff):
    """1.6.2: every entry is found by its name in another case, each
    spelling on a mount of its own (init.c other_case()), as Windows finds
    it. Not compared: a name that equals another of its folder but for the
    case (a case-sensitive folder). Returns the number of lookups."""
    names = {}
    for p in got:
        names[p.upper()] = names.get(p.upper(), 0) + 1
    asked = None
    for r in oc:
        if "oc_asked" in r:
            asked = r["oc_asked"]
        elif names.get(r["oc_path"].upper()) == 1:
            diff("other case", r["oc_path"], f"{r['oc_name']!r}: result {r['oc']}")
    if asked is None:
        diff("other case", "-", "the lookups did not run to the end")
    return asked


def check_names(man, got, oc, diff):
    """1.6.2: a manifest of names only (EXP-925 to EXP-928: folder and name
    in UTF-16 as hex digits): the same files in the same folders, each
    found in another case too"""
    want = {e["dir"] + "/" + bytes.fromhex(e["name"]).decode("utf-16-be")
            for e in man["entries"]}
    files = {p for p, g in got.items() if g.get("type") == "f"}
    for p in sorted(want - files):
        diff("missing", p, "not listed")
    for p in sorted(files - want):
        diff("extra", p, "not in the manifest")
    for p, g in sorted(got.items()):
        if "error" in g:
            diff("error", p, f"errno {g['error']}")
    asked = check_other_case(got, oc, diff)
    return f"{len(want)} names equal, {asked} lookups in another case"


def report(diffs, ok):
    if not diffs:
        print(ok)
        return 0
    for kind, lines in sorted(diffs.items()):
        print(f"{len(lines)} x {kind}")
        for line in lines[:3]:
            print(f"    {line}")
    return 1


def check_volinfo(man, got, vi, diff):
    """spec 095: the label Windows gave, an 8-byte UUID; spec 096: every
    entry has a descriptor on 3.4, 3.7 and 3.14, none elsewhere"""
    if vi is None:
        return
    vol = man.get("volume") or {}
    known = vol.get("refs_version") in KNOWN_SHARED
    want = vol.get("label") if known else ""
    if want is not None and vi["label"] != want:
        diff("label", "-", f"{vi['label']!r}, Windows {want!r}")
    if not isinstance(vi["uuid"], str) or len(vi["uuid"]) != 16:
        diff("uuid", "-", f"{vi['uuid']!r}")
    for p, g in sorted(got.items()):
        if "sd" not in g:
            continue
        if known and not isinstance(g["sd"], str):
            diff("security", p, f"result {g['sd']}")
        elif not known and g["sd"] != -errno.ENODATA:
            diff("security", p, f"result {g['sd']} on {vol.get('refs_version')}")


def check_fs_errors(a, fs_errors, diff):
    """FAN_FS_ERROR: some on a damaged copy read with checksums, none on
    a clean disk"""
    if fs_errors is None or fs_errors == -38:
        return  # no watch asked, or a kernel without fanotify (ENOSYS)
    if fs_errors < 0:
        diff("fanotify", "-", "no FAN_FS_ERROR watch")
    elif a.damaged and not a.nocsum:
        if not fs_errors:
            diff("fanotify", a.damaged, "no error event for the damage")
    elif fs_errors:
        diff("fanotify", "-", f"{fs_errors} error events on a clean disk")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--refused")
    ap.add_argument("--damaged")
    ap.add_argument("--extra-hashes")
    ap.add_argument("--nocsum", action="store_true")
    ap.add_argument("--wsl", action="store_true")
    ap.add_argument("--refs-version")
    ap.add_argument("--rw", action="store_true",
                    help="the disk was mounted read-write: handles give ESTALE")
    ap.add_argument("manifest")
    ap.add_argument("listing")
    a = ap.parse_args()
    man = json.load(open(a.manifest, encoding="utf-8-sig"))
    # the image's own version (its meta file) where the manifest is of
    # another stage: an upgraded copy compared with the before manifest
    if a.refs_version:
        man.setdefault("volume", {})["refs_version"] = a.refs_version
    excl = set(man.get("excluded", []))
    names_only = man.get("schema") == "r1xv-look"
    want = {} if names_only else \
        {e["path"]: e for e in normalize(man["entries"])
         if e["path"].split("/")[0] not in excl}
    got = {}
    oc = []                     # 1.6.2: names in another case
    cold = []                   # 1.6: handles opened after drop_caches
    fs_errors = None            # 1.6: FAN_FS_ERROR events of the mount
    volinfo = None              # 1.6: label and UUID of the mount
    ended = False
    for line in open(a.listing, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("end"):
            ended = True
        if r.get("disk") != a.disk:
            continue
        if "fs_errors" in r:
            fs_errors = r["fs_errors"]
        elif "label" in r and "uuid" in r:
            volinfo = r
        elif "oc" in r or "oc_asked" in r:
            oc.append(r)
        elif "cold" in r:
            if r["cold"].split("/")[0] not in excl:
                cold.append(r)
        elif r["path"].split("/")[0] not in excl:
            got[r["path"]] = r
    sgot = {p[len(SDIR) + 1:]: r for p, r in got.items()
            if p.startswith(SDIR + "/")}
    got = {p: r for p, r in got.items()
           if p != SDIR and not p.startswith(SDIR + "/")}
    diffs = {}

    def diff(kind, path, msg):
        diffs.setdefault(kind, []).append(f"{path}: {msg}")

    if not ended:
        diff("listing", "-", "incomplete (no end marker)")
    if names_only:
        ok = check_names(man, got, oc, diff)
        check_fs_errors(a, fs_errors, diff)
        return report(diffs, ok)
    groups = {}
    dedup_vol = any("dedup" in (w.get("features") or [])
                    for w in want.values())
    owner = {}                  # inode number -> the file it stands for
    refused = sparse = 0
    for p, w in sorted(want.items()):
        g = got.get(p)
        if not g:
            diff("missing", p, "not listed")
            continue
        if "error" in g:
            diff("error", p, f"errno {g['error']}")
            continue
        t = {"dir": "d", "file": "f", "symlink": "l", "junction": "l",
             "lxlink": "l", "socket": "o", "fifo": "o", "chardev": "o",
             "blockdev": "o"}[w["type"]]
        who = w.get("hardlink_group") or p
        if not g["ino"]:
            diff("ino", p, "inode number 0")
        elif owner.setdefault(g["ino"], who) != who:
            diff("ino", p, f"inode {g['ino']} also used by {owner[g['ino']]}")
        if g["type"] != t:
            diff("type", p, f"want {t}, got {g['type']}")
            continue
        # owner and permission bits (spec 015 T004): with wsl from WSL's
        # EAs where present, otherwise the mount's (uid 0, gid 0, 0644
        # for files and 0755 for directories by the default masks)
        if t in "fd" and "uid" in g:
            lx = {x["name"].upper(): bytes.fromhex(x["value"])
                  for x in w.get("eas") or []}
            wu, wg = 0, 0
            wm = 0o755 if t == "d" else 0o644
            if a.wsl:
                if len(lx.get("$LXUID", b"")) == 4:
                    wu = struct.unpack("<I", lx["$LXUID"])[0]
                if len(lx.get("$LXGID", b"")) == 4:
                    wg = struct.unpack("<I", lx["$LXGID"])[0]
                if len(lx.get("$LXMOD", b"")) == 4:
                    wm = struct.unpack("<I", lx["$LXMOD"])[0] & 0o777
            if (g["uid"], g["gid"], g["mode"]) != (wu, wg, wm):
                diff("owner", p, f"want {wu}:{wg} {wm:o}, "
                     f"got {g['uid']}:{g['gid']} {g['mode']:o}")
        if t == "f":
            if g["size"] != w["size"]:
                diff("size", p, f"want {w['size']}, got {g['size']}")
            if g["nlink"] != w["link_count"]:
                diff("nlink", p, f"want {w['link_count']}, got {g['nlink']}")
            if w.get("hardlink_group"):
                groups.setdefault(w["hardlink_group"], set()).add(g["ino"])
            err = g.get("read_errno")
            if p == a.damaged and a.nocsum:     # spec 009: read as stored
                if err is not None:
                    diff("nocsum", p, f"errno {err}")
                elif g.get("sha256") == w.get("sha256"):
                    diff("nocsum", p, "reads like the undamaged file")
            elif p == a.damaged:
                if err != errno.EIO:
                    diff("damaged", p, f"want EIO, got {err or 'no error'}")
            elif err == errno.EOPNOTSUPP and a.refused is not None:
                refused += 1
            elif err is not None:
                diff("read", p, f"errno {err}")
            elif w.get("sha256") and g.get("sha256") != w["sha256"]:
                diff("content", p, "SHA-256 differs")
            if "seek_errno" in g:
                diff("seek", p, f"SEEK_DATA/SEEK_HOLE errno {g['seek_errno']}")
            if g.get("hole_nonzero"):
                diff("hole", p, "a hole does not read as zeros")
            sparse += g.get("hole_bytes", 0) > 0
        if t == "f" and any(k in g for k in ("flags", "flags_errno",
                                              "markers_errno")):
            check_markers(p, w, g, diff, a.refused is not None, dedup_vol)
        if t == "l":
            tw = w.get("lx_target") if w["type"] == "lxlink" else \
                want_target(p, w["link_substitute"], w.get("link_relative"))
            if "link_errno" in g:
                diff("link", p, f"errno {g['link_errno']}")
            elif tw is None or g.get("target") != tw:
                diff("target", p, f"want {tw!r}, got {g.get('target')!r}")
            elif g["size"] != len(tw.encode("utf-8", "surrogateescape")):
                tl = len(tw.encode("utf-8", "surrogateescape"))
                diff("link size", p, f"want {tl}, got {g['size']}")
        lw = w["times"]["last_write"]
        if t != "l" and lw is not None and g["mtime"] != ft_ts(lw):
            diff("mtime", p, f"want {ft_ts(lw)}, got {g['mtime']}")
        cr = w["times"]["creation"]
        if t != "l" and cr is not None and (not g["has_btime"] or
                                           g["btime"] != ft_ts(cr)):
            diff("btime", p, f"want {ft_ts(cr)}, got {g['btime']}")
    for gname, inos in sorted(groups.items()):
        if len(inos) != 1:
            diff("hard link", gname, f"{len(inos)} inodes")
    extra = {}
    if a.extra_hashes:
        extra = json.load(open(a.extra_hashes,
                               encoding="utf-8-sig"))["extra_hashes"]
    folders = {"/".join(p.split("/")[:i]) for p in extra
               for i in range(1, p.count("/") + 1)}
    for p, h in sorted(extra.items()):
        g = got.get(p)
        if not g or g.get("type") != "f" or g.get("sha256") != h:
            diff("extra file", p, "missing or another content")
    nstreams = mapping(want, got, sgot, excl, diff, set(extra) | folders)
    for p in sorted(set(got) - set(want) - set(extra) - folders):
        diff("extra", p, "not in the manifest")
    if a.damaged and a.damaged not in want:
        diff("damaged", a.damaged, "not in the manifest")
    if a.refused not in (None, "any") and refused != int(a.refused):
        diff("refused", "-", f"{refused} files refused, want {a.refused}")
    check_handles(man, got, cold, diff, a.rw)
    asked = check_other_case(got, oc, diff)
    check_volinfo(man, got, volinfo, diff)
    check_fs_errors(a, fs_errors, diff)
    extra = f", {refused} refused" if a.refused is not None else ""
    extra += (f", {a.damaged} read with nocsum" if a.nocsum else
              f", {a.damaged} EIO") if a.damaged else ""
    return report(diffs, f"{len(want)} entries equal ({sparse} files with "
                  f"holes, {nstreams} streams{extra}), {asked} lookups in "
                  "another case")


if __name__ == "__main__":
    sys.exit(main())
