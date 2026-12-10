#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Print the POSIX-level manifest subset of a real directory.

Usage: scan.py [--streams xattr] MOUNTPOINT

Same shape as ``step.py model``: path, type, size, sha256, link groups (from
inode numbers) and the readonly attribute; times are left out.  Named
streams are not scanned by default (a POSIX directory has none); with
``--streams xattr`` the named streams of files are read from their user.*
extended attributes (refs-fuse -o streams=xattr maps a stream "s" to
"user.s"), so a manifest of an existing volume holds the streams its seed
files already have.  A stream that cannot be read as an xattr (larger than
refs-fuse's xattr limit) is left out with a warning on stderr.
"""

import hashlib
import json
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import step as steplib  # noqa: E402


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(1 << 20)
            if not block:
                return h.hexdigest()
            h.update(block)


def xattr_streams(path):
    """The named streams of a file as user.* xattrs (sorted by name)."""
    out = []
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError as e:
        print("scan: %s: cannot list xattrs: %s" % (path, e), file=sys.stderr)
        return out
    for name in sorted(names):
        if not name.startswith("user."):
            continue
        try:
            data = os.getxattr(path, name, follow_symlinks=False)
        except OSError as e:
            print("scan: %s: stream %s not read: %s" % (path, name[5:], e),
                  file=sys.stderr)
            continue
        out.append({"name": name[5:], "type": "$DATA", "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()})
    return out


def scan_entries(root, streams=False):
    found = []          # (relative path, lstat)
    for base, dirs, files in os.walk(root):
        rel = os.path.relpath(base, root)
        for name in dirs + files:
            path = name if rel == "." else rel + "/" + name
            found.append((path, os.lstat(os.path.join(root, path))))
    found.sort(key=lambda item: item[0])
    by_inode = {}
    for path, st in found:
        if stat.S_ISREG(st.st_mode):
            by_inode.setdefault((st.st_dev, st.st_ino), []).append(path)
    groups = {}
    entries = []
    for path, st in found:
        readonly = not (st.st_mode & 0o222)
        if stat.S_ISDIR(st.st_mode):
            entries.append(steplib.make_entry(path, "dir", 0, None, [], False,
                                              1, None))
        elif stat.S_ISREG(st.st_mode):
            names = by_inode[(st.st_dev, st.st_ino)]
            group = None
            if len(names) > 1:
                group = groups.setdefault(names[0], "g%d" % (len(groups) + 1))
            full = os.path.join(root, path)
            entries.append(steplib.make_entry(
                path, "file", st.st_size, file_sha256(full),
                xattr_streams(full) if streams else [], readonly, len(names),
                group))
        else:
            entries.append(steplib.make_entry(path, "other", 0, None, [],
                                              False, 1, None))
    return entries


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    streams = False
    if argv[:2] == ["--streams", "xattr"]:
        streams = True
        argv = argv[2:]
    elif argv[:2] == ["--streams", "none"]:
        argv = argv[2:]
    if len(argv) != 1 or not os.path.isdir(argv[0]):
        print(__doc__.strip().split("\n")[2], file=sys.stderr)
        return 2
    json.dump(steplib.build_manifest(scan_entries(argv[0], streams),
                                     "w20-scan"),
              sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
