#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""listing.py: what our reader finds on a ReFS 1.x volume, as a manifest in
the form of the Windows scan (spec 057 T091): refs-ls and refs-cat, no mount.
Unlike scan.py on a refs-fuse mount it has named streams of every size (an
extended attribute ends at 64 KiB), times, attribute bits and file IDs.

Usage: listing.py [--tools DIR] IMAGE

IMAGE is a raw partition image. Files, folders and named streams only: an
entry of another type is an error, because the steps and the Windows scan name
those in different ways. Exit status: 0 done, 1 not readable, 2 usage.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "..", "..", "..", "userspace", "build")
# the letters of refs-ls (tests/lab/manifest-check.py)
LETTERS = {"R": "readonly", "H": "hidden", "S": "system", "A": "archive",
           "T": "temporary", "O": "offline", "I": "not_content_indexed",
           "X": "no_scrub_data", "F": "sparse", "L": "reparse_point",
           "E": "integrity_stream"}
BATCH = 200             # paths per call of refs-cat


class ListingError(Exception):
    pass


def _tool(tools, name, *args):
    r = subprocess.run([os.path.join(tools, name)] + list(args),
                       capture_output=True)
    if r.returncode:
        raise ListingError("%s: %s" % (name, r.stderr.decode(
            errors="replace").strip() or "exit %d" % r.returncode))
    return r.stdout


def listing(image, tools=TOOLS):
    with open(image, "rb") as f:
        vbr = f.read(512)
    if vbr[3:7] != b"ReFS" or vbr[0x28] != 1:
        raise ListingError("%s: no ReFS 1.x volume" % image)
    found = json.loads(_tool(tools, "refs-ls", "-R", "--json", image))
    files = [e["path"] for e in found if e["type"] == "file"]
    sums = []
    for i in range(0, len(files), BATCH):
        part = ["/" + p for p in files[i:i + BATCH]]
        out = _tool(tools, "refs-cat", "--sha256", image, *part)
        sums += [line[:64] for line in out.decode().splitlines()]
    if len(sums) != len(files):
        raise ListingError("%d hashes for %d files" % (len(sums), len(files)))
    sums = dict(zip(files, sums))
    entries = []
    for e in found:
        if e["type"] not in ("file", "dir") or e["reparse_tag"] or e["error"]:
            raise ListingError("%s: type %s, reparse tag 0x%x, error %s" % (
                e["path"], e["type"], e["reparse_tag"], e["error"]))
        streams = [{"name": s["name"], "type": "$DATA", "size": s["size"],
                    "sha256": _tool(tools, "refs-cat", "--stream", s["name"],
                                    "--sha256", image,
                                    "/" + e["path"]).decode()[:64]}
                   for s in e["streams"]]
        is_dir = e["type"] == "dir"
        entries.append({
            "path": e["path"], "type": e["type"],
            "size": 0 if is_dir else e["size"],
            "sha256": None if is_dir else sums[e["path"]],
            "streams": streams, "attributes_raw": e["attributes"],
            "attributes": [LETTERS[c] for c in e["attributes_text"]
                           if c in LETTERS],
            "times": e["times"], "link_count": e["link_count"],
            "hardlink_group": None, "reparse_tag": None, "link_target": None,
            # the volume's serial number, then the directory and the file
            # number (F-V1X-019)
            "file_id": (vbr[0x38:0x40] + e["dir_id"].to_bytes(8, "little") +
                        e["file_number"].to_bytes(8, "little")).hex()})
    return {"schema": 1, "generator": "listing.py",
            "content": "linux-refs-lab-v1",
            "excluded": ["System Volume Information", "$RECYCLE.BIN"],
            "volume": {"refs_version": "%d.%d" % (vbr[0x28], vbr[0x29])},
            "entries": sorted(entries, key=lambda e: e["path"])}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--tools", default=TOOLS)
    ap.add_argument("image")
    a = ap.parse_args()
    try:
        man = listing(a.image, a.tools)
    except (ListingError, OSError, ValueError) as e:
        print("listing: %s" % e, file=sys.stderr)
        return 1
    json.dump(man, sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
