#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# manifest-check.py: compare a refs-ls -R --json listing of a lab image
# with the image's manifest (spec 004 T013, SC-001): every path, type,
# size, the four times, attributes, link count, file ID and reparse tag;
# and (spec 006 T006) the attribute letters, the targets of symlinks and
# junctions and the named streams and snapshots.
# The manifest's excluded top-level folders are skipped on both sides.
# Test tooling only (reads our own lab manifests and tool output).
#
# Usage: manifest-check.py [--dir-time-slack SECONDS] [--windows-ops OPS.json]
#                          MANIFEST.json LISTING.json
# --dir-time-slack: a directory's last write, change or last access time on
# disk may differ from the manifest's by up to SECONDS in either direction
# (F-WR-113: Windows can update a directory's times after its online scan,
# later on disk, and a folder rename was seen 8 ms earlier on disk); used by
# the Windows check runner only, never for the lab images' manifests.
# --windows-ops: what Windows did before the scan (Invoke-RefsStep.ps1 -OpsJson).
# On 3.14 Windows writes the time of a folder's rename as the change time in the
# parent's row only and reports that one; the folder's own record, which refs-ls
# lists, keeps the older time (F-WR-113). So an older change time is accepted on
# the folders these operations renamed or moved, on 3.14, and nowhere else.
# Exit status: 0 equal, 1 differences (printed), 2 usage.

import json
import sys

# manifest attribute names and the letters of refs-ls (spec 006 FR-030)
LETTERS = {"readonly": "R", "hidden": "H", "system": "S", "archive": "A",
           "temporary": "T", "offline": "O", "not_content_indexed": "I",
           "no_scrub_data": "X", "pinned": "P", "unpinned": "U",
           "sparse": "F", "reparse_point": "L", "integrity_stream": "E",
           "directory": "", "normal": ""}

TIME_KEYS = (("creation", "creation"), ("last_write", "last_write"),
             ("change", "change"), ("last_access", "last_access"))


def renamed_paths(ops):
    """Where the paths that OPS renamed or moved are now"""
    now = set()
    for op in ops:
        if op["op"] not in ("rename", "move") or op.get("return") != "ok":
            continue
        src, dst = (op["args"][k].strip("/") for k in ("path", "dst"))
        now = {dst + p[len(src):] if p == src or p.startswith(src + "/")
               else p for p in now} | {dst}
    return now


def main():
    args = sys.argv[1:]
    slack = 0
    ops = []
    while len(args) > 2 and args[0] in ("--dir-time-slack", "--windows-ops"):
        if args[0] == "--windows-ops":
            ops = json.load(open(args[1], encoding="utf-8-sig"))
        else:
            try:
                slack = int(float(args[1]) * 10_000_000)  # FILETIME units
            except ValueError:
                slack = -1
        args = args[2:]
    if len(args) != 2 or slack < 0:
        print("usage: manifest-check.py [--dir-time-slack SECONDS] "
              "[--windows-ops OPS] MANIFEST LISTING")
        return 2
    man = json.load(open(args[0], encoding="utf-8"))
    got = json.load(open(args[1], encoding="utf-8"))
    late = []
    in_row = []
    excl = set(man.get("excluded", []))

    def kept(path):
        return path.split("/")[0] not in excl

    want = {e["path"]: e for e in man["entries"] if kept(e["path"])}
    v1x = str((man.get("volume") or {}).get("refs_version", "")).startswith("1.")
    renamed = set()
    if str((man.get("volume") or {}).get("refs_version", "")) == "3.14":
        renamed = renamed_paths(ops)
    have = {e["path"]: e for e in got if kept(e["path"])}
    diffs = {}

    def diff(field, path, w, h):
        diffs.setdefault(field, []).append(f"{path}: want {w}, got {h}")

    for path in sorted(set(want) - set(have)):
        diff("missing", path, "present", "absent")
    for path in sorted(set(have) - set(want)):
        diff("extra", path, "absent", "present")
    for path in sorted(set(want) & set(have)):
        w, h = want[path], have[path]
        fid = bytes.fromhex(w["file_id"])
        fno = int.from_bytes(fid[8:16], "little")
        did = int.from_bytes(fid[16:24], "little")
        if v1x:      # ReFS 1.x: the directory first (F-V1X-019)
            fno, did = did, fno
        # junctions and directory symlinks are directories (F-NS-009)
        is_dir = w["type"] in ("dir", "junction") or \
            (w["type"] == "symlink" and fno == 0)
        if h.get("error"):
            diff("error", path, 0, h["error"])
            continue
        if (h["type"] == "dir") != is_dir:
            diff("type", path, w["type"], h["type"])
        if h["file_number"] != fno or h["dir_id"] != did:
            diff("file_id", path, (fno, did), (h["file_number"], h["dir_id"]))
        if not is_dir and h["size"] != w["size"]:
            diff("size", path, w["size"], h["size"])
        if h["attributes"] != w["attributes_raw"]:
            diff("attributes", path, hex(w["attributes_raw"]),
                 hex(h["attributes"]))
        if h["link_count"] != w["link_count"]:
            diff("link_count", path, w["link_count"], h["link_count"])
        tag = w["reparse_tag"] or 0
        if isinstance(tag, str):        # the manifests store it as hex
            tag = int(tag, 16)
        if h["reparse_tag"] != tag:
            diff("reparse_tag", path, w["reparse_tag"], h["reparse_tag"])
        names = w.get("attributes") or []
        if not all(n in LETTERS for n in names):
            diff("attribute name", path, names, "a letter for each")
        want_l = "".join(sorted(LETTERS.get(n, "?") for n in names)) or "-"
        text = h.get("attributes_text", "")
        if "+" in text or "".join(sorted(text)) != "".join(sorted(want_l)):
            diff("attributes_text", path, want_l, text)
        rp = h.get("reparse")
        if w.get("link_substitute") is not None:
            got_l = (rp["substitute"], rp["print"], rp["relative"]) \
                if rp else None
            want_t = (w["link_substitute"], w["link_target"],
                      w["link_relative"])
            if got_l != want_t:
                diff("link", path, want_t, got_l)
        elif rp:
            diff("link", path, None, rp)
        want_s = sorted((x["name"], x.get("type") == "$SNAPSHOT", x["size"])
                        for x in w.get("streams") or [])
        got_s = sorted((x["name"], x["snapshot"], x["size"])
                       for x in h.get("streams", []))
        if want_s != got_s:
            diff("streams", path, want_s, got_s)
        for mk, hk in TIME_KEYS:
            if h["times"][hk] != w["times"][mk]:
                ahead = h["times"][hk] - w["times"][mk]
                if is_dir and mk != "creation" and abs(ahead) <= slack:
                    late.append(f"{path}: {mk} {ahead / 1e7:+.3f} s")
                    continue
                if mk == "change" and ahead < 0 and is_dir and path in renamed:
                    in_row.append(f"{path}: change {ahead / 1e7:+.3f} s")
                    continue
                diff("time " + mk, path, w["times"][mk], h["times"][hk])

    n = len(want)
    if late:
        print(f"manifest-check: {len(late)} directory times differ from the "
              "scan, within the slack (F-WR-113)")
        for line in late[:5]:
            print(f"    {line}")
    if in_row:
        print(f"manifest-check: {len(in_row)} renamed folders have the new "
              "change time in the parent's row only (3.14, F-WR-113)")
        for line in in_row[:5]:
            print(f"    {line}")
    if not diffs:
        print(f"manifest-check: {n} entries equal")
        return 0
    for field, lines in sorted(diffs.items()):
        print(f"manifest-check: {len(lines)} x {field}")
        for line in lines[:3]:
            print(f"    {line}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
