#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""identity-check.py - every file of a volume through one mount, and no two
files with one identity.

A mount keeps one inode per file identity. When two different files get the
same identity, every tool that reads them one by one is right and the mount
still serves the data of the first for both. So this check mounts an image
once with refs-fuse, looks up every entry of its manifest first (all inodes
exist together then) and compares after that, in the same mount:

  SHARED   two paths have one inode number, and Windows reported different
           file IDs for them (names of one file have the same)
  SPLIT    two names of one hard-linked file have different numbers
  SIZE     a file's size differs from the manifest's
  HASH     a file's SHA-256 differs from the manifest's
  FILEID   refs-ls shows another file ID than Windows reported
  MISSING  an entry of the manifest is not there
  UNREAD   a file could not be read (encrypted, not supported, damaged)
  NOLIST   not checked: the manifest has no list of files, or not in the
           form of our manifest scan, or the volume is not ReFS

With --reverse the entries are looked up in the opposite order: with a
shared identity the first one looked up wins, so another file is wrong.
Test tooling only; images are read, never written.

usage: identity-check.py [-j JOBS] [--build DIR] [--reverse] [--quiet]
                         [--allow CATEGORY]... IMAGE|DIR...
IMAGE has its manifest next to it (NAME.raw or NAME.vhd and
NAME.manifest.json); a DIR stands for every such pair below it.
Exit status: 0 nothing found but what --allow names, 1 differences, 2 usage
or no image.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

CATEGORIES = ("MOUNT", "SHARED", "SPLIT", "SIZE", "HASH", "FILEID",
              "MISSING", "UNREAD", "NOLIST")


def manifest_of(image):
    return os.path.splitext(image)[0] + ".manifest.json"


def images_below(top):
    for root, dirs, files in os.walk(top, followlinks=True):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(root, f)
            if f.endswith((".raw", ".vhd")) and os.path.exists(manifest_of(p)):
                yield p


def file_id(entry, v1x):
    """(directory, number) of a manifest's file_id (F-NS-020, F-V1X-019)"""
    raw = bytes.fromhex(entry.get("file_id") or "")
    if len(raw) != 24:
        return None
    first = int.from_bytes(raw[8:16], "little")
    second = int.from_bytes(raw[16:24], "little")
    return (first, second) if v1x else (second, first)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def check_ids(tool, image, entries, v1x, found):
    r = subprocess.run([tool, "-R", "--json", image], capture_output=True,
                       check=False)
    try:
        have = {e["path"]: e for e in json.loads(r.stdout.decode("utf-8"))}
    except ValueError:
        found["FILEID"].append(f"refs-ls failed ({r.returncode})")
        return
    for e in entries:
        want, got = file_id(e, v1x), have.get(e["path"])
        if want is None or got is None or got.get("error"):
            continue
        got = (got["dir_id"], got["file_number"])
        if got != want:
            found["FILEID"].append(f"{e['path']}: want {want}, got {got}")


def check_tree(top, entries, found):
    seen = {}
    for e in entries:
        path = os.path.join(top, e["path"])
        try:
            e["st"] = os.lstat(path)
        except OSError as err:
            e["st"] = None
            found["MISSING"].append(f"{e['path']}: {err.strerror}")
            continue
        seen.setdefault(e["st"].st_ino, []).append(e)
    for ino, group in seen.items():
        links = {e.get("file_id") or e["path"] for e in group}
        if len(links) > 1:
            found["SHARED"].append(
                f"inode {ino:#x}: " + ", ".join(e["path"] for e in group))
    names = {}
    for e in entries:
        if e.get("file_id") and e["st"]:
            names.setdefault(e["file_id"], []).append(e)
    for group in names.values():
        if len({e["st"].st_ino for e in group}) > 1:
            found["SPLIT"].append(", ".join(e["path"] for e in group))
    done = 0
    for e in entries:
        if e["type"] != "file" or not e["st"]:
            continue
        path = os.path.join(top, e["path"])
        if e["st"].st_size != e["size"]:
            found["SIZE"].append(
                f"{e['path']}: want {e['size']}, got {e['st'].st_size}")
        if not e.get("sha256"):
            continue
        try:
            got = sha256(path)
        except OSError as err:
            found["UNREAD"].append(f"{e['path']}: {err.strerror}")
            continue
        done += 1
        if got != e["sha256"].lower():
            found["HASH"].append(
                f"{e['path']}: want {e['sha256'][:12]}, got {got[:12]}")
    return done


def unmount(top):
    """Unmount @top. Another process of the machine may look into a new mount
    for a moment (busy), and refs-fuse is waited for without a limit: try
    again, and at last detach it"""
    for _ in range(50):
        if subprocess.run(["fusermount3", "-u", top], check=False,
                          stderr=subprocess.DEVNULL).returncode == 0:
            return
        time.sleep(0.2)
    subprocess.run(["fusermount3", "-u", "-z", top], check=False)


def check_image(image, build, reverse):
    """The differences found in one image, by category, and a summary"""
    found = {c: [] for c in CATEGORIES}
    with open(manifest_of(image), encoding="utf-8-sig") as f:
        man = json.load(f)
    listed = man.get("entries") if isinstance(man, dict) else None
    if not listed or not all("path" in e and "type" in e for e in listed) or \
            (man.get("volume") or {}).get("filesystem", "ReFS") != "ReFS":
        found["NOLIST"].append("no usable list of files")
        return found, "not checked"
    version = str((man.get("volume") or {}).get("refs_version", "?"))
    excluded = set(man.get("excluded") or [])
    entries = [e for e in man["entries"]
               if e["path"].split("/")[0] not in excluded]
    if reverse:
        entries.reverse()
    done = 0
    with tempfile.TemporaryDirectory(prefix="refs-identity-") as tmp:
        top = os.path.join(tmp, "m")
        os.mkdir(top)
        with open(os.path.join(tmp, "log"), "w+", encoding="utf-8",
                  errors="replace") as log:
            with subprocess.Popen([os.path.join(build, "refs-fuse"), "-f",
                                   image, top], stdout=log, stderr=log) as p:
                try:
                    for _ in range(1200):
                        if os.path.ismount(top) or p.poll() is not None:
                            break
                        time.sleep(0.05)
                    if os.path.ismount(top):
                        done = check_tree(top, entries, found)
                    else:
                        log.seek(0)
                        found["MOUNT"].append(log.read(300).strip())
                finally:
                    if os.path.ismount(top):
                        unmount(top)
                    elif p.poll() is None:
                        p.terminate()
    if not found["MOUNT"]:
        check_ids(os.path.join(build, "refs-ls"), image, entries,
                  version.startswith("1."), found)
    return found, f"ReFS {version}, {len(entries)} entries, {done} files read"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-j", type=int, default=4, dest="jobs")
    ap.add_argument("--build", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "../../userspace/build"))
    ap.add_argument("--reverse", action="store_true")
    ap.add_argument("--quiet", action="store_true",
                    help="no line for an image without differences")
    ap.add_argument("--allow", action="append", default=[],
                    choices=CATEGORIES)
    ap.add_argument("image", nargs="+")
    a = ap.parse_args()
    images = []
    for i in a.image:
        images += images_below(i) if os.path.isdir(i) else [i]
    # one volume can be reached by two paths
    images = list({os.path.realpath(i): i for i in images}.values())
    if not images:
        print("identity-check: no image with a manifest")
        return 2
    bad = 0
    total = dict.fromkeys(CATEGORIES, 0)
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        jobs = {pool.submit(check_image, i, a.build, a.reverse): i
                for i in images}
        for job in concurrent.futures.as_completed(jobs):
            image = jobs[job]
            try:
                found, summary = job.result()
            except (OSError, ValueError, KeyError) as err:
                found, summary = {"MOUNT": [repr(err)]}, "not checked"
            fails = [c for c in found
                     if found[c] and c not in a.allow and c != "NOLIST"]
            if found.get("NOLIST"):
                total["NOLIST"] += 1
                print(f"skip {image}: {found['NOLIST'][0]}", flush=True)
                continue
            bad += bool(fails)
            for c, lines in found.items():
                total[c] += bool(lines)
                for line in lines[:5]:
                    print(f"  {c} {image}: {line}")
                if len(lines) > 5:
                    print(f"  {c} {image}: and {len(lines) - 5} more")
            if fails or not a.quiet:
                print(f"{'FAIL' if fails else 'ok'} {image}: {summary}",
                      flush=True)
    print(f"identity-check: {len(images)} images, {bad} failed; images with "
          + ", ".join(f"{c} {n}" for c, n in total.items()))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
