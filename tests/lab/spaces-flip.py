#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Damage one copy of a mirror space, and find the copy that verifies (spec 056 T015).

Test tooling for spec 056 TR-003 and the per-copy procedure of FR-030.
Python 3 standard library only; run with `python3 -I`.

  spaces-flip.py flip --map MAP.json --copy N --offset VOLOFF [--byte K] MEMBER...
      Flip (XOR 0xFF) one byte of copy N of the space at byte VOLOFF of the
      virtual disk, plus K (default 0). MEMBER... are COPIES of the pool's
      member images, in the order the map's "member" index counts them.
      Prints the member index and member offset that was changed, and the
      old and new byte.

  spaces-flip.py verify --copies N --cmd TEMPLATE [--timeout S]
      Run TEMPLATE once per copy 0 to N-1 and report which copies pass (exit
      status 0) as JSON. TEMPLATE is a shell-free command line whose words
      may hold {copy} (the copy number); for example
        "refs-info --check /run/spaces/copy{copy}.img"
      after the caller served or copied each copy on its own (for example
      `sspaces-export --copy N`). It only runs the commands; it never
      writes anything itself. Exit status 0 when exactly one copy passes,
      3 when none does, 4 when more than one does.

The map: a JSON list of extents, each
  {"virt": u64, "len": u64, "copy": n, "member": idx, "moff": u64}
meaning: bytes [virt, virt + len) of the virtual disk, copy `copy`, lie at
byte `moff` of member `member`. The caller produces it (from what
linux-storage-spaces' `sspaces-info` shows of the space); this tool parses
no pool metadata and knows nothing about Storage Spaces.

Safety: the tool refuses to write to any path under /mnt/vm/*/cache (the lab
caches hold the original images; work only on copies), to anything that is
not a regular file, and to an offset the map does not cover exactly once
for the copy.
"""
import argparse
import fnmatch
import json
import os
import shlex
import subprocess
import sys

# the second pair: folders of the cache that live on another disk, a symlink
# in their place
CACHE_GLOBS = ("/mnt/vm/*/cache", "/mnt/vm/*/cache/*",
               "/run/media/*/linux-refs-lab", "/run/media/*/linux-refs-lab/*")


class FlipError(Exception):
    """A refusal, with the message for the user."""


def in_cache(path):
    """True when PATH (resolved) lies in the image cache (CACHE_GLOBS)."""
    real = os.path.realpath(path)
    for pattern in CACHE_GLOBS:
        if fnmatch.fnmatch(real, pattern):
            return True
    return False


def load_map(path):
    """Read and check the extent map: a list of dicts with five integers."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list) or not data:
        raise FlipError("the map must be a non-empty JSON list of extents")
    keys = ("virt", "len", "copy", "member", "moff")
    out = []
    for i, e in enumerate(data):
        if not isinstance(e, dict):
            raise FlipError("map entry %d is not an object" % i)
        for k in keys:
            v = e.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise FlipError("map entry %d: %s must be a non-negative integer" % (i, k))
        if e["len"] == 0:
            raise FlipError("map entry %d has length 0" % i)
        out.append({k: e[k] for k in keys})
    return out


def locate(extents, copy, voff):
    """(member, member offset) of virtual byte VOFF of COPY; exactly one extent must cover it."""
    hits = [e for e in extents
            if e["copy"] == copy and e["virt"] <= voff < e["virt"] + e["len"]]
    if not hits:
        raise FlipError("copy %d has no extent at virtual offset %d" % (copy, voff))
    if len(hits) > 1:
        raise FlipError("copy %d has %d extents at virtual offset %d (the map overlaps)"
                        % (copy, len(hits), voff))
    e = hits[0]
    return e["member"], e["moff"] + (voff - e["virt"])


def flip(extents, members, copy, voff):
    """Flip one byte; return a dict describing the change."""
    member, moff = locate(extents, copy, voff)
    if member >= len(members):
        raise FlipError("the map names member %d, but %d member(s) were given"
                        % (member, len(members)))
    path = members[member]
    if in_cache(path):
        raise FlipError("refused: %s lies in a lab cache (/mnt/vm/*/cache); work on a copy" % path)
    if not os.path.isfile(path):
        raise FlipError("refused: %s is not a regular file (only image copies are changed)" % path)
    if moff >= os.path.getsize(path):
        raise FlipError("member %d offset %d is past the end of %s" % (member, moff, path))
    with open(path, "r+b") as f:
        f.seek(moff)
        old = f.read(1)[0]
        new = old ^ 0xFF
        f.seek(moff)
        f.write(bytes([new]))
        f.flush()
        os.fsync(f.fileno())
    return {"copy": copy, "virt": voff, "member": member, "member_path": path,
            "member_offset": moff, "old": old, "new": new}


def verify(copies, template, timeout=3600, runner=subprocess.run):
    """Run TEMPLATE per copy; return the report dict (passing copies listed)."""
    if copies < 1:
        raise FlipError("--copies must be at least 1")
    if "{copy}" not in template:
        raise FlipError("the command template must contain {copy}")
    results = []
    for c in range(copies):
        argv = [w.replace("{copy}", str(c)) for w in shlex.split(template)]
        try:
            r = runner(argv, capture_output=True, text=True, timeout=timeout)
            code = r.returncode
            tail = (r.stdout + r.stderr).strip().splitlines()[-5:]
        except (OSError, subprocess.TimeoutExpired) as e:
            code = None
            tail = [str(e)]
        results.append({"copy": c, "command": argv, "exit_code": code,
                        "passed": code == 0, "output_tail": tail})
    good = [r["copy"] for r in results if r["passed"]]
    return {"copies": copies, "passing": good, "results": results}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="spaces-flip.py",
                                 description="damage one mirror copy; find the copy that verifies")
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("flip", help="flip one byte of one copy (member image copies only)")
    f.add_argument("--map", required=True, help="JSON extent map of the space")
    f.add_argument("--copy", type=int, required=True, help="copy number")
    f.add_argument("--offset", type=int, required=True, help="byte offset in the virtual disk")
    f.add_argument("--byte", type=int, default=0, help="added to --offset (default 0)")
    f.add_argument("members", nargs="+", help="member image copies, in map order")
    v = sub.add_parser("verify", help="run a check per copy, report which pass")
    v.add_argument("--copies", type=int, required=True, help="number of copies")
    v.add_argument("--cmd", required=True, help="command template with {copy}")
    v.add_argument("--timeout", type=int, default=3600, help="seconds per command")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "flip":
            if a.offset < 0 or a.byte < 0 or a.copy < 0:
                raise FlipError("--copy, --offset and --byte must not be negative")
            res = flip(load_map(a.map), a.members, a.copy, a.offset + a.byte)
            print(json.dumps(res))
            return 0
        rep = verify(a.copies, a.cmd, a.timeout)
        print(json.dumps(rep, indent=1))
        if len(rep["passing"]) == 1:
            return 0
        return 3 if not rep["passing"] else 4
    except (FlipError, OSError, ValueError) as e:
        print("spaces-flip.py: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
