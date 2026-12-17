#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# listing-compare.py: compare two refs-ls -R --json listings entry by
# entry (spec 041 T035): the replay of an unclean image against Windows'
# own replay of it, read by the same reader. Every field of every path
# must be equal.
#
# --trimmed-alloc FACT: a file whose only difference is an allocated size
# above Windows' while Windows' still holds the file's size (ours keeps
# allocation past the end that Windows trimmed after its replay) is not
# checkable by this oracle: it is listed under FACT, the fact that says
# so, and does not count as a difference. Exit status 3 then, so that the
# caller can require its other checks (the data, refs-info --strict).
# Test tooling only.
#
# Usage: listing-compare.py [--trimmed-alloc FACT] OURS.json THEIRS.json
# Exit status: 0 equal, 1 differences (printed), 2 usage, 3 equal but for
# not checkable allocated sizes.

import json
import sys


def trimmed(o, t):
    """Only the allocated size differs: ours above Windows', and Windows'
    still holds the file's size"""
    keys = set(o) | set(t)
    if any(o.get(k) != t.get(k) for k in keys if k != "alloc_size"):
        return False
    return (o.get("type") == "file" and
            isinstance(o.get("alloc_size"), int) and
            isinstance(t.get("alloc_size"), int) and
            o["alloc_size"] > t["alloc_size"] >= t.get("size", 0))


def main():
    args = sys.argv[1:]
    fact = None
    if len(args) == 4 and args[0] == "--trimmed-alloc":
        fact = args[1]
        args = args[2:]
    if len(args) != 2:
        print("usage: listing-compare.py [--trimmed-alloc FACT] OURS.json THEIRS.json")
        return 2
    ours = {e["path"]: e for e in json.load(open(args[0], encoding="utf-8"))}
    theirs = {e["path"]: e for e in json.load(open(args[1], encoding="utf-8"))}
    missing = sorted(p for p in theirs if p not in ours)
    extra = sorted(p for p in ours if p not in theirs)
    differ = sorted(p for p in ours if p in theirs and ours[p] != theirs[p])
    nocheck = []
    if fact:
        nocheck = [p for p in differ if trimmed(ours[p], theirs[p])]
        differ = [p for p in differ if p not in nocheck]
    for p in missing[:5]:
        print(f"missing: {p}")
    for p in extra[:5]:
        print(f"extra: {p}")
    for p in differ[:5]:
        keys = sorted(k for k in set(ours[p]) | set(theirs[p])
                      if ours[p].get(k) != theirs[p].get(k))
        print(f"differs: {p}: {', '.join(keys)}")
    if missing or extra or differ:
        print(f"listing-compare: {len(missing)} missing, {len(extra)} extra, "
              f"{len(differ)} differ of {len(theirs)} entries")
        return 1
    for p in nocheck[:5]:
        print(f"not checkable ({fact}): {p}: alloc_size "
              f"{ours[p]['alloc_size']}, Windows {theirs[p]['alloc_size']}")
    if nocheck:
        print(f"listing-compare: {len(theirs)} entries equal but for "
              f"{len(nocheck)} not checkable allocated sizes ({fact})")
        return 3
    print(f"listing-compare: {len(theirs)} entries equal")
    return 0


if __name__ == "__main__":
    sys.exit(main())
