#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# listing-compare.py: compare two refs-ls -R --json listings entry by
# entry (spec 041 T035): the replay of an unclean image against Windows'
# own replay of it, read by the same reader. Every field of every path
# must be equal. Test tooling only.
#
# Usage: listing-compare.py OURS.json THEIRS.json
# Exit status: 0 equal, 1 differences (printed), 2 usage.

import json
import sys


def main():
    if len(sys.argv) != 3:
        print("usage: listing-compare.py OURS.json THEIRS.json")
        return 2
    ours = {e["path"]: e for e in json.load(open(sys.argv[1], encoding="utf-8"))}
    theirs = {e["path"]: e for e in json.load(open(sys.argv[2], encoding="utf-8"))}
    missing = sorted(p for p in theirs if p not in ours)
    extra = sorted(p for p in ours if p not in theirs)
    differ = sorted(p for p in ours if p in theirs and ours[p] != theirs[p])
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
    print(f"listing-compare: {len(theirs)} entries equal")
    return 0


if __name__ == "__main__":
    sys.exit(main())
