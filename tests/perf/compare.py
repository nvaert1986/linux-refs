#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""compare.py - the benchmark's numbers (spec 012 T004): per volume pair,
the factors of the ReFS driver against ntfs3, and the change against a
stored baseline.

Input: listings of tests/kernel/run.sh with {"bench":...} records (the
init's benchmark mode). Records of one volume pair carry the same tag
(the image's base name up to ".refs" or ".ntfs"); bench.sh names them.
Each metric is the median of the runs (three by default), cold and warm
apart. Metrics: mount_ms (cold only), walk_ms, list_ms, seq_ms, rand_ms,
stat_ms (lstat of every file by its path; smaller is better); memory after
the walk (reported, never a target): mem_kb (in use), slab_kb (slab
caches), cache_kb (page cache).

usage: compare.py [--baseline FILE] [--out FILE] [--target 1.5]
                  [--margin 0.10] [--floor-ms 5] LISTING...
Writes a JSON summary to --out (the next baseline); prints a table.

usage: compare.py --write [--baseline FILE] [--out FILE] [--margin 0.10]
                  [--floor-ms 5] RECORDS_OR_SUMMARY...
The write benchmarks (spec 039 FR-006, tests/perf/wbench.sh): its
records.jsonl or summary.json, one row per driver, image and benchmark
(seconds and the slowest call); --baseline a stored write baseline
(tests/perf/baseline/VERSION-write.json, save-baseline.sh --write).
2.1 sets no threshold; the exit status says whether a benchmark is more
than --margin and --floor-ms slower than the baseline (2.2's rule).
Exit status: 0 within the margin against the baseline (or no baseline),
1 a metric of the ReFS driver more than --margin and --floor-ms worse
(a regression must be both: milliseconds of noise are not one), 2 usage.
Test tooling only.
"""
import argparse
import json
import statistics
import sys

METRICS = ("mount_ms", "walk_ms", "list_ms", "seq_ms", "rand_ms", "stat_ms",
           "mem_kb", "slab_kb", "cache_kb")
# memory after the walk: reported, never a target or a regression
MEMORY = ("mem_kb", "slab_kb", "cache_kb")


def records(paths):
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith('{"bench"'):
                    try:
                        yield json.loads(line)
                    except ValueError:
                        pass


def summarise(recs, tags):
    """{tag: {fs: {state: {metric: median}}}}"""
    out = {}
    groups = {}
    for r in recs:
        tag = tags.get(r["bench"], r["bench"])
        groups.setdefault((tag, r["fs"], r["state"]), []).append(r)
    for (tag, fs, state), rs in groups.items():
        m = {}
        for k in METRICS:
            if k == "mount_ms" and state == "warm":
                continue
            # a metric some records lack (an older init) is left out
            if all(k in x for x in rs):
                m[k] = statistics.median(x[k] for x in rs)
        m["runs"] = len(rs)
        out.setdefault(tag, {}).setdefault(fs, {})[state] = m
    return out


def wrecords(paths):
    """The write records of wbench.sh: records.jsonl or summary.json."""
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as f:
            text = f.read()
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict) and doc.get("kind") == "write":
            for drv in ("fuse", "kernel"):
                yield from doc.get(drv, [])
            continue
        for line in text.splitlines():
            if line.startswith('{"driver"'):
                try:
                    yield json.loads(line)
                except ValueError:
                    pass


def wkey(r):
    return (r["driver"], r.get("image", r.get("version", "")), r["bench"])


def write_main(a):
    recs = {wkey(r): r for r in wrecords(a.listings)}
    if not recs:
        print("compare: no write benchmark records")
        return 2
    base = {}
    if a.baseline:
        base = {wkey(r): r for r in wrecords([a.baseline])}
        if not base:
            print("compare: no write records in %s" % a.baseline)
            return 2
    worse = bad = 0
    print("%-6s %-10s %-6s %10s %10s %10s %8s" %
          ("driver", "image", "bench", "seconds", "slowest", "baseline",
           "change"))
    for k in sorted(recs):
        r = recs[k]
        b = base.get(k, {}).get("seconds")
        chg = (r["seconds"] - b) / b if b else None
        if (chg is not None and chg > a.margin and
                1000 * (r["seconds"] - b) > a.floor_ms):
            worse += 1
        if r.get("pathology"):
            bad += 1
        print("%-6s %-10s %-6s %10.3f %10.3f %10s %8s" % (
            k[0], k[1][:10], k[2], r["seconds"], r.get("slowest_call", 0),
            "%.3f" % b if b else "-",
            "%+.0f%%" % (100 * chg) if chg is not None else "-"))
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"kind": "write",
                       "fuse": [recs[k] for k in sorted(recs)
                                if k[0] == "fuse"],
                       "kernel": [recs[k] for k in sorted(recs)
                                  if k[0] == "kernel"],
                       "pathologies": bad}, f, indent=1)
            f.write("\n")
    print("compare: %d benchmark(s) with a pathology, %d more than %d %% "
          "and %.0f ms slower than the baseline" % (
              bad, worse, round(100 * a.margin), a.floor_ms))
    return 1 if worse else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true",
                    help="the write benchmarks (wbench.sh records)")
    ap.add_argument("--baseline")
    ap.add_argument("--out")
    ap.add_argument("--target", type=float, default=1.5)
    ap.add_argument("--margin", type=float, default=0.10)
    # a regression must also be this many ms (owner 2026-11-23): metrics
    # of a few ms vary by more than the margin from run to run
    ap.add_argument("--floor-ms", type=float, default=5.0)
    ap.add_argument("--tags", help="JSON file: serial -> volume pair tag")
    ap.add_argument("listings", nargs="+")
    a = ap.parse_args()
    if a.write:
        return write_main(a)
    tags = json.load(open(a.tags)) if a.tags else {}
    s = summarise(records(a.listings), tags)
    if not s:
        print("compare: no benchmark records")
        return 2
    base = json.load(open(a.baseline)) if a.baseline else {}
    worse = over = 0
    print("%-24s %-5s %-9s %12s %12s %8s %8s" %
          ("volume", "state", "metric", "refs", "ntfs3", "factor", "change"))
    for tag in sorted(s):
        refs = s[tag].get("refs", {})
        ntfs = s[tag].get("ntfs3", {})
        for state in ("cold", "warm"):
            for k in METRICS:
                if k not in refs.get(state, {}):
                    continue
                v = refs[state][k]
                n = ntfs.get(state, {}).get(k)
                fac = v / n if n else None
                b = base.get(tag, {}).get("refs", {}).get(state, {}).get(k)
                chg = (v - b) / b if b else None
                if fac is not None and fac > a.target and k not in MEMORY:
                    over += 1
                if (chg is not None and chg > a.margin and
                        v - b > a.floor_ms and k not in MEMORY):
                    worse += 1
                print("%-24s %-5s %-9s %12.1f %12s %8s %8s" % (
                    tag[:24], state, k, v,
                    "%.1f" % n if n is not None else "-",
                    "%.2f" % fac if fac is not None else "-",
                    "%+.0f%%" % (100 * chg) if chg is not None else "-"))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(s, f, indent=1, sort_keys=True)
            f.write("\n")
    print("compare: %d metric(s) above %.1f x ntfs3, %d more than %d %% "
          "and %.0f ms worse than the baseline" % (
              over, a.target, worse, round(100 * a.margin), a.floor_ms))
    return 1 if worse else 0


if __name__ == "__main__":
    sys.exit(main())
