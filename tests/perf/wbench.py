# SPDX-License-Identifier: GPL-2.0-only
"""wbench.py: the four write benchmarks of spec 039 FR-006 in one folder.

Prints one JSON record per benchmark: its time, the slowest single call
(write, fsync or namespace call) and whether a pathology bound was passed.
Invented data only (a fixed byte pattern).
"""
import argparse
import json
import os
import sys
import time


def run(name, fn, a, base):
    slow = [0.0]

    def call(f, *args):
        t = time.monotonic()
        r = f(*args)
        slow[0] = max(slow[0], time.monotonic() - t)
        return r

    t0 = time.monotonic()
    err = None
    try:
        fn(call, a)
    except OSError as e:
        err = str(e)
    total = time.monotonic() - t0
    rec = dict(base, bench=name, seconds=round(total, 4),
               slowest_call=round(slow[0], 4))
    path = []
    if err:
        rec["error"] = err
        path.append("error")
    if total > a.bench_max:
        path.append("bench over %ss" % a.bench_max)
    if slow[0] > a.call_max:
        path.append("call over %ss" % a.call_max)
    rec["pathology"] = ", ".join(path)
    print(json.dumps(rec), flush=True)
    return not path


def seq(call, a):
    buf = bytes(range(256)) * 4096
    fd = call(os.open, os.path.join(a.dir, "seq"), os.O_CREAT | os.O_WRONLY, 0o644)
    try:
        for _ in range(a.size):
            call(os.write, fd, buf)
        call(os.fsync, fd)
    finally:
        os.close(fd)


def small(call, a):
    os.mkdir(os.path.join(a.dir, "s"))
    buf = b"w" * 4096
    for i in range(a.files):
        fd = call(os.open, os.path.join(a.dir, "s", "f%05d" % i),
                  os.O_CREAT | os.O_WRONLY, 0o644)
        call(os.write, fd, buf)
        os.close(fd)
    call(os.sync)


def storm(call, a):
    d = os.path.join(a.dir, "s")
    for i in range(a.files):
        call(os.rename, os.path.join(d, "f%05d" % i), os.path.join(d, "r%05d" % i))
    for i in range(a.files):
        call(os.unlink, os.path.join(d, "r%05d" % i))
    call(os.rmdir, d)
    call(os.sync)


def fsync_loop(call, a):
    fd = call(os.open, os.path.join(a.dir, "fs"), os.O_CREAT | os.O_WRONLY, 0o644)
    try:
        for i in range(min(a.files, 500)):
            call(os.write, fd, b"%08d\n" % i)
            call(os.fsync, fd)
    finally:
        os.close(fd)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dir", required=True)
    p.add_argument("--driver", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--image", required=True)
    p.add_argument("--size", type=int, default=256, help="MiB")
    p.add_argument("--files", type=int, default=2000)
    p.add_argument("--bench-max", type=float, required=True)
    p.add_argument("--call-max", type=float, required=True)
    a = p.parse_args()
    os.makedirs(a.dir, exist_ok=True)
    base = dict(driver=a.driver, version=a.version, image=a.image,
                size_mib=a.size, files=a.files)
    ok = True
    for name, fn in (("seq", seq), ("small", small), ("storm", storm),
                     ("fsync", fsync_loop)):
        ok = run(name, fn, a, base) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
