#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Linux executor for step files (spec 029, part B).

Usage: run-step.py STEPFILE MOUNTPOINT [--ops-json OUT] [--keep-going]

Applies every operation with plain POSIX calls below MOUNTPOINT and records
index, op, args, start and end time (ns) and the result ("ok", "unsupported"
or an errno name) per operation.  Stops at the first failure unless
--keep-going.  Exit status: 0 all ok or unsupported, 1 a failure, 2 usage.

Named streams have no POSIX call: those ops are recorded "unsupported" (the
ReFS FUSE driver will map them later through ``STREAM_BACKEND``).
"""

import argparse
import ctypes
import errno
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import step as steplib  # noqa: E402

FALLOC_FL_KEEP_SIZE = 0x01
FALLOC_FL_PUNCH_HOLE = 0x02
CHUNK = 1 << 20

# Hook for a later stream mapping: a callable (op, full_path) or None.
STREAM_BACKEND = None


class Unsupported(Exception):
    pass


def write_all(fd, data, off=None):
    view = memoryview(data)
    while view:
        n = os.write(fd, view) if off is None else os.pwrite(fd, view, off)
        view = view[n:]
        if off is not None:
            off += n


def write_stream(fd, seed, path, off, length):
    """Write ``length`` bytes of the lab content stream at file offset off."""
    done = 0
    while done < length:
        n = min(CHUNK, length - done)
        write_all(fd, steplib.stream_bytes(seed, path, off + done, n), off + done)
        done += n


def punch(fd, off, length):
    """Deallocate a range; return False when the filesystem cannot."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        rc = libc.fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                            ctypes.c_longlong(off), ctypes.c_longlong(length))
    except (OSError, AttributeError):
        return False
    return rc == 0


def do_sparse(op, full, notes):
    size = op["size"]
    exists = os.path.lexists(full)
    flags = os.O_WRONLY | (0 if exists else os.O_CREAT | os.O_EXCL)
    fd = os.open(full, flags, 0o644)
    try:
        if exists:
            os.ftruncate(fd, size)
        else:
            write_stream(fd, op["seed"], op["path"], 0, size)
        for off, length in op["zero"]:
            if not punch(fd, off, length):
                notes.append("punch hole unavailable, wrote zeros")
                done = 0
                while done < length:
                    n = min(CHUNK, length - done)
                    write_all(fd, bytes(n), off + done)
                    done += n
    finally:
        os.close(fd)


def do_op(op, mount, notes):
    name = op["op"]
    full = os.path.join(mount, op["path"][1:]) if "path" in op else None
    dst = os.path.join(mount, op["dst"][1:]) if "dst" in op else None
    if "stream" in op:
        if STREAM_BACKEND is None:
            raise Unsupported()
        return STREAM_BACKEND(op, full)
    if name == "mkdir":
        os.mkdir(full)
    elif name == "create":
        fd = os.open(full, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            write_stream(fd, op["seed"], op["path"], 0, op["size"])
        finally:
            os.close(fd)
    elif name == "write":
        fd = os.open(full, os.O_WRONLY)
        try:
            write_stream(fd, op["seed"], op["path"], op["off"], op["len"])
        finally:
            os.close(fd)
    elif name == "append":
        fd = os.open(full, os.O_WRONLY | os.O_APPEND)
        try:
            off = os.fstat(fd).st_size
            done = 0
            while done < op["len"]:
                n = min(CHUNK, op["len"] - done)
                write_all(fd, steplib.stream_bytes(
                    op["seed"], op["path"], off + done, n))
                done += n
        finally:
            os.close(fd)
    elif name == "trunc":
        os.truncate(full, op["size"])
    elif name == "rename":
        os.rename(full, dst)
    elif name == "link":
        os.link(full, dst)
    elif name == "sparse":
        do_sparse(op, full, notes)
    elif name == "setattr":
        mode = os.stat(full).st_mode & 0o7777
        os.chmod(full, mode & ~0o222 if op["readonly"] else mode | 0o200)
    elif name == "settime":
        st = os.stat(full)
        if not os.path.isdir(full) and not st.st_mode & 0o222:
            # as Windows: no time change on a read-only file (the owner may
            # utime it on Linux, so refuse it here)
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), full)
        atime = steplib.parse_time(op["atime"]) if "atime" in op else st.st_atime_ns
        mtime = steplib.parse_time(op["mtime"]) if "mtime" in op else st.st_mtime_ns
        os.utime(full, ns=(atime, mtime))
    elif name == "delete":
        os.unlink(full)
    elif name == "rmdir":
        os.rmdir(full)
    elif name == "fsync":
        fd = os.open(full, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    elif name == "sync":
        os.sync()
    else:
        raise AssertionError(name)


def run(step, mount, keep_going=False):
    """Run all ops; return the list of per-op records."""
    records = []
    for index, op in enumerate(step["ops"]):
        notes = []
        start = time.time_ns()
        try:
            do_op(op, mount, notes)
            result = "ok"
        except Unsupported:
            result = "unsupported"
        except OSError as e:
            result = errno.errorcode.get(e.errno, "errno%s" % e.errno)
        end = time.time_ns()
        rec = {"index": index, "op": op["op"],
               "args": {k: v for k, v in op.items() if k != "op"},
               "start_ns": start, "end_ns": end, "return": result}
        if notes:
            rec["notes"] = sorted(set(notes))
        records.append(rec)
        if result not in ("ok", "unsupported") and not keep_going:
            break
    return records


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("stepfile")
    ap.add_argument("mountpoint")
    ap.add_argument("--ops-json")
    ap.add_argument("--keep-going", action="store_true")
    args = ap.parse_args(argv)
    try:
        step = steplib.read_step(args.stepfile)
    except steplib.StepError as e:
        print("run-step.py: %s" % e, file=sys.stderr)
        return 2
    if not os.path.isdir(args.mountpoint):
        print("run-step.py: not a directory: %s" % args.mountpoint,
              file=sys.stderr)
        return 2
    records = run(step, args.mountpoint, args.keep_going)
    if args.ops_json:
        with open(args.ops_json, "w", encoding="utf-8") as f:
            json.dump(records, f, indent=1)
            f.write("\n")
    failed = [r for r in records if r["return"] not in ("ok", "unsupported")]
    unsupported = sum(1 for r in records if r["return"] == "unsupported")
    print("run-step: %d of %d ops run, %d unsupported, %d failed"
          % (len(records), len(step["ops"]), unsupported, len(failed)))
    for r in failed:
        print("  op %d %s: %s" % (r["index"], r["op"], r["return"]),
              file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
