#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cut a write log at a point and replay it onto a copy of the image.

Spec 029 part F (T025).  Usage:

  replay.py info LOG [--json]
  replay.py points LOG --count K --seed S
  replay.py points LOG --flushes
  replay.py cut IMAGE LOG --out FILE [--cut N] [--seed S]
                          [--loss none|drop|tear] [--force]
  replay.py points-members LOG... (--count K [--seed S] | --flushes)
  replay.py cut-members --images IMG... --logs LOG... --outdir DIR
                        [--cut K] [--seed S] [--loss L] [--force]
(the members modes: one logdev log per member disk of a Storage Spaces
space, cut together by the host clock, spec 056 T016)

LOG is a write log (userspace/refs_wlog.h, tests/crash/README.md) made while a
writer ran on IMAGE; IMAGE must be the image as it was BEFORE that run (the
seed image).  An *event* is a write or a flush (markers are not events); a cut
N keeps the first N events (default: all of them).

The image after a power cut at N: every write before the last flush among the
first N events is applied in order (a flush makes them durable), and so is a
write with the FUA flag.  The writes after that flush are pending: a disk may
have lost or torn any of them and applied the rest in any order.  With
``--loss tear`` (the default) each pending write is, by a seeded generator,
dropped, torn at a sector boundary, or kept whole, and the survivors are
applied in a seeded order; ``--loss drop`` only drops or keeps (in order);
``--loss none`` keeps them all (a prefix).  The same log, N, seed and loss
give the same image, byte for byte (FR-006): the generator is SplitMix64 on
integers, nothing from the Python runtime.

Python 3 standard library only.  Exit status: 0 done, 2 usage or an unusable
log or image.
"""

import argparse
import zlib
import json
import os
import struct
import subprocess
import sys

MAGIC = b"RFSWLOG\x00"
HDR = struct.Struct("<8sIIQQ")
REC = struct.Struct("<BBHIQQII")
T_WRITE, T_FLUSH, T_MARK = 1, 2, 3
F_FUA = 1
MAX_DATA = 64 << 20
M64 = (1 << 64) - 1
LOSSES = ("none", "drop", "tear")


class LogError(Exception):
    """The log is not usable at all (no header, wrong version)."""


def crc32(data, crc=0):
    return zlib.crc32(data, crc) & 0xFFFFFFFF


class Event:
    __slots__ = ("kind", "flags", "off", "len", "time_ns", "data_at", "seq")

    def __init__(self, kind, flags, off, length, time_ns, data_at, seq):
        self.kind = kind
        self.flags = flags
        self.off = off
        self.len = length
        self.time_ns = time_ns
        self.data_at = data_at
        self.seq = seq

    @property
    def is_write(self):
        return self.kind == T_WRITE

    @property
    def fua(self):
        return bool(self.flags & F_FUA)


class Log:
    """A parsed write log: header fields, events, markers, the tail state.

    Records are read until the end of the file or the first record that is
    short, out of sequence or fails its CRC (a writer killed in the middle of
    a record); ``torn_tail`` says which, ``complete`` is False then.
    """

    def __init__(self, path):
        self.path = path
        self.events = []
        self.marks = []         # (events seen before it, time_ns, text)
        self.torn_tail = None
        with open(path, "rb") as f:
            head = f.read(HDR.size)
            if len(head) < HDR.size:
                raise LogError("%s: shorter than the log header" % path)
            magic, ver, sector, size, start = HDR.unpack(head)
            if magic != MAGIC:
                raise LogError("%s: not a write log (bad magic)" % path)
            if ver != 1:
                raise LogError("%s: log version %d, only 1 is known"
                               % (path, ver))
            self.sector = sector
            self.image_size = size
            self.start_ns = start
            self._scan(f)

    def _scan(self, f):
        pos = HDR.size
        seq = 0
        while True:
            raw = f.read(REC.size)
            if not raw:
                return
            if len(raw) < REC.size:
                self.torn_tail = "short record header at byte %d" % pos
                return
            kind, flags, _res, length, off, t, rseq, crc = REC.unpack(raw)
            if kind not in (T_WRITE, T_FLUSH, T_MARK) or length > MAX_DATA \
                    or rseq != seq:
                self.torn_tail = "bad record at byte %d" % pos
                return
            data = f.read(length)
            if len(data) < length:
                self.torn_tail = "short data at byte %d" % pos
                return
            want = crc32(data, crc32(raw[:28]))
            if want != crc:
                self.torn_tail = "bad checksum at byte %d" % pos
                return
            if kind == T_MARK:
                self.marks.append((len(self.events), t,
                                   data.decode("utf-8", "replace")))
            else:
                self.events.append(Event(kind, flags, off, length, t,
                                         pos + REC.size, seq))
            pos += REC.size + length
            seq += 1

    @property
    def complete(self):
        return self.torn_tail is None

    def data(self, ev):
        with open(self.path, "rb") as f:
            f.seek(ev.data_at)
            return f.read(ev.len)

    def barrier(self, n):
        """Index after the last flush among the first n events (0: none)."""
        last = 0
        for i in range(min(n, len(self.events))):
            if self.events[i].kind == T_FLUSH:
                last = i + 1
        return last


class SplitMix64:
    """The seeded generator: SplitMix64, exact on 64-bit integers."""

    def __init__(self, seed):
        self.state = seed & M64

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & M64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        return z ^ (z >> 31)

    def below(self, n):
        return self.next() % n


def cut_seed(seed, n):
    """The generator seed of cut n under run seed ``seed``."""
    g = SplitMix64((seed & M64) ^ ((n * 0xD1B54A32D192ED03) & M64))
    return g.next()


def plan_cut(log, n, seed, loss="tear"):
    """The writes of the image after a cut: ([(off, bytes_to_write, ev)],
    summary).  Durable writes first, in order, then the surviving pending
    writes (torn ones cut short) in the seeded order."""
    if not 0 <= n <= len(log.events):
        raise ValueError("cut %d outside 0..%d" % (n, len(log.events)))
    if loss not in LOSSES:
        raise ValueError("loss must be one of %s" % ", ".join(LOSSES))
    last = log.barrier(n)
    durable, pending = [], []
    for i in range(n):
        ev = log.events[i]
        if not ev.is_write:
            continue
        (durable if i < last or ev.fua else pending).append(ev)
    plan = [(ev.off, ev.len, ev) for ev in durable]
    dropped = torn = 0
    survivors = []
    if loss == "none":
        survivors = [(ev.off, ev.len, ev) for ev in pending]
    else:
        rng = SplitMix64(cut_seed(seed, n))
        sector = log.sector or 512
        for ev in pending:
            u = rng.next()
            kind = u & 3
            if kind == 0:
                dropped += 1
                continue
            keep = ev.len
            if loss == "tear" and kind == 1:
                first = (ev.off // sector + 1) * sector
                cuts = list(range(first, ev.off + ev.len, sector))
                if cuts:
                    keep = cuts[(u >> 8) % len(cuts)] - ev.off
                    torn += 1
            survivors.append((ev.off, keep, ev))
        if loss == "tear":
            for i in range(len(survivors) - 1, 0, -1):
                j = rng.below(i + 1)
                survivors[i], survivors[j] = survivors[j], survivors[i]
    plan.extend(survivors)
    summary = {"cut": n, "events": len(log.events), "seed": seed,
               "loss": loss, "durable_writes": len(durable),
               "pending_writes": len(pending), "dropped": dropped,
               "torn": torn, "applied": len(plan)}
    return plan, summary


def copy_image(src, dst, force=False):
    """Copy an image, sparse and by reflink where the file system can."""
    if os.path.exists(dst) and not force:
        raise FileExistsError("%s exists (use --force)" % dst)
    subprocess.run(["cp", "--sparse=always", "--reflink=auto", "--", src, dst],
                   check=True)
    # cp gives the copy of a read-only seed (a lab capture) its mode
    os.chmod(dst, os.stat(dst).st_mode | 0o600)


def apply_cut(image, log, out, n=None, seed=0, loss="tear", force=False):
    """Make ``out``: ``image`` plus the writes of a cut; return the summary."""
    n = len(log.events) if n is None else n
    plan, summary = plan_cut(log, n, seed, loss)
    size = os.path.getsize(image)
    for off, keep, ev in plan:
        if off + keep > size:
            raise LogError("write at %d+%d is past the end of the image "
                           "(%d bytes): the log belongs to another image"
                           % (off, keep, size))
    copy_image(image, out, force)
    with open(out, "r+b") as f:
        for off, keep, ev in plan:
            f.seek(off)
            f.write(log.data(ev)[:keep])
    return summary


def choose_points(log, count, seed):
    """``count`` distinct cuts in 0..events, ascending, from a seed.

    The whole log is always one; half (rounded down) come from the cuts at a barrier: just before and
    just after each flush, where the commit orders matter; the rest from
    all cuts.  When the log has no more than ``count`` cuts, all of them.
    """
    total = len(log.events) + 1
    if count >= total:
        return list(range(total))
    rng = SplitMix64(seed ^ 0x5DEECE66D)
    chosen = {total - 1}        # the whole log is always one of them
    pool = sorted({k for i, e in enumerate(log.events) if e.kind == T_FLUSH
                   for k in (i, i + 1)} - chosen)
    for i in range(min(count // 2, len(pool))):
        j = i + rng.below(len(pool) - i)
        pool[i], pool[j] = pool[j], pool[i]
        chosen.add(pool[i])
    while len(chosen) < count:      # count < total: this ends
        chosen.add(rng.below(total))
    return sorted(chosen)


class MergedLog:
    """The write logs of the members of one space (spec 056 T016), one
    logdev per member disk, merged by the host clock: event k of the
    merged log is the k-th event of all members in time order (ties by
    member, then by the log's own order).  A cut k keeps, per member, its
    events among the first k: a prefix of every member log, and causally
    consistent, because a write issued after another one completed (a
    data write after its dirty region mark) reaches its logdev later."""

    def __init__(self, paths):
        self.logs = [Log(p) for p in paths]
        merged = []
        for m, log in enumerate(self.logs):
            last = None
            for i, ev in enumerate(log.events):
                if last is not None and ev.time_ns < last:
                    raise LogError("%s: the host clock stepped back at event "
                                   "%d" % (paths[m], i))
                last = ev.time_ns
                merged.append((ev.time_ns, m, i, ev))
        merged.sort(key=lambda t: t[:3])
        self.order = [(m, i) for _, m, i, _ in merged]
        self.events = [ev for _, _, _, ev in merged]

    def counts(self, k):
        """Per member, how many of its events the cut k keeps."""
        n = [0] * len(self.logs)
        for m, _ in self.order[:k]:
            n[m] += 1
        return n

    def cut_time(self, k):
        """The time of the first event the cut drops (None: nothing)."""
        return self.events[k].time_ns if k < len(self.events) else None


def member_seed(seed, m):
    """Each member's losses from its own generator."""
    return (seed ^ ((m + 1) * 0x9E3779B97F4A7C15)) & M64


def cmd_points_members(args):
    ml = MergedLog(args.logs)
    if args.flushes:
        pts = flush_points(ml)
    else:
        pts = choose_points(ml, args.count, args.seed)
    for k in pts:
        print(k)
    return 0


def cmd_cut_members(args):
    if len(args.images) != len(args.logs):
        print("replay.py: one image per member log", file=sys.stderr)
        return 2
    ml = MergedLog(args.logs)
    k = len(ml.events) if args.cut is None else args.cut
    if not 0 <= k <= len(ml.events):
        print("replay.py: cut %d outside 0..%d" % (k, len(ml.events)),
              file=sys.stderr)
        return 2
    os.makedirs(args.outdir, exist_ok=True)
    out = {"cut": k, "events": len(ml.events), "cut_time": ml.cut_time(k),
           "members": []}
    for m, n in enumerate(ml.counts(k)):
        dst = os.path.join(args.outdir, "m%d.raw" % m)
        out["members"].append(apply_cut(args.images[m], ml.logs[m], dst, n,
                                        member_seed(args.seed, m), args.loss,
                                        args.force))
    json.dump(out, sys.stdout)
    print()
    return 0


def cmd_info(args):
    log = Log(args.log)
    flushes = sum(1 for e in log.events if e.kind == T_FLUSH)
    info = {"image_size": log.image_size, "sector": log.sector,
            "events": len(log.events), "writes": len(log.events) - flushes,
            "flushes": flushes, "marks": len(log.marks),
            "bytes_written": sum(e.len for e in log.events if e.is_write),
            "complete": log.complete, "torn_tail": log.torn_tail}
    if args.json:
        json.dump(info, sys.stdout, indent=1)
        print()
    else:
        for k, v in info.items():
            print("%-14s %s" % (k, v))
    return 0


def flush_points(log):
    """One cut just after every flush (each commit's flushed state; spec
    044 FR-027) and the whole log."""
    return sorted({i + 1 for i, e in enumerate(log.events)
                   if e.kind == T_FLUSH} | {len(log.events)})


def cmd_points(args):
    log = Log(args.log)
    if args.flushes:
        pts = flush_points(log)
    elif args.count is None:
        print("replay.py: points needs --count or --flushes", file=sys.stderr)
        return 2
    else:
        pts = choose_points(log, args.count, args.seed)
    for n in pts:
        print(n)
    return 0


def cmd_cut(args):
    log = Log(args.log)
    n = len(log.events) if args.cut is None else args.cut
    if not 0 <= n <= len(log.events):
        print("replay.py: cut %d outside 0..%d" % (n, len(log.events)),
              file=sys.stderr)
        return 2
    summary = apply_cut(args.image, log, args.out, n, args.seed, args.loss,
                        args.force)
    json.dump(summary, sys.stdout)
    print()
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("info", help="what a log holds")
    p.add_argument("log")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("points", help="seeded cut points, one per line")
    p.add_argument("log")
    p.add_argument("--count", type=int)
    p.add_argument("--flushes", action="store_true",
                   help="one cut after every flush (spec 044)")
    p.add_argument("--seed", type=int, default=0)
    p = sub.add_parser("cut", help="the image after a cut")
    p.add_argument("image")
    p.add_argument("log")
    p.add_argument("--out", required=True)
    p.add_argument("--cut", type=int)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--loss", choices=LOSSES, default="tear")
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("points-members",
                       help="cut points of a space's member logs (spec 056)")
    p.add_argument("logs", nargs="+")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--count", type=int)
    g.add_argument("--flushes", action="store_true")
    p.add_argument("--seed", type=int, default=0)
    p = sub.add_parser("cut-members",
                       help="every member image after one cut (spec 056)")
    p.add_argument("--images", nargs="+", required=True)
    p.add_argument("--logs", nargs="+", required=True)
    p.add_argument("--outdir", required=True)
    p.add_argument("--cut", type=int)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--loss", choices=LOSSES, default="tear")
    p.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)
    try:
        return {"info": cmd_info, "points": cmd_points,
                "cut": cmd_cut, "points-members": cmd_points_members,
                "cut-members": cmd_cut_members}[args.cmd](args)
    except (LogError, OSError, subprocess.CalledProcessError) as e:
        print("replay.py: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
