#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Minimize a failing step of the writer fuzzer (spec 044 FR-018, T014).

Usage:
  wmin.py STEP --image IMG --version V --signature SIG --out DIR
          [--budget SEC] [--profile P] [--fail-at N]

Delta debugging over the operations on the core executor (refs-wstep):
chunks, then single operations; every candidate is passed through the
model of step.py first, which drops operations that became invalid (a
write to a file whose create was removed, a close without its hold) and
gives a refusal that changed its errno its new expect=; a candidate is
kept only when the same failure signature (wfuzz.py: the check and its
first finding) comes back.  Then sizes and lengths are halved while it
still fails.  A cut failure is tried on up to 64 cut points of the
shorter log.  The time budget ends the search; the best step so far is
the result (the original is always kept by the caller).  Writes
OUT/min.step.  Exit status: 0 minimized (or not reducible), 1 the
original does not fail with SIG, 2 usage.
"""

import argparse
import copy
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wfuzz  # noqa: E402

steplib = wfuzz.steplib


def normalize(step, ops):
    """@ops made valid again (None when nothing is left): the model of an
    empty volume, as every fuzz path lies below the step's own folder."""
    model = steplib.Model(steplib.Rules())
    out = []
    for op in ops:
        op = copy.deepcopy(op)
        op.pop("expect", None)
        try:
            pred = model.refusal(op)
        except steplib.ModelError:
            continue
        if pred is not None:
            op["expect"] = pred
        else:
            try:
                model.apply(op)
            except steplib.ModelError:
                continue
        out.append(op)
    for h in sorted(model.handles):
        out.append({"op": "close", "h": h})
    if not out:
        return None
    return dict(step, ops=out)


def minimize(args, step, image, version, profile, fail_at, sig, work,
             budget):
    """The shortest step found within @budget s that fails with @sig, or
    None when the original does not (or a fault run: its event moves)."""
    if fail_at is not None:
        return None
    deadline = time.time() + budget
    a = copy.copy(args)
    if sig.startswith("cut:"):
        a.cuts = 64
    tries = [0]

    def fails(ops):
        if time.time() > deadline:
            return False
        cand = normalize(step, ops)
        if cand is None:
            return False
        tries[0] += 1
        return wfuzz.same_failure(a, cand, image, version, profile, None,
                                  sig, work)

    ops = list(step["ops"])
    if not fails(ops):
        return None
    # ddmin: chunks, then single operations
    n = 2
    while len(ops) >= 2 and time.time() < deadline:
        size = -(-len(ops) // n)
        for i in range(n):
            cand = ops[:i * size] + ops[(i + 1) * size:]
            if cand and fails(cand):
                ops = normalize(step, cand)["ops"]
                n = max(n - 1, 2)
                break
        else:
            if n >= len(ops):
                break
            n = min(len(ops), n * 2)
    # sizes and lengths halved while it fails
    for i in range(len(ops)):
        for key in ("size", "len"):
            while time.time() < deadline and ops[i].get(key, 0) > 1:
                cand = copy.deepcopy(ops)
                cand[i][key] //= 2
                if not fails(cand):
                    break
                ops = normalize(step, cand)["ops"]
                if i >= len(ops):
                    break
            if i >= len(ops):
                break
    return normalize(step, ops)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("stepfile")
    ap.add_argument("--image", required=True)
    ap.add_argument("--version", choices=sorted(steplib.RULES), required=True)
    ap.add_argument("--signature", required=True)
    ap.add_argument("--profile", default="mixed")
    ap.add_argument("--fail-at", type=int)
    ap.add_argument("--budget", type=int, default=600)
    wfuzz.add_sizes(ap)
    args = ap.parse_args(argv)
    args.wstep = wfuzz.wstep_bin(args.wstep)
    os.makedirs(args.out, exist_ok=True)
    step = steplib.read_step(args.stepfile)
    m = minimize(args, step, args.image, args.version, args.profile,
                 args.fail_at, args.signature,
                 os.path.join(args.out, "work"), args.budget)
    if m is None:
        print("wmin: the step does not fail with %s" % args.signature)
        return 1
    with open(os.path.join(args.out, "min.step"), "w",
              encoding="utf-8") as f:
        f.write(steplib.format_step(m))
    print("wmin: %d of %d operation(s) left: %s"
          % (len(m["ops"]), len(step["ops"]),
             os.path.join(args.out, "min.step")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
