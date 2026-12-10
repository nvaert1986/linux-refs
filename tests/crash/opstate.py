#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Which state of each operation does a crash image show (spec 029 part F).

Usage:
  opstate.py classify --step STEP --ops OPS.json --before MANIFEST|-
              --observed MANIFEST --version 3.4|3.7|3.14
              [--log LOG --cut N] [--json]

STEP is the step file the writer ran (tests/lab/w20/step.py), OPS.json the
executor's record of it (run-step.py --ops-json: per operation the end time in
ns and the result), BEFORE the manifest of the volume before the step (``-``:
empty) and OBSERVED the manifest of the crash image (tests/lab/w20/scan.py on
what refs-extract made of it).  The model of part B gives the tree after each
operation; every path is then compared with all of those states:

  * if the image is exactly the tree after some prefix of the operations,
    that prefix decides every operation (new before it, old after it, either
    when the prefixes that fit disagree); otherwise, per path:
  * an operation is *new* when the path it changes shows the state after it
    or after a later operation, *old* when it shows the state before it or
    before an earlier one, *either* when both fit (a later operation put the
    path back), and *mixed* when the paths it changes disagree or a path
    matches none of the states (half done);
  * a path no operation changes must equal the BEFORE state;
  * an overwrite (open with O_TRUNC, then write: two calls) may also show
    the file emptied and not written yet: that state fits the overwrite
    as either, the operations before it as new and those after as old;
  * with LOG and CUT, an operation *returned* when its end time is before the
    first event the cut dropped; one is *durable* when an fsync of its path,
    or a sync, that returned too comes after it.  A durable operation that
    shows old or mixed, and any mixed operation, fails the check.

Operations that failed in the executor (any result but ok or unsupported) are
not applied by the model.  Named streams are not compared (a POSIX scan has
none).  Python 3 standard library and tests/lab/w20/step.py.  Exit status: 0
no violation, 1 a violation, 2 usage or an unusable input.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "lab", "w20"))
import step as steplib  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import replay  # noqa: E402


# --data-in-place: plain file data is overwritten in place (owner decision
# of 2026-12-06, constitution 2.1.1): a cut may show any mix of old and new
# bytes, so file contents are left out of the states; metadata (type,
# size, attributes, links) stays strictly old or new
DATA_IN_PLACE = False
# --no-readonly: the read-only attribute is not compared (refs-extract, the
# reader crash-run.sh uses, does not carry it into file modes)
NO_READONLY = False


def view(man):
    """path -> comparable tuple of the POSIX-level fields of an entry."""
    members = {}
    for e in man["entries"]:
        if e.get("hardlink_group") is not None:
            members.setdefault(e["hardlink_group"], []).append(e["path"])
    table = {}
    for e in man["entries"]:
        g = e.get("hardlink_group")
        table[e["path"]] = (
            e["type"], e["size"], None if DATA_IN_PLACE else e["sha256"],
            "readonly" in e.get("attributes", []) and not NO_READONLY,
            e.get("link_count", 1),
            tuple(sorted(members[g])) if g is not None else None)
    return table


def op_paths(op):
    """The paths an operation names (the file, and the target of a rename or
    link)."""
    out = []
    for key in ("path", "dst"):
        v = op.get(key)
        if isinstance(v, str):
            out.append(v.lstrip("/").split(":")[0])
    return out


EMPTY_SHA256 = ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b"
                "7852b855")


def trunc_views(step, states):
    """Per overwrite operation i: the tree before it with the file (every
    name of it) emptied, the state between its open with O_TRUNC and its
    write."""
    out = {}
    for i, op in enumerate(step["ops"]):
        if op["op"] != "overwrite":
            continue
        path = op["path"].lstrip("/")
        cur = states[i].get(path)
        if cur is None or cur[0] != "file":
            continue
        v = dict(states[i])
        for m in cur[5] or (path,):
            e = v.get(m)
            if e is not None:
                v[m] = (e[0], 0, None if DATA_IN_PLACE else EMPTY_SHA256,
                        e[3], e[4], e[5])
        out[i] = v
    return out


def build_states(step, before, version, results):
    rules = steplib.RULES[version]()
    model = steplib.load_manifest(before, rules)
    states = [view(model.manifest())]
    for i, op in enumerate(step["ops"]):
        res = results.get(i)
        if res in ("ok", "unsupported", None):
            try:
                model.apply(op)
            except steplib.ModelError as e:
                if res is not None:
                    raise steplib.ModelError("op %d (%s): %s"
                                             % (i, steplib.format_op(op), e))
                # never ran, and an earlier failure made it invalid: no state
        states.append(view(model.manifest()))
    return states


def verdicts(states, observed, between=None):
    """Per operation: (verdict, changed paths); the paths no state explains;
    the untouched paths that differ from the start; the mode used.

    First hypothesis: the image is exactly the tree after some prefix of the
    operations (an ordered, atomic writer).  The prefixes that fit decide
    every operation.  When none fits, every path is compared with all the
    states on its own (operations may be persisted out of order, but none may
    be half done): see the module doc.
    """
    nops = len(states) - 1
    changed_by = {}          # op -> paths it changes
    for i in range(nops):
        for p in set(states[i]) | set(states[i + 1]):
            if states[i].get(p) != states[i + 1].get(p):
                changed_by.setdefault(i, []).append(p)
    prefixes = [k for k in range(nops + 1) if states[k] == observed]
    if prefixes:
        result = []
        for i in range(nops):
            if i not in changed_by:
                verdict = "none"
            elif all(k > i for k in prefixes):
                verdict = "new"
            elif all(k <= i for k in prefixes):
                verdict = "old"
            else:
                verdict = "either"
            result.append((verdict, sorted(changed_by.get(i, []))))
        return result, [], [], "prefix"
    paths = set(observed)
    for s in states:
        paths |= set(s)
    touched = {p for ps in changed_by.values() for p in ps}
    unexplained = []
    path_fit = {}
    for p in sorted(touched):
        fit = [j for j in range(nops + 1) if states[j].get(p) == observed.get(p)]
        # an overwrite under way (its file emptied, not written yet)
        for i, v in (between or {}).items():
            if p in changed_by.get(i, []) and v.get(p) == observed.get(p):
                fit += [i, i + 1]
        path_fit[p] = fit
        if not fit:
            unexplained.append(p)
    drifted = sorted(p for p in paths - touched
                     if states[0].get(p) != observed.get(p))
    result = []
    for i in range(nops):
        kinds = set()
        for p in changed_by.get(i, []):
            fit = path_fit[p]
            if not fit:
                kinds.add("mixed")
            elif min(fit) > i:
                kinds.add("new")
            elif max(fit) <= i:
                kinds.add("old")
            else:
                kinds.add("either")
        if not kinds:
            verdict = "none"
        elif "mixed" in kinds or {"new", "old"} <= kinds:
            verdict = "mixed"
        elif "new" in kinds:
            verdict = "new"
        elif "old" in kinds:
            verdict = "old"
        else:
            verdict = "either"
        result.append((verdict, sorted(changed_by.get(i, []))))
    return result, unexplained, drifted, "paths"


def durable_ops(step, records, returned):
    """Operations covered by a later sync (all) or fsync (same path) that
    returned."""
    covered = set()
    n = len(step["ops"])
    for s, op in enumerate(step["ops"]):
        if s >= len(returned) or not returned[s]:
            continue
        if records.get(s, "ok") != "ok":
            continue
        if op["op"] == "sync":
            covered.update(range(s))
        elif op["op"] == "fsync":
            want = steplib.op_path(op).lstrip("/").split(":")[0]
            for i in range(min(s, n)):
                if want in op_paths(step["ops"][i]):
                    covered.add(i)
    return covered


def classify(step, ops_records, before, observed, version, log=None, cut=None):
    """The report: a dict with per-op lines and the violations."""
    results = {r["index"]: r["return"] for r in ops_records}
    ends = {r["index"]: r["end_ns"] for r in ops_records}
    states = build_states(step, before, version, results)
    seen = view(observed)
    per_op, unexplained, drifted, mode = verdicts(
        states, seen, trunc_views(step, states))

    cut_time = None
    if log is not None and cut is not None and cut < len(log.events):
        cut_time = log.events[cut].time_ns
    returned = []
    for i in range(len(step["ops"])):
        done = i in ends and results.get(i) in ("ok", "unsupported")
        returned.append(bool(done and (cut_time is None or
                                       ends[i] <= cut_time)))
    durable = durable_ops(step, results, returned)

    lines, violations = [], []
    for i, op in enumerate(step["ops"]):
        verdict, paths = per_op[i]
        line = {"index": i, "op": steplib.format_op(op),
                "returned": returned[i], "durable": i in durable,
                "state": verdict, "paths": paths}
        lines.append(line)
        if verdict == "mixed":
            violations.append("op %d (%s): half done, paths %s"
                              % (i, line["op"], ", ".join(paths)))
        elif verdict == "old" and i in durable:
            violations.append("op %d (%s): returned before a sync or fsync "
                              "but is not present" % (i, line["op"]))
    for p in unexplained:
        violations.append("path %s matches no state of the step" % p)
    for p in drifted:
        violations.append("path %s changed but no operation touches it" % p)
    return {"cut": cut, "mode": mode, "ops": lines, "violations": sorted(set(violations)),
            "ok": not violations}


def print_report(rep):
    for line in rep["ops"]:
        print("op %-3d %-48s returned=%-3s durable=%-3s state=%s"
              % (line["index"], line["op"][:48],
                 "yes" if line["returned"] else "no",
                 "yes" if line["durable"] else "no", line["state"]))
    for v in rep["violations"]:
        print("VIOLATION: %s" % v)
    states = {}
    for line in rep["ops"]:
        states[line["state"]] = states.get(line["state"], 0) + 1
    print("summary (%s): %s; %s" % (
        rep["mode"],
        ", ".join("%s %d" % kv for kv in sorted(states.items())),
        "ok" if rep["ok"] else "%d violation(s)" % len(rep["violations"])))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("classify")
    c.add_argument("--step", required=True)
    c.add_argument("--ops", required=True)
    c.add_argument("--before", required=True)
    c.add_argument("--observed", required=True)
    c.add_argument("--version", choices=steplib.VERSIONS, required=True)
    c.add_argument("--log")
    c.add_argument("--cut", type=int)
    c.add_argument("--json", action="store_true")
    c.add_argument("--data-in-place", action="store_true",
                   help="leave file contents out (data overwritten in place)")
    c.add_argument("--no-readonly", action="store_true",
                   help="leave the read-only attribute out")
    args = ap.parse_args(argv)
    global DATA_IN_PLACE, NO_READONLY
    DATA_IN_PLACE = getattr(args, "data_in_place", False)
    NO_READONLY = getattr(args, "no_readonly", False)
    if (args.log is None) != (args.cut is None):
        print("opstate.py: --log and --cut go together", file=sys.stderr)
        return 2
    try:
        step = steplib.read_step(args.step)
        with open(args.ops, encoding="utf-8") as f:
            records = json.load(f)
        with open(args.observed, encoding="utf-8") as f:
            observed = json.load(f)
        log = replay.Log(args.log) if args.log else None
        rep = classify(step, records, args.before, observed, args.version,
                       log, args.cut)
    except (steplib.StepError, steplib.ModelError, replay.LogError,
            OSError, ValueError, KeyError) as e:
        print("opstate.py: %s" % e, file=sys.stderr)
        return 2
    if args.json:
        json.dump(rep, sys.stdout, indent=1)
        print()
    else:
        print_report(rep)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
