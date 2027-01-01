#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Which state of each operation does a crash image show (spec 029 part F).

Usage:
  opstate.py classify --step STEP --ops OPS.json --before MANIFEST|-
              --observed MANIFEST --version 1.1|1.2|3.1|...|3.14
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
not applied by the model, except the first one that found refs-fuse killed: it
was under way and may be there in part.  A file whose create, write, append,
overwrite or truncate ran out of space (ENOSPC) may show any part of it and is
left out, under its later names too (the UNKNOWN lines).  Named streams are not
compared (a POSIX scan has none).  Python 3 standard library and
tests/lab/w20/step.py.  Exit status: 0 no violation, 1 a violation, 2 usage or
an unusable input.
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


def stored(table, path):
    """The name @table has for @path: a step may give a path in another
    case than the folder has it (step.py's fold_name()); @path when it has
    none."""
    if path in table:
        return path
    want = steplib.fold_name(path)
    return next((p for p in table if steplib.fold_name(p) == want), path)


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
        path = stored(states[i], op["path"].lstrip("/"))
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
    return build_history(step, before, version, results)[0]


def file_ids(model, alive, serial):
    """path -> serial number of the file (model node) it names; a node keeps
    its number across renames and moves (@alive keeps the nodes, so no id()
    is used twice)."""
    out = {}
    for path, node in model.walk():
        if node.kind != "file":
            continue
        if id(node) not in serial:
            alive.append(node)
            serial[id(node)] = len(serial)
        out[path[1:]] = serial[id(node)]
    return out


# the operations that may leave a part of their work when the volume is full
SPACE_OPS = ("create", "sparse", "write", "append", "overwrite", "trunc",
             "extend", "falloc")


# what a call gets from a refs-fuse that was killed: the one it had begun, and
# those after it
GONE = ("ECONNABORTED", "ENOTCONN")


class Unknown:
    """The files a call that ran out of space touched.  POSIX does not say
    how much of a refused create, write, append, overwrite or truncate is
    there, so what such a file is from then on is not known, under its later
    names too: classify() leaves these paths out and names them in the
    report."""

    def __init__(self):
        self.folded = {}

    def add(self, path):
        self.folded.setdefault(steplib.fold_name(path), path)

    def has(self, path):
        return steplib.fold_name(path) in self.folded

    def note(self, op, result, tree):
        """Operation @op ended with @result on @tree (a view()); True when
        it names an unknown path, so that the model need not follow it."""
        paths = op_paths(op)
        if result == "ENOSPC" and op["op"] in SPACE_OPS and \
                "stream" not in op:
            p = stored(tree, paths[0])
            for m in (tree[p][5] if p in tree else None) or (p,):
                self.add(m)
        if len(paths) == 2 and result in ("ok", None):
            src, dst = paths
            for a, b in ((src, dst), (dst, src)):
                top = steplib.fold_name(a)
                for f, p in list(self.folded.items()):
                    if f == top or f.startswith(top + "/"):
                        self.add(b + p[len(a):])
                if op["op"] != "move":
                    break               # only an exchange goes both ways
        # a folder with such a file in it: does its rmdir find it empty?
        below = tuple(steplib.fold_name(p) + "/" for p in paths)
        return any(self.has(p) for p in paths) or \
            any(f.startswith(below) for f in self.folded)

    def without(self, tree):
        return {p: e for p, e in tree.items() if not self.has(p)}

    def names(self):
        return sorted(self.folded.values())


def partials(records):
    """The operations refused after their first system call (run-step.py,
    init.c: a sparse file whose zeros were refused is there with its data):
    index -> what took effect, as operations."""
    return {r["index"]: [steplib.parse_line(line.split(), 0, True)
                         for line in r["partial"]]
            for r in records if r.get("partial")}


def build_history(step, before, version, results, unknown=None, partial=None):
    """The tree after each operation (as view()) and, per state, which file
    each path names (file_ids()).  @unknown (an Unknown) gets the files that
    a refused call left in a state not known; @partial: partials()."""
    rules = steplib.RULES[version]()
    model = steplib.load_manifest(before, rules, other_ok=True)
    alive, serial = [], {}
    states = [view(model.manifest())]
    ids = [file_ids(model, alive, serial)]
    for i, op in enumerate(step["ops"]):
        res = results.get(i)
        lost = unknown is not None and unknown.note(op, res, states[-1])
        if res == "unsupported" and op.get("expect"):
            # not tried (a stream too big for an xattr), and to be refused
            pass
        elif res in ("ok", "unsupported", None):
            if res == "ok" and op["op"] == "extend":
                # run-step.py truncates; after a refusal the generator did
                # not expect, the file can be longer than the new size
                op = dict(op, op="trunc")
            try:
                model.apply(op)
            except steplib.ModelError as e:
                if res is not None and not lost:
                    raise steplib.ModelError("op %d (%s): %s"
                                             % (i, steplib.format_op(op), e))
                # never ran, and an earlier failure made it invalid: no state
        elif not lost:
            for done in (partial or {}).get(i, []):
                model.apply(done)
        states.append(view(model.manifest()))
        ids.append(file_ids(model, alive, serial))
    return states, ids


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
    # an overwrite under way whose emptied file was committed (its open
    # with O_TRUNC, then a commit before its write: 3.1/3.2 commit first
    # when the write needs the record the truncate rewrote): the tree
    # after the operations before it, that operation itself "either"
    if prefixes and between:
        prefixes += [i + 1 for i, v in between.items()
                     if v == observed and i + 1 not in prefixes]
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
        if op["op"] in ("sync", "commit"):   # commit: step v2 (spec 044)
            covered.update(range(s))
        elif op["op"] == "fsync":
            want = steplib.fold_name(
                steplib.op_path(op).lstrip("/").split(":")[0])
            for i in range(min(s, n)):
                if want in [steplib.fold_name(p)
                            for p in op_paths(step["ops"][i])]:
                    covered.add(i)
    return covered


PAGE = 4096


def legal_paths(states, ids, between, observed, durable, last):
    """The rule of the unsynced-earlier cuts (owner, 2026-12-12; specs/044
    plan.md Part G): every path of the image must show a state the path legally
    had after an operation that was not durable at the cut.  @last is the
    last state that may be on the disk (the state after the first operation
    that did not return: it may be under way; later ones never started);
    @durable the operations durable at the cut.

    Per path p, the states k from lo(p) (one after the last durable
    operation that changed p or the file it names) to @last are allowed for
    the name: absent where p was absent; for a file, the file F that p
    names in such a state, with a content F had in a state k' from lo(F)
    (one after the last durable operation that changed F's content) to
    @last.  So a name may be newer than the data (rename metadata committed,
    the data of a later write, append or truncate not written back: POSIX
    gives no order between them without fsync), and a rename or move that
    did not return or is not durable may show the source's content at the
    target or the target's own earlier content.  Data not written back may
    also show the file at size 0 or a whole number of pages, no larger than
    F was in the window (037 Open 2, the kernel's writeback granularity);
    only where an operation of the window changed F's content (a file
    whose content was durable before it has no such data), and, unless F
    was made in the window, no smaller than F ever was in it.
    Nothing else: no content of another file, nothing older than a durable
    point, no synced data lost.

    Returns (explained, illegal): lines naming how each path not equal to
    a state of its own path is explained, and the paths no rule explains.
    """
    nst = last + 1
    content = []            # per state: file serial -> (type, size, sha, ro)
    for k in range(nst):
        content.append({f: states[k][p][:4] for p, f in ids[k].items()})
    alt = {}                # serial -> [(k, content)] of overwrites under way
    for i, v in (between or {}).items():
        if i + 1 < nst and i not in durable:
            for p, f in ids[i].items():
                if v.get(p) is not None and v[p] != states[i].get(p):
                    alt.setdefault(f, []).append((i + 1, v[p][:4]))
    lo_path, lo_file = {}, {}
    for i in sorted(durable):
        if i + 1 >= len(states):
            continue
        for p in set(states[i]) | set(states[i + 1]):
            if states[i].get(p) != states[i + 1].get(p) or \
                    ids[i].get(p) != ids[i + 1].get(p):
                lo_path[p] = i + 1
        if i + 1 < nst:
            for f in set(content[i]) | set(content[i + 1]):
                if content[i].get(f) != content[i + 1].get(f):
                    lo_file[f] = i + 1
    paths = set(observed)
    for k in range(nst):
        paths |= set(states[k])
    explained, illegal = [], []
    for p in sorted(paths):
        win = range(min(lo_path.get(p, 0), nst), nst)
        obs = observed.get(p)
        if any(states[k].get(p) == obs for k in win):
            continue                    # a state of its own path
        why = None
        if obs is not None and obs[0] == "file":
            for k in win:
                f = ids[k].get(p)
                if f is None:
                    continue
                lo = lo_file.get(f, 0)
                cands = [(j, content[j][f]) for j in range(lo, nst)
                         if f in content[j]]
                cands += [c for c in alt.get(f, []) if c[0] >= lo]
                hit = [j for j, c in cands if c == obs[:4]]
                if hit:
                    why = ("the content of file %d after op %d, named here "
                           "after op %d" % (f, hit[0] - 1, k - 1))
                    break
                top = max([c[1] for _, c in cands] + [0])
                unwritten = any(c[0] >= lo for c in alt.get(f, [])) or any(
                    f in content[j] and (content[j - 1].get(f) or ())[:3] !=
                    content[j][f][:3] for j in range(lo + 1, nst))
                made = any(f in content[j] and f not in content[j - 1]
                           for j in range(lo + 1, nst))
                low = 0 if made else min([c[1] for _, c in cands] + [top])
                if unwritten and obs[1] >= low and obs[1] % PAGE == 0 and \
                        obs[1] <= (top + PAGE - 1) // PAGE * PAGE and \
                        any(c[3] == obs[3] for _, c in cands):
                    why = ("file %d with its data not written back (%d "
                           "bytes), named here after op %d"
                           % (f, obs[1], k - 1))
                    break
        elif obs is not None:
            if any(states[k].get(p) is not None and
                   states[k][p][:4] == obs[:4] for k in win):
                why = "a %s here after an op not durable" % obs[0]
        if why:
            explained.append("path %s: %s" % (p, why))
        else:
            illegal.append(p)
    return explained, illegal


def classify(step, ops_records, before, observed, version, log=None, cut=None,
             cut_ns=None):
    """The report: a dict with per-op lines and the violations."""
    results = {r["index"]: r["return"] for r in ops_records}
    ends = {r["index"]: r["end_ns"] for r in ops_records}
    # the first operation whose file system was gone was under way when the
    # session was killed: a commit may have some or all of it
    dead = [i for i in sorted(results) if results[i] in GONE]
    if dead:
        results[dead[0]] = None
    unknown = Unknown()
    states, ids = build_history(step, before, version, results, unknown,
                                partials(ops_records))
    states = [unknown.without(s) for s in states]
    ids = [unknown.without(s) for s in ids]
    seen = unknown.without(view(observed))
    cut_time = cut_ns   # a cut of several member logs (spec 056 T016)
    if log is not None and cut is not None and cut < len(log.events):
        cut_time = log.events[cut].time_ns
    returned = []
    for i in range(len(step["ops"])):
        done = i in ends and results.get(i) in ("ok", "unsupported")
        returned.append(bool(done and (cut_time is None or
                                       ends[i] <= cut_time)))
    durable = durable_ops(step, results, returned)
    # an overwrite a later sync covers has its data: emptied is no state
    between = {i: v for i, v in trunc_views(step, states).items()
               if i not in durable}
    per_op, unexplained, drifted, mode = verdicts(states, seen, between)
    # the first operation after the last one that ended before the cut may
    # be under way (whatever it returned); the later ones never started.
    # The operations run one after the other, so one without a record
    # before a later one that ended (a result line the harness did not
    # catch) ended too: build_history() applies it, and it must not end
    # the window of legal states there
    ended = [i for i in ends if i < len(step["ops"]) and
             (cut_time is None or ends[i] <= cut_time)]
    first = max(ended) + 1 if ended else 0
    last = min(first + 1, len(step["ops"]))

    explained, illegal = legal_paths(states, ids, between, seen, durable,
                                     last)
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
        elif verdict == "old" and i in durable and \
                not set(paths) & set(illegal):
            # a later operation, not durable, gives its paths this state
            # too: a name made again whose data is not written back looks
            # as the name's first file did when it was empty
            violations.append("op %d (%s): its paths look older than its "
                              "sync, and legal after a later operation"
                              % (i, line["op"]))
        elif verdict == "old" and i in durable:
            violations.append("op %d (%s): returned before a sync or fsync "
                              "but is not present" % (i, line["op"]))
    for p in unexplained:
        violations.append("path %s matches no state of the step" % p)
    for p in drifted:
        violations.append("path %s changed but no operation touches it" % p)
    rep = {"cut": cut, "mode": mode, "ops": lines,
           "unknown": unknown.names(),
           "violations": sorted(set(violations)), "ok": not violations}
    if violations:
        rep["unsynced"] = {"explained": explained, "illegal": illegal,
                           "ok": not illegal}
    return rep


def print_report(rep):
    for line in rep["ops"]:
        print("op %-3d %-48s returned=%-3s durable=%-3s state=%s"
              % (line["index"], line["op"][:48],
                 "yes" if line["returned"] else "no",
                 "yes" if line["durable"] else "no", line["state"]))
    for p in rep["unknown"]:
        print("UNKNOWN: path %s: a call on it ran out of space" % p)
    for v in rep["violations"]:
        print("VIOLATION: %s" % v)
    u = rep.get("unsynced")
    if u is not None:
        for e in u["explained"]:
            print("UNSYNCED-EARLIER: %s" % e)
        for p in u["illegal"]:
            print("NOT-LEGAL: path %s: no legal state of it" % p)
        print("unsynced-earlier: %s" % (
            "every path legal" if u["ok"] else
            "%d path(s) not legal" % len(u["illegal"])))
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
    c.add_argument("--version", choices=sorted(steplib.RULES), required=True)
    c.add_argument("--log")
    c.add_argument("--cut", type=int)
    c.add_argument("--cut-time", type=int,
                   help="the cut as a time in ns (replay.py cut-members), "
                   "instead of --log and --cut")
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
    if args.cut_time is not None and args.log is not None:
        print("opstate.py: --cut-time or --log/--cut, not both",
              file=sys.stderr)
        return 2
    try:
        step = steplib.read_step(args.step)
        with open(args.ops, encoding="utf-8") as f:
            records = json.load(f)
        with open(args.observed, encoding="utf-8") as f:
            observed = json.load(f)
        log = replay.Log(args.log) if args.log else None
        rep = classify(step, records, args.before, observed, args.version,
                       log, args.cut, args.cut_time)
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
