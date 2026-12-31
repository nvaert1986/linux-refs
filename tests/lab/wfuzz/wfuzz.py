#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The writer fuzzer's loop (spec 044 parts C and D).

Usage:
  wfuzz.py run --out DIR --rset DIR [--seconds T | --runs N]
               [--first-seed S] [--workers N] [--profiles LIST]
               [--versions LIST] [--ops N] [--max-size B] [--cuts K]
               [--fault SHARE] [--corpus DIR] [--min-budget SEC]
               [--wstep BIN] [--quick] [--save-final DIR]
  wfuzz.py repro --seed S --rset DIR --out DIR [same sizes as the run]
  wfuzz.py step STEP --image IMG --version V --out DIR [--cuts K]
  wfuzz.py corpus DIR --rset DIR --out DIR
  wfuzz.py list-corpus DIR [--rset DIR]
  wfuzz.py agree --mnt DIR --out DIR [--runs N] [--first-seed S]

Each run: a seed picks the profile and the seed image (the round-trip set
of --rset: VERSION-CLUSTER and mkfs-VERSION-CLUSTER folders with
seed.raw); step.py's v2 generator makes the step (every path below a new
folder wf<seed>); refs-wstep (the core executor, userspace/build,
refs-wstep-asan when built) runs it on an overlay of the seed with the
checks after every commit and K crash cuts.  The verdict, here:

  * every operation ends as the model says (step.py's rules: ok, or the
    refusal's errno, and a refused one leaves the transaction's dirty set
    as it was, FR-013); EOPNOTSUPP where the model says ok is "not
    supported yet" (counted, not applied); ENOSPC only in the fullvol
    profile;
  * after every commit (FR-010): the strict checker without error, the
    reader reads everything, the listing equals the model after the
    operations the commit covers (inside an operation: each of its paths
    in its old or new state, a file's data partly written);
  * after the clean unmount (FR-011): the same, the allocator exact (the
    strict checker on a clean volume), no more leaked clusters than the
    seed;
  * every cut (FR-012): the strict checker without error, the reader, and
    tests/crash/opstate.py (each operation old or new, synced ones new;
    file data by the --data-in-place rule; "prefix" cuts counted, Q-006);
  * a fault run (FR-014): the failing call EIO, every later change EROFS,
    every later commit EIO, the image as kept passes as a cut (the failing
    call was under way there: a commit inside it may be on the disk);
  * no sanitizer report, crash or hang (FR-015).

Fields the model cannot state are not compared (FR-005): step.UNCHECKED.
A failure is minimized (wmin.py's ddmin, --min-budget) and kept in
OUT/failures/<seed>/ with the reproducing command (FR-032).  One line per
run in OUT/runs.tsv, the summary in OUT/summary.txt with the coverage
counts and floors (FR-033: reported, Q-005).  Exit status: 0 no failure,
1 a failure, 2 usage or setup.  Python 3 standard library only.
"""

import argparse
import concurrent.futures
import errno as errnomod
import hashlib
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "tests", "lab", "w20"))
sys.path.insert(0, os.path.join(REPO, "tests", "crash"))
sys.path.insert(0, os.path.join(REPO, "tests", "kernel"))
sys.path.insert(0, HERE)
import step as steplib  # noqa: E402
import opstate  # noqa: E402

PROFILES = ("mixed", "namespace", "data", "streams", "links", "held",
            "fullvol", "journal")
# ReFS 1.x (spec 057 T088): the same but links, which 1.x has not, and the
# names in mixed case twice; named streams on 1.2 only (images()). A run of
# 1.x versions only takes these by default. With --profiles, "names" is
# there for 3.x too
PROFILES_1X = ("mixed", "names", "namespace", "data", "held", "names",
               "streams", "fullvol", "journal")
COMMIT_OPS = ("fsync", "sync", "commit")
DATA_OPS = ("create", "write", "append", "overwrite", "sparse", "stream",
            "extend", "falloc", "trunc")
# floors per kind and version (FR-033, Q-005: reported, not failed)
FLOOR_CORE = 200
WS_CHUNK = 128 << 10


def errname(n):
    if not n:
        return "ok"
    if n == errnomod.EOPNOTSUPP:
        return "EOPNOTSUPP"
    return errnomod.errorcode.get(n, "E%d" % n)


# ---------------------------------------------------------------------------
# flat form (tests/kernel/step-flat.py)
# ---------------------------------------------------------------------------

def flat_lines(step):
    sys.argv = ["step-flat.py"]
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "stepflat", os.path.join(REPO, "tests", "kernel", "step-flat.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = []
    for op in step["ops"]:
        out.append("\t".join(str(f) for f in mod.flat(op, core=True)))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# views and comparisons
# ---------------------------------------------------------------------------

FT_UNIX = 116444736000000000


def iso_ft(text):
    return steplib.parse_time(text) // 100 + FT_UNIX


def model_view(model, orig):
    """path -> fields of the model's tree (the volume's view: names of
    pending deletes included).  @orig: id(node) -> times of the seed."""
    counts, members = {}, {}
    for path, node in model.walk():
        counts[id(node)] = counts.get(id(node), 0) + 1
        members.setdefault(id(node), []).append(path[1:])
    out = {}
    windows = isinstance(model.rules, steplib.WindowsRules)
    for path, node in model.walk():
        p = path[1:]
        if getattr(node, "other", False):
            out[p] = {"type": "other"}
            continue
        e = {"type": node.kind}
        if node.kind == "file":
            e.update(size=node.blob.size, sha256=node.blob.sha256(),
                     readonly=node.readonly, hidden=node.hidden,
                     system=node.system, link_count=counts[id(node)],
                     links=sorted(members[id(node)])
                     if counts[id(node)] > 1 else None,
                     streams=[(n, b.size, b.sha256())
                              for n, b in sorted(node.streams.items())])
        if windows:
            e["times"] = {f: node.times.get(f, "keep")
                          for f in steplib.TIME_FIELDS}
            e["orig"] = orig.get(id(node))
        out[p] = e
    return out


def listing_view(man):
    groups = {}
    for e in man["entries"]:
        g = e.get("hardlink_group")
        if g is not None:
            groups.setdefault(g, []).append(e["path"])
    out = {}
    for e in man["entries"]:
        if e["type"] == "other":
            out[e["path"]] = {"type": "other"}
            continue
        v = {"type": e["type"]}
        if e["type"] == "file":
            dos = e.get("dos", 0)
            g = e.get("hardlink_group")
            v.update(size=e["size"], sha256=e["sha256"],
                     readonly="readonly" in e.get("attributes", []),
                     hidden=bool(dos & 2), system=bool(dos & 4),
                     link_count=e.get("link_count", 1),
                     links=sorted(groups[g]) if g is not None else None,
                     # the model sorts by name; the record holds the
                     # rows in key order (a seed Windows wrote, 64 KiB
                     # c37: "notes" before "labnote")
                     streams=sorted((s["name"], s["size"], s["sha256"])
                                    for s in e.get("streams", [])))
        v["times"] = e.get("times")
        out[e["path"]] = v
    return out


FIELDS = ("type", "size", "sha256", "readonly", "hidden", "system",
          "link_count", "links", "streams")


def entry_diff(want, got, partial=False):
    """The first differing field of one path: (field, want, got) or None.
    @partial: a file of a data operation under way (size, data and
    streams free)."""
    for f in FIELDS:
        if partial and f in ("size", "sha256", "streams"):
            continue
        if want.get(f) != got.get(f):
            return f, want.get(f), got.get(f)
    tw, tg = want.get("times"), got.get("times")
    if tw and tg:
        orig = want.get("orig")
        for f, rule in sorted(tw.items()):
            g = tg.get(f)
            if rule.startswith("value:"):
                if g != iso_ft(rule[6:]):
                    return "times." + f, rule, g
            elif rule == "keep" and orig is not None:
                if g != orig[f]:
                    return "times." + f, "keep %d" % orig[f], g
            elif rule == "set" and orig is not None and not partial:
                if g == orig[f]:
                    return "times." + f, "changed", g
    return None


def compare_views(want, got, before=None, data_paths=()):
    """Differences between the model (@want) and a listing (@got) as
    (path, field, want, got).  With @before (the model before an
    operation under way, @want after it): a path may show either state,
    and a file of @data_paths its data partly written."""
    diffs = []
    for p in sorted(set(want) | set(got) | set(before or {})):
        w, g = want.get(p), got.get(p)
        if before is not None:
            b = before.get(p)
            if w == b:
                pass
            elif g is None and (w is None or b is None):
                continue
            elif g is not None:
                cands = [x for x in (b, w) if x is not None]
                if any(entry_diff(x, g) is None for x in cands):
                    continue
                if p in data_paths and any(
                        entry_diff(x, g, True) is None for x in cands):
                    continue
        if w is None and g is None:
            continue
        if w is None:
            diffs.append((p, "extra", None, g.get("type")))
        elif g is None:
            diffs.append((p, "missing", w.get("type"), None))
        else:
            d = entry_diff(w, g)
            if d:
                diffs.append((p,) + d)
    return diffs


# ---------------------------------------------------------------------------
# one run
# ---------------------------------------------------------------------------

class LogStub:
    """opstate.py's view of the write log: event i at time i."""

    class Ev:
        __slots__ = ("time_ns",)

        def __init__(self, t):
            self.time_ns = t

    def __init__(self, n):
        self.events = [LogStub.Ev(i) for i in range(n)]


def wstep_stale(userspace, name):
    """True when userspace/build/NAME is older than its sources (make -q:
    exit 0 up to date, 1 to be rebuilt).  The 2.2 gate's write part ran
    a refs-wstep-asan built before the 044 F5 fix: make tools rebuilt
    refs-wstep only, and the stale ASan build, preferred below, failed
    corpus step 0003 with the old EIO."""
    try:
        r = subprocess.run(["make", "-q", "-C", userspace,
                            "build/" + name],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    except OSError as e:
        raise SystemExit("wfuzz: make -q %s: %s" % (name, e))
    if r.returncode not in (0, 1):
        raise SystemExit("wfuzz: make -q %s: exit %d" % (name,
                                                         r.returncode))
    return r.returncode == 1


def wstep_bin(arg=None, repo=REPO):
    """--wstep as given, else userspace/build's refs-wstep-asan when built,
    else refs-wstep.  A build older than the code is refused, not run (a
    verdict on old code is no verdict on this tree)."""
    if arg:
        return arg
    u = os.path.join(repo, "userspace")
    for name in ("refs-wstep-asan", "refs-wstep"):
        path = os.path.join(u, "build", name)
        if not os.access(path, os.X_OK):
            continue
        if wstep_stale(u, name):
            raise SystemExit("wfuzz: %s is older than the code: "
                             "make -C userspace build/%s (or remove it)"
                             % (path, name))
        return path
    raise SystemExit("wfuzz: no refs-wstep (make -C userspace tools)")


def execute(wstep, image, flat, out, cuts, cut_seed, fail_at=None,
            timeout=600, extra=(), version=None):
    """refs-wstep on one step; (exit code, stderr text, seconds)."""
    argv = [wstep, "--image", image, "--ops", flat, "--out", out,
            "--every-commit", "--cuts", str(cuts), "--cut-seed",
            str(cut_seed)]
    if fail_at is not None:
        argv += ["--fail-at", str(fail_at)]
    elif version in steplib.V1X_VERSIONS and cut_seed % 3 == 0:
        # the row counts Windows leaves (F-V1X-045 (b)): no finding, no change
        argv += ["--low-rows", str(cut_seed)]
    argv += list(extra)
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=0")
    env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
    t0 = time.time()
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           errors="replace", timeout=timeout, env=env)
        return p.returncode, p.stderr, time.time() - t0
    except subprocess.TimeoutExpired as e:
        return None, (e.stderr or b"").decode("utf-8", "replace") \
            if isinstance(e.stderr, bytes) else (e.stderr or ""), \
            time.time() - t0


def sanitizer_sig(text):
    """The kind and top frame of a sanitizer report, or None."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        kind = None
        if "ERROR: AddressSanitizer" in line:
            kind = "asan:" + line.split("AddressSanitizer:")[1].split()[0]
        elif "ERROR: LeakSanitizer" in line:
            kind = "leak"
        elif "runtime error:" in line:
            kind = "ubsan:" + line.split("runtime error:")[1].strip()[:40]
        if kind:
            for f in lines[i + 1:i + 40]:
                f = f.strip()
                if f.startswith("#") and " in " in f and \
                        "__asan" not in f and "__interceptor" not in f:
                    return "%s@%s" % (kind, f.split(" in ")[1].split()[0])
            return kind
    return None


class Verdict:
    def __init__(self):
        self.failures = []      # (signature, text)
        self.notes = {}
        self.cover = {}         # coverage counts
        self.refused = 0
        self.unsupported = 0
        self.nospace = 0
        self.prefix_cuts = 0
        self.commits = 0
        self.cuts = 0

    def fail(self, sig, text):
        self.failures.append((sig, text))

    def count(self, key, n=1):
        self.cover[key] = self.cover.get(key, 0) + n

    @property
    def ok(self):
        return not self.failures

    @property
    def signature(self):
        return self.failures[0][0] if self.failures else None


def errno_check(step, version, before, results, profile="mixed",
                notes=None, partial=None):
    """The errno rule of a run of another executor (refs-fuse, the kernel:
    spec 044 FR-003, FR-009): @results maps an operation's index to "ok",
    "unsupported" or an errno name; the model of @before (a manifest)
    follows the operations that worked, and of a refused one what took effect
    (@partial: opstate.partials()).  Returns the mismatches as text
    lines (empty: every operation ended as the rules say).  An operation
    the model cannot follow (an earlier unsupported operation changed
    what it meets, or a case the model leaves out: a held linked file, the
    time change of a read-only file) ends the check without a mismatch,
    as judge() does; the reason goes to @notes (a list) if given."""
    model = steplib.load_manifest(before, steplib.RULES[version](),
                                  other_ok=True)
    out = []
    unknown = opstate.Unknown()     # files a full volume left half written
    for i, op in enumerate(step["ops"]):
        got = results.get(i)
        if got is None:
            break
        if profile == "fullvol" and unknown.note(
                op, got, opstate.view(model.manifest())
                if got == "ENOSPC" else {}):
            try:
                if got == "ok" and model.refusal(op) is None:
                    model.apply(op)
            except steplib.ModelError:
                pass
            continue
        if got in ("ENOTSUP", "unsupported"):
            got = "EOPNOTSUPP"
        try:
            pred = model.refusal(op)
        except steplib.ModelError as e:
            # a close (or a write through it) of a handle whose hold was
            # refused: nothing was open
            if got == "EBADF" and "handle" in str(e):
                continue
            if notes is not None:
                notes.append("op %d (%s): the model cannot follow: %s"
                             % (i, steplib.format_op(op), e))
            break
        if got == "ok" and pred is None:
            model.apply(op)
        elif got == "EOPNOTSUPP" or got == pred:
            for done in (partial or {}).get(i, []):
                model.apply(done)
        elif got == "EACCES" and model.last_rule == "ro_write":
            # a caller without CAP_DAC_OVERRIDE: the VFS refuses the open
            # for writing by the mode (no write bit, 037 FR-014) first
            continue
        elif got == "ENOSPC" and profile == "fullvol":
            continue    # the drivers look at the space before the rules
        elif got == "EPERM" and model.last_rule == "reparse1x":
            # refs-fuse takes a reparse point from uid 0 only (051 FR-010)
            # and looks at that first
            continue
        else:
            out.append("op %d (%s): %s, the rules give %s (%s)"
                       % (i, steplib.format_op(op), got, pred or "ok",
                          model.last_rule if pred else "-"))
            if got == "ok":
                break       # the model cannot follow a change it refuses
    return out


def strict_sig(where, chk):
    first = chk.get("first") or ""
    if first.startswith("strict "):
        return "strict:%s:%s" % (where, first.split()[1])
    if first.startswith("reader:"):
        return "reader:%s" % where
    return "open:%s" % where


def check_image(v, where, line, leaks_max=None):
    chk = line["check"]
    if not chk.get("opened"):
        v.fail("open:%s" % where, "%s: %s" % (where, chk.get("first")))
        return False
    if chk.get("errors"):
        v.fail(strict_sig(where, chk), "%s: %d strict error(s), first: %s"
               % (where, chk["errors"], chk.get("first")))
        return False
    if chk.get("read_errors"):
        v.fail("reader:%s" % where, "%s: %d read error(s), first: %s"
               % (where, chk["read_errors"], chk.get("first")))
        return False
    if leaks_max is not None and chk.get("leaks", 0) > leaks_max:
        v.fail("leak:%s" % where, "%s: %d leaked cluster runs, the seed "
               "has %d (F-WR-038)" % (where, chk["leaks"], leaks_max))
        return False
    return True


def unclean_marks(v, version, lines, recs, events, fault):
    """The mark of a 1.x volume (spec 057 CR-2, F-V1X-028; the payload words
    of the newest checkpoint, as refs-wstep's "clean" tells them): unclean
    after every commit and in every cut from the first commit to the
    unmount, clean at the end of the log. 3.x has a log and its own rule."""
    if version not in steplib.V1X_VERSIONS:
        return
    first = min((c["events"] for c in lines if c["kind"] == "commit"),
                default=None)
    last = recs[-1]["end_ns"] if recs else 0
    for c in lines:
        clean = c["check"].get("clean")
        if not c["check"].get("opened"):
            continue
        if c["kind"] == "commit" and clean:
            v.fail("payload:commit", "commit %d: the newest checkpoint has "
                   "the clean payload (CR-2)" % c["n"])
        if c["kind"] != "cut" or first is None or c["n"] < first:
            continue
        if clean and c["n"] <= last:
            v.fail("payload:cut", "cut %d: after the first commit (event "
                   "%d) and before the unmount (event %d) the newest "
                   "checkpoint has the clean payload (CR-2)"
                   % (c["n"], first, last))
        elif not clean and not fault and c["n"] >= events:
            v.fail("payload:cut", "cut %d: the whole log with the unmount, "
                   "and no clean payload (CR-2)" % c["n"])


def without_other(man):
    return dict(man, entries=[e for e in man["entries"]
                              if e["type"] != "other"])


# the versions whose pages stay in container 0 (refs_alloc_open())
OLD_VERSIONS = ("3.1", "3.2", "3.3")


def op_names(model, op):
    """The paths of an operation, as the folders have the names now."""
    return {model.stored(p)[1:] for p in (op.get("path"), op.get("dst"))
            if p}


def new_file(model, op):
    """Does the operation make its file (nothing has the name yet)?"""
    try:
        parent, name = model.split(op["path"])
    except (steplib.Refused, steplib.ModelError):
        return False
    return model.child(parent, name) is None


def cont0(got, rec, version):
    """An ENOSPC of the 3.1 to 3.3 page rule (refs-wstep's "why":
    "cont0": container 0 has no room for the pages)."""
    return got == errnomod.ENOSPC and rec.get("why") == "cont0" and \
        version in OLD_VERSIONS


def fault_behind(ops, recs):
    """The call with the write error in the commit behind it, or None. A
    commit at a bound has no answer of its own: the call is ok and the next
    one gets EROFS, with no EIO before it (ws_post(); wfuzz seed 58100448)."""
    for i, rec in enumerate(recs):
        if rec["errno"] == errnomod.EIO:
            return None
        if rec["errno"] == errnomod.EROFS:
            while i and ops[i - 1]["op"] == "close":
                i -= 1
            return i - 1 if i and recs[i - 1]["errno"] == 0 else None
    return None


def judge(step, version, profile, run_dir, fault=False):
    """The verdict of one executed run (the outputs in @run_dir)."""
    v = Verdict()
    with open(os.path.join(run_dir, "ops.json"), encoding="utf-8") as f:
        recs = json.load(f)
    lines = []
    with open(os.path.join(run_dir, "checks.jsonl"), encoding="utf-8") as f:
        for raw in f:
            raw = raw.strip()
            if raw:
                lines.append(json.loads(raw))
    with open(os.path.join(run_dir, "result.json"), encoding="utf-8") as f:
        result = json.load(f)
    v.notes["result"] = result
    before = next(x for x in lines if x["kind"] == "before")
    if not before["manifest"]:
        v.fail("seed", "the seed does not read: %s"
               % before["check"].get("first"))
        return v
    seed_leaks = before["check"].get("leaks", 0)
    rules = steplib.RULES[version]()
    model = steplib.load_manifest(before["manifest"], rules, other_ok=True)
    orig = {}
    times_of = {e["path"]: e.get("times") for e in
                before["manifest"]["entries"]}
    for path, node in model.walk():
        if times_of.get(path[1:]):
            orig[id(node)] = times_of[path[1:]]
    commits = {}
    for x in lines:
        if x["kind"] == "commit":
            commits.setdefault(x["op"], []).append(x)
    ops = step["ops"]
    results = {}
    poisoned = False
    diverged = None
    under_way = None
    behind = fault_behind(ops, recs) if fault else None
    for i, op in enumerate(ops):
        rec = recs[i] if i < len(recs) else None
        got = rec["errno"] if rec else None
        kind = steplib.op_kind(op)
        # the commits inside this operation
        cl = commits.get(i, [])
        pre = model_view(model, orig) if cl else None
        named = op_names(model, op) if cl else set()
        short = set()       # the new file of a call refused for space
        if rec is None:
            break
        results[i] = errname(got)
        if poisoned:
            want = 0 if op["op"] == "close" else \
                errnomod.EIO if op["op"] in COMMIT_OPS else errnomod.EROFS
            # a close whose hold came after the error: nothing was open
            if op["op"] == "close" and got == errnomod.EBADF:
                continue
            if got != want:
                v.fail("fault:%s:%s" % (kind, errname(got)),
                       "op %d (%s) after the write error: %s, want %s "
                       "(038 FR-006)" % (i, steplib.format_op(op),
                                         errname(got), errname(want)))
            continue
        if fault and (got == errnomod.EIO or i == behind):
            poisoned = True
            v.notes["poisoned_at"] = i
            # the failing call was under way at the fault, as at a crash:
            # a commit inside it (a data call past the session's bound,
            # Q-006) may be on the disk before the failed write, so the
            # cuts may show it old, new or cut short (wfuzz seed
            # 10001381: a sparse extend committed, its zeros failed)
            if diverged is None:
                try:
                    if model.refusal(op) is None:
                        under_way = i
                except steplib.ModelError:
                    pass
            continue
        if diverged is None:
            try:
                pred = model.refusal(op)
            except steplib.ModelError as e:
                diverged = "op %d (%s): %s" % (i, steplib.format_op(op), e)
                pred = "?"
        else:
            pred = "?"
        if pred == "?":
            # the model cannot follow (an earlier unsupported operation
            # changed what this one meets): no per-op verdict from here
            if got == 0:
                v.notes.setdefault("unfollowed", 0)
                v.notes["unfollowed"] += 1
            continue
        if pred is not None:
            rule = model.last_rule
            if got and errname(got) == pred or \
                    got == errnomod.EOPNOTSUPP or \
                    cont0(got, rec, version) or \
                    (got == errnomod.ENOSPC and profile == "fullvol" and
                     (pred in ("EOPNOTSUPP", "EFBIG") or
                      rule in ("badname", "link34", "busy_hidden"))):
                # EOPNOTSUPP: refused as not supported yet before the
                # rule's own check (a folder move, 034): still no change.
                # ENOSPC for container 0 on 3.1 to 3.3: the writer's
                # room check comes before every change, the rule's own
                # check too (refs_wsess_check(); wfuzz seed 10000048, a
                # bad name on a nearly full container 0): no change either.
                # The same check on a full volume, before the refusal of
                # what the version has not (1.x, wfuzz seeds 57002015 and
                # 57010120), of a bad name, of a second name on 3.4 and of
                # a name whose deleted file is still open (3.x, wfuzz seeds
                # 130000044, 130000068 and 160000055)
                if errname(got) == pred:
                    v.refused += 1
                    v.count("refuse:" + rule)
                elif got == errnomod.ENOSPC:
                    v.nospace += 1
                    v.count("nospace-cont0:" + kind)
                else:
                    v.unsupported += 1
                    v.count("unsupported:" + kind)
                if rec.get("dirty"):
                    v.fail("dirty:%s" % rule,
                           "op %d (%s): refused with %s but the open "
                           "transaction changed (FR-013)"
                           % (i, steplib.format_op(op), pred))
            else:
                v.fail("errno:%s:%s:%s" % (kind, pred, errname(got)),
                       "op %d (%s): the rules give %s (%s), the writer %s"
                       % (i, steplib.format_op(op), pred, rule,
                          errname(got)))
                if got == 0:
                    diverged = "op %d succeeded against the rules" % i
            pred_ok = False
        else:
            pred_ok = True
        if pred_ok and got == 0:
            model.apply(op)
            v.count("kind:" + kind)
        elif pred_ok and got == errnomod.EOPNOTSUPP:
            v.unsupported += 1
            v.count("unsupported:" + kind)
            # the zeros of a new file refused: it went again (op_sparse())
            if op["op"] == "sparse" and new_file(model, op):
                short = named
                steplib.touch(model.split(op["path"])[0], steplib.DIR_TIMES,
                              "any")
        elif pred_ok and cont0(got, rec, version):
            # (before the fullvol rule below: wfuzz seed 10000398, a
            # fullvol run on 3.1-cont0)
            # 3.1 to 3.3: pages stay in container 0
            # (F-WR-130 follow-up): each call of the writer is refused
            # before any change. A data operation is several calls
            # (refs_wstep.c: create, then its data, then the remove of
            # the new file; overwrite's truncate, then the data; a data
            # call in parts with a commit between): refused in a later
            # call, the earlier calls' changes stay or show in a commit
            # inside it (wfuzz seeds 10000123, 10000135: an empty new
            # file, a truncated one), as open(O_TRUNC) then a write with
            # ENOSPC in any file system. A create removes its new file
            # again, but its folder keeps the times of both changes
            # (wfuzz seed 10001162). The model does not follow those
            # partial changes: no model check from here (the image checks
            # of the cuts and the unmount stay)
            v.nospace += 1
            v.count("nospace-cont0:" + kind)
            if op["op"] in DATA_OPS and (rec.get("dirty") or cl):
                v.count("nospace-cont0-partial:" + kind)
                if diverged is None:
                    diverged = ("op %d (%s): refused for container 0 in a "
                                "later call of it" %
                                (i, steplib.format_op(op)))
            elif rec.get("dirty"):
                v.fail("dirty:cont0",
                       "op %d (%s): refused for container 0 but the open "
                       "transaction changed" % (i, steplib.format_op(op)))
        elif pred_ok and got == errnomod.ENOSPC and profile == "fullvol" \
                and op["op"] in DATA_OPS + ("mkdir", "link", "hold"):
            v.nospace += 1
            v.count("nospace:" + kind)
            # A commit inside the call, to get back what a commit frees,
            # shows what it did so far. A new file goes again with the
            # refusal (op_create(), op_sparse()); a file that was there
            # keeps the part the model does not follow: no model check
            # from here, as for container 0 above
            if op["op"] in ("create", "sparse") and new_file(model, op):
                short = named
                # but its folder keeps the times of both changes (wfuzz
                # seed 57100372)
                steplib.touch(model.split(op["path"])[0], steplib.DIR_TIMES,
                              "any")
            elif op["op"] in DATA_OPS and (rec.get("dirty") or cl):
                v.count("nospace-partial:" + kind)
                if diverged is None:
                    diverged = ("op %d (%s): no space in a later call of it"
                                % (i, steplib.format_op(op)))
        elif pred_ok:
            v.fail("errno:%s:ok:%s" % (kind, errname(got)),
                   "op %d (%s): the rules give ok, the writer %s"
                   % (i, steplib.format_op(op), errname(got)))
            results[i] = errname(got)
        # the commits during it (FR-010)
        for c in cl:
            v.commits += 1
            if not check_image(v, "commit", c):
                continue
            if diverged is not None or not c["manifest"]:
                continue
            got_v = listing_view(c["manifest"])
            if short:
                got_v = {p: x for p, x in got_v.items() if p not in short or
                         p in pre or x["type"] != "file" or
                         x["size"] > op["size"]}
            if op["op"] in COMMIT_OPS:
                diffs = compare_views(pre, got_v)
            else:
                post = model_view(model, orig)
                paths = named | op_names(model, op)
                # every name of a linked file changes with it
                for p in list(paths):
                    for x in (post.get(p), pre.get(p)):
                        if x and x.get("links"):
                            paths.update(x["links"])
                data = paths if op["op"] in DATA_OPS else set()
                diffs = compare_views(post, got_v, pre, data)
            if diffs:
                p, field, w, g = diffs[0]
                v.fail("model:commit:%s" % field,
                       "commit %d (in op %d, %s): %s %s: want %r, got %r "
                       "(%d difference(s))"
                       % (c["n"], i, steplib.format_op(op), p, field, w, g,
                          len(diffs)))
    if v.failures and any(s.startswith("errno") for s, _ in v.failures):
        diverged = diverged or "an errno differed"
    if diverged:
        v.notes["diverged"] = diverged
    # The end of the step (refs_wstep.c ws_finish()): the executor closes
    # every handle the step left held, then commits and unmounts, as
    # refs-fuse and the kernel close every file before an unmount; a file
    # deleted while held goes at that last close (034 FR-027). The model
    # gets the same closes (wfuzz seed 30797, corpus 0004).
    # A close may commit its handle's writes before the delete runs: the
    # commits of the end show each path as before or after the closes.
    tail = []
    pre_tail = None
    if diverged is None and not poisoned and model.handles:
        pre_tail = model_view(model, orig)
        tail = model.close_held()   # the same rule as w21/fuse-e2e.sh
    # the clean unmount (FR-011)
    finals = [x for x in lines if x["kind"] == "final"]
    final_commits = commits.get(len(ops), [])
    for c in final_commits:
        v.commits += 1
        if check_image(v, "commit", c) and diverged is None and \
                c["manifest"]:
            diffs = compare_views(model_view(model, orig),
                                  listing_view(c["manifest"]), pre_tail)
            if diffs:
                p, field, w, g = diffs[0]
                v.fail("model:commit:%s" % field,
                       "the last commit: %s %s: want %r, got %r (%d "
                       "difference(s))" % (p, field, w, g, len(diffs)))
    if result.get("status") == "too-large":
        v.notes["too_large"] = True
        return v
    if not finals:
        v.fail("final:missing", "no final check (the run did not end)")
        return v
    fin = finals[0]
    if not fault:
        if result.get("close_errno"):
            v.fail("close:%s" % errname(result["close_errno"]),
                   "the clean unmount failed: %s"
                   % errname(result["close_errno"]))
        elif check_image(v, "final", fin, seed_leaks):
            if not fin["check"].get("clean"):
                v.fail("final:not-clean", "the volume is not clean after "
                       "the unmount (F-WR-010)")
            elif diverged is None and fin["manifest"]:
                diffs = compare_views(model_view(model, orig),
                                      listing_view(fin["manifest"]))
                if diffs:
                    p, field, w, g = diffs[0]
                    v.fail("model:final:%s" % field,
                           "after the unmount: %s %s: want %r, got %r (%d "
                           "difference(s))" % (p, field, w, g, len(diffs)))
    # the cuts (FR-012); a fault run's kept image is a cut of the whole log;
    # the closes of the end as operations returning with the last event
    recs_os = [{"index": i, "return": results.get(i, "ENOENT"),
                "end_ns": recs[i]["end_ns"]} for i in range(len(recs))]
    # the call under way at the fault: applied in the states, never
    # returned (so never durable, and no sync it was covers anything)
    if under_way is not None:
        recs_os[under_way] = dict(recs_os[under_way], end_ns=float("inf"))
        recs_os[under_way]["return"] = "ok"
    if tail and len(recs) == len(ops):
        step = dict(step, ops=list(ops) + tail)
        for j in range(len(tail)):
            results[len(ops) + j] = "ok"
            recs_os.append({"index": len(ops) + j, "return": "ok",
                            "end_ns": result.get("events", 0)})
    unclean_marks(v, version, lines, recs, result.get("events", 0), fault)
    cuts = [x for x in lines if x["kind"] == "cut"]
    if fault:
        cuts.append(dict(fin, kind="cut", n=result["events"]))
    opstate.DATA_IN_PLACE = True
    before_os = without_other(before["manifest"])
    states = None
    for c in cuts:
        v.cuts += 1
        where = "cut %d" % c["n"]
        if not check_image(v, "cut", c):
            v.notes.setdefault("failed_cuts", []).append(c["n"])
            continue
        if diverged is not None or not c["manifest"]:
            continue
        try:
            if states is None:
                states = opstate.build_states(
                    step, before_os, version,
                    {r["index"]: r["return"] for r in recs_os})
            rep, partial = classify_cut(step, recs_os, states,
                                        without_other(c["manifest"]),
                                        c["n"])
        except (steplib.ModelError, KeyError) as e:
            v.notes.setdefault("cut_model", str(e))
            continue
        if rep["ok"]:
            if partial:
                v.prefix_cuts += 1
            continue
        bad = rep["violations"]
        v.notes.setdefault("failed_cuts", []).append(c["n"])
        kind = "lost" if "not present" in bad[0] else \
            "half" if "half done" in bad[0] else \
            "unexplained" if "matches no state" in bad[0] else "drift"
        v.fail("cut:%s" % kind, "%s: %s (%d violation(s))"
               % (where, bad[0], len(bad)))
    return v


def partial_views(step, states, seen, results):
    """Per data operation i: the tree before it with its file at the size
    the cut shows, when that is a page boundary on the way to its new
    size (a commit inside the call: the data written so far; Q-006, 037
    Open 2, the "prefix" class of cut-accept.sh)."""
    out = {}
    for i, op in enumerate(step["ops"]):
        if op["op"] not in DATA_OPS or results.get(i) != "ok" or \
                "via" in op or "stream" in op:
            continue
        p = opstate.stored(states[i + 1], op["path"].lstrip("/"))
        obs, new = seen.get(p), states[i + 1].get(p)
        if obs is None or new is None or obs[0] != "file" or \
                obs[1] % 4096 or obs[1] > max(new[1], WS_CHUNK) or \
                obs[3:] != new[3:] or obs == new:
            continue
        v = dict(states[i])
        for m in new[5] or (p,):
            v[m] = obs[:1] + (obs[1],) + new[2:] if not opstate.DATA_IN_PLACE \
                else new[:1] + (obs[1],) + new[2:]
        out[i] = v
    return out


def without_short(step, states, seen, results, durable):
    """The tree of a cut without the new files of calls that were refused
    for space, or as not supported where a sparse file gets its zeros: a
    commit inside such a call has the file, and its removal is on the disk
    with the next commit only."""
    out = dict(seen)
    for i, op in enumerate(step["ops"]):
        if op["op"] not in ("create", "sparse") or i in durable or \
                results.get(i) not in (("ENOSPC", "EOPNOTSUPP")
                                       if op["op"] == "sparse" else
                                       ("ENOSPC",)):
            continue
        p = opstate.stored(seen, op["path"].lstrip("/"))
        obs = out.get(p)
        if obs and obs[0] == "file" and obs[1] <= op["size"] and \
                opstate.stored(states[i], p) not in states[i]:
            del out[p]
    return out


def classify_cut(step, recs, states, observed, cut):
    """opstate.classify() on the states of the run, with the partial
    views of data operations as a second try; (report, partial used).
    An operation an fsync or sync covered may not be partial."""
    results = {r["index"]: r["return"] for r in recs}
    ends = {r["index"]: r["end_ns"] for r in recs}
    seen = opstate.view(observed)
    returned = []
    for i in range(len(step["ops"])):
        done = i in ends and results.get(i) in ("ok", "unsupported")
        returned.append(bool(done and ends[i] <= cut))
    durable = opstate.durable_ops(step, results, returned)
    between = opstate.trunc_views(step, states)
    whole = seen
    partial = False
    for attempt in (0, 1):
        if attempt:
            seen = without_short(step, states, seen, results, durable)
            extra = partial_views(step, states, seen, results)
            extra = {i: x for i, x in extra.items() if i not in durable}
            if not extra and seen == whole:
                break
            between = dict(between)
            between.update(extra)
            partial = True
        per_op, unexplained, drifted, mode = opstate.verdicts(
            states, seen, between)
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
                violations.append("op %d (%s): returned before a sync or "
                                  "fsync but is not present"
                                  % (i, line["op"]))
        violations += ["path %s matches no state of the step" % p
                       for p in unexplained]
        violations += ["path %s changed but no operation touches it" % p
                       for p in drifted]
        rep = {"cut": cut, "mode": mode, "ops": lines,
               "violations": sorted(set(violations)), "ok": not violations}
        if rep["ok"]:
            return rep, partial
    if partial:     # the report of the first try names the first problem
        return classify_cut_plain(step, recs, states, observed, cut), False
    return rep, False


def classify_cut_plain(step, recs, states, observed, cut):
    results = {r["index"]: r["return"] for r in recs}
    ends = {r["index"]: r["end_ns"] for r in recs}
    seen = opstate.view(observed)
    per_op, unexplained, drifted, mode = opstate.verdicts(
        states, seen, opstate.trunc_views(step, states))
    violations = []
    for i, op in enumerate(step["ops"]):
        if per_op[i][0] == "mixed":
            violations.append("op %d (%s): half done, paths %s" % (
                i, steplib.format_op(op), ", ".join(per_op[i][1])))
    violations += ["path %s matches no state of the step" % p
                   for p in unexplained]
    del results, ends
    return {"cut": cut, "mode": mode, "ops": [],
            "violations": sorted(set(violations)) or ["(see the partial "
                                                     "views)"],
            "ok": False}


def prefix_only(rep, step, man):
    """Q-006: only data of operations that had not returned, a file cut
    short at a page boundary (a commit inside a write, cut-accept.sh's
    "prefix", 037 Open 2): counted, not failed."""
    sizes = {e["path"]: e["size"] for e in man["entries"]
             if e["type"] == "file"}
    paths = set()
    for line in rep["ops"]:
        if line["state"] != "mixed":
            continue
        op = step["ops"][line["index"]]
        if line["returned"] or op["op"] not in DATA_OPS:
            return False
        paths.update(line["paths"])
    if not paths or any(sizes.get(p, 0) % 4096 for p in paths):
        return False
    for x in rep["violations"]:
        if "half done" in x:
            continue
        if "matches no state" in x and \
                x.split("path ", 1)[1].split(" matches")[0] in paths:
            continue
        return False
    return True


def pick(seed, rset, profiles, versions):
    """The profile and seed image of a seed (FR-022): deterministic."""
    rng = random.Random(seed * 7919 + 17)
    profile = profiles[seed % len(profiles)]
    imgs = images(rset, versions)
    if profile == "streams":
        # not a version without named streams (1.1)
        imgs = [x for x in imgs if steplib.RULES[x[1]].stream_max != 0] or \
            imgs
    if profile == "links":
        imgs = [x for x in imgs if not steplib.RULES[x[1]].v1x] or imgs
    if profile == "journal":
        jimgs = [x for x in imgs if x[2] == "journal"]
        if jimgs:
            imgs = jimgs
        else:
            profile = "mixed"
    elif all(v in steplib.V1X_VERSIONS for v in versions):
        # on 1.x every profile runs with a journal too: its records are made
        # by other code for holes, streams, checksums and moves
        imgs = [x for x in imgs if not full_journal(x[0])] or imgs
    else:
        imgs = [x for x in imgs if x[2] != "journal"] or imgs
    if profile == "fullvol":
        fimgs = [x for x in imgs if x[2] == "fullvol"]
        imgs = fimgs or imgs
    else:
        imgs = [x for x in imgs if x[2] != "fullvol"] or imgs
    if not imgs:
        raise SystemExit("wfuzz: no seed images in %s" % rset)
    path, version, _ = imgs[rng.randrange(len(imgs))]
    return profile, path, version


def images(rset, versions):
    """(path, version, class) of every seed image: the round-trip set's
    folders, and extra ones named VERSION-<class>[-...]/seed.raw."""
    out = []
    for name in sorted(os.listdir(rset)):
        img = os.path.join(rset, name, "seed.raw")
        if not os.path.exists(img):
            continue
        base = name[5:] if name.startswith("mkfs-") else name
        version = base.split("-")[0]
        if (version not in steplib.ALL_VERSIONS or
                version not in versions):
            continue
        # a 3.4 volume Windows upgraded (spec 045): 3.4's link rule
        if "-upg34" in base:
            version += "u"
        cls = "plain"
        for c in ("journal", "fullvol", "deep"):
            if "-" + c in base:
                cls = c
        out.append((img, version, cls))
    return out


def gen_for(seed, args, version, profile, image):
    """The v2 step of a seed: below a new top folder "wf<seed>"; on a
    version where the writer makes no folder (3.1, 3.2: no_mkdir) at the
    root, the folders the seed image has (dirs.txt beside seed.raw, one
    path a line) used as parents. top.txt beside seed.raw names a folder
    of the image: the new top folder is made in it, which is how a run
    works below a folder with integrity."""
    rules = steplib.RULES[version]
    prefix, dirs = "wf%d" % seed, ()
    if rules.no_mkdir:
        prefix = None
        lst = os.path.join(os.path.dirname(image), "dirs.txt")
        if os.path.exists(lst):
            with open(lst, encoding="utf-8") as f:
                dirs = [x.strip() for x in f if x.strip()]
    ops = max(40, args.ops // 8) if full_journal(image) else args.ops
    step = steplib.gen_step(seed, ops, version, args.max_size,
                            prefix, fmt="v2", profile=profile,
                            refuse=args.refuse, dirs=dirs)
    top = os.path.join(os.path.dirname(image), "top.txt")
    if os.path.exists(top):
        with open(top, encoding="utf-8") as f:
            top = f.read().strip()
        for op in step["ops"]:
            for k in ("path", "dst"):
                if k in op:
                    op[k] = top + op[k]
    return step


def run_one(args, seed, keep=False, min_budget=None):
    """Generate, execute and judge one seed; returns a dict (the run
    line's fields)."""
    profile, image, version = pick(seed, args.rset, args.profiles,
                                   args.versions)
    work = os.path.join(args.out, "work", str(seed))
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    t0 = time.time()
    step = gen_for(seed, args, version, profile, image)
    rng = random.Random(seed ^ 0x5EED)
    fault = rng.random() < args.fault
    fail_at = rng.randrange(1, max(2, args.ops * 6)) if fault else None
    res = run_step(args, step, image, version, profile, work, fail_at)
    res.update(seed=seed, profile=profile, image=image, version=version,
               fault=fail_at, seconds=round(time.time() - t0, 1))
    if not res["ok"]:
        keep_failure(args, step, image, version, profile, res, work,
                     min_budget if min_budget is not None
                     else args.min_budget)
    elif not keep:
        shutil.rmtree(work, ignore_errors=True)
    if res["ok"] and getattr(args, "save_final", None):
        # the Windows sample (FR-030): this run's final image, again
        # (deterministic, FR-016), with its step and listing
        d = os.path.join(args.save_final, "core-%s-%d" % (version, seed))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "step.txt"), "w", encoding="utf-8") as f:
            f.write(steplib.format_step(step))
        flat = os.path.join(d, "step.flat")
        with open(flat, "w", encoding="utf-8") as f:
            f.write(flat_lines(step))
        execute(args.wstep, image, flat, os.path.join(d, "exec"), 0, seed,
                fail_at, 900, ["--save-image", os.path.join(d, "final.raw")],
                version)
    return res


def full_journal(image):
    """The 1.x journal-full seeds: 381 MiB of data that every check reads,
    five minutes for a run of 300 operations, so shorter ones (gen_for())
    of the journal profile only: they took two thirds of the time"""
    name = os.path.basename(os.path.dirname(os.path.abspath(image)))
    return name.endswith("-journal-full")


def judge_profile(image, profile):
    """ENOSPC is no failure on a full volume, whatever profile runs on it:
    the 1.x journal-full seeds of the journal profile (seed 57810014)"""
    return "fullvol" if full_journal(image) else profile


def run_step(args, step, image, version, profile, work, fail_at=None):
    """Execute one step on the core executor and judge it."""
    with open(os.path.join(work, "step.txt"), "w", encoding="utf-8") as f:
        f.write(steplib.format_step(step))
    flat = os.path.join(work, "step.flat")
    with open(flat, "w", encoding="utf-8") as f:
        f.write(flat_lines(step))
    out = os.path.join(work, "exec")
    shutil.rmtree(out, ignore_errors=True)
    extra = ["--max-mem", str(args.max_mem)]
    # every check reads all data: 381 MiB on the 1.x journal-full seeds
    timeout = max(1200, 60 + len(step["ops"]) // 2)
    rc, err, secs = execute(args.wstep, image, flat, out, args.cuts,
                            step["seed"], fail_at, timeout, extra, version)
    with open(os.path.join(work, "stderr.txt"), "w", encoding="utf-8") as f:
        f.write(err or "")
    res = {"ok": False, "signature": None, "text": "", "ops": len(step["ops"]),
           "refused": 0, "commits": 0, "cuts": 0, "cover": {},
           "unsupported": 0, "exec_s": round(secs, 1)}
    san = sanitizer_sig(err or "")
    if rc is None:
        res.update(signature="hang", text="the executor did not end in %d s"
                   % timeout)
        return res
    if san:
        res.update(signature=san, text=(err or "")[-2000:])
        return res
    if rc == 4:
        res.update(signature="start", text=(err or "").strip())
        return res
    if rc not in (0, 3):
        res.update(signature="crash:%d" % rc, text=(err or "")[-2000:])
        return res
    try:
        v = judge(step, version, judge_profile(image, profile), out,
                  fail_at is not None)
    except (OSError, ValueError, KeyError, StopIteration) as e:
        res.update(signature="harness", text="the run's outputs: %r" % e)
        return res
    res.update(ok=v.ok, signature=v.signature,
               text="\n".join(t for _, t in v.failures[:20]),
               refused=v.refused, commits=v.commits, cuts=v.cuts,
               cover=v.cover, unsupported=v.unsupported,
               nospace=v.nospace, prefix_cuts=v.prefix_cuts,
               notes=v.notes, too_large=bool(v.notes.get("too_large")),
               log_sha256=v.notes["result"].get("log_sha256"))
    return res


def same_failure(args, step, image, version, profile, fail_at, sig, work):
    """Does @step fail with signature @sig (wmin.py's test)."""
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    try:
        r = run_step(args, step, image, version, profile, work, fail_at)
    except steplib.ModelError:
        return False
    return not r["ok"] and r["signature"] == sig


def keep_failure(args, step, image, version, profile, res, work, budget):
    """OUT/failures/<seed>/: the step, the minimized step, the outputs, the
    write log, the failing image and the command (FR-019, FR-032)."""
    seed = step["seed"]
    d = os.path.join(args.out, "failures", str(seed))
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(work, d)
    mini = None
    if budget and res["signature"] not in ("hang", "start", "harness"):
        import wmin
        mini = wmin.minimize(args, step, image, version, profile,
                             res["fault"] if "fault" in res else None,
                             res["signature"], os.path.join(d, "min-work"),
                             budget)
        if mini is not None:
            with open(os.path.join(d, "min.step"), "w",
                      encoding="utf-8") as f:
                f.write(steplib.format_step(mini))
            shutil.rmtree(os.path.join(d, "min-work"), ignore_errors=True)
    # the write log and the failing image of the original
    flat = os.path.join(d, "step.flat")
    extra = ["--max-mem", str(args.max_mem), "--log",
             os.path.join(d, "run.wlog")]
    cutn = (res.get("notes") or {}).get("failed_cuts")
    if cutn:
        extra += ["--save-cut", "%d:%s" % (cutn[0], os.path.join(
            d, "cut-%d.img" % cutn[0]))]
    else:
        extra += ["--save-image", os.path.join(d, "final.img")]
    execute(args.wstep, image, flat, os.path.join(d, "relog"), args.cuts,
            seed, res.get("fault"), 900, extra, version)
    shutil.rmtree(os.path.join(d, "relog"), ignore_errors=True)
    with open(os.path.join(d, "report.txt"), "w", encoding="utf-8") as f:
        f.write("seed %d generator v2 gen=%d profile %s executor core\n"
                % (seed, steplib.GEN_VERSION, profile))
        f.write("image %s (ReFS %s)%s\n" % (
            image, version, ", device event %d fails" % res["fault"]
            if res.get("fault") is not None else ""))
        f.write("signature %s\n\n%s\n\n" % (res["signature"], res["text"]))
        if mini is not None:
            f.write("minimized to %d operation(s): min.step\n"
                    % len(mini["ops"]))
        f.write("reproduce: %s repro --seed %d --rset %s --versions %s "
                "--out DIR --ops %d --max-size %d --cuts %d --fault %s\n"
                % (os.path.join(HERE, "wfuzz.sh"), seed, args.rset,
                   ",".join(args.versions), args.ops, args.max_size,
                   args.cuts, args.fault))
        f.write("or: %s step %s --image %s --version %s --out DIR\n"
                % (os.path.join(HERE, "wfuzz.sh"),
                   os.path.join(d, "min.step" if mini else "step.txt"),
                   image, version))


def run_line(r):
    return "\t".join(str(x) for x in (
        r["seed"], steplib.GEN_VERSION, r["profile"], "core",
        os.path.basename(os.path.dirname(r["image"])), r["version"],
        r["ops"], r.get("refused", 0), r.get("commits", 0), r.get("cuts", 0),
        "too-large" if r.get("too_large") else "pass" if r["ok"]
        else "FAIL " + str(r["signature"]), r["seconds"]))


# ---------------------------------------------------------------------------
# the loop
# ---------------------------------------------------------------------------

def worker_init():
    signal.signal(signal.SIGINT, signal.SIG_IGN)


W20 = os.environ.get("REFS_W20_DIR", os.path.expanduser(
    "~/Projects/linux-refs-images/cache/w20steps"))


def corpus_image(args, name):
    """A corpus step's seed image: rset:<folder> (the round-trip set's
    folder) or w20:<file> (the lab cache, REFS_W20_DIR)."""
    kind, _, rest = name.partition(":")
    if kind == "rset":
        return os.path.join(args.rset, rest, "seed.raw")
    if kind == "w20":
        return os.path.join(W20, rest)
    return name


def corpus_one(args, path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    meta = {}
    for raw in text.splitlines():
        if raw.startswith("# ") and ":" in raw:
            k, _, val = raw[2:].partition(":")
            meta.setdefault(k.strip(), val.strip())
    name = os.path.basename(path)
    step = steplib.parse_text(text)
    image = corpus_image(args, meta.get("image", ""))
    version = meta.get("version")
    if not os.path.exists(image) or version not in steplib.RULES:
        return name, None, "SKIP (no image %s)" % image
    work = os.path.join(args.out, "work", "corpus-" + name)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    r = run_step(args, step, image, version, meta.get("profile", "mixed"),
                 work, int(meta["fault"]) if meta.get("fault") else None)
    if r["ok"]:
        shutil.rmtree(work, ignore_errors=True)
        return name, True, "pass"
    return name, False, "FAIL %s: %s" % (
        r["signature"], r["text"].splitlines()[0] if r["text"] else "")


def corpus_runs(args, corpus):
    """Every corpus step first, each on its named image (FR-020); the
    steps in subfolders too (fuse/: fuse-corpus.txt's seeds)."""
    paths = sorted(os.path.join(d, f) for d, _, fs in os.walk(corpus)
                   for f in fs if f.endswith(".step"))
    fails, lines = 0, []
    with concurrent.futures.ProcessPoolExecutor(
            args.workers, initializer=worker_init) as ex:
        for name, ok, text in ex.map(corpus_one, [args] * len(paths), paths):
            lines.append("%s\t%s" % (name, text))
            if ok is False:
                fails += 1
    return fails, lines


def cmd_run(args):
    os.makedirs(args.out, exist_ok=True)
    t0 = time.time()
    summary = []
    fails = 0
    if args.corpus:
        cf, cl = corpus_runs(args, args.corpus)
        fails += cf
        summary.append("corpus %s: %d step(s), %d failed"
                       % (args.corpus, len(cl), cf))
        summary += ["  " + x for x in cl]
    # the fuzzing time starts after the corpus
    deadline = time.time() + args.seconds if args.seconds else None
    results = []
    tsv = open(os.path.join(args.out, "runs.tsv"), "a", encoding="utf-8")
    next_seed = args.first_seed
    limit = args.first_seed + args.runs if args.runs else None
    with concurrent.futures.ProcessPoolExecutor(
            args.workers, initializer=worker_init) as ex:
        pending = set()
        while True:
            now = time.time()
            while len(pending) < args.workers and \
                    (deadline is None or now < deadline) and \
                    (limit is None or next_seed < limit):
                pending.add(ex.submit(run_one, args, next_seed))
                next_seed += 1
            if not pending:
                break
            done, pending = concurrent.futures.wait(
                pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for fut in done:
                try:
                    r = fut.result()
                except Exception as e:      # a harness error: report it
                    fails += 1
                    summary.append("harness error: %r" % e)
                    continue
                results.append(r)
                tsv.write(run_line(r) + "\n")
                tsv.flush()
                print(run_line(r), flush=True)
                if not r["ok"]:
                    fails += 1
    tsv.close()
    summary += summarize(args, results, time.time() - t0)
    with open(os.path.join(args.out, "summary.txt"), "a",
              encoding="utf-8") as f:
        f.write("\n".join(summary) + "\n")
    print("\n".join(summary))
    shutil.rmtree(os.path.join(args.out, "work"), ignore_errors=True)
    return 1 if fails else 0


def summarize(args, results, secs):
    out = []
    n = len(results)
    ops = sum(r["ops"] for r in results)
    fails = [r for r in results if not r["ok"]]
    big = sum(1 for r in results if r.get("too_large"))
    out.append("wfuzz: %d run(s), %d operation(s) (%d refused as the "
               "rules say, %d not supported yet, %d ENOSPC), %d commit(s) "
               "and %d cut(s) checked, %d prefix cut(s) (Q-006), %d too "
               "large, %d failure(s), %.0f s; seeds %d.."
               % (n, ops, sum(r.get("refused", 0) for r in results),
                  sum(r.get("unsupported", 0) for r in results),
                  sum(r.get("nospace", 0) for r in results),
                  sum(r.get("commits", 0) for r in results),
                  sum(r.get("cuts", 0) for r in results),
                  sum(r.get("prefix_cuts", 0) for r in results), big,
                  len(fails), secs, args.first_seed))
    classes = {}
    for r in fails:
        classes.setdefault(r["signature"], []).append(r["seed"])
    for sig, seeds in sorted(classes.items()):
        out.append("  failure class %s: %d run(s), seeds %s"
                   % (sig, len(seeds), " ".join(map(str, seeds[:10]))))
    # coverage per kind and version (FR-033: reported, Q-005)
    per = {}
    for r in results:
        for k, c in r.get("cover", {}).items():
            per.setdefault(r["version"], {}).setdefault(k, 0)
            per[r["version"]][k] += c
    for ver in sorted(per):
        # hdelete counts as delete (the step line is the same)
        rules = steplib.RULES[ver]
        low = [k for k in steplib.KINDS_V2 if k != "hdelete" and
               not (k == "link" and not rules.hard_links) and
               k not in rules.left_out and
               per[ver].get("kind:" + k, 0) < args.floor]
        low += ["refuse:" + k for k in steplib.refuse_kinds(rules)
                if per[ver].get("refuse:" + k, 0) < args.floor and
                k not in steplib.ACCEPTED_KINDS and
                not (k == "special" and rules.specials)]
        out.append("  coverage %s: %s" % (ver, ", ".join(
            "%s %d" % kv for kv in sorted(per[ver].items()))))
        if low:
            out.append("  below the floor of %d on %s (reported, Q-005): %s"
                       % (args.floor, ver, ", ".join(low)))
        if rules.left_out:
            out.append("  left out by rule on %s: %s" % (ver, "; ".join(
                "%s (%s)" % kv for kv in sorted(rules.left_out.items()))))
    out.append("  unchecked fields (FR-005): %s" % ", ".join(
        steplib.UNCHECKED))
    return out


def cmd_repro(args):
    os.makedirs(args.out, exist_ok=True)
    r = run_one(args, args.seed, keep=True)
    print(run_line(r))
    if r.get("log_sha256"):
        print("log sha256 %s" % r["log_sha256"])
    if not r["ok"]:
        print(r["text"])
    return 0 if r["ok"] else 1


def cmd_step(args):
    os.makedirs(args.out, exist_ok=True)
    step = steplib.read_step(args.stepfile)
    work = os.path.join(args.out, "step-run")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    r = run_step(args, step, args.image, args.version, args.profile, work,
                 args.fail_at)
    print("%s: %s" % (args.stepfile, "pass" if r["ok"] else
                      "FAIL %s\n%s" % (r["signature"], r["text"])))
    return 0 if r["ok"] else 1


def cmd_agree(args):
    """FR-009, T013: the same step through the core executor and refs-fuse
    (fuse-e2e.sh) ends in the same listing after the clean unmount (the
    POSIX fields, the named streams, the read-only attribute)."""
    os.makedirs(args.out, exist_ok=True)
    bad = 0
    for seed in range(args.first_seed, args.first_seed + args.runs):
        profile, image, version = pick(seed, args.rset, args.profiles,
                                       args.versions)
        d = os.path.join(args.out, str(seed))
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        step = gen_for(seed, args, version, profile, image)
        r = run_step(args, step, image, version, profile, d)
        fuse = os.path.join(d, "fuse")
        p = subprocess.run(
            [os.path.join(REPO, "tests", "lab", "w21", "fuse-e2e.sh"),
             "--image", image, "--version", version, "--mnt", args.mnt,
             "--step", os.path.join(d, "step.txt"), "--out", fuse,
             "--profile", profile], capture_output=True, text=True)
        with open(os.path.join(d, "exec", "checks.jsonl"),
                  encoding="utf-8") as f:
            core = [json.loads(x) for x in f if '"kind":"final"' in x]
        diffs = ["no final listing"]
        if core and core[0]["manifest"] and \
                os.path.exists(os.path.join(fuse, "after.json")):
            with open(os.path.join(fuse, "after.json"),
                      encoding="utf-8") as f:
                after = json.load(f)
            diffs = steplib.compare_manifests(
                without_other(core[0]["manifest"]), without_other(after))
        verdict = "equal" if not diffs else "DIFFER: " + "; ".join(diffs[:3])
        print("%d %s %s %s: core %s, refs-fuse %s, listings %s" % (
            seed, profile, os.path.basename(os.path.dirname(image)), version,
            "pass" if r["ok"] else r["signature"],
            "pass" if p.returncode == 0 else "FAIL", verdict), flush=True)
        if diffs or not r["ok"] or p.returncode:
            bad += 1
        else:
            shutil.rmtree(d, ignore_errors=True)
    print("agree: %d sequence(s), %d differ or fail" % (args.runs, bad))
    return 1 if bad else 0


def cmd_list(args):
    """One line per corpus step: path, image, version, the profile it is
    judged by (tabs).
    A step whose seed image is missing (e.g. its round-trip set folder
    was never linked) is left out and named on stderr, and the exit
    status is 1, so a caller does not run it on a path that is not there
    (the release gate passed it to fuse-e2e.sh, which only said "see
    --help")."""
    missing = 0
    for d, _, fs in sorted(os.walk(args.corpus_dir)):
        for f in sorted(fs):
            if not f.endswith(".step"):
                continue
            path = os.path.join(d, f)
            meta = {}
            with open(path, encoding="utf-8") as fh:
                for raw in fh:
                    if raw.startswith("# ") and ":" in raw:
                        k, _, val = raw[2:].partition(":")
                        meta.setdefault(k.strip(), val.strip())
            image = corpus_image(args, meta.get("image", ""))
            if not os.path.isfile(image):
                print("wfuzz.py list-corpus: %s: no seed image %s (image: "
                      "%s)" % (f, image, meta.get("image", "-")),
                      file=sys.stderr)
                missing += 1
                continue
            print("\t".join((path, image, meta.get("version", "-"),
                             judge_profile(image,
                                           meta.get("profile", "mixed")))))
    return 1 if missing else 0


def cmd_corpus(args):
    os.makedirs(args.out, exist_ok=True)
    fails, lines = corpus_runs(args, args.corpus_dir)
    print("\n".join(lines))
    return 1 if fails else 0


def add_sizes(p, quick_ops=300):
    p.add_argument("--ops", type=int, default=quick_ops)
    p.add_argument("--max-size", type=int, default=256 << 10)
    p.add_argument("--cuts", type=int, default=8)
    p.add_argument("--refuse", type=float, default=0.10)
    p.add_argument("--fault", type=float, default=0.05)
    p.add_argument("--max-mem", type=int, default=512)
    p.add_argument("--min-budget", type=int, default=600)
    p.add_argument("--wstep")
    p.add_argument("--floor", type=int, default=FLOOR_CORE)
    p.add_argument("--profiles", help="comma-separated (default: all of the "
                   "3.x list, or of the 1.x list with --versions of 1.x only)")
    p.add_argument("--versions", default=",".join(steplib.VERSIONS))
    p.add_argument("--rset", default="/mnt/vm/linux-refs-w21/roundtrip-2")
    p.add_argument("--out", required=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run")
    add_sizes(p)
    p.add_argument("--seconds", type=int, default=0)
    p.add_argument("--runs", type=int, default=0)
    p.add_argument("--first-seed", type=int, default=1)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--corpus")
    p.add_argument("--quick", action="store_true")
    p.add_argument("--save-final", metavar="DIR",
                   help="the final image of every passing run (the Windows "
                        "sample, FR-030)")
    p = sub.add_parser("repro")
    add_sizes(p)
    p.add_argument("--seed", type=int, required=True)
    p = sub.add_parser("step")
    add_sizes(p)
    p.add_argument("stepfile")
    p.add_argument("--image", required=True)
    p.add_argument("--version", choices=sorted(steplib.RULES), required=True)
    p.add_argument("--profile", default="mixed")
    p.add_argument("--fail-at", type=int)
    p = sub.add_parser("corpus")
    add_sizes(p)
    p.add_argument("corpus_dir")
    p.add_argument("--workers", type=int, default=4)
    p = sub.add_parser("agree")
    add_sizes(p)
    p.add_argument("--runs", type=int, default=20)
    p.add_argument("--first-seed", type=int, default=50000000)
    p.add_argument("--mnt", required=True,
                   help="an empty folder for refs-fuse's mounts")
    p = sub.add_parser("list-corpus")
    p.add_argument("corpus_dir")
    p.add_argument("--rset", default="/mnt/vm/linux-refs-w21/roundtrip-2")
    args = ap.parse_args(argv)
    if args.cmd == "list-corpus":
        return cmd_list(args)
    args.versions = [x for x in args.versions.split(",") if x]
    if args.profiles is None:
        args.profiles = list(PROFILES_1X if args.versions and all(
            x in steplib.V1X_VERSIONS for x in args.versions) else PROFILES)
    else:
        args.profiles = [x for x in args.profiles.split(",") if x]
    for x in args.profiles:
        if x not in steplib.PROFILES:
            ap.error("unknown profile %s" % x)
    args.wstep = wstep_bin(args.wstep)
    args.out = os.path.abspath(args.out)
    if args.cmd == "run":
        if args.quick:
            args.seconds = args.seconds or 60
            args.cuts = min(args.cuts, 2)
            args.ops = min(args.ops, 150)
        if not args.seconds and not args.runs:
            ap.error("--seconds or --runs")
        if args.workers > 8:
            ap.error("at most 8 workers (spec 044 FR-026)")
        return cmd_run(args)
    if args.cmd == "repro":
        return cmd_repro(args)
    if args.cmd == "step":
        return cmd_step(args)
    if args.cmd == "agree":
        return cmd_agree(args)
    return cmd_corpus(args)


if __name__ == "__main__":
    sys.exit(main())
