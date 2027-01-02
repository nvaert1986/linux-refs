#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Tests of the core executor refs-wstep and the fuzz loop (spec 044 T006
to T011, T014).  Needs userspace/build/refs-wstep and mkfs.refs (make
tools) and room for three sparse 1.2 GB volumes in TMPDIR.  Python 3
standard library."""

import collections
import filecmp
import glob
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wfuzz  # noqa: E402

steplib = wfuzz.steplib
REPO = wfuzz.REPO
BUILD = os.environ.get("REFS_BUILD", os.path.join(REPO, "userspace", "build"))
WSTEP = os.path.join(BUILD, "refs-wstep")
MKFS = os.path.join(BUILD, "mkfs.refs")
RSET = os.environ.get("REFS_RSET", "/mnt/vm/linux-refs-w21/roundtrip-2")
# volumes to use instead of a seed of RSET: mkfs-3.14-4k there was made by an
# older mkfs.refs and has F-WR-141 in it, so a cut before the first commit fails
SEEDS_NEW = os.environ.get("REFS_SEEDS_NEW",
                           "/mnt/vm/linux-refs-work/fsoak-seeds")
SIZE = 1207959552
# a 3.1 volume whose container 0 is nearly full (spec 046, the gate's
# writer fuzzer seeds, release-gate.sh --qrset)
CONT0 = os.environ.get("REFS_CONT0",
                       "/mnt/vm/linux-refs-w21/wfuzz-23/3.1-cont0/seed.raw")


# volumes of ReFS 1.1 and 1.2 that Windows wrote (tests/lab/w21/
# roundtrip-set.sh --v1x)
RSET_1X = os.environ.get("REFS_RSET_1X", "/mnt/vm/linux-refs-w21/wfuzz-1x")


def args_for(out, **kw):
    a = types.SimpleNamespace(wstep=WSTEP, out=out, cuts=4, max_mem=512,
                              ops=120, max_size=64 << 10, refuse=0.10,
                              fault=0.0, min_budget=0, floor=0,
                              rset=None, profiles=list(wfuzz.PROFILES),
                              versions=list(steplib.VERSIONS))
    for k, v in kw.items():
        setattr(a, k, v)
    return a


@unittest.skipUnless(os.access(WSTEP, os.X_OK) and os.access(MKFS, os.X_OK),
                     "refs-wstep or mkfs.refs not built (make tools)")
class ExecutorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="wfuzz-test.")
        cls.img = {}
        for v in steplib.VERSIONS:
            path = os.path.join(cls.tmp, "v%s.raw" % v)
            subprocess.run([MKFS, "-q", "-V", v, "--size", str(SIZE), path],
                           check=True, capture_output=True)
            cls.img[v] = path

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_step(self, step, version, name, fail_at=None, profile="mixed",
                 **kw):
        out = os.path.join(self.tmp, name)
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(out)
        args = args_for(out, **kw)
        res = wfuzz.run_step(args, step, self.img[version], version, profile,
                             out, fail_at)
        return res, os.path.join(out, "exec")

    def test_generated_steps_pass(self):
        """T006, T008: per commit, after the unmount, the cuts"""
        for v in steplib.VERSIONS:
            for profile in ("mixed", "held", "namespace"):
                step = steplib.gen_step(31, 120, v, 64 << 10, "wf31",
                                        fmt="v2", profile=profile)
                res, _ = self.run_step(step, v, "gen-%s-%s" % (v, profile),
                                       profile=profile)
                self.assertTrue(res["ok"], "%s %s: %s\n%s" % (
                    v, profile, res["signature"], res["text"]))
                self.assertGreater(res["commits"], 1)
                self.assertGreater(res["cuts"], 1)

    def test_round_trip_set_steps(self):
        """T006: the step files of the round-trip set on their seeds"""
        files = sorted(glob.glob(os.path.join(RSET, "*", "step-run",
                                              "step.txt")))
        if not files:
            self.skipTest("no round-trip set at %s" % RSET)
        for path in files:
            folder = path.split(os.sep)[-3]
            v = (folder[5:] if folder.startswith("mkfs-") else folder)
            v = v.split("-")[0]
            out = os.path.join(self.tmp, "rt-" + folder)
            os.makedirs(out, exist_ok=True)
            step = steplib.read_step(path)
            seed = os.path.join(SEEDS_NEW, folder + "-beta8", "seed.raw")
            if not os.path.isfile(seed):
                seed = os.path.join(RSET, folder, "seed.raw")
            res = wfuzz.run_step(args_for(out), step, seed, v, "mixed", out)
            self.assertTrue(res["ok"], "%s: %s\n%s" % (
                folder, res["signature"], res["text"]))

    def test_deterministic(self):
        """T007, SC-002: the same step gives the same write log"""
        step = steplib.gen_step(5, 150, "3.7", 64 << 10, "wf5", fmt="v2",
                                profile="data")
        a, da = self.run_step(step, "3.7", "det-a")
        b, db = self.run_step(step, "3.7", "det-b")
        self.assertTrue(a["log_sha256"])
        self.assertEqual(a["log_sha256"], b["log_sha256"])
        for f in ("ops.json", "checks.jsonl"):
            self.assertTrue(filecmp.cmp(os.path.join(da, f),
                                        os.path.join(db, f), False), f)

    def test_cuts_equal_replay_py(self):
        """T009: the executor's cut images are replay.py's"""
        step = steplib.gen_step(8, 60, "3.14", 64 << 10, "wf8", fmt="v2")
        d = os.path.join(self.tmp, "replay")
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        flat = os.path.join(d, "s.flat")
        with open(flat, "w", encoding="utf-8") as f:
            f.write(wfuzz.flat_lines(step))
        log = os.path.join(d, "run.wlog")
        subprocess.run([WSTEP, "--image", self.img["3.14"], "--ops", flat,
                        "--out", os.path.join(d, "x"), "--log", log],
                       check=True, capture_output=True)
        info = json.loads(subprocess.run(
            [sys.executable, os.path.join(REPO, "tests", "crash",
                                          "replay.py"), "info", log,
             "--json"], check=True, capture_output=True,
            text=True).stdout)
        self.assertTrue(info["complete"])
        n = info["events"]
        pts = sorted({1, n // 3, n // 2, n - 1, n} | set(range(5, n, n // 7)))
        for cut in pts:
            for seed in (1, 77):
                mine = os.path.join(d, "c-%d-%d.img" % (cut, seed))
                ref = os.path.join(d, "r-%d-%d.img" % (cut, seed))
                subprocess.run([WSTEP, "--image", self.img["3.14"], "--ops",
                                flat, "--out", os.path.join(d, "y"),
                                "--cut-seed", str(seed), "--save-cut",
                                "%d:%s" % (cut, mine)], check=True,
                               capture_output=True)
                subprocess.run([sys.executable, os.path.join(
                    REPO, "tests", "crash", "replay.py"), "cut",
                    self.img["3.14"], log, "--out", ref, "--cut", str(cut),
                    "--seed", str(seed)], check=True, capture_output=True)
                self.assertTrue(filecmp.cmp(mine, ref, False),
                                "cut %d seed %d" % (cut, seed))
                os.unlink(mine)
                os.unlink(ref)

    def test_refused_change_fails(self):
        """T010, FR-013: a refusal that changed the transaction fails"""
        step = {"seed": 1, "format": "v2", "gen": 1, "ops": [
            {"op": "mkdir", "path": "/wf"},
            {"op": "mkdir", "path": "/wf", "expect": "EEXIST"}]}
        res, d = self.run_step(step, "3.14", "dirty")
        self.assertTrue(res["ok"], res["text"])
        with open(os.path.join(d, "ops.json"), encoding="utf-8") as f:
            ops = json.load(f)
        self.assertFalse(ops[1]["dirty"])
        ops[1]["dirty"] = True      # as a change behind the refusal would
        with open(os.path.join(d, "ops.json"), "w", encoding="utf-8") as f:
            json.dump(ops, f)
        v = wfuzz.judge(step, "3.14", "mixed", d)
        self.assertEqual(v.signature, "dirty:exists")

    @unittest.skipUnless(os.path.exists(CONT0), "no 3.1 container 0 seed")
    def test_cont0_inside_an_operation(self):
        """3.1, container 0 nearly full (wfuzz seeds 10000048, 10000135,
        10000123): ENOSPC for container 0 before a bad name's EINVAL, a
        create whose commits inside it show the new empty file before its
        remove, an overwrite refused after its truncate; the create in a
        fullvol run too (10000398)"""
        cases = (
            ("bad", "mkdir   /wf1\nmkdir   /wf1/d2\n"
             "create  /wf1/a|b35 size=0 pattern=lab seed=1 expect=EINVAL\n",
             "nospace-cont0:create"),
            ("create", "mkdir   /wf2\n"
             "create  /wf2/f1 size=1 pattern=lab seed=2\n"
             "create  /wf2/f2 size=1 pattern=lab seed=3\n",
             "nospace-cont0:create"),
            ("overwrite", "mkdir   /wf3\n"
             "sparse  /wf3/f3 size=30637 zero=6218,9574;1447,15306 seed=4\n"
             "mkdir   /wf3/d9\n"
             "overwrite /wf3/f3 size=1 seed=5\n", "nospace-cont0:"))
        # the create again in a fullvol run (wfuzz seed 10000398)
        cases += (("create-fullvol",) + cases[1][1:],)
        for name, text, counter in cases:
            step = steplib.parse_text("step v2 seed=1 gen=2\n" + text)
            out = os.path.join(self.tmp, "cont0-" + name)
            shutil.rmtree(out, ignore_errors=True)
            os.makedirs(out)
            res = wfuzz.run_step(args_for(out, cuts=2), step, CONT0, "3.1",
                                 "fullvol" if "fullvol" in name else "mixed",
                                 out)
            self.assertTrue(res["ok"], "%s: %s %s" % (
                name, res["signature"], res["text"]))
            self.assertTrue(any(k.startswith(counter)
                                for k in res.get("cover", {})),
                            "%s: %s" % (name, sorted(res.get("cover", {}))))

    def test_write_error(self):
        """T011, FR-014: the session stops writing, the image is a cut"""
        step = steplib.gen_step(12, 120, "3.4", 64 << 10, "wf12", fmt="v2")
        res0, d0 = self.run_step(step, "3.4", "nofault")
        self.assertTrue(res0["ok"], res0["text"])
        with open(os.path.join(d0, "result.json"), encoding="utf-8") as f:
            events = json.load(f)["events"]
        for at in (events // 4, events // 2, events - 3):
            res, d = self.run_step(step, "3.4", "fault-%d" % at, at)
            self.assertTrue(res["ok"], "fail at %d: %s\n%s" % (
                at, res["signature"], res["text"]))
            with open(os.path.join(d, "ops.json"), encoding="utf-8") as f:
                errs = [o["errno"] for o in json.load(f)]
            with open(os.path.join(d, "result.json"), encoding="utf-8") as f:
                result = json.load(f)
            if 5 not in errs:   # the event was one of the clean unmount's
                self.assertEqual(result["close_errno"], 5)
                continue
            first = errs.index(5)   # EIO once, then EROFS (or EBADF: a
            self.assertTrue(result["poisoned"])     # close of no hold)
            self.assertTrue(all(e in (5, 9, 30) for e in errs[first + 1:]
                                if e), errs[first:])

    def test_write_error_after_commit_inside(self):
        """FR-014, wfuzz seed 10001381: the write fails after a commit
        inside the call (a sparse extend past a low session bound); the
        image the device kept shows the extend, and passes as a cut"""
        step = steplib.parse_text(
            "step v2 seed=7 gen=2\n"
            "mkdir   /wf7\n"
            "create  /wf7/f size=1000 pattern=lab seed=5\n"
            "commit\n"
            "sparse  /wf7/f size=300000 zero=0,262144 seed=6\n"
            "mkdir   /wf7/g\n")
        out = os.path.join(self.tmp, "inside")
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(out)
        flat = os.path.join(out, "step.flat")
        with open(flat, "w", encoding="utf-8") as f:
            f.write(wfuzz.flat_lines(step))

        def run(name, fail_at=None):
            d = os.path.join(out, name)
            rc, err, _ = wfuzz.execute(WSTEP, self.img["3.14"], flat, d, 2,
                                       7, fail_at, 300,
                                       ["--bound", "4096"])
            self.assertIn(rc, (0, 3), err)
            with open(os.path.join(d, "checks.jsonl"),
                      encoding="utf-8") as f:
                lines = [json.loads(x) for x in f if x.strip()]
            with open(os.path.join(d, "ops.json"), encoding="utf-8") as f:
                return d, lines, json.load(f)

        _, lines, recs = run("nofault")
        mid = [x for x in lines if x["kind"] == "commit" and x["op"] == 3
               and x["mid"]]
        self.assertTrue(mid, "no commit inside the sparse call")
        at = mid[0]["events"] + 1
        self.assertLess(at, recs[3]["end_ns"])
        d, lines, recs = run("fault", at)
        self.assertEqual([r["errno"] for r in recs], [0, 0, 0, 5, 30])
        fin = next(x for x in lines if x["kind"] == "final")
        size = next(e["size"] for e in fin["manifest"]["entries"]
                    if e["path"] == "wf7/f")
        self.assertEqual(size, 300000)
        v = wfuzz.judge(step, "3.14", "mixed", d, True)
        self.assertTrue(v.ok, v.failures)

    def test_minimizer(self):
        """T014: a failure is cut down to its few operations (the failure
        here: any move of a file over another, by a stand-in check)"""
        import wmin
        step = steplib.gen_step(40, 300, "3.14", 64 << 10, "wf40",
                                fmt="v2", profile="links")

        def over(st):
            m = steplib.Model(steplib.Rules())
            for op in st["ops"]:
                if "expect" in op:
                    continue
                if op["op"] in ("rename", "move") and \
                        m._exists(op["dst"]) and \
                        m.lookup(op["dst"]).kind == "file":
                    return True
                m.apply(op)
            return False

        self.assertTrue(over(step))
        real = wfuzz.same_failure
        try:
            wfuzz.same_failure = lambda a, st, *rest: over(st)
            m = wmin.minimize(args_for(self.tmp), step, self.img["3.14"],
                              "3.14", "links", None, "stand-in",
                              os.path.join(self.tmp, "min"), 60)
        finally:
            wfuzz.same_failure = real
        self.assertIsNotNone(m)
        self.assertTrue(over(m))
        # 1-minimal: a chain of renames stays, everything else goes
        self.assertLessEqual(len(m["ops"]), len(step["ops"]) // 10,
                             steplib.format_step(m))


@unittest.skipUnless(os.access(WSTEP, os.X_OK), "refs-wstep not built")
@unittest.skipUnless(os.path.isdir(RSET_1X), "no 1.x seed set at %s (tests/"
                     "lab/w21/roundtrip-set.sh --v1x)" % RSET_1X)
class V1xTests(unittest.TestCase):
    """ReFS 1.1 and 1.2 (spec 057 T088)"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wfuzz-1x.")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_on(self, step, version, what, profile="mixed", **kw):
        out = os.path.join(self.tmp, "%s-%s-%s" % (version, what, profile))
        os.makedirs(out)
        res = wfuzz.run_step(
            args_for(out, **kw), step,
            os.path.join(RSET_1X, "%s-64k-%s" % (version, what), "seed.raw"),
            version, profile, out)
        return res, os.path.join(out, "exec")

    def test_seed_set(self):
        """Both versions have the same folders, all found by images()"""
        names = sorted(os.listdir(RSET_1X))
        for v in steplib.V1X_VERSIONS:
            found = wfuzz.images(RSET_1X, [v])
            self.assertEqual(len(found), len([n for n in names if
                                              n.startswith(v + "-")]))
            self.assertGreaterEqual(len(found), 12)
        self.assertEqual({n[4:] for n in names if n.startswith("1.1-")},
                         {n[4:] for n in names if n.startswith("1.2-")})

    def test_pick(self):
        """Every profile of 1.x comes up, also with a change journal, but on
        the full volume only its own; no named streams on 1.1"""
        seen, journal = set(), set()
        for seed in range(400):
            p, image, v = wfuzz.pick(seed, RSET_1X, list(wfuzz.PROFILES_1X),
                                     ["1.1", "1.2"])[:3]
            seen.add((p, v))
            if "-journal" in image:
                journal.add((p, v))
            else:
                self.assertNotEqual(p, "journal", image)
            if wfuzz.full_journal(image):
                self.assertEqual(p, "journal", image)
            self.assertEqual(p == "fullvol", "-fullvol" in image, image)
        want = {(p, v) for p in wfuzz.PROFILES_1X for v in ("1.1", "1.2")}
        want -= {("streams", "1.1")}
        self.assertEqual(seen, want)
        self.assertEqual(journal, {x for x in want if x[0] != "fullvol"})

    def test_generated_steps_pass(self):
        """Per commit, after the unmount and in the cuts, on volumes
        Windows wrote"""
        count = collections.Counter()
        for v in steplib.V1X_VERSIONS:
            for profile, what in (("mixed", "moved"), ("names", "pairs"),
                                  ("names", "case"), ("held", "4kn"),
                                  ("namespace", "leaves"),
                                  ("data", "integ")):
                step = steplib.gen_step(31, 120, v, 64 << 10, "wf31",
                                        fmt="v2", profile=profile)
                res, _ = self.run_on(step, v, what, profile)
                self.assertTrue(res["ok"], "%s %s: %s\n%s" % (
                    v, what, res["signature"], res["text"]))
                self.assertGreater(res["commits"], 1)
                self.assertGreater(res["cuts"], 1)
                self.assertGreater(res["refused"], 2)
                count.update(res["cover"])
        for k in ("rename", "move", "delete", "rmdir", "create", "write"):
            self.assertGreater(count["kind:" + k], 5, k)

    def test_refusals(self):
        """What 1.x cannot do is refused and changes nothing"""
        ops = [{"op": "mkdir", "path": "/wf"},
               {"op": "create", "path": "/wf/File", "size": 5000,
                "pattern": "lab", "seed": 1},
               {"op": "link", "path": "/wf/file", "dst": "/wf/l",
                "expect": "EPERM"},
               {"op": "easet", "path": "/wf/FILE", "name": "LAB", "size": 9,
                "seed": 2, "expect": "EOPNOTSUPP"},
               {"op": "rpset", "path": "/wf/File", "size": 40, "seed": 3,
                "expect": "EOPNOTSUPP"},
               {"op": "attrib", "path": "/wf/File", "bits": 0x80000,
                "expect": "EINVAL"},
               {"op": "create", "path": "/WF/fILE", "size": 1,
                "pattern": "lab", "seed": 4, "expect": "EEXIST"},
               {"op": "rename", "path": "/wf", "dst": "/WF/in",
                "expect": "EINVAL"},
               {"op": "sync"}]
        for v, big in (("1.1", "EOPNOTSUPP"), ("1.2", "EFBIG")):
            more = [{"op": "stream", "path": "/wf/File", "stream": "s",
                     "size": 131073, "seed": 5, "expect": big}]
            if v == "1.2":
                more.append({"op": "create", "path": "/wf/\u01bf",
                             "size": 0, "pattern": "lab", "seed": 6,
                             "expect": "EINVAL"})
            step = {"seed": 1, "format": "v2", "gen": 3, "ops": ops + more}
            res, _ = self.run_on(step, v, "fresh")
            self.assertTrue(res["ok"], res["text"])
            self.assertEqual(res["unsupported"], 0)
            self.assertEqual(res["refused"], 6 + len(more), v)

    def planted(self, change, version="1.2"):
        """The signature of a passing run after change(ops, checks)."""
        step = {"seed": 1, "format": "v2", "gen": 3, "ops": [
            {"op": "mkdir", "path": "/wf"},
            {"op": "create", "path": "/wf/OneFile", "size": 5000,
             "pattern": "lab", "seed": 1},
            {"op": "sync"},
            {"op": "rename", "path": "/WF/onefile", "dst": "/wf/Second"},
            {"op": "link", "path": "/wf/second", "dst": "/wf/l",
             "expect": "EPERM"},
            {"op": "sync"}]}
        res, d = self.run_on(step, version, "fresh", cuts=40)
        self.assertTrue(res["ok"], res["text"])
        files = {}
        with open(os.path.join(d, "ops.json"), encoding="utf-8") as f:
            files["ops"] = json.load(f)
        with open(os.path.join(d, "checks.jsonl"), encoding="utf-8") as f:
            files["checks"] = [json.loads(x) for x in f]
        change(files["ops"], files["checks"])
        with open(os.path.join(d, "ops.json"), "w", encoding="utf-8") as f:
            json.dump(files["ops"], f)
        with open(os.path.join(d, "checks.jsonl"), "w",
                  encoding="utf-8") as f:
            f.writelines(json.dumps(x) + "\n" for x in files["checks"])
        v = wfuzz.judge(step, version, "mixed", d)
        shutil.rmtree(os.path.dirname(d))
        return v.signature

    @staticmethod
    def of_kind(checks, kind):
        return [c for c in checks if c["kind"] == kind]

    def test_planted_faults(self):
        """Each fault put into the outputs of a good run is found"""
        def refused_link_ok(ops, checks):
            ops[4]["errno"] = 0

        def wrong_errno(ops, checks):
            ops[4]["errno"] = 22

        def refused_but_changed(ops, checks):
            ops[4]["dirty"] = True

        def name_in_other_case(ops, checks):
            for e in self.of_kind(checks, "final")[0]["manifest"]["entries"]:
                e["path"] = e["path"].replace("Second", "second")

        def file_lost(ops, checks):
            m = self.of_kind(checks, "final")[0]["manifest"]
            m["entries"] = [e for e in m["entries"]
                            if e["path"] != "wf/Second"]

        def strict_error(ops, checks):
            self.of_kind(checks, "commit")[0]["check"].update(
                errors=1, first="strict V1 F-V1X-061: x")

        def synced_lost(ops, checks):
            m = self.of_kind(checks, "cut")[-1]["manifest"]
            m["entries"] = [e for e in m["entries"]
                            if not e["path"].startswith("wf")]

        def clean_commit(ops, checks):
            self.of_kind(checks, "commit")[0]["check"]["clean"] = True

        def clean_cut(ops, checks):
            c = [c for c in self.of_kind(checks, "cut")
                 if not c["check"]["clean"] and
                 c["n"] <= ops[-1]["end_ns"]]
            c[-1]["check"]["clean"] = True

        def unclean_end(ops, checks):
            self.of_kind(checks, "cut")[-1]["check"]["clean"] = False

        for change, want in ((refused_link_ok, "errno:link:EPERM:ok"),
                             (wrong_errno, "errno:link:EPERM:EINVAL"),
                             (refused_but_changed, "dirty:link34"),
                             (name_in_other_case, "model:final:missing"),
                             (file_lost, "model:final:missing"),
                             (strict_error, "strict:commit:V1"),
                             (synced_lost, "cut:lost"),
                             (clean_commit, "payload:commit"),
                             (clean_cut, "payload:cut"),
                             (unclean_end, "payload:cut")):
            for v in steplib.V1X_VERSIONS:
                with self.subTest(fault=change.__name__, version=v):
                    self.assertEqual(self.planted(change, v), want)

    def test_full_volume(self):
        """A create refused for space: the file is gone again, its folder
        has the times of both changes, a commit inside the call may show
        the empty file; one that stays is found"""
        ops = [{"op": "mkdir", "path": "/wf"},
               {"op": "settime", "path": "/wf",
                "mtime": "2025-06-13T08:16:03Z"}]
        ops += [{"op": "create", "path": "/wf/F%d" % i, "size": 262144,
                 "pattern": "lab", "seed": i} for i in range(30)]
        step = {"seed": 1, "format": "v2", "gen": 3,
                "ops": ops + [{"op": "sync"}]}
        for v in steplib.V1X_VERSIONS:
            res, d = self.run_on(step, v, "fullvol", "fullvol")
            self.assertTrue(res["ok"], res["text"])
            self.assertGreater(res["nospace"], 5)
            with open(os.path.join(d, "ops.json"), encoding="utf-8") as f:
                self.assertEqual(json.load(f)[31]["errno"], 28)
            with open(os.path.join(d, "checks.jsonl"),
                      encoding="utf-8") as f:
                checks = [json.loads(x) for x in f]
            for m in [c["manifest"] for c in self.of_kind(checks, "final")]:
                m["entries"].append(dict(next(
                    e for e in m["entries"] if e["path"] == "wf/F0"),
                    path="wf/F29"))
            with open(os.path.join(d, "checks.jsonl"), "w",
                      encoding="utf-8") as f:
                f.writelines(json.dumps(x) + "\n" for x in checks)
            self.assertEqual(wfuzz.judge(step, v, "fullvol", d).signature,
                             "model:final:extra")

    def test_journal(self):
        """A volume with a change journal runs as any other"""
        step = steplib.gen_step(3, 20, "1.2", 4096, "wf3", fmt="v2")
        res, _ = self.run_on(step, "1.2", "journal", "journal")
        self.assertTrue(res["ok"], res["text"])
        self.assertGreater(res["commits"], 0)
        self.assertEqual(wfuzz.judge_profile("/x/1.2-64k-journal/seed.raw",
                                             "journal"), "journal")
        self.assertEqual(wfuzz.judge_profile(
            "/x/1.2-64k-journal-full/seed.raw", "journal"), "fullvol")


class JudgeTests(unittest.TestCase):
    def test_partial_cut_rule(self):
        """Q-006: a data operation cut at a page boundary is counted"""
        ops = [{"op": "create", "path": "/f", "size": 300000,
                "pattern": "lab", "seed": 1}]
        step = {"seed": 1, "ops": ops, "format": "v2", "gen": 1}
        wfuzz.opstate.DATA_IN_PLACE = True
        states = wfuzz.opstate.build_states(step, "-", "3.14", {0: "ok"})
        man = steplib.build_manifest([steplib.make_entry(
            "f", "file", 131072, None, [], False, 1, None)], "x")
        recs = [{"index": 0, "return": "ok", "end_ns": 10}]
        rep, partial = wfuzz.classify_cut(step, recs, states, man, 5)
        self.assertTrue(rep["ok"] and partial, rep["violations"])
        man["entries"][0]["size"] = 1000
        rep, partial = wfuzz.classify_cut(step, recs, states, man, 5)
        self.assertFalse(rep["ok"])

    def test_full_volume_before_a_rule(self):
        """wfuzz seeds 130000044, 130000068, 160000055: on a full volume the check for
        room answers a new name before the name, the link rule or a held
        deleted file is looked at; that is accepted there only, for these rules only, and only
        when nothing changed"""
        ok = {"opened": True, "errors": 0, "read_errors": 0, "leaks": 0,
              "clean": True}
        tmp = tempfile.mkdtemp(prefix="wfuzz-judge.")
        self.addCleanup(shutil.rmtree, tmp, True)

        def judge(text, profile="fullvol", dirty=False):
            step = steplib.parse_text(
                "step v2 seed=7 gen=3\nmkdir   /d\n"
                "create  /d/f size=0 pattern=lab seed=5\n"
                "create  /d/g size=0 pattern=lab seed=5\n"
                "hold    /d/g h=1\ndelete  /d/g\n" + text)
            model = steplib.Model(steplib.RULES["3.4"]())
            before = model.manifest()
            for op in step["ops"][:5]:
                model.apply(op)
            model.close_held()      # the executor's, at the end
            recs = [{"index": i, "errno": e, "start_ns": 0, "end_ns": 0,
                     "dirty": e == 28 and dirty}
                    for i, e in enumerate((0, 0, 0, 0, 0, 28))]
            with open(os.path.join(tmp, "ops.json"), "w",
                      encoding="utf-8") as f:
                json.dump(recs, f)
            with open(os.path.join(tmp, "checks.jsonl"), "w",
                      encoding="utf-8") as f:
                for x in ({"kind": "before", "check": ok,
                           "manifest": before},
                          {"kind": "final", "n": 0, "op": 6, "mid": False,
                           "events": 9, "check": ok,
                           "manifest": model.manifest()}):
                    f.write(json.dumps(x) + "\n")
            with open(os.path.join(tmp, "result.json"), "w",
                      encoding="utf-8") as f:
                json.dump({"status": "ran", "events": 9, "poisoned": False,
                           "close_errno": 0}, f)
            return wfuzz.judge(step, "3.4", profile, tmp)

        name = "mkdir   /d/n14. expect=EINVAL\n"
        link = "link    /d/f /d/l8 expect=EPERM\n"
        held = "mkdir   /d/g expect=EBUSY\n"
        for text in (name, link, held):
            v = judge(text)
            self.assertTrue(v.ok, v.failures)
            self.assertFalse(judge(text, "mixed").ok)
            self.assertFalse(judge(text, dirty=True).ok)
        self.assertFalse(judge("delete  /d/x expect=ENOENT\n").ok)

    def test_fault_call_under_way(self):
        """FR-014, wfuzz seed 10001381 (the beta3 gate): a commit inside
        the call that then fails with EIO is on the disk (a sparse extend
        committed past the session's bound, its zeros failed); the image
        the device kept shows that call new or cut short, never a half
        done earlier operation, and a durable one still may not be lost"""
        step = steplib.parse_text(
            "step v2 seed=7 gen=2\n"
            "mkdir   /d\n"
            "create  /d/f size=1000 pattern=lab seed=5\n"
            "commit\n"
            "sparse  /d/f size=300000 zero=200000,50000 seed=6\n"
            "mkdir   /d/g\n")
        rules = steplib.RULES["3.14"]
        model = steplib.Model(rules())
        before = model.manifest()
        for op in step["ops"][:4]:
            model.apply(op)
        after = model.manifest()
        ok = {"opened": True, "errors": 0, "read_errors": 0, "leaks": 0,
              "clean": False}
        recs = [{"index": i, "errno": e, "start_ns": s, "end_ns": n,
                 "dirty": False}
                for i, (e, s, n) in enumerate([(0, 0, 2), (0, 2, 5),
                                               (0, 5, 8), (5, 8, 20),
                                               (30, 20, 20)])]
        tmp = tempfile.mkdtemp(prefix="wfuzz-judge.")
        self.addCleanup(shutil.rmtree, tmp, True)

        def judge(man):
            with open(os.path.join(tmp, "ops.json"), "w",
                      encoding="utf-8") as f:
                json.dump(recs, f)
            with open(os.path.join(tmp, "checks.jsonl"), "w",
                      encoding="utf-8") as f:
                for x in ({"kind": "before", "check": ok,
                           "manifest": before},
                          {"kind": "final", "n": 0, "op": 5, "mid": False,
                           "events": 20, "check": ok, "manifest": man}):
                    f.write(json.dumps(x) + "\n")
            with open(os.path.join(tmp, "result.json"), "w",
                      encoding="utf-8") as f:
                json.dump({"status": "ran", "events": 20, "poisoned": True,
                           "close_errno": 5}, f)
            return wfuzz.judge(step, "3.14", "mixed", tmp, True)

        v = judge(after)                # the extend committed
        self.assertTrue(v.ok, v.failures)
        self.assertEqual(v.notes["poisoned_at"], 3)
        cut = json.loads(json.dumps(after))
        f = next(e for e in cut["entries"] if e["path"] == "d/f")
        f["size"] = 131072              # the data so far (Q-006)
        v = judge(cut)
        self.assertTrue(v.ok, v.failures)
        self.assertEqual(v.prefix_cuts, 1)
        f["size"] = 5000                # no state of the call
        self.assertEqual(judge(cut).signature, "cut:half")
        cut["entries"].remove(f)        # the synced create lost
        self.assertEqual(judge(cut).signature, "cut:lost")
        # the commit at a bound behind a call that is ok (seed 58100448)
        recs[3]["errno"] = 0
        v = judge(after)
        self.assertTrue(v.ok, v.failures)
        self.assertEqual(v.notes["poisoned_at"], 3)
        self.assertEqual(judge(cut).signature, "cut:lost")
        recs[3]["errno"] = 17           # not ok: no commit behind it
        self.assertFalse(judge(after).ok)
        # an ok call with the last event, the next one fails (seed 58400317)
        recs[2]["end_ns"] = recs[3]["start_ns"] = 20
        recs[3]["errno"] = 5
        v = judge(after)
        self.assertTrue(v.ok, v.failures)
        self.assertEqual(v.notes["poisoned_at"], 3)

    def test_top_folder(self):
        """top.txt beside a seed: the same step, all of it in that folder"""
        tmp = tempfile.mkdtemp(prefix="wfuzz-top.")
        self.addCleanup(shutil.rmtree, tmp, True)
        args = argparse.Namespace(ops=60, max_size=65536, refuse=0.1)
        img = os.path.join(tmp, "seed.raw")
        plain = wfuzz.gen_for(5, args, "1.2", "mixed", img)["ops"]
        with open(os.path.join(tmp, "top.txt"), "w", encoding="utf-8") as f:
            f.write("/I\n")
        below = wfuzz.gen_for(5, args, "1.2", "mixed", img)["ops"]
        self.assertEqual(len(below), len(plain))
        for a, b in zip(plain, below):
            for k in ("path", "dst"):
                self.assertEqual("/I" + a[k] if k in a else None, b.get(k))
        self.assertEqual(below[0]["path"], "/I/wf5")
        full = os.path.join(tmp, "1.2-64k-journal-full", "seed.raw")
        self.assertLess(len(wfuzz.gen_for(5, args, "1.2", "mixed",
                                          full)["ops"]), len(plain))

    def test_errno_check_unfollowed(self):
        """The model cannot follow (an extend below the size, beta3 gate
        fuse-fuzz): the check ends there without a mismatch, the reason in
        the notes; a wrong errno before it still counts"""
        ops = [{"op": "mkdir", "path": "/d"},
               {"op": "create", "path": "/d/f", "size": 4000,
                "pattern": "lab", "seed": 7},
               {"op": "extend", "path": "/d/f", "size": 100},
               {"op": "mkdir", "path": "/d"}]
        step = {"seed": 1, "ops": ops, "format": "v2", "gen": 2}
        res = {0: "ok", 1: "ok", 2: "ok", 3: "ok"}
        notes = []
        self.assertEqual(wfuzz.errno_check(step, "3.14", "-", res,
                                           "mixed", notes), [])
        self.assertEqual(len(notes), 1)
        self.assertIn("op 2 ", notes[0])
        self.assertIn("cannot follow", notes[0])
        res[1] = "EEXIST"
        bad = wfuzz.errno_check(step, "3.14", "-", res)
        self.assertTrue(bad)
        self.assertIn("op 1 ", bad[0])

    def test_errno_check_partial(self):
        """A sparse file whose zeros are not supported is there: later calls
        on it are no surprise"""
        step = steplib.parse_text("""step v2 seed=1 gen=3
sparse /a size=9000 zero=0,4096 seed=1
falloc /a size=20000
create /a size=5 pattern=lab seed=1 expect=EEXIST
""")
        res = {0: "ENOTSUP", 1: "ok", 2: "EEXIST"}
        self.assertEqual(len(wfuzz.errno_check(step, "1.1", "-", res)), 1)
        partial = wfuzz.opstate.partials(
            [{"index": 0, "partial": ["create /a size=9000 pattern=lab seed=1"]},
             {"index": 1}])
        self.assertEqual(wfuzz.errno_check(step, "1.1", "-", res,
                                           partial=partial), [])

    def test_errno_check_1x_and_full(self):
        """The refusals of 1.x, and a full volume: what a refused create
        left behind may be used, other files keep their rules"""
        step = steplib.parse_text("""step v2 seed=1 gen=3
create /a size=5 pattern=lab seed=1
rpset /a size=9 seed=2 expect=EOPNOTSUPP
attrib /a bits=524288 expect=EINVAL
create /b size=90000 pattern=lab seed=3
append /b len=7 seed=4
rename /b /c
delete /c
delete /a
""")
        res = {0: "ok", 1: "EPERM", 2: "EINVAL", 3: "ENOSPC", 4: "ok",
               5: "ok", 6: "ok", 7: "ok"}
        self.assertEqual(wfuzz.errno_check(step, "1.1", "-", res,
                                           "fullvol"), [])
        self.assertEqual(len(wfuzz.errno_check(
            step, "1.1", "-", {**res, 2: "ok"}, "fullvol")), 1)
        self.assertEqual(len(wfuzz.errno_check(
            step, "1.1", "-", {**res, 7: "ENOENT"}, "fullvol")), 1)
        # without the profile: the ENOSPC, and the append to that file
        self.assertEqual(len(wfuzz.errno_check(step, "1.1", "-", res)), 2)

    def test_signatures(self):
        self.assertEqual(wfuzz.sanitizer_sig(
            "==1==ERROR: AddressSanitizer: heap-use-after-free on\n"
            "    #0 0x1 in ws_do tests/x.c:1\n"),
            "asan:heap-use-after-free@ws_do")
        self.assertEqual(wfuzz.strict_sig("cut", {
            "first": "strict S8 F-WR-020: x"}), "strict:cut:S8")


class ListCorpusTests(unittest.TestCase):
    """list-corpus names a step whose seed image is missing and exits 1
    (the release gate gave fuse-e2e.sh a path that was not there)."""

    def test_missing_seed(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            corpus = os.path.join(tmp, "corpus")
            rset = os.path.join(tmp, "rset")
            os.makedirs(os.path.join(rset, "here"))
            open(os.path.join(rset, "here", "seed.raw"), "w").close()
            os.makedirs(corpus)
            for name, folder in (("a.step", "here"), ("b.step", "gone")):
                with open(os.path.join(corpus, name), "w") as f:
                    f.write("# image: rset:%s\n# version: 3.7\n"
                            "step v2 seed=1 gen=2\nmkdir   /x\n" % folder)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = wfuzz.main(["list-corpus", corpus, "--rset", rset])
            self.assertEqual(rc, 1)
            self.assertEqual([ln.split("\t")[0] for ln in
                              out.getvalue().splitlines()],
                             [os.path.join(corpus, "a.step")])
            self.assertIn("b.step: no seed image", err.getvalue())
            # ENOSPC is judged by the volume: a full journal is a full one
            os.makedirs(os.path.join(rset, "1.2-64k-journal-full"))
            open(os.path.join(rset, "1.2-64k-journal-full", "seed.raw"),
                 "w").close()
            with open(os.path.join(corpus, "c.step"), "w") as f:
                f.write("# image: rset:1.2-64k-journal-full\n# version: 1.2\n"
                        "# profile: journal\nstep v2 seed=1 gen=2\n"
                        "mkdir   /x\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(io.StringIO()):
                wfuzz.main(["list-corpus", corpus, "--rset", rset])
            self.assertEqual([ln.split("\t")[3] for ln in
                              out.getvalue().splitlines()],
                             ["mixed", "fullvol"])
            os.makedirs(os.path.join(rset, "gone"))
            open(os.path.join(rset, "gone", "seed.raw"), "w").close()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(wfuzz.main(["list-corpus", corpus,
                                             "--rset", rset]), 0)


class WstepBinTests(unittest.TestCase):
    """The executor wfuzz.py picks: refs-wstep-asan before refs-wstep, and
    never a build older than its sources (the 2.2 gate's write part ran a
    refs-wstep-asan from before the 044 F5 fix: corpus step 0003 failed
    with the old EIO)."""

    def tree(self, tmp, names):
        u = os.path.join(tmp, "userspace")
        os.makedirs(os.path.join(u, "build"))
        with open(os.path.join(u, "src.c"), "w") as f:
            f.write("int x;\n")
        with open(os.path.join(u, "Makefile"), "w") as f:
            for n in ("refs-wstep-asan", "refs-wstep"):
                f.write("build/%s: src.c\n\ttouch $@\n" % n)
        for n in names:
            p = os.path.join(u, "build", n)
            open(p, "w").close()
            os.chmod(p, 0o755)
        return u

    def age(self, u, name, secs):
        p = os.path.join(u, "build", name)
        t = os.stat(os.path.join(u, "src.c")).st_mtime - secs
        os.utime(p, (t, t))

    def test_pick_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            u = self.tree(tmp, ["refs-wstep"])
            self.assertEqual(wfuzz.wstep_bin(None, tmp),
                             os.path.join(u, "build", "refs-wstep"))
            u = self.tree(os.path.join(tmp, "b"),
                          ["refs-wstep", "refs-wstep-asan"])
            self.assertEqual(wfuzz.wstep_bin(None, os.path.join(tmp, "b")),
                             os.path.join(u, "build", "refs-wstep-asan"))
            self.assertEqual(wfuzz.wstep_bin("/x/given", tmp), "/x/given")

    def test_stale_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            u = self.tree(tmp, ["refs-wstep", "refs-wstep-asan"])
            self.age(u, "refs-wstep-asan", 3600)
            with self.assertRaises(SystemExit) as cm:
                wfuzz.wstep_bin(None, tmp)
            self.assertIn("refs-wstep-asan is older than the code",
                          str(cm.exception.code))
            os.unlink(os.path.join(u, "build", "refs-wstep-asan"))
            self.age(u, "refs-wstep", 3600)
            with self.assertRaises(SystemExit) as cm:
                wfuzz.wstep_bin(None, tmp)
            self.assertIn("refs-wstep is older than the code",
                          str(cm.exception.code))


if __name__ == "__main__":
    unittest.main()
