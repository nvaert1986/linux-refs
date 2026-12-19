#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Tests of step format v2, the v2 generator and the refusal rules (spec
044 T001 to T005).  Python 3 standard library; the round-trip set's step
files are used when /mnt/vm/linux-refs-w21/roundtrip-2 is there."""

import glob
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "crash"))
import step as steplib  # noqa: E402
import opstate  # noqa: E402

RSET = os.environ.get("REFS_RSET", "/mnt/vm/linux-refs-w21/roundtrip-2")


def model_of(ops, version="3.14"):
    m = steplib.Model(steplib.RULES[version]())
    for op in ops:
        m.apply(op)
    return m


def snapshot(m):
    return json.dumps(m.manifest(), sort_keys=True), sorted(m.handles)


class FormatTests(unittest.TestCase):
    """T001: v1 unchanged, v2 a superset."""

    def test_v1_files_of_the_round_trip_set(self):
        files = sorted(glob.glob(os.path.join(RSET, "*", "step-run",
                                              "step.txt")))
        if not files:
            self.skipTest("no round-trip set at %s" % RSET)
        for path in files:
            with open(path, encoding="utf-8") as f:
                text = f.read()
            step = steplib.parse_text(text)
            self.assertEqual(step["format"], "v1")
            self.assertEqual(steplib.format_step(step), text, path)
            # the 4 KiB folders were made by gen with today's v1 choices
            name = path.split(os.sep)[-3]
            if name.endswith("-4k"):
                v = name[5:] if name.startswith("mkfs-") else name
                again = steplib.gen_step(step["seed"], len(step["ops"]),
                                         v.split("-")[0], overwrite=False)
                self.assertEqual(steplib.format_step(again), text, path)

    def test_gen_v1_is_the_default_and_unchanged(self):
        a = steplib.gen_step(5, 60, "3.7")
        b = steplib.gen_step(5, 60, "3.7", fmt="v1")
        self.assertEqual(steplib.format_step(a), steplib.format_step(b))
        self.assertTrue(steplib.format_step(a).startswith("step v1 seed=5\n"))

    def test_v2_round_trip(self):
        for profile in steplib.PROFILES:
            step = steplib.gen_step(9, 300, "3.14", fmt="v2",
                                    profile=profile)
            text = steplib.format_step(step)
            self.assertTrue(text.startswith("step v2 seed=9 gen=%d\n"
                                            % steplib.GEN_VERSION))
            again = steplib.parse_text(text)
            self.assertEqual(steplib.format_step(again), text)
            self.assertEqual(again["gen"], steplib.GEN_VERSION)

    def test_v2_operations_only_in_v2(self):
        for line in ("move /a /b", "commit", "hold /a h=1",
                     "write /a off=0 len=1 via=1", "mkdir /a expect=EEXIST"):
            with self.assertRaises(steplib.StepError):
                steplib.parse_text("step v1 seed=1\n%s\n" % line)
            steplib.parse_text("step v2 seed=1 gen=1\n%s\n" % line)

    def test_v2_errors(self):
        for line in ("mkdir /a expect=EWHAT", "attrib /a bits=16",
                     "move /a", "close"):
            with self.assertRaises(steplib.StepError):
                steplib.parse_text("step v2 seed=1 gen=1\n%s\n" % line)

    def test_deterministic(self):
        a = steplib.gen_step(77, 400, "3.4", fmt="v2", profile="held")
        b = steplib.gen_step(77, 400, "3.4", fmt="v2", profile="held")
        self.assertEqual(steplib.format_step(a), steplib.format_step(b))


class GeneratorTests(unittest.TestCase):
    """T002: profiles, new kinds, every step valid under the model."""

    def test_profiles_follow_their_weights(self):
        for profile, weights in steplib.PROFILES.items():
            counts, n = {}, 0
            step = steplib.gen_step(1, 1500, "3.14", fmt="v2",
                                    profile=profile, refuse=0)
            for op in step["ops"]:
                k = steplib.op_kind(op)
                counts[k] = counts.get(k, 0) + 1
                n += 1
            total = sum(w for k, w in weights.items() if k != "hdelete")
            for k, w in weights.items():
                if k in ("hdelete", "delete", "close"):
                    continue        # a held delete is a delete line
                share = counts.get(k, 0) / n
                self.assertLess(abs(share - w / total), 0.10,
                                "%s %s: %.3f, weight %.3f"
                                % (profile, k, share, w / total))

    def test_new_kinds_appear(self):
        seen = set()
        for profile in ("mixed", "held", "data", "links"):
            step = steplib.gen_step(3, 800, "3.14", fmt="v2",
                                    profile=profile)
            seen |= {steplib.op_kind(op) for op in step["ops"]}
        for k in ("move", "extend", "falloc", "attrib", "hold", "close",
                  "commit", "hwrite", "happend", "htrunc"):
            self.assertIn(k, seen)

    def test_steps_are_valid(self):
        for version in steplib.VERSIONS:
            for profile in steplib.PROFILES:
                step = steplib.gen_step(11, 200, version, fmt="v2",
                                        profile=profile, prefix="wf")
                m = steplib.Model(steplib.RULES[version]())
                m.apply_step(step)      # expect= checked on the way
                self.assertEqual(m.handles, {}, "handles left open")

    def test_refusal_share(self):
        step = steplib.gen_step(21, 1500, "3.7", fmt="v2", refuse=0.10)
        share = sum(1 for op in step["ops"] if "expect" in op) / 1500
        self.assertGreater(share, 0.05)
        self.assertLess(share, 0.15)


class RefusalTests(unittest.TestCase):
    """T003: one case per rule of REFUSALS: the errno, nothing changed."""

    START = [
        {"op": "mkdir", "path": "/d"},
        {"op": "mkdir", "path": "/d/e"},
        {"op": "mkdir", "path": "/x"},
        {"op": "create", "path": "/d/f", "size": 10, "pattern": "lab",
         "seed": 1},
        {"op": "create", "path": "/g", "size": 5, "pattern": "lab",
         "seed": 1},
        {"op": "create", "path": "/r", "size": 5, "pattern": "lab",
         "seed": 1},
        {"op": "setattr", "path": "/r", "readonly": 1},
        {"op": "create", "path": "/h", "size": 5, "pattern": "lab",
         "seed": 1},
        {"op": "hold", "path": "/h", "h": 1},
        {"op": "create", "path": "/p", "size": 5, "pattern": "lab",
         "seed": 1},
        {"op": "hold", "path": "/p", "h": 2},
        {"op": "delete", "path": "/p"},
    ]
    CASES = {
        "noent": {"op": "write", "path": "/nope", "off": 0, "len": 1,
                  "seed": 1},
        "notdir": {"op": "rmdir", "path": "/g"},
        "isdir": {"op": "write", "path": "/d", "off": 0, "len": 1,
                  "seed": 1},
        "exists": {"op": "mkdir", "path": "/d"},
        "noreplace": {"op": "move", "path": "/d/f", "dst": "/g",
                      "noreplace": 1},
        "notempty": {"op": "rmdir", "path": "/d"},
        "intoself": {"op": "rename", "path": "/d", "dst": "/d/e/z"},
        "exchange": {"op": "move", "path": "/d/f", "dst": "/g",
                     "exchange": 1},
        "badname": {"op": "create", "path": "/x/aux.txt", "size": 0,
                    "pattern": "lab", "seed": 1},
        "ro_write": {"op": "append", "path": "/r", "len": 3, "seed": 1},
        "ro_delete": {"op": "delete", "path": "/r"},
        "ro_target": {"op": "rename", "path": "/g", "dst": "/r"},
        "link_dir": {"op": "link", "path": "/d", "dst": "/x/l"},
        "busy_hidden": {"op": "create", "path": "/p", "size": 1,
                        "pattern": "lab", "seed": 1},
        "busy_open": {"op": "rename", "path": "/g", "dst": "/h"},
        "nodata": {"op": "delete", "path": "/g", "stream": "none"},
    }

    CASES["special"] = ({"op": "symlink", "path": "/x/s"}, "3.3")

    def check(self, rule, op, version="3.14"):
        if isinstance(op, tuple):
            op, version = op
        m = model_of(self.START, version)
        before = snapshot(m)
        self.assertEqual(m.refusal(op), steplib.REFUSALS[rule][0], rule)
        self.assertEqual(m.last_rule, rule)
        self.assertEqual(snapshot(m), before, rule)
        with self.assertRaises(steplib.Refused) as cm:
            m.apply(op)
        self.assertEqual(cm.exception.rule, rule)
        self.assertEqual(snapshot(m), before, rule)

    def test_every_rule(self):
        for rule, op in self.CASES.items():
            with self.subTest(rule=rule):
                self.check(rule, op)
        self.check("link34", {"op": "link", "path": "/g", "dst": "/x/l"},
                   "3.4")
        covered = set(self.CASES) | {"link34"}
        self.assertEqual(covered, set(steplib.REFUSALS))

    def test_rename_of_one_file_onto_itself(self):
        """the VFS: two names of one file: an exchange does nothing,
        RENAME_NOREPLACE is EEXIST before that"""
        m = model_of(self.START + [{"op": "link", "path": "/g",
                                    "dst": "/x/g2"}])
        self.assertIsNone(m.refusal({"op": "move", "path": "/g",
                                     "dst": "/x/g2", "exchange": 1}))
        self.assertEqual(m.refusal({"op": "move", "path": "/g",
                                    "dst": "/x/g2", "noreplace": 1}),
                         "EEXIST")
        self.assertIsNone(m.refusal({"op": "move", "path": "/g",
                                     "dst": "/x/g2"}))

    def test_rename_onto_an_ancestor(self):
        """the VFS: ENOTEMPTY for a target that is an ancestor of the
        source, a file's too (not EISDIR)"""
        m = model_of(self.START)
        self.assertEqual(m.refusal({"op": "rename", "path": "/d/f",
                                    "dst": "/d"}), "ENOTEMPTY")
        self.assertEqual(m.refusal({"op": "rename", "path": "/d/e",
                                    "dst": "/d"}), "ENOTEMPTY")

    def test_rename_resolves_both_parents_first(self):
        """the VFS: a file in the target's path is ENOTDIR, also when the
        source is missing"""
        m = model_of(self.START)
        self.assertEqual(m.refusal({"op": "move", "path": "/nope",
                                    "dst": "/g/x", "exchange": 1}),
                         "ENOTDIR")
        self.assertEqual(m.refusal({"op": "rename", "path": "/nope",
                                    "dst": "/d/y"}), "ENOENT")

    def test_punch_reads_as_zeros_and_keeps_the_size(self):
        """2.4, F-WR-135: punch from 0, the part past the end ignored"""
        for size, zeros in ((4096, 5), (3, 3)):
            m = model_of(self.START)
            g = m.lookup("/g")
            old = bytes(g.blob.buf)
            m.apply({"op": "falloc", "path": "/g", "size": size,
                     "punch": 1})
            self.assertEqual(bytes(g.blob.buf), bytes(zeros) + old[zeros:])
        m = model_of(self.START)     # /r is read-only
        self.assertEqual(m.refusal({"op": "falloc", "path": "/r",
                                    "size": 1, "punch": 1}), "EPERM")

    def test_symlink_and_mknod_make_other_entries(self):
        """spec 051: 3.4, 3.7 and 3.14 list them as the scanner does"""
        for version in ("3.4", "3.7", "3.14", "3.7u", "3.14u"):
            m = model_of(self.START, version)
            m.apply({"op": "symlink", "path": "/x/s"})
            m.apply({"op": "mknod", "path": "/x/n"})
            ents = {e["path"]: e for e in m.manifest()["entries"]}
            for p in ("x/s", "x/n"):
                self.assertEqual(ents[p]["type"], "other", (version, p))
            self.assertEqual(m.refusal({"op": "mknod", "path": "/x/s"}),
                             "EEXIST")
            self.assertEqual(m.refusal({"op": "rmdir", "path": "/x"}),
                             "ENOTEMPTY")
        for version in ("3.1", "3.2", "3.3"):
            m = model_of(self.START, version)
            self.assertEqual(m.refusal({"op": "symlink", "path": "/x/s"}),
                             "EOPNOTSUPP", version)

    def test_valid_ops_are_not_refused(self):
        m = model_of(self.START)
        before = snapshot(m)
        op = {"op": "write", "path": "/g", "off": 0, "len": 2, "seed": 3}
        self.assertIsNone(m.refusal(op))
        self.assertEqual(snapshot(m), before)

    def test_bad_names(self):
        for name in ("a.", "a ", "CON", "con.txt", "LPT1", "a?b", "a*b",
                     "a<b", "a>b", "a|b", 'a"b'):
            self.assertTrue(steplib.bad_name(name), name)
        for name in ("a", "CONX", "COM0", "a.b", "a b"):
            self.assertFalse(steplib.bad_name(name), name)


class UncheckedTests(unittest.TestCase):
    """T004: a field the model cannot state is skipped and named."""

    def test_unchecked_field(self):
        a = steplib.build_manifest([steplib.make_entry(
            "f", "file", 3, "x" * 64, [], False, 1, None)], "a")
        b = steplib.build_manifest([steplib.make_entry(
            "f", "file", 3, "x" * 64, [], True, 1, None)], "b")
        self.assertTrue(steplib.compare_manifests(a, b))
        self.assertEqual(steplib.compare_manifests(
            a, b, unchecked=("readonly",)), [])
        self.assertIn("archive", steplib.UNCHECKED)


class HeldTests(unittest.TestCase):
    """T005: a held unlinked file is present on the volume until its last
    close (F-WR-082), across a cut too."""

    OPS = [
        {"op": "create", "path": "/f", "size": 100, "pattern": "lab",
         "seed": 4},
        {"op": "hold", "path": "/f", "h": 0},
        {"op": "delete", "path": "/f"},
        {"op": "write", "path": "/f", "off": 0, "len": 10, "via": 0,
         "seed": 5},
        {"op": "close", "h": 0},
    ]

    def test_model(self):
        m = model_of(self.OPS[:3])
        self.assertEqual([e["path"] for e in m.manifest()["entries"]],
                         ["f"])
        with self.assertRaises(steplib.Refused):
            m.lookup("/f")
        m.apply(self.OPS[3])
        m.apply(self.OPS[4])
        self.assertEqual(m.manifest()["entries"], [])

    def test_close_held_at_the_end(self):
        # corpus 0004-held-delete-at-finish: the step ends with the handle
        # still held; the end of the step (wfuzz.py judge() and
        # w21/fuse-e2e.sh) closes it and the deleted file goes
        m = model_of(self.OPS[:3] + [
            {"op": "create", "path": "/g", "size": 1, "pattern": "lab",
             "seed": 6},
            {"op": "hold", "path": "/g", "h": 3}])
        self.assertEqual([e["path"] for e in m.manifest()["entries"]],
                         ["f", "g"])
        self.assertEqual(m.close_held(), [{"op": "close", "h": 0},
                                          {"op": "close", "h": 3}])
        self.assertEqual(m.handles, {})
        self.assertEqual([e["path"] for e in m.manifest()["entries"]],
                         ["g"])
        self.assertEqual(m.close_held(), [])

    def classify(self, observed_ops, returned):
        step = {"seed": 1, "ops": self.OPS, "format": "v2", "gen": 1}
        observed = model_of(observed_ops).manifest()
        recs = [{"index": i, "return": "ok", "end_ns": i + 1}
                for i in range(len(self.OPS))]

        class Log:
            events = [type("E", (), {"time_ns": t}) for t in range(10)]
        return opstate.classify(step, recs, "-", observed, "3.14", Log,
                                returned)

    def test_cut_while_held(self):
        # the cut after the delete: the file is there (pending)
        rep = self.classify(self.OPS[:3], 3)
        self.assertTrue(rep["ok"], rep["violations"])
        # after the close it is gone
        rep = self.classify(self.OPS, 6)
        self.assertTrue(rep["ok"], rep["violations"])

    def test_commit_is_a_sync(self):
        step = {"seed": 1, "format": "v2", "gen": 1, "ops": [
            {"op": "mkdir", "path": "/a"}, {"op": "commit"}]}
        dur = opstate.durable_ops(step, {0: "ok", 1: "ok"}, [True, True])
        self.assertEqual(dur, {0})


if __name__ == "__main__":
    unittest.main()
