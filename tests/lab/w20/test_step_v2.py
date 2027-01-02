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
        covered = set(self.CASES) | {"link34"} | set(steplib.REFUSALS_1X)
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


V1X = ("1.1", "1.2")
# (version, profile, start of the SHA-256 of the step lines) of seed 42 with
# 300 operations, by generator version 3
STEPS_GEN3 = (
    ("3.14", "mixed", "62700a88587aba3b"),
    ("3.4", "namespace", "20f98d87c8782893"),
    ("3.1", "held", "f0ff03d425a73ff8"),
    ("3.7", "streams", "2be7076f3ab44b35"),
    ("3.3", "fullvol", "9207933ce0ac0f62"),
    ("3.2", "data", "c18701abec748512"),
)


class V1xTests(unittest.TestCase):
    """Spec 057 T012: 1.1 and 1.2, what they refuse and what is left out."""

    START = RefusalTests.START

    CASES = {
        "link34": ({"op": "link", "path": "/g", "dst": "/x/l"}, V1X),
        "special": ({"op": "symlink", "path": "/x/s"}, V1X),
        "stream11": ({"op": "stream", "path": "/g", "stream": "s", "size": 1,
                      "seed": 1}, ("1.1",)),
        "stream_big": ({"op": "stream", "path": "/g", "stream": "s",
                        "size": 131073, "seed": 1}, ("1.2",)),
        "name12": ({"op": "mkdir", "path": "/x/a\u01bf"}, ("1.2",)),
        "attr_pin": ({"op": "attrib", "path": "/g", "bits": 0x80000}, V1X),
        "ea1x": ({"op": "easet", "path": "/g", "name": "N", "size": 4,
                  "seed": 1}, V1X),
        "reparse1x": ({"op": "rpset", "path": "/g", "size": 4, "seed": 1},
                      V1X),
    }

    def test_every_refusal(self):
        for rule, (op, versions) in self.CASES.items():
            for version in versions:
                with self.subTest(rule=rule, version=version):
                    RefusalTests.check(self, rule, op, version)
        self.assertEqual(set(self.CASES) - {"link34", "special"},
                         set(steplib.REFUSALS_1X))
        for op in ({"op": "rename", "path": "/g", "dst": "/x/\u01bf"},
                   {"op": "rename", "path": "/g", "dst": "/h\u1f00"}):
            RefusalTests.check(self, "name12", op, "1.2")
        # the other member of a pair is an ordinary name (057 Open 8)
        m = model_of(RefusalTests.START, "1.2")
        for op in ({"op": "mkdir", "path": "/x/a\u01f7"},
                   {"op": "rename", "path": "/g", "dst": "/h\u1f08"}):
            self.assertIsNone(m.refusal(op))
            m.apply(op)

    def test_the_pairs_on_1_2(self):
        """All 113 pairs: a new name with the lower-case member is refused,
        by create, mkdir, rename and move; the upper-case one is not, and
        1.1 and 3.x take both (057 FR-034)"""
        self.assertEqual(len(steplib.CASE_PAIRS), 113)
        for lo, up in steplib.CASE_PAIRS.items():
            for version in V1X + ("3.4", "3.14"):
                for c in (lo, up):
                    m = model_of(self.START, version)
                    want = "EINVAL" if (version, c) == ("1.2", lo) else None
                    for op in ({"op": "create", "path": "/x/a" + c,
                                "size": 0, "pattern": "lab", "seed": 1},
                               {"op": "mkdir", "path": "/x/" + c + "b"},
                               {"op": "rename", "path": "/g",
                                "dst": "/g" + c},
                               {"op": "move", "path": "/g",
                                "dst": "/x/" + c}):
                        self.assertEqual(m.refusal(op), want,
                                         (version, hex(ord(c)), op["op"]))

    def test_link_onto_a_hidden_name(self):
        """/p is deleted while held: a folder is refused first (the VFS), a
        file by the version that has no links, else by the name (wfuzz seeds
        57010008, 57020053)"""
        for src, version, rule in (("/d", "3.14", "link_dir"),
                                   ("/d", "1.2", "link_dir"),
                                   ("/g", "3.14", "busy_hidden"),
                                   ("/g", "1.1", "link34"),
                                   ("/g", "1.2", "link34")):
            RefusalTests.check(self, rule, {"op": "link", "path": src,
                                            "dst": "/p"}, version)

    def test_every_other_rule_holds_too(self):
        for version in V1X:
            for rule, op in RefusalTests.CASES.items():
                if rule == "special":       # another case above
                    continue
                with self.subTest(rule=rule, version=version):
                    RefusalTests.check(self, rule, op, version)

    def test_what_the_other_version_allows(self):
        m = model_of(self.START, "1.2")
        m.apply({"op": "stream", "path": "/g", "stream": "s",
                 "size": 131072, "seed": 1})
        m = model_of(self.START, "1.1")
        m.apply({"op": "mkdir", "path": "/x/a\u01f7"})
        m = model_of(self.START, "3.4")
        with self.assertRaises(steplib.ModelError) as cm:
            m.apply(self.CASES["ea1x"][0])
        self.assertNotIsInstance(cm.exception, steplib.Refused)

    def test_the_new_lines_round_trip(self):
        for op in ("easet /g name=N size=4 seed=2 expect=EOPNOTSUPP",
                   "rpset /g size=4 seed=2 expect=EOPNOTSUPP",
                   "attrib /g bits=524288 expect=EINVAL",
                   "attrib /g bits=1048576 expect=EINVAL"):
            text = "step v2 seed=1 gen=1\n%s\n" % op
            text2 = steplib.format_step(steplib.parse_text(text))
            self.assertEqual(text2.split(), text.split())
        with self.assertRaises(steplib.StepError):
            steplib.parse_text("step v2 seed=1 gen=1\nattrib /g bits=16 "
                               "expect=EINVAL\n")

    def test_left_out_is_named(self):
        for version in V1X:
            left = steplib.RULES[version].left_out
            for k in ("link", "reflink", "snapshot", "dedup",
                      "case-sensitive folder"):
                self.assertIn(k, left, version)
                self.assertRegex(left[k], r"FR-0\d\d|F-", k)
        self.assertIn("stream", steplib.RULES["1.1"].left_out)
        self.assertNotIn("stream", steplib.RULES["1.2"].left_out)
        self.assertEqual(steplib.RULES["3.14"].left_out, {})

    def test_steps_are_valid_and_leave_that_out(self):
        for version in V1X:
            seen = set()
            for seed, profile in enumerate(steplib.PROFILES):
                step = steplib.gen_step(100 + seed, 400, version, fmt="v2",
                                        profile=profile, prefix="wf")
                text = steplib.format_step(step)
                again = steplib.parse_text(text)
                self.assertEqual(steplib.format_step(again), text)
                m = steplib.Model(steplib.RULES[version]())
                m.apply_step(again)
                self.assertEqual(m.handles, {})
                for op in step["ops"]:
                    k = steplib.op_kind(op)
                    if "expect" in op:
                        seen.add("refuse:" + k)
                        continue
                    seen.add(k)
                    self.assertNotIn(k, steplib.RULES[version].left_out)
            for k in ("create", "mkdir", "rename", "move", "delete", "rmdir",
                      "write", "append", "trunc", "sparse", "hold",
                      "refuse:link", "refuse:attrib", "refuse:easet",
                      "refuse:rpset", "refuse:symlink"):
                self.assertIn(k, seen, version)
            self.assertEqual("stream" in seen, version == "1.2")
            self.assertIn("refuse:stream", seen)

    def test_v1_generator(self):
        for version in V1X:
            step = steplib.gen_step(5, 300, version)
            kinds = {op["op"] for op in step["ops"]}
            self.assertNotIn("link", kinds)
            self.assertEqual("stream" in kinds, version == "1.2")

    def test_other_versions_keep_their_steps(self):
        """A seed names one step (044 FR-016): the choices of 3.x are those
        of generator version 3."""
        import hashlib
        for version, profile, want in STEPS_GEN3:
            step = steplib.gen_step(42, 300, version, fmt="v2",
                                    profile=profile, prefix="wf42")
            text = steplib.format_step(step).split("\n", 1)[1]
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest()[:16],
                             want, (version, profile))


class NameTests(unittest.TestCase):
    """Names are kept as given and found without case (F-NS-007; the case
    pairs of F-V1X-042 are one name on every version, F-V1X-057 (a))."""

    def test_fold(self):
        same = (("Readme", "rEADME"), ("a\u00ff", "A\u0178"),
                ("\u01bf", "\u01f7"), ("\u1f41x", "\u1f49X"),
                ("\u00e9", "\u00c9"), ("\u0436", "\u0416"))
        for a, b in same:
            self.assertEqual(steplib.fold_name(a), steplib.fold_name(b))
        for a, b in (("a", "b"), ("\u00f7", "\u00d7"), ("\u00df", "SS"),
                     ("\u00b5", "\u039c")):
            self.assertNotEqual(steplib.fold_name(a), steplib.fold_name(b))
        self.assertEqual(len(steplib.CASE_PAIRS), 113)

    def test_fold_is_the_volumes_table(self):
        """fold_name() against the table of a Windows-made 1.2 volume
        (object 0x500 row 0x530, block 196: F-V1X-042)"""
        import struct
        path = os.path.expanduser(os.environ.get(
            "REFS_V1X_IMAGE", "~/Projects/linux-refs-images/cache/refs-1.2/"
            "base_c64k_6.3.9600.17415.vhd"))
        if not os.path.exists(path):
            self.skipTest("no 1.2 image at %s" % path)
        with open(path, "rb") as f:
            base = 0
            if f.read(8)[3:7] != b"ReFS":
                import native1x
                base = native1x.volume_offset(f)
            f.seek(base + 196 * 16384)
            table = struct.unpack("<65536H", f.read(0x20000))
        self.assertEqual(table[0x61], 0x41)
        for lo, up in steplib.CASE_PAIRS.items():
            self.assertEqual((table[ord(lo)], table[ord(up)]),
                             (ord(up), ord(up)))
        for c in range(0x20, 0xD800):
            f = steplib.fold_name(chr(c))
            if f != chr(c):
                self.assertEqual(ord(f), table[c], hex(c))

    def test_found_without_case_and_kept(self):
        m = model_of([
            {"op": "mkdir", "path": "/Dir"},
            {"op": "create", "path": "/dIR/File", "size": 3, "seed": 1},
            {"op": "write", "path": "/DIR/fILE", "off": 0, "len": 2,
             "seed": 1}])
        self.assertEqual([e["path"] for e in m.manifest()["entries"]],
                         ["Dir", "Dir/File"])
        self.assertEqual(m.refusal({"op": "mkdir", "path": "/dir"}),
                         "EEXIST")
        self.assertEqual(m.stored("/dir/FILE"), "/Dir/File")
        # one name to the VFS: a rename to it changes nothing
        m.apply({"op": "rename", "path": "/Dir/File", "dst": "/Dir/FILE"})
        self.assertEqual(m.stored("/dir/file"), "/Dir/File")
        self.assertEqual(m.refusal({"op": "rename", "path": "/dir",
                                    "dst": "/DIR/x"}), "EINVAL")
        self.assertEqual(m.refusal({"op": "rename", "path": "/dir/file",
                                    "dst": "/DIR"}), "ENOTEMPTY")
        # a replaced file: the new name is the one given
        m.apply({"op": "create", "path": "/other", "size": 1, "seed": 1})
        m.apply({"op": "rename", "path": "/OTHER", "dst": "/dir/fiLE"})
        self.assertEqual([e["path"] for e in m.manifest()["entries"]],
                         ["Dir", "Dir/fiLE"])
        m.apply({"op": "delete", "path": "/DIR/FILE"})
        m.apply({"op": "rmdir", "path": "/DIR"})
        self.assertEqual(m.manifest()["entries"], [])

    def test_equal_names_of_a_volume_load(self):
        """Server 2012 R2 made two such names (F-V1X-057 (d)): each is
        found by its exact name"""
        man = steplib.build_manifest([
            steplib.make_entry("a\u01bf", "file", 1, "x" * 64, [], False, 1,
                               None),
            steplib.make_entry("a\u01f7", "file", 2, "y" * 64, [], False, 1,
                               None)], "t")
        m = steplib.load_manifest(man, steplib.RULES["1.2"]())
        self.assertEqual(m.lookup("/a\u01bf").blob.size, 1)
        self.assertEqual(m.lookup("/a\u01f7").blob.size, 2)

    def test_the_pool(self):
        """mixed case, a removed name again in other case, paths by another
        case, both members of the pairs, a target given in another case"""
        for version in V1X + ("3.4", "3.14"):
            step = steplib.gen_step(7, 1500, version, fmt="v2",
                                    profile="names", prefix="wf")
            m = steplib.Model(steplib.RULES[version]())
            mixed = turned = other = pairs = low = refused = over = 0
            gone = {}
            for op in step["ops"]:
                new = op.get("dst") or (op["path"] if op["op"] in
                                        ("create", "mkdir") else None)
                name = (new or "").rpartition("/")[2]
                odd = any(steplib.is_pair(c) for c in name)
                if "expect" in op:
                    self.assertEqual(m.refusal(op), op["expect"])
                    if odd and m.last_rule == "name12":
                        refused += 1
                    continue
                if new and name.lower() != name != name.upper():
                    mixed += 1
                pairs += odd
                low += bool(set(name) & set(steplib.CASE_PAIRS))
                src = op.get("path")
                if src and not (new == src) and "via" not in op and \
                        m._exists(src) and m.stored(src) != src:
                    other += 1
                if new:
                    f = steplib.fold_name(new)
                    if gone.get(f, new) != new:
                        turned += 1
                if op["op"] in ("delete", "rmdir", "rename", "move") and \
                        "stream" not in op:
                    old = m.stored(op["path"])
                    gone[steplib.fold_name(old)] = old
                if op["op"] in ("rename", "move") and m._exists(new) and \
                        m.lookup(new) is not m.lookup(src) and \
                        m.stored(new).rpartition("/")[2] != name:
                    over += 1
                    m.apply(op)
                    self.assertEqual(m.stored(new).rpartition("/")[2], name)
                    continue
                m.apply(op)
            self.assertGreater(over, 5, version)
            self.assertGreater(mixed, 50, version)
            self.assertGreater(turned, 10, version)
            self.assertGreater(other, 50, version)
            self.assertGreater(pairs, 20, version)
            if version == "1.2":
                self.assertEqual(low, 0)
                self.assertGreater(refused, 2)
            else:
                self.assertGreater(low, 5, version)

    def test_the_pool_is_used_on_1x_only_by_default(self):
        for version, want in (("1.1", True), ("1.2", True), ("3.4", False)):
            step = steplib.gen_step(3, 300, version, fmt="v2")
            got = any(c.isupper() for op in step["ops"] if "expect" not in op
                      for c in op.get("path", ""))
            self.assertEqual(got, want, version)


if __name__ == "__main__":
    unittest.main()
