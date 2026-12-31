# SPDX-License-Identifier: GPL-2.0-only
"""Tests for the step tooling: parser, generator, model, Linux executor.

Run: cd tests/lab/w20 && TMPDIR=<dir> python3 -I test_w20.py -v
(or ... -I -m unittest discover -s . -p "test_w20.py" -v; plain
"-I -m unittest test_w20" cannot find the module, -I drops the cwd)
"""

import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import step as steplib  # noqa: E402
import scan as scanlib  # noqa: E402
import wrapdisk  # noqa: E402

PY = [sys.executable, "-I"]


def tool(name, *args):
    return subprocess.run(PY + [os.path.join(HERE, name)] + list(args),
                          capture_output=True, text=True)


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="w20-", dir=os.environ.get("TMPDIR"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def path(self, name):
        return os.path.join(self.tmp, name)


class ParseTests(unittest.TestCase):
    SAMPLE = """step v1 seed=5
# a comment
mkdir   /a
create  /a/f1  size=70000 pattern=lab seed=17
write   /a/f1  off=4096 len=8192 seed=18
append  /a/f1  len=100 seed=19
trunc   /a/f1  size=5000
rename  /a/f1  /a/f2
link    /a/f2  /b2          # 3.7 and later
stream  /a/f2:s1 size=5000 seed=20
sparse  /a/f3  size=1048576 zero=0,65536
setattr /a/f2  readonly=1
settime /a/f2  mtime=2026-01-02T03:04:05Z
delete  /a/f2:s1
delete  /a/f2
rmdir   /a
fsync   /a/f3
sync
"""

    def test_parse_normalises(self):
        step = steplib.parse_text(self.SAMPLE)
        self.assertEqual(step["seed"], 5)
        self.assertEqual(len(step["ops"]), 16)
        self.assertEqual(step["ops"][7], {
            "op": "stream", "path": "/a/f2", "stream": "s1", "size": 5000,
            "seed": 20})
        # the missing seed defaults to the step's seed
        self.assertEqual(step["ops"][8]["seed"], 5)
        self.assertEqual(step["ops"][8]["zero"], [[0, 65536]])

    def test_round_trip(self):
        step = steplib.parse_text(self.SAMPLE)
        again = steplib.parse_text(steplib.format_step(step))
        self.assertEqual(step, again)
        self.assertEqual(steplib.format_step(again), steplib.format_step(step))

    def test_errors_carry_line_numbers(self):
        bad = [
            ("step v1 seed=1\nmkdir a\n", "line 2"),
            ("step v1 seed=1\n\nfrob /a\n", "line 3"),
            ("step v1 seed=1\ncreate /a size=x\n", "line 2"),
            ("step v1 seed=1\ncreate /a\n", "missing size"),
            ("step v1 seed=1\nstream /a size=1\n", "stream"),
            ("step v1 seed=1\nmkdir /a:s\n", "named stream"),
            ("step v1 seed=1\nsettime /a\n", "atime"),
            ("step v1 seed=1\nsettime /a mtime=yesterday\n", "time"),
            ("step v2 seed=1\n", "line 1"),
            ("mkdir /a\n", "line 1"),
            ("", "header"),
        ]
        for text, needle in bad:
            with self.assertRaises(steplib.StepError, msg=text) as cm:
                steplib.parse_text(text)
            self.assertIn(needle, str(cm.exception), text)

    def test_cli_parse(self):
        with tempfile.NamedTemporaryFile("w", suffix=".step", delete=False,
                                         dir=os.environ.get("TMPDIR")) as f:
            f.write(self.SAMPLE)
        self.addCleanup(os.unlink, f.name)
        res = tool("step.py", "parse", f.name)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(json.loads(res.stdout)["ops"]), 16)


class GenTests(unittest.TestCase):
    def test_deterministic(self):
        for version in steplib.VERSIONS:
            a = steplib.format_step(steplib.gen_step(7, 40, version, 20000))
            b = steplib.format_step(steplib.gen_step(7, 40, version, 20000))
            self.assertEqual(a, b)
        self.assertNotEqual(steplib.format_step(steplib.gen_step(7, 40, "3.14", 20000)),
                            steplib.format_step(steplib.gen_step(8, 40, "3.14", 20000)))

    def test_cli_matches_library_and_parses(self):
        res = tool("step.py", "gen", "--seed", "3", "--ops", "30",
                   "--version", "3.7", "--max-size", "20000")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, steplib.format_step(
            steplib.gen_step(3, 30, "3.7", 20000)))
        step = steplib.parse_text(res.stdout)
        self.assertEqual(len(step["ops"]), 30)

    def test_valid_in_sequence(self):
        for seed in range(10):
            for version in steplib.VERSIONS:
                step = steplib.gen_step(seed, 40, version, 30000)
                model = steplib.Model(steplib.RULES[version]())
                model.apply_step(step)      # raises when invalid

    def test_readonly_is_shared_by_hard_links(self):
        base = [{"op": "create", "path": "/f1", "size": 10, "pattern": "lab", "seed": 2},
                {"op": "link", "path": "/f1", "dst": "/f6"},
                {"op": "setattr", "path": "/f1", "readonly": 1}]
        refused = [
            {"op": "settime", "path": "/f6", "mtime": "2026-01-02T03:04:05Z"},
            {"op": "write", "path": "/f6", "off": 0, "len": 1, "seed": 3},
            {"op": "append", "path": "/f6", "len": 1, "seed": 3},
            {"op": "trunc", "path": "/f6", "size": 0},
            {"op": "delete", "path": "/f6"},
            {"op": "stream", "path": "/f6", "stream": "s1", "size": 1, "seed": 3},
            {"op": "create", "path": "/g", "size": 1, "pattern": "lab", "seed": 4},
        ]
        for op in refused[:-1]:
            m = steplib.Model(steplib.RULES["3.7"]())
            m.apply_step({"seed": 1, "ops": base})
            with self.assertRaises(steplib.ModelError, msg=op["op"]):
                m.apply(op)
        # F-WR-120: a read-only file may be renamed, the attribute kept
        m = steplib.Model(steplib.RULES["3.7"]())
        m.apply_step({"seed": 1, "ops": base})
        m.apply({"op": "rename", "path": "/f6", "dst": "/f7"})
        self.assertTrue(m.lookup("/f7").readonly)
        for dst in ("/f6", "/f1"):
            m = steplib.Model(steplib.RULES["3.7"]())
            m.apply_step({"seed": 1, "ops": base + [refused[-1]]})
            with self.assertRaises(steplib.ModelError, msg="rename over " + dst):
                m.apply({"op": "rename", "path": "/g", "dst": dst})
        m = steplib.Model(steplib.RULES["3.7"]())
        m.apply_step({"seed": 1, "ops": base})
        m.apply({"op": "setattr", "path": "/f6", "readonly": 0})   # through the link
        m.apply({"op": "settime", "path": "/f1", "mtime": "2026-01-02T03:04:05Z"})

    def test_generated_steps_avoid_readonly_files(self):
        """Seed 1203, 40 operations, every version: no operation that the
        model expects to succeed touches a read-only file in a way Windows
        refuses (write, append, trunc, stream, sparse, delete, settime,
        being replaced by a rename)."""
        refused = ("write", "append", "trunc", "overwrite", "stream", "sparse",
                   "delete", "settime")
        for version in steplib.VERSIONS:
            step = steplib.gen_step(1203, 40, version, 30000)
            model = steplib.Model(steplib.RULES[version]())
            seen_readonly = False
            for index, op in enumerate(step["ops"]):
                where = "%s op %d (%s)" % (version, index, steplib.format_op(op))
                if op["op"] == "setattr" and op["readonly"]:
                    seen_readonly = True
                if op["op"] in refused and model._exists(op["path"]):
                    node = model.lookup(op["path"])
                    if node.kind == "file":
                        self.assertFalse(node.readonly, where)
                if op["op"] == "rename" and model._exists(op["dst"]):
                    old = model.lookup(op["dst"])
                    self.assertFalse(old.kind == "file" and old.readonly, where)
                model.apply(op)     # the model itself must accept the stream
            self.assertTrue(seen_readonly, version + ": no read-only file in the stream")

    def test_no_links_on_34(self):
        for seed in range(40):
            step = steplib.gen_step(seed, 60, "3.4", 20000)
            self.assertFalse([o for o in step["ops"] if o["op"] == "link"])
        seen = sum(1 for seed in range(40) for o in
                   steplib.gen_step(seed, 60, "3.7", 20000)["ops"] if o["op"] == "link")
        self.assertGreater(seen, 0)

    def test_sizes_bounded(self):
        for seed in range(10):
            step = steplib.gen_step(seed, 60, "3.14", 5000)
            model = steplib.Model()
            model.apply_step(step)
            for _, node in model.walk():
                if node.kind == "file":
                    self.assertLessEqual(node.blob.size, 5000)


class ContinueTests(TempDirCase):
    """gen --after and model with several steps (spec 057 T091): turns of
    two writers in one folder"""

    def turns(self, version, count=4, seed=57):
        steps = []
        for i in range(count):
            steps.append(steplib.gen_step(seed + i, 25, version,
                                          max_size=65536, prefix="rt",
                                          after=steps))
        return steps

    def test_every_turn_changes_what_the_others_left(self):
        for version in ("1.1", "1.2", "3.4"):
            for seed in range(1, 12):
                steps = self.turns(version, seed=seed * 100)
                model = steplib.Model(steplib.RULES[version]())
                for i, step in enumerate(steps):
                    old = {p for p, _ in model.walk()}
                    made = [op for op in step["ops"] if op["op"] == "mkdir"
                            and op["path"] == "/rt"]
                    self.assertEqual(len(made), 0 if i else 1)
                    self.assertTrue(all(op.get("path", "/rt").startswith("/rt")
                                        for op in step["ops"]))
                    model.apply_step(step)      # valid after the others
                    if i:
                        self.assertTrue(any(op.get("path") in old - {"/rt"}
                                            for op in step["ops"]))

    def test_a_plain_step_is_as_before(self):
        self.assertEqual(steplib.gen_step(3, 30, "1.2", prefix="rt"),
                         steplib.gen_step(3, 30, "1.2", prefix="rt", after=[]))

    def test_after_needs_the_folder(self):
        first = steplib.gen_step(1, 5, "1.2", prefix="a")
        for kw in ({}, {"prefix": "b"}, {"prefix": "a", "fmt": "v2"}):
            with self.assertRaises(steplib.StepError):
                steplib.gen_step(2, 5, "1.2", after=[first], **kw)

    def test_command_line(self):
        def tool(*args):
            r = subprocess.run([sys.executable, "-I",
                                os.path.join(HERE, "step.py")] + list(args),
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout

        files = []
        for i in range(3):
            args = ["gen", "--seed", str(i), "--ops", "20", "--version", "1.2",
                    "--max-size", "20000", "--prefix", "rt"]
            for f in files:
                args += ["--after", f]
            files.append(os.path.join(self.tmp, "s%d.txt" % i))
            with open(files[-1], "w", encoding="utf-8") as f:
                f.write(tool(*args))
        man = json.loads(tool("model", "-", *files, "--version", "1.2"))
        model = steplib.Model(steplib.RULES["1.2"]())
        for f in files:
            model.apply_step(steplib.read_step(f))
        self.assertEqual(man["entries"], model.manifest()["entries"])


class ModelTests(unittest.TestCase):
    def test_link_refused_on_34(self):
        step = steplib.parse_text(
            "step v1 seed=1\ncreate /f size=1\nlink /f /g\n")
        model = steplib.Model(steplib.RULES["3.4"]())
        with self.assertRaises(steplib.ModelError):
            model.apply_step(step)

    def test_content_semantics(self):
        step = steplib.parse_text(
            "step v1 seed=1\ncreate /f size=100 seed=2\n"
            "write /f off=10 len=20 seed=3\n")
        model = steplib.Model()
        model.apply_step(step)
        want = bytearray(steplib.stream_bytes(2, "/f", 0, 100))
        want[10:30] = steplib.stream_bytes(3, "/f", 10, 20)
        self.assertEqual(bytes(model.lookup("/f").blob.buf), bytes(want))

    def test_manifest_before_with_unknown_content(self):
        man = {"schema": 1, "entries": [
            {"path": "f", "type": "file", "size": 5, "sha256": "ab" * 32,
             "streams": [], "attributes": [], "hardlink_group": None}]}
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                          dir=os.environ.get("TMPDIR"))
        json.dump(man, tmp)
        tmp.close()
        self.addCleanup(os.unlink, tmp.name)
        model = steplib.load_manifest(tmp.name)
        model.apply(steplib.parse_text("step v1 seed=1\nrename /f /g\n")["ops"][0])
        self.assertEqual(model.manifest()["entries"][0]["sha256"], "ab" * 32)
        with self.assertRaises(steplib.ModelError):
            model.apply(steplib.parse_text(
                "step v1 seed=1\nappend /g len=1\n")["ops"][0])

    def test_manifest_before_regenerated(self):
        data = steplib.labcontent.content("ds", "d/f", 0, 300)
        import hashlib
        man = {"schema": 1, "seed": "ds", "entries": [
            {"path": "d", "type": "dir", "size": 0, "sha256": None},
            {"path": "d/f", "type": "file", "size": 300,
             "sha256": hashlib.sha256(data).hexdigest(), "streams": [],
             "attributes": [], "hardlink_group": None}]}
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                          dir=os.environ.get("TMPDIR"))
        json.dump(man, tmp)
        tmp.close()
        self.addCleanup(os.unlink, tmp.name)
        model = steplib.load_manifest(tmp.name)
        self.assertEqual(bytes(model.lookup("/d/f").blob.buf), data)


class WindowsRulesTests(unittest.TestCase):
    """Times (F-WR-028) and change journal records (F-WR-032)."""

    def run_model(self, text, version):
        model = steplib.Model(steplib.RULES[version]())
        model.apply_step(steplib.parse_text(text))
        man = {e["path"]: e for e in model.manifest()["entries"]}
        return model, man

    def test_data_write_times(self):
        text = "step v1 seed=1\nmkdir /d\ncreate /d/f size=10\n"
        for version, access in (("3.4", "keep"), ("3.7", "keep"),
                                ("3.14", "set")):
            model, _ = self.run_model(text, version)
            # the step's own new file stays new; check an older file
            node = model.lookup("/d/f")
            node.times = {}
            model.apply(steplib.parse_text(
                "step v1 seed=1\nappend /d/f len=5\n")["ops"][0])
            self.assertEqual(node.times.get("write"), "set")
            self.assertEqual(node.times.get("change"), "set")
            self.assertEqual(node.times.get("access", "keep"), access)
            self.assertEqual(node.times.get("creation", "keep"), "keep")

    def test_rename_and_move(self):
        model, _ = self.run_model(
            "step v1 seed=1\nmkdir /a\nmkdir /b\ncreate /a/f size=3\n", "3.7")
        for path in ("/a", "/b", "/a/f"):
            model.lookup(path).times = {}
        model.apply_step(steplib.parse_text(
            "step v1 seed=1\nrename /a/f /b/g\n"))
        self.assertEqual(model.lookup("/b/g").times, {"change": "set"})
        for d in ("/a", "/b"):
            self.assertEqual(model.lookup(d).times,
                             {f: "set" for f in steplib.DIR_TIMES})
        self.assertIsNone(model.usn[-1])    # a move: not seen yet

    def test_usn_records(self):
        model, _ = self.run_model(
            "step v1 seed=1\nmkdir /a\ncreate /a/f size=3\n"
            "rename /a/f /a/g\ndelete /a/g\nrmdir /a\n", "3.14")
        reasons = [[r["reasons"] for r in recs] for recs in model.usn]
        self.assertEqual(reasons[0], [["FILE_CREATE"], ["FILE_CREATE", "CLOSE"]])
        self.assertEqual(len(reasons[1]), 3)
        self.assertEqual([r["name"] for r in model.usn[2]], ["f", "g", "g"])
        self.assertEqual(reasons[3], [["FILE_DELETE", "CLOSE"]])
        self.assertEqual(reasons[4], [["FILE_DELETE", "CLOSE"]])

    def test_overwrite(self):
        """Open with O_TRUNC and write: the new content only, through a
        link too; Windows' rewrite records (F-WR-032)."""
        model, _ = self.run_model(
            "step v1 seed=1\ncreate /f size=5000\nlink /f /l\n"
            "overwrite /l size=7 seed=9\ncreate /e size=0\n"
            "overwrite /e size=0\n", "3.14")
        want = steplib.stream_bytes(9, "/l", 0, 7)
        for path in ("/f", "/l"):
            self.assertEqual(bytes(model.lookup(path).blob.buf), want)
        self.assertEqual([r["reasons"] for r in model.usn[2]],
                         [["DATA_TRUNCATION"],
                          ["DATA_EXTEND", "DATA_TRUNCATION"],
                          ["DATA_EXTEND", "DATA_TRUNCATION", "CLOSE"]])
        self.assertIsNone(model.usn[4])     # an empty file: not seen
        self.assertEqual(model.lookup("/e").times["write"], "new")

    def test_overwrite_in_generated_steps(self):
        """The generator emits overwrites; --no-overwrite keeps a seed's
        step as before the operation was added (the fuzz corpus)."""
        ops = steplib.gen_step(1005, 120, "3.14")["ops"]
        self.assertTrue(any(op["op"] == "overwrite" for op in ops))
        ops = steplib.gen_step(1005, 120, "3.14", overwrite=False)["ops"]
        self.assertFalse(any(op["op"] == "overwrite" for op in ops))

    def test_posix_rules_have_no_times(self):
        model = steplib.Model()
        model.apply_step(steplib.parse_text("step v1 seed=1\nmkdir /a\n"))
        self.assertNotIn("times_expected", model.manifest()["entries"][0])


class ExecutorCase(TempDirCase):
    """Run a step on a real directory and compare with the model."""

    def check_text(self, text, version="3.14", expect_ok=True):
        stepfile = self.path("t.step")
        with open(stepfile, "w", encoding="utf-8") as f:
            f.write(text)
        return self.check_file(stepfile, version, expect_ok)

    def check_file(self, stepfile, version="3.14", expect_ok=True):
        vol = tempfile.mkdtemp(prefix="vol-", dir=self.tmp)
        ops = os.path.join(self.tmp, "ops.json")
        run = tool("run-step.py", stepfile, vol, "--ops-json", ops)
        if expect_ok:
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        scan = tool("scan.py", vol)
        self.assertEqual(scan.returncode, 0, scan.stderr)
        model = tool("step.py", "model", "-", stepfile, "--version", version)
        self.assertEqual(model.returncode, 0, model.stderr)
        diffs = steplib.compare_manifests(
            json.loads(model.stdout), json.loads(scan.stdout),
            ignore_streams=True)
        self.assertEqual(diffs, [])
        with open(ops, encoding="utf-8") as f:
            return json.load(f), json.loads(scan.stdout)


class ExecutorEdgeTests(ExecutorCase):
    @staticmethod
    def load(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def entries(self, manifest):
        return {e["path"]: e for e in manifest["entries"]}

    def test_overwrite_in_the_middle(self):
        _, man = self.check_text(
            "step v1 seed=1\ncreate /f size=10000 seed=2\n"
            "write /f off=3000 len=500 seed=3\n")
        self.assertEqual(self.entries(man)["f"]["size"], 10000)

    def test_append(self):
        _, man = self.check_text(
            "step v1 seed=1\ncreate /f size=100 seed=2\n"
            "append /f len=50 seed=3\nappend /f len=7 seed=4\n")
        self.assertEqual(self.entries(man)["f"]["size"], 157)

    def test_truncate_down_and_up(self):
        _, man = self.check_text(
            "step v1 seed=1\ncreate /f size=9000 seed=2\ntrunc /f size=100\n"
            "create /g size=10 seed=3\ntrunc /g size=5000\n")
        self.assertEqual(self.entries(man)["f"]["size"], 100)
        self.assertEqual(self.entries(man)["g"]["size"], 5000)

    def test_write_past_the_end(self):
        self.check_text("step v1 seed=1\ncreate /f size=10 seed=2\n"
                        "write /f off=5000 len=20 seed=3\n")

    def test_rename_over_directories(self):
        _, man = self.check_text(
            "step v1 seed=1\nmkdir /a\nmkdir /b\ncreate /a/f size=10 seed=2\n"
            "rename /a /b\n")          # the empty /b is replaced
        self.assertEqual(sorted(self.entries(man)), ["b", "b/f"])

    def test_rename_file_over_directory_fails(self):
        text = ("step v1 seed=1\nmkdir /d\ncreate /f size=1 seed=2\n"
                "rename /f /d\n")
        with self.assertRaises(steplib.ModelError):
            steplib.Model().apply_step(steplib.parse_text(text))
        stepfile = self.path("t.step")
        with open(stepfile, "w") as f:
            f.write(text)
        vol = tempfile.mkdtemp(dir=self.tmp)
        run = tool("run-step.py", stepfile, vol)
        self.assertEqual(run.returncode, 1)
        self.assertIn("EISDIR", run.stderr)

    def test_rename_file_over_file_and_nonempty_dir(self):
        self.check_text("step v1 seed=1\ncreate /f size=10 seed=2\n"
                        "create /g size=20 seed=3\nrename /f /g\n")
        with self.assertRaises(steplib.ModelError):
            steplib.Model().apply_step(steplib.parse_text(
                "step v1 seed=1\nmkdir /a\nmkdir /b\ncreate /b/x size=1\n"
                "rename /a /b\n"))

    def test_hard_link_then_delete_one_name(self):
        ops, man = self.check_text(
            "step v1 seed=1\ncreate /f size=10 seed=2\nlink /f /g\n"
            "append /g len=5 seed=3\ndelete /f\n")
        ent = self.entries(man)
        self.assertEqual(sorted(ent), ["g"])
        self.assertEqual(ent["g"]["link_count"], 1)
        self.assertEqual(ent["g"]["size"], 15)

    def test_hard_link_group_reported(self):
        _, man = self.check_text(
            "step v1 seed=1\ncreate /f size=10 seed=2\nlink /f /g\n")
        ent = self.entries(man)
        self.assertEqual(ent["f"]["link_count"], 2)
        self.assertEqual(ent["f"]["hardlink_group"], ent["g"]["hardlink_group"])

    def test_sparse_zero_range(self):
        _, man = self.check_text(
            "step v1 seed=1\nsparse /s size=1048576 zero=0,65536;100000,4096\n")
        ent = self.entries(man)["s"]
        self.assertEqual(ent["size"], 1048576)

    def test_sparse_refused_after_first_call_names_partial(self):
        """fuzz seed 81007: the size changed, the first zero range was
        written, the second refused; the record names what took effect"""
        import errno
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "run_step", os.path.join(HERE, "run-step.py"))
        rs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rs)
        vol = tempfile.mkdtemp(prefix="vol-", dir=self.tmp)
        with open(os.path.join(vol, "f"), "wb") as f:
            f.write(b"x" * 10)
        real = rs.write_all

        def write_all(fd, data, off=None):
            if off is not None and off >= 50000:
                raise OSError(errno.EOPNOTSUPP, "refused")
            real(fd, data, off)
        rs.write_all = write_all
        rs.punch = lambda fd, off, length: False
        step = steplib.parse_text(
            "step v1 seed=1\nsparse /f size=100000 zero=0,10;50000,4096 "
            "seed=3\n")
        recs = rs.run(step, vol)
        self.assertEqual(recs[0]["return"], "ENOTSUP")
        self.assertEqual(recs[0]["partial"],
                         ["sparse  /f size=100000 zero=0,10 seed=3"])
        self.assertEqual(os.path.getsize(os.path.join(vol, "f")), 100000)

    def test_readonly_fsync_sync_settime_on_dir(self):
        _, man = self.check_text(
            "step v1 seed=1\nmkdir /d\ncreate /d/f size=10 seed=2\n"
            "setattr /d/f readonly=1\nsettime /d mtime=2026-01-02T03:04:05Z\n"
            "fsync /d/f\nfsync /d\nsync\n")
        self.assertIn("readonly", self.entries(man)["d/f"]["attributes"])

    def test_readonly_settime_refused_by_model_and_executor(self):
        text = ("step v1 seed=1\ncreate /f size=10 seed=2\n"
                "setattr /f readonly=1\nsettime /f mtime=2026-01-02T03:04:05Z\n")
        stepfile = self.path("t.step")
        with open(stepfile, "w", encoding="utf-8") as f:
            f.write(text)
        model = tool("step.py", "model", "-", stepfile, "--version", "3.14")
        self.assertEqual(model.returncode, 1)
        self.assertIn("read-only file", model.stderr)
        vol = tempfile.mkdtemp(prefix="vol-", dir=self.tmp)
        ops = self.path("ops.json")
        self.assertEqual(tool("run-step.py", stepfile, vol, "--ops-json", ops).returncode, 1)
        with open(ops, encoding="utf-8") as f:
            self.assertEqual([r["return"] for r in json.load(f)], ["ok", "ok", "EACCES"])

    def test_streams_unsupported_not_failure(self):
        ops, _ = self.check_text(
            "step v1 seed=1\ncreate /f size=10 seed=2\n"
            "stream /f:s1 size=100 seed=3\ndelete /f:s1\n")
        self.assertEqual([r["return"] for r in ops],
                         ["ok", "unsupported", "unsupported"])
        self.assertEqual(sorted(ops[0]), ["args", "end_ns", "index", "op",
                                          "return", "start_ns"])

    def test_stop_at_first_failure_and_keep_going(self):
        stepfile = self.path("t.step")
        with open(stepfile, "w") as f:
            f.write("step v1 seed=1\nrmdir /missing\nmkdir /a\n")
        vol = tempfile.mkdtemp(dir=self.tmp)
        ops = self.path("ops.json")
        self.assertEqual(tool("run-step.py", stepfile, vol, "--ops-json",
                              ops).returncode, 1)
        self.assertEqual(len(self.load(ops)), 1)
        self.assertEqual(os.listdir(vol), [])
        res = tool("run-step.py", stepfile, vol, "--ops-json", ops,
                   "--keep-going")
        self.assertEqual(res.returncode, 1)
        recs = self.load(ops)
        self.assertEqual([r["return"] for r in recs], ["ENOENT", "ok"])


class ScanStreamTests(TempDirCase):
    """scan.py --streams xattr: the named streams a seed file already has
    (refs-fuse shows a stream "s" as the xattr user.s) reach before.json
    and, through the model, expected.json (the step-run sets' A/fs:ads)."""

    def setUp(self):
        super().setUp()
        os.mkdir(self.path("A"))
        self.f = self.path("A/fs")
        with open(self.f, "wb") as f:
            f.write(b"x" * 10)
        self.data = bytes(range(100))
        try:
            os.setxattr(self.f, "user.ads", self.data)
        except OSError as e:
            self.skipTest("no user xattrs in TMPDIR: %s" % e)

    def entry(self, man, path):
        return [e for e in man["entries"] if e["path"] == path][0]

    def test_streams_scanned(self):
        import hashlib
        man = steplib.build_manifest(scanlib.scan_entries(self.tmp, True), "t")
        got = self.entry(man, "A/fs")["streams"]
        self.assertEqual(got, [{"name": "ads", "type": "$DATA", "size": 100,
                                "sha256": hashlib.sha256(self.data).hexdigest()}])
        # without the option: no streams (the old shape)
        man = steplib.build_manifest(scanlib.scan_entries(self.tmp), "t")
        self.assertEqual(self.entry(man, "A/fs")["streams"], [])

    def test_cli_and_model_keep_stream(self):
        r = tool("scan.py", "--streams", "xattr", self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        before = self.path("before.json")
        with open(before, "w") as f:
            f.write(r.stdout)
        m = steplib.load_manifest(before, steplib.RULES["3.7"]())
        want = m.manifest()
        self.assertEqual([s["name"] for s in self.entry(want, "A/fs")["streams"]],
                         ["ads"])
        # the model then equals a scan with streams, also when compared
        # with the streams
        scan = json.loads(r.stdout)
        self.assertEqual(steplib.compare_manifests(want, scan), [])


class GeneratedRunTests(ExecutorCase):
    def test_twenty_seeds(self):
        for seed in range(1, 21):
            version = steplib.VERSIONS[seed % 3]
            with self.subTest(seed=seed, version=version):
                gen = tool("step.py", "gen", "--seed", str(seed), "--ops", "60",
                           "--version", version, "--max-size", "200000")
                self.assertEqual(gen.returncode, 0, gen.stderr)
                stepfile = self.path("gen-%d.step" % seed)
                with open(stepfile, "w") as f:
                    f.write(gen.stdout)
                self.check_file(stepfile, version)


class WrapDiskCopy(unittest.TestCase):
    """wrapdisk.py skips holes; every byte has to arrive all the same."""

    def test_many_small_areas(self):
        rnd = random.Random(57)
        with tempfile.TemporaryDirectory() as d:
            src, disk, vhd = (os.path.join(d, n) for n in ("src", "disk", "vhd"))
            size = 48 * 1024 * 1024
            with open(src, "wb") as f:
                f.truncate(size)
                for _ in range(400):
                    f.seek(rnd.randrange(size // 4096 - 8) * 4096)
                    f.write(rnd.randbytes(4096 * rnd.randint(1, 8)))
                f.seek(size - 512)
                f.write(rnd.randbytes(512))
            wrapdisk.wrap(src, disk, 512)
            wrapdisk.fixed_vhd(disk, vhd)
            out = os.path.join(d, "out")
            wrapdisk.unwrap(vhd, out)
            with open(src, "rb") as a, open(out, "rb") as b:
                self.assertEqual(a.read(), b.read())


if __name__ == "__main__":
    unittest.main(module="test_w20")
