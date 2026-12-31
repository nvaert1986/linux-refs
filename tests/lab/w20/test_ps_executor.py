# SPDX-License-Identifier: GPL-2.0-only
"""Tests for the PowerShell step executor (generator/Invoke-RefsStep.ps1).

Runs it under pwsh on Linux (named streams unsupported, sparse as zeros) and
compares with the model and with run-step.py.  Skipped without pwsh.

Run: cd tests/lab/w20 && TMPDIR=<dir> python3 -I test_ps_executor.py -v
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import step as steplib  # noqa: E402

PS_SCRIPT = os.path.join(HERE, "..", "generator", "Invoke-RefsStep.ps1")
PWSH = shutil.which("pwsh")
PY = [sys.executable, "-I"]


def tool(name, *args):
    return subprocess.run(PY + [os.path.join(HERE, name)] + list(args),
                          capture_output=True, text=True)


def ps_run(step, root, ops=None, *extra):
    cmd = [PWSH, "-NoProfile", "-NonInteractive", "-File", PS_SCRIPT,
           "-Step", step, "-Root", root]
    if ops:
        cmd += ["-OpsJson", ops]
    return subprocess.run(cmd + list(extra), capture_output=True, text=True)


def seq(path):
    with open(path, encoding="utf-8") as f:
        return [(r["index"], r["op"], r["return"]) for r in json.load(f)]


@unittest.skipUnless(PWSH, "pwsh is not installed")
class PsExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="w20ps-", dir=os.environ.get("TMPDIR"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def vol(self, name):
        p = self.path(name)
        os.mkdir(p)
        return p

    def write_step(self, text, name="t.step"):
        p = self.path(name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    def both(self, stepfile, *extra):
        """Run both executors; return (ps result, ops paths)."""
        pv, lv = self.vol("pv"), self.vol("lv")
        pops, lops = self.path("ps-ops.json"), self.path("py-ops.json")
        res = ps_run(stepfile, pv, pops, *extra)
        lin = tool("run-step.py", stepfile, lv, "--ops-json", lops,
                   *[a.replace("-KeepGoing", "--keep-going") for a in extra])
        return res, lin, pv, pops, lops

    def test_generated_steps(self):
        for seed in range(1, 11):
            version = steplib.VERSIONS[seed % 3]
            with self.subTest(seed=seed, version=version):
                gen = tool("step.py", "gen", "--seed", str(seed), "--ops", "50",
                           "--version", version, "--max-size", "150000")
                self.assertEqual(gen.returncode, 0, gen.stderr)
                stepfile = self.write_step(gen.stdout, "gen-%d.step" % seed)
                pv = self.vol("pv%d" % seed)
                lv = self.vol("lv%d" % seed)
                pops = self.path("ps-%d.json" % seed)
                lops = self.path("py-%d.json" % seed)
                res = ps_run(stepfile, pv, pops)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                lin = tool("run-step.py", stepfile, lv, "--ops-json", lops)
                self.assertEqual(lin.returncode, 0, lin.stdout + lin.stderr)
                scan = tool("scan.py", pv)
                self.assertEqual(scan.returncode, 0, scan.stderr)
                model = tool("step.py", "model", "-", stepfile, "--version", version)
                self.assertEqual(model.returncode, 0, model.stderr)
                diffs = steplib.compare_manifests(
                    json.loads(model.stdout), json.loads(scan.stdout),
                    ignore_streams=True)
                self.assertEqual(diffs, [])
                self.assertEqual(seq(pops), seq(lops))

    def test_args_match_run_step(self):
        stepfile = self.write_step(
            "step v1 seed=5\n"
            "mkdir /a\n"
            "create /a/f size=300 seed=2\n"
            "sparse /a/s size=100000 zero=0,10;5000,20\n"
            "setattr /a/f readonly=1\n"
            "settime /a/s mtime=2026-01-02T03:04:05.123456789Z\n"
            "fsync /a/f\n"
            "sync\n")
        res, lin, _, pops, lops = self.both(stepfile)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with open(pops) as f:
            a = json.load(f)
        with open(lops) as f:
            b = json.load(f)
        self.assertEqual([r["args"] for r in a], [r["args"] for r in b])
        self.assertEqual(list(a[0]), ["index", "op", "args", "start_ns",
                                      "end_ns", "return"])
        for r in a:
            self.assertLessEqual(r["start_ns"], r["end_ns"])

    def test_error_names(self):
        stepfile = self.write_step(
            "step v1 seed=1\n"
            "mkdir /a\n"
            "mkdir /a\n"                      # EEXIST
            "create /a/f size=10\n"
            "create /a/f size=10\n"            # EEXIST
            "write /a/missing off=0 len=1\n"   # ENOENT
            "append /a/missing len=1\n"        # ENOENT
            "delete /a/missing\n"              # ENOENT
            "rmdir /a\n"                       # ENOTEMPTY
            "link /a/f /a/f\n"                 # EEXIST
            "link /a/missing /a/g\n"           # ENOENT
            "mkdir /x/y\n"                     # ENOENT
            "rename /a/missing /a/h\n"         # ENOENT
            "setattr /a/f readonly=1\n"
            "write /a/f off=0 len=1\n"         # EACCES
            "trunc /a/f size=1\n"              # EACCES
            "stream /a/f:s size=5\n")          # unsupported here
        res, lin, _, pops, lops = self.both(stepfile, "-KeepGoing")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(lin.returncode, 1)
        self.assertEqual(seq(pops), seq(lops))

    def test_stops_at_first_failure(self):
        stepfile = self.write_step(
            "step v1 seed=1\nmkdir /a\nrmdir /nope\nmkdir /b\n")
        pv = self.vol("pv")
        ops = self.path("o.json")
        res = ps_run(stepfile, pv, ops)
        self.assertEqual(res.returncode, 1)
        self.assertEqual([r[1:] for r in seq(ops)],
                         [("mkdir", "ok"), ("rmdir", "ENOENT")])
        self.assertFalse(os.path.exists(os.path.join(pv, "b")))

    def test_rename_cases(self):
        stepfile = self.write_step(
            "step v1 seed=1\n"
            "mkdir /d1\nmkdir /d2\nmkdir /d3\ncreate /d3/x size=1\n"
            "create /f1 size=5\ncreate /f2 size=6\n"
            "rename /d1 /d2\n"      # empty dir over empty dir
            "rename /f1 /f2\n"      # file over file
            "rename /d2 /d3\n"      # ENOTEMPTY
            "rename /f2 /d3\n"      # EISDIR
            "rename /d3 /f2\n")     # ENOTDIR
        res, lin, pv, pops, lops = self.both(stepfile, "-KeepGoing")
        self.assertEqual(seq(pops), seq(lops))

    def test_parse_errors_exit_2(self):
        for i, text in enumerate((
                "step v1 seed=1\nfrobnicate /a\n",
                "mkdir /a\n",
                "step v1 seed=1\ncreate /a\n",
                "step v1 seed=1\nsettime /a\n",
                "step v1 seed=1\nstream /a size=1\n",
                "step v1 seed=1\nsparse /a size=1 zero=1\n",
                "step v1 seed=1\nmkdir a\n")):
            with self.subTest(text=text):
                stepfile = self.write_step(text)
                # folders of its own: one failure is not all of the later ones
                res = ps_run(stepfile, self.vol("pv%d" % i))
                lin = tool("run-step.py", stepfile, self.vol("lv%d" % i))
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertEqual(lin.returncode, 2)
                want = lin.stderr.split("run-step.py: ", 1)[1].strip()
                # step format v2 is run-step.py's only
                want = want.replace(" or 'step v2 seed=<n> gen=<n>'", "")
                got = res.stderr.split("Invoke-RefsStep.ps1: ", 1)[1].strip()
                self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main(module="test_ps_executor")
