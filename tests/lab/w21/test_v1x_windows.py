# SPDX-License-Identifier: GPL-2.0-only
"""Tests of the scripts around the Windows runs of ReFS 1.x (spec 057 T087,
T091 to T093) without a Windows: rehearse-wincheck.py stands in for it.

Needs the seed set of roundtrip-set.sh --v1x (REFS_RSET_1X), the test build of
the tools (REFS_TOOLS, default userspace/build/test) and FUSE; skipped
without. Run: python3 -I tests/lab/w21/test_v1x_windows.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
W20 = os.path.join(REPO, "tests", "lab", "w20")
RUN = os.path.join(HERE, "v1x-windows.sh")
SEQ = os.path.join(W20, "sequence.sh")
REHEARSE = os.path.join(HERE, "rehearse-wincheck.py")
TOOLS = os.environ.get("REFS_TOOLS",
                       os.path.join(REPO, "userspace", "build", "test"))
UNCLEAN = os.path.expanduser("~/Projects/linux-refs-images/cache/unclean")
RSET = os.environ.get("REFS_RSET_1X", "/mnt/vm/linux-refs-w21/wfuzz-1x")
sys.path.insert(0, W20)
import step as steplib  # noqa: E402

READY = (os.path.exists(os.path.join(TOOLS, "refs-wstep"))
         and os.path.exists(os.path.join(RSET, "1.2-64k-4kn", "seed.raw"))
         and os.path.exists("/dev/fuse") and shutil.which("jq")
         and shutil.which("VBoxManage")     # the VM names of wincheck.sh
         and os.path.exists(os.path.join(REPO, "tests", "lab", "lab.conf")))


def seed(name):
    return os.path.join(RSET, name, "seed.raw")


@unittest.skipUnless(READY, "no seed set, no test build or no lab scripts")
class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="v1xwin-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_it(self, argv, **env):
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=300, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, REFS_TOOLS=TOOLS, **env))

    def sequence(self, name, *args, **env):
        out = os.path.join(self.tmp, "seq")
        shutil.rmtree(out, True)
        env.setdefault("WINCHECK", REHEARSE)
        return out, self.run_it([SEQ, seed(name), "--seed", "57410", "--out",
                                 out, "--tools", TOOLS] + list(args), **env)


class SequenceTests(Case):
    def test_turns_of_both_sides(self):
        out, r = self.sequence("1.2-64k-4kn", "--steps", "3", "--keep")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        steps = []
        for i in (1, 2, 3):
            for name, mine in (("linux%d/expected.json.step", 0),
                               ("windows%d.txt", 1)):
                steps.append(steplib.read_step(os.path.join(out, name % i)))
        # each side changes files and folders that the other one made
        made, crossed = {}, set()
        for n, st in enumerate(steps):
            side = n % 2
            for op in st["ops"]:
                if op["op"] in ("mkdir", "create"):
                    made[op["path"]] = side
                elif op.get("path") in made and made[op["path"]] != side:
                    crossed.add(side)
        self.assertEqual(crossed, {0, 1})
        with open(os.path.join(out, "last"), encoding="utf-8") as f:
            last = f.read().strip()
        # sparse all the way: 2 GB volumes, a few MB each
        for d, _, names in os.walk(out):
            for n in names:
                p = os.path.join(d, n)
                self.assertLess(os.stat(p).st_blocks * 512, 64 << 20, p)
        self.assertEqual(os.stat(last).st_size,
                         os.stat(seed("1.2-64k-4kn")).st_size)

    def test_what_windows_gets_wrong_stops_it(self):
        for fault, text in (("content", "the comparison failed"),
                            ("payload", "no clean payload"),
                            ("version", "Windows failed"),
                            ("fail", "Windows failed")):
            with self.subTest(fault=fault):
                _, r = self.sequence("1.1-64k-fresh", "--steps", "2",
                                     REHEARSAL_FAULT=fault)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("turn 1: ", r.stderr)
                self.assertTrue(text in r.stderr or "the comparison failed"
                                in r.stderr, r.stderr)

    def test_no_room(self):
        for env, text in (({"DISK_FULL": "0"}, "% full"),
                          ({"MAX_MIB": "-1"}, "MiB, more than")):
            _, r = self.sequence("1.1-64k-fresh", "--steps", "1", **env)
            self.assertEqual(r.returncode, 3, r.stderr)
            self.assertIn(text, r.stderr)

    def test_the_kernel_side(self):
        """write-step-itest.sh gets a set of one volume named after its
        version; a stand-in lets refs-fuse do the step."""
        fake = os.path.join(self.tmp, "kernel-step")
        with open(fake, "w", encoding="utf-8") as f:
            f.write("""#!/bin/bash
set -e
echo "$REFS_APPEND $*" >>%s/calls
[[ $2 == --mnt && $4 == --set && $6 == --out && $8 == --keep ]]
for d in "$5"/*/; do
	n=$(basename "$d")
	python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$d/step-run/before.json"
	[[ -s $d/step-run/summary.txt ]]
	%s --image "$d/seed.raw" --version "${n%%-*}" --mnt "$3" --out "$7/$n" \\
		--step "$d/step-run/step.txt" --tools "$REFS_TOOLS" --keep
done
""" % (self.tmp, os.path.join(HERE, "fuse-e2e.sh")))
        os.chmod(fake, 0o755)
        bz = os.path.join(self.tmp, "bzImage")
        open(bz, "w").close()
        out, r = self.sequence("1.2-64k-moved", "--steps", "2", "--linux",
                               "kernel:" + bz, KERNEL_STEP=fake)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(self.tmp, "calls"), encoding="utf-8") as f:
            calls = f.read().splitlines()
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(c.startswith(
                                "kunit.enable=0  " + bz)
                            for c in calls), calls)
        self.assertTrue(os.path.isdir(
            os.path.join(out, "linux1", "vm", "1.2-rt")))


class RunnerTests(Case):
    def runner(self, *args, **env):
        return self.run_it([RUN] + list(args), **env)

    def prepared(self, only="create"):
        """what "prepare" makes, with one class of cuts"""
        r = self.run_it([sys.executable, "-I",
                         os.path.join(HERE, "v1x-cuts.py"), "--rset", RSET,
                         "--out", os.path.join(self.tmp, "cuts"), "--tools",
                         TOOLS, "--only", only])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(self.tmp, "rset"), "w",
                  encoding="utf-8") as f:
            f.write(RSET + "\n")

    def rows(self):
        with open(os.path.join(self.tmp, "rehearsal", "results.tsv"),
                  encoding="utf-8") as f:
            return [line.split("\t")[1:4] for line in f][1:]

    def starts(self):
        with open(os.path.join(self.tmp, "rehearsal", "starts.log"),
                  encoding="utf-8") as f:
            return [line.split("\t")[0] for line in f]

    def test_all_commands(self):
        self.prepared()
        with open(os.path.join(self.tmp, "cuts", "cuts.tsv"),
                  encoding="utf-8") as f:
            cuts = [line.rstrip("\n").split("\t") for line in f]
        # one of each version, the one as before and the other one as after
        self.assertEqual({c[2]: c[3] for c in cuts}, {"1.1": "new",
                                                      "1.2": "old"})
        for c in cuts:
            with open(c[7], encoding="utf-8") as f:
                paths = {e["path"] for e in json.load(f)["entries"]}
            self.assertEqual("cut/new1" in paths, c[3] == "new")
            self.assertIn("cut/f1", paths)
        r = self.runner("cuts", self.tmp, "--rehearse")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.starts(), ["srv2012", "srv2012r2"])
        # what is ok is not run again
        r = self.runner("cuts", self.tmp, "--rehearse")
        self.assertEqual((r.returncode, len(self.starts())), (0, 2))

        r = self.runner("second", self.tmp, "--rehearse")
        self.assertEqual(r.returncode, 2)
        for v in ("1.1", "1.2"):
            r = self.runner("roundtrip", v, self.tmp, v + "-4kn", "--rehearse",
                            TURNS="1")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.runner("second", self.tmp, "--rehearse")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # Server 2025 saw the 1.2 volume and never the 1.1 one
        self.assertEqual(self.starts()[2:], ["srv2012", "srv2012r2",
                                             "srv2025"])
        self.assertEqual(self.rows(), [
            ["cuts", "1.1-create", "ok"], ["cuts", "1.2-create", "ok"],
            ["roundtrip-fuse", "1.1-4kn", "ok"],
            ["roundtrip-fuse", "1.2-4kn", "ok"],
            ["second", "fuse/1.2-4kn", "ok"]])

    @unittest.skipUnless(os.path.exists(os.path.join(
        UNCLEAN, "exp110_cut.raw")), "no unclean volumes of Windows")
    def test_unclean_volumes(self):
        """T097: found unclean, written by us, then "Windows" """
        r = self.run_it([sys.executable, "-I",
                         os.path.join(HERE, "v1x-unclean.py"), "--rset", RSET,
                         "--out", os.path.join(self.tmp, "cuts"), "--tools",
                         TOOLS, "--windows", UNCLEAN])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(self.tmp, "cuts", "cuts.tsv"),
                  encoding="utf-8") as f:
            cuts = [line.rstrip("\n").split("\t") for line in f]
        self.assertEqual(len(cuts), 12)
        self.assertEqual([c[3] for c in cuts],
                         2 * (5 * ["clean"] + ["unclean"]))
        for c in cuts:
            with open(c[7], encoding="utf-8") as f:
                paths = {e["path"] for e in json.load(f)["entries"]}
            self.assertEqual("again/sub/c" in paths,
                             c[1] not in ("ours-idle", "ours-twice"), c[0])
        r = self.runner("cuts", self.tmp, "--rehearse")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([x[2] for x in self.rows()], 12 * ["ok"])
        r = self.runner("starts", self.tmp)
        self.assertEqual([x.split("\t")[0] for x in r.stdout.splitlines()],
                         ["starts of Windows", "12"])
        self.assertEqual(self.runner("roundtrip", "1.2",
                                     self.tmp).returncode, 2)

    def test_a_failure_is_a_row_and_a_status(self):
        self.prepared()
        for fault in ("payload", "version", "fail"):
            r = self.runner("cuts", self.tmp, "1.2-create", "--rehearse",
                            REHEARSAL_FAULT=fault)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertEqual(self.rows()[-1], ["cuts", "1.2-create", "FAILED"])
        r = self.runner("cuts", self.tmp, "1.2-create", "--rehearse",
                        MAX_MIB="0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("after.raw takes", r.stdout)
        r = self.runner("cuts", self.tmp, "--rehearse", DISK_FULL="0")
        self.assertEqual(r.returncode, 3)

    @unittest.skipUnless(shutil.which("gcc"), "no gcc")
    def test_the_copy_makes_a_test_vm(self):
        """prepare's copy has what tests/kernel/run.sh builds its init with
        (the copy of 2026-12-27 had not)"""
        with open(RUN, encoding="utf-8") as f:
            lines = f.read().split("# run.sh builds the init", 1)[1]
        copy = lines.split("\n", 1)[1].split("|| exit 2", 1)[0]
        top = os.path.join(self.tmp, "tools")
        for d in ("tests", "fs/refs", "userspace"):
            os.makedirs(os.path.join(top, d))
        os.symlink(os.path.join(REPO, "tests", "kernel"),
                   os.path.join(top, "tests", "kernel"))
        r = self.run_it(["bash", "-c", copy], repo=REPO, dir=self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_it(["gcc", "-static", "-O2", "-I" + top + "/fs/refs",
                         "-I" + top + "/userspace", "-o", top + "/init",
                         top + "/tests/kernel/init.c",
                         top + "/userspace/refs_sha256.c"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_usage(self):
        for args in ([], ["roundtrip", "3.4", self.tmp], ["cuts"],
                     ["cuts", self.tmp], ["other", self.tmp]):
            self.assertEqual(self.runner(*args).returncode, 2, args)

    def test_starts(self):
        self.prepared()
        r = self.runner("starts", self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([x.split("\t")[0] for x in r.stdout.splitlines()],
                         ["starts of Windows", "2", "18", "18", "6", "18",
                          "18"])


class ScriptTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("shellcheck"), "no shellcheck")
    def test_shellcheck(self):
        r = subprocess.run(["shellcheck", "-x", RUN, SEQ],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_executable(self):
        for p in (RUN, REHEARSE, os.path.join(HERE, "v1x-cuts.py"),
                  os.path.join(HERE, "v1x-unclean.py")):
            self.assertTrue(os.stat(p).st_mode & stat.S_IXUSR, p)


if __name__ == "__main__":
    unittest.main()
