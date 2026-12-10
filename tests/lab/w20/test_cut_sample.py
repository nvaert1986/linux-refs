# SPDX-License-Identifier: GPL-2.0-only
# Tests of tests/lab/w21/cut-sample.sh's cut manifests (cut-N.json): they
# are written as after.json is (read-only refs-fuse, scan.py --streams
# xattr), so compare.py's model check sees named streams and attributes.
# Needs the userspace tools and FUSE (skipped without them).
# Run: python3 -I -m pytest tests/lab/w20/test_cut_sample.py

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
BUILD = os.path.join(ROOT, "userspace", "build")
CRASH = os.path.join(ROOT, "tests", "crash")
CUT_SAMPLE = os.path.join(ROOT, "tests", "lab", "w21", "cut-sample.sh")
sys.path.insert(0, HERE)
sys.path.insert(0, CRASH)
import step  # noqa: E402
import synth  # noqa: E402

HAVE = (os.path.exists(os.path.join(BUILD, "refs-fuse")) and
        os.path.exists(os.path.join(BUILD, "mkfs.refs")) and
        os.path.exists("/dev/fuse") and shutil.which("fusermount3"))


def mounted(path):
    return subprocess.run(["findmnt", "-n", path], capture_output=True).returncode == 0


@unittest.skipUnless(HAVE, "refs-fuse, mkfs.refs or FUSE missing")
class CutManifest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cut-sample-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def seed(self):
        """A 3.14 volume with a named stream and a read-only file."""
        img = os.path.join(self.tmp, "seed.raw")
        subprocess.run([os.path.join(BUILD, "mkfs.refs"), "-q", "-V", "3.14",
                        "-c", "4096", "--size", str(1152 << 20), img], check=True)
        m = os.path.join(self.tmp, "m")
        os.mkdir(m)
        p = subprocess.Popen([os.path.join(BUILD, "refs-fuse"), "-f", "-o",
                              "rw,experimental_write,streams=xattr", img, m],
                             stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if mounted(m):
                    break
                time.sleep(0.1)
            self.assertTrue(mounted(m), "refs-fuse did not mount")
            with open(os.path.join(m, "f1"), "w") as f:
                f.write("data\n")
            os.setxattr(os.path.join(m, "f1"), "user.s1", b"stream data")
            with open(os.path.join(m, "f2"), "w") as f:
                f.write("x\n")
            os.chmod(os.path.join(m, "f2"), 0o444)
        finally:
            subprocess.run(["fusermount3", "-u", m])
            p.wait(timeout=60)
        return img

    def test_cut_manifest_has_streams_and_attributes(self):
        img = self.seed()
        # a crash run of one rewrite of sector 0 and a flush, its cut 2
        run = os.path.join(self.tmp, "run")
        os.makedirs(os.path.join(run, "cuts", "cut-2"))
        with open(img, "rb") as f:
            first = f.read(512)
        log = os.path.join(run, "run.wlog")
        synth.write_log(log, [("write", 0, first), ("flush",)])
        with open(os.path.join(run, "cuts", "cut-2", "replay.json"), "w") as f:
            subprocess.run([sys.executable, "-I", os.path.join(CRASH, "replay.py"),
                            "cut", img, log, "--out", os.path.join(self.tmp, "c.img"),
                            "--cut", "2", "--seed", "7", "--loss", "tear"],
                           stdout=f, check=True)
        out = os.path.join(self.tmp, "out")
        r = subprocess.run(["bash", CUT_SAMPLE, "--out", out, run + ":" + img],
                           capture_output=True, text=True,
                           env=dict(os.environ, REFS_TOOLS=BUILD))
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(out, "run", "cut-2.json")) as f:
            got = json.load(f)
        ent = {e["path"]: e for e in got["entries"]}
        self.assertEqual([s["name"] for s in ent["f1"]["streams"]], ["s1"])
        self.assertEqual(ent["f1"]["streams"][0]["size"], 11)
        self.assertEqual(ent["f2"]["attributes"], ["readonly"])
        # the same manifest as Windows' scan of the volume would give
        want = {"schema": 1, "entries": [
            {"path": "f1", "type": "file", "size": 5, "streams": [
                {"name": "s1", "type": "$DATA", "size": 11,
                 "sha256": ent["f1"]["streams"][0]["sha256"]}],
             "attributes": [], "link_count": 1, "hardlink_group": None,
             "sha256": ent["f1"]["sha256"]},
            {"path": "f2", "type": "file", "size": 2, "streams": [],
             "attributes": ["readonly"], "link_count": 1,
             "hardlink_group": None, "sha256": ent["f2"]["sha256"]}]}
        self.assertEqual(step.compare_manifests(want, got, ignore_streams=False), [])
        # no mount point left behind
        self.assertEqual([n for n in os.listdir(out) if n.startswith(".mnt")], [])


if __name__ == "__main__":
    unittest.main()
