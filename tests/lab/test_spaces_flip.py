# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests of spaces-flip.py (spec 056 T015), on invented small files.

Run: cd tests/lab && TMPDIR=<dir> python3 -I -m unittest discover -s . -p test_spaces_flip.py
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "spaces-flip.py")
_spec = importlib.util.spec_from_file_location("spaces_flip", TOOL)
sf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sf)

# An invented two-way mirror on two members of 64 KiB: virtual bytes 0 to
# 32 KiB, copy 0 on member 0 at 16 KiB, copy 1 on member 1 at 8 KiB.
MAP = [
    {"virt": 0, "len": 32768, "copy": 0, "member": 0, "moff": 16384},
    {"virt": 0, "len": 32768, "copy": 1, "member": 1, "moff": 8192},
]


class FlipTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="spaces-flip-test-")
        self.members = []
        for i in range(2):
            p = os.path.join(self.tmp, "m%d.img" % i)
            with open(p, "wb") as f:
                f.write(bytes((i * 7 + n) & 0xFF for n in range(65536)))
            self.members.append(p)
        self.map = os.path.join(self.tmp, "map.json")
        with open(self.map, "w") as f:
            json.dump(MAP, f)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def read(self, i):
        with open(self.members[i], "rb") as f:
            return f.read()

    def test_flip_changes_one_byte_of_one_copy(self):
        before = [self.read(0), self.read(1)]
        res = sf.flip(sf.load_map(self.map), self.members, 1, 100)
        self.assertEqual((res["member"], res["member_offset"]), (1, 8192 + 100))
        after = [self.read(0), self.read(1)]
        self.assertEqual(after[0], before[0])
        diff = [k for k in range(65536) if after[1][k] != before[1][k]]
        self.assertEqual(diff, [8292])
        self.assertEqual(after[1][8292], before[1][8292] ^ 0xFF)

    def test_flip_twice_restores(self):
        before = self.read(0)
        ext = sf.load_map(self.map)
        sf.flip(ext, self.members, 0, 5)
        sf.flip(ext, self.members, 0, 5)
        self.assertEqual(self.read(0), before)

    def test_offset_outside_the_map_refused(self):
        with self.assertRaises(sf.FlipError):
            sf.flip(sf.load_map(self.map), self.members, 0, 32768)
        with self.assertRaises(sf.FlipError):
            sf.flip(sf.load_map(self.map), self.members, 2, 0)

    def test_overlapping_map_refused(self):
        bad = MAP + [{"virt": 100, "len": 10, "copy": 0, "member": 1, "moff": 0}]
        with self.assertRaises(sf.FlipError):
            sf.locate(bad, 0, 105)

    def test_bad_map_refused(self):
        for data in ([], [{"virt": 0}], [dict(MAP[0], len=0)], [dict(MAP[0], copy=-1)],
                     [dict(MAP[0], moff=True)], {"virt": 0}):
            with open(self.map, "w") as f:
                json.dump(data, f)
            with self.assertRaises(sf.FlipError):
                sf.load_map(self.map)

    def test_missing_member_refused(self):
        with self.assertRaises(sf.FlipError):
            sf.flip(sf.load_map(self.map), self.members[:1], 1, 0)

    def test_past_end_refused(self):
        m = [dict(MAP[0], moff=65530, len=100)]
        with self.assertRaises(sf.FlipError):
            sf.flip(m, self.members, 0, 50)

    def test_cache_paths_refused(self):
        self.assertTrue(sf.in_cache("/mnt/vm/linux-storage-spaces/cache/spaces/p1/d0.raw"))
        self.assertTrue(sf.in_cache("/mnt/vm/linux-refs/cache"))
        self.assertTrue(sf.in_cache("/run/media/user/disk/linux-refs-lab/re-spaces/s1/d0.raw"))
        self.assertFalse(sf.in_cache("/run/media/user/disk/other/d0.raw"))
        self.assertFalse(sf.in_cache("/mnt/vm/linux-refs/scratch/d0.raw"))
        self.assertFalse(sf.in_cache(self.members[0]))

    def test_cache_member_never_written(self):
        orig = sf.in_cache
        sf.in_cache = lambda p: True
        try:
            before = self.read(0)
            with self.assertRaises(sf.FlipError):
                sf.flip(sf.load_map(self.map), self.members, 0, 0)
            self.assertEqual(self.read(0), before)
        finally:
            sf.in_cache = orig

    def test_not_a_regular_file_refused(self):
        m = [dict(MAP[0], member=0)]
        with self.assertRaises(sf.FlipError):
            sf.flip(m, [self.tmp], 0, 0)

    def test_cli_flip(self):
        r = subprocess.run([sys.executable, "-I", TOOL, "flip", "--map", self.map, "--copy", "0",
                            "--offset", "10", "--byte", "2"] + self.members,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        res = json.loads(r.stdout)
        self.assertEqual((res["member"], res["member_offset"]), (0, 16384 + 12))

    def test_cli_refusal_exit_2(self):
        r = subprocess.run([sys.executable, "-I", TOOL, "flip", "--map", self.map, "--copy", "0",
                            "--offset", "99999"] + self.members, capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("no extent", r.stderr)


class VerifyTest(unittest.TestCase):
    def test_one_copy_passes(self):
        def runner(argv, **kw):
            return subprocess.CompletedProcess(argv, 0 if argv[-1] == "1" else 1, "ok\n", "")
        rep = sf.verify(3, "check --copy {copy}", runner=runner)
        self.assertEqual(rep["passing"], [1])
        self.assertEqual(rep["results"][2]["command"], ["check", "--copy", "2"])

    def test_template_needs_copy(self):
        with self.assertRaises(sf.FlipError):
            sf.verify(2, "check --all")
        with self.assertRaises(sf.FlipError):
            sf.verify(0, "check {copy}")

    def test_missing_program_is_a_failure(self):
        rep = sf.verify(1, "/nonexistent/check-tool {copy}")
        self.assertEqual(rep["passing"], [])
        self.assertIsNone(rep["results"][0]["exit_code"])

    def test_cli_exit_codes(self):
        def cli(template):
            return subprocess.run([sys.executable, "-I", TOOL, "verify", "--copies", "2",
                                   "--cmd", template], capture_output=True, text=True).returncode
        self.assertEqual(cli("test {copy} -eq 1"), 0)   # exactly one passes
        self.assertEqual(cli("test {copy} -eq 7"), 3)   # none
        self.assertEqual(cli("test {copy} -ge 0"), 4)   # both


if __name__ == "__main__":
    unittest.main()
