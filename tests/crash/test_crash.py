# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests of the crash harness' Python side: log reading, cuts, seeded
loss, cut points, and the per-operation states (spec 029 part F).  No VM, no
volume: synthetic logs, images and manifests.

Run: cd tests/crash && TMPDIR=<dir> python3 -I test_crash.py -v
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import opstate  # noqa: E402
import replay  # noqa: E402
import synth  # noqa: E402

sys.path.insert(0, os.path.join(HERE, "..", "lab", "w20"))
import step as steplib  # noqa: E402

PY = [sys.executable, "-I"]
SIZE = 64 * 1024


def tool(name, *args):
    return subprocess.run(PY + [os.path.join(HERE, name)] + list(args),
                          capture_output=True, text=True)


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crash-", dir=os.environ.get("TMPDIR"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def image(self, fill=0):
        p = self.path("base.img")
        with open(p, "wb") as f:
            f.write(bytes([fill]) * SIZE)
        return p

    def log(self, items, **kw):
        p = self.path("w.wlog")
        synth.write_log(p, items, **kw)
        return replay.Log(p)

    @staticmethod
    def cut_bytes(image, log, n, seed, loss, out):
        replay.apply_cut(image, log, out, n, seed, loss, force=True)
        with open(out, "rb") as f:
            return f.read()


def put_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def blob(val, n):
    return bytes([val]) * n


class GeneratorTests(unittest.TestCase):
    def test_splitmix64_vectors(self):
        # the published SplitMix64 sequence for seed 0
        g = replay.SplitMix64(0)
        self.assertEqual([g.next() for _ in range(3)],
                         [0xE220A8397B1DCDAF, 0x6E789E6AA1B965F4,
                          0x06C45D188009454F])

    def test_cut_seed_differs_per_cut(self):
        seeds = {replay.cut_seed(5, n) for n in range(100)}
        self.assertEqual(len(seeds), 100)
        self.assertEqual(replay.cut_seed(5, 3), replay.cut_seed(5, 3))


class LogTests(Case):
    def test_parse(self):
        log = self.log([("write", 0, b"abc"), ("mark", "usr1 1"),
                        ("flush",), ("write", 512, b"x" * 100, 1)],
                       sector=4096, image_size=SIZE)
        self.assertTrue(log.complete)
        self.assertEqual(log.sector, 4096)
        self.assertEqual(log.image_size, SIZE)
        self.assertEqual([e.kind for e in log.events],
                         [replay.T_WRITE, replay.T_FLUSH, replay.T_WRITE])
        self.assertEqual(log.marks, [(1, log.marks[0][1], "usr1 1")])
        self.assertEqual(log.data(log.events[2]), b"x" * 100)
        self.assertTrue(log.events[2].fua)

    def test_torn_tail_is_tolerated(self):
        p = self.path("w.wlog")
        synth.write_log(p, [("write", 0, b"a" * 50), ("flush",),
                            ("write", 100, b"b" * 50)])
        raw = read_file(p)
        for cut in (len(raw) - 1, len(raw) - 40, len(raw) - 70):
            with open(p, "wb") as f:
                f.write(raw[:cut])
            log = replay.Log(p)
            self.assertFalse(log.complete, cut)
            self.assertLess(len(log.events), 3)
        # a flipped data byte: the record fails its CRC, the log ends there
        bad = bytearray(raw)
        bad[-5] ^= 1
        with open(p, "wb") as f:
            f.write(bad)
        log = replay.Log(p)
        self.assertEqual(len(log.events), 2)
        self.assertIn("checksum", log.torn_tail)

    def test_not_a_log(self):
        p = self.path("junk")
        with open(p, "wb") as f:
            f.write(b"x" * 100)
        with self.assertRaises(replay.LogError):
            replay.Log(p)
        with open(p, "wb") as f:
            f.write(b"short")
        with self.assertRaises(replay.LogError):
            replay.Log(p)

    def test_out_of_sequence_ends_the_log(self):
        p = self.path("w.wlog")
        synth.write_log(p, [("write", 0, b"a"), ("flush",), ("flush",)])
        raw = bytearray(read_file(p))
        # drop the second record: the third has the wrong sequence number
        first = replay.HDR.size + replay.REC.size + 1
        second = first + replay.REC.size
        del raw[first:second]
        with open(p, "wb") as f:
            f.write(raw)
        log = replay.Log(p)
        self.assertEqual(len(log.events), 1)
        self.assertFalse(log.complete)


class CutTests(Case):
    ITEMS = [("write", 0, blob(1, 1024)), ("write", 4096, blob(2, 2048)),
             ("flush",), ("write", 8192, blob(3, 4096)),
             ("write", 16384, blob(4, 4096)), ("write", 20480, blob(5, 512)),
             ("flush",), ("write", 24576, blob(6, 4096))]

    def test_prefix_no_loss(self):
        img = self.image(9)
        log = self.log(self.ITEMS)
        out = self.path("o.img")
        # cut 4: both writes before the first flush, one pending write
        data = self.cut_bytes(img, log, 4, 1, "none", out)
        self.assertEqual(data[0:1024], blob(1, 1024))
        self.assertEqual(data[4096:6144], blob(2, 2048))
        self.assertEqual(data[8192:12288], blob(3, 4096))
        self.assertEqual(data[16384:20480], blob(9, 4096))   # not yet written
        # cut 0: the seed unchanged
        self.assertEqual(self.cut_bytes(img, log, 0, 1, "none", out),
                         read_file(img))

    def test_everything_before_the_last_flush_survives_every_seed(self):
        img = self.image(9)
        log = self.log(self.ITEMS)
        out = self.path("o.img")
        for loss in ("drop", "tear"):
            for seed in range(60):
                # cut 7 = everything but the last write, last flush done
                data = self.cut_bytes(img, log, 7, seed, loss, out)
                self.assertEqual(data[0:1024], blob(1, 1024))
                self.assertEqual(data[4096:6144], blob(2, 2048))
                self.assertEqual(data[8192:12288], blob(3, 4096))
                self.assertEqual(data[16384:20480], blob(4, 4096))
                self.assertEqual(data[20480:20992], blob(5, 512))
                self.assertEqual(data[24576:28672], blob(9, 4096))

    def test_pending_writes_are_lost_torn_or_kept(self):
        img = self.image(9)
        log = self.log(self.ITEMS)
        out = self.path("o.img")
        seen = {"dropped": False, "whole": False, "torn": False}
        for seed in range(200):
            data = self.cut_bytes(img, log, 5, seed, "tear", out)
            # the pending writes of cut 5: 8192+4096 and 16384+4096
            for off, val in ((8192, 3), (16384, 4)):
                chunk = data[off:off + 4096]
                if chunk == blob(9, 4096):
                    seen["dropped"] = True
                elif chunk == blob(val, 4096):
                    seen["whole"] = True
                else:
                    seen["torn"] = True
                    n = chunk.index(9) if 9 in chunk else 4096
                    # torn at a sector boundary, strictly inside
                    self.assertEqual(n % 512, 0)
                    self.assertTrue(0 < n < 4096)
                    self.assertEqual(chunk[:n], blob(val, n))
                    self.assertEqual(chunk[n:], blob(9, 4096 - n))
        self.assertEqual(seen, {"dropped": True, "whole": True, "torn": True})

    def test_drop_never_tears(self):
        img = self.image(9)
        log = self.log(self.ITEMS)
        out = self.path("o.img")
        for seed in range(100):
            data = self.cut_bytes(img, log, 5, seed, "drop", out)
            for off, val in ((8192, 3), (16384, 4)):
                self.assertIn(data[off:off + 4096],
                              (blob(9, 4096), blob(val, 4096)))

    def test_one_sector_write_is_never_torn(self):
        img = self.image(9)
        log = self.log([("write", 4096, blob(7, 512))])
        out = self.path("o.img")
        for seed in range(100):
            data = self.cut_bytes(img, log, 1, seed, "tear", out)
            self.assertIn(data[4096:4608], (blob(9, 512), blob(7, 512)))

    def test_fua_is_durable(self):
        img = self.image(9)
        log = self.log([("write", 0, blob(1, 4096), replay.F_FUA),
                        ("write", 4096, blob(2, 4096))])
        out = self.path("o.img")
        for seed in range(60):
            data = self.cut_bytes(img, log, 2, seed, "tear", out)
            self.assertEqual(data[:4096], blob(1, 4096))

    def test_overlapping_pending_writes_can_land_in_either_order(self):
        img = self.image(0)
        log = self.log([("write", 0, blob(1, 512)), ("write", 0, blob(2, 512))])
        out = self.path("o.img")
        finals = set()
        for seed in range(200):
            data = self.cut_bytes(img, log, 2, seed, "tear", out)
            finals.add(data[0])
        self.assertEqual(finals, {0, 1, 2})

    def test_repeatable_from_the_seed(self):
        img = self.image(9)
        log = self.log(self.ITEMS)
        a, b = self.path("a.img"), self.path("b.img")
        for seed in (0, 1, 77):
            for loss in ("none", "drop", "tear"):
                x = self.cut_bytes(img, log, 5, seed, loss, a)
                y = self.cut_bytes(img, log, 5, seed, loss, b)
                self.assertEqual(x, y)
        digests = {hashlib.sha256(self.cut_bytes(img, log, 5, s, "tear", a)
                                  ).hexdigest() for s in range(30)}
        self.assertGreater(len(digests), 3)

    def test_seeded_image_golden(self):
        # pins the whole generator path: this seed gives this image forever
        img = self.image(9)
        log = self.log(self.ITEMS)
        digest = hashlib.sha256(self.cut_bytes(img, log, 5, 12345, "tear",
                                               self.path("o.img"))).hexdigest()
        self.assertEqual(digest, GOLDEN)

    def test_refuses(self):
        img = self.image(9)
        log = self.log(self.ITEMS)
        out = self.path("o.img")
        with self.assertRaises(ValueError):
            replay.plan_cut(log, 99, 1)
        with self.assertRaises(ValueError):
            replay.plan_cut(log, 1, 1, "bogus")
        small = self.path("small.img")
        with open(small, "wb") as f:
            f.write(b"\0" * 100)
        with self.assertRaises(replay.LogError):
            replay.apply_cut(small, log, self.path("s.out"), 8, 1, "none")
        replay.apply_cut(img, log, out, 8, 1, "none")
        with self.assertRaises(FileExistsError):
            replay.apply_cut(img, log, out, 8, 1, "none")

    def test_the_seed_image_is_not_touched(self):
        img = self.image(9)
        before = read_file(img)
        log = self.log(self.ITEMS)
        self.cut_bytes(img, log, 8, 3, "tear", self.path("o.img"))
        self.assertEqual(read_file(img), before)


GOLDEN = "f94f7afbc3248c4e22d4130ec32b062ee6bc431278b456f4b5ab3083913adc37"


class PointsTests(Case):
    def events(self, n):
        items = []
        for i in range(n):
            items.append(("write", 0, b"x"))
            if i % 5 == 4:
                items.append(("flush",))
        return self.log(items)

    def test_all_when_few(self):
        log = self.log([("write", 0, b"a"), ("flush",)])
        self.assertEqual(replay.choose_points(log, 10, 1), [0, 1, 2])

    def test_seeded_distinct_sorted_with_the_full_log(self):
        log = self.events(500)
        total = len(log.events)
        a = replay.choose_points(log, 40, 7)
        self.assertEqual(a, replay.choose_points(log, 40, 7))
        self.assertNotEqual(a, replay.choose_points(log, 40, 8))
        self.assertEqual(len(a), 40)
        self.assertEqual(a, sorted(set(a)))
        self.assertIn(total, a)
        self.assertTrue(all(0 <= k <= total for k in a))

    def test_half_sit_at_barriers(self):
        log = self.events(500)
        flushes = {i for i, e in enumerate(log.events)
                   if e.kind == replay.T_FLUSH}
        near = flushes | {i + 1 for i in flushes}
        a = replay.choose_points(log, 40, 3)
        self.assertGreaterEqual(sum(1 for k in a if k in near), 20)

    def test_terminates_for_every_count(self):
        log = self.events(12)
        total = len(log.events) + 1
        for count in range(1, total + 2):
            got = replay.choose_points(log, count, count)
            self.assertEqual(len(got), min(count, total))


class CliTests(Case):
    def test_cli_cut_info_points(self):
        img = self.image(9)
        p = self.path("w.wlog")
        synth.write_log(p, CutTests.ITEMS)
        out = self.path("o.img")
        r = tool("replay.py", "cut", img, p, "--out", out, "--cut", "5",
                 "--seed", "4")
        self.assertEqual(r.returncode, 0, r.stderr)
        summary = json.loads(r.stdout)
        self.assertEqual(summary["pending_writes"], 2)
        self.assertEqual(summary["durable_writes"], 2)
        again = tool("replay.py", "cut", img, p, "--out", out, "--cut", "5")
        self.assertEqual(again.returncode, 2)       # exists, no --force
        r = tool("replay.py", "cut", img, p, "--out", out, "--cut", "99",
                 "--force")
        self.assertEqual(r.returncode, 2)
        r = tool("replay.py", "info", p, "--json")
        self.assertEqual(json.loads(r.stdout)["events"], 8)
        r = tool("replay.py", "points", p, "--count", "3", "--seed", "1")
        self.assertEqual(len(r.stdout.split()), 3)
        r = tool("replay.py", "info", img)
        self.assertEqual(r.returncode, 2)


STEP = """step v1 seed=11
mkdir   /a
create  /a/f1 size=3000
create  /a/f2 size=500
fsync   /a/f1
rename  /a/f1 /a/f3
write   /a/f2 off=100 len=200 seed=12
delete  /a/f2
sync
"""


class OpStateTests(Case):
    def setUp(self):
        super().setUp()
        self.stepfile = self.path("s.step")
        with open(self.stepfile, "w") as f:
            f.write(STEP)
        self.step = steplib.read_step(self.stepfile)
        self.version = "3.14"

    def records(self, upto=None, fail=()):
        recs = []
        for i, op in enumerate(self.step["ops"]):
            recs.append({"index": i, "op": op["op"], "args": {},
                         "start_ns": 1000 * i + 1, "end_ns": 1000 * i + 2,
                         "return": "EEXIST" if i in fail else "ok"})
        return recs if upto is None else recs[:upto]

    def state_after(self, k, results=None):
        model = steplib.load_manifest("-", steplib.RULES[self.version]())
        for i, op in enumerate(self.step["ops"][:k]):
            model.apply(op)
        return model.manifest()

    def run_classify(self, observed, recs=None, log=None, cut=None):
        return opstate.classify(self.step, recs or self.records(), "-",
                                observed, self.version, log, cut)

    def test_every_prefix_is_consistent(self):
        n = len(self.step["ops"])
        for k in range(n + 1):
            rep = self.run_classify(self.state_after(k))
            states = [line["state"] for line in rep["ops"]]
            for i in range(n):
                if states[i] in ("new", "old"):
                    self.assertEqual(states[i], "new" if i < k else "old",
                                     (k, i))
            if k == n:
                # everything done: no op shows "old" (ops that a later op
                # undoes are "either" or "none")
                self.assertNotIn("old", states)
                self.assertNotIn("mixed", states)

    def test_old_and_new_per_operation(self):
        rep = self.run_classify(self.state_after(3), self.records())
        # non-durable ops only: the log-less run counts all as returned, and
        # the sync at the end covers everything, so cut it away
        states = {line["op"].split()[0] + str(line["index"]): line["state"]
                  for line in rep["ops"]}
        self.assertEqual(states["mkdir0"], "new")
        self.assertEqual(states["create1"], "new")
        self.assertEqual(states["create2"], "new")
        self.assertEqual(states["rename4"], "old")

    def test_durable_op_missing_is_a_violation(self):
        # the sync (op 7) returned: every earlier op must be there, the
        # prefix of three ops is not enough
        rep = self.run_classify(self.state_after(3))
        self.assertFalse(rep["ok"])
        self.assertTrue(any("not present" in v for v in rep["violations"]))
        self.assertTrue(all(line["durable"] for line in rep["ops"][:7]))

    def test_unreturned_ops_may_be_old(self):
        # without the last ops' return nothing is durable: a prefix is fine
        recs = self.records(upto=3)
        rep = self.run_classify(self.state_after(3), recs)
        self.assertTrue(rep["ok"], rep["violations"])
        self.assertEqual([line["returned"] for line in rep["ops"]],
                         [True] * 3 + [False] * 5)

    def test_fsync_covers_its_own_path_only(self):
        recs = self.records(upto=4)            # up to and with fsync /a/f1
        # f1 and the directory it is in are durable, f2 is not
        observed = self.state_after(2)         # mkdir + create f1, no f2
        rep = self.run_classify(observed, recs)
        durable = {line["index"]: line["durable"] for line in rep["ops"]}
        self.assertTrue(durable[1])
        self.assertFalse(durable[2])
        self.assertTrue(rep["ok"], rep["violations"])
        # lose f1 as well: the fsync'ed create is gone, a violation
        rep = self.run_classify(self.state_after(1), recs)
        self.assertFalse(rep["ok"])

    def test_half_done_rename_is_mixed(self):
        # a rename is two paths: old name still there AND the new one
        full = self.state_after(5)      # after the rename
        part = self.state_after(4)
        merged = json.loads(json.dumps(full))
        have = {e["path"] for e in merged["entries"]}
        for e in part["entries"]:
            if e["path"] not in have:
                merged["entries"].append(e)     # a/f1 back as well
        recs = self.records(upto=5)
        rep = self.run_classify(merged, recs)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["ops"][4]["state"], "mixed")

    def test_overwrite_under_way_may_show_the_file_emptied(self):
        # open with O_TRUNC, then write: the emptied file is a state of
        # the overwrite (either), the ops before it new
        step = STEP.replace("delete  /a/f2\n", "overwrite /a/f2 size=900\n")
        with open(self.stepfile, "w") as f:
            f.write(step)
        self.step = steplib.read_step(self.stepfile)
        obs = self.state_after(6)
        for e in obs["entries"]:
            if e["path"].strip("/") == "a/f2":
                e["size"] = 0
                e["sha256"] = opstate.EMPTY_SHA256
        recs = self.records(upto=6)
        rep = self.run_classify(obs, recs)
        self.assertTrue(rep["ok"], rep["violations"])
        self.assertEqual(rep["ops"][6]["state"], "either")
        self.assertEqual(rep["ops"][5]["state"], "new")
        # emptied with half the new bytes: still matches no state
        for e in obs["entries"]:
            if e["path"].strip("/") == "a/f2":
                e["size"] = 450
                e["sha256"] = "0" * 64
        self.assertFalse(self.run_classify(obs, recs)["ok"])

    def test_half_written_file_matches_no_state(self):
        obs = self.state_after(3)
        for e in obs["entries"]:
            if e["path"] == "a/f2":
                e["sha256"] = "0" * 64      # content that never existed
        rep = self.run_classify(obs, self.records(upto=3))
        self.assertFalse(rep["ok"])
        self.assertTrue(any("a/f2 matches no state" in v
                            for v in rep["violations"]))

    def test_an_untouched_path_must_not_change(self):
        obs = self.state_after(2)
        obs["entries"].append(steplib.make_entry("extra", "file", 1, "1" * 64,
                                                 [], False, 1, None))
        rep = self.run_classify(obs, self.records(upto=2))
        self.assertFalse(rep["ok"])
        self.assertTrue(any("extra" in v for v in rep["violations"]))

    def test_failed_ops_are_not_applied(self):
        # create /a/f2 failed in the executor: the model must not apply it
        recs = self.records(upto=3, fail={2})
        model = steplib.load_manifest("-", steplib.RULES[self.version]())
        for i, op in enumerate(self.step["ops"][:2]):
            model.apply(op)
        rep = self.run_classify(model.manifest(), recs)
        self.assertTrue(rep["ok"], rep["violations"])

    def test_returned_means_before_the_first_dropped_event(self):
        # three events at t0+1000, +2000, +3000; ops end at 2, 1002, ...
        items = [("write", 0, b"a"), ("write", 0, b"b"), ("flush",)]
        p = self.path("w.wlog")
        synth.write_log(p, items, t0=0, step_ns=1500)
        log = replay.Log(p)       # event times 1500, 3000, 4500
        recs = self.records()
        rep = self.run_classify(self.state_after(8), recs, log, 1)
        # cut 1: the first dropped event is at 3000: ops ending by 3000
        # (indices 0..3: 2, 1002, 2002, 3002? 3002 > 3000) returned
        flags = [line["returned"] for line in rep["ops"]]
        self.assertEqual(flags, [True, True, True, False, False, False,
                                 False, False])

    def test_cli_report(self):
        obs = self.path("obs.json")
        put_json(obs, self.state_after(8))
        ops = self.path("ops.json")
        put_json(ops, self.records())
        r = tool("opstate.py", "classify", "--step", self.stepfile, "--ops",
                 ops, "--before", "-", "--observed", obs, "--version", "3.14")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("summary", r.stdout)
        put_json(obs, self.state_after(2))
        r = tool("opstate.py", "classify", "--step", self.stepfile, "--ops",
                 ops, "--before", "-", "--observed", obs, "--version", "3.14",
                 "--json")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(json.loads(r.stdout)["ok"])
        r = tool("opstate.py", "classify", "--step", self.stepfile, "--ops",
                 ops, "--before", "-", "--observed", obs, "--version", "3.14",
                 "--log", self.path("nope"))
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
