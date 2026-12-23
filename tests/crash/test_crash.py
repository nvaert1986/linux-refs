# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests of the crash harness' Python side: log reading, cuts, seeded
loss, cut points, and the per-operation states (spec 029 part F).  No VM, no
volume: synthetic logs, images and manifests.

Run: cd tests/crash && TMPDIR=<dir> python3 -I test_crash.py -v
"""

import errno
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
import conslines  # noqa: E402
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



class LegalStateTests(Case):
    """The unsynced-earlier rule (opstate.legal_paths(), owner 2026-12-12,
    specs/044 plan.md Part G): a cut that matches no prefix passes only when
    every path shows a state it legally had after an operation that was
    not durable at the cut. Synthetic steps; names and sizes invented."""

    def setUp(self):
        super().setUp()
        self.version = "3.14"

    def load(self, text):
        f = self.path("l.step")
        with open(f, "w") as fh:
            fh.write(text)
        self.step = steplib.read_step(f)

    def recs(self, upto=None):
        out = []
        n = len(self.step["ops"]) if upto is None else upto
        for i in range(n):
            out.append({"index": i, "op": self.step["ops"][i]["op"],
                        "args": {}, "start_ns": 1000 * i + 1,
                        "end_ns": 1000 * i + 2, "return": "ok"})
        return out

    def state(self, k):
        model = steplib.load_manifest("-", steplib.RULES[self.version]())
        for op in self.step["ops"][:k]:
            model.apply(op)
        return model.manifest()

    @staticmethod
    def entry(man, path):
        for e in man["entries"]:
            if e["path"].strip("/") == path:
                return e
        raise KeyError(path)

    def judge(self, observed, recs):
        rep = opstate.classify(self.step, recs, "-", observed, self.version)
        self.assertFalse(rep["ok"])     # the strict judge alone fails them
        return rep["unsynced"]

    # -- shapes that must pass

    def test_name_newer_than_the_data(self):
        # 60036 cut 352: a folder rename committed, the file in it with the
        # content after its truncate, the append after it not written back
        self.load("step v1 seed=21\nmkdir   /d\ncreate  /d/f size=286\n"
                  "write   /d/f off=38 len=7846 seed=5\n"
                  "trunc   /d/f size=3060\nappend  /d/f len=297 seed=6\n"
                  "rename  /d /e\n")
        obs = self.state(6)
        old = self.entry(self.state(4), "d/f")
        e = self.entry(obs, "e/f")
        e["size"], e["sha256"] = old["size"], old["sha256"]
        u = self.judge(obs, self.recs())
        self.assertTrue(u["ok"], u)
        self.assertTrue(any("e/f: the content of file" in x and "op 3" in x
                            for x in u["explained"]), u)

    def test_target_shows_the_source_of_a_rename(self):
        # 61996 cut 17: an empty f4 and an f5 whose 513 bytes are not
        # written back; the rename f4 -> f5 returned, is not durable: f4
        # still there, f5 empty (the source's content at the target)
        self.load("step v1 seed=22\ncreate  /f4 size=0\n"
                  "create  /f5 size=513 seed=7\nrename  /f4 /f5\n")
        obs = self.state(2)
        e = self.entry(obs, "f5")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        u = self.judge(obs, self.recs())
        self.assertTrue(u["ok"], u)

    def test_move_under_way_onto_an_unwritten_file(self):
        # 3.14 fuzz cuts 54 and 58: the move has not returned; the target
        # was made with data not written back yet (size 0)
        self.load("step v1 seed=23\nmkdir   /d\ncreate  /d/a size=0\n"
                  "create  /d/b size=3746 seed=8\nrename  /d/a /d/b\n"
                  "create  /c size=10 seed=9\n")
        obs = self.state(3)
        e = self.entry(obs, "d/b")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        u = self.judge(obs, self.recs(upto=3))
        self.assertTrue(u["ok"], u)

    # -- shapes that must fail

    def test_synced_data_lost(self):
        self.load("step v1 seed=24\ncreate  /f size=1000 seed=10\n"
                  "fsync   /f\nwrite   /f off=0 len=10 seed=11\n")
        obs = self.state(0)                 # the fsynced file is gone
        u = self.judge(obs, self.recs())
        self.assertFalse(u["ok"])
        self.assertIn("f", u["illegal"])

    def test_content_of_an_unrelated_file(self):
        self.load("step v1 seed=25\ncreate  /a size=1500 seed=12\n"
                  "create  /b size=2500 seed=13\n")
        obs = self.state(2)
        a, b = self.entry(obs, "a"), self.entry(obs, "b")
        b["size"], b["sha256"] = a["size"], a["sha256"]
        u = self.judge(obs, self.recs())
        self.assertFalse(u["ok"])
        self.assertEqual(u["illegal"], ["b"])

    def test_content_older_than_the_last_durable_point(self):
        self.load("step v1 seed=26\ncreate  /f size=100 seed=14\n"
                  "write   /f off=0 len=3000 seed=15\nsync\n"
                  "write   /f off=10 len=20 seed=16\n")
        obs = self.state(4)
        old = self.entry(self.state(1), "f")    # before the synced write
        e = self.entry(obs, "f")
        e["size"], e["sha256"] = old["size"], old["sha256"]
        u = self.judge(obs, self.recs())
        self.assertFalse(u["ok"])
        self.assertEqual(u["illegal"], ["f"])
        # the same content after the sync's point is legal
        later = self.entry(self.state(3), "f")
        e["size"], e["sha256"] = later["size"], later["sha256"]
        rep = opstate.classify(self.step, self.recs(), "-", obs, self.version)
        self.assertTrue(rep["ok"] or rep["unsynced"]["ok"], rep)

    def test_rename_whose_source_was_synced_away(self):
        self.load("step v1 seed=27\ncreate  /a size=1234 seed=17\n"
                  "rename  /a /b\nsync\nwrite   /b off=0 len=5 seed=18\n")
        obs = self.state(4)
        b = self.entry(obs, "b")
        a = dict(self.entry(self.state(1), "a"))
        obs["entries"].append(a)            # the old name back
        u = self.judge(obs, self.recs())
        self.assertFalse(u["ok"])
        self.assertIn("a", u["illegal"])
        # and the file only under its old name: b is gone too
        obs["entries"].remove(b)
        u = self.judge(obs, self.recs())
        self.assertEqual(sorted(u["illegal"]), ["a", "b"])

    def test_result_not_caught_keeps_the_window(self):
        # 1030 cut 155 (beta3 gate on ef285bf): the console line of op 2
        # was not read, the sync after it returned; the files made after
        # the sync are at size 0 (data not written back). The window of
        # legal states runs to the last op, not to the missing record
        self.load("step v1 seed=29\ncreate  /a size=10 seed=20\n"
                  "mkdir   /d\ncreate  /d/b size=5000 seed=21\nsync\n"
                  "mkdir   /e\ncreate  /e/c size=3000 seed=22\n")
        obs = self.state(6)
        e = self.entry(obs, "e/c")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        recs = [r for r in self.recs() if r["index"] != 2]
        u = self.judge(obs, recs)
        self.assertTrue(u["ok"], u)
        self.assertTrue(any("e/c: file" in x and "not written back" in x
                            for x in u["explained"]), u)

    def test_result_not_caught_synced_loss_still_fails(self):
        # the same hole: the file of the op without a record was synced
        self.load("step v1 seed=30\ncreate  /a size=10 seed=23\n"
                  "mkdir   /d\ncreate  /d/b size=5000 seed=24\nsync\n"
                  "mkdir   /e\n")
        obs = self.state(5)
        obs["entries"] = [x for x in obs["entries"]
                          if x["path"].strip("/") != "d/b"]
        recs = [r for r in self.recs() if r["index"] != 2]
        u = self.judge(obs, recs)
        self.assertEqual(u["illegal"], ["d/b"])

    def test_random_content(self):
        self.load("step v1 seed=28\ncreate  /f size=777 seed=19\n")
        obs = self.state(1)
        self.entry(obs, "f")["sha256"] = "1" * 64
        u = self.judge(obs, self.recs())
        self.assertEqual(u["illegal"], ["f"])


class ConsoleTests(unittest.TestCase):
    """conslines.py: a kernel message printed into the middle of a REFS-OP
    line of the init (1030 and 3156, beta3 gate on ef285bf: one op lost,
    one result read as "ok0[")."""

    def ops(self, text):
        j, out = conslines.Joiner(), []
        for raw in text.split("\n"):
            line = j.feed(raw)
            if line is not None:
                r = conslines.op_result(line)
                if r:
                    out.append(r)
        return out

    def test_message_inside_the_line(self):
        text = ("REFS-OP: rwstep0 48 ok0\n"
                "REFS-OP: rwstep0[    0.730033] input: a test device\n"
                " 49 ok0\n"
                "REFS-OP: rwstep0 50 e95\n")
        self.assertEqual(self.ops(text), [("rwstep0", 48, "ok0"),
                                          ("rwstep0", 49, "ok0"),
                                          ("rwstep0", 50, "e95")])

    def test_message_before_the_newline(self):
        text = ("REFS-OP: rwstep0 69 ok0[    0.730490] input: a test device\n"
                "\nREFS-OP: rwstep0 70 u0\n")
        self.assertEqual(self.ops(text), [("rwstep0", 69, "ok0"),
                                          ("rwstep0", 70, "u0")])

    def test_message_after_the_serial_with_carriage_returns(self):
        # kernel fuzz 3.4-4k 2 (beta3 gate on ef285bf): the driver's own
        # warning of the next operation, op 754 lost before
        text = ("REFS-OP: rwstep0 753 e2\r\n"
                "REFS-OP: rwstep0 [    4.446031] refs: vda: a warning\r\n"
                "754 e2\r\nREFS-OP: rwstep0 755 e2\r\n")
        self.assertEqual([r[1] for r in self.ops(text)], [753, 754, 755])

    def test_two_messages_and_a_cut_marker(self):
        text = ("REFS-O[    1.000001] one\n[    1.000002] two\n"
                "P: rwstep0 3 ok0\n[    1.1] refs: a message\n"
                "REFS-OP: rwstep0 4 ok0\n")
        self.assertEqual([r[1] for r in self.ops(text)], [3, 4])

    def test_no_result_is_no_line(self):
        for line in ("REFS-OP: rwstep0 7 ok0[", "REFS-OP: rwstep0 7",
                     "REFS-OP: rwstep0 7 k0", "REFS-OP: rwstep0 x ok0"):
            self.assertIsNone(conslines.op_result(line), line)

    def test_stamped_results(self):
        got = conslines.stamped_results(["10 rwstep0 0 ok0\n",
                                         "11 rwstep0 1 e95\n",
                                         "12 rwstep0 2 u0\n",
                                         "killed 13\n"])
        self.assertEqual(got, {0: (10, "ok"), 1: (11, errno.errorcode[95]),
                               2: (12, "unsupported")})
        with self.assertRaisesRegex(ValueError, "no result in 'ok0\\['"):
            conslines.stamped_results(["10 rwstep0 0 ok0[\n"])
        with self.assertRaisesRegex(ValueError, "no result of op 1, "):
            conslines.stamped_results(["10 rwstep0 0 ok0\n",
                                       "12 rwstep0 2 ok0\n"])


class CutClassTests(Case):
    """kernel-crash.sh --classify on judge reports (cut-accept.sh's
    verdict)."""

    def classes(self, reports):
        out = self.path("run")
        for n, (lines, sizes) in enumerate(reports):
            d = os.path.join(out, "cuts", "cut-%d" % n)
            os.makedirs(d)
            with open(os.path.join(d, "ops.txt"), "w") as f:
                f.write("\n".join(lines) + "\n")
            put_json(os.path.join(d, "observed.json"),
                     {"entries": [{"path": p, "size": z}
                                  for p, z in sizes.items()]})
        r = subprocess.run([os.path.join(HERE, "..", "lab", "w21",
                                         "kernel-crash.sh"), "--classify",
                            out], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        text = read_file(os.path.join(out, "classes.txt")).decode()
        return text.splitlines()

    def test_classes(self):
        nostate = "VIOLATION: path f matches no state of the step"
        half = "VIOLATION: op 3 (rename  /a /b): half done, paths a, b"
        lost = ("VIOLATION: op 1 (write   /f off=0 len=5): returned before "
                "a sync or fsync but is not present")
        legal = "unsynced-earlier: every path legal"
        notl = "unsynced-earlier: 1 path(s) not legal"
        got = self.classes([
            ([half, legal], {}),                       # unsynced-earlier
            ([nostate, legal], {"f": 3060}),           # unsynced-earlier
            ([nostate, notl], {"f": 4096}),            # other: not legal
            ([nostate], {"f": 4096}),                  # prefix (old report)
            ([nostate], {"f": 3060}),                  # other (old report)
            ([lost, legal], {}),                       # lost whatever
            (["summary (prefix): new 3; ok"], {}),     # clean
        ])
        self.assertEqual(got[:6], ["cut-0 unsynced-earlier",
                                   "cut-1 unsynced-earlier", "cut-2 other",
                                   "cut-3 prefix", "cut-4 other",
                                   "cut-5 lost"])
        self.assertEqual(got[-1], "classes: clean 1, prefix 1, "
                         "unsynced-earlier 2, lost 1, other 2")


class MemberTests(Case):
    """spec 056 T016: the member logs of one space, cut by the host clock"""

    def mlog(self, name, items, t0):
        p = self.path(name)
        synth.write_log(p, items, t0=t0, step_ns=10)
        return p

    def test_merge_by_time_and_counts(self):
        # member 0: a mark (FUA) at 10, a data write at 30; member 1: a
        # mark at 15, a data write at 35, a flush at 45
        a = self.mlog("a.wlog", [("write", 0, b"M", 1), ("write", 512, b"D")],
                      0)
        b = self.mlog("b.wlog", [("write", 0, b"M", 1), ("write", 512, b"D"),
                                 ("flush",)], 5)
        ml = replay.MergedLog([a, b])
        self.assertEqual(len(ml.events), 5)
        self.assertEqual(ml.order, [(0, 0), (1, 0), (0, 1), (1, 1), (1, 2)])
        self.assertEqual(ml.counts(0), [0, 0])
        self.assertEqual(ml.counts(3), [2, 1])
        self.assertEqual(ml.counts(5), [2, 3])
        self.assertEqual(ml.cut_time(2), 20)
        self.assertIsNone(ml.cut_time(5))

    def test_cut_members_applies_each_prefix(self):
        img = self.image()
        a = self.mlog("a.wlog", [("write", 0, blob(1, 512), 1),
                                 ("write", 512, blob(2, 512), 1)], 0)
        b = self.mlog("b.wlog", [("write", 0, blob(3, 512), 1),
                                 ("write", 512, blob(4, 512), 1)], 5)
        out = self.path("cut")
        rc = replay.main(["cut-members", "--images", img, img, "--logs", a, b,
                          "--outdir", out, "--cut", "3", "--loss", "none"])
        self.assertEqual(rc, 0)
        m0, m1 = (read_file(os.path.join(out, "m%d.raw" % i)) for i in (0, 1))
        self.assertEqual(m0[:1024], blob(1, 512) + blob(2, 512))
        self.assertEqual(m1[:1024], blob(3, 512) + blob(0, 512))

    def test_clock_stepping_back_is_refused(self):
        p = self.path("c.wlog")
        synth.write_log(p, [("write", 0, b"x"), ("write", 1, b"y")], t0=100,
                        step_ns=-50)
        with self.assertRaises(replay.LogError):
            replay.MergedLog([p])

    def test_one_image_per_log(self):
        img = self.image()
        a = self.mlog("a.wlog", [("write", 0, b"x", 1)], 0)
        rc = replay.main(["cut-members", "--images", img, img, "--logs", a,
                          "--outdir", self.path("o")])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
