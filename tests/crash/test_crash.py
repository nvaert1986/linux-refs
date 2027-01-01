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
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import conslines  # noqa: E402
import opstate  # noqa: E402
import payload1x  # noqa: E402
import unclean1x  # noqa: E402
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

    def test_read_only_seed(self):
        """A lab capture is mode 0444; its cut must be writable"""
        img = self.image()
        os.chmod(img, 0o444)
        log = self.log([("write", 0, b"x" * 512), ("flush",)])
        out = self.path("cut.img")
        replay.apply_cut(img, log, out)
        with open(out, "rb") as f:
            self.assertEqual(f.read(3), b"xxx")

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

    def test_partial_and_reparse_point(self):
        """A refused operation that left a file; a reparse point of the seed
        (type "other"), which no step touches"""
        before = {"entries": [steplib.make_entry("rp", "other", 0, None, [],
                                                 False, 1, None)]}
        step = steplib.parse_text("""step v2 seed=1 gen=3
sparse /a size=9000 zero=0,4096 seed=1
mkdir /d
""")
        made = "create /a size=9000 pattern=lab seed=1"
        model = steplib.load_manifest(before, steplib.RULES["1.1"](),
                                      other_ok=True)
        model.apply(steplib.parse_line(made.split(), 0, True))
        model.apply(step["ops"][1])
        recs = [{"index": 0, "return": "ENOTSUP", "end_ns": 2, "start_ns": 1},
                {"index": 1, "return": "ok", "end_ns": 4, "start_ns": 3}]
        rep = opstate.classify(step, recs, before, model.manifest(), "1.1")
        self.assertTrue(rep["violations"])
        recs[0]["partial"] = [made]
        rep = opstate.classify(step, recs, before, model.manifest(), "1.1")
        self.assertEqual(rep["violations"], [])

    def test_extend_of_a_longer_file(self):
        """The volume refused an operation the generator counted on, so the
        file is longer than the generator thought when "extend" comes: the
        executor cuts it (truncate), and so does the model"""
        step = steplib.parse_text("""step v2 seed=1 gen=3
create /f size=9000 pattern=lab seed=1
trunc /f size=0
extend /f size=4096
mkdir /d
""")
        recs = [{"index": i, "return": r, "end_ns": 2 * i + 2,
                 "start_ns": 2 * i + 1}
                for i, r in enumerate(("ok", "ENOTSUP", "ok", "ok"))]
        model = steplib.load_manifest("-", steplib.RULES["3.7"]())
        for line in ("create /f size=9000 pattern=lab seed=1",
                     "trunc /f size=4096", "mkdir /d"):
            model.apply(steplib.parse_line(line.split(), 0, True))
        rep = opstate.classify(step, recs, "-", model.manifest(), "3.7")
        self.assertEqual(rep["violations"], [])
        # a size the file never had
        model = steplib.load_manifest("-", steplib.RULES["3.7"]())
        for line in ("create /f size=5000 pattern=lab seed=1", "mkdir /d"):
            model.apply(steplib.parse_line(line.split(), 0, True))
        rep = opstate.classify(step, recs, "-", model.manifest(), "3.7")
        self.assertTrue(rep["violations"])

    def test_refused_and_not_tried(self):
        """A stream the executor cannot write and 1.2 does not take"""
        step = steplib.parse_text("""step v2 seed=1 gen=3
mkdir /d
create /f size=10 pattern=lab seed=1
stream /f:s1 size=179055 seed=2 expect=EFBIG
""")
        model = steplib.load_manifest({"entries": []}, steplib.RULES["1.2"]())
        for op in step["ops"][:2]:
            model.apply(op)
        recs = [{"index": i, "return": r, "end_ns": 2 * i + 2,
                 "start_ns": 2 * i + 1}
                for i, r in enumerate(("ok", "ok", "unsupported"))]
        rep = opstate.classify(step, recs, {"entries": []}, model.manifest(),
                               "1.2")
        self.assertEqual(rep["violations"], [])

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

    # the volume filled up at operations 1 and 3 (made with plain POSIX
    # calls: the refused create leaves its empty file behind)
    FULL = """step v1 seed=12
create /d-less size=5000 pattern=lab seed=1
create /big size=900000 pattern=lab seed=2
write /big off=0 len=4000 seed=3
append /d-less len=9000 seed=4
rename /big /big2
create /other size=70 pattern=lab seed=5
fsync /other
"""

    def full_run(self, change=None):
        """classify() of a run with refused operations: @change edits the
        manifest of the image."""
        with open(self.stepfile, "w") as f:
            f.write(self.FULL)
        self.step = steplib.read_step(self.stepfile)
        recs = self.records()
        recs[1]["return"] = recs[3]["return"] = "ENOSPC"
        model = steplib.load_manifest("-", steplib.RULES[self.version]())
        for i in (0, 5):
            model.apply(self.step["ops"][i])
        man = model.manifest()
        first = next(e for e in man["entries"] if e["path"] == "d-less")
        first["size"], first["sha256"] = 8192, "0" * 64
        man["entries"].append(dict(first, path="big2", size=4000))
        if change:
            change(man["entries"])
        return self.run_classify(man, recs)

    def test_refused_for_space(self):
        """What a call that ran out of space left of its file is not known,
        under its later names too; every other path is still judged"""
        rep = self.full_run()
        self.assertTrue(rep["ok"], rep["violations"])
        self.assertEqual(rep["unknown"], ["big", "big2", "d-less"])
        self.assertEqual(rep["ops"][5]["state"], "new")

    def test_refused_for_space_loss_is_found(self):
        def drop(entries):
            entries[:] = [e for e in entries if e["path"] != "other"]

        rep = self.full_run(drop)
        self.assertFalse(rep["ok"])
        self.assertIn("returned before a sync", " ".join(rep["violations"]))

        def stray(entries):
            entries.append(dict(entries[0], path="stray"))

        self.assertFalse(self.full_run(stray)["ok"])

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

    def killed_in(self, first, obs):
        """@first: what the create under way at a kill returned; the file
        system is gone for the operations after it"""
        self.load("step v1 seed=26\ncreate  /a size=10 seed=14\n"
                  "create  /f size=9000 seed=15\n"
                  "write   /f off=5 len=20 seed=16\ncreate  /g size=0\n")
        recs = self.recs()
        for r, res in zip(recs[1:], (first, "ENOTCONN", "ENOTCONN")):
            r["return"] = res
        return opstate.classify(self.step, recs, "-", obs(), self.version)

    def created(self):
        obs = self.state(2)
        e = self.entry(obs, "f")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        return obs

    def test_create_under_way_at_a_kill(self):
        # the gate's kill-1.2-fullvol: a commit between the open and the
        # write of the create that the kill interrupted
        for first in ("ECONNABORTED", "ENOTCONN"):
            rep = self.killed_in(first, self.created)
            self.assertTrue(rep["unsynced"]["ok"], rep)
            for k in (1, 2):        # not begun, and all of it
                rep = self.killed_in(first, lambda: self.state(k))
                self.assertTrue(rep["ok"], rep)

    # -- shapes that must fail

    def test_after_a_kill_nothing_ran(self):
        # only the first operation without a file system was under way
        rep = self.killed_in("ECONNABORTED", lambda: self.state(4))
        self.assertFalse(rep["ok"])
        self.assertIn("g", rep["unsynced"]["illegal"])

    def test_synced_data_lost(self):
        self.load("step v1 seed=24\ncreate  /f size=1000 seed=10\n"
                  "fsync   /f\nwrite   /f off=0 len=10 seed=11\n")
        obs = self.state(0)                 # the fsynced file is gone
        u = self.judge(obs, self.recs())
        self.assertFalse(u["ok"])
        self.assertIn("f", u["illegal"])

    def test_synced_data_emptied(self):
        # a synced file at size 0 or cut to whole pages has lost data, also
        # when an operation that changes no content follows
        self.load("step v1 seed=31\ncreate  /f size=9000 seed=25\nsync\n"
                  "rename  /f /g\ncreate  /h size=5000 seed=26\n")
        for size in (0, 4096, 8192):
            obs = self.state(4)
            e = self.entry(obs, "g")
            e["size"], e["sha256"] = size, opstate.EMPTY_SHA256
            u = self.judge(obs, self.recs())
            self.assertEqual(u["illegal"], ["g"], size)
        # the data of the file made after the sync may be missing
        obs = self.state(4)
        e = self.entry(obs, "h")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        self.assertTrue(self.judge(obs, self.recs())["ok"])

    def test_synced_data_shorter_than_every_later_size(self):
        # an append after the sync may be missing, what was synced not
        self.load("step v1 seed=34\ncreate  /f size=9000 seed=32\nsync\n"
                  "append  /f len=20000 seed=33\n")
        for size, ok in ((0, False), (4096, False), (8192, False),
                         (12288, True), (28672, True)):
            obs = self.state(3)
            e = self.entry(obs, "f")
            e["size"], e["sha256"] = size, opstate.EMPTY_SHA256
            self.assertEqual(self.judge(obs, self.recs())["ok"], ok, size)
        # a truncate after the sync gives the lower size back
        self.load("step v1 seed=35\ncreate  /f size=9000 seed=34\nsync\n"
                  "trunc   /f size=0\nappend  /f len=20000 seed=35\n")
        obs = self.state(4)
        e = self.entry(obs, "f")
        e["size"], e["sha256"] = 4096, opstate.EMPTY_SHA256
        self.assertTrue(self.judge(obs, self.recs())["ok"])

    def test_synced_overwrite_emptied(self):
        # the file emptied by an overwrite is no state after its sync
        self.load("step v1 seed=32\ncreate  /f size=5000 seed=27\nsync\n"
                  "overwrite /f size=6000 seed=28\nsync\nmkdir   /d\n")
        obs = self.state(5)
        e = self.entry(obs, "f")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        self.assertEqual(self.judge(obs, self.recs())["illegal"], ["f"])

    def test_name_made_again_is_not_the_old_file(self):
        # kfuzz-1.2-1 cut 666 (beta7 trial): /f was made empty, got data,
        # was synced, replaced and moved away, and made again; the new one
        # is at size 0, as the first one once was: nothing synced is lost
        text = ("step v1 seed=33\ncreate  /f size=0\n"
                "append  /f len=5000 seed=29\ncreate  /a size=9000 seed=30\n"
                "sync\nrename  /a /f\nsync\nrename  /f /b\n"
                "create  /f size=7000 seed=31\n")
        self.load(text)
        obs = self.state(8)
        e = self.entry(obs, "f")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        rep = opstate.classify(self.step, self.recs(), "-", obs, self.version)
        self.assertFalse(rep["ok"])
        self.assertTrue(rep["unsynced"]["ok"], rep["unsynced"])
        self.assertNotIn("before a sync", " ".join(rep["violations"]))
        # the moved file at size 0 is a loss: its data was synced
        e = self.entry(obs, "b")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        rep = opstate.classify(self.step, self.recs(), "-", obs, self.version)
        self.assertEqual(rep["unsynced"]["illegal"], ["b"])
        # without the second create, /f at size 0 is a loss
        self.load(text.rsplit("rename  /f /b", 1)[0])
        obs = self.state(6)
        e = self.entry(obs, "f")
        e["size"], e["sha256"] = 0, opstate.EMPTY_SHA256
        rep = opstate.classify(self.step, self.recs(), "-", obs, self.version)
        self.assertEqual(rep["unsynced"]["illegal"], ["f"])
        self.assertIn("before a sync", " ".join(rep["violations"]))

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

    def test_partial(self):
        """A sparse whose zeros were refused, its file there"""
        self.assertEqual(conslines.op_result(
            "REFS-OP: rwstep0 1 e95+1,0,1"), ("rwstep0", 1, "e95+1,0,1"))
        step = steplib.parse_text("""step v1 seed=1
mkdir /d
sparse /a size=9000 zero=0,4096;5000,100 seed=7
sparse /b size=50 zero=0,9 seed=8
""")
        lines = ["10 rwstep0 0 ok0\n", "11 rwstep0 1 e95+1,0,1\n",
                 "12 rwstep0 2 e95+0,3,0\n"]
        self.assertEqual(conslines.stamped_results(lines)[1],
                         (11, "ENOTSUP"))
        self.assertEqual(
            {i: steplib.format_op(op).split() for i, op in
             conslines.stamped_partial(lines, step).items()},
            {1: ["create", "/a", "size=9000", "pattern=lab", "zero=0,4096",
                 "seed=7"],
             2: ["trunc", "/b", "size=50", "zero=0,3"]})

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
            if not lines[0].startswith("opstate.py: "):
                lines = lines + ["summary (paths): new 3; ..."]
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
            (["opstate.py: op 5 (delete  /f): ENOENT"], {}),  # not judged
        ])
        self.assertEqual(got[:6], ["cut-0 unsynced-earlier",
                                   "cut-1 unsynced-earlier", "cut-2 other",
                                   "cut-3 prefix", "cut-4 other",
                                   "cut-5 lost"])
        self.assertEqual(got[6], "cut-7 other (not judged)")
        self.assertEqual(got[-1], "classes: clean 1, prefix 1, "
                         "unsynced-earlier 2, lost 1, other 3")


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


def volume_1x(ckpts, version=2):
    """The blocks of a 1.x volume the payload check reads: @ckpts are two
    (clock, offset, length)."""
    img = bytearray(64 * payload1x.BLOCK)
    img[3:7] = b"ReFS"
    img[0x28:0x2A] = bytes([1, version])
    sb = payload1x.SUPERBLOCK * payload1x.BLOCK
    struct.pack_into("<II", img, sb + 0x50, 0xA0, 2)
    for i, (clock, off, length) in enumerate(ckpts):
        block = 40 + i
        struct.pack_into("<Q", img, sb + 0xA0 + 8 * i, block)
        page = bytearray(payload1x.BLOCK)
        struct.pack_into("<Q", page, 0, block)
        struct.pack_into("<II", page, 0x38, 0x80, 0x18)
        struct.pack_into("<QII", page, 0x40, clock, off, length)
        put_sum(page)
        img[block * payload1x.BLOCK:(block + 1) * payload1x.BLOCK] = page
    return bytes(img)


def put_sum(page):
    """The self checksum of a checkpoint after a change of it"""
    struct.pack_into("<Q", page, 0x90, payload1x.self_sum(page, 0x80, 0x18))


class PayloadTests(Case):
    """The payload words of ReFS 1.x (spec 057 CR-2, T085)"""

    SEED = ((8, 0x128, 0x20), (7, 0x128, 0x20))

    def slots(self, ckpts):
        p = self.path("v1x.img")
        with open(p, "wb") as f:
            f.write(volume_1x(ckpts))
        return payload1x.slots(p)

    def check(self, ckpts, **kw):
        return payload1x.check(self.slots(self.SEED), self.slots(ckpts), **kw)

    def test_crc64(self):
        """CRC-64/NVME's check value"""
        self.assertEqual(payload1x.crc64(b"123456789"), 0xAE8B14860A799888)

    def test_right(self):
        for name, ckpts, kw in (
                ("no commit yet", self.SEED, {}),
                ("first commit", ((8, 0x128, 0x20), (9, 0, 0)), {}),
                ("second commit", ((10, 0, 0), (9, 0, 0)), {}),
                ("inside the unmount", ((10, 0, 0), (11, 0x128, 0x20)),
                 {"ended": True}),
                ("unmounted", ((12, 0x128, 0x20), (11, 0x128, 0x20)),
                 {"ended": True, "whole": True})):
            with self.subTest(name):
                self.assertEqual(self.check(ckpts, **kw), [])

    def test_planted(self):
        """Each wrong payload is found, and named"""
        for name, ckpts, kw, want in (
                ("clean after a commit", ((8, 0x128, 0x20), (9, 0x128, 0x20)),
                 {}, "not 0/0"),
                ("clean after more commits", ((10, 0x128, 0x20), (9, 0, 0)),
                 {}, "not 0/0"),
                ("other words", ((8, 0x128, 0x20), (9, 0x128, 0)),
                 {}, "FR-056"),
                ("other words in the older", ((10, 0, 0), (9, 0x130, 0x20)),
                 {}, "FR-056"),
                ("the seed's marked without a commit",
                 ((8, 0, 0), (7, 0x128, 0x20)), {}, "no commit yet"),
                ("an older volume", ((6, 0, 0), (7, 0, 0)), {}, "the seed's"),
                ("unclean after the unmount", ((10, 0, 0), (9, 0, 0)),
                 {"ended": True, "whole": True}, "after the clean unmount"),
                ("one slot only", ((10, 0, 0), (11, 0x128, 0x20)),
                 {"ended": True, "whole": True}, "after the clean unmount"),
                ("clocks two apart", ((13, 0x128, 0x20), (11, 0x128, 0x20)),
                 {"ended": True, "whole": True}, "consecutive")):
            with self.subTest(name):
                bad = self.check(ckpts, **kw)
                self.assertTrue(bad)
                self.assertIn(want, bad[0])

    def test_torn_checkpoint_does_not_count(self):
        """A checkpoint half written: the other one is the newest"""
        img = bytearray(volume_1x(((8, 0x128, 0x20), (9, 0x128, 0x20))))
        img[42 * payload1x.BLOCK - 600] ^= 0xFF
        p = self.path("torn.img")
        with open(p, "wb") as f:
            f.write(img)
        two = payload1x.slots(p)
        self.assertIsNone(two[1])
        self.assertEqual(payload1x.check(self.slots(self.SEED), two), [])

    def test_made_unclean(self):
        """unclean1x.py: the states a cut leaves, on a disk with an offset"""
        for how, want in (
                ("mark", [(7, payload1x.CLEAN), (8, payload1x.UNCLEAN)]),
                ("torn", [None, (8, payload1x.CLEAN)]),
                ("page", [None, (8, payload1x.CLEAN)])):
            img = bytearray(volume_1x(((7, 0x128, 0x20), (8, 0x128, 0x20))))
            page = 41 * payload1x.BLOCK
            struct.pack_into("<Q", img, page + 0x110, 50)
            ck = img[page:page + payload1x.BLOCK]
            put_sum(ck)
            img[page:page + payload1x.BLOCK] = ck
            p = self.path("disk.img")
            with open(p, "wb") as f:
                f.write(bytes(1 << 20) + img)
            self.assertEqual(unclean1x.main([how, p]), 0)
            with open(p, "rb") as f:
                now = f.read()[1 << 20:]
            with open(p, "wb") as f:
                f.write(now)
            self.assertEqual([c and (c["clock"], c["payload"])
                              for c in payload1x.slots(p)], want)
            at = 50 * payload1x.BLOCK
            self.assertEqual(now[at:at + payload1x.BLOCK] !=
                             img[at:at + payload1x.BLOCK], how == "page")
        self.assertEqual(unclean1x.main(["mark", self.path("none.img")]), 2)

    def test_cli(self):
        """The times of the log and of the operations place the unmount"""
        seed, late, v3 = (self.path(n) for n in ("s.img", "l.img", "v3.img"))
        for p, c in ((seed, self.SEED),
                     (late, ((10, 0, 0), (11, 0x128, 0x20)))):
            with open(p, "wb") as f:
                f.write(volume_1x(c))
        with open(v3, "wb") as f:
            f.write(b"\0\0\0ReFS".ljust(0x28, b"\0") + b"\3\7" + bytes(512))
        log = self.path("w.wlog")
        synth.write_log(log, [("write", 0, b"x" * 512), ("flush",)] * 3,
                        t0=1000, step_ns=1000)
        times = [e.time_ns for e in replay.Log(log).events]
        for end, cut, want in ((times[2], 4, 0), (times[5], 4, 1)):
            ops = self.path("ops.json")
            with open(ops, "w", encoding="utf-8") as f:
                json.dump([{"index": 0, "return": "ok", "end_ns": end}], f)
            r = tool("payload1x.py", seed, late, "--log", log, "--cut",
                     str(cut), "--ops", ops)
            self.assertEqual(r.returncode, want, r.stdout + r.stderr)
        r = tool("payload1x.py", seed, late, "--unmounted")
        self.assertEqual(r.returncode, 1)
        r = tool("payload1x.py", v3, v3)
        self.assertEqual((r.returncode, r.stdout),
                         (0, "payload: not ReFS 1.x\n"))
        self.assertEqual(tool("payload1x.py", seed, v3).returncode, 1)
        self.assertEqual(tool("payload1x.py", seed, log).returncode, 2)


BUILD = os.environ.get("REFS_BUILD", os.path.join(HERE, "..", "..",
                                                  "userspace", "build"))
RSET_1X = os.environ.get("REFS_RSET_1X", "/mnt/vm/linux-refs-w21/wfuzz-1x")


@unittest.skipUnless(all(os.access(os.path.join(BUILD, x), os.X_OK)
                         for x in ("refs-wstep", "refs-info",
                                   "refs-extract")),
                     "refs-wstep, refs-info or refs-extract not built")
@unittest.skipUnless(os.path.isdir(RSET_1X), "no 1.x seed set at %s (tests/"
                     "lab/w21/roundtrip-set.sh --v1x)" % RSET_1X)
class CrashRun1xTests(Case):
    """crash-run.sh on ReFS 1.1 and 1.2: a write log of the core executor on
    a volume Windows wrote"""

    def record(self, version):
        """A run on the fresh seed: (seed, log, step, ops.json)"""
        seed = os.path.join(RSET_1X, version + "-64k-fresh", "seed.raw")
        step = steplib.gen_step(9, 30, version, 32 << 10, "c", fmt="v2")
        with open(self.path(version + ".step"), "w", encoding="utf-8") as f:
            f.write(steplib.format_step(step))
        lines = subprocess.run(
            PY + [os.path.join(HERE, "..", "kernel", "step-flat.py"),
                  self.path(version + ".step")], capture_output=True, check=True)
        with open(self.path(version + ".flat"), "wb") as f:
            f.write(lines.stdout)
        log = self.path(version + ".wlog")
        subprocess.run([os.path.join(BUILD, "refs-wstep"), "--image", seed,
                        "--ops", self.path(version + ".flat"), "--out",
                        self.path(version + ".x"), "--log", log],
                       check=True, capture_output=True)
        with open(self.path(version + ".x/ops.json"), encoding="utf-8") as f:
            recs = json.load(f)
        # the executor's clock counts the events
        at = [e.time_ns for e in replay.Log(log).events]
        ops = self.path(version + ".ops.json")
        with open(ops, "w", encoding="utf-8") as f:
            json.dump([{"index": r["index"], "end_ns": at[r["end_ns"] - 1]
                        if r["end_ns"] else 0,
                        "return": errno.errorcode[r["errno"]]
                        if r["errno"] else "ok"} for r in recs], f)
        return seed, log, self.path(version + ".step"), ops

    def crash_run(self, version, seed, log, step, ops, *more):
        out = self.path("out")
        shutil.rmtree(out, ignore_errors=True)
        r = subprocess.run(
            ["bash", os.path.join(HERE, "crash-run.sh"), "--image", seed,
             "--log", log, "--out", out, "--step", step, "--ops", ops,
             "--version", version, "--unmounted", "--tools", BUILD] +
            list(more), capture_output=True, text=True)
        return r.returncode, r.stdout

    def test_cuts(self):
        """Every cut passes, the payload words of each one are checked"""
        for v in ("1.1", "1.2"):
            run = self.record(v)
            n = len(replay.Log(run[1]).events)
            rc, out = self.crash_run(v, *run, "--points", ",".join(
                map(str, sorted({1, n // 3, n // 2, n - 3, n - 1, n}))),
                "--data-in-place")
            self.assertEqual(rc, 0, out)
            self.assertEqual(out.count(" payload=ok "), 6, out)

    def test_planted_payload(self):
        """A writer that leaves the clean mark in its commits: the strict
        checker, the reader and the states accept the cut, the payload
        check does not"""
        for v in ("1.1", "1.2"):
            seed, log, step, ops = self.record(v)
            events = replay.Log(log)
            blocks = {c["block"] for c in payload1x.slots(seed)}
            items, first = [], None
            for i, e in enumerate(events.events):
                if not e.is_write:
                    items.append(("flush",))
                    continue
                data = bytearray(events.data(e))
                if e.off // payload1x.BLOCK in blocks and \
                        e.len == payload1x.BLOCK:
                    struct.pack_into("<II", data, 0x48, *payload1x.CLEAN)
                    put_sum(data)
                    first = first or i
                items.append(("write", e.off, bytes(data)) + ((e.flags,)
                             if e.flags else ()))
            self.assertIsNotNone(first)
            bad = self.path("bad.wlog")
            synth.write_log(bad, items, image_size=events.image_size,
                            t0=events.events[0].time_ns, step_ns=0)
            # the cut right after the flush of the first commit
            cut = next(i for i in range(first, len(items))
                       if items[i][0] == "flush") + 1
            with open(ops, encoding="utf-8") as f:
                recs = json.load(f)
            for x in recs:
                x["end_ns"] = events.events[-1].time_ns
            with open(ops, "w", encoding="utf-8") as f:
                json.dump(recs, f)
            rc, out = self.crash_run(v, seed, bad, step, ops, "--points",
                                     str(cut), "--data-in-place")
            self.assertEqual(rc, 1, out)
            self.assertIn("strict=ok reader=ok payload=FAIL", out)
            with open(self.path("out/cut-%d/payload.txt" % cut),
                      encoding="utf-8") as f:
                self.assertIn("not 0/0 (CR-2)", f.read())


if __name__ == "__main__":
    unittest.main()
