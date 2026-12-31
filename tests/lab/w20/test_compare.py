# SPDX-License-Identifier: GPL-2.0-only
# Tests of compare.py on fake run directories (no VM). Needs the userspace
# tools (make -C userspace tools) and the cached lab image.
# Run: cd tests/lab/w20 && TMPDIR=<dir> python3 -I test_compare.py -v

import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare  # noqa: E402

CACHE = os.path.expanduser("~/Projects/linux-refs-images/cache/refs-3.4")
IMAGE = os.path.join(CACHE, "features_c4k_17763.737.vhd")
MANIFEST = os.path.join(CACHE, "features_c4k_17763.737.manifest.json")
BUILD = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))),
                     "userspace", "build")

SALVAGE_OK = "Scanning...\nNo corruption is detected.\n"


def good_result():
    return {
        "complete": True, "errors": [],
        "stages": {
            "systemlog": {"ok": True, "data": {"count": 0, "events": []}},
            "event4": {"ok": True, "data": {"log_present": True, "count": 1, "events": [
                {"time": "t", "fields": {
                    "Last Shutdown Was Dirty": "false",
                    "Log Restart Start LSN": "100",
                    "Log Restart Last LSN": "100"}}]}},
            "refsutil": {"ok": True, "data": {
                "salvage": {"exit_code": 0, "stdout": SALVAGE_OK, "stderr": ""},
                "leak": {"exit_code": 0, "stdout": "Leaked clusters: 0\nLeaked references: 0\n",
                         "stderr": ""}}},
        },
    }


class V1xTest(unittest.TestCase):
    """ReFS 1.x (spec 057): no refsutil, no read-only mount"""

    def test_refsutil_is_skipped_only_there(self):
        r = good_result()
        del r["stages"]["refsutil"]
        for version, want in (("1.1", "skip"), ("1.2", "skip"), ("3.4", "fail"),
                              ("3.14", "fail"), (None, "fail")):
            self.assertEqual(compare.check_refsutil(r, version)["status"], want)
        self.assertEqual(compare.check_refsutil(None, "1.2")["status"], "fail")
        # a stage that is there is judged, whatever the version
        r["stages"]["refsutil"] = {"ok": True, "data": {}}
        self.assertEqual(compare.check_refsutil(r, "1.2")["status"], "fail")

    def test_first_scan(self):
        self.assertEqual(compare.first_scan("1.1"), "manifest-rw.json")
        self.assertEqual(compare.first_scan("3.7"), "manifest-ro.json")


@unittest.skipUnless(os.path.exists(IMAGE) and os.path.exists(os.path.join(BUILD, "refs-info")),
                     "lab image or userspace tools missing")
class CompareTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="compare-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_case(self, result, expected=None, mutate=None, manifest=True):
        d = os.path.join(self.tmp, "run")
        os.makedirs(d)
        if result is not None:
            with open(os.path.join(d, "result.json"), "w") as f:
                json.dump(result, f)
        os.symlink(IMAGE, os.path.join(d, "after.raw"))
        if manifest:
            shutil.copyfile(MANIFEST, os.path.join(d, "manifest-ro.json"))
        if mutate:
            mutate(d)
        argv = [d, "--before", IMAGE, "--build", BUILD]
        if expected:
            argv += ["--expected", expected]
        rc = compare.main(argv)
        with open(os.path.join(d, "report.json")) as f:
            rep = json.load(f)
        self.assertTrue(os.path.exists(os.path.join(d, "report.md")))
        return rc, rep

    def assert_fail(self, result, name, **kw):
        rc, rep = self.run_case(result, **kw)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["result"], "fail")
        self.assertEqual(rep["first_failure"], name)
        return rep

    def status(self, rep, name):
        return next(c["status"] for c in rep["checks"] if c["name"] == name)

    def test_clean(self):
        rc, rep = self.run_case(good_result(), expected=MANIFEST)
        self.assertEqual(rc, 0, rep)
        self.assertEqual(rep["result"], "pass")
        self.assertEqual(self.status(rep, "model-vs-windows"), "pass")
        self.assertEqual(self.status(rep, "reader-vs-windows"), "pass")

    def test_no_event4_is_fine_on_34(self):
        r = good_result()
        r["stages"]["event4"]["data"]["events"] = []
        rc, rep = self.run_case(r)
        self.assertEqual(rc, 0, rep)

    def test_incomplete(self):
        r = good_result()
        r["complete"] = False
        self.assert_fail(r, "guest")

    def test_guest_errors(self):
        r = good_result()
        r["errors"] = [{"step": "mount-rw", "message": "boom"}]
        self.assert_fail(r, "guest")

    def test_failed_stage_without_error_entry(self):
        r = good_result()
        r["stages"]["mount-ro"] = {"ok": False, "error": "scan failed (2, x): \\\\?\\D:\\*"}
        self.assert_fail(r, "guest")

    def test_refs_operational_error(self):
        r = good_result()
        r["stages"]["systemlog"]["data"]["operational_errors"] = [
            {"id": 135, "level": 2, "message": "checksum"}]
        self.assert_fail(r, "windows-events")

    def test_missing_result(self):
        self.assert_fail(None, "guest")

    def test_event_135(self):
        r = good_result()
        r["stages"]["systemlog"]["data"]["events"] = [
            {"id": 135, "level": 4, "provider": "ReFS", "message": "x"}]
        self.assert_fail(r, "windows-events")

    def test_error_level(self):
        r = good_result()
        r["stages"]["systemlog"]["data"]["events"] = [
            {"id": 134, "level": 2, "provider": "ReFS", "message": "x"}]
        self.assert_fail(r, "windows-events")

    def test_event4_dirty(self):
        r = good_result()
        f = r["stages"]["event4"]["data"]["events"][0]["fields"]
        del f["Last Shutdown Was Dirty"]
        f["last shutdown was dirty"] = "True"
        self.assert_fail(r, "windows-events")

    def test_event4_replayed(self):
        r = good_result()
        r["stages"]["event4"]["data"]["events"][0]["fields"]["Log Restart Last LSN"] = 160
        self.assert_fail(r, "windows-events")

    def test_salvage_without_phrase(self):
        r = good_result()
        r["stages"]["refsutil"]["data"]["salvage"]["stdout"] = "3 files recovered\n"
        self.assert_fail(r, "refsutil")

    def test_leak_clusters(self):
        r = good_result()
        r["stages"]["refsutil"]["data"]["leak"]["stdout"] = "1 leaked clusters\n"
        self.assert_fail(r, "refsutil")

    def test_refsutil_exit_code(self):
        # the leak exit code is no verdict (clean volumes give 21 or 793),
        # a crash is
        r = good_result()
        r["stages"]["refsutil"]["data"]["leak"]["exit_code"] = -1073741819
        self.assert_fail(r, "refsutil")
        r = good_result()
        r["stages"]["refsutil"]["data"]["leak"]["exit_code"] = 21
        shutil.rmtree(os.path.join(self.tmp, "run"))
        rc, rep = self.run_case(r)
        self.assertEqual(self.status(rep, "refsutil"), "pass")

    def test_leak_incomplete_in_the_summary(self):
        r = refsutil_result(112, LEAK_CLEAN +
                            "Leak detection and fixing did not complete successfully.\n")
        rep = self.assert_fail(r, "refsutil")
        self.assertIn("refsutil", rep["failed"])

    def test_leak_unparsable_is_fail(self):
        r = good_result()
        r["stages"]["refsutil"]["data"]["leak"]["stdout"] = "Finished.\n"
        self.assert_fail(r, "refsutil")

    def test_model_difference(self):
        m = json.load(open(MANIFEST))
        m["entries"] = m["entries"][:-1]
        json.dump(m, open(os.path.join(self.tmp, "exp.json"), "w"))
        rep = self.assert_fail(good_result(), "model-vs-windows",
                               expected=os.path.join(self.tmp, "exp.json"))
        self.assertIn("extra", rep["checks"][-1]["evidence"])

    def test_reader_difference(self):
        def mutate(d):
            p = os.path.join(d, "manifest-ro.json")
            m = json.load(open(p))
            m["entries"][-1]["size"] += 1
            json.dump(m, open(p, "w"))
        self.assert_fail(good_result(), "reader-vs-windows", mutate=mutate)

    def test_usage(self):
        self.assertEqual(compare.main([os.path.join(self.tmp, "nope"), "--before", IMAGE]), 2)
        self.assertEqual(compare.main([]), 2)


LEAK_CLEAN = """Command: refsutil leak /d /v E:
Pass 1: Checking cluster leaks...
Pass 2: Checking reference count leaks...
Pass 3: Checking compacted cluster leaks...
Pass 4: Checking remaining cluster leaks...
Pass 5: Checking hard link leaks...
0 leaked clusters
0 leaked references
"""


def refsutil_result(leak_code, leak_out, leak_err=""):
    r = good_result()
    r["stages"]["refsutil"]["data"]["leak"] = {
        "exit_code": leak_code, "stdout": leak_out, "stderr": leak_err}
    return r


class LeakParse(unittest.TestCase):
    def status(self, result):
        c = compare.check_refsutil(result)
        return c["status"], c["evidence"]

    def test_pass_headings_are_no_counts(self):
        self.assertEqual([n for n, _ in compare.parse_leaks(LEAK_CLEAN)], [0, 0])
        self.assertEqual(compare.parse_leaks("Pass 3 of 5: compacted cluster leaks\n"), [])
        self.assertEqual([n for n, _ in compare.parse_leaks(
            "Pass 1: cluster leaks\n4 leaked clusters\n")], [4])

    def test_zero_leaks_pass(self):
        self.assertEqual(self.status(refsutil_result(0, LEAK_CLEAN))[0], "pass")

    def test_clean_volume_exit_codes_21_and_793_pass(self):
        for code in (21, 793):
            self.assertEqual(self.status(refsutil_result(code, LEAK_CLEAN))[0], "pass", code)

    def test_nonzero_leak_fails_whatever_the_exit_code(self):
        out = LEAK_CLEAN.replace("0 leaked clusters", "3 leaked clusters")
        for code in (0, 21):
            self.assertEqual(self.status(refsutil_result(code, out))[0], "fail", code)

    def test_crash_fails(self):
        for code in (-1073741819, 0xC0000005):
            st, ev = self.status(refsutil_result(code, LEAK_CLEAN))
            self.assertEqual(st, "fail", code)
            self.assertIn("crashed", ev)

    def test_incomplete_leak_run_fails(self):
        out = LEAK_CLEAN + "Leak detection and fixing did not complete successfully.\n"
        for code in (112, 433, 21):
            for o, e in ((out, ""), ("Pass 1: Checking cluster leaks...\n",
                                     "Leak detection and fixing did not complete successfully.\n")):
                st, ev = self.status(refsutil_result(code, o, e))
                self.assertEqual(st, "fail", code)
                self.assertIn("did not complete", ev)

    def test_no_parsable_totals_fails(self):
        for code in (0, 21, 793):
            st, _ = self.status(refsutil_result(code, "Pass 1: Checking cluster leaks...\nFinished.\n"))
            self.assertEqual(st, "fail", code)

    def test_salvage_exit_code_still_strict(self):
        r = refsutil_result(0, LEAK_CLEAN)
        r["stages"]["refsutil"]["data"]["salvage"]["exit_code"] = 21
        self.assertEqual(self.status(r)[0], "fail")


class LeakParseBasic(unittest.TestCase):
    def test_parse(self):
        self.assertEqual([n for n, _ in compare.parse_leaks("Leaked clusters: 0\n")], [0])
        self.assertEqual([n for n, _ in compare.parse_leaks("Found 12 leaked references")], [12])
        self.assertEqual(compare.parse_leaks("Command: refsutil leak /d /v E:\n"), [])


class DirTimeSlack(unittest.TestCase):
    """manifest-check --dir-time-slack (F-WR-113): directories only, the same
    bound later and earlier on disk, never the creation time, and off by
    default."""

    def run_check(self, entries, listing, *opts, version=None, ops=None):
        import json
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            man = os.path.join(d, "m.json")
            lst = os.path.join(d, "l.json")
            with open(man, "w", encoding="utf-8") as f:
                json.dump({"entries": entries, "volume": {"refs_version": version}}, f)
            with open(lst, "w", encoding="utf-8") as f:
                json.dump(listing, f)
            if ops is not None:
                with open(os.path.join(d, "ops.json"), "w", encoding="utf-8-sig") as f:
                    json.dump(ops, f)
                opts += ("--windows-ops", f.name)
            tool = os.path.join(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "manifest-check.py")
            return subprocess.run([sys.executable, "-I", tool, *opts, man, lst],
                                  capture_output=True, text=True).returncode

    @staticmethod
    def pair(kind, delta, field="last_write"):
        t = {"creation": 10, "last_write": 10, "change": 10, "last_access": 10}
        fid = (b"\0" * 8 + (5).to_bytes(8, "little") +
               (0x600).to_bytes(8, "little") + b"\0" * 8).hex()
        w = {"path": "x", "type": kind, "file_id": fid, "size": 0,
             "attributes_raw": 0x10 if kind == "dir" else 0x20,
             "attributes": ["directory"] if kind == "dir" else ["archive"],
             "link_count": 1, "reparse_tag": 0, "times": dict(t)}
        h = {"path": "x", "type": kind, "file_number": 5, "dir_id": 0x600,
             "size": 0, "attributes": w["attributes_raw"],
             "attributes_text": "-" if kind == "dir" else "A",
             "link_count": 1, "reparse_tag": 0, "streams": [],
             "times": dict(t)}
        h["times"][field] += delta
        return [w], [h]

    def test_off_by_default(self):
        self.assertEqual(self.run_check(*self.pair("dir", 4_000_000)), 1)

    def test_directory_later_within_slack(self):
        self.assertEqual(self.run_check(*self.pair("dir", 4_000_000),
                                        "--dir-time-slack", "5"), 0)

    def test_directory_earlier_within_slack(self):
        # a folder rename seen 8 ms earlier on disk than Windows' scan
        for field in ("last_write", "change", "last_access"):
            with self.subTest(field=field):
                self.assertEqual(self.run_check(*self.pair("dir", -80_000, field),
                                                "--dir-time-slack", "5"), 0)
        self.assertEqual(self.run_check(*self.pair("dir", -50_000_000),
                                        "--dir-time-slack", "5"), 0)
        self.assertEqual(self.run_check(*self.pair("dir", -80_000)), 1)

    def test_beyond_slack_file_creation(self):
        for args in (("dir", 60_000_000), ("dir", -60_000_000),
                     ("dir", -50_000_001), ("file", 4_000_000),
                     ("file", -80_000), ("dir", -80_000, "creation")):
            with self.subTest(args=args):
                self.assertEqual(self.run_check(*self.pair(*args),
                                                "--dir-time-slack", "5"), 1)

    @staticmethod
    def rename(src, dst, answer="ok", op="rename"):
        return {"op": op, "args": {"path": src, "dst": dst}, "return": answer}

    def test_change_time_of_a_renamed_folder(self):
        """3.14: the rename's time is in the parent's row only (F-WR-113)"""
        old = self.pair("dir", -900_000_000, "change")
        for ops in ([self.rename("/a", "/x")], [self.rename("/b/a", "/x", op="move")],
                    [self.rename("/a", "/b/c"), self.rename("/b/c", "/x")]):
            self.assertEqual(self.run_check(*old, version="3.14", ops=ops), 0)
        # through a parent that got another name afterwards
        w, h = self.pair("dir", -900_000_000, "change")
        w[0]["path"] = h[0]["path"] = "q/x"
        top = self.pair("dir", 0)
        top[0][0]["path"] = top[1][0]["path"] = "q"
        ops = [self.rename("/a", "/p/x"), self.rename("/p", "/q")]
        self.assertEqual(self.run_check(w + top[0], h + top[1], version="3.14", ops=ops), 0)

    def test_change_time_nowhere_else(self):
        old = self.pair("dir", -900_000_000, "change")
        done = [self.rename("/a", "/x")]
        for pair, version, ops in (
                (old, "3.14", None), (old, "3.14", []), (old, "3.7", done), (old, "3.4", done),
                (old, "3.14", [self.rename("/x", "/a")]),
                (old, "3.14", [self.rename("/a", "/x", "error 5")]),
                (old, "3.14", [self.rename("/a", "/xx")]),
                (self.pair("dir", 900_000_000, "change"), "3.14", done),
                (self.pair("dir", -900_000_000, "last_write"), "3.14", done),
                (self.pair("file", -900_000_000, "change"), "3.14", done)):
            with self.subTest(version=version, ops=ops):
                self.assertEqual(self.run_check(*pair, version=version, ops=ops), 1)


if __name__ == "__main__":
    unittest.main()
