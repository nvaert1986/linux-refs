# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests of compare.py on synthetic dumps (no images, no tools needed).

Run: cd tests/upgrade && python3 -I -m unittest discover -s . -p test_compare.py
"""
import copy
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("compare", os.path.join(HERE, "compare.py"))
compare = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare)
_rspec = importlib.util.spec_from_file_location("refsraw", os.path.join(HERE, "refsraw.py"))
refsraw = importlib.util.module_from_spec(_rspec)
_rspec.loader.exec_module(refsraw)


def save(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


def ckpt(lcn):
    return {"lcn": lcn, "clock": 20 + lcn, "alloc_clock": 10 + lcn, "log_pos": 4294967308 + lcn,
            "version": "3.14", "format_version": "0.0", "flags": 0x2602, "self_offset": 0xE8,
            "ref_size": 0x30, "payload_offset": 0x388, "payload_length": 0x20,
            "payload": "00" * 32, "root_count": 13, "root_offsets": [0x118 + 0x30 * i for i in range(13)]}


def dump():
    return {
        "vbr": {"primary": {"checksum": 1, "minor": 14, "flags": 0x26, "rest": "aa"},
                "backup": {"checksum": 2, "minor": 7, "flags": 0x26, "rest": "bb"}},
        "superblock": {"primary": "cc"},
        "checkpoints": [ckpt(100), ckpt(200)],
        "info": {"version": "3.14", "objects": 14, "containers": 32},
        "roots": {"0x02": {"rows": 14, "pages": 1}, "0x21": {"rows": 12, "pages": 1},
                  "0x01": {"rows": 36, "pages": 1}},
        "log": {"forms": [[1, 0x40, 1]], "guid": "01" * 16, "generation": 3, "blocks": 2},
        "files": {"a/f1": {"type": "file", "size": 5, "sha256": "ab" * 32, "streams": []},
                  "a": {"type": "dir", "size": 0, "streams": []}},
    }


class CompareTest(unittest.TestCase):
    def test_equal(self):
        d = compare.compare_dumps(dump(), dump(), "U2")
        self.assertEqual(d, [])
        self.assertTrue(compare.verdict(d))

    def test_allowed_clock_and_place(self):
        w = dump()
        w["checkpoints"][0]["clock"] += 7
        w["checkpoints"][1]["lcn"] = 999
        w["checkpoints"][0]["log_pos"] += 1
        w["log"]["guid"] = "02" * 16
        d = compare.compare_dumps(dump(), w, "U2")
        self.assertEqual(len(d), 4)
        self.assertTrue(all(x["allowed"] and x["fact"] for x in d))
        self.assertTrue(compare.verdict(d))

    def test_planted_difference_outside_the_list_fails(self):
        w = dump()
        w["checkpoints"][0]["flags"] = 0x2602 | 0x80  # never set by an upgrade
        d = compare.compare_dumps(dump(), w, "U2")
        self.assertFalse(compare.verdict(d))
        self.assertEqual([x["key"] for x in d if not x["allowed"]], ["checkpoints[0].flags"])

    def test_file_differences_fail(self):
        for field, val in (("size", 6), ("sha256", "cd" * 32), ("streams", ["s:1:False"])):
            w = dump()
            w["files"]["a/f1"][field] = val
            self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U1")), field)
        w = dump()
        del w["files"]["a/f1"]
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U1")))

    def test_system_volume_information_only_on_windows(self):
        w = dump()
        w["files"]["System Volume Information"] = {"type": "dir", "size": 0, "streams": []}
        w["files"]["System Volume Information/x"] = {"type": "file", "size": 3, "streams": []}
        w["info"]["objects"] += 3
        w["roots"]["0x02"]["rows"] += 6
        d = compare.compare_dumps(dump(), w, "U1")
        self.assertTrue(compare.verdict(d), compare.render(d, "U1"))
        # a different folder is not covered
        w["files"]["System Volume Information2"] = {"type": "dir", "size": 0, "streams": []}
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U1")))

    def test_objects_fewer_on_windows_fail(self):
        w = dump()
        w["info"]["objects"] -= 1
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U2")))

    def test_u3_backup_mark_only_on_u3_and_only_these_values(self):
        w = dump()
        w["vbr"]["backup"]["flags"] = 0xA6
        w["vbr"]["backup"]["checksum"] = 77
        self.assertTrue(compare.verdict(compare.compare_dumps(dump(), w, "U3")))
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U2")))
        w["vbr"]["backup"]["flags"] = 0xB6
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U3")))
        # the reverse (ours marked, Windows not) is not allowed
        o = dump()
        o["vbr"]["backup"]["flags"] = 0xA6
        self.assertFalse(compare.verdict(compare.compare_dumps(o, dump(), "U3")))

    def test_rest_of_vbr_and_superblock_are_strict(self):
        w = dump()
        w["vbr"]["primary"]["rest"] = "ab"
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U1")))
        w = dump()
        w["superblock"]["primary"] = "cd"
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U1")))

    def test_log_form_differs_fails(self):
        w = dump()
        w["log"]["forms"] = [[1, 0x38, 0]]
        self.assertFalse(compare.verdict(compare.compare_dumps(dump(), w, "U2")))

    def test_table_entries_have_facts(self):
        ids = set()
        for e in compare.ALLOWED:
            self.assertTrue(e["id"] and e["fact"] and e["why"] and e["pattern"], e)
            self.assertNotIn(e["id"], ids)
            ids.add(e["id"])
        facts = " ".join(e["fact"] for e in compare.ALLOWED)
        for f in ("F-WR-085", "F-OBJ-012", "F-WR-125 Q-107 (4)", "F-CONT-015", "F-VBR-030", "F-OBJ-016"):
            self.assertIn(f, facts)

    def test_unknown_step(self):
        with self.assertRaises(ValueError):
            compare.compare_dumps(dump(), dump(), "U14")

    def test_g10_backup_mark_and_words314(self):
        # G-10: Windows leaves 0x86 in the backup VBR of U13's source; the
        # container root words Server 2025 fills at its mount are allowed
        # on U3 and U13 when ours are 0 (F-WR-126 U-11)
        w = dump()
        w["vbr"]["backup"]["flags"] = 0x86
        w["vbr"]["backup"]["checksum"] = 77
        o = dump()
        o["vbr"]["backup"]["flags"] = 0x06
        self.assertTrue(compare.verdict(compare.compare_dumps(o, w, "U13")))
        self.assertFalse(compare.verdict(compare.compare_dumps(o, w, "U3")))
        a, w = dump(), dump()
        a["struct"] = {"cont7": {"w58": 0}}
        w["struct"] = {"cont7": {"w58": 1}}
        self.assertTrue(compare.verdict(compare.compare_dumps(a, w, "U13")))
        self.assertTrue(compare.verdict(compare.compare_dumps(a, w, "U3")))
        # a value of ours that is not 0 is no Windows mount fill
        a["struct"] = {"cont7": {"w58": 2}}
        self.assertFalse(compare.verdict(compare.compare_dumps(a, w, "U13")))
        # on the 3.4 steps the words are the tool's own: a plain failure
        a["struct"] = {"cont7": {"w58": 0}}
        self.assertFalse(compare.verdict(compare.compare_dumps(a, w, "U2")))

    def test_no_open_gaps(self):
        # spec 048: U-8 to U-11 are facts; a summary difference on a 3.1 to
        # 3.3 step is a plain failure now
        self.assertEqual(compare.OPEN_GAPS, [])
        a, w = dump(), dump()
        a["struct"] = {"alloc21": {"word": 0, "zones": [], "rows": []}}
        w["struct"] = {"alloc21": {"word": 2, "zones": [], "rows": []}}
        d = compare.compare_dumps(a, w, "U7")
        self.assertFalse(compare.verdict(d))
        self.assertFalse(compare.only_gaps(d))

    def test_status_bits_allowed_state_not(self):
        a, w = dump(), dump()
        a["struct"] = {"cont7": {"status": {"9": 0}, "state": {"9": 0}}}
        w["struct"] = {"cont7": {"status": {"9": 0x2000}, "state": {"9": 0}}}
        self.assertTrue(compare.verdict(compare.compare_dumps(a, w, "U9")))
        w["struct"]["cont7"]["state"]["9"] = 0x40
        d = compare.compare_dumps(a, w, "U9")
        self.assertFalse(compare.verdict(d))
        self.assertFalse(compare.only_gaps(d))

    def test_cli_on_dump_files_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as t:
            a, b = os.path.join(t, "a.json"), os.path.join(t, "b.json")
            save(a, dump())
            w = dump()
            save(b, w)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(compare.main(["--step", "U2", "--dump-ours", a, "--dump-win", b]), 0)
            w2 = copy.deepcopy(w)
            w2["files"]["a/f1"]["size"] = 9
            save(b, w2)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(compare.main(["--step", "U2", "--dump-ours", a, "--dump-win", b,
                                               "--json"]), 1)
            self.assertFalse(json.loads(out.getvalue())["ok"])
            with redirect_stdout(io.StringIO()):
                self.assertEqual(compare.main(["--dump-ours", a, "--dump-win", b]), 2)


class RawTest(unittest.TestCase):
    def test_crc32c_check_value(self):
        self.assertEqual(refsraw.crc32c(b"123456789"), 0xE3069283)

    def test_reseal_and_verify(self):
        blk = bytearray(4096)
        blk[0:4] = b"CHKP"
        blk[0x54:0x58] = bytes([3, 0, 7, 0])
        blk[0x58:0x5C] = (0xD0).to_bytes(4, "little")
        blk[0x5C:0x60] = (0x68).to_bytes(4, "little")
        blk[0xD0 + 0x22] = 1
        blk[0xD0 + 0x24] = 4
        blk[0x78:0x7C] = (2).to_bytes(4, "little")
        sealed = refsraw.reseal(bytes(blk))
        self.assertTrue(refsraw.self_checksum_ok(sealed))
        bad = bytearray(sealed)
        bad[0x8C] = 0x20
        self.assertFalse(refsraw.self_checksum_ok(bytes(bad)))
        self.assertTrue(refsraw.self_checksum_ok(refsraw.reseal(bytes(bad))))


if __name__ == "__main__":
    unittest.main()
