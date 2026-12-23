# SPDX-License-Identifier: GPL-2.0-only
"""Offline tests of the Windows check runner (spec 029 part C).

Never touches VirtualBox. Run: cd tests/lab/w20 && python3 -I -m unittest discover -s . -p test_wincheck.py
"""
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
import importlib.util

_spec = importlib.util.spec_from_file_location("wrapdisk", os.path.join(HERE, "wrapdisk.py"))
wrapdisk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wrapdisk)

WINCHECK = os.path.join(HERE, "wincheck.sh")
PS1 = os.path.join(HERE, "..", "generator", "Test-RefsWrittenVolume.ps1")
REFSLAB_CS = os.path.join(HERE, "..", "generator", "RefsLab.cs")


def make_volume(path, mib=3):
    """Random data with a hole in the middle (so the sparse copy has work to do)."""
    size = mib * 1024 * 1024
    with open(path, "wb") as f:
        f.write(os.urandom(size // 3))
        f.seek(size // 3 * 2)
        f.write(os.urandom(size - size // 3 * 2))
    return size


class WrapDiskTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wincheck-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_round_trip(self):
        part = os.path.join(self.tmp, "part.raw")
        disk = os.path.join(self.tmp, "disk.raw")
        back = os.path.join(self.tmp, "back.raw")
        size = make_volume(part)
        total = wrapdisk.wrap(part, disk)
        self.assertEqual(total, os.path.getsize(disk))
        self.assertEqual(total % 512, 0)
        wrapdisk.unwrap(disk, back)
        with open(part, "rb") as a, open(back, "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertEqual(os.path.getsize(back), size)
        # the output is sparse: the hole is not allocated
        self.assertLess(os.stat(disk).st_blocks * 512, total)

    def test_gpt_layout_and_crcs(self):
        part = os.path.join(self.tmp, "part.raw")
        disk = os.path.join(self.tmp, "disk.raw")
        size = make_volume(part)
        total = wrapdisk.wrap(part, disk)
        with open(disk, "rb") as f:
            mbr = f.read(512)
            self.assertEqual(mbr[510:512], b"\x55\xaa")
            self.assertEqual(mbr[450], 0xEE)
            hdr, parts = wrapdisk.parse_gpt(f)
            self.assertEqual(len(parts), 1)
            p = parts[0]
            self.assertEqual(p["type"], wrapdisk.BASIC_DATA)
            self.assertEqual(p["first"] * 512, 1024 * 1024)
            self.assertEqual((p["last"] - p["first"] + 1) * 512, size)
            # the backup header: valid CRC, points back at LBA 1, same array CRC
            last_lba = total // 512 - 1
            self.assertEqual(hdr["alt_lba"], last_lba)
            f.seek(last_lba * 512)
            b = f.read(512)
            self.assertEqual(b[0:8], b"EFI PART")
            raw = bytearray(b[:92])
            crc = struct.unpack_from("<I", raw, 16)[0]
            raw[16:20] = bytes(4)
            self.assertEqual(zlib.crc32(bytes(raw)) & 0xFFFFFFFF, crc)
            my, alt = struct.unpack_from("<QQ", b, 24)
            self.assertEqual((my, alt), (last_lba, 1))
            arr_lba, n, esz, acrc = struct.unpack_from("<QIII", b, 72)
            f.seek(arr_lba * 512)
            self.assertEqual(zlib.crc32(f.read(n * esz)) & 0xFFFFFFFF, acrc)
            self.assertLess(arr_lba + n * esz // 512, last_lba + 1)

    def test_corrupt_crc_is_detected(self):
        part = os.path.join(self.tmp, "part.raw")
        disk = os.path.join(self.tmp, "disk.raw")
        make_volume(part, 2)
        wrapdisk.wrap(part, disk)
        with open(disk, "r+b") as f:
            f.seek(1024 + 40)  # inside the entry array region of the primary
            f.seek(2 * 512 + 3)
            f.write(b"\xff")
        with open(disk, "rb") as f, self.assertRaises(ValueError):
            wrapdisk.parse_gpt(f)

    def test_vhd_detection(self):
        raw = os.path.join(self.tmp, "x.vhd")
        with open(raw, "wb") as f:
            f.write(bytes(4096))
            foot = bytearray(512)
            foot[0:8] = b"conectix"
            struct.pack_into(">I", foot, 60, 2)
            f.write(foot)
        self.assertTrue(wrapdisk.is_fixed_vhd(raw))
        plain = os.path.join(self.tmp, "p.raw")
        make_volume(plain, 1)
        self.assertFalse(wrapdisk.is_fixed_vhd(plain))

    def test_cli(self):
        part = os.path.join(self.tmp, "part.raw")
        disk = os.path.join(self.tmp, "disk.raw")
        back = os.path.join(self.tmp, "back.raw")
        make_volume(part, 1)
        for args in (["wrap", part, disk], ["unwrap", disk, back]):
            r = subprocess.run(["python3", "-I", os.path.join(HERE, "wrapdisk.py")] + args,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(part, "rb").read(), open(back, "rb").read())


@unittest.skipUnless(os.path.isfile(os.path.join(HERE, "..", "common.sh")),
                     "wincheck.sh needs the Windows lab's common.sh, not in this tree")
class ScriptTest(unittest.TestCase):
    def test_help(self):
        r = subprocess.run(["bash", WINCHECK, "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("usage: wincheck.sh", r.stderr)

    def run_wincheck(self, *args):
        """Run wincheck.sh on a scratch file; the option checks come before
        anything touches the image, VirtualBox or the lock (no VM is used)."""
        with tempfile.NamedTemporaryFile() as t:
            t.write(os.urandom(4096))
            t.flush()
            return subprocess.run(["bash", WINCHECK, t.name] + list(args),
                                  capture_output=True, text=True, timeout=60)

    def test_unknown_vm_refused(self):
        r = self.run_wincheck("--vm", "srv1999")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown VM 'srv1999'", r.stderr)
        self.assertIn("srv2025", r.stderr)  # the known VMs are listed

    def test_vm_name_needs_an_argument(self):
        r = self.run_wincheck("--vm")
        self.assertNotEqual(r.returncode, 0)

    def test_known_vm_is_accepted_by_the_option_check(self):
        # passes the option checks and stops later (the random file is no ReFS volume)
        r = self.run_wincheck("--vm", "srv2022")
        self.assertNotIn("unknown VM", r.stderr)
        self.assertRegex(r.stderr, r"cannot read the ReFS version|refs-info not built|MKFSTEST")

    def test_mount_only_with_step_refused(self):
        with tempfile.NamedTemporaryFile() as st:
            r = self.run_wincheck("--mount-only", "--step", st.name)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--mount-only cannot be combined with --step", r.stderr)

    def test_mount_only_alone_passes_the_option_check(self):
        r = self.run_wincheck("--mount-only")
        self.assertNotIn("cannot be combined", r.stderr)
        self.assertRegex(r.stderr, r"cannot read the ReFS version|refs-info not built|MKFSTEST")

    def test_mkfs_test_image_refused(self):
        """The marker MKFSTEST is found even when it sits early in a large image
        (grep -q with pipefail used to miss it through SIGPIPE)."""
        with tempfile.NamedTemporaryFile() as t:
            t.write(os.urandom(4096))
            t.write(b"MKFSTEST")
            t.seek(130 * 1024 * 1024)
            t.write(b"x")
            t.flush()
            r = subprocess.run(["bash", WINCHECK, t.name], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("MKFSTEST", r.stderr)

    def marked_image(self):
        t = tempfile.NamedTemporaryFile()
        t.write(os.urandom(4096))
        t.write(b"MKFSTEST")
        t.flush()
        return t

    def test_accept_test_lets_a_marked_volume_through(self):
        """T027: --accept-test passes the marker check (the run stops later:
        the random file is no ReFS volume), and without it the volume is refused."""
        with self.marked_image() as t:
            r = subprocess.run(["bash", WINCHECK, t.name, "--accept-test"],
                               capture_output=True, text=True, timeout=60)
            plain = subprocess.run(["bash", WINCHECK, t.name],
                                   capture_output=True, text=True, timeout=60)
        self.assertNotIn("test-build mkfs image refused", r.stderr)
        self.assertIn("test-build volume accepted", r.stderr)
        self.assertRegex(r.stderr, r"cannot read the ReFS version|refs-info not built")
        self.assertIn("test-build mkfs image refused", plain.stderr)
        self.assertIn("--accept-test", plain.stderr)

    def test_accept_test_on_an_unmarked_volume_says_nothing(self):
        r = self.run_wincheck("--accept-test")
        self.assertNotIn("test-build volume accepted", r.stderr)
        self.assertNotIn("refused", r.stderr)

    def test_accept_test_in_usage(self):
        r = subprocess.run(["bash", WINCHECK, "--help"], capture_output=True, text=True)
        self.assertIn("--accept-test", r.stderr)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_accept_test_recorded_in_result_json(self):
        """The filter keeps result.json and adds test_build, accept_test and a
        note; the exit status filter still judges the run by its stages."""
        with open(WINCHECK) as f:
            src = f.read()
        m = re.search(r"^ACCEPT_TEST_FILTER='(.*)'$", src, re.M)
        p = re.search(r"^PASS_FILTER='(.*)'$", src, re.M)
        self.assertIsNotNone(m)
        good = {"complete": True, "errors": [], "stages": {"mount-ro": {"ok": True}}}
        r = subprocess.run(["jq", "-c", m.group(1)], input=json.dumps(good),
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertIs(out["test_build"], True)
        self.assertIs(out["accept_test"], True)
        self.assertIn("not a release gate result", out["evidence"])
        for k, v in good.items():
            self.assertEqual(out[k], v)
        ok = subprocess.run(["jq", "-e", p.group(1)], input=r.stdout,
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0)
        # the record goes in after the run and only for a marked volume
        self.assertRegex(src, r"if \(\(test_build\)\); then\n\tjq \"\$ACCEPT_TEST_FILTER\"")

    def test_mount_only_in_usage_and_guest_script(self):
        r = subprocess.run(["bash", WINCHECK, "--help"], capture_output=True, text=True)
        self.assertIn("--mount-only", r.stderr)
        self.assertIn("--vm NAME", r.stderr)
        with open(WINCHECK) as f:
            self.assertIn("-MountOnly", f.read())
        with open(PS1) as f:
            src = f.read()
        self.assertIn("[switch] $MountOnly", src)
        # the stages that open files are skipped in this mode
        self.assertIn("if (-not $MountOnly) { Invoke-Stage 'mount-ro'", src)
        self.assertIn("if (-not $MountOnly) { Invoke-Stage 'refsutil'", src)

    def test_bash_syntax(self):
        r = subprocess.run(["bash", "-n", WINCHECK], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck not installed")
    def test_shellcheck(self):
        r = subprocess.run(["shellcheck", "-x", WINCHECK], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # --- Storage Spaces members (spec 056 T014) --------------------------------
    # Only refusals that come before /mnt/vm, the VM lock or VirtualBox are
    # tested: an accepted option set would start the lab VM.

    def run_members(self, *args, marker=False, count=2):
        files = []
        try:
            for _ in range(count):
                t = tempfile.NamedTemporaryFile()
                t.write(os.urandom(4096))
                if marker:
                    t.write(b"xxMKFSTESTxx")
                t.flush()
                files.append(t)
            return subprocess.run(["bash", WINCHECK, "--members"] + [f.name for f in files] + list(args),
                                  capture_output=True, text=True, timeout=60)
        finally:
            for f in files:
                f.close()

    def test_members_need_a_vm_choice(self):
        r = self.run_members()
        self.assertEqual(r.returncode, 2)
        self.assertIn("--members needs --pool-version N or --vm NAME", r.stderr)

    def test_members_need_a_member(self):
        r = subprocess.run(["bash", WINCHECK, "--members", "--pool-version", "29"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertIn("at least one member", r.stderr)

    def test_windows_10_pool_has_no_runner(self):
        r = self.run_members("--pool-version", "25")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no ReFS runner (spec 056 OQ-07)", r.stderr)

    def test_unknown_pool_version_refused(self):
        r = self.run_members("--pool-version", "18")
        self.assertEqual(r.returncode, 2)
        self.assertIn("pool version '18' has no Windows runner", r.stderr)

    def test_pool_options_need_members(self):
        r = self.run_wincheck("--pool-version", "29")
        self.assertEqual(r.returncode, 2)
        self.assertIn("need --members", r.stderr)
        r = self.run_wincheck("--space", "s1")
        self.assertEqual(r.returncode, 2)

    def test_members_refuse_accept_test(self):
        r = self.run_members("--pool-version", "29", "--accept-test")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--accept-test is for single images only", r.stderr)

    def test_marked_member_refused(self):
        r = self.run_members("--pool-version", "29", marker=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("MKFSTEST", r.stderr)

    def test_members_unknown_vm_refused(self):
        r = self.run_members("--vm", "srv1999")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown VM 'srv1999'", r.stderr)

    def test_members_in_usage_and_guest_script(self):
        r = subprocess.run(["bash", WINCHECK, "--help"], capture_output=True, text=True)
        for needle in ("--members", "--pool-version", "--space"):
            self.assertIn(needle, r.stderr)
        with open(PS1) as f:
            src = f.read()
        for needle in ("[switch] $Pool", "SpaceName", "'pool'", "'pool-after'",
                       "StorageSpaces-Driver/Operational", "-ne 207", "Id = 132, 133"):
            self.assertIn(needle, src)
        with open(WINCHECK) as f:
            src = f.read()
        self.assertIn("args+=(-Pool)", src)
        self.assertIn('after$i.raw', src)

    def test_unreadable_image_refused(self):
        with tempfile.NamedTemporaryFile() as t:
            t.write(os.urandom(4096))
            t.flush()
            r = subprocess.run(["bash", WINCHECK, t.name], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertRegex(r.stderr, r"cannot read the ReFS version|refs-info not built")

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed")
    def test_powershell_parses(self):
        cmd = ("$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("
               "'%s',[ref]$t,[ref]$e); if($e.Count){$e|%%{$_.Message};exit 1}" % os.path.abspath(PS1))
        r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_exit_status_filter(self):
        """complete=true alone is not a pass: errors or a failed stage fail it."""
        with open(WINCHECK) as f:
            m = re.search(r"^PASS_FILTER='(.*)'$", f.read(), re.M)
        self.assertIsNotNone(m)

        def passes(result):
            r = subprocess.run(["jq", "-e", m.group(1)], input=json.dumps(result),
                               capture_output=True, text=True)
            return r.returncode == 0

        good = {"complete": True, "errors": [], "stages": {"mount-ro": {"ok": True}}}
        self.assertTrue(passes(good))
        self.assertFalse(passes(dict(good, complete=False)))
        self.assertFalse(passes(dict(good, errors=[{"step": "mount-ro", "message": "x"}])))
        self.assertFalse(passes(dict(good, stages={"mount-ro": {"ok": False}})))
        self.assertFalse(passes({"errors": [], "stages": {}}))

    def test_guest_script_reports_failures(self):
        """The guest script counts errors and failed stages and logs to stdout."""
        with open(PS1) as f:
            src = f.read()
        for needle in ("failed_stages", "passed", "guest-script.log", "Assert-VolumeAnswers",
                       "error_events"):
            self.assertIn(needle, src)
        with open(WINCHECK) as f:
            self.assertIn("guest-script.log", f.read())


@unittest.skipUnless(os.path.isfile(os.path.join(HERE, "..", "generator", "RefsLab.cs")),
                     "the scanner needs the Windows lab's RefsLab.cs, not in this tree")
@unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed")
class ScannerHelpersTest(unittest.TestCase):
    """Pure helpers of RefsLab.cs (compiled by Add-Type under pwsh on Linux)."""

    def ps(self, expr):
        cmd = "Add-Type -Path '%s'; %s" % (os.path.abspath(REFSLAB_CS), expr)
        r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout.strip().splitlines()

    def test_list_pattern_of_a_drive_root(self):
        out = self.ps("foreach ($d in 'D:', 'D:\\', 'D:\\sub', 'D:\\sub\\') "
                      "{ [LinuxRefsLab.Scanner]::ListPattern($d) }")
        self.assertEqual(out, ["\\\\?\\D:\\*", "\\\\?\\D:\\*",
                               "\\\\?\\D:\\sub\\*", "\\\\?\\D:\\sub\\*"])

    def test_empty_directory_is_not_an_error(self):
        out = self.ps("[LinuxRefsLab.Scanner]::IsEmptyDirectory(2, $true); "
                      "[LinuxRefsLab.Scanner]::IsEmptyDirectory(18, $true); "
                      "[LinuxRefsLab.Scanner]::IsEmptyDirectory(2, $false); "
                      "[LinuxRefsLab.Scanner]::IsEmptyDirectory(3, $true); "
                      "[LinuxRefsLab.Scanner]::IsEmptyDirectory(5, $true)")
        self.assertEqual(out, ["True", "True", "False", "False", "False"])

    def test_error_text_keeps_the_native_code(self):
        out = self.ps("[LinuxRefsLab.Fs]::NativeError(5)")
        self.assertTrue(out[0].startswith("5, "), out)


if __name__ == "__main__":
    unittest.main()
