# SPDX-License-Identifier: GPL-2.0-only
"""Offline tests of the Windows check runner (spec 029 part C).

Never touches VirtualBox. Run: cd tests/lab/w20 && python3 -I -m unittest discover -s . -p test_wincheck.py
"""
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
import unittest.mock
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
import importlib.util

_spec = importlib.util.spec_from_file_location("wrapdisk", os.path.join(HERE, "wrapdisk.py"))
wrapdisk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wrapdisk)
_spec = importlib.util.spec_from_file_location("usn_check", os.path.join(HERE, "..", "usn-check.py"))
usn_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(usn_check)

WINCHECK = os.path.join(HERE, "wincheck.sh")
PS1 = os.path.join(HERE, "..", "generator", "Test-RefsWrittenVolume.ps1")
USN_PS1 = os.path.join(HERE, "..", "generator", "guest-usn.ps1")
REFSLAB_CS = os.path.join(HERE, "..", "generator", "RefsLab.cs")
DISK4K_CS = os.path.join(HERE, "..", "generator", "Disk4k.cs")
# what the guest runs, on Server 2012 (PowerShell 3.0) and 2012 R2 (4.0) too
GUEST = (PS1, USN_PS1, os.path.join(HERE, "..", "generator", "Invoke-RefsStep.ps1"),
         os.path.join(HERE, "..", "generator", "RefsLab.psm1"))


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

    def test_sectors_of_4096_bytes(self):
        """The GPT and the partition of a volume with such sectors, and the
        carrier that brings the disk into a VM with 512-byte ones."""
        part, disk, carried, disk2, back = (os.path.join(self.tmp, n + ".raw")
                                            for n in ("part", "disk", "carried", "disk2", "back"))
        make_1x(part, version=(1, 2), sector=4096)
        self.assertEqual(wrapdisk.volume_sector(part), 4096)
        total = wrapdisk.wrap(part, disk)
        self.assertEqual(total % 4096, 0)
        with open(disk, "rb") as f:
            hdr, parts = wrapdisk.parse_gpt(f)
            self.assertEqual((hdr["sector"], hdr["my_lba"], hdr["alt_lba"], hdr["first_usable"]),
                             (4096, 1, total // 4096 - 1, 6))
            self.assertEqual(parts[0]["first"] * 4096, 1024 * 1024)
            f.seek(hdr["alt_lba"] * 4096)
            self.assertEqual(f.read(8), b"EFI PART")
            f.seek(512)
            self.assertNotEqual(f.read(8), b"EFI PART")
        size = wrapdisk.carrier(disk, carried)
        self.assertEqual(size, total + (1 << 20))
        with open(carried, "rb") as f:
            self.assertEqual(f.read(16), b"LINUX-REFS-4KN1\0")
            f.seek(1 << 20)
            self.assertEqual(f.read(4096)[510:512], b"\x55\xaa")
        wrapdisk.uncarrier(carried, disk2)
        wrapdisk.unwrap(disk2, back)
        with open(part, "rb") as a, open(back, "rb") as b:
            self.assertEqual(a.read(), b.read())
        with self.assertRaises(ValueError):
            wrapdisk.uncarrier(disk, back)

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


def make_1x(path, version=(1, 1), ckpt_version=None, clock=7, backup=None, sector=512, tail=0):
    """The few fields of an invented 1.x volume that native1x.py reads; with
    @tail bytes of the partition behind it, where the backup then lies."""
    block, blocks = 16384, 64
    v = bytearray(blocks * block + tail)
    v[3:7] = b"ReFS"
    struct.pack_into("<QII", v, 0x18, blocks * block // sector, sector, 65536 // sector)
    v[0x28:0x2A] = bytes(version)
    v[len(v) - sector:len(v) - sector + 512] = backup or v[:512]
    struct.pack_into("<II", v, 30 * block + 0x50, 0xC0, 2)
    for i, b in enumerate((32, 33)):
        struct.pack_into("<Q", v, 30 * block + 0xC0 + 8 * i, b)
        struct.pack_into("<Q", v, b * block, b)
        struct.pack_into("<IHHIIQII", v, b * block + 0x30, 0x10000,
                         *(ckpt_version or version), 0x80, 24, clock + i, 0x128, 0x20)
    with open(path, "wb") as f:
        f.write(v)


class Native1xTest(unittest.TestCase):
    """Is a 1.x volume still native after Windows wrote to it (057 RT-3)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="native1x-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.seed = os.path.join(self.tmp, "seed.raw")
        self.after = os.path.join(self.tmp, "after.raw")
        make_1x(self.seed)

    def run_it(self, after=None):
        return subprocess.run(["python3", "-I", os.path.join(HERE, "native1x.py"), self.seed,
                               after or self.after], capture_output=True, text=True)

    def test_new_clocks_are_native(self):
        make_1x(self.after, clock=90)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("0 findings, clocks [90, 91] (were [7, 8])", r.stdout)

    def test_a_whole_disk_is_read_through_its_gpt(self):
        disk = os.path.join(self.tmp, "disk.raw")
        wrapdisk.wrap(self.seed, disk)
        self.assertEqual(self.run_it(disk).returncode, 0)

    def test_changes_are_found(self):
        for kw, text in (({"version": (1, 2)}, "the boot sector changed (version 1.2, was 1.1)"),
                         ({"ckpt_version": (1, 2)}, "checkpoint 1: version 1.2 on a volume of 1.1"),
                         ({"backup": bytes(512)}, "the backup boot sector changed")):
            make_1x(self.after, **kw)
            r = self.run_it()
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(text, r.stdout)

    def test_the_backup_at_the_end_of_the_partition(self):
        """Server 2012 (F-V1X-040), and sectors of 4096 bytes"""
        for kw in ({"tail": 65536}, {"tail": 65536, "sector": 4096}, {"sector": 4096}):
            make_1x(self.seed, **kw)
            make_1x(self.after, clock=90, **kw)
            self.assertEqual(self.run_it().returncode, 0)
            disk = os.path.join(self.tmp, "disk.raw")
            wrapdisk.wrap(self.after, disk)
            self.assertEqual(self.run_it(disk).returncode, 0)
            make_1x(self.after, backup=bytes(512), **kw)
            r = self.run_it()
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("the backup boot sector changed", r.stdout)

    def test_other_volumes_are_refused(self):
        make_1x(self.after, version=(3, 4))
        self.assertEqual(self.run_it().returncode, 2)
        with open(self.after, "wb") as f:
            f.write(bytes(65536))
        self.assertEqual(self.run_it().returncode, 2)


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
        self.assertIn("if (-not $MountOnly -and -not $V1x) { Invoke-Stage 'refsutil'", src)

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

    # --- ReFS 1.x (spec 057 T013) ------------------------------------------------

    def show_vm(self, version, *args):
        """--show-vm stops before the marker's successors: no VM, no lock."""
        with tempfile.TemporaryDirectory() as d:
            info = os.path.join(d, "refs-info")
            with open(info, "w") as f:
                f.write("#!/bin/sh\necho '{\"version\": \"%s\"}'\n" % version)
            os.chmod(info, 0o755)
            img = os.path.join(d, "x.raw")
            with open(img, "wb") as f:
                f.write(bytes(4096))
            return subprocess.run(["bash", WINCHECK, img, "--show-vm"] + list(args),
                                  capture_output=True, text=True, timeout=60,
                                  env=dict(os.environ, REFS_INFO=info))

    @unittest.skipUnless(shutil.which("jq") and shutil.which("VBoxManage"),
                         "jq or VBoxManage not installed")
    def test_version_to_vm(self):
        for version, vm in (("1.1", "srv2012"), ("1.2", "srv2012r2"), ("3.4", "srv2019"),
                            ("3.14", "srv2025")):
            r = self.show_vm(version)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, vm), r.stderr)
        # the second oracle of 1.2 (057 RT-4); 1.1 never meets a newer Windows
        r = self.show_vm("1.2", "--vm", "srv2025")
        self.assertEqual(r.stdout.strip(), "srv2025")
        self.assertEqual(self.show_vm("1.1", "--vm", "srv2012").stdout.strip(), "srv2012")
        for version, vm in (("1.1", "srv2012r2"), ("1.1", "srv2025"), ("1.2", "srv2012"),
                            ("1.2", "srv2019"), ("1.2", "srv2022")):
            r = self.show_vm(version, "--vm", vm)
            self.assertNotEqual(r.returncode, 0, (version, vm))
            self.assertIn("refused", r.stderr)
        self.assertNotEqual(self.show_vm("2.0").returncode, 0)

    def test_guest_script_has_the_1x_checks(self):
        with open(PS1) as f:
            src = f.read()
        self.assertIn("[switch] $V1x", src)
        self.assertIn("if (-not $MountOnly -and -not $V1x) { Invoke-Stage 'refsutil'", src)
        for needle in ("'scan'", "'health'", "'write'", "'remount'", "'scan-after'",
                       "dirty query", "is NOT Dirty", "manifest-rw.json",
                       "133, 135, 138, 140, 515, 521"):
            self.assertIn(needle, src)
        with open(WINCHECK) as f:
            self.assertIn("args+=(-V1x)", f.read())

    # --- an upgraded volume nobody has read since (--unread) ------------------------

    def test_unread_with_mount_only_refused(self):
        r = self.run_wincheck("--mount-only", "--unread")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--mount-only cannot be combined with --unread", r.stderr)

    def test_unread_stages_of_the_guest_script(self):
        """The read-only scan that may fail comes first, then every file is read
        on the volume mounted for writing, then the read-only scan again."""
        with open(WINCHECK) as f:
            self.assertIn("args+=(-Unread)", f.read())
        with open(PS1) as f:
            src = f.read()
        self.assertIn("[switch] $Unread", src)
        order = ["Invoke-Stage 'unread-ro'", "Invoke-Stage 'mount-rw'", "Invoke-Stage 'unread-rw'",
                 "Invoke-Stage 'mount-ro'", "Invoke-Stage 'mount-rw-again'", "Invoke-Stage 'event4'",
                 "Invoke-Stage 'step'"]
        at = [src.rindex(x) for x in order]
        self.assertEqual(at, sorted(at))

    # --- a second mount in the same session (--again, w21/pingpong.sh) --------------

    def test_again_combinations_refused(self):
        for other in ("--mount-only", "--members"):
            r = self.run_wincheck("--again", other)
            self.assertEqual(r.returncode, 2)
            self.assertIn("--again cannot be combined", r.stderr)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_again_refused_on_1x(self):
        r, _, calls = self.run_fake(["--again"], self.GOOD)
        self.assertEqual(r.returncode, 1)
        self.assertIn("--again is not for ReFS 1.2", r.stderr)
        self.assertNotIn("startvm", calls)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_again_brings_the_second_scan_back(self):
        good = dict(self.GOOD, **{"manifest-again.json": '{"entries": []}'})
        with tempfile.NamedTemporaryFile(suffix=".step") as st:
            args = ["--again", "--step", st.name]
            r, out, calls = self.run_fake(args, good, reported="3.14")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(" -Again -Step ", calls)
            self.assertTrue(os.path.exists(os.path.join(out, "manifest-again.json")))
            r, _, _ = self.run_fake(args, self.GOOD, reported="3.14")
        self.assertEqual(r.returncode, 1)
        self.assertIn("manifest-again.json did not come back", r.stderr)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_a_vm_cut_off_by_a_power_off_starts_from_its_snapshot(self):
        r, _, calls = self.run_fake([], self.GOOD, state="aborted")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(calls.index("restore clean"), calls.index("startvm"))
        r, _, calls = self.run_fake([], self.GOOD, state="running")
        self.assertEqual(r.returncode, 1)
        self.assertIn("must be powered off", r.stderr)
        self.assertNotIn("startvm", calls)

    def test_again_stages_of_the_guest_script(self):
        """The events of the step are looked at after the second mount: the
        stage systemlog runs before the step."""
        with open(PS1) as f:
            src = f.read()
        order = ["Invoke-Stage 'systemlog' ", "Invoke-Stage 'step'", "Invoke-Stage 'mount-again'",
                 "Invoke-Stage 'scan-again'", "Invoke-Stage 'systemlog-again'",
                 "Invoke-Stage 'dismount'"]
        at = [src.index(x) for x in order]
        self.assertEqual(at, sorted(at))
        self.assertIn("[switch] $Again", src)

    # --- the change journal (--usn, spec 057 T081) ---------------------------------

    def test_usn_with_mount_only_refused(self):
        r = self.run_wincheck("--mount-only", "--usn")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--mount-only cannot be combined with --usn", r.stderr)

    def test_usn_stages_of_the_guest_script(self):
        """The first list comes before the first scan of the mounted volume,
        the last one after the step and before the dismount."""
        with open(PS1) as f:
            src = f.read()
        order = ["Invoke-Stage 'mount-rw'", "Invoke-Stage 'usn-before'", "Invoke-Stage 'scan'",
                 "Invoke-Stage 'step'", "Invoke-Stage 'usn-after'", "Invoke-Stage 'dismount'"]
        at = [src.index(x) for x in order]
        self.assertEqual(at, sorted(at))
        self.assertIn("[switch] $Usn", src)

    def fake_lab(self, tmp, guest):
        """wincheck.sh with a VBoxManage that is a shell script: no VM and not
        the lab's lock. The guest's result files are those of @guest."""
        lab = os.path.join(tmp, "lab")
        for d in ("w20", "vm", "generator", "bin", "guest"):
            os.makedirs(os.path.join(lab, d))
        top = os.path.join(HERE, "..")
        for f in ("common.sh", "lab.conf", "vm/vbox.sh", "w20/native1x.py", "w20/wrapdisk.py"):
            shutil.copy(os.path.join(top, f), os.path.join(lab, f))
        for f in os.listdir(os.path.join(top, "generator")):
            if f.endswith((".cs", ".psm1", ".ps1")):
                shutil.copy(os.path.join(top, "generator", f), os.path.join(lab, "generator"))
        with open(WINCHECK) as f:
            src, n = re.subn(r"^LOCK_FILE=.*$", "LOCK_FILE=%s/lock" % lab, f.read(), flags=re.M)
        self.assertEqual(n, 1)
        self.assertNotIn("linux-refs-vm.lock", src)
        with open(os.path.join(lab, "w20", "wincheck.sh"), "w") as f:
            f.write(src)
        for name, text in guest.items():
            with open(os.path.join(lab, "guest", name), "w") as f:
                f.write(text)
        tools = {
            "findmnt": "echo f2fs",
            "refs-info": "echo '{\"version\": \"1.2\"}'",
            "VBoxManage": """L=%s; echo "$*" >>"$L/calls"
case "$1" in
showvminfo) echo "VMState=\\"$(cat "$L/state" 2>/dev/null || echo poweroff)\\"" ;;
startvm) echo running >"$L/state" ;;
controlvm) echo poweroff >"$L/state" ;;
guestcontrol)
	case "$*" in
	*reg.exe*) echo "SystemSetupInProgress REG_DWORD 0x0" ;;
	*shutdown.exe*) echo poweroff >"$L/state" ;;
	*" copyfrom "*)
		for a; do [ "$p" = --target-directory ] && d=$a; p=$a; done
		cp -- "$L/guest/${a##*\\\\}" "$d" ;;
	esac ;;
esac""" % lab,
        }
        for name, text in tools.items():
            t = os.path.join(lab, "bin", name)
            with open(t, "w") as f:
                f.write("#!/bin/bash\n" + text + "\n")
            os.chmod(t, 0o755)
        return lab

    def run_fake(self, args, guest, without=None, state=None, reported=None, held=None, **volume):
        tmp = tempfile.mkdtemp(prefix="wincheck-fake-")
        self.addCleanup(shutil.rmtree, tmp, True)
        lab = self.fake_lab(tmp, guest)
        if without:
            os.unlink(os.path.join(lab, "generator", without))
        if state:
            with open(os.path.join(lab, "state"), "w") as f:
                f.write(state)
        if reported:
            with open(os.path.join(lab, "bin", "refs-info"), "w") as f:
                f.write("#!/bin/bash\necho '{\"version\": \"%s\"}'\n" % reported)
        img, out = os.path.join(tmp, "vol.raw"), os.path.join(tmp, "out")
        make_1x(img, version=(1, 2), **volume)
        cmd = ["bash", os.path.join(lab, "w20", "wincheck.sh"), img, "--out", out] + args
        env = dict(os.environ, PATH=os.path.join(lab, "bin") + ":" + os.environ["PATH"],
                   REFS_INFO=os.path.join(lab, "bin", "refs-info"))
        if held is not None:    # WINCHECK_LOCK_HELD=1, and whether that is true
            env["WINCHECK_LOCK_HELD"] = "1"
            if held:
                cmd = ["flock", "-o", os.path.join(lab, "lock")] + cmd
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
        calls = os.path.join(lab, "calls")
        if not os.path.exists(calls):
            return r, out, ""
        with open(calls) as f:
            return r, out, f.read()

    GOOD = {"result.json": '{"complete": true, "errors": [], "stages": {"scan": {"ok": true}}}',
            "before.usn-query.txt": "q1", "before.usn.csv": "c1",
            "after.usn-query.txt": "q2", "after.usn.csv": "c2"}

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_usn_lists_come_back(self):
        with tempfile.NamedTemporaryFile(suffix=".step") as st:
            r, out, calls = self.run_fake(["--usn", "--step", st.name], self.GOOD)
        self.assertEqual(r.returncode, 0, r.stderr)
        for name, text in self.GOOD.items():
            with open(os.path.join(out, name)) as f:
                self.assertEqual(f.read(), text)
        run = [c for c in calls.splitlines() if "Test-RefsWrittenVolume.ps1 -OutDir" in c]
        self.assertEqual(len(run), 1)
        self.assertIn(" -V1x -Usn -Step ", run[0])
        self.assertIn("guest-usn.ps1", calls)       # copied to the guest

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_an_incomplete_copy_of_the_scripts_starts_no_vm(self):
        """Every script and C# file the guest loads has to be there: one that
        lacked Disk4k.cs failed in Add-Type, once per row (2026-12-26)"""
        for name in ("Disk4k.cs", "RefsLab.cs", "RefsLab.psm1", "guest-usn.ps1",
                     "Invoke-RefsStep.ps1"):
            with self.subTest(name=name):
                r, _, calls = self.run_fake([], self.GOOD, without=name)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(name + " is missing", r.stderr)
                self.assertNotIn("startvm", calls)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_the_caller_may_hold_the_vm_lock(self):
        r, _, calls = self.run_fake([], self.GOOD, held=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("startvm", calls)
        r, _, calls = self.run_fake([], self.GOOD, held=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nobody holds", r.stderr)
        self.assertNotIn("startvm", calls)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_without_usn_no_list_is_asked_for(self):
        r, out, calls = self.run_fake([], self.GOOD)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("-Usn", calls)
        self.assertFalse(os.path.exists(os.path.join(out, "before.usn.csv")))

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_4096_byte_sectors_go_in_a_carrier(self):
        """spec 057 T091: the attached disk is a carrier, and what comes back
        is the volume again"""
        r, out, calls = self.run_fake(["--keep"], self.GOOD, sector=4096, tail=1 << 21)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(" -V1x -Disk4k", calls)
        self.assertIn("Disk4k.cs", calls)           # copied to the guest
        with open(os.path.join(out, "disk.vhd"), "rb") as f:
            self.assertEqual(f.read(16), wrapdisk.CARRIER_MAGIC)
        self.assertTrue(wrapdisk.is_fixed_vhd(os.path.join(out, "disk.vhd")))
        with open(os.path.join(out, "after.raw"), "rb") as f, \
                open(os.path.join(os.path.dirname(out), "vol.raw"), "rb") as g:
            self.assertEqual(f.read(), g.read())
        self.assertFalse(os.path.exists(os.path.join(out, "disk.raw")))
        r, out, calls = self.run_fake([], self.GOOD)
        self.assertNotIn("-Disk4k", calls)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_a_disk_too_large_for_a_vhd_is_a_flat_vmdk(self):
        """spec 059: 5 TiB; the raw disk itself is attached and read back"""
        for keep in (["--keep"], []):
            with unittest.mock.patch.dict(os.environ, WINCHECK_VHD_MAX="4096"):
                r, out, calls = self.run_fake(keep, self.GOOD)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("--medium " + os.path.join(out, "disk.vmdk"), calls)
            self.assertNotIn("disk.vhd", calls)
            with open(os.path.join(out, "after.raw"), "rb") as f, \
                    open(os.path.join(os.path.dirname(out), "vol.raw"), "rb") as g:
                self.assertEqual(f.read(), g.read())
            for n in ("disk.raw", "disk.vmdk"):
                self.assertEqual(os.path.exists(os.path.join(out, n)), bool(keep))
            if keep:
                sectors = os.path.getsize(os.path.join(out, "disk.raw")) // 512
                with open(os.path.join(out, "disk.vmdk")) as f:
                    self.assertIn('RW %d FLAT "disk.raw" 0' % sectors, f.read())

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_a_relative_step_path_is_made_absolute(self):
        with tempfile.NamedTemporaryFile(suffix=".step") as st:
            r, _, calls = self.run_fake(["--step", os.path.relpath(st.name)], self.GOOD)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(" " + os.path.realpath(st.name), calls)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_a_missing_list_fails_the_run(self):
        r, _, _ = self.run_fake(["--usn"], {k: v for k, v in self.GOOD.items()
                                            if k != "after.usn.csv"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("after.usn.csv did not come back", r.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed")
    def test_guest_usn_script(self):
        """guest-usn.ps1 itself, with a cmd and an fsutil that are shell scripts"""
        for bad, code in (("none", 0), ("queryjournal", 1), ("readjournal", 1)):
            with tempfile.TemporaryDirectory() as d:
                for name, text in (("cmd", 'exec sh -c "$2"'),
                                   ("fsutil", 'echo "$*"; [ "$2" != %s ]' % bad)):
                    with open(os.path.join(d, name), "w") as f:
                        f.write("#!/bin/sh\n" + text + "\n")
                    os.chmod(os.path.join(d, name), 0o755)
                r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", USN_PS1,
                                    "-Drive", "D", "-Out", d, "-Stage", "before"],
                                   capture_output=True, text=True,
                                   env=dict(os.environ, PATH=d + ":" + os.environ["PATH"]))
                self.assertEqual(r.returncode, code, r.stdout + r.stderr)
                # here is no volume to ask: the list stays, and the reason is told
                self.assertEqual("; FSCTL_READ_USN_JOURNAL: " in r.stdout, bad == "readjournal")
                with open(os.path.join(d, "before.usn.csv")) as f:
                    self.assertEqual(f.read(), "usn readjournal D: csv\n")
                with open(os.path.join(d, "before.usn-query.txt")) as f:
                    self.assertEqual(f.read().splitlines(), [
                        "usn queryjournal D:", "exit code %d" % (bad == "queryjournal")])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed")
    def test_guest_script_is_powershell_3(self):
        """Server 2012 has PowerShell 3.0: no newer syntax, no newer cmdlet.
        The parser says which commands and parameters the script names."""
        for script in GUEST:
            with self.subTest(script=os.path.basename(script)):
                self.check_powershell_3(script)

    def check_powershell_3(self, script):
        cmd = ("$t=$null;$e=$null;$a=[System.Management.Automation.Language.Parser]::ParseFile("
               "'%s',[ref]$t,[ref]$e);"
               "$a.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]},$true)"
               "|%%{$_.GetCommandName()};'--';$t|%%{$_.Kind}" % os.path.abspath(script))
        r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        names, kinds = r.stdout.split("--\n")
        newer = {"Expand-Archive", "Compress-Archive", "Get-FileHash", "New-TemporaryFile",
                 "ConvertFrom-String", "Format-Hex", "Get-Clipboard", "Set-Clipboard",
                 "Write-Information", "New-Guid", "Clear-RecycleBin", "Get-ComputerInfo"}
        self.assertEqual(set(names.split()) & newer, set())
        self.assertEqual(set(kinds.split()) & {"Class", "Enum", "Using", "QuestionMark",
                                               "QuestionDot", "QuestionQuestion", "AndAnd",
                                               "OrOr"}, set())

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed")
    def test_syntax_of_powershell_3_and_4(self):
        """PSScriptAnalyzer knows the syntax of old versions; a line that needs
        7.0 shows that it looks"""
        files = ",".join("'%s'" % os.path.abspath(f) for f in GUEST)
        cmd = ("if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) { 'none'; exit }; "
               "$s = @{IncludeRules = @('PSUseCompatibleSyntax'); Rules = @{PSUseCompatibleSyntax = "
               "@{Enable = $true; TargetVersions = @('3.0', '4.0')}}}; "
               "%s | %% { Invoke-ScriptAnalyzer -Path $_ -Settings $s } | "
               "%% { \"$($_.ScriptName):$($_.Line) $($_.Message)\" }; '--'; "
               "@(Invoke-ScriptAnalyzer -ScriptDefinition '$true ? 1 : 2' -Settings $s).Count" % files)
        r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        if r.stdout.strip() == "none":
            self.skipTest("PSScriptAnalyzer not installed")
        found, control = r.stdout.split("--\n")
        self.assertEqual(found, "")
        self.assertGreater(int(control), 0)

    @unittest.skipUnless(shutil.which("mcs"), "mcs not installed")
    def test_the_guest_classes_are_csharp_5(self):
        """Add-Type of Server 2012 has the compiler of .NET 4.x: C# 5"""
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(["mcs", "-langversion:5", "-target:library",
                                "-out:" + os.path.join(d, "x.dll"), REFSLAB_CS, DISK4K_CS],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed")
    def test_powershell_parses(self):
        for script in GUEST:
            cmd = ("$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("
                   "'%s',[ref]$t,[ref]$e); if($e.Count){$e|%%{$_.Message};exit 1}"
                   % os.path.abspath(script))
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

    def test_guest_script_opens_the_carrier_first(self):
        """-Disk4k: before every mount, and back only after the dismount"""
        with open(PS1) as f:
            src = f.read()
        order = ["Invoke-Stage 'disk-4kn'", "Invoke-Stage 'mount-ro'", "Invoke-Stage 'mount-rw'",
                 "Invoke-Stage 'dismount'", "Invoke-Stage 'disk-4kn-back'"]
        at = [src.index(x) for x in order]
        self.assertEqual(at, sorted(at))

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

    def ps(self, expr, *more):
        cmd = "Add-Type -Path %s; %s" % (
            ", ".join("'%s'" % os.path.abspath(p) for p in (REFSLAB_CS,) + more), expr)
        r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout.strip().splitlines()

    def test_disk4k_moves_only_what_changed(self):
        """Disk4k.cs on plain files: the carrier onto a new disk and back"""
        with tempfile.TemporaryDirectory() as d:
            part, disk, carried, guest, back = (os.path.join(d, n) for n in
                                                ("part", "disk", "carried", "guest", "back"))
            make_1x(part, version=(1, 2), sector=4096, tail=(5 << 20) + 4096)
            size = wrapdisk.wrap(part, disk)
            wrapdisk.carrier(disk, carried)
            with open(guest, "wb") as f:
                f.truncate(size)
            code = """
$c = [IO.File]::Open('%s', 'Open', 'ReadWrite'); $g = [IO.File]::Open('%s', 'Open', 'ReadWrite')
[LinuxRefsLab.Disk4k]::Unpack($c, $g)
[LinuxRefsLab.Disk4k]::Pack($g, $c)
$g.Position = 3145728 + 8192; $g.WriteByte(90)
[LinuxRefsLab.Disk4k]::Pack($g, $c)
$c.Dispose()
try { [LinuxRefsLab.Disk4k]::ReadHeader($g) } catch { $_.Exception.InnerException.Message }
$g.Dispose()
[LinuxRefsLab.Disk4k]::DiskNumber('\\\\.\\PhysicalDrive12')
foreach ($n in 'UniqueId', 'MaximumSize', 'BlockSizeInBytes', 'SectorSizeInBytes', 'PhysicalSectorSizeInBytes',
    'ParentPath', 'SourcePath', 'OpenFlags', 'ParentType', 'SourceType', 'ResiliencyGuid') {
    [LinuxRefsLab.Disk4k]::CreateOffset($n) }
""" % (carried, guest)
            out = self.ps(code.replace("\n", " ;").replace("{ ;", "{").replace(", ;", ",")
                          .strip(" ;"), DISK4K_CS)
            # the first block of the disk (MBR, GPT, start of the volume after
            # it) and the last one hold data, the rest is a hole
            self.assertLess(int(out[0]), size)
            self.assertEqual(out[1:3], ["0", str(1 << 20)])
            self.assertIn("no carrier", out[3])
            self.assertEqual(out[4], "12")
            self.assertEqual([int(x) for x in out[5:]],
                             [8, 24, 32, 36, 40, 48, 56, 64, 68, 88, 108])
            wrapdisk.uncarrier(carried, back)
            with open(back, "rb") as f, open(guest, "rb") as g, open(disk, "rb") as h:
                now, was = f.read(), h.read()
                self.assertEqual(now, g.read())
                self.assertEqual([i for i in range(size) if now[i] != was[i]],
                                 [3145728 + 8192])

    @staticmethod
    def record(major, usn, name, reason=0x80000102, file=(0x701, 5), parent=(0x600, 0)):
        """USN_RECORD_V2 or V3; the IDs as (folder, number)"""
        text = name.encode("utf-16-le")
        ids = b"".join(struct.pack("<QQ", *i)[:16 if major == 3 else 8] for i in (file, parent))
        head = 8 + len(ids) + 36
        size = (head + len(text) + 7) & ~7
        ft = 116444736000000000 + 1700000000 * 10000000
        rec = struct.pack("<IHH", size, major, 0) + ids + struct.pack(
            "<qqIIIIHH", usn, ft, reason, 2, 3, 0x20, len(text), head) + text
        return rec.ljust(size, b"\0")

    def test_journal_records_as_csv(self):
        """LinuxRefsLab.Usn (Server 2012: no fsutil usn readjournal) writes what
        usn-check.py reads"""
        recs = (self.record(3, 0, "caf\u00e9, 1.txt"), self.record(2, 88, "two"),
                self.record(3, 160, "late"))
        with tempfile.TemporaryDirectory() as d:
            raw, out = os.path.join(d, "raw"), os.path.join(d, "x.usn.csv")
            with open(raw, "wb") as f:
                f.write(b"\xff" * 8 + b"".join(recs))
            got = self.ps("$s = New-Object Text.StringBuilder ([LinuxRefsLab.Usn]::Head(7, 0, 160)); "
                          "[LinuxRefsLab.Usn]::Rows([IO.File]::ReadAllBytes('%s'), 8, 160, $s); "
                          "[IO.File]::WriteAllText('%s', $s.ToString(), [Text.Encoding]::UTF8); "
                          "-join ([LinuxRefsLab.Usn]::ReadInput(80, 7, 3) | %% { $_.ToString('x2') })"
                          % (raw, out))
            self.assertEqual(got, ["2", (struct.pack("<qIIQQQHH", 80, 0xFFFFFFFF, 0, 0, 0, 7, 2, 3)
                                         + b"\0" * 4).hex()])
            head, rows = usn_check.read_csv(pathlib.Path(out))
        self.assertEqual((head["First USN"], head["Next USN"]), ("0", "160"))
        self.assertEqual(sorted(rows), [0, 88])
        for usn, major, name, fid, pid in (
                (0, 3, "caf\u00e9, 1.txt", "%016x%016x" % (5, 0x701), "%032x" % 0x600),
                (88, 2, "two", "%032x" % 0x701, "%032x" % 0x600)):
            self.assertEqual(usn_check.compare(
                {"name": name, "reason": 0x80000102, "attributes": 0x20, "file_id": fid,
                 "parent_id": pid, "source": 2, "version": major, "minor": 0,
                 "length": len(self.record(major, usn, name)),
                 "filetime": 116444736000000000 + 1700000000 * 10000000}, rows[usn]), [])

    def test_a_broken_journal_record_is_an_error(self):
        good = self.record(3, 0, "a")
        for bad in (good[:-8], struct.pack("<I", 0) + good[4:], good[:4] + b"\4" + good[5:],
                    good[:72] + struct.pack("<H", 200) + good[74:]):
            with tempfile.NamedTemporaryFile() as f:
                f.write(bad)
                f.flush()
                out = self.ps("try { [LinuxRefsLab.Usn]::Rows([IO.File]::ReadAllBytes('%s'), 0, 99, "
                              "(New-Object Text.StringBuilder)) } catch "
                              "{ $_.Exception.InnerException.GetType().Name }" % f.name)
            self.assertEqual(out, ["InvalidDataException"])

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

    def test_a_failed_read_names_the_file(self):
        """a stream's own exception has neither the path nor the code (names3x, 2026-12-26)"""
        out = self.ps("$e = New-Object System.IO.IOException('volume repair', 0x80070319); "
                      "[LinuxRefsLab.Fs]::ReadFailure($e, 'D:\\A\\f100')")
        self.assertRegex(out[0], r"^read failed \(793, .*\): D:\\A\\f100$")


if __name__ == "__main__":
    unittest.main()
