# SPDX-License-Identifier: GPL-2.0-only
"""logdev against an NBD client written here, and against qemu-io when it is
installed (a client tool of QEMU: no virtual machine is started).  Spec 029
part F, T023.  Needs the built tool: make -C tests/crash (or LOGDEV=path).

Run: cd tests/crash && TMPDIR=<dir> python3 -I test_logdev.py -v
"""

import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import replay  # noqa: E402

LOGDEV = os.environ.get("LOGDEV", os.path.join(HERE, "build", "logdev"))
SIZE = 1 << 20
FUA = 1


class Client:
    """A minimal NBD client: fixed newstyle, NBD_OPT_GO or EXPORT_NAME."""

    def __init__(self, path, go=True):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.handle = 0
        magic, opt, flags = struct.unpack(">QQH", self.recv(18))
        assert magic == 0x4e42444d41474943 and opt == 0x49484156454F5054
        assert flags & 3 == 3
        self.s.sendall(struct.pack(">I", 3))
        if go:
            data = struct.pack(">IH", 0, 0)
            self.s.sendall(struct.pack(">QII", 0x49484156454F5054, 7,
                                       len(data)) + data)
            self.size = None
            while True:
                _m, _o, rtype, ln = struct.unpack(">QIII", self.recv(20))
                body = self.recv(ln)
                if rtype == 3:
                    _t, self.size, self.flags = struct.unpack(">HQH", body)
                elif rtype == 1:
                    break
                else:
                    raise AssertionError("reply type %x" % rtype)
        else:
            self.s.sendall(struct.pack(">QII", 0x49484156454F5054, 1, 0))
            self.size, self.flags = struct.unpack(">QH", self.recv(10))

    def recv(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def cmd(self, ctype, off=0, length=0, data=b"", flags=0):
        self.handle += 1
        self.s.sendall(struct.pack(">IHHQQI", 0x25609513, flags, ctype,
                                   self.handle, off, length) + data)
        magic, err, handle = struct.unpack(">IIQ", self.recv(16))
        assert magic == 0x67446698 and handle == self.handle
        body = self.recv(length) if ctype == 0 and err == 0 else b""
        return err, body

    def write(self, off, data, flags=0):
        return self.cmd(1, off, len(data), data, flags)[0]

    def read(self, off, length):
        return self.cmd(0, off, length)

    def flush(self):
        return self.cmd(3)[0]

    def close(self):
        try:
            self.s.sendall(struct.pack(">IHHQQI", 0x25609513, 0, 2, 0, 0, 0))
        except OSError:
            pass
        self.s.close()


@unittest.skipUnless(os.access(LOGDEV, os.X_OK), "logdev is not built")
class LogdevTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="logdev-", dir=os.environ.get("TMPDIR"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.img = os.path.join(self.tmp, "disk.img")
        with open(self.img, "wb") as f:
            f.truncate(SIZE)
        # a Unix socket path is limited to 107 bytes: a short folder of its
        # own (the scratch folder's path is too long)
        self.sockdir = tempfile.mkdtemp(prefix="ld-", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.sockdir, True)
        self.sock = os.path.join(self.sockdir, "nbd.sock")
        self.log = os.path.join(self.tmp, "w.wlog")
        self.proc = None

    def start(self, *extra):
        self.proc = subprocess.Popen(
            [LOGDEV, "--socket", self.sock] + list(extra) + [self.img, self.log],
            stderr=subprocess.PIPE)
        self.addCleanup(self.stop)
        for _ in range(100):
            if os.path.exists(self.sock):
                return
            time.sleep(0.05)
        self.fail("logdev did not listen")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(10)
        if self.proc and self.proc.stderr:
            self.proc.stderr.close()

    def test_writes_flushes_and_reads_are_served_and_logged(self):
        self.start()
        c = Client(self.sock)
        self.assertEqual(c.size, SIZE)
        self.assertTrue(c.flags & 4 and c.flags & 8)   # flush and FUA
        self.assertEqual(c.write(4096, b"A" * 4096), 0)
        self.assertEqual(c.write(512, b"B" * 1000, FUA), 0)
        self.assertEqual(c.flush(), 0)
        self.assertEqual(c.write(0, b"C" * 512), 0)
        err, data = c.read(4096, 4096)
        self.assertEqual((err, data), (0, b"A" * 4096))
        self.assertEqual(c.read(SIZE - 10, 20)[0], 22)   # past the end
        self.assertEqual(c.write(SIZE - 10, b"x" * 20), 22)
        self.assertEqual(c.cmd(4, 0, 512)[0], 22)        # trim: not offered
        c.close()
        self.proc.send_signal(signal.SIGTERM)
        self.assertEqual(self.proc.wait(10), 0)
        self.assertFalse(os.path.exists(self.sock))
        log = replay.Log(self.log)
        self.assertTrue(log.complete)
        self.assertEqual(log.image_size, SIZE)
        kinds = [(e.kind, e.off, e.len, e.fua) for e in log.events]
        self.assertEqual(kinds, [(replay.T_WRITE, 4096, 4096, False),
                                 (replay.T_WRITE, 512, 1000, True),
                                 (replay.T_FLUSH, 0, 0, False),
                                 (replay.T_WRITE, 0, 512, False)])
        # the replay of the log on a zero image is the served image
        out = os.path.join(self.tmp, "out.img")
        blank = os.path.join(self.tmp, "blank.img")
        with open(blank, "wb") as f:
            f.truncate(SIZE)
        replay.apply_cut(blank, log, out, None, 0, "none")
        with open(out, "rb") as a, open(self.img, "rb") as b:
            self.assertEqual(a.read(), b.read())
        times = [e.time_ns for e in log.events]
        self.assertEqual(times, sorted(times))

    def test_export_name_handshake(self):
        self.start()
        c = Client(self.sock, go=False)
        self.assertEqual(c.size, SIZE)
        self.assertEqual(c.write(0, b"Z" * 512), 0)
        c.close()

    def test_sigusr1_makes_a_marker_between_requests(self):
        self.start()
        c = Client(self.sock)
        self.assertEqual(c.write(0, b"1" * 512), 0)
        self.proc.send_signal(signal.SIGUSR1)
        time.sleep(0.4)
        self.assertEqual(c.write(512, b"2" * 512), 0)
        c.close()
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(10)
        log = replay.Log(self.log)
        self.assertEqual([(n, t) for n, _ts, t in log.marks], [(1, "usr1 1")])
        self.assertEqual(len(log.events), 2)

    def test_log_survives_a_killed_server(self):
        self.start()
        c = Client(self.sock)
        for i in range(20):
            self.assertEqual(c.write(i * 512, bytes([i + 1]) * 512), 0)
        self.proc.kill()
        self.proc.wait(10)
        c.s.close()
        log = replay.Log(self.log)
        self.assertEqual(len(log.events), 20)
        self.assertTrue(log.complete)

    def test_once_ends_with_the_client(self):
        self.start("--once")
        c = Client(self.sock)
        self.assertEqual(c.write(0, b"1" * 512), 0)
        c.close()
        self.assertEqual(self.proc.wait(10), 0)

    def test_a_second_client_after_the_first_continues_the_log(self):
        self.start()
        c = Client(self.sock)
        c.write(0, b"1" * 512)
        c.close()
        c = Client(self.sock)
        c.write(512, b"2" * 512)
        c.flush()
        c.close()
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(10)
        log = replay.Log(self.log)
        self.assertEqual([e.kind for e in log.events],
                         [replay.T_WRITE, replay.T_WRITE, replay.T_FLUSH])

    def test_refuses_an_existing_log_and_a_bad_sector_size(self):
        with open(self.log, "wb") as f:
            f.write(b"old")
        r = subprocess.run([LOGDEV, "--socket", self.sock, self.img, self.log],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("exists", r.stderr.lower())
        r = subprocess.run([LOGDEV, "--socket", self.sock, "--sector", "100",
                            self.img, self.log], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    @unittest.skipUnless(shutil.which("qemu-io"), "qemu-io is not installed")
    def test_qemu_io_client(self):
        self.start()
        uri = "nbd+unix:///?socket=%s" % self.sock
        r = subprocess.run(
            ["qemu-io", "-f", "raw", "-c", "write -P 0x5a 4096 8192",
             "-c", "flush", "-c", "write -P 0x33 -f 0 100",
             "-c", "read -P 0x5a 4096 8192", uri],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(10)
        log = replay.Log(self.log)
        writes = [(e.off, e.len) for e in log.events if e.is_write]
        self.assertIn((4096, 8192), writes)
        self.assertIn(replay.T_FLUSH, [e.kind for e in log.events])
        self.assertEqual(log.data(next(e for e in log.events
                                       if e.off == 4096)), b"\x5a" * 8192)


if __name__ == "__main__":
    unittest.main()
