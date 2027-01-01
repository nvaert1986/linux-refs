#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""pingpong.py: Linux and Windows write to one ReFS volume in turn, round
after round, and one model follows both (the work of pingpong.sh; its --help
is the manual).

A turn is a step file of format v1 (tests/lab/w20/step.py): the small random
operations of its generator, and operations on large files that fill whole
64 MiB areas and empty them again. The model here keeps for a large file only
where its bytes come from, not the bytes, so a volume of many GiB fits.

For the tests: PINGPONG_HOOK=PROGRAM is run as PROGRAM POINT ROUND PATH at
  linux-mounted     after the Linux step, PATH the mount
  linux-written     after the unmount, PATH the image
  windows-mounted   --dry-windows only: as linux-mounted
  windows-written   PATH the volume Windows (or its stand-in) left
  round-done        everything passed, nothing recorded yet, PATH the image
"""
import argparse
import errno
import fcntl
import hashlib
import json
import multiprocessing
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
W20 = os.path.join(HERE, "..", "w20")
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, W20)
import listing  # noqa: E402
import step as steplib  # noqa: E402

VERSIONS = steplib.VERSIONS
TOP = "/pp"                     # every path of every step lies below it
MIB = 1 << 20
AREA = 64 * MIB                 # a container
CHUNK = MIB
# folders Windows makes by itself; the Windows scan leaves them out too
EXCLUDED = ("System Volume Information", "$RECYCLE.BIN")
# the two sides swap the parts every three turns: both fill and both empty
PLANS = ("drain", "refill", "churn")
COLUMNS = ("round", "result", "start_utc", "seconds", "first",
           "linux", "windows", "used_pct", "files", "mib", "restarts",
           "reason")


class Fail(Exception):
    """The round failed; the text is the reason."""


class Stop(BaseException):
    """A signal: the run ends, the round is not judged."""


# ---------------------------------------------------------------------------
# A model that does not hold the bytes
# ---------------------------------------------------------------------------

class Extents:
    """The data of a file as pieces [length, (seed, key) or None for zeros].
    The content stream is addressed by the file offset, so a piece needs no
    offset of its own. The interface is that of steplib.Blob."""

    hashes = {}                 # ident -> SHA-256, shared by all rounds

    def __init__(self):
        self.pieces = []

    @property
    def size(self):
        return sum(p[0] for p in self.pieces)

    def _cut(self, start, end):
        """The pieces between two offsets"""
        out, pos = [], 0
        for length, src in self.pieces:
            a, b = max(start, pos), min(end, pos + length)
            if a < b:
                out.append([b - a, src])
            pos += length
        return out

    def _set(self, pieces):
        self.pieces = []
        for length, src in pieces:
            if self.pieces and self.pieces[-1][1] == src:
                self.pieces[-1][0] += length
            elif length:
                self.pieces.append([length, src])

    def put(self, off, length, src):
        if not length:
            return
        size = self.size
        gap = [[off - size, None]] if off > size else []
        self._set(self._cut(0, off) + gap + [[length, src]] +
                  self._cut(off + length, size))

    def resize(self, size):
        old = self.size
        self._set(self._cut(0, size) +
                  ([[size - old, None]] if size > old else []))

    def ident(self):
        return json.dumps(self.pieces)

    def sha256(self):
        key = self.ident()
        if key not in self.hashes:
            self.hashes[key] = hash_ident(key)
        return self.hashes[key]


def plain_signals():
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.SIG_DFL)


def hash_ident(ident):
    h, pos = hashlib.sha256(), 0
    for length, src in json.loads(ident):
        done = 0
        while done < length:
            n = min(CHUNK, length - done)
            h.update(bytes(n) if src is None else steplib.labcontent.content(
                src[0], src[1], pos + done, n))
            done += n
        pos += length
    return h.hexdigest()


class LazyModel(steplib.Model):
    """steplib.Model with Extents for every file it makes. The checks are
    those of the base class; only where bytes are written differs."""

    @staticmethod
    def source(op):
        return [str(op["seed"]), steplib.key_of(op["path"])]

    def writable(self, op):
        node = self.last_node = self.target(op)
        if not isinstance(node.blob, Extents):
            raise steplib.ModelError("%s is a file of the starting volume"
                                     % op["path"])
        return node

    def make_file(self, op):
        parent, name = self.new_entry(op["path"])
        node = steplib.Node("file")
        node.blob = Extents()
        node.blob.put(0, op["size"], self.source(op))
        if not self.dry:
            parent.children[name] = node
        return node

    def op_create(self, op):
        self.make_file(op)

    def op_write(self, op):
        node = self.writable(op)
        if not self.dry:
            node.blob.put(op["off"], op["len"], self.source(op))

    def op_append(self, op):
        node = self.writable(op)
        if not self.dry:
            node.blob.put(node.blob.size, op["len"], self.source(op))

    def op_overwrite(self, op):
        node = self.writable(op)
        if not self.dry:
            node.blob = Extents()
            node.blob.put(0, op["size"], self.source(op))

    def op_sparse(self, op):
        if any(off + n > op["size"] for off, n in op["zero"]):
            raise steplib.ModelError("zero range beyond the size")
        if self._exists(op["path"]):
            node = self.writable(op)
            if not self.dry:
                node.blob.resize(op["size"])
        else:
            node = self.make_file(op)
        if not self.dry:
            for off, n in op["zero"]:
                node.blob.put(off, n, None)

    def files(self):
        """Every file once, with one of its paths"""
        seen = {}
        for path, node in self.walk():
            if node.kind == "file":
                seen.setdefault(id(node), (path, node))
        return list(seen.values())

    def manifest(self):
        """As the base class, the new hashes on all allowed CPUs"""
        todo = sorted({n.blob.ident() for _, n in self.files()
                       if isinstance(n.blob, Extents)} - set(Extents.hashes))
        cpus = len(os.sched_getaffinity(0))
        new = sum(n for t in todo for n, _ in json.loads(t))
        if cpus > 1 and len(todo) > 1 and new > 16 * MIB:
            # fork: no thread runs here, and the module is loaded already
            with multiprocessing.get_context("fork").Pool(
                    cpus, plain_signals) as pool:
                got = pool.map(hash_ident, todo, chunksize=1)
        else:
            got = [hash_ident(t) for t in todo]
        Extents.hashes.update(zip(todo, got))
        return super().manifest()


def start_model(manifest, version):
    """The model of the volume as it came; its files stay as they are"""
    rules = steplib.RULES[version]()
    model = LazyModel(rules)
    model.root = steplib.load_manifest(manifest, rules, other_ok=True).root
    return model


# ---------------------------------------------------------------------------
# The random steps
# ---------------------------------------------------------------------------

class Generator(steplib.Generator):
    """The v1 generator with large files. @budget: the bytes a step may add;
    what it frees does not count, because neither side promises to give freed
    space out again before its next commit."""

    def __init__(self, seed, version, cluster, big_max, budget, linux=False):
        super().__init__(seed, version, MIB)
        self.model = LazyModel(steplib.RULES[version]())
        self.cluster = cluster
        self.big_max = big_max
        self.big_min = max(2 * MIB, big_max // 32)
        self.budget = budget
        self.linux = linux
        self.spare = 0.8
        self.grown = 0
        self.ops = []

    def bigs(self):
        return [p for p, n in self.walk() if n.kind == "file" and
                not n.readonly and n.blob.size >= self.big_min]

    def big_size(self, top=None):
        """Whole areas, whole areas and a cluster more or less, or any size"""
        rng, top = self.rng, min(top or self.big_max, self.big_max)
        r = rng.random()
        if r < 0.5 and top >= AREA:
            size = AREA * rng.randrange(1, top // AREA + 1)
            if r < 0.2:
                size += rng.choice((-1, 1)) * self.cluster
        elif r < 0.8:
            size = rng.randrange(self.big_min, top + 1) // MIB * MIB
        else:
            size = rng.randrange(self.big_min, top + 1)
        return max(self.big_min, min(size, top))

    def growth(self, op):
        """The most an operation can add, in bytes, records included"""
        k = op["op"]
        if k in ("create", "overwrite", "stream"):
            n = op["size"]
        elif k in ("write", "append"):
            n = op["len"]
        elif k in ("trunc", "sparse"):
            n = op["size"]
            if self.model._exists(op["path"]):
                n = max(0, n - self.model.lookup(op["path"]).blob.size)
        else:
            n = 0
        return (n // self.cluster + 5) * self.cluster

    def add(self, op):
        """Take @op into the step when it is valid and there is room"""
        if op is None:
            return False
        n = self.growth(op)
        if self.grown + n > self.budget:
            return False
        try:
            self.model.apply(op)
        except steplib.ModelError:
            return False
        self.grown += n
        self.ops.append(op)
        return True

    def small(self):
        """One operation of the v1 generator"""
        rules = self.model.rules
        kinds = [k for k, w in steplib.WEIGHTS for _ in range(w)
                 if (k != "link" or rules.hard_links) and
                 k not in rules.left_out]
        for _ in range(200):
            op = self.build(self.rng.choice(kinds))
            if op and op["op"] == "rename" and self.linux:
                op["dst"] = self.linux_name(op["path"], op["dst"])
            # most large files are left to the large operations
            if op and op["op"] in ("trunc", "overwrite", "sparse", "delete") \
                    and self.rng.random() < self.spare and \
                    op["path"] in self.bigs():
                continue
            if self.add(op):
                return True
        return False            # the budget is used up

    def linux_name(self, src, dst):
        """Our writer does not give a folder a new parent and a new name in
        one step (docs/USAGE.md); Windows does, and its turns do it"""
        if self.model.lookup(src).kind != "dir":
            return dst
        (sparent, sname), (dparent, dname) = (p.rsplit("/", 1)
                                              for p in (src, dst))
        if self.rng.random() < 0.5:
            return sparent + "/" + dname
        return dparent + "/" + sname

    def big_create(self):
        # a share is kept for the small operations that come after
        room = self.budget - self.grown - min(self.budget // 4, 8 * MIB)
        if room < self.big_min:
            return False
        return self.add({"op": "create", "path": self.new_path("b"),
                         "size": self.big_size(room), "pattern": "lab",
                         "seed": self.content_seed()})

    def big_delete(self):
        path = self.pick(self.bigs())
        return self.add({"op": "delete", "path": path} if path else None)

    def big_change(self):
        """Something else with a large file"""
        rng, path = self.rng, self.pick(self.bigs())
        if path is None:
            return False
        size = self.model.lookup(path).blob.size
        seed = self.content_seed()
        k = rng.choice(("write", "append", "trunc", "overwrite", "sparse",
                        "rename"))
        off = rng.randrange(0, size) // self.cluster * self.cluster
        if rng.random() < 0.3:
            off = min(size - 1, off + rng.randrange(1, self.cluster))
        length = rng.randrange(1, min(size - off, self.big_max // 2) + 1)
        return self.add({
            "write": {"len": length, "off": off, "seed": seed},
            "append": {"len": self.big_size(self.big_max // 2), "seed": seed},
            "trunc": {"size": rng.choice((off, size // AREA * AREA, size // 2))},
            "overwrite": {"size": self.big_size(), "seed": seed},
            "sparse": {"size": size, "zero": [[off, length]], "seed": seed},
            "rename": {"dst": self.new_path("b")},
        }[k] | {"op": k, "path": path})

    def run(self, count, plan):
        """@count small operations with the large ones of @plan in between"""
        rng = self.rng
        if plan == "fill":      # the wanted level is reached
            self.spare = 1
        for _ in range(3):
            self.add({"op": "mkdir", "path": self.new_path("d")})
        n = len(self.bigs())
        # every second time all of them go: areas have to become empty again
        first = {"drain": n if rng.random() < 0.5 else max(1, n * 3 // 4),
                 "churn": max(1, n // 2)}
        todo = ["delete"] * first.get(plan, 0) if n else []
        todo += ["change"] * {"fill": 0, "drain": 2, "refill": 3,
                              "churn": 6}[plan]
        creates = {"fill": 300, "drain": 1, "refill": 300, "churn": 300}[plan]
        turns = ["small"] * (count - count // 3) + todo
        rng.shuffle(turns)
        for t in turns:
            {"small": self.small, "delete": self.big_delete,
             "change": self.big_change}[t]()
        self.add({"op": "sync"})
        left = count // 3
        for _ in range(creates):
            if len(self.ops) > 900 or not self.big_create():
                break
            if left and rng.random() < 0.7:
                self.small()
                left -= 1
        for _ in range(left):
            self.small()
        return {"seed": self.seed, "ops": self.ops}


def make_step(seed, count, plan, version, history, **sizes):
    """The next step after @history (the steps of both sides, oldest first);
    the first one makes the folder all of them work in"""
    gen = Generator(seed, version, **sizes)
    gen.preload(history, TOP)
    step = gen.run(count, plan)
    ops = [] if history else [{"op": "mkdir", "path": TOP}]
    for op in step["ops"]:
        op = dict(op)
        for key in ("path", "dst"):
            if key in op:
                op[key] = TOP if op[key] == "/" else TOP + op[key]
        ops.append(op)
    return {"seed": seed, "ops": ops}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def save(path, obj):
    """Whole or not at all, also after a power off"""
    with open(path + ".new", "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".new", path)
    fsync(os.path.dirname(path))


def fsync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def last_line(text):
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    return lines[-1][:300] if lines else "no output"


def allocated(path):
    return os.stat(path).st_blocks * 512


def hook(point, number, path):
    prog = os.environ.get("PINGPONG_HOOK")
    if prog:
        subprocess.run([prog, point, str(number), path], check=True)


# ---------------------------------------------------------------------------
# One volume
# ---------------------------------------------------------------------------

class Volume:
    def __init__(self, out, conf, tools):
        self.out = out
        self.conf = conf
        self.tools = tools
        self.mnt = os.path.join(out, "mnt")
        self.state_file = os.path.join(out, "state.json")
        self.child = None
        self.version = conf["version"]

    # -- processes
    def run(self, cmd, log=None):
        """A program to its end; on a signal it gets SIGTERM and its time to
        clean up (wincheck.sh puts the VM back)"""
        f = open(log, "a", encoding="utf-8") if log else None
        try:
            self.child = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, text=True,
                stdout=f or subprocess.PIPE,
                stderr=subprocess.STDOUT if f else subprocess.PIPE,
                env=dict(os.environ, REFS_INFO=self.tool("refs-info")))
            out, err = self.child.communicate()
            return self.child.returncode, out or "", err or ""
        except Stop:
            self.child.terminate()
            try:
                self.child.wait(300)
            except subprocess.TimeoutExpired:
                self.child.kill()
            raise
        finally:
            self.child = None
            if f:
                f.close()

    def tool(self, name):
        return os.path.join(self.tools, name)

    def script(self, name, *args, log=None):
        return self.run([sys.executable, "-I", os.path.join(W20, name)] +
                        list(args), log)

    # -- refs-fuse
    def unmount(self):
        if os.path.ismount(self.mnt):
            for flag in ("-u", "-uz"):
                if subprocess.run(["fusermount3", flag, self.mnt],
                                  stderr=subprocess.DEVNULL).returncode == 0:
                    break

    def mounted(self, image, options, log, work):
        """@work with @image mounted; refs-fuse has to end without an error"""
        with open(log, "a", encoding="utf-8") as f:
            fs = subprocess.Popen([self.tool("refs-fuse"), "-f", "-o",
                                   options + ",streams=xattr", image,
                                   self.mnt], stdout=f, stderr=f)
        try:
            for _ in range(600):
                if os.path.ismount(self.mnt) or fs.poll() is not None:
                    break
                time.sleep(0.05)
            if not os.path.ismount(self.mnt):
                with open(log, encoding="utf-8") as f:
                    raise Fail("refs-fuse does not mount it (%s): %s"
                               % (options, last_line(f.read())))
            result = work()
        finally:
            self.unmount()
            try:
                rc = fs.wait(600)
            except subprocess.TimeoutExpired:
                fs.kill()
                rc = "none after 600 s"
        if rc:
            raise Fail("refs-fuse ended with exit status %s (%s)" % (rc, log))
        return result

    def scan(self, where, out):
        rc, text, err = self.script("scan.py", "--streams", "xattr", where)
        if rc or err.strip():
            raise Fail("reading every file failed: %s" % last_line(err))
        man = json.loads(text)
        man["entries"] = [e for e in man["entries"]
                          if e["path"].split("/")[0] not in EXCLUDED]
        save(out, man)
        return man

    def scan_image(self, image, out):
        return self.mounted(image, "ro", out + ".log",
                            lambda: self.scan(self.mnt, out))

    # -- checks
    def strict(self, image, out, leaks=None):
        """refs-info --check --strict; returns its report. @leaks: the most
        leaked runs (F-WR-038) that are no fault of this turn."""
        rc, text, err = self.run([self.tool("refs-info"), "--check",
                                  "--strict", "--json", image])
        with open(out, "w", encoding="utf-8") as f:
            f.write(text + err)
        try:
            rep = json.loads(text)
            s = rep["strict"]
        except (ValueError, KeyError):
            raise Fail("strict check: no report (exit %d): %s"
                       % (rc, last_line(err))) from None
        rep["leaks"] = sum(1 for x in s["findings"] if "leaked" in x["text"])
        bad = [x["text"] for x in s["findings"] if x["severity"] == "error"]
        if rc or s["errors"]:
            raise Fail("strict check: exit %d, %d errors: %s"
                       % (rc, s["errors"], (bad or ["see " + out])[0][:200]))
        if not s["clean_payload"]:
            raise Fail("strict check: no clean payload")
        if leaks is not None and rep["leaks"] > leaks:
            raise Fail("strict check: %d leaked runs, %d before"
                       % (rep["leaks"], leaks))
        cl = rep["cluster_size"]
        rep["size"] = rep["clusters"] * cl
        rep["free"] = s["allocator_free"] * cl
        # what Windows and our writer hold back is not free for files
        rep["usable"] = max(0, rep["free"] - s["total_reserved"] * cl)
        return rep

    @staticmethod
    def equal(what, want, got):
        diffs = steplib.compare_manifests(want, got)
        if diffs:
            raise Fail("%s: %d differences: %s"
                       % (what, len(diffs), "; ".join(diffs[:3])[:400]))

    def model(self, history):
        m = start_model(os.path.join(self.out, "start.json"), self.version)
        for s in history:
            m.apply_step(s)
        return m

    # -- the turns
    def budget(self, plan):
        """How many bytes the next step may add: up to the wanted level, and
        never into what is held back or the last 4 % (at least 64 MiB)"""
        r = self.report
        room = r["usable"] - max(r["size"] // 25, AREA)
        fill = self.conf["fill"]
        level = fill if plan == "fill" else min(95, max(fill, 20) + 10)
        want = level * r["size"] // 100 - (r["size"] - r["free"])
        if plan != "fill":
            want = max(want, r["size"] // 50)
            if self.conf["max_grow"]:
                want = min(want, self.conf["max_grow"] * MIB)
        n = min(room, want)
        if n < 4 * MIB:
            raise Fail("only %d MiB may be written: the volume is too full "
                       "or too small" % (room // MIB))
        return n

    def next_step(self, side, plan, d):
        c = self.conf
        big = (c["big_max"] or min(512, self.report["size"] // MIB // 16)) * MIB
        step = make_step(c["seed"] * 100003 + self.turn, c["ops"], plan,
                         self.version, self.history, big_max=big,
                         cluster=self.report["cluster_size"],
                         budget=self.budget(plan),
                         linux=side == "linux" or c["dry_windows"])
        path = os.path.join(d, side + ".step")
        with open(path, "w", encoding="utf-8") as f:
            f.write(steplib.format_step(step))
        self.turn += 1
        return path, steplib.read_step(path)

    def linux(self, number, image, plan, d):
        """Linux writes; returns the image it leaves"""
        path, step = self.next_step("linux", plan, d)
        after = os.path.join(d, "linux.raw")
        self.copy(image, after)
        ops = os.path.join(d, "linux-ops.json")

        def work():
            rc, _, err = self.script("run-step.py", path, self.mnt,
                                     "--keep-going", "--streams", "xattr",
                                     "--ops-json", ops)
            if rc not in (0, 1) or not os.path.exists(ops):
                raise Fail("Linux: run-step.py: %s" % last_line(err))
            hook("linux-mounted", number, self.mnt)
        try:
            self.mounted(after, "rw", os.path.join(d, "linux-fuse.log"), work)
        except Fail as e:
            raise Fail("Linux: %s" % e) from None
        hook("linux-written", number, after)
        done, refused = self.followed(step, load(ops))
        self.history.append(done)
        self.info["linux"] = "%s:%d/%d" % (plan, len(step["ops"]) - refused,
                                           len(step["ops"]))
        try:
            self.report = self.strict(after, os.path.join(d, "linux-strict.json"),
                                      self.report["leaks"])
            self.want = self.model(self.history).manifest()
            save(os.path.join(d, "linux-model.json"), self.want)
            got = self.scan_image(after, os.path.join(d, "linux-reader.json"))
            self.equal("our reader against the model", self.want, got)
        except Fail as e:
            raise Fail("after Linux: %s" % e) from None
        return after

    def followed(self, step, records, side="Linux"):
        """The operations that took effect, for the model, and the number
        that did not. Only "not supported" may be refused, and what cannot
        work because of such a refusal; everything else is a fault."""
        model = self.model(self.history)
        by = {r["index"]: r for r in records}
        kept, refused = [], 0
        for i, op in enumerate(step["ops"]):
            r = by.get(i, {"return": "no record"})
            what = "%s: op %d (%s)" % (side, i, steplib.format_op(op))
            took = [op]
            if r["return"] != "ok":
                refused += 1
                try:
                    valid = model.refusal(op) is None
                except steplib.ModelError:
                    valid = False
                if valid and r["return"] not in ("unsupported", "EOPNOTSUPP",
                                                 "ENOTSUP"):
                    raise Fail("%s: %s" % (what, r["return"]))
                head = "step v1 seed=%d\n" % step["seed"]
                took = steplib.parse_text(
                    head + "\n".join(r.get("partial", [])))["ops"]
            try:
                for x in took:
                    model.apply(x)
            except steplib.ModelError as e:
                raise Fail("%s worked, the model says: %s" % (what, e)) \
                    from None
            kept += took
        if refused * 4 > len(step["ops"]):
            raise Fail("%s: %d of %d operations refused: no test"
                       % (side, refused, len(step["ops"])))
        return {"seed": step["seed"], "ops": kept}, refused

    def windows(self, number, image, plan, d):
        """Windows reads all, writes, mounts it again; returns its image"""
        path, step = self.next_step("windows", plan, d)
        count = len(step["ops"])
        # a name of its own: VirtualBox remembers a disk by its path, also
        # one that a power off took away
        run = os.path.join(d, "windows-%d" % time.time())
        before = os.path.join(d, "windows-before.json")
        if self.want is None:
            self.want = self.model(self.history).manifest()
        save(before, self.want)
        log = os.path.join(d, "windows.log")
        start = time.time()
        if self.conf["dry_windows"]:
            os.makedirs(run)
            try:
                self.stand_in(number, image, path, run)
            except Fail as e:
                raise Fail("Windows (dry): %s" % e) from None
            rc = 0
        else:
            rc, _, _ = self.run(
                [os.environ.get("WINCHECK", os.path.join(W20, "wincheck.sh")),
                 image, "--step", path, "--expected", before, "--again",
                 "--out", run], log)
        self.info["windows_seconds"] = round(time.time() - start)
        after = os.path.join(run, "after.raw")
        if rc:
            with open(log, encoding="utf-8", errors="replace") as f:
                text = f.read()
            why = last_line(text)
            if os.path.exists(os.path.join(run, "result.json")):
                errs = load(os.path.join(run, "result.json")).get("errors")
                if errs:
                    why = "%s: %s" % (errs[0]["step"], errs[0]["message"])
            raise Fail("Windows: wincheck.sh exit %d: %s" % (rc, why[:400]))
        hook("windows-written", number, after)
        missing = [n for n in ("result.json", "ops.json", "manifest-ro.json",
                               "manifest-after.json", "manifest-again.json",
                               "after.raw")
                   if not os.path.exists(os.path.join(run, n))]
        if missing:
            raise Fail("Windows: no %s in %s" % (", ".join(missing), run))
        records = load(os.path.join(run, "ops.json"))
        if self.conf["dry_windows"]:    # what our writer cannot do is no fault
            step, _ = self.followed(step, records, "Windows (dry)")
            records = [r for r in records if r["return"] == "ok"]
        bad = [r for r in records if r["return"] != "ok"]
        if bad or len(records) != count and not self.conf["dry_windows"]:
            r = bad[0] if bad else {"index": len(records), "op": "none",
                                    "return": "not run"}
            raise Fail("Windows: op %d (%s): %s"
                       % (r["index"], r["op"], r["return"]))
        self.info["windows"] = "%s:%d/%d" % (plan, len(records), count)
        self.history.append(step)
        self.want = self.model(self.history).manifest()
        want = os.path.join(d, "windows-model.json")
        save(want, self.want)
        for name, what in (("manifest-after.json", "Windows after its step"),
                           ("manifest-again.json", "Windows' second mount")):
            self.equal(what, self.want, load(os.path.join(run, name)))
        # events, refsutil, both strict checks, times, attributes, file IDs
        rc, text, err = self.script(
            "compare.py", run, "--before", image, "--build", self.tools,
            "--expected", before, "--expected-after", want)
        if rc:
            raise Fail("Windows: compare.py: %s (%s/report.md)"
                       % (last_line(text + err), run))
        try:
            self.report = self.strict(after, os.path.join(d, "windows-strict.json"))
            got = self.scan_image(after, os.path.join(d, "windows-reader.json"))
            self.equal("our reader against the model", self.want, got)
        except Fail as e:
            raise Fail("after Windows: %s" % e) from None
        return after

    def stand_in(self, number, image, step, run):
        """--dry-windows: refs-fuse runs Windows' step, and the files of a
        wincheck.sh run are made. It says nothing about Windows."""
        after = os.path.join(run, "after.raw")
        log = os.path.join(run, "fuse.log")
        self.copy(image, after)

        def manifest(name, img):
            """The scan, and from refs-ls what a scan of Windows has more"""
            man = self.scan_image(img, os.path.join(run, name))
            rc, text, err = self.run([self.tool("refs-ls"), "-R", "--json", img])
            if rc:
                raise Fail("refs-ls: %s" % last_line(err))
            more = {e["path"]: e for e in json.loads(text)}
            for e in man["entries"]:
                m = more[e["path"]]
                e.update(attributes_raw=m["attributes"], times=m["times"],
                         link_count=m["link_count"], reparse_tag=None,
                         attributes=[listing.LETTERS[c]
                                     for c in m["attributes_text"]
                                     if c in listing.LETTERS],
                         file_id=(bytes(8) +
                                  m["file_number"].to_bytes(8, "little") +
                                  m["dir_id"].to_bytes(8, "little")).hex())
            man.update(excluded=EXCLUDED, volume={"refs_version": self.version})
            save(os.path.join(run, name), man)

        def work():
            rc, _, err = self.script("run-step.py", step, self.mnt,
                                     "--keep-going", "--streams", "xattr",
                                     "--ops-json", os.path.join(run, "ops.json"))
            if rc not in (0, 1):
                raise Fail(last_line(err))
            hook("windows-mounted", number, self.mnt)

        manifest("manifest-ro.json", image)
        self.mounted(after, "rw", log, work)
        manifest("manifest-after.json", after)
        manifest("manifest-again.json", after)
        ran = {"exit_code": 0, "stderr": ""}
        save(os.path.join(run, "result.json"), {
            "rehearsal": True, "complete": True, "passed": True, "errors": [],
            "stages": {
                "systemlog": {"ok": True, "data": {"events": []}},
                "refsutil": {"ok": True, "data": {
                    "salvage": dict(ran, stdout="rehearsal: No corruption is "
                                                "detected"),
                    "leak": dict(ran, stdout="rehearsal: 0 leaked clusters")}},
                "step": {"ok": True}}})

    # -- images
    def copy(self, src, dst):
        need = allocated(src) + 256 * MIB
        if shutil.disk_usage(self.out).free < need:
            raise Fail("no room for a copy of the volume (%d MiB)"
                       % (need // MIB))
        rc, _, err = self.run(["cp", "--sparse=always", "--", src, dst])
        if rc:
            raise Fail("cp: %s" % last_line(err))
        os.chmod(dst, 0o600)

    # -- the rounds
    def begin(self):
        """Before the first round: what the volume holds"""
        c = self.conf
        image = c["image"]
        try:
            self.report = self.strict(image, os.path.join(self.out, "start-strict.json"))
            ver = self.report["version"]
            if ver != self.version:
                raise Fail("the volume is ReFS %s, not %s" % (ver, self.version))
            man = self.scan_image(image, os.path.join(self.out, "start.json"))
            if any("/" + e["path"] == TOP for e in man["entries"]):
                raise Fail("the volume has a folder %s already" % TOP)
        except Fail as e:
            raise Fail("the volume as it came: %s" % e) from None
        self.state = {"round": -1 if c["fill"] else 0, "turn": 0,
                      "image": image, "history": [], "restarts": {},
                      "report": self.keep_report(), "rows": []}
        self.commit()

    def keep_report(self):
        return {k: self.report[k] for k in
                ("size", "free", "usable", "leaks", "cluster_size")}

    def commit(self):
        """The state first, then what is made of it"""
        save(self.state_file, self.state)
        with open(os.path.join(self.out, "rounds.tsv"), "w",
                  encoding="utf-8") as f:
            f.write("\t".join(COLUMNS) + "\n")
            for r in self.state["rows"]:
                f.write("\t".join(" ".join(str(r.get(c, "-")).split())
                                  for c in COLUMNS) + "\n")

    def round(self, number):
        """One round; True when it passed"""
        s = self.state
        d = os.path.join(self.out, "round%d" % number)
        if os.path.exists(d):   # cut off: the round starts again
            shutil.rmtree(d)
            s["restarts"][str(number)] = s["restarts"].get(str(number), 0) + 1
            save(self.state_file, s)
        os.makedirs(d)
        self.turn, self.report = s["turn"], dict(s["report"])
        self.history = [steplib.read_step(os.path.join(self.out, "steps", n))
                        for n in s["history"]]
        self.want, self.info = None, {}
        start, image = time.time(), s["image"]
        row = {"round": number, "restarts": s["restarts"].get(str(number), 0),
               "start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        order = ["linux", "windows"]
        if self.conf["start"] == "windows":
            order.reverse()
        row["first"] = order[0] if number else "windows"
        used = []
        try:
            for side in order if number else ["windows"]:
                plan = PLANS[self.turn_plan()] if number else "fill"
                image = getattr(self, side)(number, image, plan, d)
                r = self.report
                used.append("%d" % (100 - 100 * r["free"] // r["size"]))
            hook("round-done", number, image)
        except (Fail, steplib.StepError, steplib.ModelError, OSError,
                ValueError, KeyError, subprocess.SubprocessError) as e:
            reason = str(e) if isinstance(e, Fail) else \
                "%s: %s" % (type(e).__name__, e)
            row.update(self.info, result="FAIL", reason=reason,
                       used_pct="/".join(used) or "-",
                       seconds=round(time.time() - start))
            with open(os.path.join(d, "reason.txt"), "w",
                      encoding="utf-8") as f:
                f.write(" ".join(reason.split()) + "\n")
            # the volume before the round stays next to what it became
            os.symlink(os.path.abspath(s["image"]), os.path.join(d, "before.raw"))
            s["rows"].append(row)
            s["failed"] = number
            self.commit()
            print("pingpong: round %d FAILED: %s (%s)" % (number, reason, d),
                  flush=True)
            return False
        files = [e for e in self.want["entries"] if e["type"] == "file"]
        row.update(self.info, result="pass", used_pct="/".join(used),
                   files=len(files), seconds=round(time.time() - start),
                   mib=sum(e["size"] for e in files) // MIB)
        self.finish(number, image, d, row)
        print("pingpong: round %d passed (%d s, %s %% used, %d files, %d MiB)"
              % (number, row["seconds"], row["used_pct"], row["files"],
                 row["mib"]), flush=True)
        return True

    def turn_plan(self):
        return (self.turn - (1 if self.conf["fill"] else 0)) % len(PLANS)

    def finish(self, number, image, d, row):
        """The volume, the steps and the state on disk, in that order; only
        then the volume before goes"""
        s = self.state
        os.makedirs(os.path.join(self.out, "steps"), exist_ok=True)
        for i in range(len(s["history"]), len(self.history)):
            name = "%05d.step" % i
            path = os.path.join(self.out, "steps", name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(steplib.format_step(self.history[i]))
            fsync(path)
            s["history"].append(name)
        fsync(os.path.join(self.out, "steps"))
        good = os.path.join(self.out, "good-%d.raw" % number)
        os.replace(image, good)
        fsync(good)
        save(os.path.join(self.out, "good-%d.json" % number), self.want)
        save(os.path.join(self.out, "hashes.json"), Extents.hashes)
        s.update(round=number, turn=self.turn, image=good,
                 report=self.keep_report())
        s["rows"].append(row)
        self.commit()
        self.tidy()
        if not self.conf["keep"]:
            for base, _, names in os.walk(d):
                for n in names:
                    if n.endswith(".raw"):
                        os.unlink(os.path.join(base, n))

    def tidy(self):
        """Volumes of other rounds, also those a power off left behind"""
        now = self.state["round"]
        for n in os.listdir(self.out):
            m = re.fullmatch(r"good-(\d+)\.(raw|json)(\.new)?", n)
            if m and (int(m[1]) > now or m[3] or
                      (int(m[1]) < now and not self.conf["keep"])):
                os.unlink(os.path.join(self.out, n))

    def play(self):
        self.unmount()          # of a run that was killed
        os.makedirs(self.mnt, exist_ok=True)
        if os.path.exists(self.state_file):
            self.state = load(self.state_file)
        else:
            try:
                self.begin()
            except (Fail, steplib.StepError, steplib.ModelError) as e:
                print("pingpong: %s" % e, file=sys.stderr)
                self.state = {"round": -1, "failed": 0, "rows": [{
                    "round": 0, "result": "FAIL", "reason": str(e)}]}
                # nothing was done: no state, so it can be started again
                self.state_file = os.path.join(self.out, "failed-start.json")
                self.commit()
                return 1
        s = self.state
        path = os.path.join(self.out, "hashes.json")
        if os.path.exists(path):
            Extents.hashes.update(load(path))
        if "failed" in s:
            if not self.conf["retry"]:
                print("pingpong: round %d failed: %s; the volume stops there "
                      "(--resume --retry does the round again)"
                      % (s["failed"], s["rows"][-1]["reason"]))
                return 1
            old = os.path.join(self.out, "round%d" % s["failed"])
            if os.path.exists(old):
                os.rename(old, "%s.failed-%d" % (old, time.time()))
            del s["failed"]
            s["rows"].pop()
            self.commit()
        else:
            self.tidy()
            self.commit()
        for number in range(s["round"] + 1, self.conf["rounds"] + 1):
            if not self.round(number):
                return 1
        passed = [r for r in s["rows"] if r["result"] == "pass"]
        want = self.conf["rounds"] + (1 if self.conf["fill"] else 0)
        print("pingpong: %d of %d rounds passed (%s)"
              % (len(passed), want, os.path.join(self.out, "rounds.tsv")))
        return 0 if len(passed) >= want else 1


def main():
    def number(low, high):
        def check(text):
            n = int(text)
            if not low <= n <= high:
                raise argparse.ArgumentTypeError("%d to %d" % (low, high))
            return n
        return check

    ap = argparse.ArgumentParser(prog="pingpong", allow_abbrev=False)
    ap.add_argument("--image")
    ap.add_argument("--version", choices=VERSIONS)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rounds", type=number(1, 10000))
    ap.add_argument("--seed", type=number(0, 1 << 40), default=1)
    ap.add_argument("--ops", type=number(3, 500), default=60)
    ap.add_argument("--fill", type=number(0, 90), default=70)
    ap.add_argument("--start", choices=("linux", "windows"), default="linux")
    ap.add_argument("--big-max", type=number(2, 1 << 20), default=0)
    ap.add_argument("--max-grow", type=number(4, 1 << 20), default=0)
    ap.add_argument("--tools", default=os.environ.get(
        "REFS_TOOLS", os.path.join(REPO, "userspace", "build")))
    ap.add_argument("--dry-windows", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--retry", action="store_true")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    conf_file = os.path.join(out, "config.json")
    tools = os.path.abspath(a.tools)
    if a.retry and not a.resume:
        ap.error("--retry needs --resume")
    if a.resume:
        if not os.path.exists(conf_file):
            ap.error("--resume: there is no run in %s" % out)
        conf = load(conf_file)
        for key, given in (("image", a.image and os.path.abspath(a.image)),
                           ("version", a.version)):
            if given and given != conf[key]:
                ap.error("--resume: the run in %s has %s %s"
                         % (out, key, conf[key]))
        conf["rounds"] = a.rounds or conf["rounds"]     # more rounds are fine
    else:
        if not (a.image and a.version and a.rounds):
            ap.error("--image, --version and --rounds are needed")
        if not os.path.isfile(a.image):
            ap.error("no such image: %s" % a.image)
        if os.path.exists(os.path.join(out, "state.json")):
            ap.error("%s holds a run already (--resume goes on with it)" % out)
        conf = {k: getattr(a, k) for k in
                ("version", "rounds", "seed", "ops", "fill", "start",
                 "big_max", "max_grow", "dry_windows", "keep")}
        conf["image"] = os.path.abspath(a.image)
    for t in ("refs-fuse", "refs-info", "refs-ls"):
        if not os.access(os.path.join(tools, t), os.X_OK):
            ap.error("%s is not in %s" % (t, tools))
    os.makedirs(out, exist_ok=True)
    lock = open(os.path.join(out, "lock"), "w", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        if e.errno not in (errno.EAGAIN, errno.EACCES):
            raise
        ap.error("another run works in %s" % out)
    save(conf_file, conf)
    conf["retry"] = a.retry

    def on_signal(signum, _):
        raise Stop(signum)
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, on_signal)
    try:
        return Volume(out, conf, tools).play()
    except Stop as e:
        print("pingpong: stopped by signal %s; --resume goes on" % e,
              file=sys.stderr)
        return 128 + e.args[0]


if __name__ == "__main__":
    sys.exit(main())
