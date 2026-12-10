#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write test lab, part B: step format v1, parser, generator and model.

Subcommands:

    step.py parse STEPFILE
    step.py gen --seed N --ops M --version {3.4,3.7,3.14} [--max-size BYTES]
    step.py model MANIFEST_BEFORE|- STEPFILE [--version V]

The format is defined in specs/029-write-test-lab/plan.md ("Part B").
Content convention (shared with the Windows executor): the bytes written by
an operation are ``labcontent.content(str(seed), key, offset, length)`` with
``key`` the volume-relative path at the time of the operation (no leading
slash, ``:<stream>`` appended for a named stream) and ``offset`` the offset
inside the file (for ``append``: the size before the append).
"""

import argparse
import datetime
import hashlib
import json
import os
import random
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "verify"))
import labcontent  # noqa: E402

VERSIONS = ("3.4", "3.7", "3.14")
CHUNK = 1 << 20


class StepError(Exception):
    """A step file does not follow format v1."""


class ModelError(Exception):
    """An operation is not valid on the modelled tree."""


# ---------------------------------------------------------------------------
# Step format
# ---------------------------------------------------------------------------

TIME_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d{1,9})?Z$")

# op -> (positional names, {key: (kind, required)}); kinds: int, bit, zero,
# time, pattern.  "seed" defaults to the step's seed when left out.
OPS = {
    "mkdir": (("path",), {}),
    "create": (("path",), {"size": ("int", True), "pattern": ("pattern", False),
                           "seed": ("int", False)}),
    "write": (("path",), {"off": ("int", True), "len": ("int", True),
                          "seed": ("int", False)}),
    "append": (("path",), {"len": ("int", True), "seed": ("int", False)}),
    "trunc": (("path",), {"size": ("int", True)}),
    "overwrite": (("path",), {"size": ("int", True), "seed": ("int", False)}),
    "rename": (("path", "dst"), {}),
    "link": (("path", "dst"), {}),
    "stream": (("path",), {"size": ("int", True), "seed": ("int", False)}),
    "sparse": (("path",), {"size": ("int", True), "zero": ("zero", True),
                           "seed": ("int", False)}),
    "setattr": (("path",), {"readonly": ("bit", True)}),
    "settime": (("path",), {"atime": ("time", False), "mtime": ("time", False)}),
    "delete": (("path",), {}),
    "rmdir": (("path",), {}),
    "fsync": (("path",), {}),
    "sync": ((), {}),
}
# ops whose path must / may carry a ":stream" suffix
STREAM_REQUIRED = {"stream"}
STREAM_ALLOWED = {"stream", "delete"}
# canonical key order on a step line
KEY_ORDER = ("size", "off", "len", "pattern", "zero", "readonly", "atime",
             "mtime", "seed")


def split_path(token, op, allow_stream):
    """Return (path, stream or None) after validating the syntax."""
    if "\0" in token or "\\" in token:
        raise StepError("bad character in path %r" % token)
    stream = None
    path = token
    if ":" in token:
        path, _, stream = token.partition(":")
        if not allow_stream:
            raise StepError("%s does not take a named stream: %r" % (op, token))
        if not stream or ":" in stream or "/" in stream:
            raise StepError("bad stream name in %r" % token)
    elif op in STREAM_REQUIRED:
        raise StepError("%s needs a path with a :stream name: %r" % (op, token))
    if not path.startswith("/"):
        raise StepError("path must be absolute: %r" % token)
    if path != "/":
        for comp in path[1:].split("/"):
            if comp in ("", ".", ".."):
                raise StepError("bad path component in %r" % token)
    return path, stream


def parse_int(text, name):
    if not re.fullmatch(r"\d+", text):
        raise StepError("%s must be a non-negative decimal integer: %r"
                        % (name, text))
    return int(text)


def parse_zero(text):
    ranges = []
    for part in text.split(";"):
        m = re.fullmatch(r"(\d+),(\d+)", part)
        if not m:
            raise StepError("zero must be off,len[;off,len...]: %r" % text)
        ranges.append([int(m.group(1)), int(m.group(2))])
    return ranges


def parse_time(text):
    """Return nanoseconds since the Unix epoch for an ISO 8601 UTC time."""
    m = TIME_RE.match(text)
    if not m:
        raise StepError("time must look like 2026-01-02T03:04:05Z: %r" % text)
    try:
        dt = datetime.datetime(*(int(x) for x in m.groups()[:6]),
                               tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise StepError("bad time %r: %s" % (text, e))
    frac = (m.group(7) or ".")[1:].ljust(9, "0")
    return int(dt.timestamp()) * 1_000_000_000 + int(frac)


def parse_line(tokens, default_seed):
    """Turn the tokens of one operation line into a normalised op dict."""
    name = tokens[0]
    if name not in OPS:
        raise StepError("unknown operation %r" % name)
    positional, keys = OPS[name]
    args = tokens[1:]
    if len(args) < len(positional):
        raise StepError("%s needs %d path argument(s)" % (name, len(positional)))
    op = {"op": name}
    stream = None
    for pname, token in zip(positional, args):
        allow = pname == "path" and name in STREAM_ALLOWED
        path, stream_part = split_path(token, name, allow)
        op[pname] = path
        if stream_part is not None:
            stream = stream_part
    if stream is not None:
        op["stream"] = stream
    for token in args[len(positional):]:
        key, eq, value = token.partition("=")
        if not eq or key not in keys:
            raise StepError("%s: unexpected argument %r" % (name, token))
        if key in op:
            raise StepError("%s: %s given twice" % (name, key))
        kind = keys[key][0]
        if kind == "int":
            op[key] = parse_int(value, key)
        elif kind == "bit":
            if value not in ("0", "1"):
                raise StepError("%s must be 0 or 1: %r" % (key, value))
            op[key] = int(value)
        elif kind == "zero":
            op[key] = parse_zero(value)
        elif kind == "time":
            parse_time(value)
            op[key] = value
        elif kind == "pattern":
            if value != "lab":
                raise StepError("only pattern=lab exists: %r" % value)
            op[key] = value
    for key, (kind, required) in keys.items():
        if key not in op:
            if required:
                raise StepError("%s: missing %s=" % (name, key))
            if key == "seed":
                op[key] = default_seed
            elif key == "pattern":
                op[key] = "lab"
    if name == "settime" and "atime" not in op and "mtime" not in op:
        raise StepError("settime needs atime= or mtime=")
    return op


def parse_text(text):
    """Parse a step file; return {"seed": n, "ops": [op, ...]}."""
    seed = None
    ops = []
    for number, raw in enumerate(text.splitlines(), 1):
        tokens = raw.split("#", 1)[0].split()
        if not tokens:
            continue
        try:
            if seed is None:
                if len(tokens) != 3 or tokens[:2] != ["step", "v1"] \
                        or not tokens[2].startswith("seed="):
                    raise StepError("first line must be 'step v1 seed=<n>'")
                seed = parse_int(tokens[2][5:], "seed")
                continue
            ops.append(parse_line(tokens, seed))
        except StepError as e:
            raise StepError("line %d: %s" % (number, e)) from None
    if seed is None:
        raise StepError("line 1: missing 'step v1 seed=<n>' header")
    return {"seed": seed, "ops": ops}


def op_path(op):
    """The path of an op as written (with :stream when it has one)."""
    return op["path"] + (":" + op["stream"] if "stream" in op else "")


def format_op(op):
    parts = [op["op"].ljust(7), op_path(op)] if "path" in op else [op["op"]]
    if "dst" in op:
        parts.append(op["dst"])
    for key in KEY_ORDER:
        if key in op:
            value = op[key]
            if key == "zero":
                value = ";".join("%d,%d" % (o, n) for o, n in value)
            parts.append("%s=%s" % (key, value))
    return " ".join(parts)


def format_step(step):
    lines = ["step v1 seed=%d" % step["seed"]]
    lines += [format_op(op) for op in step["ops"]]
    return "\n".join(lines) + "\n"


def read_step(path):
    with open(path, encoding="utf-8") as f:
        return parse_text(f.read())


# ---------------------------------------------------------------------------
# Content helpers
# ---------------------------------------------------------------------------

def key_of(path, stream=None):
    return path[1:] + (":" + stream if stream else "")


def stream_bytes(seed, path, off, length, stream=None):
    return labcontent.content(str(seed), key_of(path, stream), off, length)


class Blob:
    """File or stream data: real bytes, or only size and hash when unknown."""

    def __init__(self, buf=None, size=0, sha=None):
        self.buf = buf
        self._size = size
        self._sha = sha

    @property
    def size(self):
        return len(self.buf) if self.buf is not None else self._size

    def sha256(self):
        if self.buf is None:
            return self._sha
        return hashlib.sha256(self.buf).hexdigest()

    def _need_data(self):
        if self.buf is None:
            raise ModelError("content of the starting manifest is not "
                             "reproducible, cannot modify it")

    def write(self, off, data):
        self._need_data()
        if off > len(self.buf):
            self.buf.extend(bytes(off - len(self.buf)))
        self.buf[off:off + len(data)] = data

    def resize(self, size):
        self._need_data()
        if size < len(self.buf):
            del self.buf[size:]
        else:
            self.buf.extend(bytes(size - len(self.buf)))


# ---------------------------------------------------------------------------
# Per-version rules (hook points for Windows' time and link rules)
# ---------------------------------------------------------------------------

class Rules:
    """Version rules.  The base class is the POSIX-level model."""

    version = "posix"
    hard_links = True

    def before(self, model, op):
        """Called before an op is applied; raise ModelError to refuse it."""
        if op["op"] == "link" and not self.hard_links:
            raise ModelError("hard links do not exist on ReFS %s" % self.version)

    def after(self, model, op):
        """Called after an op was applied (times and USN rules go here)."""


TIME_FIELDS = ("creation", "write", "change", "access")
DIR_TIMES = ("write", "change", "access")


def touch(node, fields, state="set"):
    """Mark time fields of a node: "set" is sure to change, "any" may.

    "keep" is the start (unchanged since the step began), "new" a node
    the step created, "value:<time>" an explicit settime.  A sure change
    wins over an unknown one; a new node stays new.
    """
    for f in fields:
        old = node.times.get(f, "keep")
        if old == "new":
            continue
        if state == "set" or old == "keep":
            node.times[f] = state


class WindowsRules(Rules):
    """Windows' rules of one ReFS version (docs/format/write-side.md).

    Times (F-WR-028): create, delete, rename, move, mkdir and rmdir set the
    directory's last write, change and last access times (a move: both
    directories); rename and move set only the file's change time; data
    writes set last write and change, on 3.14 also last access; reads set
    nothing; no operation changes a creation time.  Change journal
    (F-WR-032): the reason sets per operation with one handle each.
    Everything the facts do not cover is "any" (times) or an unknown
    record list, never a guess.
    """

    data_sets_access = False

    @staticmethod
    def parent(model, path):
        return model.lookup(path.rpartition("/")[0] or "/")

    def before(self, model, op):
        super().before(model, op)
        if op["op"] == "rename":
            self._src_parent = self.parent(model, op["path"])
        if op["op"] == "sparse":
            self._sparse_new = not model._exists(op["path"])
        if op["op"] == "overwrite":
            self._old_size = model.lookup(op["path"]).blob.size

    def after(self, model, op):
        k, path = op["op"], op.get("path")
        data = ["write", "change"] + (["access"] if self.data_sets_access else [])
        if k in ("mkdir", "create"):
            node = model.lookup(path)
            node.times = {f: "new" for f in TIME_FIELDS}
            touch(self.parent(model, path), DIR_TIMES)
        elif k == "rmdir" or (k == "delete" and "stream" not in op):
            touch(self.parent(model, path), DIR_TIMES)
        elif k == "rename":
            touch(self._src_parent, DIR_TIMES)
            touch(self.parent(model, op["dst"]), DIR_TIMES)
            touch(model.lookup(op["dst"]), ["change"])
        elif k in ("write", "append", "trunc"):
            touch(model.lookup(path), data)
        elif k == "overwrite":
            # an empty file opened with truncate and left empty: not
            # covered (refs-fuse leaves it as it is)
            touch(model.lookup(path), data,
                  "set" if self._old_size or op["size"] else "any")
        elif k == "settime":
            node = model.lookup(path)
            for f, key in (("access", "atime"), ("write", "mtime")):
                if key in op:
                    node.times[f] = "value:" + op[key]
            touch(node, ["change"], "any")   # not covered by F-WR-028
        elif k == "sparse":
            node = model.lookup(path)
            if self._sparse_new:
                node.times = {f: "new" for f in TIME_FIELDS}
                touch(self.parent(model, path), DIR_TIMES)
            else:
                touch(node, data, "any")      # zeroing: not covered
        elif k == "link":
            touch(model.lookup(path), ["change"], "any")
            touch(self.parent(model, op["dst"]), DIR_TIMES, "any")
        elif k in ("stream", "setattr") or k == "delete":
            touch(model.lookup(path), TIME_FIELDS[1:], "any")
        model.usn.append(self.usn_records(model, op))

    @staticmethod
    def usn_records(model, op):
        """The records Windows writes for one operation (F-WR-032), or None
        where the facts have not seen the operation."""
        k, path = op["op"], op.get("path", "")
        name = path.rpartition("/")[2]

        def recs(rows, n=name):
            return [{"name": n, "reasons": r} for r in rows]

        if k == "mkdir":
            return recs([["FILE_CREATE"], ["FILE_CREATE", "CLOSE"]])
        if k == "create" and op["size"] > 0:
            return recs([["FILE_CREATE"], ["DATA_EXTEND", "FILE_CREATE"],
                         ["DATA_EXTEND", "FILE_CREATE", "CLOSE"]])
        if k == "append" and op["len"] > 0:
            return recs([["DATA_EXTEND"], ["DATA_EXTEND", "CLOSE"]])
        if k == "overwrite" and op["size"] > 0 and model.rules._old_size:
            # "rewrite (open with truncate, write)"
            return recs([["DATA_TRUNCATION"],
                         ["DATA_EXTEND", "DATA_TRUNCATION"],
                         ["DATA_EXTEND", "DATA_TRUNCATION", "CLOSE"]])
        if k == "rename" and (path.rpartition("/")[0] ==
                              op["dst"].rpartition("/")[0]):
            new = op["dst"].rpartition("/")[2]
            return (recs([["RENAME_OLD_NAME"]]) +
                    recs([["RENAME_NEW_NAME"], ["RENAME_NEW_NAME", "CLOSE"]],
                         new))
        if k == "rmdir" or (k == "delete" and "stream" not in op):
            return recs([["FILE_DELETE", "CLOSE"]])
        if k in ("fsync", "sync"):
            return []
        return None


class Rules34(WindowsRules):
    version = "3.4"
    hard_links = False


class Rules37(WindowsRules):
    version = "3.7"


class Rules314(WindowsRules):
    version = "3.14"
    data_sets_access = True


RULES = {"3.4": Rules34, "3.7": Rules37, "3.14": Rules314}


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------

class Node:
    def __init__(self, kind):
        self.kind = kind
        self.children = {} if kind == "dir" else None
        self.blob = Blob(bytearray()) if kind == "file" else None
        self.streams = {}
        self.readonly = False
        self.times = {}


class Model:
    """An in-memory tree that applies step operations."""

    def __init__(self, rules=None):
        self.rules = rules or Rules()
        self.root = Node("dir")
        self.usn = []       # per op: the expected records, or None

    # -- lookup
    def walk(self):
        """Yield (path, node) for every name, parents before children."""
        def rec(prefix, node):
            for name in sorted(node.children):
                child = node.children[name]
                path = prefix + "/" + name
                yield path, child
                if child.kind == "dir":
                    yield from rec(path, child)
        yield from rec("", self.root)

    def lookup(self, path):
        node = self.root
        if path == "/":
            return node
        for comp in path[1:].split("/"):
            if node.kind != "dir" or comp not in node.children:
                raise ModelError("no such path: %s" % path)
            node = node.children[comp]
        return node

    def split(self, path):
        """Return (parent dir node, name) of a path that is not the root."""
        if path == "/":
            raise ModelError("the root is not allowed here")
        parent, _, name = path.rpartition("/")
        node = self.lookup(parent or "/")
        if node.kind != "dir":
            raise ModelError("not a directory: %s" % (parent or "/"))
        return node, name

    def new_entry(self, path):
        parent, name = self.split(path)
        if name in parent.children:
            raise ModelError("already exists: %s" % path)
        return parent, name

    def writable_file(self, path):
        node = self.lookup(path)
        if node.kind != "file":
            raise ModelError("not a file: %s" % path)
        if node.readonly:
            raise ModelError("read-only file: %s" % path)
        return node

    # -- operations
    def apply(self, op):
        self.rules.before(self, op)
        getattr(self, "op_" + op["op"])(op)
        self.rules.after(self, op)

    def apply_step(self, step):
        for index, op in enumerate(step["ops"]):
            try:
                self.apply(op)
            except ModelError as e:
                raise ModelError("op %d (%s): %s" % (index, format_op(op), e))

    def op_mkdir(self, op):
        parent, name = self.new_entry(op["path"])
        parent.children[name] = Node("dir")

    def op_create(self, op):
        parent, name = self.new_entry(op["path"])
        node = Node("file")
        node.blob.write(0, stream_bytes(op["seed"], op["path"], 0, op["size"]))
        parent.children[name] = node

    def op_write(self, op):
        node = self.writable_file(op["path"])
        node.blob.write(op["off"], stream_bytes(
            op["seed"], op["path"], op["off"], op["len"]))

    def op_append(self, op):
        node = self.writable_file(op["path"])
        off = node.blob.size
        node.blob.write(off, stream_bytes(op["seed"], op["path"], off, op["len"]))

    def op_trunc(self, op):
        self.writable_file(op["path"]).blob.resize(op["size"])

    def op_overwrite(self, op):
        # open with O_TRUNC, write the new content: no old byte stays
        self.writable_file(op["path"]).blob = Blob(bytearray(stream_bytes(
            op["seed"], op["path"], 0, op["size"])))

    def op_sparse(self, op):
        size = op["size"]
        for off, length in op["zero"]:
            if off + length > size:
                raise ModelError("zero range beyond the size")
        try:
            node = self.writable_file(op["path"])
            node.blob.resize(size)
        except ModelError:
            if op["path"] != "/" and self._exists(op["path"]):
                raise
            parent, name = self.new_entry(op["path"])
            node = Node("file")
            node.blob.write(0, stream_bytes(op["seed"], op["path"], 0, size))
            parent.children[name] = node
        for off, length in op["zero"]:
            node.blob.write(off, bytes(length))

    def _exists(self, path):
        try:
            self.lookup(path)
            return True
        except ModelError:
            return False

    def op_stream(self, op):
        node = self.writable_file(op["path"])
        name = op["stream"]
        node.streams[name] = Blob(bytearray(stream_bytes(
            op["seed"], op["path"], 0, op["size"], name)))

    def op_rename(self, op):
        src, dst = op["path"], op["dst"]
        if src == dst:
            return
        sparent, sname = self.split(src)
        if sname not in sparent.children:
            raise ModelError("no such path: %s" % src)
        node = sparent.children[sname]
        # a read-only file may be renamed and moved, the attribute kept;
        # a read-only target is not replaced (F-WR-120)
        if node.kind == "dir" and dst.startswith(src + "/"):
            raise ModelError("cannot move a directory into itself")
        dparent, dname = self.split(dst)
        old = dparent.children.get(dname)
        if old is node:
            return
        if old is not None:
            if old.kind != node.kind:
                raise ModelError("type mismatch replacing %s" % dst)
            if old.kind == "dir" and old.children:
                raise ModelError("directory not empty: %s" % dst)
            if old.kind == "file" and old.readonly:
                raise ModelError("read-only file: %s" % dst)
        del sparent.children[sname]
        dparent.children[dname] = node

    def op_link(self, op):
        node = self.lookup(op["path"])
        if node.kind != "file":
            raise ModelError("hard links need a file: %s" % op["path"])
        parent, name = self.new_entry(op["dst"])
        parent.children[name] = node

    def op_setattr(self, op):
        node = self.lookup(op["path"])
        if node.kind != "file":
            raise ModelError("readonly is modelled for files only")
        node.readonly = bool(op["readonly"])

    def op_settime(self, op):
        # Windows answers EACCES for the time change of a read-only file
        # (the attribute is shared by all hard links of the file)
        node = self.lookup(op["path"])
        if node.kind == "file" and node.readonly:
            raise ModelError("read-only file: %s" % op["path"])

    def op_delete(self, op):
        path = op["path"]
        parent, name = self.split(path)
        if name not in parent.children:
            raise ModelError("no such path: %s" % path)
        node = parent.children[name]
        if node.kind != "file":
            raise ModelError("is a directory: %s" % path)
        if node.readonly:
            raise ModelError("read-only file: %s" % path)
        if "stream" in op:
            if op["stream"] not in node.streams:
                raise ModelError("no such stream: %s" % op_path(op))
            del node.streams[op["stream"]]
        else:
            del parent.children[name]

    def op_rmdir(self, op):
        parent, name = self.split(op["path"])
        node = parent.children.get(name)
        if node is None or node.kind != "dir":
            raise ModelError("not a directory: %s" % op["path"])
        if node.children:
            raise ModelError("directory not empty: %s" % op["path"])
        del parent.children[name]

    def op_fsync(self, op):
        self.lookup(op["path"])

    def op_sync(self, op):
        pass

    # -- export
    def manifest(self):
        return build_manifest(self.entries(), "w20-model")

    def entries(self):
        counts = {}
        for _, node in self.walk():
            counts[id(node)] = counts.get(id(node), 0) + 1
        groups = {}
        out = []
        for path, node in self.walk():
            if node.kind == "dir":
                out.append(make_entry(path[1:], "dir", 0, None, [], False, 1, None))
                self._times(out[-1], node)
                continue
            group = None
            if counts[id(node)] > 1:
                group = groups.setdefault(id(node), "g%d" % (len(groups) + 1))
            streams = [{"name": n, "type": "$DATA", "size": b.size,
                        "sha256": b.sha256()}
                       for n, b in sorted(node.streams.items())]
            out.append(make_entry(path[1:], "file", node.blob.size,
                                  node.blob.sha256(), streams, node.readonly,
                                  counts[id(node)], group))
            self._times(out[-1], node)
        return out

    def _times(self, entry, node):
        """Expected times (Windows rules only): per field keep, set, any,
        new or value:<time>; the root directory is entry ""."""
        if isinstance(self.rules, WindowsRules):
            entry["times_expected"] = {f: node.times.get(f, "keep")
                                       for f in TIME_FIELDS}

    def root_times(self):
        return {f: self.root.times.get(f, "keep") for f in TIME_FIELDS}


def make_entry(path, kind, size, sha, streams, readonly, link_count, group):
    return {"path": path, "type": kind, "size": size, "sha256": sha,
            "streams": streams,
            "attributes": ["readonly"] if readonly else [],
            "link_count": link_count, "hardlink_group": group}


def build_manifest(entries, generator):
    return {"schema": 1, "generator": generator,
            "content": "linux-refs-lab-v1",
            "entries": sorted(entries, key=lambda e: e["path"])}


def regroup(entries):
    """Rename link groups g1, g2... in path order (names are not stable)."""
    names = {}
    for e in sorted(entries, key=lambda x: x["path"]):
        g = e.get("hardlink_group")
        if g is not None:
            names.setdefault(g, "g%d" % (len(names) + 1))
    return names


def compare_manifests(want, got, ignore_streams=False):
    """Compare the POSIX-level subset; return a list of difference lines."""
    def view(man):
        names = regroup(man["entries"])
        members = {}
        for e in man["entries"]:
            if e.get("hardlink_group") is not None:
                members.setdefault(e["hardlink_group"], []).append(e["path"])
        table = {}
        for e in man["entries"]:
            g = e.get("hardlink_group")
            table[e["path"]] = {
                "type": e["type"], "size": e["size"], "sha256": e["sha256"],
                "readonly": "readonly" in e.get("attributes", []),
                "link_count": e.get("link_count", 1),
                "links": sorted(members[g]) if g is not None else None,
            }
            if not ignore_streams:
                table[e["path"]]["streams"] = [
                    (s["name"], s["size"], s["sha256"])
                    for s in e.get("streams", [])]
        return table

    a, b = view(want), view(got)
    diffs = []
    for path in sorted(set(a) | set(b)):
        if path not in a:
            diffs.append("extra: %s" % path)
        elif path not in b:
            diffs.append("missing: %s" % path)
        elif a[path] != b[path]:
            for field in sorted(a[path]):
                if a[path][field] != b[path][field]:
                    diffs.append("%s %s: want %r, got %r"
                                 % (path, field, a[path][field], b[path][field]))
    return diffs


MAX_OPAQUE_REGEN = 64 << 20


def load_manifest(path, rules=None):
    """Build a Model from a manifest (``-`` is an empty volume).

    Data is regenerated from the lab content stream with the manifest's seed
    and the entry path; when the hash does not match, the data stays unknown
    (size and hash only) and ops that need the bytes are refused.
    """
    model = Model(rules)
    if path == "-":
        return model
    with open(path, encoding="utf-8") as f:
        man = json.load(f)
    seed = man.get("seed")
    excluded = set(man.get("excluded", []))
    groups = {}

    def blob(size, sha, key):
        if seed is not None and size <= MAX_OPAQUE_REGEN:
            data = labcontent.content(str(seed), key, 0, size)
            if hashlib.sha256(data).hexdigest() == sha:
                return Blob(bytearray(data))
        return Blob(None, size, sha)

    for e in sorted(man["entries"], key=lambda x: x["path"]):
        if e["path"].split("/")[0] in excluded:
            continue
        full = "/" + e["path"]
        parent, name = model.new_entry(full)
        if e["type"] == "dir":
            parent.children[name] = Node("dir")
            continue
        if e["type"] != "file":
            raise ModelError("unsupported entry type %r at %s" % (e["type"], full))
        group = e.get("hardlink_group")
        if group is not None and group in groups:
            parent.children[name] = groups[group]
            continue
        node = Node("file")
        node.blob = blob(e["size"], e["sha256"], e["path"])
        node.readonly = "readonly" in e.get("attributes", [])
        for s in e.get("streams", []):
            if s.get("type", "$DATA") == "$DATA":
                node.streams[s["name"]] = blob(
                    s["size"], s["sha256"], e["path"] + ":" + s["name"])
        parent.children[name] = node
        if group is not None:
            groups[group] = node
    return model


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------

WEIGHTS = (("mkdir", 8), ("create", 18), ("write", 14), ("append", 8),
           ("trunc", 7), ("rename", 8), ("link", 6), ("stream", 6),
           ("sparse", 5), ("setattr", 4), ("settime", 4), ("delete", 8),
           ("rmdir", 3), ("fsync", 4), ("sync", 2), ("overwrite", 6))
MAX_DEPTH = 3


class Generator:
    def __init__(self, seed, version, max_size, overwrite=True):
        self.overwrite = overwrite
        self.rng = random.Random(seed)
        self.seed = seed
        self.max_size = max_size
        self.model = Model(RULES[version]())
        self.counter = 0

    def name(self, prefix):
        self.counter += 1
        return "%s%d" % (prefix, self.counter)

    def content_seed(self):
        return self.rng.randrange(1, 1_000_000)

    def dirs(self):
        out = ["/"]
        out += [p for p, n in self.model.walk() if n.kind == "dir"]
        return [d for d in out if d.count("/") <= MAX_DEPTH - 1 or d == "/"]

    def files(self, writable=False):
        return [p for p, n in self.model.walk()
                if n.kind == "file" and not (writable and n.readonly)]

    def new_path(self, prefix):
        parent = self.rng.choice(self.dirs())
        return (parent.rstrip("/") + "/" + self.name(prefix))

    def size(self, top=None):
        top = self.max_size if top is None else min(top, self.max_size)
        r = self.rng.random()
        if r < 0.15:
            return 0
        if r < 0.55:
            return self.rng.randrange(1, min(4096, top) + 1) if top else 0
        return self.rng.randrange(0, top + 1)

    def pick(self, items):
        return self.rng.choice(items) if items else None

    def timestamp(self):
        base = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
        secs = self.rng.randrange(0, 10 * 365 * 86400)
        t = base + datetime.timedelta(seconds=secs)
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")

    def build(self, kind):
        rng = self.rng
        m = self.model
        if kind == "mkdir":
            return {"op": "mkdir", "path": self.new_path("d")}
        if kind == "create":
            return {"op": "create", "path": self.new_path("f"),
                    "size": self.size(), "pattern": "lab",
                    "seed": self.content_seed()}
        if kind in ("write", "append", "trunc", "overwrite", "stream",
                    "setattr"):
            files = self.files(writable=(kind != "setattr"))
            path = self.pick(files)
            if path is None:
                return None
            node = m.lookup(path)
            size = node.blob.size
            if kind == "write":
                off = rng.randrange(0, size + 1)
                if rng.random() < 0.1:
                    off += rng.randrange(0, 4097)
                length = rng.randrange(1, 8193)
                length = min(length, self.max_size - off)
                if length < 1:
                    return None
                return {"op": "write", "path": path, "off": off, "len": length,
                        "seed": self.content_seed()}
            if kind == "append":
                length = min(rng.randrange(1, 8193), self.max_size - size)
                if length < 1:
                    return None
                return {"op": "append", "path": path, "len": length,
                        "seed": self.content_seed()}
            if kind == "trunc":
                return {"op": "trunc", "path": path,
                        "size": self.size(size * 2 + 4096)}
            if kind == "overwrite":
                return {"op": "overwrite", "path": path, "size": self.size(),
                        "seed": self.content_seed()}
            if kind == "stream":
                return {"op": "stream", "path": path,
                        "stream": "s%d" % rng.randrange(1, 4),
                        "size": self.size(65536), "seed": self.content_seed()}
            return {"op": "setattr", "path": path,
                    "readonly": 0 if node.readonly else 1}
        if kind == "rename":
            src = self.pick([p for p, _ in m.walk()])
            if src is None:
                return None
            node = m.lookup(src)
            if rng.random() < 0.15:
                same = [p for p, n in m.walk() if n.kind == node.kind
                        and n is not node and p != src
                        and not (n.kind == "file" and n.readonly)]
                dst = self.pick(same)
            else:
                dst = self.new_path("d" if node.kind == "dir" else "f")
            if dst is None:
                return None
            return {"op": "rename", "path": src, "dst": dst}
        if kind == "link":
            src = self.pick(self.files())
            if src is None:
                return None
            return {"op": "link", "path": src, "dst": self.new_path("l")}
        if kind == "sparse":
            if rng.random() < 0.5:
                path = self.new_path("f")
            else:
                path = self.pick(self.files(writable=True))
                if path is None:
                    return None
            size = rng.randrange(4096, self.max_size + 1) \
                if self.max_size >= 4096 else self.max_size
            if size < 1:
                return None
            zero = []
            for _ in range(rng.randrange(1, 3)):
                off = rng.randrange(0, size)
                zero.append([off, rng.randrange(1, min(size - off, 65536) + 1)])
            return {"op": "sparse", "path": path, "size": size, "zero": zero,
                    "seed": self.content_seed()}
        if kind == "settime":
            path = self.pick(["/"] + [p for p, n in m.walk()
                                      if not (n.kind == "file" and n.readonly)])
            op = {"op": "settime", "path": path, "mtime": self.timestamp()}
            if rng.random() < 0.4:
                op["atime"] = self.timestamp()
            return op
        if kind == "delete":
            files = self.files(writable=True)
            path = self.pick(files)
            if path is None:
                return None
            streams = sorted(m.lookup(path).streams)
            if streams and rng.random() < 0.3:
                return {"op": "delete", "path": path,
                        "stream": rng.choice(streams)}
            return {"op": "delete", "path": path}
        if kind == "rmdir":
            empty = [p for p, n in m.walk() if n.kind == "dir" and not n.children]
            path = self.pick(empty)
            return {"op": "rmdir", "path": path} if path else None
        if kind == "fsync":
            path = self.pick(["/"] + [p for p, _ in m.walk()])
            return {"op": "fsync", "path": path}
        return {"op": "sync"}

    def run(self, count):
        kinds = [k for k, w in WEIGHTS for _ in range(w)
                 if (k != "link" or self.model.rules.hard_links) and
                 (k != "overwrite" or self.overwrite)]
        ops = []
        for _ in range(count * 200):
            if len(ops) == count:
                break
            op = self.build(self.rng.choice(kinds))
            if op is None:
                continue
            try:
                self.model.apply(op)
            except ModelError:
                continue
            ops.append(op)
        if len(ops) != count:
            raise StepError("could not generate %d valid operations" % count)
        return {"seed": self.seed, "ops": ops}


def gen_step(seed, count, version, max_size=1 << 20, prefix=None,
             overwrite=True):
    """A random valid step. With @prefix (a folder name) every path lies
    below "/<prefix>", which the step creates first: steps of a sequence
    then never meet each other's names, and the model of a volume whose
    older files it cannot regenerate still holds (they are not touched).
    Without @overwrite a seed gives the step it gave before the overwrite
    operation was added (the fuzz corpus replays those)."""
    step = Generator(seed, version, max_size, overwrite).run(count)
    if not prefix:
        return step
    if "/" in prefix or prefix in (".", "..") or not prefix:
        raise StepError("--prefix must be one folder name")
    top = "/" + prefix

    def moved(path):
        return top if path == "/" else top + path

    ops = [{"op": "mkdir", "path": top}]
    for op in step["ops"]:
        op = dict(op)
        for key in ("path", "dst"):
            if key in op:
                op[key] = moved(op[key])
        ops.append(op)
    step["ops"] = ops
    return step


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse", help="validate a step file, print JSON")
    p.add_argument("stepfile")
    g = sub.add_parser("gen", help="generate a random valid step")
    g.add_argument("--seed", type=int, required=True)
    g.add_argument("--ops", type=int, required=True)
    g.add_argument("--version", choices=VERSIONS, required=True)
    g.add_argument("--max-size", type=int, default=1 << 20)
    g.add_argument("--prefix", help="every path below this new top folder")
    g.add_argument("--no-overwrite", action="store_true",
                   help="no overwrite operation: a seed's step as before "
                        "it was added (the fuzz corpus)")
    m = sub.add_parser("model", help="expected manifest after a step")
    m.add_argument("manifest_before")
    m.add_argument("stepfile")
    m.add_argument("--version", choices=VERSIONS, default="3.14")
    m.add_argument("--usn", metavar="OUT",
                   help="write the expected change journal records per op "
                        "(null where the facts have not seen the op)")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "parse":
            json.dump(read_step(args.stepfile), sys.stdout, indent=1)
            print()
        elif args.cmd == "gen":
            sys.stdout.write(format_step(
                gen_step(args.seed, args.ops, args.version, args.max_size,
                         args.prefix, not args.no_overwrite)))
        else:
            step = read_step(args.stepfile)
            model = load_manifest(args.manifest_before, RULES[args.version]())
            model.apply_step(step)
            man = model.manifest()
            if isinstance(model.rules, WindowsRules):
                man["root_times_expected"] = model.root_times()
            json.dump(man, sys.stdout, indent=1)
            print()
            if args.usn:
                with open(args.usn, "w", encoding="utf-8") as f:
                    json.dump([{"op": i, "records": r}
                               for i, r in enumerate(model.usn)], f, indent=1)
                    f.write("\n")
    except (StepError, ModelError) as e:
        print("step.py: %s" % e, file=sys.stderr)
        return 1
    except OSError as e:
        print("step.py: %s" % e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
