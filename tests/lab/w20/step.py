#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write test lab, part B: step formats v1 and v2, parser, generator and model.

Subcommands:

    step.py parse STEPFILE
    step.py gen --seed N --ops M --version {3.1,...,3.14} [--max-size BYTES]
                [--format v1|v2] [--profile P] [--refuse SHARE]
    step.py model MANIFEST_BEFORE|- STEPFILE [--version V]

Format v1 is defined in specs/029-write-test-lab/plan.md ("Part B"); v2 (spec
044 FR-001 to FR-004, Linux only) is a superset: the header ``step v2
seed=<n> gen=<generator version>``, the operations move, extend, falloc,
attrib, hold, close, commit, symlink and mknod, ``via=<handle>`` on write,
append, trunc, extend and falloc, and ``expect=<errno>`` on any line (the
refusal the model predicts).  ``gen`` writes v1 unless ``--format v2``.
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
# versions the generator and the model know beyond those (spec 046: 3.1,
# 3.2 and 3.3 take 3.4's rules); not in the default sets, which mkfs.refs
# makes
EXTRA_VERSIONS = ("3.1", "3.2", "3.3")
CHUNK = 1 << 20


class StepError(Exception):
    """A step file does not follow format v1 or v2."""


class ModelError(Exception):
    """An operation is not valid on the modelled tree."""


# The refusals the model knows (spec 044 FR-003, T003): rule -> (errno,
# the requirement it rests on).  Every refused operation leaves the tree as
# it was; the executors must answer the errno and change nothing.
REFUSALS = {
    "noent": ("ENOENT", "POSIX: no such name (034 FR-007: checked before "
                        "any change)"),
    "notdir": ("ENOTDIR", "POSIX: a path component or an rmdir target is "
                          "not a folder"),
    "isdir": ("EISDIR", "POSIX: a file operation on a folder"),
    "exists": ("EEXIST", "POSIX: the new name exists (034)"),
    "noreplace": ("EEXIST", "renameat2 RENAME_NOREPLACE onto an existing "
                            "name"),
    "notempty": ("ENOTEMPTY", "POSIX, 034: rmdir of, or a rename over, a "
                              "folder that is not empty"),
    "intoself": ("EINVAL", "POSIX: a folder moved into itself"),
    "exchange": ("EINVAL", "034: RENAME_EXCHANGE is refused"),
    "badname": ("EINVAL", "034 FR-010 (owner 2026-12-06): a name Win32 "
                          "cannot open"),
    "ro_write": ("EPERM", "037 FR-014, F-WR-120: a file with the read-only "
                          "attribute is not changed"),
    "ro_delete": ("EPERM", "F-WR-120: the delete of a read-only file"),
    "ro_target": ("EPERM", "F-WR-120: a rename over a read-only file"),
    "link34": ("EPERM", "F-WR-125: ReFS 3.4 has no hard links"),
    "link_dir": ("EPERM", "POSIX: a hard link to a folder"),
    "busy_hidden": ("EBUSY", "034 FR-027, F-WR-082: the hidden name of an "
                             "open unlinked file"),
    "busy_open": ("EBUSY", "034 (owner 2026-12-06): a rename over an open "
                           "file"),
    "special": ("EOPNOTSUPP", "051 FR-011 to FR-013: symlinks and special "
                              "files only on 3.4, 3.7 and 3.14"),
    "nodata": ("ENODATA", "POSIX removexattr: the delete of a named stream "
                          "the file does not have (037 FR-012)"),
}


class Refused(ModelError):
    """An operation the rules refuse: ``errno`` and ``rule`` say why."""

    def __init__(self, rule, detail=""):
        self.rule = rule
        self.errno = REFUSALS[rule][0]
        super().__init__("%s (%s)%s" % (self.errno, rule,
                                        ": " + detail if detail else ""))


# Generator version of format v2 (the gen= of its header): raised on every
# change of the v2 generator's choices, so a seed names one step (FR-016)
GEN_VERSION = 3     # 2: the nodata refusals (2026-12-10); 3: symlink,
#                     mknod and punch valid on 3.4, 3.7 and 3.14 (2026-12-17)
# the errno names expect= takes (EOPNOTSUPP and ENOTSUP are one number)
EXPECT_NAMES = sorted({e for e, _ in REFUSALS.values()} | {"ENOSPC"})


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
# format v2 only (spec 044 FR-001, FR-004)
OPS_V2 = {
    "move": (("path", "dst"), {"noreplace": ("bit", False),
                               "exchange": ("bit", False)}),
    "extend": (("path",), {"size": ("int", True)}),
    "falloc": (("path",), {"size": ("int", True), "punch": ("bit", False)}),
    "attrib": (("path",), {"bits": ("int", True)}),
    "hold": (("path",), {"h": ("int", True)}),
    "close": ((), {"h": ("int", True)}),
    "commit": ((), {}),
    "symlink": (("path",), {}),
    "mknod": (("path",), {}),
}
# v2: the operations that may act through a held handle
VIA_OPS = {"write", "append", "trunc", "extend", "falloc"}
# ops whose path must / may carry a ":stream" suffix
STREAM_REQUIRED = {"stream"}
STREAM_ALLOWED = {"stream", "delete"}
# canonical key order on a step line
KEY_ORDER = ("size", "off", "len", "pattern", "zero", "readonly", "atime",
             "mtime", "bits", "noreplace", "exchange", "punch", "h", "via",
             "seed", "expect")
# the bits attrib may set (034 FR-029, F-WR-063): read-only, hidden,
# system, archive
ATTRIB_BITS = 0x27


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


def parse_line(tokens, default_seed, v2=False):
    """Turn the tokens of one operation line into a normalised op dict."""
    name = tokens[0]
    if name in OPS:
        positional, keys = OPS[name]
    elif v2 and name in OPS_V2:
        positional, keys = OPS_V2[name]
    else:
        raise StepError("unknown operation %r" % name)
    if v2:
        keys = dict(keys)
        keys["expect"] = ("errno", False)
        if name in VIA_OPS:
            keys["via"] = ("int", False)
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
        elif kind == "errno":
            if value not in EXPECT_NAMES:
                raise StepError("expect must be one of %s: %r"
                                % (", ".join(EXPECT_NAMES), value))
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
    if name == "attrib" and op["bits"] & ~ATTRIB_BITS:
        raise StepError("attrib bits= takes only 0x%x" % ATTRIB_BITS)
    return op


def parse_text(text):
    """Parse a step file; return {"seed": n, "ops": [op, ...]} with
    "format" ("v1" or "v2") and, for v2, "gen"."""
    seed = None
    fmt = gen = None
    ops = []
    for number, raw in enumerate(text.splitlines(), 1):
        tokens = raw.split("#", 1)[0].split()
        if not tokens:
            continue
        try:
            if seed is None:
                if len(tokens) == 3 and tokens[:2] == ["step", "v1"] \
                        and tokens[2].startswith("seed="):
                    fmt = "v1"
                elif len(tokens) == 4 and tokens[:2] == ["step", "v2"] \
                        and tokens[2].startswith("seed=") \
                        and tokens[3].startswith("gen="):
                    fmt = "v2"
                    gen = parse_int(tokens[3][4:], "gen")
                else:
                    raise StepError("first line must be 'step v1 seed=<n>' "
                                    "or 'step v2 seed=<n> gen=<n>'")
                seed = parse_int(tokens[2][5:], "seed")
                continue
            ops.append(parse_line(tokens, seed, fmt == "v2"))
        except StepError as e:
            raise StepError("line %d: %s" % (number, e)) from None
    if seed is None:
        raise StepError("line 1: missing 'step v1 seed=<n>' header")
    step = {"seed": seed, "ops": ops, "format": fmt}
    if fmt == "v2":
        step["gen"] = gen
    return step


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


def is_v2(step):
    return step.get("format") == "v2"


def format_step(step):
    if is_v2(step):
        lines = ["step v2 seed=%d gen=%d" % (step["seed"],
                                              step.get("gen", GEN_VERSION))]
    else:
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
        self._cache = None

    @property
    def size(self):
        return len(self.buf) if self.buf is not None else self._size

    def sha256(self):
        if self.buf is None:
            return self._sha
        if self._cache is None:
            self._cache = hashlib.sha256(self.buf).hexdigest()
        return self._cache

    def _need_data(self):
        if self.buf is None:
            raise ModelError("content of the starting manifest is not "
                             "reproducible, cannot modify it")

    def write(self, off, data):
        self._need_data()
        self._cache = None
        if off > len(self.buf):
            self.buf.extend(bytes(off - len(self.buf)))
        self.buf[off:off + len(data)] = data

    def resize(self, size):
        self._need_data()
        self._cache = None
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
    # symlink and mknod make entries (spec 051 FR-011 to FR-013): 3.4,
    # 3.7 and 3.14; refs_wns refuses them with EOPNOTSUPP on 3.1 to 3.3
    specials = True
    # the writer refuses mkdir and rmdir on the version: the v2 generator
    # does not make them (3.1 and 3.2 until F-WR-131 W-2b, W-4b; none now)
    no_mkdir = False

    def before(self, model, op):
        """Called before an op is applied; raise ModelError to refuse it."""
        # the link of a version without hard links: op_link() (after the
        # checks of its names, as the VFS makes them first)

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
        # a value an earlier settime gave may be changed again
        if state == "set" or old == "keep" or old.startswith("value:"):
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
        if op["op"] in ("rename", "move"):
            self._src_parent = self.parent(model, op["path"])
        if op["op"] == "sparse":
            self._sparse_new = not model._exists(op["path"])
        if op["op"] == "overwrite":
            node = model.lookup(op["path"])
            self._old_size = node.blob.size if node.blob is not None else 0

    def after(self, model, op):
        k, path = op["op"], op.get("path")
        data = ["write", "change"] + (["access"] if self.data_sets_access else [])
        if k in ("mkdir", "create"):
            node = model.lookup(path)
            node.times = {f: "new" for f in TIME_FIELDS}
            touch(self.parent(model, path), DIR_TIMES)
        elif k == "rmdir" or (k == "delete" and "stream" not in op):
            # a held file's delete waits for its last close (F-WR-082)
            touch(self.parent(model, path), DIR_TIMES,
                  "any" if model.last_node is not None and
                  model.last_node.pending else "set")
        elif k in ("rename", "move"):
            if model.last_node is None:     # the same file: nothing done
                return
            touch(self._src_parent, DIR_TIMES)
            touch(self.parent(model, op["dst"]), DIR_TIMES)
            # a folder's own change time: 3.14 sets it on a rename, 3.4
            # and 3.7 keep it (Q-103 part 6, F-WR-113), a move keeps it
            # (F-WR-114): "any" (seen once a commit falls between a folder
            # rename and a later change of it, as on 3.1/3.2, spec 046)
            dst = model.lookup(op["dst"])
            touch(dst, ["change"], "any" if dst.kind == "dir" else "set")
        elif k in ("write", "append", "trunc", "extend"):
            touch(model.last_node, data)
        elif k == "falloc":
            touch(model.last_node, data, "any")    # not covered by F-WR-028
        elif k == "attrib":
            touch(model.last_node, TIME_FIELDS[1:], "any")
        elif k == "close":
            if model.last_parent is not None:   # the delete at the close
                touch(model.last_parent, DIR_TIMES, "any")
        elif k in ("hold", "commit"):
            pass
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
        if k in ("fsync", "sync", "commit", "hold"):
            return []
        return None


class Rules34(WindowsRules):
    version = "3.4"
    hard_links = False


class Rules33(Rules34):
    """3.3 (Windows 10 1709): 3.4's rows, rules and refusals (F-WR-087,
    F-WR-127; spec 046 FR-021); no symlinks or special files (051)."""
    version = "3.3"
    specials = False


class Rules32(Rules34):
    """3.2 (Windows 10 1703): 3.4's rows, rules and refusals (F-WR-087
    "Equal to 3.4 on all three"; F-WR-131 for mkdir, rmdir, record leaf
    splits, a move back and a replace across folders).  The writer refuses
    the shapes the facts do not cover yet with EOPNOTSUPP (a moved file moving on into a third
    folder W-4c, an index page split of a record), which the harness counts as not
    supported yet.  No symlinks or special files (051)."""
    version = "3.2"
    specials = False


class Rules31(Rules32):
    """3.1 (Server 2016): as 3.2; the pinned bits 0x80000/0x100000 are
    refused (F-WR-087 "3.1 only"), which attrib's bits never reach."""
    version = "3.1"


class Rules37(WindowsRules):
    version = "3.7"


class Rules314(WindowsRules):
    version = "3.14"
    data_sets_access = True


class Rules37u(Rules37):
    """3.4 upgraded to 3.7 by Windows (boot sector flag 0x20 clear): 3.4's
    link rule, F-WR-125 (spec 045)."""
    hard_links = False


class Rules314u(Rules314):
    """3.4 upgraded to 3.14 by Windows: as Rules37u."""
    hard_links = False


RULES = {"3.1": Rules31, "3.2": Rules32, "3.3": Rules33, "3.4": Rules34,
         "3.7": Rules37, "3.14": Rules314, "3.7u": Rules37u,
         "3.14u": Rules314u}
# the rule sets of upgraded volumes and the version they report
UPGRADED = {"3.7u": "3.7", "3.14u": "3.14"}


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
        # v2: the hidden and system attribute bits attrib sets (F-WR-063)
        self.hidden = False
        self.system = False
        self.times = {}
        # v2: handles that hold the file open; its name while a delete
        # waits for the last close (F-WR-082): (parent node, name)
        self.holds = 0
        self.pending = None


BAD_CHARS = set('\\/:*?"<>|')
DEVICE_NAMES = {"CON", "PRN", "AUX", "NUL"} | \
    {"COM%d" % i for i in range(1, 10)} | {"LPT%d" % i for i in range(1, 10)}


def bad_name(name):
    """A name Win32 cannot open (034 FR-010, refs_wname_check())."""
    if any(ord(c) < 0x20 or c in BAD_CHARS for c in name):
        return True
    if name.endswith(".") or name.endswith(" "):
        return True
    return name.split(".", 1)[0].upper() in DEVICE_NAMES


class Model:
    """An in-memory tree that applies step operations.

    ``apply`` raises ``Refused`` (with the errno and rule) for an operation
    the rules refuse and ModelError for one that is not valid at all; both
    before any change.  ``refusal`` runs the same checks without applying
    (spec 044 FR-003, FR-013).  A file deleted while a handle holds it
    keeps its name in the tree, hidden from paths, until the last close
    (F-WR-082): the manifest lists it, as the volume does.
    """

    def __init__(self, rules=None):
        self.rules = rules or Rules()
        self.root = Node("dir")
        self.usn = []       # per op: the expected records, or None
        self.handles = {}   # v2: handle number -> node
        self.dry = False
        self.last_node = None
        self.last_parent = None
        self.last_rule = None

    # -- lookup
    def walk(self, hidden=True):
        """Yield (path, node) for every name, parents before children;
        without ``hidden`` the names of pending deletes are left out."""
        def rec(prefix, node):
            for name in sorted(node.children):
                child = node.children[name]
                if not hidden and child.pending is not None:
                    continue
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
            if node.kind != "dir":
                raise Refused("notdir", path)
            if comp not in node.children or \
                    node.children[comp].pending is not None:
                raise Refused("noent", path)
            node = node.children[comp]
        return node

    def split(self, path):
        """Return (parent dir node, name) of a path that is not the root."""
        if path == "/":
            raise ModelError("the root is not allowed here")
        parent, _, name = path.rpartition("/")
        node = self.lookup(parent or "/")
        if node.kind != "dir":
            raise Refused("notdir", parent or "/")
        return node, name

    def child(self, parent, name):
        """A visible child, or None."""
        node = parent.children.get(name)
        return None if node is None or node.pending is not None else node

    def new_entry(self, path, check_name=True):
        parent, name = self.split(path)
        old = parent.children.get(name)
        if old is not None and old.pending is not None:
            raise Refused("busy_hidden", path)
        if old is not None:
            raise Refused("exists", path)
        if check_name and bad_name(name):
            raise Refused("badname", path)
        return parent, name

    def writable_file(self, path):
        node = self.lookup(path)
        if node.kind != "file":
            raise Refused("isdir", path)
        if node.readonly:
            raise Refused("ro_write", path)
        return node

    def via(self, op):
        """The node of the handle an operation acts through."""
        node = self.handles.get(op["via"])
        if node is None:
            raise ModelError("handle %d is not open" % op["via"])
        return node

    def target(self, op):
        """The file a data operation changes: by its handle or path."""
        if "via" in op:
            node = self.via(op)
            if node.readonly:
                raise Refused("ro_write", op["path"])
            return node
        return self.writable_file(op["path"])

    def link_count(self, node):
        return sum(1 for _, n in self.walk() if n is node)

    # -- operations
    def apply(self, op):
        self.last_node = self.last_parent = None
        self.rules.before(self, op)
        getattr(self, "op_" + op["op"])(op)
        self.rules.after(self, op)

    def refusal(self, op):
        """The errno name the rules refuse @op with, or None when it is
        valid; the tree is not changed.  ModelError for an operation that
        is not valid in another way."""
        self.dry = True
        self.last_node = self.last_parent = self.last_rule = None
        try:
            self.rules.before(self, op)
            getattr(self, "op_" + op["op"])(op)
        except Refused as e:
            self.last_rule = e.rule
            return e.errno
        finally:
            self.dry = False
        return None

    def apply_step(self, step):
        for index, op in enumerate(step["ops"]):
            if "expect" in op:
                try:
                    got = self.refusal(op)
                except ModelError as e:
                    raise ModelError("op %d (%s): %s"
                                     % (index, format_op(op), e))
                if got != op["expect"]:
                    raise ModelError("op %d (%s): the rules give %s"
                                     % (index, format_op(op), got or "ok"))
                continue
            try:
                self.apply(op)
            except ModelError as e:
                raise ModelError("op %d (%s): %s" % (index, format_op(op), e))

    def op_mkdir(self, op):
        parent, name = self.new_entry(op["path"])
        if self.dry:
            return
        parent.children[name] = Node("dir")

    def op_create(self, op):
        parent, name = self.new_entry(op["path"])
        if self.dry:
            return
        node = Node("file")
        node.blob.write(0, stream_bytes(op["seed"], op["path"], 0, op["size"]))
        parent.children[name] = node

    def op_write(self, op):
        node = self.last_node = self.target(op)
        if self.dry:
            return
        node.blob.write(op["off"], stream_bytes(
            op["seed"], op["path"], op["off"], op["len"]))

    def op_append(self, op):
        node = self.last_node = self.target(op)
        if self.dry:
            return
        off = node.blob.size
        node.blob.write(off, stream_bytes(op["seed"], op["path"], off, op["len"]))

    def op_trunc(self, op):
        node = self.last_node = self.target(op)
        if self.dry:
            return
        node.blob.resize(op["size"])

    def op_extend(self, op):
        node = self.last_node = self.target(op)
        if op["size"] <= node.blob.size:
            raise ModelError("extend to %d: the file has %d bytes"
                             % (op["size"], node.blob.size))
        if self.dry:
            return
        node.blob.resize(op["size"])

    def op_falloc(self, op):
        node = self.target(op)
        if op["size"] < 1:
            raise ModelError("falloc needs a size")
        self.last_node = node
        if op.get("punch"):
            # PUNCH_HOLE | KEEP_SIZE from offset 0 (2.4, F-WR-135, spec 052
            # FR-009): the range reads as zeros, the part past the end is
            # ignored, the size stays; sparse, not sparse and integrity
            # files alike.  refs_wns_punch() answers EOPNOTSUPP for resident
            # data (3.14 files of at most 2,047 bytes without integrity
            # streams), compressed clusters covered in part, and stream
            # snapshots: what the model cannot tell (the volume's integrity
            # default) it leaves to the errno rule, which counts EOPNOTSUPP
            # as not supported yet; fuse-e2e.sh's model follows only the
            # operations that returned ok.
            n = min(op["size"], node.blob.size)
            if not self.dry and n:
                node.blob.write(0, bytes(n))
            return
        if self.dry or op["size"] <= node.blob.size:
            return
        node.blob.resize(op["size"])

    def op_overwrite(self, op):
        # open with O_TRUNC, write the new content: no old byte stays
        node = self.last_node = self.writable_file(op["path"])
        if self.dry:
            return
        node.blob = Blob(bytearray(stream_bytes(
            op["seed"], op["path"], 0, op["size"])))

    def op_sparse(self, op):
        size = op["size"]
        for off, length in op["zero"]:
            if off + length > size:
                raise ModelError("zero range beyond the size")
        try:
            node = self.writable_file(op["path"])
            if self.dry:
                return
            node.blob.resize(size)
        except Refused as e:
            if e.rule != "noent":
                raise
            parent, name = self.new_entry(op["path"])
            if self.dry:
                return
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
        if self.dry:
            return
        name = op["stream"]
        node.streams[name] = Blob(bytearray(stream_bytes(
            op["seed"], op["path"], 0, op["size"], name)))

    def op_rename(self, op):
        src, dst = op["path"], op["dst"]
        if src == dst:
            self.lookup(src)
            if op.get("exchange"):
                raise Refused("exchange", dst)
            return
        # the order of the VFS: both names, the flags, then the kinds;
        # both parents first (filename_parentat()), then the source
        sparent, sname = self.split(src)
        dparent, dname = self.split(dst)
        node = self.child(sparent, sname)
        if node is None:
            raise Refused("noent", src)
        raw = dparent.children.get(dname)
        if op.get("exchange"):
            if raw is None or raw.pending is not None:
                raise Refused("noent", dst)
            if raw is node:     # two names of one file: the VFS does nothing
                return
            raise Refused("exchange", dst)
        # a read-only file may be renamed and moved, the attribute kept;
        # a read-only target is not replaced (F-WR-120)
        if node.kind == "dir" and dst.startswith(src + "/"):
            raise Refused("intoself", dst)
        if raw is not None and raw.pending is not None:
            raise Refused("busy_hidden", dst)
        old = raw
        if old is not None and op.get("noreplace"):
            raise Refused("noreplace", dst)     # the VFS, before the rest
        if old is node:
            return
        if old is not None and src.startswith(dst + "/"):
            # the VFS: a target that is an ancestor of the source (the
            # trap of lock_rename()), before the kinds
            raise Refused("notempty", dst)
        if old is not None:
            if old.kind != node.kind:
                raise Refused("notdir" if node.kind == "dir" else "isdir",
                              dst)
            if old.kind == "dir" and old.children:
                raise Refused("notempty", dst)
            if old.kind == "file" and old.readonly:
                raise Refused("ro_target", dst)
            if old.holds:
                raise Refused("busy_open", dst)
        elif bad_name(dname):
            raise Refused("badname", dst)
        self.last_node = node
        if self.dry:
            return
        del sparent.children[sname]
        dparent.children[dname] = node

    def op_move(self, op):
        self.op_rename(op)

    def op_link(self, op):
        node = self.lookup(op["path"])
        parent, name = self.new_entry(op["dst"])
        if node.kind != "file":
            raise Refused("link_dir", op["path"])
        if not self.rules.hard_links:
            raise Refused("link34", "hard links do not exist on ReFS %s"
                          % self.rules.version)
        if node.holds:
            raise ModelError("a link to a held file is not modelled")
        if self.dry:
            return
        parent.children[name] = node

    def op_setattr(self, op):
        node = self.lookup(op["path"])
        if node.kind != "file":
            raise ModelError("readonly is modelled for files only")
        if self.dry:
            return
        node.readonly = bool(op["readonly"])

    def op_attrib(self, op):
        node = self.last_node = self.lookup(op["path"])
        if node.kind != "file":
            raise ModelError("attrib is modelled for files only")
        if self.dry:
            return
        node.readonly = bool(op["bits"] & 0x1)
        node.hidden = bool(op["bits"] & 0x2)
        node.system = bool(op["bits"] & 0x4)

    def op_settime(self, op):
        # Windows answers EACCES for the time change of a read-only file
        # (the attribute is shared by all hard links of the file)
        node = self.lookup(op["path"])
        if node.kind == "file" and node.readonly:
            raise ModelError("read-only file: %s" % op["path"])

    def op_delete(self, op):
        path = op["path"]
        parent, name = self.split(path)
        node = self.child(parent, name)
        if node is None:
            raise Refused("noent", path)
        if node.kind != "file":
            raise Refused("isdir", path)
        if node.readonly:
            raise Refused("ro_delete" if "stream" not in op else "ro_write",
                          path)
        if "stream" in op:
            if op["stream"] not in node.streams:
                raise Refused("nodata", op_path(op))
            if self.dry:
                return
            del node.streams[op["stream"]]
            return
        self.last_node = node
        if node.holds and self.link_count(node) > 1:
            raise ModelError("the delete of a held linked file is not "
                             "modelled")
        if self.dry:
            return
        if node.holds:
            node.pending = (parent, name)   # F-WR-082: until the close
        else:
            del parent.children[name]

    def op_rmdir(self, op):
        parent, name = self.split(op["path"])
        node = self.child(parent, name)
        if node is None:
            raise Refused("noent", op["path"])
        if node.kind != "dir":
            raise Refused("notdir", op["path"])
        if node.children:
            raise Refused("notempty", op["path"])
        if self.dry:
            return
        del parent.children[name]

    def op_fsync(self, op):
        self.lookup(op["path"])

    def op_sync(self, op):
        pass

    def op_commit(self, op):
        pass

    def op_hold(self, op):
        node = self.lookup(op["path"])
        if node.kind != "file":
            raise Refused("isdir", op["path"])
        if node.readonly:
            raise Refused("ro_write", op["path"])
        if op["h"] in self.handles:
            raise ModelError("handle %d is open" % op["h"])
        if self.link_count(node) > 1:
            raise ModelError("a held linked file is not modelled")
        if self.dry:
            return
        self.handles[op["h"]] = node
        node.holds += 1

    def op_close(self, op):
        node = self.handles.get(op["h"])
        if node is None:
            raise ModelError("handle %d is not open" % op["h"])
        if self.dry:
            return
        del self.handles[op["h"]]
        node.holds -= 1
        if not node.holds and node.pending is not None:
            parent, name = node.pending
            if parent.children.get(name) is node:
                del parent.children[name]
            node.pending = None
            self.last_parent = parent

    def close_held(self):
        """The end of a step: close every handle the step left held, in
        handle order, as the core executor (ws_finish()), refs-fuse and the
        kernel close every file before the unmount; a file deleted while
        held goes at its last close (034 FR-027).  Returns the close ops
        applied, so a checker can treat them as operations of the end."""
        tail = []
        for h in sorted(self.handles):
            close = {"op": "close", "h": h}
            self.apply(close)
            tail.append(close)
        return tail

    def op_symlink(self, op):
        self._special(op)

    def op_mknod(self, op):
        self._special(op)

    def _special(self, op):
        """symlink (the executors' target "target": relative and Windows
        compatible, a Windows symbolic link) and mknod (a FIFO, LX_FIFO):
        an entry without data that the scanners list as "other", as the
        seeds' reparse points (spec 051 FR-011 to FR-013, F-WR-134)."""
        parent, name = self.new_entry(op["path"])
        if not self.rules.specials:
            raise Refused("special", op["path"])
        if self.dry:
            return
        node = Node("file")
        node.blob = Blob(None, 0, None)
        node.other = True
        parent.children[name] = node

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
            if getattr(node, "other", False):
                out.append(make_entry(path[1:], "other", 0, None, [], False,
                                      1, None))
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
            if node.hidden:
                out[-1]["attributes"].append("hidden")
            if node.system:
                out[-1]["attributes"].append("system")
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


# Fields the model cannot state from a verified fact or a spec rule (spec
# 044 FR-005, T004): not compared, listed in a report instead
UNCHECKED = ("archive", "times:any", "times:new", "root", "usn",
             "alloc_size")


def compare_manifests(want, got, ignore_streams=False, unchecked=()):
    """Compare the POSIX-level subset; return a list of difference lines.
    Fields named in @unchecked (of type, size, sha256, readonly,
    link_count, links, streams) are skipped."""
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
            # named streams have no order: a reader lists them in key
            # order, a manifest in its own (the 3.3 lab image's)
            if not ignore_streams:
                table[e["path"]]["streams"] = sorted(
                    (s["name"], s["size"], s["sha256"])
                    for s in e.get("streams", []))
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
                if field in unchecked:
                    continue
                if a[path][field] != b[path][field]:
                    diffs.append("%s %s: want %r, got %r"
                                 % (path, field, a[path][field], b[path][field]))
    return diffs


MAX_OPAQUE_REGEN = 64 << 20


def load_manifest(path, rules=None, other_ok=False):
    """Build a Model from a manifest (``-`` is an empty volume; a dict is
    taken as the manifest itself).

    Data is regenerated from the lab content stream with the manifest's seed
    and the entry path; when the hash does not match, the data stays unknown
    (size and hash only) and ops that need the bytes are refused.
    """
    model = Model(rules)
    if isinstance(path, dict):
        man = path
    elif path == "-":
        return model
    else:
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
        parent, name = model.new_entry(full, check_name=False)
        if e["type"] == "dir":
            parent.children[name] = Node("dir")
            continue
        if e["type"] == "other" and other_ok:
            # a reparse point of the seed: kept as an opaque file the
            # steps never touch (refs-wstep listings, spec 044)
            node = Node("file")
            node.blob = Blob(None, 0, None)
            node.other = True
            parent.children[name] = node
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
        if "dos" in e:      # refs-wstep listings: the attribute bits
            node.hidden = bool(e["dos"] & 0x2)
            node.system = bool(e["dos"] & 0x4)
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

    def walk(self, hidden=True):
        """The model's names without symlinks and special files (spec
        051): an operation through one would follow the link or open the
        FIFO, and refs-fuse does not rename them yet; they stay as the
        steps made them, names the namespace refusals still meet."""
        return [(p, n) for p, n in self.model.walk(hidden)
                if not getattr(n, "other", False)]

    def dirs(self):
        out = ["/"]
        out += [p for p, n in self.walk() if n.kind == "dir"]
        return [d for d in out if d.count("/") <= MAX_DEPTH - 1 or d == "/"]

    def files(self, writable=False):
        return [p for p, n in self.walk()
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
            src = self.pick([p for p, _ in self.walk()])
            if src is None:
                return None
            node = m.lookup(src)
            if rng.random() < 0.15:
                same = [p for p, n in self.walk() if n.kind == node.kind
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
            path = self.pick(["/"] + [p for p, n in self.walk()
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
            empty = [p for p, n in self.walk() if n.kind == "dir" and not n.children]
            path = self.pick(empty)
            return {"op": "rmdir", "path": path} if path else None
        if kind == "fsync":
            path = self.pick(["/"] + [p for p, _ in self.walk()])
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


# ---------------------------------------------------------------------------
# Generator, format v2 (spec 044 FR-001 to FR-003)
# ---------------------------------------------------------------------------

# kind -> weight per profile; a kind is an op name, "h<op>" for an op
# through a held handle, "sdelete" for the delete of a named stream
KINDS_V2 = ("mkdir", "create", "write", "append", "trunc", "extend",
            "overwrite", "rename", "move", "link", "stream", "sdelete",
            "sparse", "falloc", "setattr", "attrib", "settime", "delete",
            "rmdir", "fsync", "sync", "commit", "hold", "close", "hwrite",
            "happend", "htrunc", "hdelete")
_BASE = {"mkdir": 6, "create": 14, "write": 10, "append": 6, "trunc": 4,
         "extend": 3, "overwrite": 4, "rename": 6, "move": 5, "link": 4,
         "stream": 4, "sdelete": 2, "sparse": 3, "falloc": 3, "setattr": 3,
         "attrib": 3, "settime": 3, "delete": 7, "rmdir": 3, "fsync": 3,
         "sync": 1, "commit": 2, "hold": 2, "close": 2, "hwrite": 2,
         "happend": 1, "htrunc": 1, "hdelete": 1}


def _profile(**over):
    w = dict(_BASE)
    w.update(over)
    return w


PROFILES = {
    "mixed": _profile(),
    "namespace": _profile(mkdir=14, create=18, rename=12, move=12, link=6,
                          delete=12, rmdir=8, write=2, append=1, overwrite=1,
                          stream=1, sparse=1, falloc=1, extend=1, trunc=1),
    "data": _profile(write=20, append=12, trunc=8, extend=6, overwrite=8,
                     sparse=6, falloc=6, rename=2, move=1, link=1, mkdir=2,
                     delete=3),
    "streams": _profile(stream=20, sdelete=10, write=4, append=2),
    "links": _profile(link=18, move=10, rename=8, delete=10),
    "held": _profile(hold=10, close=10, hwrite=10, happend=6, htrunc=4,
                     hdelete=8, delete=4),
    "fullvol": _profile(create=24, append=14, write=8, delete=10, rename=6,
                        trunc=6, mkdir=2),
    "journal": _profile(),
}
# the refusal kinds the generator builds, as REFUSALS rules (FR-003);
# "special" builds a symlink or mknod, refused only on 3.1 to 3.3, and
# "punch" a falloc punch, no longer refused (2.4): kept so that a seed
# makes the same choices, the operations then run as valid ones
ACCEPTED_KINDS = ("punch",)
REFUSE_KINDS = ("noent", "exists", "noreplace", "notempty", "isdir",
                "notdir", "intoself", "exchange", "badname", "ro_write",
                "ro_delete", "ro_target", "link34", "link_dir",
                "busy_hidden", "busy_open", "special", "punch", "nodata")
BAD_NAMES = ("n%d.", "CON", "aux.%d", "lpt%d", "a?b%d", "a*b%d", "a<b%d",
             "a>b%d", "a|b%d", 'a"b%d')
MAX_HANDLES = 4


def op_kind(op):
    """The coverage kind of an operation (spec 044 FR-033)."""
    k = op["op"]
    if "via" in op:
        return "h" + k
    if k == "delete" and "stream" in op:
        return "sdelete"
    return k


class GeneratorV2(Generator):
    """Random v2 steps: the profile's kinds, held handles and a share of
    operations built to be refused (each with expect=)."""

    def __init__(self, seed, version, max_size, profile="mixed",
                 refuse=0.10):
        super().__init__(seed, version, max_size)
        if profile not in PROFILES:
            raise StepError("unknown profile %r (one of %s)"
                            % (profile, ", ".join(sorted(PROFILES))))
        self.profile = profile
        self.refuse = refuse
        self.version = version
        self.held = {}          # handle -> path it was held by

    def files(self, writable=False):
        return [p for p, n in self.walk(hidden=False)
                if n.kind == "file" and not getattr(n, "other", False) and
                not (writable and n.readonly)]

    def dirs(self):
        out = ["/"]
        out += [p for p, n in self.walk(hidden=False)
                if n.kind == "dir"]
        return [d for d in out if d.count("/") <= MAX_DEPTH - 1 or d == "/"]

    def held_handles(self):
        return sorted(self.held)

    def free_handle(self):
        for h in range(MAX_HANDLES):
            if h not in self.held:
                return h
        return None

    def hidden_paths(self):
        out = []
        for path, node in self.walk():
            if node.pending is not None:
                out.append(path)
        return out

    def build2(self, kind):
        rng, m = self.rng, self.model
        if kind in ("hold", "close", "hwrite", "happend", "htrunc",
                    "hdelete"):
            return self.build_held(kind)
        if kind == "extend":
            path = self.pick(self.files(writable=True))
            if path is None:
                return None
            size = m.lookup(path).blob.size
            top = min(self.max_size, size * 2 + 65536)
            if top <= size:
                return None
            return {"op": "extend", "path": path,
                    "size": rng.randrange(size + 1, top + 1)}
        if kind == "falloc":
            path = self.pick(self.files(writable=True))
            if path is None:
                return None
            size = m.lookup(path).blob.size
            top = min(self.max_size, size + 65536)
            return {"op": "falloc", "path": path,
                    "size": rng.randrange(1, max(top, 1) + 1)}
        if kind == "move":
            src = self.pick([p for p, _ in self.walk(hidden=False)])
            if src is None:
                return None
            node = m.lookup(src)
            if node.kind == "file" and node.holds:
                return None
            parent = src.rpartition("/")[0] or "/"
            others = [d for d in self.dirs() if d != parent and
                      not (node.kind == "dir" and
                           (d == src or d.startswith(src + "/")))]
            if not others:
                return None
            dparent = rng.choice(others)
            if rng.random() < 0.3:
                same = [p for p, n in self.walk(hidden=False)
                        if n.kind == node.kind and n is not node and
                        (p.rpartition("/")[0] or "/") == dparent and
                        not (n.kind == "file" and n.readonly) and
                        not n.holds]
                if same:
                    return {"op": "move", "path": src,
                            "dst": rng.choice(same)}
            return {"op": "move", "path": src,
                    "dst": dparent.rstrip("/") + "/" +
                    self.name("d" if node.kind == "dir" else "f")}
        if kind == "attrib":
            path = self.pick(self.files())
            if path is None:
                return None
            return {"op": "attrib", "path": path,
                    "bits": rng.choice((0, 0x1, 0x2, 0x4, 0x20, 0x22, 0x6,
                                        0x21))}
        if kind == "sdelete":
            files = [p for p in self.files(writable=True)
                     if m.lookup(p).streams]
            path = self.pick(files)
            if path is None:
                return None
            return {"op": "delete", "path": path,
                    "stream": rng.choice(sorted(m.lookup(path).streams))}
        if kind == "commit":
            return {"op": "commit"}
        if kind == "delete":
            # held files only by the held kinds (their own model rule)
            files = [p for p in self.files(writable=True)
                     if not m.lookup(p).holds]
            path = self.pick(files)
            return {"op": "delete", "path": path} if path else None
        if kind == "rename":
            op = self.build("rename")
            if op and m._exists(op["dst"]) and m.lookup(op["dst"]).holds:
                return None
            return op
        if kind == "link":
            src = self.pick([p for p in self.files()
                             if not m.lookup(p).holds])
            if src is None:
                return None
            return {"op": "link", "path": src, "dst": self.new_path("l")}
        if kind == "stream":
            op = self.build("stream")
            return op
        return self.build(kind)

    def build_held(self, kind):
        rng, m = self.rng, self.model
        if kind == "hold":
            h = self.free_handle()
            files = [p for p in self.files(writable=True)
                     if m.link_count(m.lookup(p)) == 1]
            path = self.pick(files)
            if h is None or path is None:
                return None
            return {"op": "hold", "path": path, "h": h}
        hs = self.held_handles()
        if not hs:
            return None
        h = rng.choice(hs)
        node = m.handles[h]
        path = self.held[h]
        if kind == "close":
            return {"op": "close", "h": h}
        if kind == "hdelete":
            if node.pending is not None or m.link_count(node) > 1 or \
                    node.readonly:
                return None
            try:
                if m.lookup(path) is not node:
                    return None
            except ModelError:
                return None
            return {"op": "delete", "path": path}
        size = node.blob.size
        if kind == "hwrite":
            off = rng.randrange(0, size + 1)
            length = min(rng.randrange(1, 8193), self.max_size - off)
            if length < 1:
                return None
            return {"op": "write", "path": path, "off": off, "len": length,
                    "via": h, "seed": self.content_seed()}
        if kind == "happend":
            length = min(rng.randrange(1, 8193), self.max_size - size)
            if length < 1:
                return None
            return {"op": "append", "path": path, "len": length, "via": h,
                    "seed": self.content_seed()}
        return {"op": "trunc", "path": path, "via": h,
                "size": self.size(size * 2 + 4096)}

    def missing(self):
        parent = self.rng.choice(self.dirs())
        return parent.rstrip("/") + "/" + self.name("m")

    def build_refusal(self, rule):
        """An operation built to be refused by @rule (None: not now)."""
        rng, m = self.rng, self.model
        files = self.files()
        dirs = [d for d in self.dirs() if d != "/"]
        if rule == "noent":
            p = self.missing()
            return rng.choice([
                {"op": "write", "path": p, "off": 0, "len": 10,
                 "seed": self.content_seed()},
                {"op": "delete", "path": p}, {"op": "rmdir", "path": p},
                {"op": "rename", "path": p, "dst": self.new_path("f")},
                {"op": "trunc", "path": p, "size": 1}])
        if rule == "exists":
            path = self.pick(files + dirs)
            if path is None:
                return None
            return rng.choice([
                {"op": "create", "path": path, "size": 1, "pattern": "lab",
                 "seed": self.content_seed()},
                {"op": "mkdir", "path": path}])
        if rule == "noreplace":
            pairs = [(a, b) for a in files for b in files
                     if a != b and m.lookup(a) is not m.lookup(b)]
            if not pairs:
                return None
            a, b = rng.choice(pairs)
            return {"op": "move", "path": a, "dst": b, "noreplace": 1}
        if rule == "notempty":
            full = [d for d in dirs if m.lookup(d).children]
            if not full:
                return None
            d = rng.choice(full)
            if rng.random() < 0.5:
                return {"op": "rmdir", "path": d}
            other = [x for x in dirs if x != d and
                     not x.startswith(d + "/") and not d.startswith(x + "/")]
            if not other:
                return {"op": "rmdir", "path": d}
            return {"op": "rename", "path": rng.choice(other), "dst": d}
        if rule == "isdir":
            d = self.pick(dirs)
            if d is None:
                return None
            return rng.choice([
                {"op": "write", "path": d, "off": 0, "len": 5,
                 "seed": self.content_seed()},
                {"op": "delete", "path": d}])
        if rule == "notdir":
            f = self.pick(files)
            return {"op": "rmdir", "path": f} if f else None
        if rule == "intoself":
            d = self.pick(dirs)
            if d is None:
                return None
            return {"op": "rename", "path": d,
                    "dst": d + "/" + self.name("d")}
        if rule == "exchange":
            if len(files) < 2:
                return None
            a, b = rng.sample(files, 2)
            return {"op": "move", "path": a, "dst": b, "exchange": 1}
        if rule == "badname":
            pat = rng.choice(BAD_NAMES)
            name = pat % self.counter if "%d" in pat else pat
            self.counter += 1
            parent = rng.choice(self.dirs())
            path = parent.rstrip("/") + "/" + name
            return rng.choice([
                {"op": "create", "path": path, "size": 0, "pattern": "lab",
                 "seed": self.content_seed()},
                {"op": "mkdir", "path": path}])
        ro = [p for p in files if m.lookup(p).readonly]
        if rule in ("ro_write", "ro_delete", "ro_target") and not ro:
            return None
        if rule == "ro_write":
            p = rng.choice(ro)
            return rng.choice([
                {"op": "write", "path": p, "off": 0, "len": 100,
                 "seed": self.content_seed()},
                {"op": "append", "path": p, "len": 10,
                 "seed": self.content_seed()},
                {"op": "trunc", "path": p, "size": 0},
                {"op": "stream", "path": p, "stream": "s1", "size": 10,
                 "seed": self.content_seed()}])
        if rule == "ro_delete":
            return {"op": "delete", "path": rng.choice(ro)}
        if rule == "ro_target":
            t = rng.choice(ro)
            src = [p for p in files if m.lookup(p) is not m.lookup(t)]
            if not src:
                return None
            return {"op": "rename", "path": rng.choice(src), "dst": t}
        if rule == "link34":
            if m.rules.hard_links or not files:
                return None
            return {"op": "link", "path": rng.choice(files),
                    "dst": self.new_path("l")}
        if rule == "link_dir":
            d = self.pick(dirs)
            return {"op": "link", "path": d, "dst": self.new_path("l")} \
                if d else None
        if rule == "busy_hidden":
            hidden = self.hidden_paths()
            if not hidden:
                return None
            p = rng.choice(hidden)
            return rng.choice([
                {"op": "create", "path": p, "size": 1, "pattern": "lab",
                 "seed": self.content_seed()},
                {"op": "mkdir", "path": p}])
        if rule == "busy_open":
            held = [p for p in files if m.lookup(p).holds]
            if not held:
                return None
            t = rng.choice(held)
            src = [p for p in files if m.lookup(p) is not m.lookup(t) and
                   not m.lookup(p).holds]
            if not src:
                return None
            return {"op": "rename", "path": rng.choice(src), "dst": t}
        if rule == "special":
            return {"op": rng.choice(("symlink", "mknod")),
                    "path": self.new_path("s")}
        if rule == "punch":
            f = self.pick(self.files(writable=True))
            return {"op": "falloc", "path": f, "size": 4096, "punch": 1} \
                if f else None
        if rule == "nodata":
            f = self.pick(self.files(writable=True))
            return {"op": "delete", "path": f, "stream": "n%d" % self.counter} \
                if f else None
        raise StepError("unknown refusal %r" % rule)

    def track(self, op):
        """Keep the generator's handle paths after an applied operation."""
        k = op["op"]
        if k == "hold":
            self.held[op["h"]] = op["path"]
        elif k == "close":
            self.held.pop(op["h"], None)
        elif k in ("rename", "move"):
            for h, p in self.held.items():
                if p == op["path"]:
                    self.held[h] = op["dst"]

    def run(self, count):
        weights = PROFILES[self.profile]
        kinds = [k for k in KINDS_V2 for _ in range(weights.get(k, 0))
                 if (k != "link" or self.model.rules.hard_links) and
                 (k not in ("mkdir", "rmdir") or
                  not self.model.rules.no_mkdir)]
        rules = [r for r in REFUSE_KINDS
                 if r != "link34" or not self.model.rules.hard_links]
        ops = []
        for _ in range(count * 200):
            # the last operations close what is still held
            left = count - len(ops)
            if left <= 0:
                break
            if self.held and left <= len(self.held):
                op = {"op": "close", "h": self.held_handles()[0]}
            else:
                try:
                    if self.rng.random() < self.refuse:
                        op = self.build_refusal(self.rng.choice(rules))
                    else:
                        op = self.build2(self.rng.choice(kinds))
                except ModelError:      # a hidden name picked: not now
                    op = None
            if op is None:
                continue
            try:
                errno_name = self.model.refusal(op)
            except ModelError:
                continue
            if errno_name is not None:
                op["expect"] = errno_name
            else:
                try:
                    self.model.apply(op)
                except ModelError:
                    continue
                self.track(op)
            ops.append(op)
        if len(ops) != count:
            raise StepError("could not generate %d valid operations" % count)
        return {"seed": self.seed, "ops": ops, "format": "v2",
                "gen": GEN_VERSION}


def gen_step(seed, count, version, max_size=1 << 20, prefix=None,
             overwrite=True, fmt="v1", profile="mixed", refuse=0.10,
             dirs=()):
    """A random valid step. With @prefix (a folder name) every path lies
    below "/<prefix>", which the step creates first: steps of a sequence
    then never meet each other's names, and the model of a volume whose
    older files it cannot regenerate still holds (they are not touched).
    Without @overwrite a seed gives the step it gave before the overwrite
    operation was added (the fuzz corpus replays those). Format v2 (@fmt):
    GeneratorV2 with @profile and the @refuse share of refusals."""
    if fmt == "v2":
        gen = GeneratorV2(seed, version, max_size, profile, refuse)
        # folders the seed image already has (v2, @dirs): used as parents
        for d in dirs:
            parent, name = gen.model.new_entry(d)
            parent.children[name] = Node("dir")
        step = gen.run(count)
    else:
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
    g.add_argument("--version", choices=VERSIONS + EXTRA_VERSIONS,
                   required=True)
    g.add_argument("--max-size", type=int, default=1 << 20)
    g.add_argument("--prefix", help="every path below this new top folder")
    g.add_argument("--no-overwrite", action="store_true",
                   help="no overwrite operation: a seed's step as before "
                        "it was added (the fuzz corpus)")
    g.add_argument("--format", choices=("v1", "v2"), default="v1",
                   help="v1 (default, the round-trip sets) or v2 (spec 044)")
    g.add_argument("--profile", default="mixed",
                   help="v2: the kinds' weights (%s)" % ", ".join(
                       sorted(PROFILES)))
    g.add_argument("--refuse", type=float, default=0.10,
                   help="v2: the share of operations built to be refused")
    g.add_argument("--dirs", default="",
                   help="v2: comma-separated folders the seed image has "
                        "(3.1 and 3.2, where the writer makes none)")
    m = sub.add_parser("model", help="expected manifest after a step")
    m.add_argument("manifest_before")
    m.add_argument("stepfile")
    m.add_argument("--version", choices=VERSIONS + EXTRA_VERSIONS,
                   default="3.14")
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
                         args.prefix, not args.no_overwrite, args.format,
                         args.profile, args.refuse,
                         [d for d in args.dirs.split(",") if d])))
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
