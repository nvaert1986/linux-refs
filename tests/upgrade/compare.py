#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""compare.py: the oracle compare of refs-upgrade (spec 043 T044, Story 2, FR-029).

Compares U(S), the result of refs-upgrade on a source image S, with W(S), the
image the target Windows made of the same source by mounting it once (twice
for U3) and taking it offline without opening files. Reads both images with
linux-refs tools only (refs-info --json --check --strict, refs-ls -R --json,
refs-cat --sha256) and raw reads of the boot sectors, the checkpoint pages
and the log control blocks (refsraw.py). Never writes an image.

Both images are first turned into a dump (a nested dict of plain values),
then flattened to "key -> value" and compared key by key. A difference is
allowed only when an entry of ALLOWED (FR-029's list, one fact ID each)
covers its key, its step and its values. Anything else fails.

What the tools do not expose is listed in GAPS; the dump simply lacks those
keys, so they are not compared until a tool exposes them:
  - the schema table rows of roots 3 and 9 (refs-info gives the row counts
    of every global table, not the rows),
  - the object list (refs-info gives the object count),
  - the record schema of each file or directory,
  - the container table flags word and rows (F-WR-126 gives them; no tool
    dumps them yet).
Row and page counts of the global tables stand in for the first two.

Usage:
  compare.py --step U1|U2|U3 [--tools DIR] [--offset-ours N] [--offset-win N]
             [--no-hash] [--json] [--report FILE] OURS.img WINDOWS.img
  compare.py --step U1|U2|U3 --dump-ours FILE.json --dump-win FILE.json
  compare.py --dump [--tools DIR] [--offset N] [--no-hash] IMAGE
Exit status: 0 no difference outside the allowed list, 1 a difference, 2 usage
or a tool failed.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("refsraw", os.path.join(HERE, "refsraw.py"))
refsraw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(refsraw)

STEPS = ("U1", "U2", "U3")
ABSENT = "<absent>"

GAPS = [
    "schema table rows of roots 3 and 9 (refs-info exposes row counts only)",
    "object list (refs-info exposes the object count only)",
    "record schema per file and directory (no tool exposes it)",
    "container table flags word and rows (F-WR-126; no tool exposes them)",
]


# --- the allowed differences (FR-029) -----------------------------------------------

def _windows_ge(ours, win):
    return isinstance(ours, int) and isinstance(win, int) and win >= ours


# One entry per allowed difference. Fields:
#   id       short name
#   fact     the fact IDs (or "FR-029 ..." where the spec names no fact)
#   pattern  regular expression, full match on the flattened key
#   steps    the steps it applies to (None: all)
#   ours, windows   when given, the exact values the entry allows
#   check    a function (ours, windows) -> bool, when given
#   why      one line
#   provisional  true when FR-029 does not name the exact key (a stand-in for
#            something the tools do not expose); to be reviewed
ALLOWED = [
    {"id": "clocks", "fact": "F-CKPT-008, F-CKPT-009",
     "pattern": r"checkpoints\[\d\]\.(clock|alloc_clock)", "steps": None,
     "why": "checkpoint clocks and allocator clocks (FR-029)"},
    {"id": "log-position", "fact": "F-CKPT-010, F-LOG-003",
     "pattern": r"checkpoints\[\d\]\.log_pos", "steps": None,
     "why": "log positions and LSNs (FR-029)"},
    {"id": "page-places", "fact": "F-WR-125 Q-107 (4)",
     "pattern": r"checkpoints\[\d\]\.lcn", "steps": None,
     "why": "page places (FR-029)"},
    {"id": "log-identity", "fact": "F-LOG-003",
     "pattern": r"log\.(guid|generation|blocks)", "steps": None,
     "why": "log GUID and generation (FR-029)"},
    {"id": "vbr-backup-mark", "fact": "F-VBR-030",
     "pattern": r"vbr\.backup\.flags", "steps": ["U3"], "ours": 0x26, "windows": 0xA6,
     "why": "Windows leaves 0xA6 in the backup boot sector, the mark of its first mount (FR-019)"},
    {"id": "vbr-backup-mark-sum", "fact": "F-VBR-030",
     "pattern": r"vbr\.backup\.checksum", "steps": ["U3"],
     "why": "the backup checksum that follows from the mark"},
    {"id": "objects-created-at-mount", "fact": "F-OBJ-016, F-WR-085",
     "pattern": r"info\.objects", "steps": None, "check": _windows_ge,
     "why": "object 0x30 (heat table) and the System Volume Information folder are made by Windows at its mount"},
    {"id": "object-table-rows", "fact": "F-OBJ-016, F-WR-085, F-OBJ-012",
     "pattern": r"roots\.0x02\.(rows|pages)", "steps": None, "check": _windows_ge,
     "why": "the object table holds the rows of what Windows created; its values may be rewritten (80/88 against 240/248 bytes)"},
    {"id": "system-volume-information", "fact": "F-WR-085",
     "pattern": r"files\[System Volume Information(/.*)?\]\..*", "steps": None,
     "why": "the System Volume Information folder and its rows exist on Windows' side only"},
    {"id": "allocator-places", "fact": "F-WR-125 Q-107 (4)",
     "pattern": r"roots\.0x2[012]\.(rows|pages)", "steps": None, "provisional": True,
     "why": "allocator tables: page places and the unowned page slot of Server 2025; FR-029 names no key, review"},
    {"id": "container-status", "fact": "F-CONT-015, F-WR-126",
     "pattern": r"container\..*", "steps": ["U1", "U2"], "provisional": True,
     "why": "container table status bits of root 8: the migration writes root 7 for every container, root 8 only where a mount rewrites the row (F-WR-126, H)"},
    {"id": "mount-parent-child-rows", "fact": "F-OBJ-016, F-WR-126",
     "pattern": r"roots\.0x04\.(rows|pages)", "steps": ["U2", "U3"], "check": _windows_ge,
     "why": "root 4 gets the parent-child rows of objects 0x30 and 0x40, which Server 2025 creates at its first mount (G-8)"},
    {"id": "mount-log-entries", "fact": "F-LOG-003, F-WR-126",
     "pattern": r"log\.forms\[\d+\]", "steps": None, "ours": "<absent>",
     "why": "log entries Windows' own mount appends after the upgrade's position (G-4: entries appended from the tool's position)"},
    {"id": "tree-layout", "fact": "F-WR-125 Q-107 (4)",
     "pattern": r"roots\.0x0[0-9a-f]\.pages", "steps": None, "check": _windows_ge, "provisional": True,
     "why": "the number of pages of a table after Windows' own mount writes (its splits); a layout choice, review"},
    {"id": "records-converted", "fact": "F-WR-125 Q-107 (1), F-REC-083",
     "pattern": r"records\..*", "steps": None, "check": _windows_ge, "provisional": True,
     "why": "records Windows converted (a newer schema on its side, never the reverse) and their 0x38 name rows"},
]


def allowed_entry(key, ours, win, step):
    """The ALLOWED entry that covers this difference, or None."""
    for e in ALLOWED:
        if e["steps"] is not None and step not in e["steps"]:
            continue
        if not re.fullmatch(e["pattern"], key):
            continue
        if "ours" in e and ours != e["ours"]:
            continue
        if "windows" in e and win != e["windows"]:
            continue
        if "check" in e and not e["check"](ours, win):
            continue
        return e
    return None


# --- flatten and compare ---------------------------------------------------------------

def flatten(obj, prefix=""):
    """Nested dict/list to {"a.b[0].c": leaf}. Files are keyed by path:
    the dump's "files" dict maps a path to its fields, and a key is
    files[PATH].field (see dump_files)."""
    out = {}
    if isinstance(obj, dict):
        for k in sorted(obj, key=str):
            if prefix == "files":
                sub = "files[%s]" % k
            else:
                sub = (prefix + "." + str(k)) if prefix else str(k)
            out.update(flatten(obj[k], sub))
    elif isinstance(obj, list):
        # a list of plain values is one leaf; a list of containers is indexed
        if all(not isinstance(x, (dict, list)) for x in obj):
            out[prefix] = obj
        else:
            for i, x in enumerate(obj):
                out.update(flatten(x, "%s[%d]" % (prefix, i)))
    else:
        out[prefix] = obj
    return out


def compare_dumps(ours, win, step):
    """Return the list of differences: dicts with key, ours, windows, allowed
    (bool), fact and entry (the ALLOWED id, or None)."""
    if step not in STEPS:
        raise ValueError("unknown step %r" % (step,))
    a, b = flatten(ours), flatten(win)
    diffs = []
    for key in sorted(set(a) | set(b)):
        va, vb = a.get(key, ABSENT), b.get(key, ABSENT)
        if va == vb:
            continue
        e = allowed_entry(key, va, vb, step)
        diffs.append({"key": key, "ours": va, "windows": vb, "allowed": e is not None,
                      "fact": e["fact"] if e else None, "entry": e["id"] if e else None})
    return diffs


def verdict(diffs):
    return not any(not d["allowed"] for d in diffs)


def render(diffs, step, gaps=GAPS):
    lines = []
    bad = [d for d in diffs if not d["allowed"]]
    ok = [d for d in diffs if d["allowed"]]
    lines.append("compare %s: %d differences outside the allowed list, %d allowed" % (step, len(bad), len(ok)))
    for d in bad:
        lines.append("  FAIL %s: ours %r, windows %r" % (d["key"], d["ours"], d["windows"]))
    for d in ok:
        lines.append("  allowed [%s, %s] %s: ours %r, windows %r" % (d["entry"], d["fact"], d["key"],
                                                                  d["ours"], d["windows"]))
    lines.append("not compared (no tool exposes it): " + "; ".join(gaps))
    return "\n".join(lines)


# --- making a dump of an image --------------------------------------------------------------

def _run_lines(tools, name, args):
    r = subprocess.run([os.path.join(tools, name)] + args, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)
    return r.returncode, r.stdout.decode("utf-8", "replace")


def dump_files(tools, image, offset, hashes):
    args = ["-R", "--json"] + (["--offset", str(offset)] if offset else []) + [image]
    rc, out = _run_lines(tools, "refs-ls", args)
    if rc != 0:
        raise RuntimeError("refs-ls failed (%d) on %s" % (rc, image))
    files = {}
    for e in json.loads(out):
        rec = {"type": e["type"], "error": e["error"], "file_number": e["file_number"],
               "dir_id": e["dir_id"]}
        for k in ("size", "attributes_raw", "attributes", "link_count", "reparse_tag"):
            if k in e:
                rec[k] = e[k]
        rec["streams"] = sorted("%s:%s:%s" % (s["name"], s["size"], s["snapshot"])
                                for s in e.get("streams", []))
        files[e["path"]] = rec
    if hashes:
        todo = [p for p, r in files.items() if r["type"] == "file" and not r.get("reparse_tag")
                and not r["error"] and "\n" not in p]
        for i in range(0, len(todo), 200):
            chunk = todo[i:i + 200]
            # one path: refs-cat prints the bare hash (two or more: "HASH  PATH")
            args = ["--sha256"] + (["--offset", str(offset)] if offset else []) + [image] + chunk
            rc, out = _run_lines(tools, "refs-cat", args)
            for line in out.splitlines():
                m = re.fullmatch(r"([0-9a-f]{64})(?:  (.*))?", line)
                if m:
                    files[m.group(2) if m.group(2) is not None else chunk[0]]["sha256"] = m.group(1)
            for p in chunk:
                files[p].setdefault("sha256", "unreadable")
    return files


def dump_image(tools, image, offset=0, hashes=True):
    """The dump of one image (everything the compare looks at)."""
    prim, backup = refsraw.vbr_copies(image, offset)

    def vbr(b):
        rest = bytearray(b)
        rest[0x16:0x18] = bytes(2)
        rest[0x29] = 0
        rest[0x2C:0x30] = bytes(4)
        return {"checksum": int.from_bytes(b[0x16:0x18], "little"), "minor": b[0x29],
                "flags": int.from_bytes(b[0x2C:0x30], "little"), "rest": bytes(rest).hex()}

    ji = refsraw.info(tools, image, offset, check=True)
    ji_s = refsraw.run_json(tools, "refs-info", ["--json", "--check", "--strict"] +
                            (["--offset", str(offset)] if offset else []) + [image])
    cks = refsraw.checkpoints(tools, image, offset)
    cs = ji["cluster_size"]
    sb_lcn = ji["superblock"]["lcn"]
    d = {
        "vbr": {"primary": vbr(prim), "backup": vbr(backup)},
        "superblock": {"primary": refsraw.read_at(image, offset + sb_lcn * cs, cs).hex()},
        "checkpoints": [],
        "info": {"version": ji["version"], "sector_size": ji["sector_size"], "cluster_size": cs,
                 "sectors": ji["sectors"], "label": ji["label"], "serial": ji["serial"],
                 "vbr_flags": ji["vbr_flags"], "container_size": ji["container_size"],
                 "containers": ji["containers"], "objects": ji["objects"],
                 "objects_error": ji["objects_error"],
                 "check_failures": ji.get("check", {}).get("failures"),
                 "strict_errors": ji_s.get("strict", {}).get("errors")},
        "roots": {},
        "log": refsraw.log_control(image, offset),
        "files": dump_files(tools, image, offset, hashes),
    }
    d["log"]["forms"] = [list(x) for x in d["log"]["forms"]]
    for lcn, _, f in cks:
        f = dict(f, lcn=lcn)
        d["checkpoints"].append(f)
    for r in ji["roots"]:
        d["roots"]["0x%02x" % r["table_id"]] = {"real": r["real"], "pages": r.get("pages"),
                                                "rows": r.get("rows"), "error": r.get("error")}
    return d


# --- command line ------------------------------------------------------------------------------

def main(argv):
    step = None
    tools = refsraw.default_tools()
    off_o = off_w = 0
    hashes = True
    want_json = False
    report = None
    dump_o = dump_w = None
    dump_only = False
    off_d = 0
    rest = []
    i = 0
    try:
        while i < len(argv):
            a = argv[i]
            if a in ("-h", "--help"):
                sys.stdout.write(__doc__)
                return 0
            if a == "--no-hash":
                hashes = False
            elif a == "--json":
                want_json = True
            elif a == "--dump":
                dump_only = True
            elif a in ("--step", "--tools", "--offset-ours", "--offset-win", "--offset", "--report",
                       "--dump-ours", "--dump-win"):
                v = argv[i + 1]
                i += 1
                if a == "--step":
                    step = v
                elif a == "--tools":
                    tools = v
                elif a == "--offset-ours":
                    off_o = int(v, 0)
                elif a == "--offset-win":
                    off_w = int(v, 0)
                elif a == "--offset":
                    off_d = int(v, 0)
                elif a == "--report":
                    report = v
                elif a == "--dump-ours":
                    dump_o = v
                else:
                    dump_w = v
            elif a.startswith("-"):
                raise ValueError("unknown option " + a)
            else:
                rest.append(a)
            i += 1
    except (IndexError, ValueError) as e:
        sys.stderr.write("compare.py: %s\n" % e)
        return 2
    try:
        if dump_only:
            if len(rest) != 1:
                sys.stderr.write("compare.py: --dump needs one image\n")
                return 2
            print(json.dumps(dump_image(tools, rest[0], off_d, hashes), indent=1, sort_keys=True))
            return 0
        if step not in STEPS:
            sys.stderr.write("compare.py: --step U1, U2 or U3 is required\n")
            return 2
        if dump_o and dump_w and not rest:
            with open(dump_o) as f:
                ours = json.load(f)
            with open(dump_w) as f:
                win = json.load(f)
        elif len(rest) == 2 and not dump_o and not dump_w:
            ours = dump_image(tools, rest[0], off_o, hashes)
            win = dump_image(tools, rest[1], off_w, hashes)
        else:
            sys.stderr.write("compare.py: give OURS.img WINDOWS.img, or both --dump-ours and --dump-win\n")
            return 2
    except (RuntimeError, ValueError, OSError, KeyError) as e:
        sys.stderr.write("compare.py: %s\n" % e)
        return 2
    diffs = compare_dumps(ours, win, step)
    ok = verdict(diffs)
    if want_json:
        text = json.dumps({"step": step, "ok": ok, "differences": diffs, "gaps": GAPS}, indent=1)
    else:
        text = render(diffs, step)
    if report:
        with open(report, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
