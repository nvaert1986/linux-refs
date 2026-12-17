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
  compare.py --step U1..U13 [--tools DIR] [--offset-ours N] [--offset-win N]
             [--no-hash] [--json] [--report FILE] OURS.img WINDOWS.img
  compare.py --step U1..U13 --dump-ours FILE.json --dump-win FILE.json
  compare.py --dump [--tools DIR] [--offset N] [--no-hash] IMAGE
Exit status: 0 no difference outside the allowed list, 1 a difference, 2 usage
or a tool failed, 3 every difference outside the allowed list waits for an
open question (OPEN_GAPS; spec 048).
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

STEPS = tuple("U%d" % i for i in range(1, 14))
# The steps from 3.1 and 3.2 (spec 048), and their targets
OLD12 = ["U4", "U5", "U7", "U8", "U10", "U11"]
TO314 = ["U2", "U3", "U10", "U11", "U12", "U13"]
ABSENT = "<absent>"

GAPS = [
    "object list (refs-info exposes the object count only)",
    "record schema per file and directory (no tool exposes it)",
    "allocator bitmaps, free counts and +0x16 (mount allocations change them)",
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
    {"id": "vbr-backup-mark-33", "fact": "F-VBR-030, F-WR-126",
     "pattern": r"vbr\.backup\.flags", "steps": ["U12"], "ours": 0x06, "windows": 0x86,
     "why": "Windows leaves 0x86 in the backup boot sector of a 3.3 source, the mark of its first mount (048 FR-013)"},
    {"id": "vbr-backup-mark-33-sum", "fact": "F-VBR-030",
     "pattern": r"vbr\.backup\.checksum", "steps": ["U12"],
     "why": "the backup checksum that follows from the mark"},
    {"id": "vbr-backup-mark-g10", "fact": "F-VBR-030, F-WR-126 G-10",
     "pattern": r"vbr\.backup\.flags", "steps": ["U13"], "ours": 0x06, "windows": 0x86,
     "why": "Server 2025 leaves the backup boot sector of a 3.4 volume Server 2022 upgraded at 3.7 with 0x86, the mark of its first mount (F-WR-126 G-10)"},
    {"id": "vbr-backup-mark-g10-sum", "fact": "F-VBR-030",
     "pattern": r"vbr\.backup\.checksum", "steps": ["U13"],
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
     "pattern": r"struct\.cont[78]\.status\.\w+", "steps": None, "provisional": True,
     "why": "status bits 0x2000/0x4000 follow table 0x21, which the target Windows' own mount allocations change; root 8 gets them only where a mount rewrites the row (F-WR-126)"},
    {"id": "container-state-root8", "fact": "F-WR-126",
     "pattern": r"struct\.cont8\.state\.\w+", "steps": None, "provisional": True,
     "why": "the second copy (root 8) is rewritten per row by Windows' mount only (F-WR-126 'Container table')"},
    {"id": "container-words314", "fact": "F-WR-126 U-11 (\"The 3.14 words of the container roots\", V+D)",
     "pattern": r"struct\.cont[78]\.w(58|78|80)", "steps": ["U3", "U13"], "ours": 0,
     "why": "Server 2025 fills the container roots' +0x58, +0x78, +0x7C, +0x80 at its first read-write mount when they are 0, whatever the version; not required, an upgrade tool may leave them 0"},
    {"id": "root11-split", "fact": "F-WR-126",
     "pattern": r"roots\.0x0f\.(rows|pages)", "steps": ["U10"], "check": _windows_ge,
     "why": "Server 2025 splits root 11's one row from 3.1 into three at its mount; Server 2022 keeps it (F-WR-126 'Root 11')"},
    {"id": "mount-parent-child-rows", "fact": "F-OBJ-016, F-WR-126",
     "pattern": r"roots\.0x04\.(rows|pages)", "steps": TO314, "check": _windows_ge,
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


# Differences the oracle shows that no fact covers yet: none since U-8 to U-11
# (spec 048 QUESTIONS-DRAFT, G-10) are facts (F-WR-126 "Container table and
# table 0x21's summary from 3.1 to 3.3"). An entry {"id", "pattern", "steps"}
# keeps a difference a failure that the report names by its question.
OPEN_GAPS = []


def open_gap(key, step):
    """The open question a difference waits for, or None."""
    for g in OPEN_GAPS:
        if step in g["steps"] and re.fullmatch(g["pattern"], key):
            return g["id"]
    return None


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
                      "fact": e["fact"] if e else None, "entry": e["id"] if e else None,
                      "gap": None if e else open_gap(key, step)})
    return diffs


def verdict(diffs):
    return not any(not d["allowed"] for d in diffs)


def only_gaps(diffs):
    """True when every difference outside the allowed list waits for an open gap."""
    bad = [d for d in diffs if not d["allowed"]]
    return bool(bad) and all(d.get("gap") for d in bad)


def render(diffs, step, gaps=GAPS):
    lines = []
    bad = [d for d in diffs if not d["allowed"]]
    ok = [d for d in diffs if d["allowed"]]
    lines.append("compare %s: %d differences outside the allowed list, %d allowed" % (step, len(bad), len(ok)))
    for d in bad:
        lines.append("  FAIL%s %s: ours %r, windows %r" % (" [open %s]" % d["gap"] if d.get("gap") else "",
                                                       d["key"], d["ours"], d["windows"]))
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


def _u64(b, o):
    return int.from_bytes(b[o:o + 8], "little") if len(b) >= o + 8 else None


def _tsa(area):
    """The table-specific area of a root's index root (its offset at +4)."""
    off = int.from_bytes(area[4:6], "little")
    return area[off:]


def dump_struct(tools, image, offset=0):
    """The structure rb-tdump shows (spec 048): table 0x21's summary words and
    rows, the container table's root words and state words, the schema IDs,
    the object table roots' words, row 0x520 of objects 0x500/0x501."""
    if offset:
        return {"skipped": "offset"}
    rc, out = _run_lines(tools, "rb-tdump", [image])
    if rc != 0:
        raise RuntimeError("rb-tdump failed (%d) on %s" % (rc, image))
    area = {}
    rows = {}
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 3 and f[1] == "rootarea":
            area[f[0]] = bytes.fromhex(f[2])
        elif len(f) >= 4 and f[1] == "row" and f[3].startswith("k="):
            v = f[4][2:] if len(f) > 4 and f[4].startswith("v=") else ""
            rows.setdefault(f[0], []).append((bytes.fromhex(f[3][2:]), bytes.fromhex(v)))
    d = {}
    if "root1" in area:
        t = _tsa(area["root1"])
        zones = []
        for i in range(20):
            o = 0x38 + 18 * i
            if len(t) < o + 18 or not _u64(t, o + 8):
                break
            zones.append("%x+%x:%03x" % (_u64(t, o), _u64(t, o + 8), int.from_bytes(t[o + 16:o + 18], "little")))
        d["alloc21"] = {"word": _u64(t, 0), "zones": zones, "rows": []}
        for k, v in rows.get("root1", []):
            if len(v) < 0x18:
                continue
            flags = int.from_bytes(v[0x12:0x14], "little")
            r = "%x+%x fmt%d" % (_u64(v, 0), _u64(v, 8), v[0x15])
            if flags & 0xC:
                r += " reserve%x %s" % (flags & 0xC, "bitmap" if v[0x14] else "whole")
            d["alloc21"]["rows"].append(r)
    for root in ("root7", "root8"):
        if root not in area:
            continue
        t = _tsa(area[root])
        c = {"w10": _u64(t, 0x10), "flags": int.from_bytes(t[0x28:0x2C], "little"),
             "w58": _u64(t, 0x58), "w78": _u64(t, 0x78), "w80": _u64(t, 0x80),
             "state": {}, "status": {}}
        for k, v in rows.get(root, []):
            if len(v) < 0x18:
                continue
            st = int.from_bytes(v[0x14:0x18], "little")
            cid = "%x" % _u64(v, 0)
            c["state"][cid] = st & ~0x6000
            c["status"][cid] = st & 0x6000
        d["cont" + root[4:]] = c
    for root in ("root3", "root9"):
        d["schema" + root[4:]] = ["%x" % int.from_bytes(k[:4], "little") for k, _ in rows.get(root, [])]
    for root in ("root0", "root5"):
        if root in area:
            t = _tsa(area[root])
            d["obj" + root[4:]] = {"one": _u64(t, 0), "lastid": _u64(t, 0x10)}
    for obj in ("obj500", "obj501"):
        for k, v in rows.get(obj, []):
            if _u64(k, 0) == 0x520 and len(v) >= 0xB8:
                d[obj] = {"version": v[0x80:0x84].hex(), "b0": _u64(v, 0xB0)}
    return d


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
        "struct": dump_struct(tools, image, offset),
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
            sys.stderr.write("compare.py: --step U1 to U13 is required\n")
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
    if ok:
        return 0
    return 3 if only_gaps(diffs) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
