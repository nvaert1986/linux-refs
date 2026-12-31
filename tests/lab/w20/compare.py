#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# compare.py: evaluate one Windows check run (spec 029, part D, T019).
# Reads the run directory written by wincheck.sh and writes report.json and
# report.md. Test tooling only, Python 3 standard library, run with python3 -I.
#
# Usage: compare.py RUNDIR --before IMAGE [--expected MANIFEST]
#                   [--build DIR] [--json OUT] [--md OUT]
# Exit status: 0 no check failed, 1 a check failed, 2 usage.

import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
LAB = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(LAB))
TIMEOUT = 900


def check(name, status, evidence):
    return {"name": name, "status": status, "evidence": evidence}


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def run(argv):
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           errors="replace", timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "", "%s: %s" % (argv[0], e)
    return p.returncode, p.stdout, p.stderr


def tail(text, n=4000):
    text = text.strip()
    return text if len(text) <= n else text[:n] + "\n...(cut)"


def stage_data(result, name):
    st = (result.get("stages") or {}).get(name)
    if not isinstance(st, dict):
        return None
    d = st.get("data")
    return d if isinstance(d, dict) else {}


# --- 1. guest ---------------------------------------------------------------

def check_guest(result):
    if result is None:
        return check("guest", "fail", "result.json is missing or unreadable")
    problems = []
    if result.get("complete") is not True:
        problems.append("complete is not true (the guest script did not finish)")
    errs = result.get("errors") or []
    for e in errs:
        if isinstance(e, dict):
            problems.append("error in %s: %s" % (e.get("step"), e.get("message")))
        else:
            problems.append("error: %s" % e)
    for name, st in (result.get("stages") or {}).items():
        if isinstance(st, dict) and st.get("ok") is not True:
            problems.append("stage %s failed: %s" % (name, st.get("error", "ok is not true")))
    if result.get("passed") is False and not problems:
        problems.append("the guest script says passed=false")
    if problems:
        return check("guest", "fail", "\n".join(problems))
    return check("guest", "pass", "complete, no errors, every stage ok")


# --- 2. windows events ------------------------------------------------------

def to_int(text):
    t = str(text).strip().replace(",", "").replace(" ", "")
    try:
        return int(t, 0)
    except ValueError:
        pass
    m = re.search(r"-?\d+", t)
    return int(m.group(0)) if m else None


def to_bool(value):
    if isinstance(value, bool):
        return value
    t = str(value).strip().lower()
    if t in ("true", "yes", "1", "on"):
        return True
    if t in ("false", "no", "0", "off"):
        return False
    return None


def field(fields, wanted):
    wanted = wanted.lower()
    for k, v in (fields or {}).items():
        if str(k).strip().lower() == wanted:
            return v
    return None


def check_events(result, before_clean, before_version):
    if result is None:
        return check("windows-events", "fail", "no result.json")
    notes, fails, warns = [], [], []
    sysl = stage_data(result, "systemlog")
    if sysl is None:
        fails.append("no systemlog stage in result.json")
    else:
        for e in sysl.get("events") or []:
            level = e.get("level")
            eid = e.get("id")
            line = "id %s level %s (%s) %s: %s" % (
                eid, level, e.get("level_name"), e.get("provider"),
                str(e.get("message", "")).strip()[:300])
            if eid in (133, 135) or level in (1, 2):
                fails.append(line)
            elif level == 3:
                warns.append(line)
        for e in sysl.get("operational_errors") or []:
            fails.append("ReFS Operational id %s level %s: %s" % (
                e.get("id"), e.get("level"), str(e.get("message", "")).strip()[:300]))
    ev4 = stage_data(result, "event4")
    events = (ev4 or {}).get("events") or []
    if not events:
        if before_version in ("3.7", "3.14"):
            warns.append("no event 4 although version %s writes it" % before_version)
        else:
            notes.append("event 4: none (this version does not write it): skip")
    else:
        for i, e in enumerate(events):
            f = e.get("fields") or {}
            dirty = to_bool(field(f, "Last Shutdown Was Dirty"))
            start = to_int(field(f, "Log Restart Start LSN"))
            last = to_int(field(f, "Log Restart Last LSN"))
            notes.append("event 4 #%d: dirty=%s restart start=%s last=%s"
                         % (i, dirty, start, last))
            if before_clean is True:
                if dirty is True:
                    fails.append("event 4 #%d: Last Shutdown Was Dirty is true "
                                 "after a clean before image" % i)
                if start is None or last is None:
                    warns.append("event 4 #%d: restart LSNs missing or unreadable" % i)
                elif start != last:
                    fails.append("event 4 #%d: log restart start LSN %d != last "
                                 "LSN %d (a range was replayed)" % (i, start, last))
            else:
                notes.append("before image had no clean payload: dirty/LSN not judged")
    if fails:
        return check("windows-events", "fail", "\n".join(fails + warns + notes))
    if warns:
        return check("windows-events", "warn", "\n".join(warns + notes))
    return check("windows-events", "pass", "\n".join(["no error events, no 133/135"] + notes))


# --- 3. refsutil --------------------------------------------------------------

# `refsutil leak /d /v` prints one heading per pass ("Pass 1 ...", up to five
# on 3.7) and the totals as "<n> leaked clusters" / "<n> leaked references"
# (F-WR-072). Only a number next to one of those nouns counts; the pass
# numbers in the headings are not leak counts.
LEAK_AFTER = re.compile(r"(?<![\w/:.])(\d[\d,]*)\s+leaked\s+(?:clusters?|references?)\b", re.I)
LEAK_BEFORE = re.compile(r"\bleaked\s+(?:clusters?|references?)\s*(?:[:=]|-|are|is|found)?\s*"
                         r"(\d[\d,]*)(?![\w:.])", re.I)
PASS_HEADING = re.compile(r"^\s*pass\s+\d+(?:\s*(?:of|/)\s*\d+)?\s*[:.\-]?", re.I)

# The tool exits with 21 or 793 on clean volumes, so the exit code is no
# verdict; the parsed totals are. Only a crash (access violation,
# 0xC0000005, as signed or unsigned 32 bit) is a failure by itself.
CRASH_CODES = (-1073741819, 0xC0000005)
# A pass that gave up ends with this line (seen with exit codes 112, 433
# and 21); the totals printed before it are no verdict then.
LEAK_INCOMPLETE = re.compile(r"leak\s+detection\s+and\s+fixing\s+did\s+not\s+complete\s+successfully",
                             re.I)


def parse_leaks(text):
    """Return [(count, line)] for the leak totals in `refsutil leak` output."""
    nums = []
    for line in text.splitlines():
        if re.match(r"\s*(command|refsutil)\b", line, re.I):
            continue
        line = PASS_HEADING.sub("", line)
        for rx in (LEAK_AFTER, LEAK_BEFORE):
            for m in rx.finditer(line):
                nums.append((int(m.group(1).replace(",", "")), line.strip()))
    return nums


def is_1x(version):
    return str(version or "").startswith("1.")


def check_refsutil(result, version=None):
    if result is None:
        return check("refsutil", "fail", "no result.json")
    d = stage_data(result, "refsutil")
    if d is None and is_1x(version):
        return check("refsutil", "skip", "Windows has no refsutil for ReFS %s "
                     "(F-WR-092)" % version)
    if d is None:
        return check("refsutil", "fail", "no refsutil stage in result.json")
    fails, warns, notes = [], [], []
    salv = d.get("salvage") or {}
    leak = d.get("leak") or {}
    for label, r in (("salvage -D", salv), ("leak", leak)):
        if r.get("timed_out"):
            fails.append("%s timed out" % label)
        code = r.get("exit_code")
        if code is None and not r.get("timed_out"):
            fails.append("%s did not run (%s)" % (label, r.get("error", "no exit code")))
        elif label == "leak":
            # leak: judged by the parsed counts below, except for a crash
            if code in CRASH_CODES:
                fails.append("leak crashed (exit code %s)" % code)
        elif code not in (0, None):
            fails.append("%s exit code %s" % (label, code))
    sout = str(salv.get("stdout", ""))
    if "no corruption is detected" not in sout.lower():
        fails.append('salvage -D output lacks "No corruption is detected":\n' + tail(sout, 1500))
    else:
        notes.append("salvage: No corruption is detected")
    lout = str(leak.get("stdout", "")) + "\n" + str(leak.get("stderr", ""))
    nums = parse_leaks(lout)
    if LEAK_INCOMPLETE.search(lout):
        fails.append("leak: the leak detection did not complete (exit code %s): no verdict"
                     % leak.get("exit_code"))
    if any(n for n, _ in nums):
        for n, line in nums:
            if n:
                fails.append("leak: %s" % line)
    elif nums:
        notes.append("leak: all reported counts are zero (%d totals, exit code %s)"
                     % (len(nums), leak.get("exit_code")))
    elif leak.get("exit_code") is not None and leak.get("exit_code") not in CRASH_CODES:
        fails.append("leak output has no parsable totals (exit code %s), raw text:\n%s"
                     % (leak.get("exit_code"), tail(lout, 1500)))
    if fails:
        return check("refsutil", "fail", "\n".join(fails + warns + notes))
    if warns:
        return check("refsutil", "warn", "\n".join(warns + notes))
    return check("refsutil", "pass", "\n".join(notes))


# --- 4. strict checker ----------------------------------------------------------

def strict(refs_info, image):
    """Return (status, evidence, parsed or None)."""
    if not os.path.exists(image):
        return "fail", "image missing: %s" % image, None
    rc, out, err = run([refs_info, "--strict", "--json", image])
    if rc is None:
        return "fail", err, None
    if rc == 2:
        return "skip", tail(err or out, 600), None
    try:
        d = json.loads(out)
    except ValueError:
        return "fail", "refs-info exit %s, no JSON: %s" % (rc, tail(err or out, 600)), None
    s = d.get("strict")
    if not isinstance(s, dict):
        return "fail", "refs-info exit %s, no strict section: %s" % (rc, tail(err, 600)), d
    lines = ["errors %s, warnings %s, clean_payload %s"
             % (s.get("errors"), s.get("warnings"), s.get("clean_payload"))]
    for f in s.get("findings") or []:
        lines.append("%s %s %s: %s" % (f.get("severity"), f.get("check"),
                                       f.get("fact", ""), f.get("text", "")))
    if (s.get("errors") or 0) > 0:
        status = "fail"
    elif (s.get("warnings") or 0) > 0:
        status = "warn"
    else:
        status = "pass"
    return status, "\n".join(lines), d


# --- 5, 6. manifests --------------------------------------------------------------

# seconds a directory time on disk may differ from Windows' scan, later or
# earlier (F-WR-113)
DIR_TIME_SLACK = 5


def first_scan(version):
    """Windows' scan before anything was changed (1.x: no read-only mount)"""
    return "manifest-rw.json" if is_1x(version) else "manifest-ro.json"


def check_reader(rundir, build, after, version=None):
    man = os.path.join(rundir, "manifest-after.json")
    if not os.path.exists(man):
        man = os.path.join(rundir, first_scan(version))
    if not os.path.exists(man):
        return check("reader-vs-windows", "skip", "no manifest in the run directory")
    if not os.path.exists(after):
        return check("reader-vs-windows", "fail", "after.raw missing")
    rc, out, err = run([os.path.join(build, "refs-ls"), "-R", "--json", after])
    if rc != 0:
        return check("reader-vs-windows", "fail",
                     "refs-ls exit %s: %s" % (rc, tail(err, 1000)))
    listing = os.path.join(rundir, ".listing-after.json")
    try:
        with open(listing, "w", encoding="utf-8") as f:
            f.write(out)
        # a directory's times can differ a little from the online scan, later
        # (Windows updates them after it) or earlier (F-WR-113): the same
        # bound both ways, directories only
        cmd = [sys.executable, "-I", os.path.join(LAB, "manifest-check.py"),
               "--dir-time-slack", str(DIR_TIME_SLACK)]
        ops = os.path.join(rundir, "ops.json")
        if man.endswith("manifest-after.json") and os.path.exists(ops):
            cmd += ["--windows-ops", ops]
        rc, o, e = run(cmd + [man, listing])
    finally:
        try:
            os.unlink(listing)
        except OSError:
            pass
    text = "manifest %s\n%s" % (os.path.basename(man), tail(o + e, 3000))
    return check("reader-vs-windows", "pass" if rc == 0 else "fail", text)


def check_model(rundir, expected, scan="manifest-ro.json",
                name="model-vs-windows"):
    """The model's expected manifest against one of Windows' scans: the
    read-only one (before Windows' step) or manifest-after.json (after it,
    part E's sequences)."""
    import step
    got_path = os.path.join(rundir, scan)
    if not os.path.exists(got_path):
        return check(name, "fail", "%s missing" % scan)
    try:
        diffs = step.compare_manifests(load_json(expected), load_json(got_path),
                                       ignore_streams=False)
    except (OSError, ValueError, KeyError) as e:
        return check(name, "fail", "cannot compare: %s" % e)
    if not diffs:
        return check(name, "pass", "expected manifest equals Windows' scan (%s)" % scan)
    more = "" if len(diffs) <= 20 else "\n... %d more" % (len(diffs) - 20)
    return check(name, "fail",
                 "%d differences\n%s%s" % (len(diffs), "\n".join(diffs[:20]), more))


# --- report -------------------------------------------------------------------------

def render_md(report):
    out = ["# Windows check report", "",
           "Result: **%s**" % report["result"]]
    if report["first_failure"]:
        ff = next(c for c in report["checks"] if c["name"] == report["first_failure"])
        out += ["", "## First failure: %s" % ff["name"], "", "```", ff["evidence"], "```"]
    out += ["", "## All checks", ""]
    for c in report["checks"]:
        out += ["### %s: %s" % (c["name"], c["status"]), "", "```", c["evidence"], "```", ""]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate one Windows check run.")
    ap.add_argument("rundir")
    ap.add_argument("--before", required=True)
    ap.add_argument("--expected")
    ap.add_argument("--expected-after",
                    help="the model's manifest after the step, against "
                         "Windows' manifest-after.json")
    ap.add_argument("--build", default=os.path.join(ROOT, "userspace", "build"))
    ap.add_argument("--json")
    ap.add_argument("--md")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    if not os.path.isdir(a.rundir):
        print("compare.py: no such run directory: %s" % a.rundir, file=sys.stderr)
        return 2
    refs_info = os.path.join(a.build, "refs-info")
    if not os.access(refs_info, os.X_OK) or not os.access(os.path.join(a.build, "refs-ls"), os.X_OK):
        print("compare.py: refs-info/refs-ls not built in %s" % a.build, file=sys.stderr)
        return 2

    result = None
    try:
        result = load_json(os.path.join(a.rundir, "result.json"))
    except (OSError, ValueError):
        pass

    sb_status, sb_ev, sb = strict(refs_info, a.before)
    sa_status, sa_ev, _ = strict(refs_info, os.path.join(a.rundir, "after.raw"))
    before_clean = ((sb or {}).get("strict") or {}).get("clean_payload")
    before_version = (sb or {}).get("version")

    checks = [check_guest(result),
              check_events(result, before_clean, before_version),
              check_refsutil(result, before_version),
              check("strict-before", sb_status, sb_ev),
              check("strict-after", sa_status, sa_ev),
              check_reader(a.rundir, a.build, os.path.join(a.rundir, "after.raw"),
                           before_version)]
    if a.expected:
        checks.append(check_model(a.rundir, a.expected,
                                  first_scan(before_version)))
    if a.expected_after:
        checks.append(check_model(a.rundir, a.expected_after,
                                  "manifest-after.json", "model-after-step"))
    failed = [c["name"] for c in checks if c["status"] == "fail"]
    report = {"result": "fail" if failed else "pass",
              "first_failure": failed[0] if failed else None,
              "failed": failed, "rundir": a.rundir, "before": a.before,
              "checks": checks}
    jpath = a.json or os.path.join(a.rundir, "report.json")
    mpath = a.md or os.path.join(a.rundir, "report.md")
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    with open(mpath, "w", encoding="utf-8") as f:
        f.write(render_md(report))
    print("%s%s" % (report["result"], (": " + ", ".join(failed)) if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
