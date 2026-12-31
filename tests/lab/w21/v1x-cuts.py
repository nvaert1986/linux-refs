#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""v1x-cuts.py: one power cut image per operation class of ReFS 1.x, for the
Windows of its version (spec 057 T087, CR-4).

Usage: v1x-cuts.py --rset SET --out DIR [--tools DIR] [--versions 1.1,1.2]
                   [--only CLASS,...]

SET is the seed set of roundtrip-set.sh --v1x. For each class our core writer
(refs-wstep, a build with the test hooks) changes a seed: first files and
folders to work on, committed, then the operations of the class, whose commit
is cut in two ways:
  old   the last cut that still shows the volume as it was before: all of
        the new state may be on the disk but the checkpoint
  new   the first cut that shows all of the class: the checkpoint is there,
        nothing after it, and the volume was never unmounted
Each class has one of the two, 1.1 the other one than 1.2; what cannot be
"old" (data written in place) is "new". Every image is unclean (payload words 0/0,
payload1x.py), clean for the strict checker, and equal to one of the two states.

DIR/cuts.tsv: name, class, version, state, cut, events, image, manifest
DIR/VERSION-CLASS.raw (sparse), .json (listing.py: what Windows must show),
.step (all operations). Exit status: 0 done, 1 a class failed, 2 usage.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, "..", "..", "..")
W20 = os.path.join(HERE, "..", "w20")
for d in (W20, os.path.join(HERE, "..", "wfuzz"),
          os.path.join(REPO, "tests", "crash")):
    sys.path.insert(0, d)
import listing  # noqa: E402
import payload1x  # noqa: E402
import step as steplib  # noqa: E402
import wfuzz  # noqa: E402

FILES = """mkdir /cut
create /cut/f1 size=100000 pattern=lab seed=1
create /cut/f2 size=3000 pattern=lab seed=2
create /cut/f3 size=300000 pattern=lab seed=3
mkdir /cut/d1
mkdir /cut/d1/sub
mkdir /cut/d2
create /cut/d1/g1 size=70000 pattern=lab seed=4
"""
MANY = "mkdir /cut\n" + "".join(
    "create /cut/name-%03d.txt size=%d pattern=lab seed=%d\n"
    % (i, i * 7, i) for i in range(1, 90))

# class: seed, what is there before, the operations. Files that Windows
# made are in it where the seed has some (A, B: "moved"; int: "integ").
CLASSES = (
    ("create", "moved", FILES, """create /cut/new1 size=150000 pattern=lab seed=20
create /B/C/new2 size=0 pattern=lab seed=21
create /new3 size=5000 pattern=lab seed=22
"""),
    ("write", "moved", FILES, """write /cut/f3 off=65536 len=131072 seed=23
write /cut/f1 off=100 len=5000 seed=24
"""),
    ("extend", "moved", FILES, """append /cut/f1 len=200000 seed=25
append /cut/f2 len=90000 seed=26
extend /cut/f3 size=700000
"""),
    ("truncate", "moved", FILES, """trunc /cut/f1 size=1000
trunc /cut/f3 size=131072
overwrite /cut/f2 size=80000 seed=27
"""),
    ("delete", "moved", FILES, """delete /cut/f1
delete /cut/d1/g1
delete /B/f1m
"""),
    ("rename", "moved", FILES, """rename /cut/f1 /cut/a-new-name
rename /B/f1m /B/other
rename /cut/f2 /cut/f3
rename /cut/d1 /cut/folder
"""),
    ("move", "moved", FILES, """move /cut/f1 /A/f1
move /B/C /cut/d2/C
move /B/f1m /cut/f1m
"""),
    ("folders", "moved", FILES, """mkdir /cut/d3
mkdir /cut/d3/deep
mkdir /A/made
rmdir /cut/d1/sub
rmdir /cut/d2
"""),
    ("attributes", "moved", FILES, """setattr /cut/f1 readonly=1
attrib /cut/f2 bits=38
settime /cut/f3 mtime=2021-03-04T05:06:07Z atime=2021-03-05T00:00:00Z
settime /cut/d1 mtime=2022-03-04T05:06:07Z
"""),
    ("sparse", "moved", FILES, """sparse /cut/holes size=600000 zero=65536,262144 seed=28
falloc /cut/f3 size=131072 punch=1
"""),
    ("integrity", "integ", """create /int/ours size=200000 pattern=lab seed=5
""", """create /int/new size=100000 pattern=lab seed=29
write /int/ours off=70000 len=60000 seed=30
overwrite /int/a3k size=5000 seed=35
rename /int/a4k /int/renamed
delete /plain/p20k
"""),
    ("split", "leaves", MANY, "".join(
        "create /cut/later-%03d.txt size=%d pattern=lab seed=%d\n"
        % (i, i * 5, i + 500) for i in range(1, 120)) + "".join(
        "delete /cut/name-%03d.txt\n" % i for i in range(1, 40))),
    ("streams", "moved", FILES + """stream /cut/f1:one size=90000 seed=31
stream /cut/f2:two size=300 seed=32
""", """stream /cut/f1:three size=120000 seed=33
stream /cut/f1:one size=50 seed=34
delete /cut/f2:two
"""),
)
ONLY_12 = ("streams",)


class CutError(Exception):
    pass


def parse(text):
    return steplib.parse_text("step v2 seed=1 gen=3\n" + text)


def entries(man):
    return sorted(man["entries"], key=lambda e: e["path"])


def make(a, version, index, name, seed, before, ops):
    image = os.path.join(a.rset, "%s-64k-%s" % (version, seed), "seed.raw")
    out = os.path.join(a.out, "%s-%s" % (version, name))
    work = out + ".work"
    os.makedirs(work, exist_ok=True)
    full = parse(before + "commit\n" + ops + "commit\n")
    ncommit = [i for i, op in enumerate(full["ops"]) if op["op"] == "commit"]
    flat = os.path.join(work, "ops.flat")
    with open(flat, "w", encoding="utf-8") as f:
        f.write(wfuzz.flat_lines(full))
    with open(out + ".step", "w", encoding="utf-8") as f:
        f.write(steplib.format_step(full))

    def wstep(cuts, *more):
        rc, err, _ = wfuzz.execute(os.path.join(a.tools, "refs-wstep"), image,
                                   flat, work, cuts, 1, extra=more,
                                   version=version)
        if rc:
            raise CutError("refs-wstep: exit %s %s" % (rc, err.strip()[:300]))

    wstep("all")
    with open(os.path.join(work, "ops.json"), encoding="utf-8") as f:
        bad = [r for r in json.load(f) if r.get("errno")]
    if bad:
        raise CutError("%s: errno %d" % (steplib.format_op(
            full["ops"][bad[0]["index"]]), bad[0]["errno"]))
    old = new = None
    start = events = 0
    cuts = []
    with open(os.path.join(work, "checks.jsonl"), encoding="utf-8") as f:
        for line in f:
            c = json.loads(line)
            if c["kind"] == "commit" and c["op"] == ncommit[0]:
                old, start = entries(c["manifest"]), c["events"]
            elif c["kind"] == "commit":
                new = entries(c["manifest"])
            elif c["kind"] == "final":
                events = c["events"]
                if entries(c["manifest"]) != new:
                    raise CutError("the unmount changed the listing")
            elif c["kind"] == "cut" and c["n"] > start:
                cuts.append(c)
    # the model, which knows nothing of the writer, agrees on both states
    model = steplib.load_manifest(listing.listing(image, a.tools),
                                  steplib.RULES[version]())
    for text, want in ((before, old), (ops, new)):
        model.apply_step(parse(text))
        diff = steplib.compare_manifests(model.manifest(), {"entries": want})
        if diff:
            raise CutError("the writer's state is not the model's: %s"
                           % "; ".join(diff[:3]))
    at = {"old": [c["n"] for c in cuts if entries(c["manifest"]) == old],
          "new": [c["n"] for c in cuts if entries(c["manifest"]) == new]}
    state = "old" if (index + (version == "1.2")) % 2 else "new"
    if state == "old" and not at["old"]:
        state = "new"
    if not at[state]:
        raise CutError("no cut shows the state %r" % state)
    cut = at["old"][-1] if state == "old" else at["new"][0]
    if os.path.exists(out + ".raw"):
        os.unlink(out + ".raw")
    wstep(0, "--save-cut", "%d:%s" % (cut, out + ".raw"))
    man = listing.listing(out + ".raw", a.tools)
    diff = steplib.compare_manifests({"entries": old if state == "old"
                                      else new}, man)
    if diff:
        raise CutError("the saved cut is another one: %s" % diff[0])
    bad = payload1x.check(payload1x.slots(image),
                          payload1x.slots(out + ".raw"))
    if bad:
        raise CutError("payload words: %s" % "; ".join(bad))
    r = subprocess.run([os.path.join(a.tools, "refs-info"), "--check",
                        "--strict", out + ".raw"], capture_output=True,
                       text=True)
    if r.returncode or " 0 errors" not in " " + \
            r.stdout.split("Result:")[-1].strip():
        raise CutError("strict checker: %s" % r.stdout.strip()[-200:])
    with open(out + ".json", "w", encoding="utf-8") as f:
        json.dump(man, f, indent=1)
    for n in os.listdir(work):
        os.unlink(os.path.join(work, n))
    os.rmdir(work)
    return ["%s-%s" % (version, name), name, version, state, str(cut),
            str(events), out + ".raw", out + ".json"]


def plan(versions, only=()):
    """(version, index, class) of every image"""
    return [(v, i, c) for v in versions for i, c in enumerate(CLASSES)
            if (not only or c[0] in only)
            and not (v == "1.1" and c[0] in ONLY_12)]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--rset", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tools", default=os.path.join(REPO, "userspace", "build",
                                                    "test"))
    ap.add_argument("--versions", default="1.1,1.2")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    bad = 0
    rows = []
    for version, i, c in plan(a.versions.split(","),
                              [x for x in a.only.split(",") if x]):
        try:
            rows.append(make(a, version, i, *c))
            print("\t".join(rows[-1][:6]), flush=True)
        except (CutError, listing.ListingError, steplib.StepError,
                steplib.ModelError, OSError) as e:
            print("FAIL %s-%s: %s" % (version, c[0], e), flush=True)
            bad = 1
    with open(os.path.join(a.out, "cuts.tsv"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write("\t".join(r) + "\n")
    return bad


if __name__ == "__main__":
    sys.exit(main())
