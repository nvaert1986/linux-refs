#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""v1x-unclean.py: ReFS 1.x volumes that were not shut down cleanly and then
written by our driver, for the Windows of their version (spec 057 T097, CR-6).

Usage: v1x-unclean.py --rset SET --out DIR [--tools DIR] [--versions 1.1,1.2]
                      [--only ROW,...] [--windows FOLDER] [--seeds FOLDER]

SET is the seed set of roundtrip-set.sh --v1x, --windows the folder of the
unclean volumes Windows left (EXP-066 and EXP-110; default the lab cache, only
read). The writer is refs-wstep (a build with the test hooks). The rows of each
version:
  win-live   Windows' own volume as it was while Windows wrote
  win-cut    Windows' own volume after a hard power-off
             both written by us, and unmounted
  ours-old   ours, cut before the checkpoint of a commit; then written
  ours-torn  ours, the checkpoint of the first commit torn; then written
  ours-idle  ours, cut after a checkpoint; then mounted and unmounted with
             nothing changed
  ours-twice as ours-old, and the session after the cut is cut as well, right
             after its copy of the checkpoint into the other slot: Windows
             finds two equal clocks and an unclean volume

--seeds: volumes for the writer fuzzer instead, as FOLDER/VERSION-64k-ROW-SEED/
seed.raw: the state found of each row but ours-twice, on seeds of SET.

DIR/cuts.tsv and the files beside it: as v1x-cuts.py makes them, so
"v1x-windows.sh cuts DIR" runs them. DIR/sources.tsv: name, what the volume was
made of, its SHA-256. Exit status: 0 done, 1 a row failed, 2 usage.
"""
import argparse
import hashlib
import importlib
import json
import os
import shutil
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
cuts = importlib.import_module("v1x-cuts")
listing, payload1x = cuts.listing, cuts.payload1x
steplib, wfuzz = cuts.steplib, cuts.wfuzz
CutError = cuts.CutError

WINDOWS = os.path.expanduser("~/Projects/linux-refs-images/cache/unclean")
EXP = {"1.1": "exp110", "1.2": "exp066"}
ROWS = ("win-live", "win-cut", "ours-old", "ours-torn", "ours-idle",
        "ours-twice")
SEEDS = ("fresh", "moved", "leaves", "4kn", "case", "sums", "integ",
         "fullvol")

# before the cut; the cut is in the last commit, or for "torn" in the first
FIRST = """mkdir /cut
create /cut/f1 size=100000 pattern=lab seed=1
create /cut/f2 size=3000 pattern=lab seed=2
create /cut/f3 size=300000 pattern=lab seed=3
commit
create /cut/f4 size=70000 pattern=lab seed=4
delete /cut/f1
rename /cut/f2 /cut/renamed
commit
"""
# the same for a volume without room
SMALL = """mkdir /cut
create /cut/f1 size=10 pattern=lab seed=1
commit
create /cut/f2 size=0 pattern=lab seed=2
rename /cut/f1 /cut/renamed
commit
"""
# after it: what takes clusters, gives them back and moves names
AGAIN = """mkdir /again
create /again/a size=200000 pattern=lab seed=41
create /again/b size=700 pattern=lab seed=42
commit
append /again/b len=90000 seed=43
delete /again/a
mkdir /again/sub
commit
create /again/sub/c size=400000 pattern=lab seed=44
rename /again/b /again/sub/d
overwrite /again/sub/d size=130000 seed=45
commit
"""
MANY = "".join("create /again/name-%03d.txt size=%d pattern=lab seed=%d\n"
               % (i, i * 7, i + 100) for i in range(1, 60)) + "commit\n"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 22)
            if not b:
                return h.hexdigest()
            h.update(b)


class Volume:
    """One volume and what is done to it, each step a new file"""

    def __init__(self, a, version, name, image):
        self.a, self.version, self.image = a, version, image
        self.out = os.path.join(a.out, "%s-%s" % (version, name))
        self.work = self.out + ".work"
        self.n = 0
        os.makedirs(self.work, exist_ok=True)

    def wstep(self, text, ncuts, *more):
        step = cuts.parse(text)
        flat = os.path.join(self.work, "ops.flat")
        with open(flat, "w", encoding="utf-8") as f:
            f.write(wfuzz.flat_lines(step))
        # 1: not one of the seeds that change the row counts
        rc, err, _ = wfuzz.execute(
            os.path.join(self.a.tools, "refs-wstep"), self.image, flat,
            self.work, ncuts, 1, extra=more, version=self.version)
        if rc:
            raise CutError("refs-wstep: exit %s %s" % (rc, err.strip()[:300]))
        with open(os.path.join(self.work, "ops.json"), encoding="utf-8") as f:
            bad = [r for r in json.load(f) if r.get("errno")]
        if bad:
            raise CutError("%s: errno %d" % (steplib.format_op(
                step["ops"][bad[0]["index"]]), bad[0]["errno"]))
        with open(os.path.join(self.work, "checks.jsonl"),
                  encoding="utf-8") as f:
            return [c["events"] for c in map(json.loads, f)
                    if c["kind"] in ("commit", "final")]

    def next(self):
        self.n += 1
        return os.path.join(self.work, "v%d.raw" % self.n)

    def cut(self, text, commit, last):
        """Cut in commit number @commit: with its checkpoint (@last) or
        without; the last events of a commit are that write and a flush"""
        at = self.wstep(text, 0)[commit]
        out = self.next()
        self.wstep(text, 0, "--save-cut",
                   "%d:%s" % (at - 1 if last else at - 2, out))
        self.image = out

    def torn(self, text):
        """The checkpoint of the first commit torn: the new clock is there, the
        rest of the slot is the older checkpoint with its checksum"""
        before = self.image
        self.cut(text, 0, False)
        with open(self.image, "r+b") as f:
            two = payload1x.slots(self.image)
            new = payload1x.newest(two)
            f.seek(payload1x.SUPERBLOCK * payload1x.BLOCK)
            sup = f.read(payload1x.BLOCK)
            at = payload1x.u32(sup, 0x50)
            other = payload1x.u64(sup, at + 8 * (two[0] is new))
            f.seek(other * payload1x.BLOCK + 0x40)
            f.write(struct.pack("<Q", new["clock"] + 1))
        two = payload1x.slots(self.image)
        if None not in two or payload1x.newest(two)["clock"] != \
                payload1x.newest(payload1x.slots(before))["clock"]:
            raise CutError("no torn checkpoint was made")

    def write(self, text):
        out = self.next()
        self.wstep(text, 0, "--save-image", out)
        self.image = out

    def twin(self, text):
        """Cut a session right after its first write to a slot"""
        for n in range(1, 40):
            out = self.next()
            self.wstep(text, 0, "--save-cut", "%d:%s" % (n, out))
            two = payload1x.slots(out)
            if None not in two and two[0]["clock"] == two[1]["clock"]:
                self.image = out
                return
            os.unlink(out)
        raise CutError("no copy of the checkpoint in the first 40 events")

    def strict(self, clean=True):
        r = cuts.subprocess.run(
            [os.path.join(self.a.tools, "refs-info"), "--check", "--strict",
             self.image], capture_output=True, text=True)
        res = " " + r.stdout.split("Result:")[-1].strip()
        if clean and (r.returncode or " 0 errors" not in res):
            raise CutError("strict checker: %s" % r.stdout.strip()[-200:])

    def done(self):
        shutil.rmtree(self.work)


def source(a, version, row):
    if row.startswith("win-"):
        return os.path.join(a.windows, "%s_%s.raw" % (EXP[version], row[4:]))
    # another seed for each row: names, a folder of 300, checksums
    seed = {"ours-old": "moved", "ours-torn": "leaves", "ours-idle": "sums",
            "ours-twice": "fresh"}[row]
    return os.path.join(a.rset, "%s-64k-%s" % (version, seed), "seed.raw")


def unclean(vol, row, first=FIRST):
    """The volume as it is found"""
    if row in ("ours-old", "ours-twice"):
        vol.cut(first, 1, False)
    elif row == "ours-idle":
        vol.cut(first, 1, True)
    elif row == "ours-torn":
        vol.torn(first)


def make(a, version, row):
    src = source(a, version, row)
    was = sha256(src)
    vol = Volume(a, version, row, src)
    unclean(vol, row)
    vol.strict(row != "ours-torn")
    two = payload1x.slots(vol.image)
    if None not in two and payload1x.newest(two)["payload"] != \
            payload1x.UNCLEAN:
        raise CutError("the volume found is clean")
    found = listing.listing(vol.image, a.tools)
    model = steplib.load_manifest(found, steplib.RULES[version]())
    text = AGAIN + (MANY if row in ("win-cut", "ours-torn") else "")
    if row == "ours-idle":
        text = ""
        vol.write("commit\n")
    elif row == "ours-twice":
        text = ""
        vol.twin(AGAIN)
    else:
        vol.write(text)
    vol.strict()
    two = payload1x.slots(vol.image)
    want = payload1x.UNCLEAN if row == "ours-twice" else payload1x.CLEAN
    if [c and c["payload"] for c in two] != [want, want]:
        raise CutError("payload words %s and %s"
                       % tuple(payload1x.words(c) for c in two))
    if text:
        model.apply_step(cuts.parse(text))
    man = listing.listing(vol.image, a.tools)
    diff = steplib.compare_manifests(model.manifest(), man)
    if diff:
        raise CutError("not the state expected: %s" % "; ".join(diff[:3]))
    os.replace(vol.image, vol.out + ".raw")
    vol.done()
    with open(vol.out + ".json", "w", encoding="utf-8") as f:
        json.dump(man, f, indent=1)
    if sha256(src) != was:
        raise CutError("%s was changed" % src)
    state = "unclean" if row == "ours-twice" else "clean"
    return (["%s-%s" % (version, row), row, version, state, "-", "-",
             vol.out + ".raw", vol.out + ".json"],
            ["%s-%s" % (version, row), src, was])


def seeds(a, version):
    bad = 0
    a.out = a.seeds
    os.makedirs(a.seeds, exist_ok=True)
    for row in ROWS[:-1]:
        for s in ("",) if row.startswith("win-") else SEEDS:
            src = source(a, version, row) if not s else os.path.join(
                a.rset, "%s-64k-%s" % (version, s), "seed.raw")
            name = "%s-64k-%s%s" % (version, row, s and "-" + s)
            to = os.path.join(a.seeds, name)
            os.makedirs(to, exist_ok=True)
            if not s:
                os.symlink(src, os.path.join(to, "seed.raw"))
                continue
            try:
                vol = Volume(a, version, row + "-" + s, src)
                unclean(vol, row, SMALL if s == "fullvol" else FIRST)
                os.chmod(vol.image, 0o400)
                os.replace(vol.image, os.path.join(to, "seed.raw"))
                vol.done()
                print(name, flush=True)
            except (CutError, OSError) as e:
                print("FAIL %s: %s" % (name, e), flush=True)
                bad = 1
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--rset", required=True)
    ap.add_argument("--out")
    ap.add_argument("--seeds")
    ap.add_argument("--windows", default=WINDOWS)
    ap.add_argument("--tools", default=os.path.join(
        cuts.REPO, "userspace", "build", "test"))
    ap.add_argument("--versions", default="1.1,1.2")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    only = [x for x in a.only.split(",") if x]
    if bool(a.out) == bool(a.seeds):
        ap.error("--out or --seeds")
    if [x for x in only if x not in ROWS]:
        ap.error("--only: %s" % ", ".join(ROWS))
    versions = a.versions.split(",")
    if a.seeds:
        a.seeds = os.path.abspath(a.seeds)
        return max(seeds(a, v) for v in versions)
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    bad, rows, sources = 0, [], []
    for version in versions:
        for row in only or ROWS:
            try:
                r, s = make(a, version, row)
                rows.append(r)
                sources.append(s)
                print("\t".join(r[:4]), flush=True)
            except (CutError, listing.ListingError, steplib.StepError,
                    steplib.ModelError, OSError) as e:
                print("FAIL %s-%s: %s" % (version, row, e), flush=True)
                bad = 1
    for name, table in (("cuts.tsv", rows), ("sources.tsv", sources)):
        with open(os.path.join(a.out, name), "w", encoding="utf-8") as f:
            for r in table:
                f.write("\t".join(r) + "\n")
    return bad


if __name__ == "__main__":
    sys.exit(main())
