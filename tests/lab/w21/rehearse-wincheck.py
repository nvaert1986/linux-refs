#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""rehearse-wincheck.py: stands in for wincheck.sh without a Windows.

A rehearsal of the scripts around wincheck.sh for ReFS 1.x (spec 057 T087,
T091 to T093): WINCHECK=.../rehearse-wincheck.py sequence.sh ..., or
v1x-windows.sh --rehearse. It takes the arguments those scripts give
(IMAGE [--step FILE] [--expected MANIFEST] [--out DIR] [--usn] [--vm NAME]),
lets our own refs-fuse do what Windows would, and leaves the files of a run
in the form of the guest script. It proves nothing about Windows:
result.json says "rehearsal": true. The choice of the VM is that of
wincheck.sh --show-vm, so a refused one is refused here too. What our writer
refuses and Windows does not ends the rehearsal of that volume; SEED=N of
v1x-windows.sh gives other steps.

Environment: REFS_TOOLS (a test build), REHEARSAL_LOG (one line per call),
REHEARSAL_FAULT=NAME: do something wrong, for the tests: "content" (a byte of a
file that differs), "payload" (no clean unmount), "version" (a checkpoint
of another version), "fail" (a failed stage).
"""
import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
W20 = os.path.join(HERE, "..", "w20")
REPO = os.path.join(HERE, "..", "..", "..")
TOOLS = os.environ.get("REFS_TOOLS",
                       os.path.join(REPO, "userspace", "build", "test"))
sys.path[:0] = [W20, os.path.join(REPO, "tests", "crash")]
import listing  # noqa: E402
import native1x  # noqa: E402
import payload1x  # noqa: E402

# what the guest script writes without a step file
OWN_STEP = """step v1 seed=1
mkdir   /wincheck
create  /wincheck/a.bin size=100000 pattern=lab seed=11
create  /wincheck/b.txt size=700 pattern=lab seed=12
overwrite /wincheck/b.txt size=900 seed=13
rename  /wincheck/a.bin /wincheck/c.bin
create  /wincheck/d.bin size=70000 pattern=lab seed=14
delete  /wincheck/d.bin
"""


def tool(name, *args, **kw):
    return subprocess.run([os.path.join(TOOLS, name)] + list(args),
                          check=True, capture_output=True, **kw).stdout


def journal(image, out, which):
    """refs-usn's records as fsutil prints them"""
    recs = [json.loads(x) for x in
            tool("refs-usn", "--json", image).decode().splitlines()]
    end = max(r["usn"] + r["length"] for r in recs)
    lines = ["First USN : 0", "Next USN : %d" % end,
             "Usn,File name,Reason #,Time stamp,File attributes #,File ID,"
             "Parent file ID,Source info #,Major version,Minor version,"
             "Record length"]
    for r in recs:
        t = datetime.datetime(1601, 1, 1) + datetime.timedelta(
            microseconds=r["filetime"] // 10)
        lines.append('%d,"%s",0x%08x,%s,0x%08x,%s,%s,0x%08x,%d,%d,%d' % (
            r["usn"], r["name"], r["reason"], t.strftime("%m/%d/%Y %H:%M:%S"),
            r["attributes"], r["file_id"], r["parent_id"], r["source"],
            r["version"], r["minor"], r["length"]))
    for name, text in (("usn.csv", "\n".join(lines)),
                       ("usn-query.txt", "rehearsal")):
        with open(os.path.join(out, which + "." + name), "w",
                  encoding="utf-8") as f:
            f.write(text + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--step")
    ap.add_argument("--expected")
    ap.add_argument("--out", required=True)
    ap.add_argument("--vm")
    ap.add_argument("--usn", action="store_true")
    a = ap.parse_args()
    fault = os.environ.get("REHEARSAL_FAULT", "")
    os.makedirs(a.out, exist_ok=True)

    r = subprocess.run([os.path.join(W20, "wincheck.sh"), a.image, "--show-vm"]
                       + (["--vm", a.vm] if a.vm else []), text=True,
                       capture_output=True,
                       env=dict(os.environ,
                                REFS_INFO=os.path.join(TOOLS, "refs-info")))
    if r.returncode:
        sys.stderr.write(r.stderr)
        return 1
    vm = r.stdout.strip()
    if os.environ.get("REHEARSAL_LOG"):
        with open(os.environ["REHEARSAL_LOG"], "a", encoding="utf-8") as f:
            f.write("%s\t%s\t%s\n" % (vm, a.image, a.step or "-"))
    with open(a.image, "rb") as f:
        f.seek(0x28)
        version = "%d.%d" % tuple(f.read(2))

    def save(name, obj):
        with open(os.path.join(a.out, name), "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1)

    before = listing.listing(a.image, TOOLS)
    save("manifest-rw.json", before)
    if a.usn:
        journal(a.image, a.out, "before")
    step = a.step
    if not step:
        step = os.path.join(a.out, "own.step")
        with open(step, "w", encoding="utf-8") as f:
            f.write(OWN_STEP)
    # Windows mounts a volume that was not shut down; our writer refuses it
    start = a.image
    if any(c and c["payload"] == payload1x.UNCLEAN
           for c in payload1x.slots(a.image)):
        start = os.path.join(a.out, "start.raw")
        subprocess.run(["cp", "--sparse=always", a.image, start], check=True)
        os.chmod(start, 0o600)
        shut_down(start)
    work, mnt = os.path.join(a.out, "work"), os.path.join(a.out, "mnt")
    os.makedirs(mnt, exist_ok=True)
    r = subprocess.run([os.path.join(HERE, "fuse-e2e.sh"), "--image", start,
                        "--version", version, "--mnt", mnt, "--out", work,
                        "--step", step, "--tools", TOOLS, "--keep"],
                       capture_output=True, text=True)
    os.rmdir(mnt)
    if r.returncode:
        print("rehearsal: refs-fuse failed: %s" % work, file=sys.stderr)
        return 1
    if start != a.image:
        os.unlink(start)
    with open(os.path.join(work, "ops.json"), encoding="utf-8") as f:
        refused = [r for r in json.load(f) if r["return"] != "ok"]
    if refused:
        print("rehearsal: our writer does not do what Windows would: %s %s: %s"
              % (refused[0]["op"], refused[0]["args"], refused[0]["return"]),
              file=sys.stderr)
        return 1
    after = os.path.join(a.out, "after.raw")
    os.replace(os.path.join(work, "volume.raw"), after)
    shutil.copy(os.path.join(work, "ops.json"), a.out)
    if fault == "payload":
        poke(after, 0x48, bytes(8))
    elif fault == "version":
        poke(after, 0x36, b"\x07\x00")
    if a.usn:
        journal(after, a.out, "after")
    man = listing.listing(after, TOOLS) if fault != "version" else before
    if fault == "content":
        next(e for e in man["entries"] if e["size"])["sha256"] = "0" * 64
    save("manifest-after.json", man)
    ok = fault != "fail"
    save("result.json", {
        "schema": 1, "rehearsal": True, "vm": vm, "complete": True,
        "passed": ok, "error_count": 0, "errors": [],
        "stages": {"mount-rw": {"ok": ok}, "scan": {"ok": True},
                   "event4": {"ok": True, "data": {"events": []}},
                   "systemlog": {"ok": True, "data": {"events": []}},
                   "dismount": {"ok": True}}})
    if not ok:
        return 1
    with open(os.path.join(a.out, "native.txt"), "w", encoding="utf-8") as f:
        r = subprocess.run([sys.executable, "-I",
                            os.path.join(W20, "native1x.py"), a.image, after],
                           stdout=f)
    if r.returncode:
        return 1
    if a.expected:
        with open(a.expected, encoding="utf-8") as f:
            want = json.load(f)["entries"]
        keys = ("path", "type", "size", "sha256")
        have = {tuple(e[k] for k in keys) for e in before["entries"]}
        diff = have ^ {tuple(e[k] for k in keys) for e in want}
        with open(os.path.join(a.out, "expected.txt"), "w",
                  encoding="utf-8") as f:
            f.write("%d differences\n%s\n" % (len(diff), sorted(diff, key=str)))
        if diff:
            print("rehearsal: the scan differs from %s" % a.expected,
                  file=sys.stderr)
            return 1
    return 0


def shut_down(image):
    """The payload words of a clean dismount in every valid checkpoint"""
    for c in payload1x.slots(image):
        if not c:
            continue
        with open(image, "r+b") as f:
            f.seek(c["block"] * payload1x.BLOCK)
            page = bytearray(f.read(payload1x.BLOCK))
            page[0x48:0x50] = b"".join(w.to_bytes(4, "little")
                                       for w in payload1x.CLEAN)
            ref = payload1x.self_ref(page)
            page[ref[0] + 0x10:ref[0] + 0x18] = \
                payload1x.self_sum(bytes(page), *ref).to_bytes(8, "little")
            f.seek(c["block"] * payload1x.BLOCK)
            f.write(page)


def poke(image, off, data):
    """Write @data at @off of the first checkpoint"""
    with open(image, "r+b") as f:
        f.seek(native1x.SUPERBLOCK * native1x.BLOCK)
        supb = f.read(native1x.BLOCK)
        first = native1x.u64(supb, native1x.u32(supb, 0x50))
        f.seek(first * native1x.BLOCK + off)
        f.write(data)


if __name__ == "__main__":
    sys.exit(main())
