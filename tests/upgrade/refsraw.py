#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""refsraw.py: raw reads of the few structures a ReFS image file shows
without a tree walk (spec 043 tests): the boot record copies, the checkpoint
pages and the log control blocks. Test tooling only, standard library only,
run with python3 -I. Format facts: docs/format/vbr.md (F-VBR-*),
checkpoint.md (F-CKPT-003 to F-CKPT-023, F-CKPT-048), checksums.md
(F-CSUM-009, F-CSUM-013), redolog.md (F-LOG-003, F-LOG-004).

The checkpoint places come from `refs-info --json` (the newest checkpoint
and, with --checkpoint older, the other one); everything else is read from
the image file at the byte offset of the volume.

Commands:
  refsraw.py ckpt-fields [--tools DIR] [--offset N] IMAGE    print both checkpoints as JSON
  refsraw.py ckpt-compare [--tools DIR] A B                  print the form fields that differ
  refsraw.py vbr-set [--offset N] IMAGE POS VALUE [primary|backup]
                                                             set one boot record byte (both copies by
                                                             default) and reseal the checksum
  refsraw.py make-unclean [--tools DIR] [--offset N] IMAGE   zero the clean payload of both
                                                             checkpoints and reseal them
Exit status: 0 done (ckpt-compare: no difference), 1 a difference or a
refusal, 2 usage.
"""
import json
import os
import struct
import subprocess
import sys

# F-CSUM-009: CRC-32C, reflected polynomial 0x82F63B78
_CRC_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0x82F63B78 if _c & 1 else _c >> 1
    _CRC_TABLE.append(_c)


def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c = _CRC_TABLE[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def default_tools():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "..", "userspace", "build")


def run_json(tools, name, args):
    """Run a linux-refs tool that prints one JSON document; return it."""
    exe = os.path.join(tools, name)
    r = subprocess.run([exe] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0 and not (r.returncode == 1 and r.stdout.startswith(b"{")):
        # exit 1 of --check/--strict still prints the report
        raise RuntimeError("%s %s failed (%d): %s" % (
            name, " ".join(args), r.returncode, r.stderr.decode("utf-8", "replace").strip()))
    return json.loads(r.stdout.decode("utf-8", "replace"))


def info(tools, image, offset=0, older=False, check=False):
    """refs-info --json of an image (the other checkpoint with older=True)."""
    args = ["--json"]
    if check:
        args.append("--check")
    if older:
        args += ["--checkpoint", "older"]
    if offset:
        args += ["--offset", str(offset)]
    return run_json(tools, "refs-info", args + [image])


def read_at(image, pos, length):
    with open(image, "rb") as f:
        f.seek(pos)
        return f.read(length)


# --- boot record -----------------------------------------------------------

def vbr_copies(image, offset=0):
    """The primary boot sector and the backup one, the first 512 bytes of each
    (F-VBR-005: 0x200 even on 4096-byte sectors). The backup is in the
    volume's last sector (F-VBR-026)."""
    prim = read_at(image, offset, 512)
    if len(prim) < 0x30:
        raise ValueError("image too short")
    sectors = struct.unpack_from("<Q", prim, 0x18)[0]
    ssz = struct.unpack_from("<I", prim, 0x20)[0]
    if ssz not in (512, 4096):
        raise ValueError("bad sector size %d in the boot record" % ssz)
    backup = read_at(image, offset + (sectors - 1) * ssz, 512)
    return prim, backup


def vbr_checksum(vbr):
    """F-VBR-019: rotate the 16-bit value right by one, add the byte, over
    bytes 3 up to the VBR length (0x200), skipping bytes 0x16 and 0x17."""
    v = 0
    for i in range(3, 0x200):
        if i in (0x16, 0x17):
            continue
        v = ((v >> 1) | ((v & 1) << 15)) & 0xFFFF
        v = (v + vbr[i]) & 0xFFFF
    return v


def vbr_set(image, offset, pos, value, copies=("primary", "backup")):
    """Set one byte of the boot record(s) and reseal the checksum. Test
    tooling for refusal images only."""
    prim, backup = vbr_copies(image, offset)
    sectors = struct.unpack_from("<Q", prim, 0x18)[0]
    ssz = struct.unpack_from("<I", prim, 0x20)[0]
    places = {"primary": (offset, prim), "backup": (offset + (sectors - 1) * ssz, backup)}
    with open(image, "r+b") as f:
        for name in copies:
            where, raw = places[name]
            b = bytearray(raw)
            if vbr_checksum(raw) != struct.unpack_from("<H", raw, 0x16)[0]:
                raise ValueError("%s boot record checksum does not verify; refusing to patch" % name)
            b[pos] = value
            struct.pack_into("<H", b, 0x16, vbr_checksum(bytes(b)))
            f.seek(where)
            f.write(bytes(b))
        f.flush()
        os.fsync(f.fileno())


# --- checkpoint ----------------------------------------------------------------

def checkpoint_block(image, offset, cluster_size, lcn):
    return read_at(image, offset + lcn * cluster_size, cluster_size)


def ckpt_fields(block):
    """The form fields of one checkpoint block (F-CKPT-003 to F-CKPT-023)."""
    u16 = lambda o: struct.unpack_from("<H", block, o)[0]
    u32 = lambda o: struct.unpack_from("<I", block, o)[0]
    u64 = lambda o: struct.unpack_from("<Q", block, o)[0]
    f = {
        "signature": block[0:4].decode("ascii", "replace"),
        "format_version": "%d.%d" % (u16(0x50), u16(0x52)),
        "version": "%d.%d" % (u16(0x54), u16(0x56)),
        "self_offset": u32(0x58),
        "ref_size": u32(0x5C),
        "clock": u64(0x60),
        "alloc_clock": u64(0x68),
        "log_pos": u64(0x70),
        "flags": u32(0x78),
        "payload_offset": u32(0x88),
        "payload_length": u32(0x8C),
        "root_count": u32(0x90),
        "list_0x94": u32(0x94),
        "list_0x98": u32(0x98),
        "extra_offset": u32(0xA4),
        "extra_length": u32(0xA8),
    }
    # the root offsets (F-CKPT-016): direct form (flag 0x200 clear) or indirect
    n = f["root_count"]
    if f["flags"] & 0x200:
        base = f["list_0x94"]
    else:
        base = 0x94
    offs = []
    if 0 < n < 256 and base + 4 * n <= len(block):
        offs = [u32(base + 4 * i) for i in range(n)]
    f["root_offsets"] = offs
    po, pl = f["payload_offset"], f["payload_length"]
    f["payload"] = block[po:po + pl].hex() if pl and po + pl <= len(block) else ""
    eo, el = f["extra_offset"], f["extra_length"]
    if not f["flags"] & 0x2000:  # F-CKPT-017: valid only with flag 0x2000
        eo = el = 0
        f["extra_offset"] = f["extra_length"] = 0
    f["extra_first_byte"] = block[eo] if el and eo < len(block) else None
    f["extra_rest_zero"] = (not any(block[eo + 1:eo + el])) if el and eo + el <= len(block) else None
    so, rs = f["self_offset"], f["ref_size"]
    if 0 < so and so + rs <= len(block) and rs >= 0x28:
        f["self_checksum_type"] = block[so + 0x22]
        f["self_checksum_length"] = struct.unpack_from("<I", block, so + 0x24)[0]
        # the part of the reference that is not the digest area must be a
        # reference: everything past the digest is zero padding (F-CSUM-008)
        dl = f["self_checksum_length"]
        f["self_padding_zero"] = (not any(block[so + 0x28 + dl:so + rs])) if 0 <= dl <= 32 else None
    return f


def self_checksum_ok(block):
    """F-CSUM-013: zero the whole self reference, CRC-32C over the block,
    compare with the digest in the original reference."""
    f = ckpt_fields(block)
    so, rs = f["self_offset"], f["ref_size"]
    if f.get("self_checksum_type") != 1 or f.get("self_checksum_length") != 4:
        return None
    work = bytearray(block)
    work[so:so + rs] = bytes(rs)
    return crc32c(bytes(work)) == struct.unpack_from("<I", block, so + 0x28)[0]


def reseal(block):
    """Return the block with its CRC-32C self checksum recomputed."""
    f = ckpt_fields(block)
    so, rs = f["self_offset"], f["ref_size"]
    if f.get("self_checksum_type") != 1 or f.get("self_checksum_length") != 4:
        raise ValueError("self checksum is not CRC-32C; cannot reseal")
    work = bytearray(block)
    work[so + 0x28:so + 0x2C] = bytes(4)
    zero = bytearray(work)
    zero[so:so + rs] = bytes(rs)
    work[so + 0x28:so + 0x2C] = struct.pack("<I", crc32c(bytes(zero)))
    return bytes(work)


def checkpoints(tools, image, offset=0):
    """Both checkpoints, newest first: [(lcn, block, fields), ...]."""
    out = []
    for older in (False, True):
        j = info(tools, image, offset, older=older)
        lcn = j["checkpoint"]["lcn"]
        cs = j["cluster_size"]
        blk = checkpoint_block(image, offset, cs, lcn)
        out.append((lcn, blk, ckpt_fields(blk)))
    return out


# the fields that mean "the form" (the oracle test, spec 043 T029): the same
# in ours and in Windows' result of the same source
FORM_FIELDS = (
    "format_version", "version", "self_offset", "ref_size", "flags",
    "payload_offset", "payload_length", "root_count", "list_0x94", "list_0x98",
    "extra_offset", "extra_length", "extra_first_byte", "extra_rest_zero",
    "root_offsets", "self_checksum_type", "self_checksum_length",
    "self_padding_zero", "payload",
)


# --- the unclean patch ---------------------------------------------------------------

def make_unclean(tools, image, offset=0):
    """Zero payload offset and length (+0x88, +0x8C) of both checkpoints and
    reseal them (F-CKPT-048: length 0 means not shut down cleanly)."""
    j0 = info(tools, image, offset)
    cs = j0["cluster_size"]
    n = 0
    with open(image, "r+b") as f:
        for older in (False, True):
            j = info(tools, image, offset, older=older)
            pos = offset + j["checkpoint"]["lcn"] * cs
            f.seek(pos)
            blk = f.read(cs)
            ok = self_checksum_ok(blk)
            if ok is not True:
                raise ValueError("checkpoint at byte %d: self checksum does not verify (%r); "
                                 "refusing to patch" % (pos, ok))
            patched = bytearray(blk)
            patched[0x88:0x90] = bytes(8)
            sealed = reseal(bytes(patched))
            if self_checksum_ok(sealed) is not True:
                raise ValueError("reseal failed")
            f.seek(pos)
            f.write(sealed)
            n += 1
        f.flush()
        os.fsync(f.fileno())
    return n


# --- the log control blocks -----------------------------------------------------------

def log_control(image, offset=0):
    """Scan the image's data extents for log blocks (`MLog` at the start of a 4 KiB
    block, F-LOG-003) and report the record header of every one (F-LOG-004).
    Returns a sorted list of dicts, each with type, payload_offset, form;
    plus the log GUID and the generation of the first block. Only for images
    where the log blocks are found by this scan (all lab images)."""
    size = os.path.getsize(image)
    found = []
    with open(image, "rb") as f:
        fd = f.fileno()
        pos = offset - (offset % 4096)
        while pos < size:
            try:
                d = os.lseek(fd, pos, os.SEEK_DATA)
            except OSError:
                break
            h = os.lseek(fd, d, os.SEEK_HOLE)
            d -= d % 4096
            f.seek(d)
            p = d
            while p < h:
                chunk = f.read(min(h - p, 1 << 20))
                if not chunk:
                    break
                i = chunk.find(b"MLog")
                while i >= 0:
                    if (p + i - offset) % 4096 == 0 and i + 4096 <= len(chunk):
                        blk = chunk[i:i + 4096]
                        found.append((p + i, blk))
                    i = chunk.find(b"MLog", i + 1)
                p += len(chunk)
            pos = h
    forms = set()
    guid = gen = None
    for _, blk in found:
        rt = struct.unpack_from("<I", blk, 0x78 + 0x30)[0]
        po = struct.unpack_from("<I", blk, 0x78 + 0x28)[0]
        fm = struct.unpack_from("<I", blk, 0x78 + 0x34)[0]
        forms.add((rt, po, fm))
        if guid is None:
            guid = blk[0x10:0x20].hex()
            gen = struct.unpack_from("<I", blk, 0x20)[0]
    return {"blocks": len(found), "forms": sorted(forms), "guid": guid, "generation": gen}


# --- command line ----------------------------------------------------------------------

def _parse(argv):
    tools = default_tools()
    offset = 0
    rest = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--tools" and i + 1 < len(argv):
            tools = argv[i + 1]
            i += 2
        elif a == "--offset" and i + 1 < len(argv):
            offset = int(argv[i + 1], 0)
            i += 2
        else:
            rest.append(a)
            i += 1
    return tools, offset, rest


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        sys.stdout.write(__doc__)
        return 0 if argv else 2
    cmd = argv[0]
    tools, offset, rest = _parse(argv[1:])
    try:
        if cmd == "ckpt-fields" and len(rest) == 1:
            cks = checkpoints(tools, rest[0], offset)
            print(json.dumps([dict(f, lcn=l) for l, _, f in cks], indent=1, sort_keys=True))
            return 0
        if cmd == "ckpt-compare" and len(rest) == 2:
            a = checkpoints(tools, rest[0])
            b = checkpoints(tools, rest[1])
            bad = 0
            for idx, name in ((0, "newest"), (1, "older")):
                for k in FORM_FIELDS:
                    va, vb = a[idx][2].get(k), b[idx][2].get(k)
                    if va != vb:
                        bad += 1
                        print("%s checkpoint, %s: %r vs %r" % (name, k, va, vb))
            return 1 if bad else 0
        if cmd == "vbr-set" and len(rest) in (3, 4):
            vbr_set(rest[0], offset, int(rest[1], 0), int(rest[2], 0),
                    (rest[3],) if len(rest) == 4 else ("primary", "backup"))
            return 0
        if cmd == "make-unclean" and len(rest) == 1:
            print("patched %d checkpoints" % make_unclean(tools, rest[0], offset))
            return 0
    except (RuntimeError, ValueError, OSError, KeyError) as e:
        print("refsraw: %s" % e, file=sys.stderr)
        return 1
    sys.stdout.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
