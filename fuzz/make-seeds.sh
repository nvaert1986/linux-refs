#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# make-seeds.sh: write the seed corpora fuzz/corpus/<harness>/ from
# synthetic volumes of the test builder (invented content; spec 003 T021,
# T022). Run from the repository root after "make tools".
set -euo pipefail
B=userspace/build
out=fuzz/corpus
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$B/rb-write" 0 efs2 "$tmp/efs2"		# spec 017 T010
"$B/rb-write" 0 efs4 "$tmp/efs4"
for l in 0 1 2 3 4 5 6 7; do		# 6, 7: 3.1 (spec 011)
	"$B/rb-write" "$l" ok "$tmp/v$l.img"
	for k in 0 1 2 3 4; do			# fuzz_data seed records
		"$B/rb-write" "$l" "rec$k" "$tmp/rec$l-$k"
	done
	"$B/rb-write" "$l" recefs "$tmp/recefs$l"	# EFS (spec 017 T008)
	for p in 1 3; do			# with EAs (spec 015 T006)
		"$B/rb-write" "$l" "rea$p" "$tmp/rea$l-$p"
	done
done
"$B/rb-write" 0 v12 "$tmp/v12.img"	# a ReFS 1.2 volume (spec 016 T009)
python3 -I - "$tmp" "$out" <<'PY'
import os, struct, sys
tmp, out = sys.argv[1], sys.argv[2]
# rb_layouts (fs/refs/tests/refs_build.c); NL = RB_NLAYOUTS, the selector base
layouts = [(4, 4096), (7, 4096), (14, 4096), (4, 65536), (7, 65536), (14, 65536),
           (1, 4096), (1, 65536)]
NL = len(layouts)

def put(harness, name, data):
    d = os.path.join(out, harness)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)

for l, (minor, cs) in enumerate(layouts):
    vol = open(os.path.join(tmp, "v%d.img" % l), "rb").read()
    cpp = 16384 // cs if cs == 4096 else 1
    page = cpp * cs
    clus = lambda lcn, n=1: vol[lcn * cs:(lcn + n) * cs]
    put("fuzz_vbr", "l%d" % l, struct.pack("<Q", len(vol)) + vol[:512])
    put("fuzz_open", "l%d" % l, bytes([l]))
    if cs == 4096 or l == 5:
        put("fuzz_supb", "l%d" % l, bytes([l]) + clus(30))
        put("fuzz_ckpt", "l%d" % l, bytes([l]) + clus(34))
        put("fuzz_ckpt", "l%d-b" % l, bytes([l]) + clus(36))
        # container table root page (slot 0 at LCN 4), object table root
        put("fuzz_page", "l%d-cont" % l, bytes([l | 0x80]) + clus(4, cpp))
        put("fuzz_page", "l%d-obj" % l, bytes([l | 0x80]) + clus(40 + 3 * cpp, cpp))
        put("fuzz_page", "l%d-objtree" % l, bytes([l | 0x80]) + clus(40, cpp))
    if cs == 4096:
        # container table as a tree: root at LCN 4, device = first 16 clusters
        lcns = struct.pack("<4Q", 4, 5, 6, 7)
        key = struct.pack("<Q", 2) + b"\0\0\0\0\1\0\0\0"
        put("fuzz_btree", "l%d-cont" % l, bytes([l, 2]) + lcns + key + vol[:16 * cs])
# fuzz_open: namespace volumes are selectors NL to 2 NL - 1, the ReFS 1.1
# and 1.2 builder volumes 2 NL and 2 NL + 1 (spec 016 T009)
for l in range(NL):
    put("fuzz_open", "ns%d" % l, bytes([NL + l]))
put("fuzz_open", "v11", bytes([2 * NL]))
put("fuzz_open", "v12", bytes([2 * NL + 1]))
# fuzz_supb, fuzz_ckpt, fuzz_page: selector bit 0x20, the 1.x forms (16 KiB
# blocks of the 1.2 builder volume: superblock 0x1E, checkpoint 0x21, the
# object table's root page 0x40)
v12 = open(os.path.join(tmp, "v12.img"), "rb").read()
blk = lambda b: v12[b * 16384:(b + 1) * 16384]
put("fuzz_vbr", "v12", struct.pack("<Q", len(v12)) + v12[:512])
put("fuzz_vbr", "v11", struct.pack("<Q", len(v12)) + v12[:0x29] + b"\x01" +
    v12[0x2A:512])	# the checksum no longer fits: a refusal seed
put("fuzz_supb", "v12", bytes([0x20]) + blk(0x1E))
put("fuzz_ckpt", "v12", bytes([0x20]) + blk(0x21))
put("fuzz_page", "v12-objtab", bytes([0x80 | 0x20]) + blk(0x40))
put("fuzz_page", "v12-rootdir", bytes([0x80 | 0x20]) + blk(0x51))

# fuzz_ns: a file and a directory record (F-REC-002, F-REC-009), name rows
# with a file record and with a subdirectory reference (F-NS-003, F-NS-010),
# two names, UTF-8 strings (invented)
def record(schema):
    v = bytearray(0xD0)
    struct.pack_into("<IHHIII", v, 0, 0xA8, 0x28, 0, 1, schema, schema)
    struct.pack_into("<I", v, 0x14, 2)
    struct.pack_into("<QQQQI", v, 0x28, 1, 2, 3, 4, 0x20)
    struct.pack_into("<QQ", v, 0x28 + 0x30, 300, 4096)
    struct.pack_into("<QI", v, 0x28 + 0x58, 2, 0)
    struct.pack_into("<I", v, 0x28 + 0x70, 1)
    struct.pack_into("<IIII", v, 0xA8, 0x28, 0x28, 0, 0)
    struct.pack_into("<II", v, 0xA8 + 0x10, 0x28, 0)
    struct.pack_into("<I", v, 0xA8 + 0x20, 0x28)
    return bytes(v)

def row(key, val):
    return bytes([1]) + struct.pack("<H", len(key)) + key + val

put("fuzz_ns", "rec-file", bytes([0x00]) + record(0x1E0))
put("fuzz_ns", "rec-dir", bytes([0x10]) + record(0x1D0))
name = "Readme.txt".encode("utf-16-le")
put("fuzz_ns", "row-file", row(b"\x30\x00\x01\x00" + name, record(0x180)))
ref = bytearray(84)
struct.pack_into("<QQ", ref, 0, 0, 0x701)
struct.pack_into("<I", ref, 0x40, 0x10000000)
put("fuzz_ns", "row-dir", row(b"\x30\x00\x02\x00" + "Docs".encode("utf-16-le"), bytes(ref)))
put("fuzz_ns", "names", bytes([2]) + "café".encode("utf-16-le") + "CAFÉ".encode("utf-16-le"))
put("fuzz_ns", "utf8", bytes([3]) + "été/\U0001F600 x".encode("utf-8"))

# fuzz_data: selector (layout + NL x mode), then the input
for l in range(NL):
    for k in range(5):
        put("fuzz_data", "rec%d-%d" % (l, k),
            bytes([l]) + open(os.path.join(tmp, "rec%d-%d" % (l, k)), "rb").read())
# records of an EFS-encrypted file (spec 017 T008)
for l in range(NL):
    put("fuzz_data", "recefs-%d" % l,
        bytes([l]) + open(os.path.join(tmp, "recefs%d" % l), "rb").read())
# records with EAs, the list in 1 and 3 rows (spec 015 T006)
for l in range(NL):
    for p in (1, 3):
        put("fuzz_data", "ea%d-%d" % (l, p),
            bytes([l]) + open(os.path.join(tmp, "rea%d-%d" % (l, p)), "rb").read())
put("fuzz_data", "key-simple", bytes([NL, 1]) + bytes([0xB0, 0, 0, 0]) +
    "big".encode("utf-16-le"))
put("fuzz_data", "key-compact", bytes([NL, 0]) +
    struct.pack("<HHHH", 2, 0x8000, 0x80, 0x0E) + struct.pack("<QQQ", 0x1000, 8, 0))
nc = bytearray(72)
struct.pack_into("<HHI", nc, 0, 3, 0, 0)
for i, (t, n, o) in enumerate([(0x0C, 2, 0x20), (0x01, 8, 0x28), (0x0E, 24, 0x30)]):
    struct.pack_into("<HHHH", nc, 8 + 8 * i, 0, t, n, o)
struct.pack_into("<H", nc, 0x20, 0x200)
struct.pack_into("<QQQQ", nc, 0x28, 0xF000, 0x1000, 8, 0)
put("fuzz_data", "key-noncompact", bytes([NL, 0]) + bytes(nc))
val = bytearray(0x3C + 8)
struct.pack_into("<IIH", val, 0, 0, len(val) - 0x0C, 0x0C)
struct.pack_into("<I", val, 0x0C, 0x30)
struct.pack_into("<QQQQI", val, 0x18, 8, 5, 5, 8, 2)
put("fuzz_data", "value-resident", bytes([2 * NL]) + bytes(val))

# reparse buffers as attribute values (mode 2): a relative symlink, a
# junction (F-REC-077, F-REC-087), a non-Microsoft tag with its GUID
def link(tag, subst, prnt, flags):
    sb, pb = subst.encode("utf-16-le"), prnt.encode("utf-16-le")
    names = 12 if flags is not None else 8
    d = struct.pack("<HHHH", 0, len(sb), len(sb), len(pb))
    if flags is not None:
        d += struct.pack("<I", flags)
    d += sb + pb
    return struct.pack("<IHH", tag, len(d), 0) + d


put("fuzz_data", "reparse-symlink",
    bytes([2 * NL]) + link(0xA000000C, "..\\deep\\a.txt", "..\\deep\\a.txt", 1))
put("fuzz_data", "reparse-junction",
    bytes([2 * NL]) + link(0xA0000003, "\\??\\D:\\dir", "D:\\dir", None))
put("fuzz_data", "reparse-guid", bytes([2 * NL]) +
    struct.pack("<IHH", 0x1234, 4, 0) + bytes(range(16)) + b"data")

# fuzz_ea (spec 015 T006): u8 length of the EA information, the EA
# information, the EA list (F-FEAT-054 to F-FEAT-058; invented values)
def ea_values(eas):
    body = b""
    packed = need = 0
    for name, flags, val in eas:
        e = struct.pack("<IBBH", 0, flags, len(name), len(val)) + name + b"\0" + val
        e += bytes(-len(e) % 4)
        body += struct.pack("<I", len(e)) + e[4:]
        packed += 4 + len(name) + 1 + len(val)
        need += bool(flags & 0x80)
    lst = struct.pack("<III", 0, len(body), 12) + body
    info = struct.pack("<III", 0, 8, 12) + struct.pack("<HHI", packed, need, len(body))
    return bytes([len(info)]) + info + lst

put("fuzz_ea", "wsl", ea_values([(b"$LXUID", 0, struct.pack("<I", 1000)),
                                 (b"$LXGID", 0, struct.pack("<I", 1000)),
                                 (b"$LXMOD", 0, struct.pack("<I", 0o100644)),
                                 (b"$LXDEV", 0, struct.pack("<II", 8, 1))]))
put("fuzz_ea", "need", ea_values([(b"USER.A", 0x80, b"x"), (b"USER.B", 0, b"")]))
put("fuzz_ea", "big", ea_values([(b"USER.BIG", 0, bytes(range(256)) * 16)]))
put("fuzz_ea", "longname", ea_values([(b"N" * 241, 0, b"v")]))

# fuzz_efs (spec 017 T002): a whole $EFS value in the layout of
# F-FEAT-043 (invented thumbprint and key), and forms it refuses
def efs_value(nddf=1, drf=0, keylen=0x100, ctype=3, thumblen=20):
    tb = struct.pack("<IIIII", 0x14, thumblen, 0, 0, 0) + bytes(range(0xA0, 0xA0 + thumblen))
    cred = struct.pack("<IIIII", 0x30 + len(tb), 0x14, ctype, len(tb), 0x30) + bytes(28) + tb
    ent = struct.pack("<IIIII", 0x14 + len(cred) + keylen, 0x14, keylen, 0x14 + len(cred), 0)
    ent += cred + bytes(i & 0xFF for i in range(keylen))
    lst = struct.pack("<I", nddf) + ent * max(nddf, 1)
    body = bytearray(0x54) + lst
    struct.pack_into("<IIII", body, 0, len(body), 0, 2, 0)
    body[0x10:0x20] = bytes(range(0x40, 0x50))
    struct.pack_into("<II", body, 0x40, 0x54, drf)
    return struct.pack("<IIH2x", 0, len(body), 12) + bytes(body)


put("fuzz_efs", "one-ddf", efs_value())
put("fuzz_efs", "rsa4096", efs_value(keylen=0x200))
put("fuzz_efs", "drf", efs_value(drf=0x54))
put("fuzz_efs", "cred-type", efs_value(ctype=2))
put("fuzz_efs", "v2-three", open(os.path.join(tmp, "efs2"), "rb").read())

# fuzz_efsraw (spec 054 T013): raw EFS streams in the layout of F-FEAT-071
# (header, the 10 19 name record, the metadata record, ::$DATA and 64 KiB
# data records), with the invented $EFS body of efs_value()
def raw_name(name):
    return struct.pack("<I", 28 + len(name)) + "NTFS".encode("utf-16-le") + \
        bytes(12) + struct.pack("<I", len(name)) + name

def log2_up(n):
    l = 0
    while (1 << l) < n:
        l += 1
    return l

# a data record header by F-FEAT-072 F-1; sparse: present = cluster bits
def raw_hdr(i, real, cl, sparse, present):
    cs = 1 << cl
    hdr = bytearray(0x200)
    hdr[4:12] = "GURE".encode("utf-16-le")
    struct.pack_into("<QI", hdr, 0x10, i * 65536, 0x1F0)
    hdr[0x28] = cl
    if not sparse:
        ents = [(real + 511) & ~511]
        hdr[0x26] = hdr[0x27] = log2_up(real)
        hdr[0x29] = 1
        flag = 0
    else:
        real = 65536
        n = 16 if cl == 0x0C else 1
        ents = [cs if present & (1 << k) else 0 for k in range(n)]
        hdr[0x26] = hdr[0x27] = cl
        hdr[0x29] = 3 if cl == 0x0C else 1
        flag = 5 if cl == 0x0C else 1
    struct.pack_into("<II", hdr, 0x1C, real, real)
    hdr[0x2A] = len(ents)
    at = 0x2C
    for e in ents:
        struct.pack_into("<I", hdr, at, e)
        at += 4
    hdr[at:at + 4] = b"EXTD"
    struct.pack_into("<II", hdr, at + 4, 0x10, flag)
    struct.pack_into("<I", hdr, 0, 0x200 + sum(ents))
    return bytes(hdr) + bytes((j * 7) & 0xFF for j in range(sum(ents)))

# @sizes: covered bytes per chunk; @present: per chunk cluster bits (sparse)
def raw_stream(sizes, present=None, cl=0x0C, folder=False):
    body = efs_value()[12:]
    s = struct.pack("<I", 0x100) + "ROBS".encode("utf-16-le") + bytes(8)
    s += raw_name(b"\x10\x19")
    s += struct.pack("<I", 16 + len(body)) + "GURE".encode("utf-16-le") + bytes(4) + body
    if folder:
        return s
    s += raw_name("::$DATA".encode("utf-16-le"))
    if present is not None:
        for i, bits in enumerate(present):
            s += raw_hdr(i, 65536, cl, True, bits)
        return s
    for i, real in enumerate(sizes):
        s += raw_hdr(i, real, cl, False, 0)
    return s


put("fuzz_efsraw", "folder", raw_stream([], folder=True))
put("fuzz_efsraw", "empty", raw_stream([]))
put("fuzz_efsraw", "f513", raw_stream([513]))
put("fuzz_efsraw", "f65537", raw_stream([65536, 1]))
put("fuzz_efsraw", "sparse", raw_stream([], present=[0xFFFF, 0, 0x9]))
put("fuzz_efsraw", "sparse64k", raw_stream([], present=[1, 0], cl=0x10))
put("fuzz_efsraw", "c64k", raw_stream([4097], cl=0x10))

# fuzz_wrp (spec 051 T015): reparse buffers of FR-004 (accepted) and of
# FR-005 (refused), and symlink targets
put("fuzz_wrp", "af-unix", struct.pack("<IHH", 0x80000023, 0, 0) + bytes(16))
put("fuzz_wrp", "lx-fifo", struct.pack("<IHH", 0x80000024, 0, 0))
put("fuzz_wrp", "lx-link", struct.pack("<IHHI", 0xA000001D, 4 + 10, 0, 2) + b"../a/b.txt")
put("fuzz_wrp", "guid", struct.pack("<IHH", 0xABCD, 5, 0) + bytes(range(16)) + b"datas")
put("fuzz_wrp", "ms-data", struct.pack("<IHH", 0x80001234, 300, 0) + bytes(300))
put("fuzz_wrp", "symlink", struct.pack("<IHH", 0xA000000C, 12, 0) + bytes(12))
put("fuzz_wrp", "target", b"../data/file.txt")
# fuzz_fsck (spec 058 T092): the base and the clean mark, then changes of
# metadata pages: page, offset, length, bytes
for b in range(7):
    put("fuzz_fsck", "b%d-clean" % b, bytes([b]))
    put("fuzz_fsck", "b%d-unclean" % b, bytes([b | 0x80]))
    put("fuzz_fsck", "b%d-page" % b, bytes([b]) + struct.pack("<HHB", 3, 0x71, 1) + b"\x55")
    put("fuzz_fsck", "b%d-three" % b, bytes([b]) + b"".join(
        struct.pack("<HHB", k, 0x90, 4) + bytes(4) for k in (0, 7, 30)))
put("fuzz_efs", "v4", open(os.path.join(tmp, "efs4"), "rb").read())
put("fuzz_efs", "fek", struct.pack("<IIII", 32, 32, 0x6610, 0) + bytes(range(32)))

# fuzz_dev: offset, length, bytes
put("fuzz_dev", "small", struct.pack("<QQ", 4, 8) + bytes(range(32)))

# fuzz_part (spec 006 T013): small disks with GPT (512- and 4096-byte
# sectors, also with a damaged primary), MBR, a fixed VHD footer, ReFS at
# offset 0; partitions start with the ReFS VBR signature (F-VBR-002,
# F-VBR-004). Public layouts (UEFI, MBR, VHD), invented content.
import zlib


def vbr(disk, off, minor):
    disk[off + 3:off + 11] = b"ReFS\0\0\0\0"
    disk[off + 0x10:off + 0x14] = b"FSRS"
    disk[off + 0x28] = 3
    disk[off + 0x29] = minor


def gpt(ss, nsect, parts, damage=False):
    disk = bytearray(ss * nsect)
    struct.pack_into("<B3xII", disk, 0x1BE + 4, 0xEE, 1, nsect - 1)
    disk[510:512] = b"\x55\xaa"
    arr = bytearray(4 * 128)
    for i, (first, last) in enumerate(parts):
        arr[i * 128:i * 128 + 16] = bytes(range(1, 17))
        struct.pack_into("<QQ", arr, i * 128 + 0x20, first, last)
        arr[i * 128 + 0x38:i * 128 + 0x40] = "seed".encode("utf-16-le")
    for lba, alt, ent in ((1, nsect - 1, 2), (nsect - 1, 1, nsect - 2)):
        h = bytearray(92)
        h[0:8] = b"EFI PART"
        struct.pack_into("<IIIIQQQQ16sQIII", h, 8, 0x10000, 92, 0, 0, lba,
                         alt, 3, nsect - 4, bytes(16), ent, 4, 128,
                         zlib.crc32(arr))
        struct.pack_into("<I", h, 0x10, zlib.crc32(h))
        disk[ent * ss:ent * ss + len(arr)] = arr
        disk[lba * ss:lba * ss + 92] = h
    if damage:
        disk[ss + 0x30] ^= 0xFF
    for first, _ in parts[:1]:
        vbr(disk, first * ss, 14)
    return disk


def footer(size, kind):
    f = bytearray(512)
    f[0:8] = b"conectix"
    struct.pack_into(">QQI", f, 0x28, size, size, 0)
    struct.pack_into(">I", f, 0x3C, kind)
    struct.pack_into(">I", f, 0x40, ~sum(f) & 0xFFFFFFFF)
    return bytes(f)


g512 = gpt(512, 128, [(8, 63), (64, 120)])
put("fuzz_part", "gpt512", bytes(g512))
put("fuzz_part", "gpt512-backup", bytes(gpt(512, 128, [(8, 63)], True)))
put("fuzz_part", "gpt4096", bytes(gpt(4096, 16, [(4, 12)])))
put("fuzz_part", "vhd-fixed", bytes(g512) + footer(len(g512), 2))
put("fuzz_part", "vhd-dynamic", bytes(g512) + footer(len(g512), 3))
mbr = bytearray(32768)
struct.pack_into("<B3xII", mbr, 0x1BE + 4, 0x07, 8, 40)
struct.pack_into("<B3xII", mbr, 0x1BE + 16 + 4, 0x0F, 48, 16)
mbr[0x1BE] = 0x80
mbr[510:512] = b"\x55\xaa"
vbr(mbr, 8 * 512, 7)
put("fuzz_part", "mbr", bytes(mbr))
bare = bytearray(4096)
vbr(bare, 0, 4)
put("fuzz_part", "bare", bytes(bare))
# fuzz_compress (spec 013): selector (bit 0 layout, bit 1 format, bits 2-3
# target), variant (fuzz_compress.c: 0 sound, then the builder's defects
# and the refused forms, 23 in all), u16 offset, bytes; a patch past the
# image's end leaves it whole, so these seeds read the volume as built
NVAR = 23
for sel in range(16):
    t = sel >> 2 & 3
    if t < 3:
        put("fuzz_compress", "t%d-%d" % (t, sel & 3),
            bytes([sel, 0]) + struct.pack("<H", 0xFFFF) +
            bytes(range(1, 9)) * 512)
for var in range(1, NVAR):
    put("fuzz_compress", "var%02d" % var,
        bytes([2 * (var % 2), var]) + struct.pack("<H", 0xFFFF) + bytes(8))
# a literal-only LZ4 block and a ZSTD frame of one raw block (8 bytes)
put("fuzz_compress", "codec-lz4", bytes([12, 0]) + struct.pack("<H", 2) +
    bytes([0x80]) + b"refs-lz4")
put("fuzz_compress", "codec-zstd", bytes([14, 0]) + struct.pack("<H", 2) +
    bytes([0x28, 0xB5, 0x2F, 0xFD, 0x20, 8, 0x41, 0, 0]) + b"refs-zst")
# fuzz_globals (1.6): a root 6 row (F-WR-046) and parent-child rows
# (F-WR-025) as the KUnit tests build them, then queries
def rc_row(start, shared):
    key = struct.pack("<QQ", start, 0x400)
    val = bytearray(2080)
    val[0:16] = key
    struct.pack_into("<II", val, 16, 1, 1)
    for i in shared:
        struct.pack_into("<H", val, 0x1C + 2 * i, 1)
    return struct.pack("<HH", 16, 2080) + key + bytes(val)
def pc_row(parent, child):
    k = struct.pack("<QQQQ", 0, parent, 0, child)
    return struct.pack("<HH", 32, 32) + k + k
def query(vlcn, count, d):
    return struct.pack("<QIQ", vlcn, count, d)
for l in range(NL):
    put("fuzz_globals", "l%d" % l, bytes([l, 0x21]) +
        rc_row(0x800, range(16)) + pc_row(0x600, 0x701) + pc_row(0x701, 0x702) +
        query(0x7F0, 0x40, 0x702) + query(0x800, 0x400, 0x701) +
        query(0, 0x100, 0x600))
PY
# the writer fuzzer (spec 044): operation sequences (fuzz_wseq: version,
# 4 bytes per operation, 3 bytes of the cut) and patches of the write
# start (fuzz_wgate: version, 5 bytes per patch)
python3 -I - "$out" <<'PY'
import os, sys
out = sys.argv[1]
seqs = [
    [(0, 0, 0, 0), (1, 0, 10, 20), (0, 1, 0, 0), (1, 1, 200, 90),
     (7, 0, 1, 0), (2, 0, 3, 5), (4, 1, 0, 2), (6, 2, 50, 0), (8, 0, 0, 0),
     (3, 0, 0, 0), (7, 0, 0, 0)],
    [(0, 4, 0, 0), (1, 4, 0, 255), (4, 4, 0, 1), (0, 5, 0, 0),
     (5, 1, 0, 6), (7, 0, 1, 0), (3, 1, 0, 0), (1, 6, 9, 9), (4, 5, 1, 0),
     (6, 6, 255, 0), (2, 6, 0, 0), (8, 0, 1, 0)],
    [(0, k % 8, 0, 0) for k in range(8)] + [(1, k, k * 30, 200)
                                            for k in range(8)] +
    [(4, k, 0, 7 - k) for k in range(8)] + [(7, 0, 1, 0)],
]
d = os.path.join(out, "fuzz_wseq")
os.makedirs(d, exist_ok=True)
n = 0
for v in (0, 1, 2):
    for i, seq in enumerate(seqs):
        body = bytes([v]) + b"".join(bytes(op) for op in seq)
        for cut in (b"\xff\xff\x00", b"\x10\x00\x02"):
            with open(os.path.join(d, "seed-%d" % n), "wb") as f:
                f.write(body + cut)
            n += 1
d = os.path.join(out, "fuzz_wgate")
os.makedirs(d, exist_ok=True)
n = 0
for v in (0, 1, 2):
    for patches in ([], [(0, 3, 0, 1, 1)], [(1, 0x30, 0, 0x80, 1)],
                    [(2, 0x40, 0, 0xff, 0)], [(3, 0x20, 0, 0x55, 1),
                                              (4, 0x18, 0, 1, 1)]):
        with open(os.path.join(d, "seed-%d" % n), "wb") as f:
            f.write(bytes([v]) + b"".join(bytes(p) for p in patches))
        n += 1
PY
find "$out" -type f | wc -l
du -sh "$out" | cut -f1
