#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wrap a raw partition image (a bare ReFS volume) into a GPT disk, or take it out again.

  wrapdisk.py wrap PART.raw DISK.raw      GPT disk, one Basic Data partition at 1 MiB
  wrapdisk.py unwrap DISK.raw PART.raw    copy the first Basic Data partition out
  wrapdisk.py fixed-vhd DISK.raw DISK.vhd the whole disk as a fixed VHD, sparse
                                          (spec 056 T014: Storage Spaces members)
  wrapdisk.py flat-vmdk DISK.raw DISK.vmdk  a VMDK descriptor on DISK.raw, next to it
                                          (disks beyond the 2040 GiB of a VHD)
  wrapdisk.py carrier DISK.raw OUT.raw    a disk with 4096-byte sectors as the data
                                          of a disk with 512-byte ones (spec 057 T091):
                                          a header of 1 MiB, then its bytes
  wrapdisk.py uncarrier IN.raw DISK.raw   the disk out of it
  wrapdisk.py sector VOLUME.raw           the bytes per sector in a ReFS boot sector

The sectors of the disk are those of the volume, 512 or 4096 bytes. The disk holds a protective MBR, the primary and the backup
GPT (headers and entry arrays, CRC32 checked) and the volume bytes; zero
blocks are not written (sparse output). Python standard library only.
"""
import errno
import os
import struct
import sys
import uuid
import zlib

SECTOR = 512
ALIGN = 1024 * 1024
ENTRIES = 128
ENTRY_SIZE = 128
ARRAY_BYTES = ENTRIES * ENTRY_SIZE  # 16 KiB, 32 sectors
SECTORS = (512, 4096)
CARRIER_MAGIC = b"LINUX-REFS-4KN1\0"    # generator/Disk4k.cs reads it
CARRIER_START = 1024 * 1024
BASIC_DATA = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
CHUNK = 1024 * 1024


def _guid_bytes(g):
    return g.bytes_le


def _next_data(f, pos, end):
    """The next byte range that is not a hole: (start, end), or None."""
    try:
        start = os.lseek(f.fileno(), pos, os.SEEK_DATA)
        stop = os.lseek(f.fileno(), start, os.SEEK_HOLE)
    except OSError as e:
        if e.errno == errno.ENXIO:      # only a hole up to the end
            return None
        if e.errno in (errno.EINVAL, errno.EOPNOTSUPP):
            return pos, end             # no hole search here: all of it
        raise
    return (start, min(stop, end)) if start < end else None


def _copy_sparse(src, src_off, dst, dst_off, length):
    """Copy length bytes, skipping holes and all-zero chunks (the output is
    sparse and has to read as zeros where nothing is written)."""
    zero = bytes(CHUNK)
    end = src_off + length
    if os.fstat(src.fileno()).st_size < end:
        raise ValueError("short read from the source")
    pos = src_off
    while pos < end:
        area = _next_data(src, pos, end)
        if area is None:
            break
        pos, stop = area
        while pos < stop:
            n = min(CHUNK, stop - pos)
            # not src.read(): lseek() above moves the file behind its buffer
            buf = os.pread(src.fileno(), n, pos)
            if len(buf) != n:
                raise ValueError("short read from the source")
            if buf != zero[:n]:
                dst.seek(dst_off + pos - src_off)
                dst.write(buf)
            pos += n


def volume_sector(path):
    """Bytes per sector of the ReFS volume in @path (boot sector +0x20); 512 for
    anything else, which the caller refuses elsewhere."""
    with open(path, "rb") as f:
        b = f.read(512)
    if len(b) == 512 and b[3:7] == b"ReFS" and \
            struct.unpack_from("<I", b, 0x20)[0] == 4096:
        return 4096
    return 512


def _header(my_lba, other_lba, first_usable, last_usable, disk_guid, array_lba,
            array_crc, sector):
    h = bytearray(92)
    h[0:8] = b"EFI PART"
    struct.pack_into("<IIII", h, 8, 0x00010000, 92, 0, 0)  # revision, size, crc, reserved
    struct.pack_into("<QQQQ", h, 24, my_lba, other_lba, first_usable, last_usable)
    h[56:72] = _guid_bytes(disk_guid)
    struct.pack_into("<QIII", h, 72, array_lba, ENTRIES, ENTRY_SIZE, array_crc)
    struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)) & 0xFFFFFFFF)
    return bytes(h) + bytes(sector - 92)


def wrap(part_path, disk_path, sector=None):
    size = os.path.getsize(part_path)
    if sector is None:
        sector = volume_sector(part_path)
    if size == 0 or size % sector:
        raise ValueError("the partition image size is not a multiple of %d" % sector)
    array_sectors = ARRAY_BYTES // sector
    first_free = 2 + array_sectors
    part_sectors = size // sector
    first_lba = ALIGN // sector
    # primary array from LBA 2 (to 33 with 512-byte sectors), data from 1 MiB, then the backup array and header
    end_data = first_lba + part_sectors
    backup_array_lba = end_data
    last_lba = backup_array_lba + array_sectors  # the backup header
    total = last_lba + 1
    last_usable = end_data - 1
    disk_guid = uuid.uuid4()
    entry = bytearray(ENTRY_SIZE)
    entry[0:16] = _guid_bytes(BASIC_DATA)
    entry[16:32] = _guid_bytes(uuid.uuid4())
    struct.pack_into("<QQQ", entry, 32, first_lba, last_usable, 0)
    name = "Basic data partition".encode("utf-16-le")
    entry[56:56 + len(name)] = name
    array = bytes(entry) + bytes(ARRAY_BYTES - ENTRY_SIZE)
    array_crc = zlib.crc32(array) & 0xFFFFFFFF
    # protective MBR: one 0xEE partition covering the disk
    mbr = bytearray(sector)
    mbr[446:462] = struct.pack("<BBBBBBBBII", 0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1,
                               min(total - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"
    primary = _header(1, last_lba, first_free, last_usable, disk_guid, 2, array_crc, sector)
    backup = _header(last_lba, 1, first_free, last_usable, disk_guid, backup_array_lba, array_crc,
                     sector)
    with open(part_path, "rb") as src, open(disk_path, "wb") as dst:
        dst.truncate(total * sector)
        dst.seek(0)
        dst.write(bytes(mbr))
        dst.write(primary)
        dst.write(array)
        _copy_sparse(src, 0, dst, first_lba * sector, size)
        dst.seek(backup_array_lba * sector)
        dst.write(array)
        dst.write(backup)
    return total * sector


def gpt_sector(f):
    """The sector size of the GPT disk @f: where the header lies"""
    for sector in SECTORS:
        f.seek(sector)
        if f.read(8) == b"EFI PART":
            return sector
    return SECTOR


def parse_gpt(f, sector=None):
    """Return (header dict, [partition dicts]); raises ValueError on a bad GPT.
    The LBAs count sectors of hdr["sector"] bytes."""
    if sector is None:
        sector = gpt_sector(f)
    f.seek(sector)
    h = f.read(sector)
    if len(h) < 92 or h[0:8] != b"EFI PART":
        raise ValueError("no GPT header at LBA 1")
    hsize = struct.unpack_from("<I", h, 12)[0]
    crc = struct.unpack_from("<I", h, 16)[0]
    raw = bytearray(h[:hsize])
    raw[16:20] = b"\0\0\0\0"
    if zlib.crc32(bytes(raw)) & 0xFFFFFFFF != crc:
        raise ValueError("GPT header CRC mismatch")
    my_lba, alt_lba, first_usable, last_usable = struct.unpack_from("<QQQQ", h, 24)
    array_lba, n, esz, acrc = struct.unpack_from("<QIII", h, 72)
    f.seek(array_lba * sector)
    array = f.read(n * esz)
    if zlib.crc32(array) & 0xFFFFFFFF != acrc:
        raise ValueError("GPT entry array CRC mismatch")
    parts = []
    for i in range(n):
        e = array[i * esz:(i + 1) * esz]
        if e[0:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        parts.append({"index": i, "type": uuid.UUID(bytes_le=bytes(e[0:16])),
                      "first": first, "last": last})
    hdr = {"my_lba": my_lba, "alt_lba": alt_lba, "first_usable": first_usable,
           "last_usable": last_usable, "array_lba": array_lba, "sector": sector}
    return hdr, parts


def unwrap(disk_path, part_path):
    with open(disk_path, "rb") as src:
        hdr, parts = parse_gpt(src)
        basic = [p for p in parts if p["type"] == BASIC_DATA]
        if not basic:
            raise ValueError("no Basic Data partition in the GPT")
        p = basic[0]
        length = (p["last"] - p["first"] + 1) * hdr["sector"]
        with open(part_path, "wb") as dst:
            dst.truncate(length)
            _copy_sparse(src, p["first"] * hdr["sector"], dst, 0, length)
    return length


def carrier(disk_path, out_path):
    """The bytes of a disk with 4096-byte sectors behind a header"""
    size = os.path.getsize(disk_path)
    if size % 4096:
        raise ValueError("%s: not a whole number of 4096-byte sectors" % disk_path)
    with open(disk_path, "rb") as src, open(out_path, "wb") as dst:
        dst.truncate(CARRIER_START + size)
        dst.write(CARRIER_MAGIC + struct.pack("<QI", size, 4096))
        _copy_sparse(src, 0, dst, CARRIER_START, size)
    return CARRIER_START + size


def uncarrier(in_path, disk_path):
    with open(in_path, "rb") as src:
        head = src.read(28)
        if len(head) != 28 or head[:16] != CARRIER_MAGIC:
            raise ValueError("%s: no carrier of a disk" % in_path)
        size = struct.unpack_from("<Q", head, 16)[0]
        with open(disk_path, "wb") as dst:
            dst.truncate(size)
            _copy_sparse(src, CARRIER_START, dst, 0, size)
    return size


def _chs(sectors):
    """The VHD footer's disk geometry (the VHD specification's algorithm)."""
    sectors = min(sectors, 65535 * 16 * 255)
    if sectors >= 65535 * 16 * 63:
        spt, heads = 255, 16
        cth = sectors // spt
    else:
        spt = 17
        cth = sectors // spt
        heads = max((cth + 1023) // 1024, 4)
        if cth >= heads * 1024 or heads > 16:
            spt, heads = 31, 16
            cth = sectors // spt
        if cth >= heads * 1024:
            spt, heads = 63, 16
            cth = sectors // spt
    return cth // heads, heads, spt


def fixed_vhd(raw_path, vhd_path):
    """A fixed VHD of a raw whole disk: its bytes (sparse) and the footer."""
    size = os.path.getsize(raw_path)
    if size % SECTOR:
        raise ValueError("%s: not a whole number of sectors" % raw_path)
    with open(raw_path, "rb") as src, open(vhd_path, "wb") as dst:
        dst.truncate(size)
        _copy_sparse(src, 0, dst, 0, size)
        foot = bytearray(SECTOR)
        foot[0:8] = b"conectix"
        c, h, spt = _chs(size // SECTOR)
        struct.pack_into(">IIQI", foot, 8, 2, 0x00010000, 0xFFFFFFFFFFFFFFFF, 0)
        foot[28:32] = b"lrfs"
        struct.pack_into(">I", foot, 32, 0x00010000)
        foot[36:40] = b"Wi2k"
        struct.pack_into(">QQHBBI", foot, 40, size, size, c, h, spt, 2)
        foot[68:84] = uuid.uuid4().bytes
        struct.pack_into(">I", foot, 64, ~sum(foot) & 0xFFFFFFFF)
        dst.seek(size)
        dst.write(bytes(foot))
    return size + SECTOR


def flat_vmdk(raw_path, vmdk_path):
    """A VMDK descriptor whose only extent is the raw disk next to it."""
    size = os.path.getsize(raw_path)
    if size % SECTOR:
        raise ValueError("%s: not a multiple of %d bytes" % (raw_path, SECTOR))
    if os.path.dirname(os.path.abspath(raw_path)) != \
            os.path.dirname(os.path.abspath(vmdk_path)):
        raise ValueError("the descriptor must be next to %s" % raw_path)
    n = size // SECTOR
    with open(vmdk_path, "x", encoding="ascii") as f:
        f.write('# Disk DescriptorFile\nversion=1\nCID=%08x\nparentCID=ffffffff\n'
                'createType="monolithicFlat"\n\n# Extent description\n'
                'RW %d FLAT "%s" 0\n\n# The disk Data Base\n#DDB\n'
                'ddb.virtualHWVersion = "4"\nddb.adapterType = "ide"\n'
                'ddb.geometry.cylinders = "%d"\nddb.geometry.heads = "16"\n'
                'ddb.geometry.sectors = "63"\nddb.uuid.image = "%s"\n'
                % (uuid.uuid4().int & 0xfffffffe, n,
                   os.path.basename(raw_path), min(n // 1008, 16383),
                   uuid.uuid4()))
    return size


def is_fixed_vhd(path):
    """True for a fixed VHD: the last 512 bytes start with 'conectix', type fixed (2)."""
    size = os.path.getsize(path)
    if size < SECTOR:
        return False
    with open(path, "rb") as f:
        f.seek(size - SECTOR)
        foot = f.read(SECTOR)
    return foot[0:8] == b"conectix" and struct.unpack(">I", foot[60:64])[0] == 2


COMMANDS = {"wrap": wrap, "unwrap": unwrap, "fixed-vhd": fixed_vhd,
            "carrier": carrier, "uncarrier": uncarrier,
            "flat-vmdk": flat_vmdk}


def main(argv):
    if len(argv) == 4 and argv[1] in COMMANDS:
        fn = COMMANDS[argv[1]]
        try:
            n = fn(argv[2], argv[3])
        except (OSError, ValueError) as e:
            print("wrapdisk: %s" % e, file=sys.stderr)
            return 1
        print("%s: %d bytes" % (argv[3], n))
        return 0
    if len(argv) == 3 and argv[1] == "is-vhd":
        return 0 if is_fixed_vhd(argv[2]) else 1
    if len(argv) == 3 and argv[1] == "sector":
        print(volume_sector(argv[2]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
