# What linux-refs 1.6 supports

This is the exact list of what release 1.6.3 reads, what it refuses and
what it does not do. "Tested" means: on volumes made by Windows, every
file compared byte for byte with what Windows recorded
([TESTING.md](TESTING.md)).

How a refusal shows: a whole volume that is refused does not open or mount
(one message, or one kernel log line, with the reason). A file that is
refused fails with `EOPNOTSUPP` (not supported) or `EIO` (damaged) for that
file only; the rest of the volume stays readable. linux-refs never returns
data it is not sure of.

## ReFS versions

| ReFS version | Written by | Supported | Tested on |
|---|---|---|---|
| 1.1, 1.2 | Windows Server 2012, 2012 R2 | **Yes** (new in 1.2) | 64 KiB clusters (the only size Windows formats), base and feature volumes of both versions; volumes of both versions on 4096-byte sectors (new in 1.6.3); 1.2 volumes used by Server 2016, 2019, 2022 and 2025 (they stay 1.2); a 1.1 volume Server 2025 wrote to (1.1 with 1.2 checkpoints and named streams); volumes not shut down cleanly (reported; renames of the last seconds can be missing) |
| 3.1 | Windows Server 2016 | **Yes** (new in 1.1) | 4 KiB and 64 KiB clusters, base and feature volumes, and volumes captured before an upgrade, on 512- and 4096-byte sectors |
| 3.1 upgraded by newer Windows | a Server 2016 volume attached to Server 2019, 2022, 2025 or Windows 10 22H2 (raised to 3.4, 3.7 or 3.14) | **Yes** | volumes captured before, during and after each upgrade |
| 3.2, 3.3 | Windows 10 1703, 1709 | **Yes** (new in 1.5) | 4 KiB and 64 KiB clusters, base and feature volumes made by Windows 10 1703 and 1709 from their original media |
| 3.4 | Windows Server 2019 | **Yes** | 4 KiB and 64 KiB clusters, base and feature volumes |
| 3.4 | Windows 10 22H2 | **Yes**, read as 3.4 | not in the release tests (the format was checked on two such volumes) |
| 3.5, 3.6, 3.8 to 3.13 | intermediate Windows builds | **Yes** | one volume per version, made by a capped in-place upgrade |
| 3.7 | Windows Server 2022 | **Yes** | 4 KiB and 64 KiB clusters, base and feature volumes |
| 3.14 | Windows Server 2025 | **Yes** | 4 KiB and 64 KiB clusters, base, feature and 10 GiB volumes |
| 3.14 | Windows 11 24H2 (Dev Drive) | **Yes** | four Dev Drive volumes |
| 3.15 and later | future Windows | **No**, volume refused (`force_version` lets you try, logged) | |

Insider (preview) builds of Windows are not followed.

## Volume layout

| Item | Supported |
|---|---|
| Cluster size 4 KiB | Yes |
| Cluster size 64 KiB | Yes |
| Other cluster sizes | No, volume refused |
| 512-byte sectors | Yes, every supported version |
| 4096-byte sectors | Yes on 1.1 and 1.2 (new in 1.6.3) and on every version 3.1 to 3.14: formatted there on 3.1, 3.2, 3.3, 3.4, 3.7 and 3.14 with 4 KiB and 64 KiB clusters, and the intermediate versions 3.5, 3.6 and 3.8 to 3.13 reached by an upgrade there (3.2 to 3.13 and 64 KiB on 3.14 new in 1.5) |
| Volume size | any; the largest tested is 10 GiB |
| Containers with one range | Yes |
| Containers with more than one range | No, refused per file |
| Compressed and compacted containers (ReFS compression, LZ4 and ZSTD) | Yes on 3.8 to 3.14, 4 KiB and 64 KiB clusters, unit checksums CRC-32C, CRC-64 or none (below 3.13), one or two compacted ranges, several compressed containers per volume. Refused per file: three or four ranges (until tested), format 3 (LZ4 with Intel QAT hardware; cannot be made for testing) |

## Volume state

| State | Supported |
|---|---|
| Shut down cleanly | Yes |
| Not shut down cleanly | Yes, read as of the last checkpoint: changes of about the last 30 seconds before the crash are not visible |
| The older checkpoint | **Yes** (new in 1.5), in the tools and `refs-fuse` with `--checkpoint older` (`-o checkpoint=older`), and from 1.6 in the kernel driver (`-o checkpoint=older`): the state one checkpoint before the newest, on ReFS 3.1 to 3.4, 3.7 and 3.14; tested on the base volumes (same files) and on six volumes cut off while writing (every file one state the writer confirmed) |
| Upgraded in place by Windows, also with an upgrade still pending | Yes |
| Damaged metadata with a good second copy | Yes, the second copy is used |
| Damaged metadata without a good copy | Refused (the volume, or the part of the tree it holds) |
| Damaged file data with a checksum (integrity streams) | That file fails with `EIO`; `nocsum` reads it as stored (drivers only, for recovery, logged) |
| Damaged file data without a checksum | Read as stored (Windows itself has no checksum to check it against) |

## Disks and images

| Item | Supported |
|---|---|
| A partition or whole disk (block device) | Yes |
| Raw disk images | Yes |
| Fixed VHD files | Yes |
| GPT and MBR partition tables | Yes; the ReFS partition is found by its boot record |
| VHDX, VHD, qcow2 | **Yes** (new in 1.5), read directly by the tools and `refs-fuse`: VHDX fixed, dynamic and differencing (log replayed in memory), VHD dynamic and differencing, qcow2 versions 2 and 3 (compressed clusters, subclusters, backing files); every lab disk converted by `qemu-img` reads byte for byte as the raw disk. The kernel driver reads them through `qemu-nbd --read-only`. Refused: encrypted qcow2, external data files |
| Storage Spaces (pools, mirror, parity) | **Yes** (new in 1.4), through the separate project linux-storage-spaces 1.0: its `sspaces-export` (nbd) or its `dm-sspaces` device-mapper target assembles the virtual disk, linux-refs reads it like any disk (see [USAGE](USAGE.md#refs-on-storage-spaces)). Tested on 36 lab spaces made by Windows (Server 2016 to 2025, Windows 10 and 11; simple, mirror, single and dual parity; degraded, replaced and returning members) through every tool, `refs-fuse` and the kernel driver |
| BitLocker | No; unlock first, for example with dislocker |

## Files and their properties

| Feature | Tools | `refs-fuse` | Kernel driver |
|---|---|---|---|
| Directories, file names (Unicode, up to 255 characters) | Yes | Yes | Yes |
| Windows' case rules (case-insensitive lookup with the volume's own upcase table; exact names in case-sensitive directories) | Yes | Yes | Yes |
| File data: resident, extents, sparse | Yes | Yes | Yes |
| Holes in sparse files | kept by `refs-extract` | read as zeros | read as zeros, `SEEK_DATA`/`SEEK_HOLE` |
| Block-cloned and deduplicated files | Yes | Yes | Yes |
| Data checksums (integrity streams) | verified | verified | verified |
| Size, link count | Yes | Yes | Yes |
| Last write, last access and change time | Yes | Yes | Yes |
| Creation time | Yes | as birth time with libfuse 3.18 or later | as birth time (`statx`) |
| Times before 1970 | Yes | Yes | Yes |
| Hard links | Yes (`refs-extract` recreates them) | one inode | one inode |
| Symbolic links and junctions | target shown; `refs-extract` makes symlinks | symlinks | symlinks |
| Absolute link targets | rewritten for the drive given with `--driveletter` | rewritten for `driveletter=` | rewritten for `driveletter=` |
| Windows AF_UNIX sockets (tag 0x80000023, from 1.3) | `refs-ls` shows them as sockets (`sock`, `"type":"socket"`); `refs-extract` skips them with a message | sockets (opening one fails with `ENXIO`), raw data in `system.refs_reparse` | the same |
| Other reparse points (cloud tags, other tags) | listed as plain files, with their tag in `refs-ls --json` | plain file or directory, raw data in `system.refs_reparse` | the same |
| Cloud placeholders (OneDrive-style files with data only in the cloud) | do not occur on ReFS: Windows does not make them there; a file with a cloud tag set by hand has all its data on the volume and reads normally | | |
| Device files | none are shown yet; both drivers mount with `nodev` (from 1.3), so a volume can never open a device of the host | | |
| Named streams (alternate data streams) | listed, read (`refs-cat --stream`), extracted (`refs-extract --streams`) | files in `.refs-streams`; up to 64 KiB also `user.*` xattrs | the same |
| Stream snapshots | read (`refs-cat --snapshot`), extracted (`refs-extract --snapshots`) | files in `.refs-streams/<path>/:snapshots/` | the same |
| Windows attributes (read-only, hidden, system, ...) | letters in `refs-ls -l` | `system.dos_attrib`, `system.ntfs_attrib`, `system.ntfs_attrib_be` | the same |
| EFS-encrypted files | refused per file; from 1.3 decrypted with your key (`--pfx`), see below | refused per file; from 1.3 decrypted with your key (`-o pfx=`), see below | refused per file (the kernel never decrypts; names, sizes, times and attributes are still listed). An encrypted file gets no compressed or shared markers: opening it is refused, so nothing is read from its data |
| Compressed files (LZ4, ZSTD) | Yes (liblz4, libzstd; each optional) | Yes (the same) | Yes (the kernel's decompressors) |
| Compressed and shared markers (from 1.6) | `refs-ls --json --markers`: `compressed_bytes`, `shared_bytes` | `lsattr` `c`; xattrs `system.refs_compressed`, `system.refs_shared` | `lsattr` `c`, statx compressed, FIEMAP (`filefrag -v`: `encoded`, `shared`, `inline`); the same xattrs. Shared bytes on ReFS 3.4, 3.7 and 3.14 only |
| Extended attributes (ReFS 3.8 and later) | counted by `refs-ls -l`, listed by `refs-ls --json`; written as `user.refs_ea.<NAME>` by `refs-extract --xattrs` | `system.refs_ea.<NAME>` (read-only) | the same |
| Owners, ACLs, security descriptors | Not mapped to Linux owners or permissions. From 1.6 the raw security descriptor is readable (`refs-ls --json --security`; ReFS 3.4, 3.7 and 3.14); `refs-extract --wsl` takes owner, group and mode from WSL's EAs | The raw descriptor as `system.ntfs_security` (from 1.6); owner and modes from `uid=`, `gid=`, `umask=`, `fmask=`, `dmask=`, or with `-o wsl` from WSL's EAs | the same (`wsl`) |
| File names Linux cannot show (`/` or NUL in the name; Windows does not create them, so only on damaged or crafted volumes) | not tested | hidden, logged | hidden, logged |

## EFS-encrypted files (from 1.3)

Windows Server 2025 (ReFS 3.11 and later) can hold EFS-encrypted files.
From release 1.3 `refs-cat`, `refs-extract` and `refs-fuse` decrypt them
with the user's own key, exported from Windows as a PKCS#12 (PFX) file.
They only decrypt, never encrypt. This needs OpenSSL 3 at build time;
without it the `--pfx` options do not exist. The kernel driver never
decrypts: it keeps refusing these files and contains no cryptography.

What is verified (volumes written by Windows Server 2025): EFS version 2
metadata with one or more users (DDF entries) and a recovery agent (DRF
entry); version 4 metadata, which Windows writes for a user with an ECC
key, read through an RSA entry (in practice the recovery agent's); RSA
keys, a file key of AES-256 (algorithm 0x6610) and data in AES-256-CBC per
512-byte unit. Every user's and every recovery agent's key opens the files
it was given for.

Refused per file (the file is not readable, everything else still is):
files that only an ECC key opens (a PFX holding an ECC key is not loaded at
all: how Windows derives that key is not known), other algorithms (for
example 3DES; Windows Server 2025 writes only AES-256), smart-card
protected entries, metadata versions other than 2 and 4, and named streams
of encrypted files.

Without a key, or with a key that does not match the file, the file stays
refused (`EOPNOTSUPP` without a key, `EACCES` with a wrong key).

## Forensics (from 1.5)

| Item | Supported |
|---|---|
| The older checkpoint | See "Volume state" |
| Deleted files (`refs-recover`) | **Yes** on ReFS 3.4, 3.7 and 3.14, 4 KiB and 64 KiB clusters: found in the old copies of directory pages; status complete only with matching integrity checksums, otherwise unverified, partial or overwritten. Tested on 18 lab captures taken after deletes, new writes and filling to 95 %: every file whose row survived was found, and no copy said complete or unverified held wrong bytes |
| The redo log as a timeline (`refs-log`) | **Yes** on ReFS 3.4, 3.7 and 3.14: the records after the newest checkpoint (creates, deletes, renames, sizes, times, allocation), listed, not applied. On six volumes cut off while being written to, every file the writer had changed after the checkpoint is named (one rename at the very moment of the cut excepted) |
| The change journal (USN, `refs-usn`) | **Yes** on ReFS 3.4, 3.7 and 3.14, 4 KiB and 64 KiB clusters, also after the journal wraps: every record of Windows' own `fsutil usn readjournal` on 23 lab captures (up to 319,472 records each, two of them after one and two wraps) equal field by field, and every live file's path right |
| Reading with the redo log applied | No (backlog): the tools read as of the newest checkpoint; `refs-log` lists the later changes |

## Access

| Item | Supported |
|---|---|
| Reading | Yes |
| Writing, deleting, renaming, changing anything | No: every mount is read-only, every change fails with `EROFS` |
| `fsck`, repair, formatting, labelling | No |
| NFS export of a kernel mount | **Yes, read-only** (new in 1.6): handles of the volume's own IDs, valid across remounts of an unchanged volume; `.refs-streams` entries only while cached; reconnecting an uncached directory needs ReFS 3.4, 3.7 or 3.14 (`ESTALE` elsewhere) |
| Idmapped mounts (kernel driver) | **Yes** (new in 1.6) |
| Volume label and UUID | **Yes** (new in 1.6): `refs-info`, `FS_IOC_GETFSLABEL` (kernel, refs-fuse), `FS_IOC_GETFSUUID` (kernel, the volume serial); the label on ReFS 3.4, 3.7 and 3.14 |
| Windows security descriptors | **Read** (new in 1.6): the raw descriptor as `system.ntfs_security` (both drivers) and `refs-ls --json --security`, ReFS 3.4, 3.7 and 3.14; not mapped to Linux permissions |
| Errors reported to fanotify (`FAN_FS_ERROR`, kernel driver) | **Yes** (new in 1.6): damaged metadata (`EUCLEAN`) and read errors, data checksum mismatches included (`EIO`) |

## Platforms

| Item | Supported |
|---|---|
| Kernel driver | Linux 6.18 and later; tested on 6.18.64, 7.0.14 and 7.3.5 (built in and as a module, and under KASAN and UBSAN), built and partly tested on 6.18.0 |
| FUSE driver | libfuse 3.10 or later; tested with 3.10.5 and 3.18.3 |
| Tools | any Linux with a C compiler (gcc or clang) |
| Architecture | tested on x86-64 only; other architectures are untested |
