# What linux-refs 1.5 supports

This is the exact list of what release 1.5.2 reads, what it refuses and
what it does not do. "Tested" means: on volumes made by Windows, every
file compared byte for byte with what Windows recorded
([TESTING.md](TESTING.md)).

How a refusal shows: a whole volume that is refused does not open or mount
(one message, or one kernel log line, with the reason). A file that is
refused fails with `EOPNOTSUPP` (not supported) or `EIO` (damaged) for that
file only; the rest of the volume stays readable. linux-refs never returns
data it is not sure of.

**Writing (beta):** the 2.x series adds a writer (kernel driver and
`refs-fuse`) for ReFS 3.4, 3.7 and 3.14, for ReFS 3.3 made by Windows 10
1709 (from 2.0.0-beta4), for ReFS 3.1 and 3.2 made by Windows Server 2016
and Windows 10 1703 (from 2.0.0-beta4; a file record that would need a
fourth level of pages, tens of thousands of named streams, is refused per
operation until the format facts cover it; a volume whose change
journal stream has more than one unwritten run is not written; on 3.1
to 3.3 metadata stays in the first container at every cluster size (Server
2016 fails on metadata elsewhere, cause open), so changes past its room
fail with `ENOSPC`), for 3.4
volumes upgraded by
Windows Server 2022 and 2025 and for 3.7 volumes upgraded by Windows Server
2025 (from 2.0.0-beta3; records still in the older form are converted when
a change reaches them, on 4 KiB clusters), and for 3.4 volumes upgraded by
Server 2022 and then by Server 2025 (from 2.0.0-beta4; of the records
Server 2022 converted, those the 3.7 to 3.14 rule covers, Q-120). From
2.0.0-beta4 the writer
keeps Windows 11's own checkpoint layout on a 3.14 volume Windows 11
mounted read-write last, so such a volume is shut down cleanly at the
unmount (2.0.0-beta3 wrote it but could not mark it clean; format question
Q-119). From 2.0.0-beta7 ReFS 1.1 and 1.2 (Windows Server 2012 and 2012 R2)
are written too. Two kinds of them stay read-only: a 1.1 volume a newer
Windows wrote to, and a volume that was not shut down cleanly when it has an
active change journal or its last checkpoint is damaged.
Read-only stays the default: a mount writes
only when it asks with `-o rw` (from 2.0.0-beta3; 2.0.0-beta2 needed
`-o rw,experimental_write`, and `experimental_write` stays an alias of
`rw`). What it writes, what it refuses and its known limits are in
[USAGE.md](USAGE.md) and [RELEASE-NOTES.md](../RELEASE-NOTES.md). The
tables below describe reading; back up a volume before writing to it.

## ReFS versions

| ReFS version | Written by | Supported | Tested on |
|---|---|---|---|
| 1.1, 1.2 | Windows Server 2012, 2012 R2 | **Yes** (new in 1.2) | 64 KiB clusters (the only size Windows formats), base and feature volumes of both versions; 1.2 volumes used by Server 2016, 2019, 2022 and 2025 (they stay 1.2); a 1.1 volume Server 2025 wrote to (1.1 with 1.2 checkpoints and named streams); from 2.0.0-beta7 volumes with 4096-byte sectors are no longer refused (tried on volumes Windows Server 2012 and 2012 R2 made); volumes not shut down cleanly (reported; renames of the last seconds can be missing) |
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
| 4096-byte sectors | Yes on 1.1 and 1.2 (from 2.0.0-beta7) and on every version 3.1 to 3.14: formatted there on 3.1, 3.2, 3.3, 3.4, 3.7 and 3.14 with 4 KiB and 64 KiB clusters, and the intermediate versions 3.5, 3.6 and 3.8 to 3.13 reached by an upgrade there (3.2 to 3.13 and 64 KiB on 3.14 new in 1.5) |
| Formatting with `mkfs.refs` (2.0.0-beta4, experimental) | 3.1, 3.2 and 3.3 at 4 KiB and 64 KiB clusters at the sizes Windows' own formats were captured at (listed in `mkfs.refs(8)`), 3.4, 3.7 and 3.14; Windows Server 2016, 10 1703 and 10 1709 accepted the 3.1, 3.2 and 3.3 test volumes |
| Volume size | any; the largest tested is 10 GiB |
| Containers with one range | Yes |
| Containers with more than one range | No, refused per file |
| Compressed and compacted containers (ReFS compression, LZ4 and ZSTD) | Yes on 3.8 to 3.14, 4 KiB and 64 KiB clusters, unit checksums CRC-32C, CRC-64 or none (below 3.13), one or two compacted ranges, several compressed containers per volume. Refused per file: three or four ranges (until tested), format 3 (LZ4 with Intel QAT hardware; cannot be made for testing). Writing (from 2.0.0-beta5): 3.14 volumes with compressed containers are writable and nothing new is compressed; overwrites, truncates and deletes of compressed data work as on Windows (copy on write to plain clusters, the given-up compressed clusters taken out of the container's bitmap and counters); refused: compressed files with integrity streams or snapshots, shared compressed clusters, Windows 11 volumes (checkpoint flags 0x682) |

## Volume state

| State | Supported |
|---|---|
| Shut down cleanly | Yes |
| Not shut down cleanly | Yes, read as of the last checkpoint: changes of about the last 30 seconds before the crash are not visible |
| Not shut down cleanly, log replayed in memory (`--replay`, `-o ro,replay`; 2.0.0-beta3, beta) | 3.4 and 3.7 at 4 KiB clusters, 3.14 at 4 and 64 KiB clusters, a 3.4 volume Server 2025 upgraded to 3.14 (4 KiB), and from 2.0.0-beta4 a 3.14 volume Windows 11 formatted (4 KiB) with its log in Windows 11's form, replayed as Windows 11 replays it, and 3.1, 3.2 and 3.3 at 4 KiB clusters with the change journal off (read-write replay on 3.1 and 3.2 too from the 3.1/3.2 writer of 2.0.0-beta4: 6 of their 10 lab pairs reproduce Windows' replay, 3 are refused with the reason, one delete-large pair keeps a file's allocation past its end that Windows trimmed). Refused with the reason: Windows 11's log form on other 3.14 volumes or at 64 KiB clusters (Q-119), the other upgraded volumes, and what the format facts do not cover; see [USAGE.md](USAGE.md) |
| The older checkpoint | **Yes** (new in 1.5), in the tools and `refs-fuse` with `--checkpoint older` (`-o checkpoint=older`), and from 2.0.0-beta3 (as 1.6) in the kernel driver (`-o checkpoint=older`; read-only mounts only, refused with writing): the state one checkpoint before the newest, on ReFS 3.1 to 3.4, 3.7 and 3.14; tested on the base volumes (same files) and on six volumes cut off while writing (every file one state the writer confirmed) |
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
| Storage Spaces (pools, mirror, parity) | **Yes** (new in 1.4), through the separate project linux-storage-spaces 1.0: its `sspaces-export` (nbd) or its `dm-sspaces` device-mapper target assembles the virtual disk, linux-refs reads it like any disk (see [USAGE](USAGE.md#refs-on-storage-spaces)). Tested on 36 lab spaces made by Windows (Server 2016 to 2025, Windows 10 and 11; simple, mirror, single and dual parity; degraded, replaced and returning members) through every tool, `refs-fuse` and the kernel driver. **Writing** (new in 2.0.0-beta6, experimental): simple spaces and one-column two- and three-way mirror spaces set up read-write by linux-storage-spaces 2.0.0-beta1 or later (`sspaces-setup --read-write`, `sspaces-export --read-write`), written by the kernel driver and `refs-fuse` exactly as a plain disk; thin spaces only inside the slabs Windows allocated. Parity, tiers, write-back cache, degraded and multi-column mirrors stay read-only. Read back on Windows after Linux writing, with Windows' own volumes: two- and three-way mirror, simple and thin simple spaces on Server 2025, a two-way mirror on Server 2022, through device-mapper and through the export; also after a killed Linux session and after `--compare-copies --source-copy`. Not tested: 3.4 (Server 2019, Windows 10) mirrors (none in the lab), Windows 10 22H2 (no ReFS runner). Checksum errors are never repaired; with per-copy views (`copy=`, linux-storage-spaces `--copy-views`) a metadata page or integrity data that fails is read from a copy that verifies |
| BitLocker | **Yes, through dislocker** (or `cryptsetup open --type bitlk`): unlock the volume first, then use the decrypted device or file like any disk. linux-refs itself does not decrypt BitLocker |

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
| Last write, last access and change time (on 3.14 a folder that Windows renamed can show an older change time than in Windows) | Yes | Yes | Yes |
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
| Stream snapshots | read (`refs-cat --snapshot`), extracted (`refs-extract --snapshots`) | files in `.refs-streams/<path>/:snapshots/`; from 2.0.0-beta5 files with snapshots are writable on 3.7 and 3.14 (snapshots kept, never created) | the same |
| Windows attributes (read-only, hidden, system, ...) | letters in `refs-ls -l` | `system.dos_attrib`, `system.ntfs_attrib`, `system.ntfs_attrib_be` | the same |
| EFS-encrypted files | refused per file; from 1.3 decrypted with your key (`--pfx`), see below | refused per file; from 1.3 decrypted with your key (`-o pfx=`), see below | refused per file (the kernel never decrypts; names, sizes, times and attributes are still listed) |
| Compressed files (LZ4, ZSTD) | Yes (liblz4, libzstd; each optional) | Yes (the same) | Yes (the kernel's decompressors) |
| Compressed and shared markers (from 2.0.0-beta3, as 1.6) | `refs-ls --json --markers`: `compressed_bytes`, `shared_bytes` | `lsattr` `c`; xattrs `system.refs_compressed`, `system.refs_shared` | `lsattr` `c`, statx compressed, FIEMAP (`filefrag -v`: `encoded`, `shared`, `inline`); the same xattrs. Shared bytes on ReFS 3.4, 3.7 and 3.14 only, not on compressed data |
| Extended attributes (ReFS 3.8 and later) | counted by `refs-ls -l`, listed by `refs-ls --json`; written as `user.refs_ea.<NAME>` by `refs-extract --xattrs` | `system.refs_ea.<NAME>`; on 3.14 read-write mounts set and removed (2.4; on a file with hard links not its first or last EA) | the same |
| Owners, ACLs, security descriptors | No; `refs-extract --wsl` takes owner, group and mode from WSL's EAs | No; owner and modes from `uid=`, `gid=`, `umask=`, `fmask=`, `dmask=`, or with `-o wsl` from WSL's EAs | the same (`wsl`) |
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
| The change journal (USN, `refs-usn`) | **Yes** on ReFS 3.4, 3.7 and 3.14, 4 KiB and 64 KiB clusters, also after the journal wraps: every record of Windows' own `fsutil usn readjournal` on 23 lab captures (up to 319,472 records each, two of them after one and two wraps) equal field by field, and every live file's path right; also on 1.2 (64 KiB clusters): 13 more captures, two of them wrapped, equal in the same way; on 1.1, whose Windows cannot list the journal, the file IDs and paths of 10 captures |
| Reading with the redo log applied | No (backlog): the tools read as of the newest checkpoint; `refs-log` lists the later changes |

## refs-upgrade (2.2, beta)

`refs-upgrade` upgrades an unmounted volume offline, as the target Windows
does at mount (see [USAGE.md](USAGE.md) and `refs-upgrade(8)`). Every step
runs from 2.0.0-beta3; Windows mounts the results cleanly.

| Item | Supported |
|---|---|
| Steps | U1 3.4 to 3.7 (as Server 2022), U2 3.4 to 3.14 (as Server 2025), U3 3.7 to 3.14 (as Server 2025); one step per run, no chaining. From 2.0.0-beta4: U4 to U12 (3.1, 3.2, 3.3 to 3.4 as Server 2019, to 3.7 as Server 2022, to 3.14 as Server 2025) and U13 (a 3.4 volume Server 2022 or U1 upgraded to 3.7, to 3.14 as Server 2025) |
| Sources refused | 3.1 to 3.3 with an active change journal (U-4) or with 64 KiB clusters (U-6), 3.5, 3.6, 3.8 to 3.13, a 3.1 or 3.2 volume a Windows upgraded already (VBR flags 0x0A on 3.4 or later), a volume Windows marked for its own upgrade (flag 0x80), a 3.4 or 3.7 volume the 3.14 driver wrote to, a 3.3 volume a newer Windows wrote under an upgrade cap, a volume not shut down cleanly (its log is never dropped), a volume with checksum or consistency errors |
| Targets refused | the volume's own version or lower, 3.2 and 3.3, 3.5, 3.6, 3.8 to 3.13, anything above 3.14 |
| Volumes refused | mounted or held, read-only device (also a Storage Spaces space set up without `--read-write`), 64 KiB clusters on 4096-byte sectors, not enough free space |
| Features refused | everything the linux-refs writer cannot write: reparse points, extended attributes, EFS, stream snapshots, compression, deduplication, records of another version; an active change journal on the way to 3.14 |
| Records | not converted: Windows converts each when it first opens it; objects 0x30 and 0x40 are created by Windows at mount |
| Undo | none: the source version's Windows cannot mount the volume afterwards |
| Writing the result with linux-refs | **Yes** for U1, U2, U3 and U13 on 4 KiB clusters (on 512- and 4096-byte sectors from 2.0.0-beta4), and on 64 KiB clusters (3.14 targets from 2.0.0-beta3, 3.7 targets and 4096-byte sectors from 2.0.0-beta4): the writer converts a record when a change reaches it; changes of records the conversion does not cover (reparse points, EAs, EFS, integrity streams, multi-level stream tables, split named streams) fail with "not supported"; reading is unaffected. The results of U4 to U12 stay read-only for the writer |
| Cut off in the middle | readable, reported as `S-UPG` by the strict checker, finished by running the tool again; not every state is tested on Windows yet. From 2.0.0-beta4 the tool also writes the backup boot sector that Windows Server 2019 leaves at 3.1 when it finishes a cut upgrade from 3.1 (F-WR-126 U-1 (7)) |

Not done: 64 KiB clusters on 4096-byte sectors (not run on Windows), and
the Windows checks of the results of U4 to U12 (each compares clean, field
by field, with Windows' own upgrade of the same volume; the round trips on
the target Windows are open).

## Access

| Item | Supported |
|---|---|
| Reading | Yes |
| Writing, deleting, renaming, changing anything | No: every mount is read-only, every change fails with `EROFS` |
| Check and repair | **`fsck.refs`** (new in 2.0.0-beta8, experimental): checks ReFS 1.1, 1.2, 3.1 to 3.4, 3.7 and 3.14; repairs damage that has one right answer, never at the cost of a file, with an undo file (the kinds per version are in [USAGE](USAGE.md)). A repair needs a raw image or a device |
| Formatting | `mkfs.refs` (2.0, experimental), see [USAGE](USAGE.md) |
| Labelling | No |
| NFS export of a kernel mount | **Yes, of a read-only mount** (new in 2.0.0-beta3, from 1.6): handles of the volume's own IDs and the creation time, valid across remounts of an unchanged volume, `ESTALE` for a deleted file; `.refs-streams` entries only while cached; reconnecting an uncached directory needs ReFS 3.4, 3.7 or 3.14 (`ESTALE` elsewhere). Not of a read-write mount: while it is writable no handle resolves (`ESTALE`, logged), until a remount to read-only |
| Idmapped mounts (kernel driver) | **Yes** (new in 2.0.0-beta3, from 1.6), read-only and read-write |
| Volume label and UUID | **Read** (new in 2.0.0-beta3, from 1.6): `refs-info`, `FS_IOC_GETFSLABEL` (kernel, refs-fuse), `FS_IOC_GETFSUUID` (kernel, the volume serial); the label on ReFS 3.4, 3.7 and 3.14. Setting the label: no |
| Windows security descriptors | **Read** (new in 2.0.0-beta3, from 1.6): the raw descriptor as `system.ntfs_security` (both drivers) and `refs-ls --json --security`, ReFS 3.4, 3.7 and 3.14; not mapped to Linux permissions; setting it refused (`EOPNOTSUPP`) on read-write mounts. Files the writer makes show the descriptor the writer gave them (the one Windows would inherit from their folder) |
| Errors reported to fanotify (`FAN_FS_ERROR`, kernel driver) | **Yes** (new in 2.0.0-beta3, from 1.6): damaged metadata (`EUCLEAN`) and read errors, data checksum mismatches included (`EIO`); on read-write mounts also a change that fails that way and the stop of writing |

## Platforms

| Item | Supported |
|---|---|
| Kernel driver | Linux 6.18 and later; tested on 6.18.64, 7.0.14 and 7.3.5 (built in and as a module; 6.18.64 also under KASAN and UBSAN); the write tests also on 6.18.71 and 7.3.11 (both LTS, built in and as a module) and 7.4 (built in); built and partly tested on 6.18.0 |
| FUSE driver | libfuse 3.10 or later; tested with 3.10.5 and 3.18.3 |
| Tools | any Linux with a C compiler (gcc or clang) |
| Architecture | tested on x86-64 only; other architectures are untested |
