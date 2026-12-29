# linux-refs 1.6.3 release notes

Release date: 2026-12-30. Release gate: a reduced one for a fix release,
passed on 2026-12-30. In full: the builds on Linux 6.18, 6.18.64, 7.0.14,
7.3.5 and 7.4, `make quality` and `make test`, the kernel driver on 208 lab
volumes on four of these kernels (a smaller set on 6.18) and with KASAN, and
ReFS on Storage Spaces (39 volumes on four kernel builds). Fuzzing was
limited to what reaches the changed code: five harnesses of 15 minutes each
and half of the usual kernel campaign (16,944 damaged volumes on each of two
kernels), no findings.
A fix release of the 1.6 series for ReFS 1.1 and 1.2 (Windows Server 2012
and 2012 R2). ReFS 3.x reads exactly as in 1.6.2: if you have no 1.1 or 1.2
volumes, there is no need to update.

Fixed, in the tools, refs-fuse and the kernel driver:
- **ReFS 1.1 and 1.2 on disks with 4096-byte sectors** were refused
  ("4096-byte sectors on ReFS 1.2 not supported"). They are read now
  (issue #3). Checked against the file lists and checksums that Windows
  Server 2012 and 2012 R2 made of four such volumes. Not tested: this sector
  size on a Storage Spaces virtual disk, integrity streams at this sector
  size, and damaged volumes of this kind.
- **Fragmented files that Windows had moved to another folder could not be
  opened** (since 1.2.0). They were reported as damaged although nothing was
  wrong with them.
- **Named streams on ReFS 1.2 that were made longer without writing to them**
  could not be read ("Operation not supported"). The part never written now
  reads as zeros, as in Windows.

---

# linux-refs 1.6.2 release notes

Release date: 2026-12-24. Release gate: a reduced one for a fix release,
passed on 2026-12-24. In full: the builds on Linux 6.18, 6.18.64, 7.0.14,
7.3.5 and 7.4, `make quality` and `make test`, the kernel driver on 204 lab
volumes on four of these kernels (a smaller set on 6.18) and with KASAN, and
ReFS on Storage Spaces (39 volumes on four kernel builds). New: every file
of every lab volume is also looked up in another case, 692,012 lookups per
kernel. Fuzzing was limited to what reaches the changed code: four harnesses
of 15 minutes each and half of the usual kernel campaign (16,896 damaged
volumes on each of two kernels), no findings.
A fix release of the 1.6 series: five reader fixes, no new features.
Linux 7.4 final is supported. Updating is recommended for everyone, above
all for ReFS volumes of Windows Server 2012 and 2012 R2.

Fixed:
- **Wrong file content on mounted ReFS 1.1 and 1.2 volumes** (Windows
  Server 2012 and 2012 R2; since 1.2.0, kernel driver and refs-fuse). After
  a file was moved to another folder, it and a file of that folder could be
  taken for the same file: the mount then showed the size and content of one
  under both names, without an error. Files are now told apart by the ID
  Windows gives them. refs-cat and refs-extract always gave the right
  content; refs-ls showed a wrong file ID for moved files. ReFS 3.x is not
  affected.
- **Names typed in another case** (since 1.0.0, every ReFS version). In some
  larger folders a file asked for in other upper or lower case than it is
  stored was not found, or the lookup reported a damaged volume although
  nothing was wrong. The exact name always worked.
- **Resident data with integrity on and enforcement off.** A 3.14 file with
  integrity enabled, enforcement off and its data inside its record was
  refused as damaged; it now reads.
- **Zeroed integrity ranges (0xC0 rows).** Zeroing whole clusters of an
  integrity file leaves rows flagged 0xC0 with the digests of the old data.
  The reader now accepts them, reads them as zeros and never verifies their
  digests.
- **Checksummed rows longer than their clusters (Q-119).** On 3.14 a
  checksummed row that Windows cuts keeps its old digest array. The reader
  now verifies only the digest groups that belong to the row's clusters and
  ignores the leftovers; rows with too few groups, or a length that is not
  whole groups, stay refused.

---

# linux-refs 1.6.1 release notes

Release date: 2026-12-14. Release gate: carried from 1.6.0 (passed on
7f47747 on 2026-12-11). A fix in the kernel driver reruns only what covers
the changed code: the module builds with W=1 against Linux 6.18.64,
7.0.14, 7.3.5 and 7.4-rc6 (0 warnings), `make test` (33 suites) and
`make quality` (checkpatch, kernel-doc, sparse, LTO), and one runtime
check on 7.4-rc6: the kernel module in the test VM on the 36 volumes of
lab batch a (module load, read-only mounts, every volume's listing equal
to its manifest, the idmapped-mount checks, 28 KUnit suites).
A fix release of the 1.6 series: no new features, nothing changes in how
volumes are read.

New:
- **Preliminary support for the 7.4.x kernel series.** The kernel module
  builds and works on Linux 7.4 (checked on 7.4-rc6: module load,
  read-only mounts, listings, idmapped mounts and the KUnit suites in the
  test VM). Preliminary because 7.4 is still a release candidate: it will
  be checked again against 7.4 final.

Fixed:
- **The kernel module builds on Linux 7.4** (issue #2). Since 7.4-rc1
  the kernel hands file systems a `const struct mnt_idmap *`, so the
  module failed to build there (`-Wincompatible-pointer-types` on
  `.getattr`). The build now detects the change from the kernel headers,
  so kernels with a backport of it build as well.

Good to know:
- On kernels before 7.4 the module's machine code is unchanged: built
  against 6.18.64, 7.0.14 and 7.3.5, the `.text` and `.rodata` sections of
  refs.ko are byte-identical to 1.6.0, and so is the `.text` of every
  object file (on 6.18.64 three WARN_ON condition texts, which 6.18
  stores as strings, differ only in a compiler counter number). Every
  earlier test and gate result stays valid there.
- 7.4 is still a release candidate; it will be checked again against
  7.4 final.
- The tools and refs-fuse are unchanged apart from their version.

# linux-refs 1.6.0 release notes

Release date: 2026-12-11. Release gate: passed on 7f47747 on
2026-12-11 (checks, the Storage Spaces part and fuzzing segments 1 to 4
at the 1.1 budget: 15 minutes per harness, 20,000 volumes per kernel
campaign); the later commits change only documentation and the packaging
versions.
A read-only release on top of 1.5.3; 1.5 stays the long-term-support
series. Nothing changes in how volumes are read: every lab volume reads as
in 1.5.3 (tests/lab/compare-release.sh --data: 1,856 outputs on 464 lab
volumes; every listing and all file data identical; refs-info and
refs-info --check differ only by the new Label line on the 390 volumes
that have a label).

New:
- **See which files are compressed or share their data.** `lsattr` shows
  `c` for a file with data in a compressed container (kernel driver and
  refs-fuse). The kernel driver supports FIEMAP: `filefrag -v` lists each
  piece of a file with its place on the disk, `encoded` for compressed
  pieces and `shared` for clusters that other files name too
  (deduplicated files and block-cloned copies, which look the same on
  disk). Both drivers give the totals in the xattrs
  `system.refs_compressed` and `system.refs_shared` (read by name), and
  `refs-ls --json --markers` per file. Shared data is known on ReFS 3.4,
  3.7 and 3.14.
- **The older checkpoint in the kernel driver:** `mount -o
  ro,checkpoint=older`, as refs-fuse and the tools have had since 1.5.
- **Idmapped mounts** in the kernel driver (containers).
- **Errors reported to fanotify** (`FAN_FS_ERROR`): damaged metadata and
  read errors, data checksum mismatches included, for monitoring tools.
- **Read-only NFS export** of a kernel mount, with file handles that stay
  valid across remounts of an unchanged volume.
- **Volume label and UUID:** `refs-info` shows the label; programs get it
  with `FS_IOC_GETFSLABEL` (kernel driver and refs-fuse) and the UUID with
  `FS_IOC_GETFSUUID` (kernel driver, the volume serial number).
- **Windows permissions, raw:** each file's security descriptor as the
  xattr `system.ntfs_security` (as ntfs3) and in `refs-ls --json
  --security`, on ReFS 3.4, 3.7 and 3.14.

Good to know:
- An EFS-encrypted file gets no markers: opening it is refused, as before.
- A `checkpoint=older` mount of a volume with no older copy fails with
  `ENOENT` ("No such file or directory"); the reason is in `dmesg`.


# linux-refs 1.5.3 release notes

Release date: 2026-12-10. Release gate: passed on 8b63aae on
2026-12-10 (checks, the Storage Spaces part and fuzzing segments 1 to 4
at the 1.1 budget: 15 minutes per harness, 20,000 volumes per kernel
campaign); the later commits change only these notes and the packaging
versions.
tests/lab/compare-release.sh --data: 1,856 outputs on 464 lab volumes
identical to 1.5.2 (17 of them a refusal on both sides).
A fix release of the 1.5 long-term series: no new features. Both fixes
were found while developing writing for the 2.x line; neither ever
returned wrong data, the files and folders concerned were refused.

Fixed:
- **Big files moved between folders on ReFS 3.4 volumes could not be
  read.** On every volume made as ReFS 3.4 or older (Windows Server 2019,
  Windows 10, and such volumes that a newer Windows upgraded to 3.7 or
  3.14), a file moved to another folder in a later Windows session keeps
  parts of its file record marked with its old folder. 1.5.2 took that as
  damage and refused the file ("table ID"), in the tools, refs-fuse and
  the kernel driver alike. It hit files with many fragments or with named
  streams. Those parts may now carry any folder's mark on such volumes
  (F-REC-008); volumes made as 3.7 or newer keep the exact check.
- **Some folders on 3.4 volumes upgraded by Windows Server 2025 could not
  be opened** ("more rows than counted"). After Windows' own failed
  renames or moves there, a folder's stored entry count can be lower than
  its real entries, and Windows itself never corrects or checks it. 1.5.2
  refused such a folder; it is now read with all its entries (F-BTREE-024).
- Documentation: the refs-cat manual page said compressed data is
  refused; compressed files (LZ4, ZSTD) have been read since 1.1.

Tests: new KUnit cases for both rules, and a lab test that reads every
file and folder of 33 test volumes with moved files, changed by Windows
Server 2019, 2022 and 2025 and Windows 10 and 11 (plain and upgraded
3.4, and 3.1 volumes Windows upgraded; some first written by the 2.x
writer in the lab), and compares the upgraded volumes' files with their
3.4 source. 1.5.2 fails on 28 of those 33 volumes; 1.5.3 reads them all.

# linux-refs 1.5.2 release notes

Release date: 2026-12-04. Release gate: passed on 54963c2 in the night of
2026-12-03 (checks, the Storage Spaces part and fuzzing segments 1 to 4 at
the 1.1 budget: 15 minutes per harness, 20,000 volumes per kernel
campaign); the later commits change only these notes and the packaging
versions. tests/lab/compare-release.sh --data: 960 outputs on 240 lab
volumes identical to 1.5.1.
A fix release of the 1.5 long-term series: no new features and no change
to the reading of volumes Windows writes apart from the fixes below (tool
output on every lab volume compared with 1.5.1).

Fixed:
- **Directories that split at a key-type boundary could not be opened**
  (ReFS 3.x; reported with a fix in public pull request #1, thank you).
  When a large directory's table splits between its last name row and the
  rows that follow it, Windows writes a separator key of a type no row has
  (0x31). 1.5.1 refused that key, so the directory showed as `d?????????`
  and every lookup in it failed with EOPNOTSUPP. Keys of different types
  now order by their type first (F-NS-025); two keys of one unknown type
  are still refused, and listing still refuses rows of an unknown type.
- **Wrong data for files moved on ReFS 3.4 volumes that Windows Server
  2025 upgraded** (rest of review finding 21). There a file moved to
  another directory keeps its original number in its record, and another
  file of its new directory can hold that number. refs-fuse and the kernel
  driver took both names for one file: the second showed the first one's
  inode, size and data (seen with Windows' own test volumes). A file moved
  on 3.4 is now identified by the original file ID its record holds, as
  Windows reports it (F-REC-023, F-NS-042), in a key space of its own, so
  it never shares a node or inode with another file. Its inode number in
  the kernel now comes from the per-mount table. refs-ls prints that file
  ID (`id=` and `--json` "dir_id"/"file_number"; also for files moved on
  Server 2019's 3.4, which had no wrong data). refs-recover matches older
  copies of a moved file by it, so a live file's copies from before its
  move are no longer listed as deleted (seen on Windows' upgraded 3.4
  test volumes), and prints it as the `--json` "file_id" and in the
  `lost+found/file-DIR-NUMBER` name of a deleted moved file. Volumes
  without moved files: no change to inode numbers or any output.

Robustness (from the 1.5.1 code reviews' remaining low findings):
- ReFS 1.x: a key-index entry whose offset wraps around is refused as
  corrupt instead of read from the wrong place inside the page.
- Kernel: the inode-number table is charged to the memory cgroup of the
  task that mounts or reads the volume.
- A table walk without a key comparison that fails part way no longer
  restarts on the table's second copy and repeats rows (no reader uses
  such a walk today).
- refs-recover: long names of surrogate pairs are no longer cut.
- Disk images: a stored parent name that is a symbolic link to a file
  outside the image's folder now gets the same answer as a missing
  parent, so the message no longer tells whether that file exists.
- Text output of refs-ls, refs-log, refs-usn and refs-recover escapes `>`
  and `/` inside a stored name (`\x3e`, `\x2f`), so a name cannot imitate
  a link arrow or a path level. Windows names never contain them, so
  output for real volumes is unchanged; `--json` output is unchanged.

# linux-refs 1.5.1 release notes

Release date: 2026-11-28. Release gate: passed in the night of
2026-11-27: checks on bd017da; fuzzing segments 1 to 4 and the Storage
Spaces part on 9ddc6cc, whose only failed step (itest-spaces-dm, two new
lab pools refused by design) was fixed in the test script and passed on
bd017da; the later commits change test scripts only. tests/lab/
compare-release.sh --data: 960 outputs on 240 volumes identical to 1.5.0.
Source tarball only; packages later. A fix release of the
1.5 long-term series, after four independent code reviews of 1.5.0
(verdicts kept with the owner); no new features and no change to the
on-disk reading of valid volumes (tool output on all 240 lab volumes
equal to 1.5.0).

Security and robustness:
- Kernel: a stack write one past a path walk's end (finding 1);
  unlocked parent walk (5); directory listings built once and charged to
  the opener (4); SEEK_DATA/SEEK_HOLE killable (11); name and stream
  folder matching as lookup does (16, 20); f_namelen in bytes (22);
  listxattr capped at 64 KiB; mirror pending entries sized (N7).
- Disk images: stored parent paths are followed only inside the image's
  folder, for VHD, VHDX and qcow2, opened once and checked on that file
  (2, 17, N1, N9, N10); a name that leads to a device, FIFO or terminal
  is never opened (R1); without /proc a clear message (R2); container and
  allocation sizes bounded (3, 9, 10).
- Tools: refs-extract cannot write outside DEST (15); short writes,
  close errors and --keep-partial handled on every file system and
  sandbox (7, 18, N2, R3, R5); control characters escaped in text output
  and on stderr (12, N4, R4); JSON escaping of EA names (8, N8); upcase
  tables checked (19, N3); file times without overflow (F1).

Tests: the review findings' own tests run in `make test`
(tests/review); tests/lab/compare-release.sh compares every tool's
output (and with --data every file) with the previous release.

# linux-refs 1.5.0 release notes

Release date: 2026-11-27. Release gate: passed on commit 0ed66d1
(2026-11-26), fuzzing at the 1.1 to 1.3 budget (15 minutes per harness,
20,000 volumes per kernel campaign), with one documented exception:
the release adds commit 8cfd578, two pointers initialised so that
builds with link-time optimisation (Arch's default) compile (no
change in behaviour); for it the unit and tool tests, the quality
check (now with an LTO build), the lab tests of the tools and of the
disk images and 15 minutes of fuzz_img were run again, not the whole
gate. The complete list of what is supported is
[docs/SUPPORT.md](docs/SUPPORT.md).

1.5 is the long-term-support series ([SECURITY.md](SECURITY.md)): the
completed read-only version. Security fixes are made in 1.5.x from now on;
1.4 and 1.3 are no longer maintained (1.5 reads everything they read).
Write support comes in the 2.x line.

## New in 1.5.0

- **Disk images read directly.** The tools and `refs-fuse` open VHDX
  (fixed, dynamic and differencing, the log of a VM that was not shut
  down cleanly applied in memory), VHD (fixed, dynamic and differencing)
  and qcow2 (versions 2 and 3, zero and compressed clusters, deflate and
  zstd, subclusters, backing files) directly, as a normal user, without
  `qemu-nbd`. The container is recognised by its contents; parents and
  backing files are found where the image says, next to it, or by
  `--parent`; images are only ever opened read-only. Encrypted qcow2 and
  qcow2 with an external data file are refused. `--raw` reads a file as
  it is. See [docs/USAGE.md](docs/USAGE.md#images-and-partitions).
- **ReFS 3.2 and 3.3** (Windows 10 1703 and 1709), also volumes upgraded
  from them by newer Windows.
- **4096-byte sectors** on every ReFS version 3.1 to 3.14: 3.2, 3.3, 3.4,
  3.7 and 3.14 with 4 KiB and 64 KiB clusters, and the intermediate
  versions 3.5, 3.6 and 3.8 to 3.13 (1.4: 3.14 with 4 KiB clusters and 3.1
  only).
- **The older checkpoint** (`--checkpoint older`, `-o checkpoint=older`):
  the volume as Windows recorded it one step before the newest state; on
  a volume cut off while being written to, files as they were some
  seconds earlier. See [docs/USAGE.md](docs/USAGE.md#the-older-checkpoint).
- **Deleted files** (`refs-recover`, ReFS 3.4, 3.7 and 3.14): found in the
  old copies of directory pages that ReFS leaves on the disk, listed or
  copied out, each with a status (complete only when its integrity
  checksums match; otherwise unverified, partial or overwritten). See
  [docs/USAGE.md](docs/USAGE.md#deleted-files-refs-recover).
- **The redo log as a timeline** (`refs-log`, ReFS 3.4, 3.7 and 3.14):
  what the log recorded after the newest checkpoint (the last changes
  before a crash or power loss): creates, deletes, renames, new sizes and
  times, oldest first; listed, not applied.
- **`refs-info` shows whether a 3.x volume was shut down cleanly.**
- **The change journal** (`refs-usn`): where the volume's USN journal is
  on, every change Windows recorded to every file (creates, deletes,
  renames, data and attribute changes), oldest first, as `fsutil usn
  readjournal` lists it, also after the journal has wrapped. See
  [docs/USAGE.md](docs/USAGE.md#the-change-journal-refs-usn).

---

# linux-refs 1.4.0 release notes

Release date: 2026-11-26. Release gate: passed on commit 1537cea
(2026-11-25), without exceptions; its fuzzing is the 1.3 gate's (commit
4d7103a), as the code is unchanged. The complete list of
what is supported is [docs/SUPPORT.md](docs/SUPPORT.md).

1.4 is the long-term-support series ([SECURITY.md](SECURITY.md)): it has
the same driver, FUSE driver and tools as 1.3 and adds ReFS on Storage
Spaces. (Changed 2026-11-26: at its release this said 1.3 stays the
long-term-support series; security fixes are made in 1.4.x instead.)

## New in 1.4.0

- **ReFS on Storage Spaces.** A ReFS volume on a Storage Spaces virtual
  disk (simple, two- and three-way mirror, single and dual parity; Windows
  Server 2016 to 2025, Windows 10 and 11) is read through the separate
  project **linux-storage-spaces** 1.0, which assembles the virtual disk
  from the pool's member disks, read-only: over nbd with its
  `sspaces-export` (no kernel module needed), or as `/dev/mapper/NAME`
  with its `dm-sspaces` device-mapper target and `sspaces-setup`.
  linux-refs then reads the volume like any disk, through the tools,
  `refs-fuse` and the kernel driver. Degraded pools read from the
  remaining copies or parity; members that were away are never read where
  Windows marked them out of step. Tested on 36 lab spaces made by Windows
  through every front end; see [docs/USAGE.md](docs/USAGE.md#refs-on-storage-spaces).
- **Mirror copies that differ.** linux-storage-spaces fails such a range
  with an I/O error instead of picking a copy; each copy can be read on
  its own (`--copy N`), and linux-refs' checks (`refs-info --check`, the
  checksums of the metadata and of integrity streams) show which copy is
  right. The procedure is in [docs/USAGE.md](docs/USAGE.md#refs-on-storage-spaces).
- No change to the driver, the FUSE driver or the tools themselves: their
  code is the code of 1.3.0.

---

# linux-refs 1.3.0 release notes

Release date: 2026-11-25. Release gate: passed on commit
4d7103a (2026-11-25), without exceptions. The complete list of what is supported is
[docs/SUPPORT.md](docs/SUPPORT.md).

1.3 is the first long-term-support series: security problems found in it
are fixed in 1.3.x releases ([SECURITY.md](SECURITY.md)). (Changed
2026-11-26: the long-term support moved to 1.4, which has the same code;
fixes are made in 1.4.x.)

## New in 1.3.0

- **EFS decryption.** EFS-encrypted files (Windows Server 2025 and ReFS
  3.11 and later can hold them) can now be decrypted by `refs-cat`,
  `refs-extract` and `refs-fuse` with your own key, exported from Windows
  as a PFX file: `--pfx FILE` with `--pfx-pass-file FILE` or
  `--pfx-pass-fd N` (otherwise the password is asked on the terminal
  without echo), and `-o pfx=FILE` with `-o pfx_pass_file=FILE` for
  `refs-fuse`. Decrypting only, never encrypting. The password is never
  taken from an argument or the environment; with `pfx=` the options
  `allow_other` and `allow_root` are refused. The kernel driver never
  decrypts: it keeps refusing EFS-encrypted files and contains no
  cryptography. Any user's or recovery agent's RSA key opens the files it
  was given for: files shared with several users, files with a recovery
  agent, and files whose owner has an ECC key (EFS version 4 metadata,
  through their recovery agent). Verified on volumes written by Windows
  Server 2025: version 2 and 4 metadata, RSA keys, AES-256 file keys,
  AES-256-CBC per 512-byte unit. Refused per file: ECC keys themselves (a
  PFX with an ECC key is not loaded), other algorithms (for example 3DES,
  which Windows Server 2025 does not write), smart-card protected entries,
  other metadata versions, and named streams of encrypted files. OpenSSL 3 is an optional build dependency; without it the
  tools build without the `--pfx` options (`make -C userspace
  REFS_NO_EFS=1`).
- **Windows AF_UNIX sockets** (reparse tag 0x80000023) are shown as
  sockets in both drivers (opening one fails with `ENXIO`, as for any
  socket) and by `refs-ls` (`sock`, `"type":"socket"`); `refs-extract`
  skips them with a message. Their raw data stays in
  `system.refs_reparse`.
- **`nodev`:** both drivers always mount without device files, so a
  volume can never open a device of the host.

---

# linux-refs 1.2.0 release notes

Release date: 2026-11-24. Release gate: passed on commit
0f112c9, with one accepted known issue (the benchmark, below). The complete list of what is supported is
[docs/SUPPORT.md](docs/SUPPORT.md).

## New in 1.2.0

- **Extended attributes** (ReFS 3.8 and later: Windows Server 2025,
  Windows 11 and upgraded volumes). Both drivers show them as the
  read-only xattrs `system.refs_ea.<NAME>`; `refs-extract --xattrs` writes
  them as `user.refs_ea.<NAME>`; `refs-ls -l` counts them and `--json`
  lists them. Every EA of the lab volumes reads equal to what Windows
  reports, byte for byte. A damaged set of EAs is refused for that entry's
  EAs only.
- **WSL metadata.** With the mount option `wsl` (both drivers) the owner,
  group and permission bits come from the EAs WSL keeps (`$LXUID`,
  `$LXGID`, `$LXMOD`); `refs-extract --wsl` does the same for the copies.
- **ReFS 1.1 and 1.2** (Windows Server 2012 and 2012 R2), through the
  tools, `refs-fuse` and the kernel driver, also volumes that newer
  Windows has mounted (a 1.2 volume stays 1.2; a 1.1 volume written to by
  Server 2025 gets 1.2 checkpoints and can hold named streams). Every file
  of the 1.1 and 1.2 lab volumes reads equal to what Windows recorded,
  integrity checksums included. A 1.x volume that was not shut down
  cleanly is read from its newest checkpoint and reported; renames of its
  last few seconds can be missing.
- **Stream snapshots as files** (ReFS 3.7 and later). Both drivers show a
  file's snapshots as read-only files in its stream folder,
  `.refs-streams/<path>/:snapshots/<name>`; `refs-extract --snapshots`
  copies them the same way. Every snapshot of the lab volumes (also of
  sparse, integrity, empty and zeroed files, 21-deep chains, 4 KiB and 64
  KiB clusters) reads equal to the file Windows had when it was taken.

## Fixed in 1.2.0

- **Files with stream snapshots** (ReFS 3.7 and 3.14). In a file with
  snapshots, a range the live file had zeroed or truncated after a snapshot
  could be refused (rows 1.1 did not know: tombstones 0x48 and 0x58, weak
  copies 0x450), and a hole marker over a range a snapshot still holds
  would have shown the snapshot's old data instead of zeros. Now the
  newest layer with a row for a range always decides, as Windows does: on
  the lab volumes every file with snapshots reads equal to Windows (also
  sparse files, whose allocated size a snapshot leaves stale).
  1.1 gave no wrong data on any lab volume, with 4 KiB or 64 KiB clusters
  (they hold no such hole marker).

## Known issues in 1.2.0

- **Cold `stat` and directory walks on 64 KiB ReFS 3.14 volumes are a
  little slower than in 1.1** (with nothing cached: `stat` about 4 %, a
  tree walk about 7 %, some 1.5 microseconds per file; with warm caches
  1.2 is 8 to 12 % faster). The release gate's first measurement put it
  at up to 14 %; six alternating runs of 1.1 and 1.2 afterwards showed the
  smaller figures, below the gate's 10 % limit. The difference comes with
  the ReFS 1.x support; no single costly step was found.

---

# linux-refs 1.1.0 release notes

Release date: 2026-11-24. Release gate: passed on commit
85f4c8e (2026-11-23), without exceptions. The complete list of what is
supported is
[docs/SUPPORT.md](docs/SUPPORT.md).

## New in 1.1.0

- **ReFS 3.1: Windows Server 2016 volumes.** Volumes that Server 2016
  formatted, and that were never attached to a newer Windows, now read
  through the tools, `refs-fuse` and the kernel driver, with 4 KiB and
  64 KiB clusters, integrity streams included. Their boot record stores a
  container size of 0, which means 64 MiB; `refs-info` shows the size it
  uses with a note. (Release 1.0 already read 3.1 volumes that a newer
  Windows had upgraded.) Also on disks with 4096-byte sectors, with 4 KiB
  and 64 KiB clusters.
- **Compressed data.** Files on volumes where Windows compressed data
  (ReFS compression on Server 2025, LZ4 and ZSTD) now read, through the
  tools, `refs-fuse` and the kernel driver. The kernel driver uses the
  kernel's own decompressors; the tools and `refs-fuse` use liblz4 and
  libzstd, each optional (without one, files in its format are refused
  with a message naming the package). Read on ReFS 3.8 to 3.14, with
  4 KiB and 64 KiB clusters; still refused: compacted containers of three
  or four ranges (until they can be tested), and format 3 (LZ4 with Intel
  QAT hardware).

- **Much faster.** A cache of verified metadata pages (the kernel driver:
  64 MiB per volume by default, `cache_mb=`; the tools and `refs-fuse`:
  `--cache-mb`, `-o cache_mb=`), pages shared without copying, and the
  stream folder's listings kept for the mount (the volume never changes
  while mounted). Every page is still checked the first time it is read.
  Measured with the kernel driver in a test VM on the same machine,
  release 1.0.0 against 1.1.0 (medians of three runs):

  | Volume | Walk, cold | Walk, warm | stat of every file, cold | Read all files, cold |
  |---|---|---|---|---|
  | ReFS 3.14, 4 KiB clusters, 10,072 files | 2.9 s to 0.18 s | 1.5 s to 6.5 ms | 1.5 s to 0.12 s | 3.5 s to 0.67 s |
  | ReFS 3.14, 64 KiB clusters | 9.2 s to 0.21 s | 4.5 s to 6.5 ms | 4.6 s to 0.14 s | 9.5 s to 0.68 s |
  | ReFS 3.4, 64 KiB clusters | 9.1 s to 0.21 s | 4.5 s to 6.5 ms | 4.6 s to 0.15 s | 10.6 s to 0.90 s |
  | ReFS 3.14, 10 GiB, 26,032 entries, 8.9 GB of files | 10.5 s to 1.2 s | 4.9 s to 0.17 s | 3.8 s to 0.43 s | 19.2 s to 12.5 s |

  No measurement got slower. The caches cost about 10 MB of kernel memory
  after walking a 10,000-file volume, at most the cache size (plus the
  kernel's usual inode and name caches) on large ones. Release 1.0.0 took
  seconds to list the stream folder on volumes with 64 KiB clusters,
  because it checked every file for streams again on every listing.

## Fixed in 1.1.0

- **An out-of-bounds read on crafted volumes.** A metadata page that
  claims to be an inner B+ tree node with no rows passed 1.0.0's checks,
  and the code then read far beyond the page: a crash of the tools and
  `refs-fuse`, a possible oops of the kernel driver. Such a page is now
  refused as damaged. Found by fuzzing.
- **Folders holding a subdirectory with extended attributes** can be
  listed again. 1.0.0 refused the whole folder as damaged ("reference
  tail"): the subdirectory's entry carries its EA size where 1.0.0
  expected zero bytes. Seen on ReFS 3.10 and 3.14 (for example with WSL's
  file metadata on a ReFS volume).
- **Files with WSL metadata.** WSL special files (device nodes, FIFOs,
  sockets, WSL symlinks) that carry WSL's EAs read again: 1.0.0 refused
  them as damaged because a table's row counter, which Windows leaves
  above the real number of rows, was checked for equality. Every row
  counter is now treated as an upper bound, as Windows does.
- **Windows attributes as Windows shows them.** Internal bits such as
  0x40000 (the file has EAs) no longer appear in the attribute xattrs and
  in `refs-ls -l`; only the bits Windows itself reports are shown.
- **Building with link-time optimisation** (`-flto`, as Arch and Gentoo
  do) no longer fails on a false warning in the test builder, and the
  userspace programs now take `LDFLAGS` (full RELRO in distribution
  builds).

## Still not supported

- ReFS 3.2 and 3.3 (early Windows 10): no volume of these versions could be
  made for testing; refused, `force_version` lets you try (logged).
- Everything else as listed for 1.0.0 below and in
  [docs/SUPPORT.md](docs/SUPPORT.md).

---

# linux-refs 1.0.0 release notes

Release date: 2026-11-23. Release gate: passed on commit ee3c58a
(2026-11-22), with one documented exception (below).

The first release of linux-refs: read-only access to Microsoft ReFS
volumes from Linux through a kernel driver, a FUSE driver and four
command-line tools, all built on one shared C core. The code was written
from a clean-room format specification ([docs/CLEAN-ROOM.md](docs/CLEAN-ROOM.md))
and is licensed GPL-2.0-only.

## Supported

The complete table of versions and features, with what is refused and
how: [docs/SUPPORT.md](docs/SUPPORT.md). In short:

**ReFS versions.** 3.4 to 3.14:

| Windows | ReFS | Tested on |
|---|---|---|
| Windows Server 2019 | 3.4 | volumes made by Windows, 4 KiB and 64 KiB clusters |
| Windows Server 2022 | 3.7 | the same |
| Windows Server 2025 | 3.14 | the same, plus 4096-byte sectors (4 KiB clusters) |
| Windows 11 24H2 | 3.14 | Dev Drive volumes |
| 3.5, 3.6, 3.8 to 3.13 | | volumes upgraded to each of these versions by Windows |

Also read: volumes upgraded in place (from 3.4, 3.7 and from Windows
Server 2016's 3.1), and volumes that were not shut down cleanly (read as of
their last checkpoint).

**Content.** Directories with Windows' case rules (the volume's own upcase
table; exact names in case-sensitive directories), file metadata and the
four timestamps, resident data, extents, sparse files, block clones,
deduplicated files, hard links, symbolic links and junctions, named
streams (alternate data streams), stream snapshots (through the tools),
data checksums of integrity streams verified per unit.

**Front ends.**

- Kernel driver `refs` for Linux 6.18 and later, as a module or built in
  (`scripts/kernel-integrate.sh` adds it to a kernel tree). Mount options
  `uid=`, `gid=`, `umask=`, `fmask=`, `dmask=`, `driveletter=X`,
  `streams=folder|xattr|none`, `streamdir=NAME`, `nocsum`, `force_version`.
- FUSE driver `refs-fuse` for libfuse 3.10 and later, mounted as a normal
  user, with the same view as the kernel driver.
- Tools that need no mount and no root: `refs-info` (volume details,
  `--check` verifies all metadata), `refs-ls` (listings, `-l`, `-R`,
  `--json`), `refs-cat` (a file, stream or snapshot, or its SHA-256),
  `refs-extract` (files or whole trees with holes, times, hard links, links
  and streams). Each has a manual page.

**Images.** Partitions, whole disks, raw images and fixed VHD files with GPT
or MBR and 512- or 4096-byte sectors; the ReFS partition is found by its
boot record. VHDX, qcow2 and dynamic VHD through `qemu-nbd --read-only`.

**Linux mapping.** Named streams as read-only files in the hidden folder
`.refs-streams` (mirroring the tree) and, up to 64 KiB, as `user.*` xattrs;
Windows attributes as `system.dos_attrib`, `system.ntfs_attrib` and
`system.ntfs_attrib_be` (as ntfs3 offers them); other reparse points with
their raw data in `system.refs_reparse`; the creation time as the birth
time (`statx`).

## Installing

From source, step by step: [INSTALL.md](INSTALL.md). Distribution
packages follow after this release.

## How 1.0.0 was tested

In short (details in [docs/TESTING.md](docs/TESTING.md)):

- 24 unit-test suites in userspace and 22 KUnit suites inside the kernel
  (most of them the same suites, built both ways); tool and FUSE tests on
  synthetic volumes.
- Every file of every lab volume compared byte for byte (SHA-256) with a
  manifest written inside Windows when the volume was made: the kernel
  driver on all 78 lab disk images (among them four of 10 GiB, and
  upgraded, 4096-byte-sector, Windows 11, unclean, compressed, encrypted,
  capped-version and reparse-point volumes), the tools and the FUSE driver
  on the integration set and the four 10 GiB volumes.
- The kernel driver on Linux 6.18.64, 7.0.14 and 7.3.5, built in and as a
  module, in test VMs with 4 CPUs; on 6.18.0 a build and part of the lab.
- KASAN, UBSAN, the hung-task detector, a watchdog and `panic_on_warn` on
  the kernel side; AddressSanitizer, UndefinedBehaviorSanitizer and
  LeakSanitizer in userspace, also for `refs-fuse`.
- 48 fault-injected volumes and damaged copies of lab volumes.
- Ten libFuzzer harnesses on every parser of the core, and a kernel
  campaign of damaged volumes mounted and read in full through the driver.
- `checkpatch.pl --strict`, sparse, kernel-doc and stack frame limits; a
  check that every format fact the code relies on for data is verified.

## Release gate

1.0.0 was released only after every part of its gate passed on the same
commit (`scripts/release-gate.sh`):

| Part | Contents | Result |
|---|---|---|
| checks | quality, unit and image tests, the facts check, nine test kernels, lab passes on every kernel, the modules and KASAN | passed (23 of 23; every test VM on 4 CPUs; KUnit 22/22 in every boot) |
| segment 1 | `fuzz_btree`, `fuzz_ckpt`, `fuzz_data`; kernel campaign quarter 1 | passed: 38 M, 311 M and 412 M runs |
| segment 2 | `fuzz_dev`, `fuzz_ns`, `fuzz_open`; quarter 2 | passed: 2.4 G, 1.6 G and 0.2 M runs |
| segment 3 | `fuzz_page`, `fuzz_part`; quarter 3 | passed: 551 M and 557 M runs |
| segment 4 | `fuzz_supb`, `fuzz_vbr`; quarter 4 | kernel campaign quarter 4 and `fuzz_supb` (327 M runs) passed; `fuzz_vbr` stopped after about a minute by an out-of-date check in its own harness, not a driver error (fixed; not rerun, the owner's decision; section 10 of TESTING.md) |

Totals: 6.2 billion userspace fuzz runs; 82,946 damaged volumes through
the kernel driver (41,473 on the KASAN kernel and as many on the fuzz
kernel, 40,516 of them mounted and read in full), plus about 15,600 more in
a bonus run; **no finding in the driver, the core or the tools**. The
only stop was the harness check of `fuzz_vbr` described above
([docs/TESTING.md](docs/TESTING.md), section 10).

After the gate, a check of the code against new format facts found six
gaps in the driver's checks, one of them a buffer overflow on a hostile
volume (a name longer than the format allows), and new lab images showed
that volumes with several compressed containers were refused as a whole;
a code review found that a remount with options crashed the kernel.
All are fixed in 1.0.0, with regression tests, the unit tests, `make
itest` and the kernel lab passes (section 10 of TESTING.md).

## Known limits

Refused per file (the rest of the volume stays readable; the file fails
with `EOPNOTSUPP` or `EIO` and the kernel logs a rate-limited line naming
it; the tools report it and exit with 1):

- Compressed and compacted containers (LZ4, ZSTD). Signs of compression
  are logged once when the volume opens.
- Containers with more than one range.
- EFS-encrypted files and streams.
- Record, stream or snapshot forms not seen on a test volume.
- Data units whose checksum does not match (`EIO`; the `nocsum` option
  reads them as stored, for recovery, and is logged).

Found after the release (fixed in 1.1.0):

- A crafted or badly damaged volume can make the B+ tree code read beyond
  a metadata page: a page that claims to be an inner node with no rows
  passed the checks. The tools and `refs-fuse` can crash on such a
  volume, and the kernel driver can oops while mounting or browsing it.
  Nothing is written and no data is returned from outside the page. Do
  not mount ReFS volumes from untrusted sources with 1.0.0 (mounting
  needs root). Found by fuzzing on 2026-11-23.

- A folder that holds a subdirectory with extended attributes (EAs) cannot
  be listed: the whole folder is refused as damaged ("reference tail").
  The subdirectory's entry carries its EA size where 1.0.0 expected zero
  bytes. Such folders are rare; WSL can create them on a ReFS volume
  (its file metadata is kept in EAs). No wrong data is returned.
- WSL special files (device nodes, FIFOs, sockets, WSL symlinks) that also
  carry WSL's EAs are refused as damaged (a row counter Windows leaves
  above the rows).
- Files and folders with EAs show the internal attribute bit 0x40000 in
  their Windows attributes (`system.ntfs_attrib` and the other attribute
  xattrs, `refs-ls -l`), which Windows itself does not show.

Not supported:

- ReFS 1.x (Windows Server 2012 and 2012 R2) and ReFS 3.1 to 3.3 volumes
  that were never upgraded (Windows Server 2016 and early Windows 10
  releases).
  Volumes upgraded from 3.1 read. Other major or minor versions are
  refused unless `force_version` (`--force-version`) is given, which is
  logged.
- Cluster sizes other than 4 KiB and 64 KiB; 4096-byte sectors other than
  on 3.14 with 4 KiB clusters.
- Storage Spaces (pools, mirror, parity) and BitLocker (unlock first, for
  example with dislocker).
- Writing of any kind, `fsck`, repair, formatting.
- Windows owners and ACLs: ownership comes from `uid=`, `gid=` and the
  mask options.
- Extended attributes (ReFS 3.8 and later) and stream snapshots shown as
  files (the tools can read snapshots); reparse points other than links
  are shown with their raw data only.
- NFS export of a kernel mount.

Behaviour to know:

- A volume that was not shut down cleanly mounts as of its last
  checkpoint: changes of up to about the last 30 seconds before the crash
  are not visible.
- Streams over 64 KiB are only in the stream folder, not as xattrs.
- Absolute link targets are rewritten only for the drive letter given with
  `driveletter=`; others stay as Windows stored them.
- Inode numbers come from the ReFS file IDs; IDs too large for that get
  numbers from a per-mount table, stable while mounted.
- Windows itself limits some features per version (for example no
  per-directory case sensitivity on 3.4 and 3.7).

## Clean room and legal

linux-refs was written from a format specification made in a clean-room
process: one track studied the format and wrote down facts only, a
separate track wrote the code from those facts alone. The repository holds
no Microsoft code, binaries, symbols or disk images. See
[docs/CLEAN-ROOM.md](docs/CLEAN-ROOM.md) and the legal section of the
[README](README.md#legal). linux-refs is not affiliated with Microsoft;
Microsoft, Windows and ReFS are trademarks of the Microsoft group of
companies.
