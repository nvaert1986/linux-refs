# linux-refs

Read Microsoft ReFS volumes on Linux.

ReFS is the file system Windows Server and Windows 11 Dev Drives use.
linux-refs lets you open those volumes from Linux, browse them and copy
files off them, without Windows. It comes as:

- **tools** that read a disk or disk image directly, no mounting and no
  root needed: `refs-info`, `refs-ls`, `refs-cat` and `refs-extract`,
  `refs-recover` to find deleted files, `refs-log` to list the redo
  log's last changes and `refs-usn` to list the change journal;
- a **FUSE driver**, `refs-fuse`, to mount a volume as a normal user;
- a **kernel driver**, `refs`, to mount a volume with `mount -t refs`.

All three share the same core code, so they see a volume the same way.

## Which version should I use?

**Use the 1.6.x series.** It is read-only and the recommended version for
everyone who reads ReFS volumes (backups, recovery, migrations). 1.6 is
the long-term-support series: it keeps getting bug and security fixes
([SECURITY.md](SECURITY.md)). It reads everything 1.5 reads; 1.5.x gets no
more fixes, so please move to 1.6.x.

**2.0.x is a beta (pre-releases of the 2.x line) and may still have
bugs.** It reads volumes as 1.6 does and adds `mkfs.refs`, which makes a
new ReFS volume, and, from 2.0.0-beta2, writing to existing ReFS volumes
with both drivers: ReFS 3.4, 3.7 and 3.14, from 2.0.0-beta4 also 3.1 to 3.3,
and from 2.0.0-beta7 also 1.1 and 1.2. Writing is **beta**, and read-only
stays the default: a mount writes only when you ask with `-o rw`
(2.0.0-beta3; in beta1 and beta2 `-o rw,experimental_write`, still
accepted).
**Back up first:** use `mkfs.refs` and writing only on disks and images
you can afford to lose, never on data you need, and keep a copy. Choose
2.0.x only if you want to try them; for reading, stay on 1.6.x.

> **Did 2.0.0-beta2 to beta7 write to a ReFS 3.x volume?** Let this version
> correct it before you use it in Windows again: mount it read-write once and
> make or delete a file, or run `fsck.refs --repair`. Those betas left a fault
> on it that can make Windows refuse the volume for good: Windows Server 2025
> and Windows 11 after a change on a ReFS 3.14 volume, and Windows Server 2022
> and 2025 when they upgrade a ReFS 3.4 volume. After such a failed upgrade
> `fsck.refs` cannot repair the volume any more; a read-only mount still shows
> the files. Details are in the [release notes](RELEASE-NOTES.md). The
> read-only 1.6.x series is not affected.

**Status:** 2.0 adds `mkfs.refs` and `refs-info --check --strict`;
2.0.0-beta2 adds writing in refs-fuse and the kernel driver behind an
opt-in; 2.0.0-beta3 makes it a plain `rw` mount, replays the redo log of volumes
that were not shut down cleanly, adds `refs-upgrade` (3.4 to 3.7, 3.4 to
3.14, 3.7 to 3.14), writes volumes Windows or `refs-upgrade` upgraded, and
carries the 1.6 features; 2.0.0-beta7 adds writing to ReFS 1.1 and 1.2
(Windows Server 2012 and 2012 R2); 2.0.0-beta9 makes 1.1 and 1.2 volumes
with `mkfs.refs`, and `fsck.refs` repairs volumes from 2.0.0-beta8 on (see
[RELEASE-NOTES.md](RELEASE-NOTES.md)). The other tools never write.
Release gate: [docs/TESTING.md](docs/TESTING.md).

## Safe by design

- **Read-only unless you ask.** A mount is read-only unless it asks for
  writing, and the tools never write to your disk or image. Writing
  happens only with an explicit `-o rw` (beta), which refuses any volume
  it cannot write safely and leaves it unchanged; the
  only tool that writes is `mkfs.refs` (2.0, experimental), which formats
  a target you name and refuses a mounted one.
- **It never guesses.** If a file cannot be read with certainty (for
  example an encrypted file), you get an error for that one
  file instead of wrong data. The rest of the volume stays readable.
- **It expects broken disks.** A damaged or deliberately malformed volume
  gives errors, not crashes. This was tested hard, with sanitizers and
  large fuzzing campaigns, also inside the kernel.

## Quick start

Install it first, see [INSTALL.md](INSTALL.md). Then:

```
refs-ls -l disk.vhd                     # list the root of the volume
refs-extract disk.vhd /Users ./restore  # copy a folder off it

mkdir ~/refs
refs-fuse disk.vhd ~/refs               # mount it as a normal user
ls ~/refs
fusermount3 -u ~/refs

mount -t refs -o ro /dev/sdb2 /mnt/refs # or, as root, with the kernel driver
```

More in [docs/USAGE.md](docs/USAGE.md) and the manual pages.

## What it reads

- ReFS 1.1 and 1.2: Windows Server 2012 and 2012 R2, also volumes those
  versions left on newer Windows (new in 1.2).
- ReFS 3.1 to 3.14: Windows Server 2016, 2019, 2022 and 2025, Windows 10
  (3.2 and 3.3 from versions 1703 and 1709) and Windows 11 (Dev Drives). Volumes upgraded from older versions, and volumes that were
  not shut down cleanly, read too.
- Partitions, whole disks and disk images: raw, VHDX, VHD (fixed, dynamic
  and differencing) and qcow2, read directly by the tools and the FUSE
  driver (GPT or MBR, 512- or 4096-byte sectors).
- Files and folders with Windows' rules for names, all timestamps, sparse
  files, hard links, symbolic links and junctions, deduplicated and
  block-cloned files, and data checksums (integrity streams), which are
  verified.
- Named streams (alternate data streams) as files in a hidden
  `.refs-streams` folder and as extended attributes; Windows attributes as
  extended attributes, as the ntfs3 driver offers them.

## What it does not do (yet)

Writing (beta) covers ReFS 1.1 and 1.2 (from 2.0.0-beta7), 3.1 to 3.3 (from
2.0.0-beta4), 3.4, 3.7 and 3.14, raw images and devices only. A volume that
was not shut down cleanly is written only when its redo log can be replayed.
ReFS 1.x has no redo log: there writing goes on from the last checkpoint,
when that is intact and no change journal is active. Other versions, and
changes the writer cannot make yet, are refused with the reason
([docs/USAGE.md](docs/USAGE.md), [RELEASE-NOTES.md](RELEASE-NOTES.md)).

On ReFS 1.1 and 1.2 the writer makes no hard links or symbolic links, no
named streams on 1.1 and none over 128 KiB on 1.2, and no files with
integrity streams over about 12 MiB; the full list with the error codes is in
[docs/USAGE.md](docs/USAGE.md#writing-to-refs-11-and-12-200-beta7). Run
`refs-info --check --strict` on such a volume before you mount it read-write
for the first time.

On Storage Spaces, ReFS volumes on simple and mirror spaces are written from 2.0.0-beta6 (experimental),
through the separate project linux-storage-spaces 2.0.0-beta1 or later;
parity, tiered and degraded spaces stay read-only; on a mirror, a
damaged metadata page or integrity data can be read from a good copy
(never repaired). `mkfs.refs` (2.0, experimental)
makes empty ReFS 3.1 to 3.4, 3.7 and 3.14 volumes (see
[docs/USAGE.md](docs/USAGE.md)). Windows may upgrade a 3.4 volume when it
mounts it.

`fsck.refs` (from 2.0.0-beta8, experimental) checks a volume and repairs damage
that has one right answer, such as a bad copy of a table or lost space. It
never deletes a file to repair a volume, and an undo file takes a repair back.
Damaged folders and file records it only reports.

BitLocker volumes are supported through dislocker (or
`cryptsetup open --type bitlk`): unlock the volume first, then use the
decrypted device or file like any disk; linux-refs itself does not
decrypt BitLocker. EFS-encrypted files (Windows
Server 2025 and later) are refused, unless you give the tools or
`refs-fuse` your own key, exported from Windows as a PFX file (new in 1.3,
see [docs/USAGE.md](docs/USAGE.md)); the kernel driver never decrypts.
Exactly what is and is not supported, per version and per
feature: [docs/SUPPORT.md](docs/SUPPORT.md).

## How it was made and tested

The on-disk format is not published by Microsoft. It was worked out in a
clean-room process: one team wrote down facts about the format, a separate
team wrote all the code from those facts alone
([docs/CLEAN-ROOM.md](docs/CLEAN-ROOM.md)).

Every file of every test volume is compared byte for byte with what
Windows itself recorded when it made the volume. The kernel driver was
tested on Linux 6.18, 7.0 and 7.3 under KASAN and UBSAN, and every parser
was fuzzed, in user space and through the kernel driver. The details, and
how to repeat them, are in [docs/TESTING.md](docs/TESTING.md).

linux-refs was written with the assistance of Claude AI (Anthropic).

## Documentation

| Document | For |
|---|---|
| [INSTALL.md](INSTALL.md) | Installing step by step |
| [docs/USAGE.md](docs/USAGE.md) | Using the tools and both drivers, all options |
| [docs/SUPPORT.md](docs/SUPPORT.md) | Exactly what is and is not supported: versions and features |
| [RELEASE-NOTES.md](RELEASE-NOTES.md) | What is in this release, known limits |
| [docs/TESTING.md](docs/TESTING.md) | How it was tested |
| [docs/CLEAN-ROOM.md](docs/CLEAN-ROOM.md) | How it was made |
| [SECURITY.md](SECURITY.md) | Reporting a security problem |
| [docs/DEVELOPING.md](docs/DEVELOPING.md) | Building and testing from source |

## Roadmap

Released: 1.0 (ReFS 3.4 to 3.14), 1.1 (ReFS 3.1, compressed files,
faster metadata reads), 1.2 (ReFS 1.x, stream snapshots as files,
extended attributes), 1.3 (EFS decryption with your own key in the
tools and FUSE, Windows sockets), 1.4 (ReFS on Storage Spaces through
the separate project linux-storage-spaces) and 1.5
(forensics in the userspace tools: the volume as of its older
checkpoint, deleted files recovered where intact, timelines from the
redo log and the change journal; VHDX, VHD and qcow2 images in the tools;
4096-byte sectors on every ReFS version 3.1 to 3.14; ReFS 3.2 and 3.3).

- **2.x:** write support, step by step: 2.0 `mkfs.refs` (2.0.0-beta1);
  2.1 the basics on ReFS 3.4, 3.7 and 3.14 (kernel driver and FUSE, an
  explicit opt-in; 2.0.0-beta2); 2.2 plain `rw` and writing volumes that
  were not shut down cleanly (the redo log replayed); later releases
  ReFS 3.1 to 3.3, the remaining features, Storage Spaces simple and
  mirror (2.0.0-beta6), ReFS 1.1 and 1.2 (2.0.0-beta7; making them:
  2.0.0-beta9), repair with
  `fsck.refs` (2.0.0-beta8), then Storage Spaces parity and tiers.
- Later: WSL's special files (FIFOs, devices, WSL symlinks) as Linux file
  types.

## Legal

linux-refs is free software under the GNU General Public License version 2
only ([COPYING](COPYING)). **Use it at your own risk:** it comes with no
warranty of any kind (sections 11 and 12 of the licence), and the authors
are not liable for any damage or loss of data. Nothing is written to a
volume unless you ask for it (`mkfs.refs`, or a mount with `rw`), but
keep your own copy of data that matters.

linux-refs is an independent project. It is not affiliated with, endorsed
by or supported by Microsoft. Microsoft, Windows, Windows Server and ReFS
are trademarks of the Microsoft group of companies, used here only to name
the file system and the systems it works with.

The repository contains no Microsoft code, no Microsoft binaries or
symbols, no decompiled code and no disk images made by Windows. The test
images are made in a private lab of Windows machines; neither the images
nor the lab are published, and all test data is invented.
