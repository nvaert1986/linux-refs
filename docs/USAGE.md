# Using linux-refs

How to use the tools, the FUSE driver and the kernel driver once they are
installed ([INSTALL.md](../INSTALL.md)). Every tool and `refs-fuse` also
has a manual page (`man refs-ls`, or `man -l man/refs-ls.1` in the source
tree).

**2.0.x is a beta.** Reading works as in the 1.6.x series, which stays the
recommended version for reading and is the long-term-support series.
`mkfs.refs` and writing to existing
volumes are beta: read-only stays the default, and nothing is written
unless you run `mkfs.refs` or mount with `-o rw` (from 2.0.0-beta3; the
2.0.0-beta1 and beta2 opt-in `experimental_write` is an alias of `rw`
now). Back up the volume or image first.

## The tools

The tools read volumes and disk images directly, without mounting and
without root:

| Tool | What it does |
|---|---|
| `refs-info` | Version, geometry, checkpoints and table roots; `--check` walks and verifies all metadata; `--strict` (ReFS 1.1, 1.2, 3.1 to 3.4, 3.7, 3.14) also checks what Windows does not: sizes, link counts, table copies, allocation counts |
| `refs-ls` | Lists directories, with `-l` attributes, link targets and named streams, `-R`, `--json` |
| `refs-cat` | Writes a file, named stream or snapshot to stdout, or its SHA-256 |
| `refs-extract` | Copies files or whole trees out of a volume: data, holes, times, hard links, links, named streams |
| `refs-recover` | Finds deleted files in the old copies of directory pages and copies them out, each with a status (new in 1.5) |
| `refs-log` | Lists what the redo log records after the newest checkpoint: the last changes before a crash or power loss (new in 1.5) |
| `refs-usn` | Lists the change journal (USN journal), where it is on: every change to every file, oldest first (new in 1.5) |
| `fsck.refs` | Checks a volume and repairs damage that has one right answer, with an undo file (new in 2.0.0-beta8, experimental) |

```
refs-info disk.vhd
refs-ls -l disk.vhd /Users
refs-cat disk.vhd /Users/report.txt > report.txt
refs-extract disk.vhd / ./restore
```

## Mounting with refs-fuse

```
mkdir ~/refs
refs-fuse -o driveletter=D vm-disk.vhd ~/refs
ls -la ~/refs
fusermount3 -u ~/refs
```

The volume mounts read-only as a normal user (libfuse 3.10 or later; built
only where `pkg-config fuse3` finds it). `ls`, `cp`, `rsync`, `tar` and
`find` work on it: names as stored with Windows' case rules, sizes, times
(the creation time as the birth time with libfuse 3.18+), hard links as
one inode, symlinks and junctions as symlinks (absolute targets on the
`driveletter=` drive point into the mount), sparse files with their holes.
Owner and modes come from `uid=`, `gid=`, `umask=`, `fmask=`, `dmask=`;
`partition=` and `offset=` choose the volume as in the tools. Named
streams and Windows attributes: see "Streams and Windows attributes"
below. A file that cannot be
read correctly fails with `EIO` or `EOPNOTSUPP` for that file only; every
change fails with `EROFS`. `mount -t fuse.refs-fuse` and fstab entries
work too (see `man refs-fuse`), but they write unless `ro` is given (see
"fstab, systemd and mount(2) callers" below). A file with the Windows
read-only attribute is shown without write bits (2.1).

### Writing with refs-fuse (beta)

**Beta:** write only to images whose contents you can afford to lose;
keep a copy.

```
refs-fuse -o rw image.raw ~/refs
cp -a ~/project ~/refs/
fusermount3 -u ~/refs           # commits and marks the volume clean
```

`-o rw` asks for writing; without it the mount is read-only and nothing
is written. `experimental_write`, the opt-in of 2.0.0-beta1 and beta2,
is an alias of `rw` (`rw,experimental_write` and `experimental_write`
alone write as `rw` does; with `ro` it is ignored) and prints one notice
that it is no longer needed; it stays accepted for the whole 2.x line.
`rw` and `ro` together are refused as conflicting. refs-fuse has no
remount: a session started read-only stays read-only (`mount -o
remount,rw` changes nothing, every change still fails with `EROFS`);
unmount and start it again with `-o rw`.

Writing works on raw images, partitions of raw disk images (`partition=`,
`offset=`) and block devices of ReFS 3.4, 3.7 and 3.14, and of ReFS 3.1,
3.2 and 3.3 made by Windows Server 2016, Windows 10 1703 and 1709 (from
2.0.0-beta4), that were shut down cleanly; the image is opened
exclusively. ReFS 1.1 and 1.2 are written from 2.0.0-beta7, with rules
and limits of their own: see [Writing to ReFS 1.1 and
1.2](#writing-to-refs-11-and-12-200-beta7). On ReFS 3.1 and 3.2 (beta; Windows accepted the first two
rounds of written volumes, the third is being checked) the operations
the format facts do not cover yet fail with "Operation not supported",
logged with the open question: a file with so many named streams that
its record would need a fourth level of pages (tens of thousands); a
volume with a change journal whose stream Server 2016 or Windows 10 1703
left unwritten in more than one run is not written at all. On ReFS 3.1,
3.2 and 3.3 metadata stays in the first container Windows' format made
for it, until it is full: further changes fail with `ENOSPC`
("metadata outside the format-time container (Server 2016 fails, cause
open, RE 2026-12-16)"), at 4 KiB and 64 KiB clusters alike: Windows
Server 2016 fails on a volume whose metadata another writer put
elsewhere, even with the container's checksum slots written right. On 3.1
at 4 KiB the writer keeps the slots of a Windows-made run-time container
up to date when a commit frees or rewrites clusters in it. On 3.4, 3.7
and 3.14 pages go into Windows' run-time metadata container as Windows
does (Server 2019, 2022 and 2025 accept it), also when its container
table row holds checksum slots (+0x50). ReFS 3.4 volumes that
Windows Server 2022 upgraded to 3.7 or Windows Server 2025 upgraded to
3.14, and 3.7 volumes Windows Server 2025 (or `refs-upgrade`) upgraded to
3.14, are writable too: a record still in the older form is converted
when a change reaches it, as Windows converts it when it opens it (on
4 KiB and 64 KiB clusters on 512- and 4096-byte sectors; a change of
such a record that the conversion does not cover, such as one with a
reparse point, fails with "Operation not supported"); the writer never changes a volume's version.
Refused at start (exit status 2, the image unchanged), with "refs-fuse:
IMAGE: read-write refused: not supported yet: ITEM; use -o ro to read":
qcow2, VHD and VHDX images ("rw on ... images"), `nocsum`,
`force_version`, `checkpoint=older`, volumes not shut down cleanly whose
log replay is refused ("volume not shut down cleanly; log replay
refused: REASON"; a replay that runs is written first, as Windows writes
it, and the mount goes on), other ReFS versions ("writing ReFS 3.N"), other upgrade paths (a 3.1 or
3.2 volume upgraded to a later 3.x, a Windows 11 upgrade to 3.14; the
message names the path), a 3.4 volume upgraded to 3.7 and then to 3.14
that holds records Server 2022 converted ("upgraded volume"),
a 3.14 checkpoint layout the format facts do not describe ("a 3.14
checkpoint layout the facts do not describe (self offset 0x..)"), and
every volume feature the writer does not know (the message names it).
A 3.14 volume Windows 11 24H2 mounted read-write last is written in
Windows 11's own checkpoint layout (from 2.0.0-beta4; Windows 11 writes it
at every read-write mount): every commit and the unmount keep the layout
they find and the log stays as Windows 11 left it (the writer writes no
log entries), so the volume is shut down cleanly. 2.0.0-beta3 wrote such
volumes but could not mark them clean at the unmount. Server 2025 and
Windows 11 accept the result; Server 2025 logs event 138 once at its next
read-write mount when it replaces Windows 11's log (it does the same on
volumes only Windows 11 wrote) and then writes its own layout. A read-only mount of the same image still works.

Changes are collected and committed every `commit=` seconds (1 to 60,
default 5), when a batch grows large, at `fsync` and at the unmount; the
unmount then marks the volume clean. `sync` does not reach a FUSE file
system: `fsync` a file (or the mount's root directory) to commit at once. A crash or `kill -9` keeps the last
commit: the volume reads as not shut down cleanly, Windows mounts it as it
is, and refs-fuse refuses `rw` on it until Windows has mounted it once (ReFS
1.1 and 1.2 can be written on, see [Volumes that were not shut down
cleanly](#volumes-that-were-not-shut-down-cleanly)). A
write error stops writing for the mount (later changes fail with `EIO`,
reading goes on, the changes since the last commit are lost).

What works: creating, writing, truncating and extending files, `mkdir`,
`rmdir`, `unlink` (a file still open keeps its data until the last close;
its name is gone at once), `rename` within a folder and moves where the
version allows them, hard links (3.7, 3.14), times (`touch`), `chmod u-w`
and `a-w` (sets the read-only attribute) and `chmod u+w` (clears it),
named streams as `user.*` xattrs up to 64 KiB and as files in
`.refs-streams` (each change rewrites the whole stream; a file's folder
there appears with its first stream), and the attribute xattrs. New in
2.4, as the kernel driver (3.4, 3.7 and 3.14): `ln -s` writes a Windows
symbolic link for a relative target that fits Windows' name rules and a
WSL symlink for every other target; `mkfifo` and sockets; device nodes
(3.14 only, with the caller's owner and group, the mode and the numbers
in WSL's EAs; `EOPNOTSUPP` on 3.4 and 3.7; the mount stays `nodev`).
Refused: other mode changes and owner changes (`EPERM`; owner and modes come from the
mount options), `RENAME_EXCHANGE`, names Windows cannot open (a trailing
dot or space, `CON`, `NUL`, `COM1`, ..., `\ : * ? " < > |`: `EINVAL`),
renames and folders inside `.refs-streams`, some holes (below), and changes the writer does not support yet on that entry
(`EOPNOTSUPP`, logged once with the operation): files that are
EFS-encrypted or have a reparse point stay read-only (unlink and rename
of junctions work); files with extended attributes are written like
others on ReFS 3.14 (2.4); a file with extended attributes cannot get
its first hard link or move to another folder yet (Windows writes a
value of unknown meaning into the new name's entry), while a file that
already has several names gets more names and moves. On a volume with
block-cloned clusters a shared cluster is copied on write and its count
lowered as Windows does, and a truncate or delete lowers the count
instead of freeing it; clusters deduplication touched are never written
or freed ("deduplicated clusters"), and volumes Windows deduplicated
stay read-only.

**Names and folders.**

- Names of files and folders: up to 255 characters on every version. Up to
  2.0.0-beta6 `mkdir` and the `rename` of a folder failed with `E2BIG` for
  longer names: on 3.3 and 3.4 from about 52 characters on, on 3.7 from 97
  (on a 3.7 volume that was 3.4 before, from about 55).
- A folder cannot move to another folder and get a new name in one step on
  ReFS 3.x: `mv a/dir b/other` fails with `EOPNOTSUPP`. Do it in two steps:
  `mv a/dir b/dir`, then `mv b/dir b/other`. Files can, and on ReFS 1.1 and
  1.2 folders can too.
- Upper and lower case: as in Windows, a name is found in any case, and a
  folder never gets a second name that differs only in case (`EEXIST`),
  unless Windows marked the folder as case-sensitive. A
  rename over an existing file (on ReFS 1.1 and 1.2 also over an empty
  folder) works only when the target is given as it is stored: with `to.txt` in the folder, `mv from.txt To.txt` fails with
  `EOPNOTSUPP` and `mv from.txt to.txt` replaces it. From 2.0.0-beta7 both
  drivers answer the same here, whatever was looked up before.
- On a read-write mount refs-fuse asks for a name again at each use (from
  2.0.0-beta7), so that a deleted or renamed file is gone under every
  spelling of its name. That makes many small lookups slower: 10,000 `stat`
  calls three folders deep took 0.6 to 0.8 s instead of 0.03 s. Read-only
  mounts and the kernel driver are not affected.

**Punching holes and zeroing a range (2.4).** `fallocate --punch-hole` and
`fallocate --zero-range` make a range of a file read as zeros, as Windows'
`FSCTL_SET_ZERO_DATA` does, in both drivers. In a sparse file the whole
clusters of the range are freed. In a file that is not sparse they stay
allocated, so no space is gained (ReFS 1.1 and 1.2 are different: the file
becomes sparse and the clusters are freed). The bytes of a cluster the range
covers only in part are written as zeros. The size stays, except that
`--zero-range` without `--keep-size` past the end of the file makes it larger.
Files with integrity streams can be zeroed too on ReFS 3.x. Refused with
`EOPNOTSUPP`: small files whose data are kept in the file record; compressed
files that are sparse, and compressed clusters the range covers only in part
in a file without integrity streams; on ReFS 1.1 and 1.2 files with integrity
streams. The other modes of `fallocate` (collapse, insert, unshare) are
`EOPNOTSUPP`.

**Files with stream snapshots (new in 2.0.0-beta5, ReFS 3.7 and 3.14).**
They are written like other files: writes, appends, `truncate`, renames,
links, times, attributes, named streams and deletes. Every change goes
into the live file the way Windows does it; every snapshot keeps its
data, and no snapshot is ever made, changed or deleted (a named stream
with a snapshot's name is `EEXIST`). `fallocate --punch-hole` works on a
sparse file with snapshots when the hole lies inside data one snapshot
holds, as Windows' own zeroing does; other holes are `EOPNOTSUPP`.
Clusters the volume's block reference count table counts as shared
follow the rule above (Windows leaves such counts when a range of a file
is zeroed after a snapshot). Still `EOPNOTSUPP`: a write into a range
Windows extended without data on 3.14 (a 0x60 row), on 3.7 a truncate
of an integrity file with snapshots, and a file with snapshots that has
compressed data.

**Compressed volumes (new in 2.0.0-beta5, ReFS 3.14).** A volume Windows
compressed (`Enable-ReFSDedup -Type Compress` and the like) is writable;
the compressed data stays where it is and nothing new is ever
compressed: new files, appends and changed data are written
uncompressed elsewhere. Writes, truncates and deletes of compressed
files work as on Windows: written clusters move out of the compressed
data into new plain clusters, and the compressed clusters a change gives
up are taken out of the container's bitmap and counters. Still
`EOPNOTSUPP`: compressed files with integrity streams, compressed
clusters that other files share, and Windows 11 volumes (their
checkpoint form is not known well enough). A file with
the Windows read-only attribute cannot be changed, deleted or replaced
(`EPERM`) until `chmod u+w`; rename and move are allowed. When the volume
has a change journal on, every change adds the records Windows would. A
full volume answers `ENOSPC` and keeps room for deletes and renames.
Inode numbers come from the file ID: one number per file for the whole
mount (a file moved on 3.4 keeps it for that mount only).

## Mounting with the kernel driver

```
modprobe refs                  # as root, once the module is installed
mount -t refs -o ro,driveletter=D /dev/sdb2 /mnt/refs
ls -la /mnt/refs
umount /mnt/refs
```

Kernels 6.18 and later (tested: the whole lab on 6.18.64, 7.0.14 and 7.3.5
in 4-CPU test VMs, built in and as a module, and under KASAN and UBSAN; a
build check and part of the lab on 6.18.0; the KUnit suites on a 6.18.63
host; see [TESTING.md](TESTING.md)), as a module or built in (`scripts/kernel-integrate.sh
TREE` adds `fs/refs` to a kernel tree; `CONFIG_REFS_FS`). A mount is
read-only unless it asks for writing with an explicit `rw` (below): a
mount with no option, with `defaults` or with `ro` is read-only, and
nothing is ever written to the device then. Options: `uid=`, `gid=`, `umask=`, `fmask=`,
`dmask=` (owner and modes), `driveletter=X` (absolute link targets on that
drive point into the mount), `force_version` (try a 3.x version outside 3.1
to 3.14; logged), `streams=`, `streamdir=` and `nocsum` (below),
`cache_mb=N` (the cache of verified metadata pages, 64 MiB by default, 0
for none) and `checkpoint=older` (new in 2.0.0-beta3, from 1.6; read-only
mounts only, below). What `ls`, `cp`, `rsync`, `tar` and `find` see is the
same as through `refs-fuse`: names with Windows' case rules, sizes, times
with the creation time as the birth time (`statx`), hard links as one
inode, symlinks and junctions, sparse files with `SEEK_DATA`/`SEEK_HOLE`.
A file that cannot be read correctly fails with `EIO` or `EOPNOTSUPP` for
that file only, with a rate-limited kernel log line naming it. For an
image file, use a loop device (`losetup -rP`) or, for VHDX, VHD and qcow2,
`qemu-nbd --read-only` (the tools and `refs-fuse` read those directly).

New in 2.0.0-beta3 (from 1.6), for the kernel driver:
- **Idmapped mounts:** a bind mount with mapped owners works, for
  containers (`mount --bind -o X-mount.idmap=... /mnt/refs /srv/ct`,
  util-linux 2.39 or later), read-only and read-write.
- **Errors to fanotify:** damaged metadata (`EUCLEAN`) and read errors,
  data checksum mismatches included (`EIO`), are also reported as
  `FAN_FS_ERROR` events, as ext4 and XFS do, for monitoring tools that
  watch the mount (`fanotify_mark(FAN_MARK_FILESYSTEM, FAN_FS_ERROR)`).
  On a read-write mount the writer's failures are reported too (below).
- **NFS export (read-only mounts):** a read-only kernel mount can be
  exported, for example `/mnt/refs *(ro,no_subtree_check,fsid=...)` in
  `/etc/exports`. File handles hold the volume's own IDs and the
  creation time, so they stay valid across a remount of an unchanged
  volume, and a file or folder that was deleted never answers an old
  handle (`ESTALE`). Entries of the `.refs-streams` folder have handles
  only while they are cached on the server; on ReFS versions other than
  3.4, 3.7 and 3.14 a directory that left the server's cache can give
  `ESTALE`. A read-write mount cannot be exported (below).

### Writing with the kernel driver (beta)

**Beta:** write only to volumes whose contents you can afford to lose;
keep a copy.

```
mount -t refs -o rw,commit=5 /dev/sdb2 /mnt/refs
cp -a ~/project /mnt/refs/
umount /mnt/refs                # commits and marks the volume clean
```

A mount writes when it asks for writing: `-o rw` (or `-w`, or `rw` in
fstab) with util-linux 2.39 or later, which passes it to the kernel
through the new mount API; `rw` in the data of a `mount(2)` call; or
`experimental_write`, the opt-in of 2.0.0-beta1 and beta2, now an alias
of `rw` (one notice in the kernel log: "experimental_write is no longer
needed: it is an alias of rw since 2.2"; it stays accepted for the whole
2.x line). `ro` in any form wins. A plain mount (no option, `defaults`)
stays read-only, as in 1.x. Note for 2.0.0-beta1 and beta2 users: an
explicit `-o rw` without the opt-in used to mount read-only without a
word; it now writes, or fails when the writer refuses the volume.

The module must be built with `CONFIG_REFS_FS_WRITE` (the default); a
module built without it refuses every request for writing with "refs:
DEV: read-write: built without write support (CONFIG_REFS_FS_WRITE)",
and its plain mounts are read-only. Writing covers the same volumes,
operations and refusals as refs-fuse (above): ReFS 1.1 and 1.2 (from
2.0.0-beta7), 3.1 to 3.4, 3.7 and 3.14 that were shut down cleanly (for others
see [Volumes that were not shut down
cleanly](#volumes-that-were-not-shut-down-cleanly)); everything the writer does not support fails the
mount with `EROFS` and one kernel log line, "refs: DEV: read-write
refused: not supported yet: ITEM; mount with -o ro to read" (`nocsum`,
`force_version` and `checkpoint=older` with writing among them). A
request for writing never turns into a read-only mount silently; mount(8)
does not retry read-only after an explicit `rw`. The device stays as it
was, and a read-only mount still works. A read-write mount logs "refs:
DEV: mounted read-write (ReFS N.N, commit=N s)", and `/proc/mounts`
shows `rw` and `commit=N` for it (never the alias): those options can be
given to a remount unchanged.

- `commit=N` (1 to 60 seconds, default 5): changes are committed N seconds
  after the first one, at once when a batch grows large, and at `fsync`,
  `fdatasync`, `sync`, `syncfs` and the unmount (which then marks the
  volume clean). File data reaches the volume at the kernel's writeback
  and is made durable by the next commit.
- Remount: `ro` to `rw` when the remount asks for writing (`mount -o
  remount,rw`; a `mount(2)` remount without `MS_RDONLY` asks by
  definition; or the alias), with the same checks as a mount; a ReFS 3.x
  volume that was not shut down cleanly is refused ("the volume needs its
  redo log replayed: unmount it and mount it with -o rw"). A remount that
  changes other options only (`commit=`, `cache_mb=`) keeps `ro` or
  `rw`. `rw` to `ro` writes everything back, commits and marks the volume
  clean (refused while a file unlinked while open is still open); `rw` to
  `rw` may change `commit=`.
- `fsfreeze -f` commits and marks the volume clean (a copy taken while
  frozen is a clean volume); `fsfreeze -u` goes on writing. Refused
  (`EBUSY`) while a file unlinked while open is still open.
- Files: buffered writes, shared writable `mmap`, `truncate`,
  `fallocate` mode 0 past the end, punch hole and zero range (2.4, above;
  other modes `EOPNOTSUPP`); `O_DIRECT`
  writes `EINVAL` (reads work). A write into an integrity-stream file
  whose units around the written range do not match their digests fails
  with `EIO` at the call.
- Space: a write is accepted only when the free space covers it, the
  dirty data not yet written back and the writer's margin; otherwise
  `ENOSPC` at the call (never a lost write at writeback). `df` shows
  what may still be written: the free space less what Windows holds back
  ("Total Reserved" of `fsutil`; about 390 to 590 MiB on a small volume), the
  margin and the dirty data. Where a write is refused it shows 0.
- A file that is deleted while a program holds it only by an `O_PATH`
  descriptor is gone at once, with data not yet written; opening it again
  through `/proc/self/fd` fails with `ENOENT` (from 2.0.0-beta7).
- An unlinked file that is still open keeps its data until the last
  close; its name is hidden at once and refused to new files (`EBUSY`),
  and a rename over it is `EBUSY`. A crash before the last close brings
  the file back.
- A write error stops writing for the mount: it turns read-only (logged),
  later changes fail, reading goes on from the last commit.
- The features of 2.0.0-beta3 (from 1.6) on a read-write mount:
  `checkpoint=older` is a read-only view: with `rw`, or in a remount to
  `rw`, it is refused (`EROFS`, "read-write refused: not supported yet:
  checkpoint=older"). An idmapped bind mount of a read-write mount works:
  owners show mapped and `chown` to the owner as shown is accepted (the
  writer stores no owners; new files get `uid=`/`gid=`, shown mapped).
  A read-write mount cannot be exported over NFS: while it is writable
  no file handle resolves (`open_by_handle_at` and NFS clients get
  `ESTALE`, the kernel log says why); handles still encode, for
  fanotify. After a remount to `ro` they resolve again. A change that
  fails on damage or a read or write error, and the stop of writing, are
  `FAN_FS_ERROR` events; refusals (`EOPNOTSUPP`, `EPERM`, `ENOSPC`) are
  not. The label cannot be set (`FS_IOC_SETFSLABEL`: `ENOTTY`). A file
  the writer makes shows the security descriptor the writer gave it in
  `system.ntfs_security` (the one Windows would inherit from the
  folder);
  setting or removing that xattr is refused (`EOPNOTSUPP`).
- The `.refs-streams` folder follows the writer: after a commit its
  entries name the files that have those names now, and a stream file
  opened before its file was renamed, moved or linked reads that file's
  stream, or fails with `ENOENT` once the file is gone or moved to
  another folder (then reach it through its new place); it never shows
  another file's stream. The same holds in refs-fuse.

### fstab, systemd and mount(2) callers

The fstab line of a kernel mount that writes must say `rw`; `defaults`
alone is read-only. Use pass number 0 (`fsck.refs` checks nothing at boot) and
`nofail`: a refused read-write mount fails the mount, and without
`nofail` systemd stops the boot in emergency mode.

```
UUID=0123456789ABCDEF  /mnt/refs  refs  rw,nofail,commit=5  0 0
```

For refs-fuse, mount(8) and fstab pass `rw` to every FUSE helper unless
`ro` is written, so such a line writes unless it says `ro` (in 1.x and
2.0.0-beta1 and beta2 the same line failed to start). Write `ro` to stay
read-only:

```
/srv/images/data.raw  /mnt/refs  fuse.refs-fuse  ro,user,noauto  0 0
/srv/images/data.raw  /mnt/refs  fuse.refs-fuse  rw,user,noauto  0 0
```

systemd mount units, `x-systemd.automount` and
`x-systemd.idle-timeout=` go through mount(8), so the same rules hold;
an unmount at the idle timeout or at shutdown is a clean unmount. A unit
killed during the unmount leaves the volume as after a crash (not shut
down cleanly).

Callers of the old `mount(2)` system call cannot pass `rw`: util-linux
before 2.39, mount(8) with `LIBMOUNT_FORCE_MOUNT2=always`, busybox and
programs calling `mount(2)` without `rw` in its data send the same call
for `rw` and for nothing, so their mounts are read-only, with one kernel
log line "mounted read-only; mount(2) cannot pass rw: add -o
experimental_write to write". Give them `experimental_write`:

```
mount -t refs -o experimental_write /dev/sdb2 /mnt/refs
```

Desktop automounts (udisks2) go through libmount too. Whether they ask
for writing for a ReFS disk has not been measured yet; to keep desktop
mounts of ReFS read-only whatever they ask, udisks2 2.9 and later take
per-filesystem defaults from `/etc/udisks2/mount_options.conf`:

```
[defaults]
refs_defaults=ro
```

The kernel driver's mount options are also in `man refs` (section 5,
`man -l man/refs.5` in the source tree).

## Streams and Windows attributes

Both drivers show the same. Every named stream (alternate data
stream) is a read-only file in the hidden folder `.refs-streams` at the
root, which mirrors the directory tree: a file's streams are in
`.refs-streams/<path>/`, a directory's own in `.refs-streams/<path>/:/`
(Windows names never hold a colon), so `cp -a`, `rsync` and `tar` copy them
too. Streams up to 64 KiB are also
xattrs `user.<stream>`. The Windows attributes are `system.dos_attrib`,
`system.ntfs_attrib` and `system.ntfs_attrib_be`, as ntfs3 offers them
(not listed by `listxattr`); a Windows AF_UNIX socket shows as a socket
(new in 1.3; opening it fails with `ENXIO`, as for any socket), and any
other reparse point (a cloud placeholder, a third-party tag) as a plain
file or directory; both keep their raw data in `system.refs_reparse`.
Both drivers always mount with `nodev`. Options:
`streams=folder|xattr|none` (default `folder`: the folder and the xattrs),
`streamdir=NAME` (another folder name; the folder is also hidden when the
volume has a real top-level entry of that name), and `nocsum` (recovery:
data checksums are not verified, damaged units read as stored; metadata
is always checked; logged). `refs-extract --streams` writes the same
layout.

**Compressed and shared data (new in 2.0.0-beta3, from 1.6).** Compressed files (ReFS
compression, LZ4 and ZSTD) and files that share clusters with others
(deduplicated files and block-cloned copies, which look the same on disk)
read like any file. To see which they are:
- `lsattr FILE` shows `c` for a file with data in a compressed container
  (both drivers);
- `filefrag -v FILE` (kernel driver) lists each piece of the data with
  its place on the disk; pieces in a compressed container are `encoded`
  (no plain disk address), pieces whose clusters another file names too
  are `shared`, data kept in the file record is `inline`;
- `getfattr -n system.refs_compressed FILE` and `-n system.refs_shared`
  (both drivers) give how many bytes of the data are compressed or shared,
  in decimal; like the attribute xattrs they are read by name, not listed;
- `refs-ls --json --markers` adds `compressed_bytes` and `shared_bytes`
  per file.

**Integrity streams on or off (new in 2.0.0-beta5; ReFS 3.4, 3.7 and
3.14; both drivers).** `getfattr -n system.refs_integrity FILE` gives `1`
when the file or folder has integrity streams (checksummed data), else
`0`; everyone may read it, by name (not listed). On a read-write mount
root turns them on or off for a regular file with `setfattr -n
system.refs_integrity -v 1 FILE` (or `-v 0`), as Windows'
`Set-FileIntegrity` does: the data stays where it is, its pieces get or
lose their checksums. Refused (`EOPNOTSUPP`), with nothing changed:
folders, sparse, compressed, encrypted and hard-linked files, files with a
reparse point or stream snapshots, files whose integrity is not enforced,
a 3.14 file with data kept in its record (under 2 KiB) and ReFS 1.1, 1.2,
3.1 and 3.2;
other users get `EPERM`. Since 2.0.0-beta6 the file's stream table may
grow into child pages or shrink out of them; one switch writes at most 48
pages of that table, so turning integrity on for more than about 290 MiB
of contiguous data at 4 KiB clusters (about 2.5 GiB at 64 KiB clusters;
less when the file is fragmented) is refused with `EOPNOTSUPP`, nothing
changed. Measured on 3.14 with files written in one piece through
refs-fuse: 291 MiB switches and 303 MiB is refused at 4 KiB; 2,560 MiB
switches and 2,816 MiB is refused at 64 KiB.

**Label, UUID and Windows permissions (new in 2.0.0-beta3, from 1.6;
ReFS 3.4, 3.7 and 3.14).** `refs-info` shows the volume label Windows
gave the volume; on a kernel mount programs get it with
`FS_IOC_GETFSLABEL` (refs-fuse too), and the UUID (`FS_IOC_GETFSUUID`,
the volume serial number). Each file's and folder's Windows security
descriptor, self-relative as Windows stores it, is the xattr
`system.ntfs_security` (both drivers, as ntfs3 names it; read by name,
not listed) and `refs-ls --json --security` prints it as hex. Mapping it
to Linux owners or permissions is not done. Both are read-only, also on
a read-write mount.

Shared bytes are known on ReFS 3.4, 3.7 and 3.14 (`system.refs_shared`
gives `ENODATA` elsewhere, `shared_bytes` is `null`). `statx` reports the
compressed attribute once one of the above has looked at the file (a
plain `stat` reads nothing more). After `lsattr` or `filefrag` on a big
fragmented file, expect a short delay: they walk the file's whole data
map.

A file with stream snapshots (ReFS 3.7 and later; Windows takes them with
FSCTL_STREAMS_SNAPSHOT) has a folder `:snapshots` in its stream folder,
`.refs-streams/<path>/:snapshots/<name>`, with one read-only file per
snapshot: the file's data as it was when the snapshot was taken, with the
file's times. Names are compared exactly (`Snap` and `snap` can be two
snapshots of one file). `refs-extract --snapshots` writes the same layout;
`refs-cat --snapshot NAME` reads one snapshot. With `streams=xattr` or
`streams=none` there is no stream folder, so no snapshots either.

## Extended attributes

Extended attributes (EAs, on ReFS 3.8 and later: Windows Server 2025,
Windows 11, volumes upgraded from older versions) show in both drivers as
read-only xattrs `system.refs_ea.<NAME>`, with the name as Windows stores
it (upper case; looking one up ignores case), for files and directories:

```
$ getfattr -d -m - /mnt/refs/notes.txt
system.refs_ea.USER.TAG=0x...
```

Being `system.*` xattrs, `cp -a`, `rsync -X` and `tar --xattrs` do not copy
them. `refs-extract --xattrs` writes them as `user.refs_ea.<NAME>` (a
normal user can write `user.*` xattrs on the target; values above about
4 KB need a target file system that takes them, such as XFS, btrfs up to
about 16 KB, or tmpfs: ext4 and f2fs refuse them, and refs-extract
reports each one it could not write), and `refs-ls -l`
marks entries with EAs (`eas=N`; `--json` lists them, values in base64).

Writing (2.4, ReFS 3.14 only; 3.4 and 3.7 answer `EOPNOTSUPP` as
Windows refuses EAs there): on a read-write mount the file's owner (or
root) sets, changes and removes EAs with `setfattr -n system.refs_ea.NAME
-v VALUE` and `setfattr -x`; an empty value removes the EA too. Names are
stored upper case (ASCII letters), 1 to 240 bytes of printable ASCII
(`EINVAL` otherwise); a changed EA moves to the end of the list as on
Windows; `XATTR_CREATE` on an existing name is `EEXIST`, `XATTR_REPLACE`
or a remove of a missing name `ENODATA`; a list whose packed size would
pass 65,531 bytes is `E2BIG`, one the file's record cannot hold `ENOSPC`.
With `-o wsl`, `chmod` and `chown` write WSL's `$LXMOD`, `$LXUID` and
`$LXGID`. Lists are stored in Windows' own form. A file with hard links
takes EA changes only when it has EAs already and keeps some: its first
EA and the removal of its last one are `EOPNOTSUPP` (Windows writes a
value of unknown meaning into each name's entry then), and so are the
first hard link and a move to another folder of a file with EAs.

WSL keeps the Linux owner, group and mode of files in EAs (`$LXUID`,
`$LXGID`, `$LXMOD`). With the mount option `wsl` (both drivers) those
take the place of `uid=`, `gid=` and the masks for the entries that have
them; set-ID and sticky bits are not taken over, and the file type stays
what ReFS stores. `refs-extract --wsl` does the same for the extracted
copy (setting another owner needs root). Without `wsl` the EAs are only
shown, never applied.

A damaged set of EAs is refused for that entry's EAs only (logged); its
data and the rest of the volume read as before.

## ReFS 1.x volumes (Windows Server 2012 and 2012 R2)

ReFS 1.1 and 1.2 volumes open, mount and copy like the others; nothing
needs to be set. Windows only formats them with 64 KiB clusters. Server
2016 and later keep a 1.2 volume at 1.2; a 1.1 volume they write to keeps
version 1.1 and can then hold named streams. `refs-info` shows 16 KiB
metadata blocks instead of containers. A 1.x volume that was not shut
down cleanly (the machine lost power or the disk was pulled) is read as
of its newest checkpoint with a warning: data that was flushed is there,
but renames of its last few seconds can be missing.

### Writing to ReFS 1.1 and 1.2 (2.0.0-beta7)

**Beta:** write only to volumes whose contents you can afford to lose;
keep a copy.

Both drivers write ReFS 1.1 (Windows Server 2012) and 1.2 (Windows Server
2012 R2) with `-o rw`, as they write 3.x. The volume keeps its version.

**Check the volume first.** Before the first writable mount, run

```
refs-info --check --strict volume.img
```

on the unmounted volume and mount it read-write only when it reports no
errors. The writer checks everything it opens itself, but the mount of a
cleanly shut down volume does not read all of it: clusters that are in use and
yet marked free, in a folder or file the writer never opens, are not noticed,
and new data could overwrite them. Only this check finds those.

What works: creating, writing, extending, truncating and deleting files,
`mkdir` and `rmdir`, renames and moves of files and folders (also a folder
over an empty one, and a folder to another folder under a new name), times,
the Windows attributes, sparse files and holes, files with integrity streams
(checksums), named streams on 1.2, and renaming, moving and deleting existing
symbolic links and junctions. `fallocate --punch-hole` also works on a file
that is not sparse yet: it becomes sparse, as in Windows. New files and
folders in a folder with integrity streams get them too. An active change
journal gets the records Windows would write.

**Volumes that are not written.** The read-write mount is refused (`EROFS`
from the kernel driver, exit status 2 from refs-fuse), nothing is changed, and
a read-only mount still works:

- a volume that was not shut down cleanly, when it has an active change
  journal ("writing a ReFS 1.x volume not shut down cleanly with an active
  change journal") or when its last checkpoint is damaged ("... whose last
  checkpoint is not whole"). Any other such volume is written; what to do with
  these two is under [Volumes that were not shut down
  cleanly](#volumes-that-were-not-shut-down-cleanly);
- a 1.1 volume that a newer Windows has written to ("a mixed ReFS 1.1/1.2
  volume (written by a newer Windows); writing is not supported");
- a volume with a cluster size other than 64 KiB, or with anything on it the
  writer does not know (the message names it).

A volume whose change journal is not in the form Windows makes (32 MiB,
written over its whole length) is not mounted read-write either.

**What is refused.** Each of these fails with the error below before anything
is changed, and the mount goes on writing:

| Operation | 1.1 | 1.2 | Error |
|---|---|---|---|
| Hard links (`ln`) | refused | refused | `EPERM` |
| Symbolic links, FIFOs, sockets, device nodes | refused | refused | `EOPNOTSUPP` |
| Setting or removing a reparse point or an extended attribute of Windows | refused | refused | `EOPNOTSUPP` |
| Making or changing a named stream | refused | up to 128 KiB (131,072 bytes) | `EOPNOTSUPP` on 1.1, `EFBIG` above the limit on 1.2 |
| A named stream on a folder or on a file with integrity streams | refused | refused | `EOPNOTSUPP` |
| Growing a file with integrity streams past about 12 MiB, or changing the data of one that is larger | refused | refused | `EFBIG` |
| Turning integrity streams on or off for an existing file | refused | refused | `EOPNOTSUPP` |
| Holes and zeroed ranges in a file with integrity streams | refused | refused | `EOPNOTSUPP` |
| A change that would leave a file in too many pieces (more than about 300) | refused | refused | `EFBIG` |
| A new name Windows cannot open (as on 3.x) | refused | refused | `EINVAL` |
| A new file or folder name with one of 113 lower-case letters that Server 2012 R2 may not find (below) | works | refused | `EINVAL` |
| Making a file or folder whose name exists in another case | refused | refused | `EEXIST` |
| Renaming over an existing file or an empty folder whose name is given in another case | refused | refused | `EOPNOTSUPP` |
| Changing, deleting or replacing a file with the Windows read-only attribute | refused | refused | `EPERM` |
| The attribute bits 0x80000 and 0x100000 | refused | refused | `EINVAL` |

The 12 MiB of files with integrity streams come from their list of pieces:
one entry per 64 KiB, and the writer handles one page of them (somewhat over
190). Larger files are read as before. The same kind of limit exists for
folders, far away: by calculation more than 100,000 names in one folder
(`EFBIG`).

**Names on 1.2.** Windows Server 2012 R2 shows some names in a folder that
it then cannot open. They hold the lower-case letter of one of 113 pairs of
upper and lower case. Nearly all of these letters are rare: most are ancient
Greek letters with accents or breathing marks (such as U+1F00), and the one
most likely to turn up is the y with two dots (U+00FF). On 1.2 the writer
gives no file or folder a new name with such a letter. Names that exist can be
read, changed, deleted and renamed to another name, and a name with only the
upper-case letters of these pairs is an ordinary one. Windows Server 2012 has
no such fault, so on 1.1 all these names are allowed.

**With an active change journal** every change gets its records. A named
stream is always written as a whole, so changing a part of one through the
stream folder is recorded as replacing it (named data truncation, then named
data extend), as when a Windows program writes the file anew.

**Free space.** Windows keeps a part of a 1.x volume free, and so does the
writer: about 134 MiB on 1.1 and on 1.2 volumes up to 704 MiB, about 415 MiB
on larger 1.2 volumes. `df` does not count it as free, and a write that
needs it fails with `ENOSPC`. Deleting, truncating and other changes without
new data still work on a full volume.

`mkfs.refs -V 1.1` and `-V 1.2` make new volumes (see below), and `fsck.refs`
checks and repairs them. `refs-upgrade` does not upgrade them; Windows does not
either.

## EFS-encrypted files

Windows Server 2025 (ReFS 3.11 and later) can hold EFS-encrypted files.
Without a key they are refused per file, as before (the message says the
file "uses a form this reader does not support"), and their names, sizes,
times and attributes are still listed. With your own key, exported from
Windows as a PKCS#12 (`.pfx`) file, `refs-cat`, `refs-extract` and
`refs-fuse` decrypt them (new in 1.3). They only decrypt, never encrypt.
The kernel driver never decrypts and keeps refusing these files.

Export the key on Windows in one of two ways:

- `certmgr.msc`, then Personal > Certificates, select the EFS certificate,
  All Tasks > Export, choose "Yes, export the private key" and the PFX
  format, and set a password;
- or run `cipher /x` in a command prompt: it exports the current EFS
  certificate and key to a `.pfx` file.

Then:

```
refs-cat --pfx ~/efs-key.pfx disk.img /Users/data/report.txt > report.txt
refs-extract --pfx key.pfx --pfx-pass-file pass.txt disk.img / /mnt/restore
refs-fuse -o pfx=key.pfx disk.img /mnt/refs
```

Options of `refs-cat` and `refs-extract`:

- `--pfx FILE`: the PFX file with your key.
- `--pfx-pass-file FILE`: read the password from the first line of FILE.
- `--pfx-pass-fd N`: read the password from file descriptor N.

Without the two password options the password is asked on the terminal,
without echo. It is never taken from a command-line argument or an
environment variable. Options of `refs-fuse`: `-o pfx=FILE` and
`-o pfx_pass_file=FILE`. With `pfx=`, the options `allow_other` and
`allow_root` are refused, so the decrypted files stay private to the user
who mounted. The key is loaded once at mount and wiped at unmount.

A wrong password stops the tool at the start with "wrong password, or a
PFX this build cannot read". A key that does not match a file gives
"permission denied" for that file (the log line says "the key does not
match"). A file in a form that is not supported (see
[SUPPORT.md](SUPPORT.md)) stays refused; the rest of the volume stays
readable.

This needs OpenSSL 3 at build time (see [INSTALL.md](../INSTALL.md));
without it the tools and `refs-fuse` have no `--pfx` options.

`refs-efs backup` and `refs-efs restore` (ReFS 3.14, no key needed) move
an encrypted file as the raw stream of Windows' ReadEncryptedFileRaw and
WriteEncryptedFileRaw. Since 2.0.0-beta6 a restore whose rows need more
than one stream table level (a sparse file at 4 KiB clusters: one row per
cluster without data) builds the table with child pages, as Windows does
for a file born encrypted (Windows' own restores lay their leaves out
slightly differently; that Windows accepts the born-encrypted layout on a
restored file is likely but not verified, F-FEAT-076). `refs-efs backup`
refuses a file of 2^32 bytes or more: Windows makes no usable raw stream
of one (F-FEAT-078). Refused by the restore, with the image unchanged: a
restore at 64 KiB clusters with 139 to 577 rows (Windows keeps those in
the table's root, which this writer cannot yet; F-FEAT-077), a restore
that would write more than 48 pages of that table (about 11,800 rows: at
4 KiB a sparse file of about 46 MiB; measured 11,840 clusters restore,
12,000 are refused; at 64 KiB clusters thousands of rows fit, one row per
64 KiB chunk), a file of 2^32 bytes or more (Windows can neither export
nor restore one), a stream whose chunk offsets go back, a named stream
next to a data table with child pages, and a named stream whose own table
needs more than one level.

## Images and partitions

All tools take the same `IMAGE`: a partition (block device or image), a whole
disk, or a disk image, with a GPT or MBR partition table and 512- or
4096-byte sectors. The ReFS partition is found by itself (by its boot
record, never by the partition type); with none or several the tool stops
and lists them. `--partitions` lists the partitions, `--partition N` picks
one, `--offset BYTES` gives the start by hand. `--cache-mb N` (and `-o
cache_mb=N` for `refs-fuse`) sets the cache of verified metadata pages, 64
MiB by default, 0 for none; a page is reused only for the same location and
the same expected checksum.

Disk images are read directly by the tools and `refs-fuse`, as a normal
user (new in 1.5), recognised by their contents:

| Container | What is read |
|---|---|
| Raw | the file as it is |
| VHD | fixed, dynamic and differencing (Virtual PC, Hyper-V, Azure) |
| VHDX | fixed, dynamic and differencing (Hyper-V checkpoints, `.avhdx`); a log left by a VM that was not shut down cleanly is applied in memory |
| qcow2 | versions 2 and 3 (QEMU/KVM, Proxmox): zero clusters, compressed clusters (deflate, zstd), subclusters, backing files |

A differencing image is read with its parents: each is looked for where the
image says (relative to the image's folder), then by its file name next to
the image, and its identity is checked (VHDX, VHD). A stored parent or
backing path is followed only into the image's own folder or below (a
parent elsewhere, also through a symbolic link, is not opened), and a qcow2
backing file the image stores as raw is never read from its stored name:
such a parent is given with `--parent`, which also keeps an image from
naming other files on the host.
`--parent FILE` names
it by hand (repeat it for further levels; `-o parent=FILE` for
`refs-fuse`). `--raw` reads a file as it is (`-o raw`). Images, parents
and backing files are only ever opened read-only. Refused, with a message:
encrypted qcow2 images, qcow2 images with an external data file, and
anything outside the formats' documents. `refs-info --partitions` shows the
container first:

```
$ refs-info --partitions server.qcow2
server.qcow2: qcow2 image, virtual disk 2147483648 bytes, clusters 65536 bytes
server.qcow2: GPT, 512-byte sectors
  NR           START           SIZE  TYPE                                  CONTENT
  1            17408       16759808  E3C9E316-0B5C-4DB8-817D-F92DF00215AE  not ReFS  Microsoft reserved partition
  2         16777216     2130640896  EBD0A0A2-B9E5-4433-87C0-68B6B72699C7  ReFS 3.4  Basic data partition
```

Other formats (VMDK, VDI), and any image for the kernel driver, are exposed
as a block device first, read-only:

```
modprobe nbd
qemu-nbd --read-only --connect=/dev/nbd0 disk.vmdk
refs-ls -l /dev/nbd0
qemu-nbd --disconnect /dev/nbd0
```

All tools take `--help` and `--version` and exit with 0 (done), 1 (something
was not found, read or copied; reported on stderr) or 2 (cannot start).
Nothing is ever written to `IMAGE`.

## Volumes that were not shut down cleanly

A volume that was in use when its machine lost power, crashed or was
copied while mounted is read as of its newest checkpoint: the changes of
about the last 30 seconds are not visible. A read-only mount never
changes that (it replays nothing). A read-write mount (both drivers) of
such a volume first tries the log replay below; in this build the replay
refuses, and so does the mount, with "read-write refused: volume not shut
down cleanly; log replay refused: REASON"; mount it in Windows once, or
read it with `-o ro`. A remount of a read-only kernel mount to `rw` is
refused for such a volume ("the volume needs its redo log replayed:
unmount it and mount it with -o rw (log replay needs a fresh read-write
mount)").

**A volume marked as shut down cleanly can still have changes in its redo
log.** Windows leaves this behind when it could not save its last changes. From
2.0.0-beta8 such a volume counts as not shut down cleanly, as in Windows: a mount
warns about it, and a read-write mount or `fsck.refs --repair` replays the log
first. This also works for a volume Windows itself refuses to mount.

**ReFS 1.1 and 1.2** have no redo log: the newest checkpoint is all there is,
for Windows too, and renames of the last few seconds before the crash can be
missing. From 2.0.0-beta7 a read-write mount, or a remount to `rw`, goes on
from that checkpoint when two things hold:

- **No change journal is active.** Otherwise the mount is refused: mount the
  volume once in Windows and shut it down there, or read it with `-o ro`.
- **The checkpoint is intact.** To prove that, the mount first reads all file
  system structures of the volume, not the contents of files; on a large
  volume that takes time. If a page is damaged, or in use and yet marked free,
  the mount is refused with the reason. Read such a volume with `-o ro` and
  copy off what you need. Windows does not repair this damage: when Windows
  has mounted the volume, run `refs-info --check --strict` before you write to
  it from Linux.

The mount itself changes nothing, and the unmount leaves the volume shut down
cleanly, also when nothing was written.

`refs-info` says which it is
(`Shut down cleanly: no`, and `clean_shutdown` in `--json`; from 1.5 for
ReFS 3.x too). Two ways to look further: the older checkpoint (below) and,
for deleted files, `refs-recover`. `refs-log` (new in 1.5, ReFS 3.4, 3.7
and 3.14) lists what the volume's redo log recorded after the newest
checkpoint, oldest first: files and folders created, deleted, renamed or
moved, new sizes and times, data allocated; each with its log position,
the operation and the table it changes (object IDs, names, keys). It lists,
it does not apply: the tools still show the volume as of its checkpoint.
`--all` also lists the older entries the checkpoint already holds.

```
refs-log disk.vhdx
+ 0x01000003bb  allocate range             object 0x705 / name "n165.bin" / key ...
+ 0x01000003bc  set root payload           object 0x705 / name "n165.bin"  size 6048, written 2026-11-20T13:24:12Z
```

### Log replay and R1 (2.0.0-beta3, release 2.2, in progress)

Windows replays the redo log of such a volume when it mounts it. The
2.0.0-beta3 work does the same in memory (R1), on request only:
`--replay` for every tool, `-o ro,replay` for the kernel driver and
`-o replay` for refs-fuse. The volume then reads as Windows shows it after
its replay; nothing is written to the image or device. A read-write mount
of such a volume replays the log first (`replay` with a read-write mount
changes nothing).

```
refs-ls --replay --unverified replay -R disk.raw
refs-log --replay-plan disk.raw
mount -t refs -o ro,replay,unverified=replay /dev/sdb2 /mnt/replayed
```

The replay applies only what the format facts describe: the window, the
skip rule and the operations Windows writes for creates, writes,
renames, moves and deletes of files and folders were checked against
Windows' own replays. A record whose rule is taken only from the
Windows driver is used with `unverified=replay` (`--unverified replay`
for the tools), which is logged; most logs do not need it. Everything
the facts do not cover yet is refused with the reason and the volume
stays as it is: `refs-log --replay-plan` lists every transaction of the
window with "applied", "skipped" (and why) or the reason, and
`refs-info` says whether a replay is possible. In this build the replay
takes 3.4 and 3.7 volumes at 4 KiB clusters, 3.14 volumes at 4 and
64 KiB clusters, a 3.14 volume Windows 11 formatted (4 KiB clusters)
whose log is in Windows 11's own form (from 2.0.0-beta4, as Windows 11
replays it), a 3.4 volume Windows Server 2025 upgraded to 3.14
(4 KiB clusters) whose log changes only records of the 3.14 forms (the
older records stay as they are, as in Windows' replay), and from
2.0.0-beta4 3.1, 3.2 and 3.3 volumes at 4 KiB clusters with the change
journal off (on 3.1 and 3.2 read-write as well from the 3.1/3.2 writer
of 2.0.0-beta4, where its per-operation refusals allow); a read-write replay
of 3.3 that needs metadata pages past the first container is refused
("a log replay allocator change the writer does not make"). It refuses the
other upgraded volumes (3.4 upgraded to 3.7, 3.7 upgraded to 3.14, any
upgrade at 64 KiB clusters), a log record that changes an older record
on an upgraded volume, compression and EFS records, and a log in
Windows 11's form on any other 3.14 volume (a volume another Windows
formatted and Windows 11 mounted, or 64 KiB clusters: "a log in Windows
11's 0x38 form on 3.14 (Q-119)"). A read-write
mount (`-o rw`)
replays the log by itself: the result is written in Windows' order (a
power cut during it leaves a volume the next mount replays again), a
change journal gets a new ID as Windows gives it, and the writer starts
on the replayed volume. A remount from read-only to read-write of such
a volume, or of an R1 mount, is refused: unmount and mount read-write.

Notes: a 3.4 or 3.7 volume replayed this way shows what its own Windows
(Server 2019, Server 2022) shows; Server 2025 ignores such a log and shows
the older state. The same holds for a Windows 11 volume: the replay shows
what Windows 11 shows after its own replay, while Server 2025 ignores
Windows 11's log and shows the last checkpoint. Such a volume is read
with the replay only: its read-write mount is refused (Windows 11's
checkpoint layout, above). `refs-usn --replay` shows the change journal empty:
Windows recreates it at the next read-write mount.

## The older checkpoint

A ReFS volume keeps two checkpoints, and the tools read the newest. With
`--checkpoint older` (`-o checkpoint=older` for `refs-fuse` and, new in
2.0.0-beta3 as in 1.6, for the kernel driver) they read the volume as of
the older one, the state Windows recorded one step before
(new in 1.5, ReFS 3.1 to 3.4, 3.7 and 3.14). On a volume that was shut down cleanly both
show the same files. On one that was cut off while being written to, the
older checkpoint can show files as they were some seconds earlier, and
files created, renamed or deleted in between differently; each file it
shows is complete, as Windows had confirmed it. Both checkpoints must be
intact, otherwise the tool stops; `refs-info` names the copy in use and
both clocks:

```
refs-info --checkpoint older disk.vhdx | grep -A2 Checkpoint
refs-extract --checkpoint older disk.vhdx /Data /srv/earlier
mount -t refs -o ro,checkpoint=older /dev/sdb2 /mnt/earlier
```

The kernel driver logs the copy and both clocks when it mounts this way,
and refuses the mount wherever the tools refuse the option. The older
checkpoint is always read-only: with writing (`rw`) it is refused, in
the kernel driver and in refs-fuse.

## Deleted files (refs-recover)

ReFS never overwrites its metadata in place: a changed directory page is
written somewhere new and the old copy stays on the disk until the space
is needed again. A deleted file's name, record and data clusters often
survive in those copies, and its data until other files take the
clusters. `refs-recover` (new in 1.5, ReFS 3.4, 3.7 and 3.14) reads every
cluster of the volume, keeps the pages that pass the normal checks, and
takes from old directory pages every file that is no longer in the
current tree:

```
refs-recover disk.vhdx                    # list: status, size, path
refs-recover disk.vhdx /srv/recovered     # copy, with refs-recover.json
```

Each file gets a status. **complete**: every byte read and its integrity
checksums matched. **unverified**: every byte read, but the file has no
checksums (the default on ReFS), so nothing proves the clusters still hold
its data. **partial**: some clusters are used by other data now (zeros in
the copy). **overwritten**: nothing of the data is left (listed, not
copied). **unreadable**: its record cannot be read. Clusters that a live
file or any metadata page uses now are never read as a deleted file's
data. Folders whose names did not survive appear as `lost+found/dir-ID`;
a folder renamed shortly before the delete can show its earlier name.
Work on an image of the disk, made as soon as possible: every write to the
volume can take the clusters a deleted file still holds.

## The change journal (refs-usn)

When the change journal of a volume is on (backup, search and other
applications turn it on; `fsutil usn createjournal` does too), Windows
records every change to every file in it: creates, deletes, renames, data
and attribute changes, each with a time. Deleted files stay in it until
the journal is full. `refs-usn` (new in 1.5; ReFS 3.4, 3.7 and 3.14, and
from 2.0.0-beta7 also 1.1 and 1.2) lists it oldest first, as
`fsutil usn readjournal` would: the USN, the time (UTC), the reasons, the
name and the path of its folder (a folder deleted since as the journal
last named it). A file
has several records per change (each reason is added as it happens; a
record with `close` when the last handle closes). `--json` gives every
field, the file and parent IDs as Windows prints them.

```
refs-usn disk.vhdx
       176 2026-11-26T12:15:37Z  file_create                        docs/d000.txt
       368 2026-11-26T12:15:37Z  data_extend|file_create|close      docs/d000.txt
```

A volume without a journal says so. Where the records are, also once
the journal has wrapped (its oldest records overwritten), comes from the
checkpoint of a cleanly shut down volume; on one that was not, the
records are listed from the start as long as they continue the journal.

## ReFS on Storage Spaces

A ReFS volume on a Storage Spaces virtual disk (simple, mirror or parity,
from Windows Server 2016 to 2025 or Windows 10 and 11) is read through the
separate project **linux-storage-spaces**, which assembles the virtual
disk from the pool's member disks; linux-refs then reads it like any
other disk. Simple and mirror spaces can also be written, with
linux-storage-spaces 2.0.0-beta1 or later (see "Writing" below); parity
and everything else stays read-only.

```
sspaces-info /dev/sdb /dev/sdc /dev/sdd          # the pool and its disks

# through nbd (no kernel module needed for the pool)
sspaces-export --socket /run/space.sock /dev/sdb /dev/sdc /dev/sdd &
nbd-client -unix /run/space.sock /dev/nbd0 -readonly
refs-ls -l /dev/nbd0                              # or refs-fuse, mount -t refs

# through device-mapper (the dm-sspaces module)
sspaces-setup /dev/sdb /dev/sdc /dev/sdd          # /dev/mapper/space1
refs-ls -l /dev/mapper/space1
```

The tools find the ReFS partition on the virtual disk themselves. The
kernel does not scan partitions on device-mapper devices: to mount the
volume, map its partition first, for example with `kpartx -r -a
/dev/mapper/space1` (the partitions appear as `/dev/mapper/space1p1`,
`space1p2`, ...), then `mount -t refs -o ro` the ReFS one.

Degraded pools are read from the remaining copies or parity where the
layout allows; a member that was away while the pool changed is never
read where Windows marked it out of step.

**When the copies of a mirror differ.** linux-storage-spaces compares the
copies of a mirror on every read; where they differ, that range fails
with an I/O error instead of returning one of them. `sspaces-check` names
the ranges. Each copy can then be read on its own, and linux-refs' checks
show which one is right:

```
sspaces-check /dev/sdb /dev/sdc               # lists the ranges that differ
sspaces-export --copy 0 --socket /run/c0.sock /dev/sdb /dev/sdc &
nbd-client -unix /run/c0.sock /dev/nbd1 -readonly
refs-info --check /dev/nbd1                   # checksums of the metadata
refs-cat --sha256 /dev/nbd1 PATH              # a file with integrity streams
# the same with --copy 1 on /dev/nbd2
```

ReFS checksums always cover the metadata and cover file data when the
file has integrity streams; a copy that passes `refs-info --check` and
reads the files without checksum errors is the one to use. Nothing picks
a copy automatically.

**Writing while the copies differ in a directory page** (without
`--copy-views`). A read-write mount is refused when the damaged page is
one the writer needs to know which clusters are in use: a page of the
allocator, container or object tables, a global table, the system
directory, a directory's top page, or any page the volume's older
checkpoint still reaches. That last case is the usual one on a volume
linux-refs wrote last (its clean unmount leaves both checkpoints with
the same directory pages); a volume not shut down cleanly is not
replayed over such a page either. Otherwise (the page is only in the
newest checkpoint, as when Windows changed that directory last) the
mount is read-write: the driver logs "changes in or below it are
refused", every change in that directory or below it, including
renaming it or changing a file with a hard link there, fails with
`EIO`, and everything else is written as usual. Reading works as far as
the damaged page allows.

### Writing (2.0.0-beta6, experimental)

linux-storage-spaces 2.0.0-beta1 and later write simple spaces and mirror
spaces with one column and two or three copies. On such a space set up
read-write, linux-refs writes the ReFS volume exactly as on a plain disk:
the same mount options, the same refusals and the same tools. linux-refs
does not look at the pool; linux-storage-spaces writes every copy of a
mirror and keeps its dirty region table.

```
# through device-mapper (the dm-sspaces module)
sspaces-setup --read-write /dev/sdb /dev/sdc      # /dev/mapper/space1
kpartx -a /dev/mapper/space1                      # writable, no -r
mount -t refs -o rw /dev/mapper/space1p2 /mnt/space
# ... work ...
umount /mnt/space
kpartx -d /dev/mapper/space1
dmsetup remove space1                             # writes the clean table

# through nbd
sspaces-export --read-write --socket /run/space.sock /dev/sdb /dev/sdc &
nbd-client -unix /run/space.sock /dev/nbd0        # writable, no -readonly
mount -t refs -o rw /dev/nbd0p2 /mnt/space        # or: refs-fuse -o rw /dev/nbd0 /mnt/space
# ... work ...
umount /mnt/space
nbd-client -d /dev/nbd0                           # the export writes the clean table
```

- **Preconditions.** Windows or any other host must not use the pool
  while it is set up read-write; nothing can detect that. A space that
  linux-storage-spaces does not write (parity, tiers, a write-back cache,
  a degraded or multi-column mirror, an unknown pool version and the
  other cases its man pages list) is refused with a message naming the
  reason and exit status 3; the same space can still be set up read-only
  and read.
- **A read-only setup.** Without `--read-write` the space is read-only,
  and `mount -o rw` or `refs-fuse -o rw` is refused with "read-only device
  (a Storage Spaces space set up without --read-write is read-only)".
- **Thin spaces.** A thin space is written only inside the slabs Windows
  has already allocated; a write anywhere else fails with "no space" at
  the space (linux-storage-spaces does not grow thin spaces yet). The
  ReFS volume cannot see which of its clusters lie in allocated slabs, so
  the error comes when the data is written out or committed, not at the
  `write()` call: the mount then turns read-only, the reason is logged
  once, the failing call gets `EIO`, the changes since the last commit
  are lost as at a crash, and reading goes on. Write to thin spaces only
  when Windows has allocated most of the space (for example a volume
  Windows has filled before), and keep the volume's use well below what
  it has used on Windows.
- **Integrity streams** on mirror spaces work as on plain disks (files
  and folders with integrity are written with their checksums).
- **Windows' own volumes.** A volume Windows formatted on a mirror or
  parity space keeps ReFS's integrity state on, which shows in its
  checkpoint flags: 0x2680 on ReFS 3.14 (Server 2025), 0x0 on 3.4 and
  3.7; on a simple space and on plain disks the flags are 0x2682 and 0x2.
  linux-refs writes and replays these volumes as found and never changes
  the flags. Tested with Windows' own pools: two- and three-way mirrors,
  a simple and a thin space on Server 2025, a two-way mirror on Server
  2022; no 3.4 mirror was available to test.
- **After a crash** (power cut, kernel crash, a killed export): set the
  pool up read-write on Linux once (`sspaces-setup --read-write` or
  `sspaces-export --read-write`), which brings the mirror's copies in
  step, before Windows uses it. Then mount the ReFS volume read-write once
  on Linux, which replays its log, or let Windows do that. Data that was
  synced (`fsync`, `sync`) before the crash is there afterwards, as on a
  plain disk.
- **I/O errors on a mirror.** Where the copies of a mirror differ, a read
  fails with `EIO` (see above). A read outside a change returns `EIO` to
  the caller; a read that a change needs (a page to copy, an allocator or
  log page) turns the mount read-only, as any write error does. When the
  range holds a metadata page that the checks at a read-write mount read,
  the read-write mount itself is refused ("read-write refused: the write
  gates failed"): mount read-only to read the rest, or mount with the
  views below, which read that page from a good copy. A write
  that fails on one copy turns the mount read-only too, and the space
  refuses further writes until it is set up again: unmount, remove the
  device, run `sspaces-check`, and set it up again.
- **Reading the good copy, never repairing it.** Windows repairs a bad
  metadata page or bad integrity data from the other mirror copy;
  linux-refs never writes a repair, but it can read the range from a
  copy that verifies. Set the mirror up with per-copy views and name them
  to the driver, in copy order (two views for a two-way mirror, three
  for a three-way one):

  ```
  sspaces-setup --read-write --copy-views /dev/sdX /dev/sdY
  kpartx -a -r /dev/mapper/SPACE-c0
  kpartx -a -r /dev/mapper/SPACE-c1
  mount -t refs -o rw,copy=/dev/mapper/SPACE-c0p2,copy=/dev/mapper/SPACE-c1p2 \
        /dev/mapper/SPACE2 /mnt/space
  ```

  Over nbd: `sspaces-export --read-write --copy-views ...`, then
  `nbd-client -N copy0 -readonly` and `-N copy1` for the views, and
  `refs-fuse -o rw,copy=/dev/nbd1,copy=/dev/nbd2 /dev/nbd0 /mnt/space`
  (refs-fuse takes whole devices and finds the partition itself; the
  kernel driver takes the views' partitions). A view must be a read-only
  device of the volume's size with the volume's boot sector; the mount
  is refused otherwise, and with `nocsum`. When a page or integrity range
  fails, the usual error line is logged, then one line naming each
  copy's result and the copy that served the read ("served from copy 1,
  nothing repaired"); at unmount one line counts the reads served from
  another copy. Plain data without integrity has no checksum and keeps
  failing with `EIO`. The views are fixed for the mount: a remount may
  repeat them but not change them, and a second mount of a device that
  is already mounted shares the first mount and ignores its `copy=` (as
  it ignores every other option). Remove the views (`kpartx -d`,
  `dmsetup remove`, or disconnect them) before the read-write device.
- **Finding the good copy offline.** `refs-info --check --copy VIEW
  --copy VIEW IMAGE` reports every page its check reads that fails on the
  image, with each copy's result (every line, no rate limit) and exits 1.
  It covers the metadata (the trees the check walks), not file data:
  for an integrity file, read it with `refs-cat --sha256` on each view.
  Without views: unmount, remove the read-write device and follow "When
  the copies of a mirror differ" above (each copy read-only with
  `--copy N`).
- **`--compare-copies --source-copy N` repairs the space** from copy N
  wherever the copies differ, before the space accepts writes (the
  default source is copy 0). Choose a copy that the lines above or
  `refs-info --check --copy` name as verifying; a comparison from a bad
  copy destroys the good one. After an interrupted comparison, run the
  same command again.

## refs-extract

```
refs-extract [--streams] [--driveletter X] [--force] [--keep-partial]
             [--json] IMAGE PATH DEST
```

Copies the file or tree at `PATH` into `DEST`, which stands for the volume
root (`PATH` is created at `DEST/PATH`; `/` copies the whole volume). Data
is read and checked as by `refs-cat`, holes stay holes, last-write and
last-access times are set, hard links are recreated, symlinks and junctions
become Linux symlinks (absolute targets on the `--driveletter` drive point
into `DEST`), WSL symlinks become symlinks with their stored target and
WSL FIFOs FIFOs (2.4; sockets and WSL device nodes are skipped with a
message), and with `--streams` named streams go to
`DEST/.refs-streams/<path>/<stream>`. A file that cannot be read is removed
(or kept as `NAME.partial`) and reported; the rest is copied. Nothing is
written outside `DEST`, and no symlink inside `DEST` is followed. A whole
10 GiB lab volume extracts in about 4 s.

## refs-ls -l

```
file        5000 2022-04-03T09:20:58.5818688Z A      - links=3 id=...0003 hl-a.bin
dir            0 2020-07-28T04:38:42.7932720Z L      - links=1 id=...0000 dir-rel -> ..\deep
```

Attributes as letters (R H S A T O I X P U F L E, see the manual page), `s`
for named streams or snapshots, the link count, the file ID, and for links
the target as Windows stores it. WSL's types (2.4) show as `ls -l` does:
`l` (a WSL symlink, `-> target` as stored), `p` (a FIFO), `c` and `b`
(devices, `major, minor` in place of the size).


## mkfs.refs (2.0, experimental)

**Experimental:** use `mkfs.refs` only on disks and images whose contents
you can afford to lose. For reading, the read-only 1.6.x series stays
the recommended version.

`mkfs.refs` makes an empty ReFS volume on an image file, a partition or a
block device, as the Windows of the chosen version formats it, so that
Windows mounts it and finds it healthy. It is the first linux-refs tool that
writes. Root is only needed for a block device. See `mkfs.refs(8)`.

```
mkfs.refs -V 1.1|1.2|3.1|3.2|3.3|3.4|3.7|3.14 [-L LABEL] [-c 4096|65536] [-I] [-f] [-n] [-q]
          [--size BYTES] [--sector-size 512|4096] [--no-check] TARGET
```

**The version has no default; `-V` is required.** Without it the tool
refuses (exit status 2) and lists the choices:

| `-V` | Windows that needs it |
|---|---|
| 1.1 | Server 2012 |
| 1.2 | Server 2012 R2, Windows 8.1 |
| 3.1 | Server 2016 and newer; a newer Windows upgrades the volume when it mounts it |
| 3.2 | Windows 10 1703 and newer |
| 3.3 | Windows 10 1709 and newer |
| 3.4 | Server 2019 and newer; a newer Windows may upgrade the volume when it mounts it |
| 3.7 | Server 2022 and newer |
| 3.14 | Server 2025, Windows 11 24H2 |

Options:

- `-c 4096` (default) or `-c 65536`: the cluster size. ReFS 1.1 and 1.2 have
  64 KiB clusters only: that is their default, and `-c 4096` is refused.
- `-L LABEL`: the volume label, at most 32 UTF-16 code units.
- `-I`: integrity streams on the root folder; new files inherit them. Only
  with 4 KiB clusters for now: `-I -c 65536` is refused ("not supported
  yet"). ReFS 1.1 and 1.2 take `-I`.
- `-n`: dry run. Prints the layout (version, size after rounding, cluster and
  sector size, label) and writes nothing.
- `-f`: overwrite a target that holds a recognised file system or partition
  table, or whose first or last 64 KiB is not zero. The message still names
  what is overwritten. The first and the last MiB of the target are zeroed
  (the two boot sectors first), so that no old signature is left; the rest
  of the target is not touched. `-f` never overrides the check for a mounted
  or held device.
- `--size BYTES` (image files only): create the image, or extend it (sparse).
  K, M, G and T are powers of 1024; numbers are decimal only. `--sector-size 512|4096` sets the sector
  size of an image file; a block device tells its own.
- `-q`: quiet. `--no-check`: skip the check of the result.

The volume is the target rounded down to whole 64 MiB containers. The
smallest volume is 18 containers (1,152 MiB) on 3.4, 3.7 and 3.14; a larger target
than 61,439 containers (just under 3.75 TiB) is refused. Two volumes of the
same size are never byte for byte equal: the volume GUID, serial number and
times are chosen at random, as Windows does.

Nothing is written before every check passed: the target is not mounted or
held by another device, holds no recognised file system or partition table
(unless `-f` is given), is large enough and has a sector size of 512 or 4096
bytes. After writing, the tool opens the result read-only and runs the strict
checker on it (see below); it fails if the checker finds anything.

Exit status: 0 done, 1 refused by a check (or the strict check failed),
2 usage error (for example no `-V`), 3 I/O error.

`mkfs -t refs` finds the tool, but the `mkfs` wrapper keeps `-V` for itself,
so pass the options after `--` and use the long form:

```
mkfs.refs -V 3.7 -L DATA --size 10737418240 volume.img
mkfs -t refs -- --fs-version 3.7 -L DATA /dev/sdX1
```

**1.1 and 1.2 (2.0.0-beta9).** For disks and virtual disks of Windows Server
2012 and 2012 R2; use 3.4 or later for anything newer, and the tool says so.
Any size from 512 MiB (8 times 64 MiB) to about 230 TiB; above that the space
tables would need a level that no known volume has. Linux file systems can have
a lower limit for an image file: 3.94 TiB on F2FS, 16 TiB on ext4.

**3.1, 3.2 and 3.3 (2.0.0-beta4).** These are made only at the sizes where
Windows' own formats were captured (the target is rounded down to 64 MiB;
`mkfs.refs(8)` lists them); another size is refused with
`not supported yet: 3.N at ...` and the list, and nothing is written. The
format pages are placed first fit; Windows Server 2016, Windows 10 1703 and
1709 accepted all 37 test volumes made that way.

**Current limitation.** Every format-time value of 3.4, 3.7 and 3.14 as
Windows Server 2019, 2022 and 2025 write it is documented, so these volumes
are made. Not yet documented is the 3.14 format of Windows 11 24H2
(`--oracle win11`, and so `--dev-drive`): the tool refuses it with
`not supported yet: <what>` and writes nothing. The test build
`mkfs.refs.test` (never installed) has extra options for reproducible test
images and marks its volumes with `MKFSTEST` (as the label without `-L`, and
inside the volume information); never use those on a real system, the
Windows test runner refuses them.

### The strict check

`refs-info --check --strict` runs the normal check and then the checks that
Windows does not make (ReFS 3.1 to 3.4, 3.7 and 3.14, and from 2.0.0-beta7 also
1.1 and 1.2; other versions are refused with exit status 2): sizes and link counts against the data, both object table
copies equal, free counts against the bitmaps, the clean-dismount mark, the log
position, the log control blocks, page clocks, and from 2.0.0-beta8 the counters
of the containers on 3.4. Errors give exit status 1; it never repairs anything (`fsck.refs` can, see below).
Warnings do not: on ReFS 1.1 and 1.2 Windows itself leaves some things that
are reported as one, for example a row count of table 0x2 that is too low
(after a folder was made and removed shortly after). That one does no harm,
and the writer stores the right number with its first change.
Use it on any volume another program wrote, and on a ReFS 1.1 or 1.2 volume
before you mount it read-write for the first time:

```
refs-info --check --strict volume.img
refs-info --check --strict --json volume.img
```

## fsck.refs (2.0.0-beta8, experimental)

`fsck.refs` checks a volume that is not mounted, and repairs damage that has
one right answer. See `fsck.refs(8)` for all options.

```
fsck.refs disk.img                                     check, write nothing
fsck.refs --repair --undo-file disk.undo disk.img      repair, asks per kind of damage
fsck.refs --undo disk.undo disk.img                    take that repair back
```

It reads ReFS 1.1, 1.2, 3.1 to 3.4, 3.7 and 3.14, on a disk, a partition or in
an image file. A repair needs a raw image or a device: VHD, VHDX and qcow2
images are only checked.

**Before a repair**

- **Make a copy of the volume if you can.** The undo file brings back every
  block the repair changed, but only until the volume is used again.
- **Keep the undo file on another disk.** The tool warns when it is on the same
  one. `--no-undo` repairs without it.
- **Failing disk?** Copy the disk first and repair the copy.

**What a repair does.** Each kind of damage is repaired in memory first. The
result is checked as a whole and compared with the list of files from before.
Only when the damage is gone and nothing else changed is it written, the undo
file first. When it does not work out, the volume stays as it was and the tool
says why.

**It never deletes a file or guesses.** Damage in a folder or in the record of
a file that cannot be calculated is reported, not repaired. To get files off
such a volume, use `refs-extract` or `refs-recover`.

| Damage | What the repair does | ReFS versions |
|---|---|---|
| A copy of the superblock | Written again from a good one | all |
| One of the two checkpoints | Written again | all |
| One copy of the object table, a system table or the upper case table | Written again from the other copy | 3.1 to 3.4, 3.7, 3.14 |
| The integrity state table | Written again, empty | 3.7, 3.14 |
| The table of parent folders | Built again from the folders | 3.1 to 3.4, 3.7, 3.14 |
| Clusters in use that nothing uses (lost space) | Given back, only when every owner of clusters is known | all |
| Clusters of files that are marked free | Marked in use | all |
| Counts of free space and of table rows | Counted again | 3.1 to 3.4, 3.7, 3.14 |
| Counters of containers | Counted again | 3.1 to 3.4 |
| Limits in the tables of free space, written wrong by 2.0.0-beta2 to beta7 | Written as Windows does | 3.4, 3.7, 3.14 |
| The size in the record of a file | Taken from the file's data | all |
| The number of names in the record of a file | Counted again | 3.1 to 3.4, 3.7, 3.14 |
| The boot sector or its copy | Written again from the other one | all |

A kind of repair is only switched on for a version of ReFS after Windows has
accepted a volume that was repaired that way.

**Volumes that were not shut down cleanly.** The check replays the redo log in
memory and checks that state. A repair first asks whether to replay the log on
the volume, as a read-write mount does. ReFS 1.x has no log: there the tool
asks whether to take the state of the last checkpoint. A 1.x volume with an
active change journal is not repaired in that state; let Windows mount it once.

**At boot.** `fsck -A` runs `fsck.refs -a` for a line in fstab with a pass
number. That only says whether the volume was shut down cleanly: it checks and
repairs nothing.

Exit status: 0 nothing wrong, 1 repaired, 4 errors left, 8 the check could not
be done, 16 wrong options, 32 stopped by the user (added up, as for `fsck(8)`).

## refs-upgrade (2.2, beta)

**Beta:** use `refs-upgrade` only on disks and images you have a copy of.
It runs the three steps Windows takes from 3.4 and 3.7 (3.4 to 3.7, 3.4 to
3.14, 3.7 to 3.14); Windows mounts their results cleanly. From 2.0.0-beta4
it also runs the steps from 3.1, 3.2 and 3.3 (U4 to U12) and the step from
a 3.4 volume Server 2022 upgraded to 3.7 (U13); each compares clean, field
by field, with Windows' own upgrade of the same volume (the Windows round
trips of U4 to U12 are open). The sources it refuses are listed under
"What is refused today".

`refs-upgrade` brings an unmounted ReFS volume on an image file, a partition
or a block device to a newer version, the way the Windows of that version
upgrades it when it mounts the volume. It is for moving a disk to a newer
Windows. See `refs-upgrade(8)`.

```
refs-upgrade [-n|--check] [-y] [-q] [--no-check] [--partition N]
             --to 3.4|3.7|3.14 TARGET
```

The steps are the ones a Windows takes itself, and a run does exactly one of
them (no chaining; the version has no default, `--to` is required):

| Step | From | To | The Windows it imitates |
|---|---|---|---|
| U1 | 3.4 | 3.7 | Server 2022 |
| U2 | 3.4 | 3.14 | Server 2025 |
| U3 | 3.7 | 3.14 | Server 2025 |
| U4, U5, U6 | 3.1, 3.2, 3.3 | 3.4 | Server 2019 |
| U7, U8, U9 | 3.1, 3.2, 3.3 | 3.7 | Server 2022 |
| U10, U11, U12 | 3.1, 3.2, 3.3 | 3.14 | Server 2025 |
| U13 | 3.7 that was 3.4 (Server 2022's upgrade, or U1's result) | 3.14 | Server 2025 |

Every other pair is refused with a message that names the steps from the
volume's version. 3.2 and 3.3 are no targets ("Windows 10 1703 and 1709
volumes are upgraded to 3.4 or later, or left alone"). The 3.1, 3.2 and 3.3
sources are volumes of Windows Server 2016, Windows 10 1703 and 1709.
`--to 3.14` on a 3.7 volume picks U3 or U13 by the boot sector flags: 0x26
on a volume made as 3.7, 0x06 on a 3.4 volume that Server 2022 (or U1)
upgraded. U13 is what Server 2025 does with such a volume: its 3.7
schedule (a new log of generation 1, checkpoint flags 0x2602, the six 3.14
schema rows), the 3.4-origin marks kept (flags 0x06, the container table
and its live counters as Server 2022 left them).

### Check first

`--check` (or `-n`) runs every check, prints what would change and writes
nothing; the image stays byte for byte the same. Exit status 0 means the
upgrade would run, 1 that it would be refused (with the reason):

```
$ refs-upgrade --check --to 3.7 disk.img
Upgrade 3.4 to 3.7 (U1, as Server 2022 does it):
  VBR at sector 0: version +0x29 4 -> 7, checksum +0x16 recomputed; flags +0x2C stay 0x06
  backup VBR in the last sector: the same bytes as sector 0
  superblocks: unchanged
  checkpoints (both copies): version +0x54/+0x56 3.4 -> 3.7; format version +0x50 stays 0.0
    layout, payload and flags 0x2 kept; log position kept
  schema table: ...
  objects: none added
  log: kept as it is (0x38 form, the same GUID)
  container table: ...
  records: none converted (Windows converts each record when it first opens it)
Windows of the source version (Server 2019 for 3.4) cannot mount the volume afterwards; this cannot be undone
refs-upgrade: check only: the upgrade would run; nothing was written
```

The schema and container table lines show what the step writes once the
format questions are answered. Warnings of the strict checker are printed
after the list; they do not refuse.

### Running it

```
refs-upgrade --to 3.14 /dev/sdX1
refs-upgrade -y --to 3.14 disk.img
refs-upgrade --partition 2 --to 3.7 disk.img
```

Without `-y` the tool prints the change list and asks on the terminal:
`Upgrade 3.4 to 3.14? This cannot be undone. [y/N]`. Only y, Y or yes
continues; anything else ends with "not confirmed; nothing was written"
(exit status 1). With no terminal and without `-y` it refuses ("no terminal
to ask; pass -y"). `-q` prints errors only; `--no-check` skips the strict
check of the result (every check before writing still runs). At the end the
tool runs the strict checker on the result: "done: the volume is 3.14, the
strict check passed".

**The upgrade cannot be undone.** Afterwards the Windows of the source
version (Server 2016 for 3.1, Windows 10 1703 for 3.2, 1709 for 3.3, Server
2019 for 3.4, Server 2022 for 3.7) cannot mount the volume.

Exit status: 0 done (with `--check`: would run, or already the target),
1 refused or not confirmed, 2 usage error, 3 I/O error or the result failed
the check.

### Cut off in the middle

The tool writes the new pages first, then the boot sector, then the two
checkpoints, flushing after each. A power cut leaves the volume as it was, as
the upgraded volume, or half done: the boot sector names the new version
while one or both checkpoints are still of the old one. linux-refs reads every
such state, and `refs-info --check --strict` reports a half-done upgrade as
the warning `S-UPG`. Run the same command again: the tool recognises the
state and writes exactly what is left. A volume that is already the target
gives "already 3.N: ...; nothing to do". Finish a half-done upgrade before
moving the disk: whether each state is accepted by every Windows is still
being tested.

### What changes, and what Windows does afterwards

The tool changes only what the upgrade itself changes: the version in the
boot sector and checkpoints (on 3.14 also the checkpoint form Server 2025
writes), the schema rows the new version has, the container table and table
0x21 from 3.4, and on 3.14 the new log Server 2025 starts. Objects 0x30 and
0x40 are made by Server 2025 at its first mount. Superblocks, files and
directories are not touched.

**Records are not converted.** Windows converts each record to the new
schema when it first opens it, and so does the volume's first mount on the
target Windows: it converts as files are opened, and on 3.14 creates object
0x30 (the volume's heat table) itself. Windows also adds its own things at
the first mount, such as the System Volume Information folder.

**Read-only disks in Windows.** After an upgrade to 3.7 or 3.14, Windows may not
be able to read files it has not opened since, while the disk is read-only:
Server 2022 reports error 793 ("The volume repair was not successful"), Server
2025 error 2 ("The system cannot find the file specified"). Nothing is damaged,
and Windows' own upgrade does the same. Attach the disk writable in Windows once
and open every file there; mounting it is not enough by itself. The tool ends
these steps with a warning about this.

### Writing the result with linux-refs

The linux-refs writer (`-o rw`, `refs-fuse -o rw`) writes the results of
U1, U2, U3 and U13 on 4 KiB and 64 KiB clusters (512- and 4096-byte
sectors): it converts each record of the older schema
when a change reaches it, as the target Windows does when it opens it.
Changes of records the conversion does not cover (reparse points, extended
attributes, EFS, integrity streams, multi-level stream tables, named
streams split over rows) fail with "Operation not supported"; the rest of
the volume stays writable.

On a 3.4 volume upgraded to 3.7 by Server 2022 and then to 3.14 (by Server
2025 or U13), the records Server 2022 converted (schema 0x1C0 and 0x1D0:
the root folder and every file or folder it opened) are converted as
Server 2025 does it, by the 3.7 to 3.14 rule (from 2.0.0-beta4, question
Q-120), with the same limits as above.
Reading is never affected.

### What is refused, and why

Nothing is written when the check fails; each message ends with "nothing was
written".

- **In use:** the target is mounted or held. Unmount it.
- **Not shut down cleanly:** the log must be replayed first, and is never
  dropped. Mount the volume read-write with linux-refs 2.2, or on the Windows
  of the source version, then run the tool again (3.1 to 3.3: on their
  Windows only; linux-refs does not replay their logs).
- **Versions:** the volume's version and the target must be a step above;
  3.5, 3.6 and 3.8 to 3.13 are neither sources nor targets; 3.2 and 3.3 are
  no targets; a 3.4 or later volume with VBR flags 0x0A began as 3.1 or 3.2
  and was upgraded by a Windows already.
- **Marked or touched by Windows:** VBR flag 0x80 means Windows has marked the
  volume for its own upgrade ("mount it on Server 2025 to finish it"); a 3.4 or
  3.7 volume that the 3.14 driver already wrote to (checkpoint self offset
  0xE8, or object 0x30 or 0x40 present) is not a source (a 3.7 volume of
  3.4 origin that Server 2025 marked shows flags 0x86); a 3.3 volume a
  newer Windows wrote under an upgrade cap is not a source.
- **Cluster size:** 4 KiB clusters, and 64 KiB clusters on 512-byte sectors
  from 3.4 and 3.7; 64 KiB on 4096-byte sectors, and 64 KiB sources of 3.1
  to 3.3, are "not supported yet".
- **Cut off by Windows:** a 3.1 to 3.4 upgrade Server 2019 cut in the middle
  of its mount (its checkpoints without payload) is refused: mount it on
  Server 2019 to finish it. A volume Server 2019 finished keeps the backup
  boot sector at 3.1 (Server 2019 never rewrites it); the tool writes it
  (`--to 3.4`, "the backup VBR at the volume's last sector").
- **Change journal:** U1, U3 and U13 keep it, U2 restarts it as Server 2025 does;
  a 3.1 to 3.3 source with an active journal is refused (what their upgrade
  does with it is not known yet).
- **Features the writer cannot write:** the tool uses the writer's per-file
  policy and refuses a volume with, for example, "12 files with reparse
  points" (also extended attributes, EFS, stream snapshots, compression,
  deduplication, records of another version). The list shrinks as the writer
  learns features.
- **Errors:** checksum or consistency errors found by the strict checker
  (listed in the message); a read-only device (a Storage Spaces space set
  up without `--read-write` is read-only; see "Writing" under "ReFS on
  Storage Spaces").
- **Space:** "not enough free space" when the step's new pages do not fit.

### What is refused today

Every step runs since 2.0.0-beta4: the gaps U-8 to U-11 that held U4 to
U13 back are format facts now (F-WR-126). A step that waits for an open
format question would be refused before the device is opened for writing
("not supported yet: the step ... waits for: ..."). These sources stay
refused by the checks:

| Gap | What it is | Blocks |
|---|---|---|
| U-4 | an active change journal on a 3.1 to 3.3 source | those sources |
| U-6 | 64 KiB clusters on a 3.1 to 3.3 source | those sources |
| G-7 | 64 KiB clusters on 4096-byte sectors | every step on such volumes |
