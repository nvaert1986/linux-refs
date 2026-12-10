# Using linux-refs

How to use the tools, the FUSE driver and the kernel driver once they are
installed ([INSTALL.md](../INSTALL.md)). Every tool and `refs-fuse` also
has a manual page (`man refs-ls`, or `man -l man/refs-ls.1` in the source
tree).

**2.0.x is a beta.** Reading works as in the 1.5.x series, which stays the
recommended version for reading. `mkfs.refs` and writing to existing
volumes (2.0.0-beta2) are experimental and opt-in: nothing is written
unless you run `mkfs.refs` or mount with `-o rw,experimental_write`.
Back up the volume or image first.

## The tools

The tools read volumes and disk images directly, without mounting and
without root:

| Tool | What it does |
|---|---|
| `refs-info` | Version, geometry, checkpoints and table roots; `--check` walks and verifies all metadata; `--strict` (ReFS 3.4, 3.7, 3.14) also checks what Windows does not: sizes, link counts, table copies, allocation counts |
| `refs-ls` | Lists directories, with `-l` attributes, link targets and named streams, `-R`, `--json` |
| `refs-cat` | Writes a file, named stream or snapshot to stdout, or its SHA-256 |
| `refs-extract` | Copies files or whole trees out of a volume: data, holes, times, hard links, links, named streams |
| `refs-recover` | Finds deleted files in the old copies of directory pages and copies them out, each with a status (new in 1.5) |
| `refs-log` | Lists what the redo log records after the newest checkpoint: the last changes before a crash or power loss (new in 1.5) |
| `refs-usn` | Lists the change journal (USN journal), where it is on: every change to every file, oldest first (new in 1.5) |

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
work too (see `man refs-fuse`). A file with the Windows read-only
attribute is shown without write bits (2.1).

### Writing with refs-fuse (2.1, experimental)

**Experimental:** write only to images whose contents you can afford to
lose; keep a copy.

```
refs-fuse -o rw,experimental_write image.raw ~/refs
cp -a ~/project ~/refs/
fusermount3 -u ~/refs           # commits and marks the volume clean
```

Both options are needed (`rw` alone, or `experimental_write` alone, is
refused with a message). Writing works on raw images, partitions of raw
disk images (`partition=`, `offset=`) and block devices of ReFS 3.4, 3.7
and 3.14 that were shut down cleanly; the image is opened exclusively.
ReFS 3.4 volumes that Windows Server 2022 upgraded to 3.7 or Windows
Server 2025 upgraded to 3.14 are writable too; the writer never changes a
volume's version. Refused at start, with the reason: qcow2, VHD and VHDX
images ("not supported yet: rw on ... images"), `nocsum`, `force_version`,
`checkpoint=older`, volumes not shut down cleanly, other ReFS versions
("not supported yet: writing ReFS 3.N"), other upgrade paths (a 3.1 or
3.2 volume upgraded to a later 3.x, a Windows 11 upgrade to 3.14, a 3.7
volume upgraded to 3.14 by Server 2025; the message names the path),
and every volume feature the writer does not know
(the message names it).

Changes are collected and committed every `commit=` seconds (1 to 60,
default 5), when a batch grows large, at `fsync` and at the unmount; the
unmount then marks the volume clean. `sync` does not reach a FUSE file
system: `fsync` a file (or the mount's root directory) to commit at once. A crash or `kill -9` keeps the last
commit: the volume reads as not shut down cleanly, Windows mounts it as it
is, and refs-fuse refuses `rw` on it until Windows has mounted it once. A
write error stops writing for the mount (later changes fail with `EIO`,
reading goes on, the changes since the last commit are lost).

What works: creating, writing, truncating and extending files, `mkdir`,
`rmdir`, `unlink` (a file still open keeps its data until the last close;
its name is gone at once), `rename` within a folder and moves where the
version allows them, hard links (3.7, 3.14), times (`touch`), `chmod u-w`
and `a-w` (sets the read-only attribute) and `chmod u+w` (clears it),
named streams as `user.*` xattrs up to 64 KiB and as files in
`.refs-streams` (each change rewrites the whole stream; a file's folder
there appears with its first stream), and the attribute xattrs.
Refused: symlinks, device nodes, FIFOs and sockets (`EOPNOTSUPP`), other
mode changes and owner changes (`EPERM`; owner and modes come from the
mount options), `RENAME_EXCHANGE`, names Windows cannot open (a trailing
dot or space, `CON`, `NUL`, `COM1`, ..., `\ : * ? " < > |`: `EINVAL`),
renames and folders inside `.refs-streams`, punching holes, and changes the 2.1
writer does not support yet on that entry (`EOPNOTSUPP`, logged once with
the operation): files that are compressed, EFS-encrypted, have stream
snapshots, a reparse point or extended attributes stay read-only (unlink
and rename of junctions work), and on a volume with block-cloned or
deduplicated clusters file data is not rewritten or freed. A file with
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
TREE` adds `fs/refs` to a kernel tree; `CONFIG_REFS_FS`). Without
`experimental_write` (below) every mount is read-only: a `rw` mount turns
read-only, a remount to `rw` is refused, and nothing is ever written to
the device. Options: `uid=`, `gid=`, `umask=`, `fmask=`,
`dmask=` (owner and modes), `driveletter=X` (absolute link targets on that
drive point into the mount), `force_version` (try a 3.x version outside 3.1
to 3.14; logged), `streams=`, `streamdir=` and `nocsum` (below), and
`cache_mb=N` (the cache of verified metadata pages, 64 MiB by default, 0
for none). What `ls`, `cp`, `rsync`, `tar` and `find` see is the
same as through `refs-fuse`: names with Windows' case rules, sizes, times
with the creation time as the birth time (`statx`), hard links as one
inode, symlinks and junctions, sparse files with `SEEK_DATA`/`SEEK_HOLE`.
A file that cannot be read correctly fails with `EIO` or `EOPNOTSUPP` for
that file only, with a rate-limited kernel log line naming it. For an
image file, use a loop device (`losetup -rP`) or, for VHDX, VHD and qcow2,
`qemu-nbd --read-only` (the tools and `refs-fuse` read those directly).

### Writing with the kernel driver (2.1, experimental)

**Experimental:** write only to volumes whose contents you can afford to
lose; keep a copy.

```
mount -t refs -o rw,experimental_write,commit=5 /dev/sdb2 /mnt/refs
cp -a ~/project /mnt/refs/
umount /mnt/refs                # commits and marks the volume clean
```

The module must be built with `CONFIG_REFS_FS_WRITE` (the default); a
module built without it refuses `experimental_write` with "built without
write support (CONFIG_REFS_FS_WRITE)". Writing covers the same volumes,
operations and refusals as refs-fuse (above): ReFS 3.4, 3.7 and 3.14 that
were shut down cleanly, every feature the writer does not know refused at
the mount with a log line naming it; `nocsum` and `force_version` with
writing are refused ("not supported yet: ... with writing"). A refused
read-write mount or remount fails with `EROFS` and the reason in the
kernel log; the device stays as it was.

- `commit=N` (1 to 60 seconds, default 5): changes are committed N seconds
  after the first one, at once when a batch grows large, and at `fsync`,
  `fdatasync`, `sync`, `syncfs` and the unmount (which then marks the
  volume clean). File data reaches the volume at the kernel's writeback
  and is made durable by the next commit.
- Remount: `ro` to `rw` needs `experimental_write` (at the mount or the
  remount, else `EROFS`); `rw` to `ro` writes everything back, commits and
  marks the volume clean (refused while a file unlinked while open is
  still open); `rw` to `rw` may change `commit=`.
- `fsfreeze -f` commits and marks the volume clean (a copy taken while
  frozen is a clean volume); `fsfreeze -u` goes on writing. Refused
  (`EBUSY`) while a file unlinked while open is still open.
- Files: buffered writes, shared writable `mmap`, `truncate`,
  `fallocate` mode 0 past the end (other modes `EOPNOTSUPP`); `O_DIRECT`
  writes `EINVAL` (reads work). A write into an integrity-stream file
  whose units around the written range do not match their digests fails
  with `EIO` at the call.
- Space: a write is accepted only when the free space covers it, the
  dirty data not yet written back and the writer's margin; otherwise
  `ENOSPC` at the call (never a lost write at writeback). `df` shows the
  free space less the margin and the dirty data.
- An unlinked file that is still open keeps its data until the last
  close; its name is hidden at once and refused to new files (`EBUSY`),
  and a rename over it is `EBUSY`. A crash before the last close brings
  the file back.
- A write error stops writing for the mount: it turns read-only (logged),
  later changes fail, reading goes on from the last commit.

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
about the last 30 seconds are not visible. `refs-info` says which it is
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

## The older checkpoint

A ReFS volume keeps two checkpoints, and the tools read the newest. With
`--checkpoint older` (`-o checkpoint=older` for `refs-fuse`) they read the
volume as of the older one, the state Windows recorded one step before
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
```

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
the journal is full. `refs-usn` (new in 1.5) lists it oldest first, as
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
other disk. Both only read.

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
into `DEST`), and with `--streams` named streams go to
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
the target as Windows stores it.


## mkfs.refs (2.0, experimental)

**Experimental:** use `mkfs.refs` only on disks and images whose contents
you can afford to lose. For reading, the read-only 1.5.x series stays the
recommended version.

`mkfs.refs` makes an empty ReFS volume on an image file, a partition or a
block device, as the Windows of the chosen version formats it, so that
Windows mounts it and finds it healthy. It is the first linux-refs tool that
writes. Root is only needed for a block device. See `mkfs.refs(8)`.

```
mkfs.refs -V 3.4|3.7|3.14 [-L LABEL] [-c 4096|65536] [-I] [-f] [-n] [-q]
          [--size BYTES] [--sector-size 512|4096] [--no-check] TARGET
```

**The version has no default; `-V` is required.** Without it the tool
refuses (exit status 2) and lists the choices:

| `-V` | Windows that needs it |
|---|---|
| 3.4 | Server 2019 and newer; a newer Windows may upgrade the volume when it mounts it |
| 3.7 | Server 2022 and newer |
| 3.14 | Server 2025, Windows 11 24H2 |

Options:

- `-c 4096` (default) or `-c 65536`: the cluster size.
- `-L LABEL`: the volume label, at most 32 UTF-16 code units.
- `-I`: integrity streams on the root folder; new files inherit them. Only
  with 4 KiB clusters for now: `-I -c 65536` is refused ("not supported
  yet").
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
smallest volume is 18 containers (1,152 MiB) on every version; a larger target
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
Windows does not make (ReFS 3.4, 3.7 and 3.14; other versions are refused with
exit status 2): sizes and link counts against the data, both object table
copies equal, free counts against the bitmaps, the clean-dismount mark, the log
position, the log control blocks, page clocks. Errors give exit status 1; it never repairs anything.
Use it on any volume another program wrote:

```
refs-info --check --strict volume.img
refs-info --check --strict --json volume.img
```
