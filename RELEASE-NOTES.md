# linux-refs 2.0.0-beta10 release notes (pre-release)

Release date: 2027-01-02. Release gate: passed, with the exceptions named below.

The tenth pre-release of the 2.x line: fixes for the writer, and names that
could not be changed before.
**Which version to use:** the 1.6.x series stays the recommended, read-only
version. 2.0.x is a beta; writing, making and repairing volumes are **beta**
too. Use them only on disks and images you can afford to lose.

## Changed since 2.0.0-beta9

- **Moving a folder to another folder and renaming it in one step** works on
  ReFS 3.x (`mv a/folder b/other`).
- **A file with extended attributes** can get its first hard link, and can be
  moved to another folder.
- **Replacing a file whose name is given in another case** works
  (`mv new.txt REPORT.TXT` over `report.txt`).
- **`fsck.refs` finds and repairs full parts of a volume that are marked as if
  they held no file data.** 2.0.0-beta2 to beta9 wrote that on ReFS 3.7 and
  3.14. Windows does not compact or compress those parts, and `refs-fuse` could
  stop writing there (see "Fixed"). Windows Server 2022 and 2025 read, changed
  and mounted again volumes repaired this way.

## Fixed since 2.0.0-beta9

- **The kernel driver could write data into the wrong file in a rare case**
  (2.0.0-beta2 to beta9, ReFS 3.7 and 3.14): a file with three or more names,
  open in a program, while two of its names were deleted and one of them was
  given to a new file.
- **A full disk stopped the writer on ReFS 3.1 to 3.3**: growing a file beyond
  the free space gave an I/O error, and the mount could only be read from then
  on. Now it is "No space left on device".
- **Full parts of 64 MiB are marked as Windows does it** (ReFS 3.7 and 3.14).
- **`refs-fuse` stopped writing when it deleted or shrank a file in such a
  part** after Windows had deleted something there (2.0.0-beta2 to beta9): a
  check of our own was too strict. The count is now lowered as Windows does it.
- **`fsck.refs` and `refs-info --check --strict` reported an error that is none**
  (S7) on ReFS 1.1 and 1.2 volumes that Windows made larger than about 4.6 TiB.

## Release gate

Passed, with the exceptions named here. The full gate ran on 2027-01-01 and
2027-01-02 on c7e2847. After that only documents and the expectations of three
tests changed, see "checks".

- write: 705 of 705 steps passed: both drivers and the core, cuts at every
  write, random sequences with power cuts, and ReFS 1.1 and 1.2.
- checks: 49 of 54 steps passed at first. Three of the others were tests of
  ours that still expected a refusal, or an older list of facts, where this
  version does what was asked; corrected, they passed. In the lab volumes on
  the kernel that checks memory use (KASAN), one of twelve groups ran into its
  time limit while other work shared the machine, and passed when it ran again
  (one of its two VMs twice, because the scripts around it had stopped). The
  speed of reading was measured too low for the same reason, and passed when it
  was measured alone.
- Storage Spaces: reading and writing passed. Writing stopped at first in two
  steps: a helper program was not built yet, and the KASAN kernel was slowed
  down by other work until a watchdog of the test ended it. Both passed when
  they ran again.
- refs-upgrade: passed.
- Fuzzing: segments 1 to 4, 4.1 billion runs, no findings.
- Windows sample: 74 of 74 volumes, all but two of them written by this version
  (the two by an earlier beta), were read, checked, changed and mounted again
  by the Windows that knows them: Server 2012, 2012 R2, 2016, 2019, 2022 and
  2025. With them are volumes for what is new: names replaced in another case
  (7), files with extended attributes under every name (2), and folders moved
  and renamed in one step (6). On one Server 2016 pool the integrity scan
  reports the error it also reports on the same pool before we write to it.
- Windows and Linux writing to the same volume in turn, with `refs-fuse`: 11
  rounds each on ReFS 3.4 and 3.7 passed. On 3.14, nine rounds passed; in the
  next one Windows had no room for the snapshot that its leak check needs, so
  that check gave no result. Checked again later, the volume had no leaks and
  no errors, and three more rounds from that state passed, each with the leak
  check.
- Speed: measured alone on a quiet machine. Reading is not slower than in
  1.5.0, whose figures are the baseline; writing is within its bounds.

# linux-refs 2.0.0-beta9 release notes (pre-release)

Release date: 2027-01-01. Release gate: passed, in a shorter form, see below.

The ninth pre-release of the 2.x line. New is making ReFS 1.1 and 1.2 volumes.
**Which version to use:** the 1.6.x series stays the recommended, read-only
version. 2.0.x is a beta; writing, making and repairing volumes are **beta**
too. Use them only on disks and images you can afford to lose.

## Changed since 2.0.0-beta8

- **`mkfs.refs` makes ReFS 1.1 and 1.2 volumes** (`-V 1.1`, `-V 1.2`), for
  Windows Server 2012 and 2012 R2: from 512 MiB to about 230 TiB, with 512 or
  4096-byte sectors, a label and integrity (`-I`). Up to 40 GiB every block is
  as Windows' own format writes it, but for the order of the entries in a page;
  on larger volumes Windows itself varies some places, and ours follow the same
  rules. Windows Server 2012 and 2012 R2 read, wrote and mounted again 16 of
  them, from 512 MiB to 5 TiB and with 4096-byte sectors.
  For newer Windows use 3.4 or later; the tool says so.

## Known limitations

- **The faults named under "Known limitations" of 2.0.0-beta8 (below) are in
  this version too**, as the drivers did not change. All four are corrected in
  2.0.0-beta10:
  - the kernel driver can, in a rare case, write data into the wrong file when
    names of a hard-linked file are deleted and used again while a program has
    it open;
  - a full disk stops the writer on ReFS 3.1 to 3.3;
  - full parts of 64 MiB are marked as if they held no file data on ReFS 3.7
    and 3.14;
  - `refs-fuse` can stop writing when it deletes or shrinks a file in such a
    part after Windows deleted something there. The volume stays in order; the
    changes of the last seconds are lost.
- **`fsck.refs` and `refs-info --check --strict` report an error that is none
  (S7, "table 0xc holds a reserve of ...") on ReFS 1.1 and 1.2 volumes that
  Windows made larger than about 4.6 TiB** (seen at 5 TiB; also in
  2.0.0-beta8). Ignore it: nothing is wrong, `--repair` writes nothing, and
  reading and writing work. Corrected in 2.0.0-beta10.
- The other limitations of 2.0.0-beta8 still apply.

## Release gate

Passed, in the shorter form agreed for this version: apart from its version
number the driver is the one of 2.0.0-beta8, whose full gate is described
below. It ran on 2026-12-31 and 2027-01-01.

- 42 new volumes: every version `mkfs.refs` makes, 4 KiB and 64 KiB clusters,
  three sizes up to 2 TiB. 30 were filled with `refs-fuse`, checked and read
  back. The other 12, of ReFS 3.1 to 3.3, ran into the limit named under
  "Known limitations" of 2.0.0-beta8; they were refused with a message and
  stayed without errors.
- New 1.1 and 1.2 volumes in Windows Server 2012 and 2012 R2: 16 of 16, four of
  them of 5 TiB, were read, written and mounted again without an error. Two
  volumes of 5 TiB that Windows formatted itself have the same fixed places and
  the same form of the tables; a reserved area is 64 KiB larger there than on
  ours, which Windows accepts.
- The kernel driver on ten new 1.1 and 1.2 volumes, with 40 power cuts each, on
  6.18.71 with memory checks (KASAN): passed.
- The test suite, the lab volumes, log replay, and damage and repair with
  `fsck.refs`: passed, as did six kernel builds (6.18, 7.0, 7.3 and 7.4).
- Fuzzing the options of `mkfs.refs` and the places it works out: 93 million
  runs, no findings. At first the fuzzer itself stopped, because it did not
  know ReFS 1.1 and 1.2 yet.

# linux-refs 2.0.0-beta8 release notes (pre-release)

Release date: 2027-01-01. Release gate: passed, with the exceptions named below.

The eighth pre-release of the 2.x line (release 2.7 of the plan). New is
`fsck.refs`, which checks a ReFS volume and repairs it.
**Which version to use:** the 1.6.x series stays the recommended, read-only
version. 2.0.x is a beta; writing and repairing are **beta** too. Back up the
volume or image first, and use them only on disks and images you can afford
to lose.

**If you wrote to a ReFS 3.14 volume with 2.0.0-beta2 to beta7, let this
version change something on it before you use it in Windows again.** Windows
Server 2025 can refuse such a volume for good after a change there, such as
adding or deleting a file. Mount it read-write once with this version and make
or delete one file, or run `fsck.refs --repair`. The same goes for a ReFS 3.14
volume that `mkfs.refs` of those versions made. More is under "Fixed".

## Changed since 2.0.0-beta7

- **`fsck.refs` checks and repairs ReFS volumes** (experimental): 1.1, 1.2, 3.1
  to 3.4, 3.7 and 3.14. The volume must not be mounted.
  - **Without options it only checks** and writes nothing. It says what each
    kind of damage means for your files.
  - **`--repair` repairs damage that has one right answer:** a bad copy of
    the superblock, a checkpoint, a table or the boot sector, lost space,
    wrong counts, and wrong sizes or numbers of names in the records of
    files. Which kinds are switched on for which version is in USAGE,
    "fsck.refs": only those Windows accepted. Repaired volumes of every
    version were read, written and mounted again by the Windows that made
    them.
  - **It never deletes a file or guesses.** Damaged folders and file records
    that cannot be calculated are reported only.
  - **An undo file** keeps the old content of every changed block; `--undo`
    takes the repair back, as long as the volume was not used in between.
  - **A volume that was not shut down cleanly** gets its log replayed first,
    after a question.
- **`refs-info --check --strict` checks the counters of the containers on ReFS
  3.4** too, as it did on 3.1 to 3.3.

## Fixed since 2.0.0-beta7

- **Windows Server 2025 could refuse a ReFS 3.14 volume that linux-refs wrote
  to** (both drivers, 2.0.0-beta2 to beta7). The drivers stored a wrong limit
  in the table of free space when that table grew over more than one page,
  which happens on nearly every volume larger than about 1 GiB. Windows mounted
  the volume. When it then changed a part of 64 MiB that was completely full or
  completely empty and lay at such a limit, it stopped saving changes, and
  every later mount failed with "The device is not in a valid state to perform
  this request". Adding or deleting files was enough, also on a volume that was
  less than half full.
  - **Your volume is corrected by itself** with the first change this version
    makes at a read-write mount; with very little room in the table that takes
    several commits. `fsck.refs --repair` corrects it too, and
    `refs-info --check --strict` reports the wrong limits until then. Windows
    changed and mounted corrected volumes without trouble.
  - The same limits were wrong on every ReFS 3.x version, and all are
    corrected. Windows Server 2019 uses such a 3.4 volume without an error, but
    **when Windows Server 2022 or 2025 upgrades it, the upgrade fails and every
    later mount too** (found on 2027-01-02, after 2.0.0-beta10). Corrected
    before the upgrade, the volume passed on both. After the failed upgrade
    `fsck.refs` cannot repair it; a read-only mount still shows the files.
  - **If Windows already refuses the volume**, mount it read-write with this
    version, or run `fsck.refs --repair`: both finish the changes Windows could
    not save, from its redo log. Make a copy of the volume first. A read-only
    mount shows the state before those changes; `-o ro,replay` shows them too.
- **Changes Windows had not finished could be overwritten** (both drivers,
  2.0.0-beta2 to beta7, ReFS 3.x). A volume can be marked as shut down cleanly
  while its redo log still holds changes, as in the fault above. A read-write
  mount took it for clean. Now it counts as not shut down cleanly, as in
  Windows: a read-write mount and `fsck.refs --repair` replay the log first, and
  a mount warns about it.
- **Reserving a large file in one step could stop the mount on ReFS 3.14**
  (both drivers). When the first change to a new file needed more than 138
  separate pieces of free space, it failed with an I/O error; the mount could
  only be read from then on, and the changes since the last commit were lost.
  This was `fallocate` or `truncate` to more than about 6 GB, or a write on a
  nearly full, scattered volume.
- **Deleting files could fail on ReFS 3.7 and 3.14 volumes that Windows had filled
  for a large part** (both drivers, 2.0.0-beta2 to beta7). Windows writes several
  completely full parts of 64 MiB as one entry in the table of free space, and
  the drivers could not free anything inside such an entry. refs-fuse gave an
  I/O error; the kernel driver would have failed at the next commit. The mount
  could only be read from then on, and the changes since the last commit were
  lost; the volume itself stayed intact. (With 64 KiB clusters the kernel driver
  could have written an entry that is not valid. That was seen in a unit test
  only: Windows made no such entries on the 64 KiB volumes tested.)
- **Deleting a file with data in the last 64 MiB of the volume failed** in the same
  way (both drivers, 2.0.0-beta2 to beta7, ReFS 3.4, 3.7 and 3.14). Windows uses
  that part when the rest is full.
- **A change could fail when it freed a page in a part of 64 MiB that was completely
  full of metadata pages** (both drivers, ReFS 3.7 and 3.14). The mount could only
  be read from then on; the changes since the last commit were lost.
- **Writing could stop on ReFS 3.14 volumes with compressed files** (both
  drivers, 2.0.0-beta5 to beta7). When one commit gave back the space of
  compressed data and also filled or emptied a part of the volume, it failed
  with an I/O error. The mount could only be read from then on, and the
  changes since the last commit were lost; what had been committed before
  stayed intact. The volume is not damaged by it.
- **Deleting or shrinking a large file with refs-fuse was very slow**
  (2.0.0-beta2 to beta7): a file of 1 GB took about 19 seconds to delete. Now
  it takes 0.02 seconds.
- **ReFS 3.14 volumes on which Windows' `refsutil leak /a` repaired something
  can be written now.** They were mounted
  read-only, because Windows marks them with a flag the writer did not know.
  The flag is kept.
- **`refs-info --check --strict` reported lost space that was in use**, on
  volumes where the table of parent folders misses a folder. The files of that
  folder were not counted. No released tool gives such space back, so nothing
  was lost.
- **`refs-info --check --strict` reported an error that is none** (S13) on some
  ReFS 3.4 volumes that a newer Windows had mounted.

## Known limitations

- **The kernel driver can write data into the wrong file in a rare case**
  (2.0.0-beta2 to beta8, ReFS 3.7 and 3.14; found after this version was
  frozen, corrected in 2.0.0-beta10). It needs a file with three or more names
  (hard links) that a program keeps open: the name it was opened by is deleted
  and a new file gets that name, then another of the old names is deleted.
  What the program writes after that can end up in the new file. Until then, do
  not delete and reuse names of a hard-linked file while a program has it open
  for writing, or write with `refs-fuse`, which refuses the new file.
- **A full disk stops the writer on ReFS 3.1 to 3.3** (2.0.0-beta4 to beta8):
  growing a file beyond the free space gives an I/O error, and the mount can
  only be read from then on. The volume itself stays in order, but the changes
  of the last seconds, since the last commit, are lost. Mount it again to go
  on. Corrected in 2.0.0-beta10.
- **Many new volumes of ReFS 3.1 to 3.3 take few files from this driver, or
  none**: it writes metadata only in the part Windows' format reserves for it,
  and answers "No space left on device" when that is full. Windows does not
  have this limit.
- **Full parts of 64 MiB are marked as if they held no file data** (2.0.0-beta2
  to beta8, ReFS 3.7 and 3.14). Windows does not compact or compress those
  parts. Corrected in 2.0.0-beta10.
- **`refs-fuse` can stop writing on such a volume** (2.0.0-beta2 to beta8). When
  Windows has deleted something in a marked part after us, deleting or
  shrinking a file there with `refs-fuse` gives an I/O error, and the mount can
  only be read from then on. The cause is a check of our own that is too strict.
  The volume stays in order, but the changes since the last commit, the last
  seconds, are lost. The kernel driver does not have this check, so delete the
  file with that, or in Windows. Corrected in 2.0.0-beta10.
- `fsck.refs` repairs raw images and devices only; VHD, VHDX and qcow2 images
  are checked.
- **`fsck.refs` does not repair a damaged table together with wrong data on
  free space**: the table hides who owns which clusters. The volume stays as
  it is, and the report names both.
- **A ReFS 1.x volume with an active change journal that was not shut down
  cleanly** is not repaired. Let Windows mount it once.
- The limitations of 2.0.0-beta7 (below) still apply, except those listed as
  fixed above.

## Release gate

Passed (spec 039 and the gate of releases 2.3 to 2.7), with the exceptions
named here. The gate ran on 2026-12-31 on 2bca7c6 and 9db6f73. Between the
two, one thing changed in the driver, the FUSE driver and the tools: a memory
leak of 8 KiB when a volume with a damaged log is opened. After 9db6f73 only
documents changed.

- write (on 2bca7c6): 702 of 703 steps passed. In the last one, 280 of 281
  random sequences passed; the checking script stopped on the other one. With
  the script corrected, the recorded run is clean.
- checks (on 2bca7c6): 51 of 53 steps passed. Two failed because other tests
  shared the machine: the test kernel stopped twice at a time limit in a slow
  unit test, and the speed of reading was measured too low. Both passed when
  they ran again alone.
- On 9db6f73 again: `make test`, the kernel driver's write test and every lab
  volume, the last two on a kernel that checks memory use (KASAN): passed. Two
  of the twelve groups of lab volumes stopped at time limits of the tests while
  other work shared the machine, and passed when they ran again.
- Storage Spaces, reading: one step stopped at the same time limit, which also
  kept the last step from starting. Both ran by hand with more time: 39 of 39
  volumes on each kernel, no failures. Reading and writing: passed.
- refs-upgrade: passed, no findings.
- Fuzzing: segments 1 to 4 passed, no findings. In segment 1 the writer fuzzer
  failed at first, because one of its starting volumes was made by an older
  `mkfs.refs` and had the wrong limits that this version corrects; with a new
  volume it passed. The segments ran for the full time, but most fuzzers made
  fewer runs than for 2.0.0-beta7 (54 to 112 % per fuzzer), because they shared
  the machine.
- Windows sample, short form: 58 of 58 volumes written by this version were
  read, checked, changed and mounted again by the Windows that knows them:
  Server 2012, 2012 R2, 2016, 2019, 2022 and 2025. On one Server 2016 pool the
  integrity scan repaired 0x3000 bytes, as it does on the same pool before we
  write to it.
- Windows and Linux writing to the same volume in turn, new in this gate, with
  `refs-fuse`: 11 rounds each on ReFS 3.4, 3.7 and 3.14. 3.4 passed as it is.
  On 3.7 and 3.14, `refs-fuse` stopped writing in the fifth round (see "Known
  limitations"; 2.0.0-beta7 stops at the same place on the 3.7 volume). The
  volumes were in order. From that round on, the test ran with a build without
  the check that is too strict, and all rounds passed.
- Speed: measured in turn with 2.0.0-beta7 on a quiet machine. Reading, and
  writing with the kernel driver and `refs-fuse`, are as fast as before.
  Mounting takes up to about one millisecond longer.

# linux-refs 2.0.0-beta7 release notes (pre-release)

Release date: 2026-12-31. Release gate: passed, with the exceptions named
under "Release gate" at the end of this section.

The seventh pre-release of the 2.x line (release 2.6 of the plan). New is
writing to ReFS 1.1 and 1.2.
**Which version to use:** the 1.6.x series stays the recommended, read-only
version, and it is now the long-term-support series: 1.5.x gets no more
fixes, and 1.6.x reads everything it reads. 2.0.x is a beta;
writing is **beta** too. Back up the volume or image first, use writing
only on disks and images you can afford to lose, and keep the copy until
Windows has mounted the result.

**Warning: do not use a ReFS 3.14 volume in Windows any more after this
version, or an older beta, wrote to it.** Windows Server 2025 can refuse the
volume for good after a change there, such as deleting a single file. How full
the volume is does not matter. 2.0.0-beta8 corrects these volumes; wait with
Windows until then.

**Warning: do not write to a ReFS 3.x volume that Windows filled for a large
part**, with this version or an older beta. Deleting a file can fail there; the
mount then stops writing and your last changes are lost. This is fixed in
2.0.0-beta8. More on both is under "Known limitations".

**If you write with 2.0.0-beta6 or an older beta, update.** Three faults can
cost you data; the details are under "Fixed":

- **Nearly full volumes:** your last changes can be lost, also files that were
  already accepted as written. Until you have updated, keep much more space
  free than you are about to write.
- **Volumes upgraded with `refs-upgrade` from ReFS 3.4:** after a few older
  files or folders are deleted, writing stops and the changes since the last
  commit are lost. This version corrects such a volume by itself at a
  read-write mount; you do not have to do anything.
- **A new file with the name of one just deleted** can get the old data
  (kernel driver only, and only while a program holds the deleted file by an
  `O_PATH` descriptor, which is uncommon).

## Changed since 2.0.0-beta6

- **Writing to ReFS 1.1 and 1.2** (Windows Server 2012 and 2012 R2), with the
  kernel driver and refs-fuse, `-o rw` as for the other versions. Files and
  folders can be made, changed, renamed, moved and deleted; sparse files,
  files with integrity streams, named streams (1.2 only) and volumes with an
  active change journal are covered. The volume keeps its version. What is
  refused is under "Known limitations"; more is in USAGE, "Writing to ReFS
  1.1 and 1.2".
  - **Before the first writable mount, run `refs-info --check --strict` on
    the volume**, and mount it read-write only when it reports no errors. A
    mount does not look for every kind of damage that writing could make
    worse.
  - **A volume that was not shut down cleanly** is written on from its last
    checkpoint, when that is intact and no change journal is active. These
    versions have no redo log, so changes after that checkpoint are lost, as
    in Windows. The mount first reads all file system structures, which takes
    time on a large volume. With an active change journal such a volume stays
    read-only until Windows has mounted it once.
- **Long folder names on ReFS 3.3, 3.4 and 3.7.** Folder names can have up to
  255 characters, as in Windows. Before, making or renaming a folder failed
  with "Argument list too long" (`E2BIG`) from about 52 characters on 3.3 and
  3.4, from 97 on 3.7, and from about 55 on a 3.7 volume that was 3.4 before.
  Files were not affected.
- **`refs-info --check --strict` checks ReFS 1.1 and 1.2** too, down to the
  owner of every cluster. Only errors count: Windows itself leaves some things
  behind on these versions that the check reports as a warning. One is a row
  count of table 0x2 that is too low, after a folder was made and removed
  shortly after. It does no harm, and linux-refs stores the right number with
  its first change. On every version the check now also warns about two names
  in one folder that differ only in upper and lower case.
- **`refs-usn` lists the change journal of ReFS 1.1 and 1.2.**
- **Tested on newer kernels:** the write tests of the kernel driver now also
  run on Linux 6.18.71 and 7.3.11, the current versions of both long-term
  series, and on 7.4.
- **ReFS 1.1 and 1.2 on disks with 4096-byte sectors** are no longer refused,
  for reading and for writing. This was tried on volumes made by Windows Server
  2012 and 2012 R2, which also read and went on writing to what refs-fuse had
  written there.
- **refs-fuse, read-write mounts: looking up names takes longer**, the price
  of finding names in another case (below). 10,000 `stat` calls three folders
  deep take 0.6 to 0.8 s instead of 0.03 s, `ls -l` of those files 0.55 s
  instead of 0.14 s. Read-only mounts and the kernel driver are as fast as
  before.

## Fixed since 2.0.0-beta6

"All betas" below means 2.0.0-beta2 to beta6, whose drivers can write.

### Lost or wrong data

- **Data loss on a nearly full volume** (all betas, ReFS 3.x). The driver
  accepted changes there was no room for. Later writing stopped with an I/O
  error, the mount could only be read from then on, and everything since the
  last commit was lost; what had been committed before stayed intact. There
  were two causes:
  - Kernel driver: it counted the bytes to be written, not the clusters they
    need. With 64 KiB clusters, 1,000 files of 3,500 bytes counted as 4 MiB
    but take 64 MiB.
  - Kernel driver and refs-fuse: a file made much larger in one step
    (`truncate`, `fallocate`, or a write far past its end) was not checked
    against the free space.

  Now both fail with "No space left on device" (`ENOSPC`) before anything
  changes, and the mount goes on writing.
- **Old data in a new file with the same name** (kernel driver, all betas,
  ReFS 3.x). A file was deleted before its data had reached the disk (that
  takes some seconds), a program still held it by an `O_PATH` descriptor, and
  a new file got its name: the old data were then written into the new file.
  Now they go with the deleted file. refs-fuse is not affected.
- **A program that held a deleted file or folder could change the new one with
  that name** (both drivers, all betas), for example a shell whose current
  folder was removed and made again. A change of permissions, times or
  attributes reached the new one, and refs-fuse also showed the details of the
  new one for the old one. Now such a change fails.
- **Wrong content on mounted ReFS 1.1 and 1.2 volumes** (both drivers, every
  release since 1.2.0 except 1.6.2). After a file was moved to another folder,
  it and a file of that folder could be taken for the same file: the mount
  showed the content of one under both names, without an error. `refs-cat` and
  `refs-extract` always gave the right content.
- **Wrong file times after `cp -p`, `tar` and `rsync`** (kernel driver, all
  betas, every ReFS version). A time set right after writing a file was
  replaced a moment later by the current time. Copies got the time of the
  copy, and `rsync` saw them as changed at its next run. The contents were
  right.

### Volumes upgraded with `refs-upgrade` or by Windows

- **Writing stopped on a volume upgraded with `refs-upgrade`** (upgraded with
  2.0.0-beta3 to beta6 from ReFS 3.4 to 3.7 or 3.14). `refs-upgrade` stored a
  wrong number of metadata clusters for some parts of the volume. After a few
  deletes of older files or folders the drivers took that for damage: the
  delete failed with an I/O error, the mount could only be read from then on,
  and the changes since the last commit were lost.
  - **Your volume is corrected by itself.** The drivers find the wrong numbers
    at a read-write mount and store the right ones with the first change.
    Until then `refs-info --check --strict` reports them as a warning.
  - `refs-upgrade` now stores the number Windows stores.
  - Reading was never affected, and volumes Windows upgraded do not have this
    fault.
- **Removing a folder could fail with an I/O error** (both drivers, volumes
  `refs-upgrade` upgraded from ReFS 3.4), when it was the first change after a
  commit and the folder was still in the form of the old version. Nothing was
  lost.
- **Folders from before an upgrade:** junctions made before an upgrade to
  ReFS 3.14 can be renamed and moved, and folders with long names from ReFS
  3.4 can be changed on 3.7.

### Files and names that were not found or not readable

- **Fragmented files on ReFS 1.1 and 1.2 that were moved to another folder
  could not be opened** (the tools and both drivers; every release since
  1.2.0, also 1.6.2 and 1.5.4). They were reported as damaged although
  nothing was wrong with them.
- **Named streams on ReFS 1.2 that were made longer without writing to them**
  could not be read ("Operation not supported"). The part never written now
  reads as zeros, as in Windows.
- **Names typed in another case than they are stored:**
  - Reading (the tools and both drivers, every ReFS version, every release
    except 1.6.2): in some larger folders such a name was not found, or the
    lookup reported a damaged volume. The exact name always worked.
  - Writing (both drivers, all betas): a second name that differs only in case
    could be made in one folder, for example `Abc` and then `aBC`, which
    Windows does not allow; and in some larger folders an existing name could
    not be deleted, renamed or linked. To find such pairs on a volume a beta
    has written, run `refs-info --check --strict`.
  - refs-fuse (all betas): after `rm FILE.TXT` the name `file.txt` could still
    be found for up to a day, and after `mv A.TXT b.txt` the old name `a.txt`
    still read the moved file. The volume itself was right.
  - Kernel driver (all betas): `mv from.txt To.txt` replaced an existing
    `to.txt` or was refused, depending on what had been looked up before; and
    a new file could get the spelling of an earlier lookup. Now a target in
    another case is always refused (`EOPNOTSUPP`), as in refs-fuse.

### Errors and free space

- **The I/O error is reported when the disk fails** (both drivers, every ReFS
  version they write). When a change found too little room, the driver first
  wrote out the earlier changes to get space back. If the disk failed at that
  moment, the program was told that the volume was full, although the mount
  had stopped writing. Now it gets `EIO`.
- **"Device or resource busy" (`EBUSY`) right after closing a file**
  (refs-fuse, all betas). Renaming a file over one that had just been closed,
  as many programs do when they save, failed about once in 1,000 times. The
  rename now waits up to half a second for the close. A target that stays open
  is refused as before.
- **`df` showed free space nobody can use** (both drivers, all betas, ReFS
  3.x): on a full volume 64 to 89 MiB (volume of 2 GiB) or 7 to 25 MiB (10
  GiB). It now shows 0 where writing is refused. How much can be written has
  not changed.

## Known limitations

- **Writing to ReFS 1.1 and 1.2** refuses the following. Nothing is changed
  then, and the mount goes on writing. The full list is in USAGE, "Writing to
  ReFS 1.1 and 1.2":
  - hard links (`EPERM`); new symbolic links, FIFOs, sockets and device
    nodes; setting or removing reparse points and Windows' extended
    attributes (`EOPNOTSUPP`). Existing links and junctions can be renamed,
    moved and deleted;
  - named streams on 1.1 (`EOPNOTSUPP`; Windows Server 2012 has none), on
    1.2 named streams of folders (`EOPNOTSUPP`) and named streams over 128 KiB
    (`EFBIG`);
  - files with integrity streams over about 12 MiB, and files in more than
    about 300 pieces (`EFBIG`); holes, zeroed ranges and named streams in
    files with integrity streams, and turning integrity streams on or off
    (`EOPNOTSUPP`);
  - on 1.2, new file and folder names with one of 113 mostly rare lower-case
    letters (`EINVAL`): Windows Server 2012 R2 lists such names but cannot
    open many of them.
- **ReFS 1.1 and 1.2 volumes that are not mounted read-write:** a 1.1 volume
  that a newer Windows has written to, and a volume that was not shut down
  cleanly when it has an active change journal or its last checkpoint is
  damaged. They can still be mounted read-only. `mkfs.refs` and `refs-upgrade`
  do not handle 1.1 and 1.2.
- **Windows keeps a part of a 1.x volume free**, and so does the writer:
  about 134 MiB, or about 415 MiB on 1.2 volumes over 704 MiB. `df` does not
  count it, and a write that needs it fails with `ENOSPC`.
- **After an upgrade to ReFS 3.7 or 3.14, Windows may not be able to read some
  files while the disk is read-only.** This concerns files Windows has not
  opened since the upgrade. Windows Server 2022 (3.7) reports error 793 ("The
  volume repair was not successful"), Windows Server 2025 (3.14) error 2 ("The
  system cannot find the file specified").
  - No data is damaged, and Windows' own upgrade does the same. linux-refs
    reads these files.
  - To prevent it, attach the disk writable in Windows once and open every
    file there. Mounting the volume is not enough by itself. After that
    Windows also reads the files from a read-only disk.
  - This was tested on volumes upgraded from 3.4, by `refs-upgrade` and by
    Windows. It applies to volumes from every `refs-upgrade` since
    2.0.0-beta3.
  - `refs-upgrade` now ends with a warning about this, and `refs-info --check
    --strict` says how many files and folders have not been converted yet.
- **ReFS 3.14: linux-refs can show an older change time for a folder that
  Windows renamed.** Windows stores the time of the rename in another place
  than the one linux-refs reads. Only the change time (`ctime`) of the folder
  differs from what Windows shows; nothing is damaged.
- **ReFS 3.x: a folder cannot move and get a new name in one step.**
  `mv a/dir b/other` fails with `EOPNOTSUPP`; use `mv a/dir b/dir` and then
  `mv b/dir b/other`. Files can.
- **Renaming over an existing file**, or on ReFS 1.1 and 1.2 over an empty
  folder, works only when its name is given in the upper and lower case it is
  stored in (`EOPNOTSUPP` otherwise).
- **Windows can refuse a ReFS 3.14 volume that linux-refs wrote to** (both
  drivers, 2.0.0-beta2 to beta7). The drivers store a wrong limit in the table
  of free space when they divide a page of that table, which happens on nearly
  every volume larger than about 1 GiB. Windows Server 2025 mounts the volume.
  When it then changes a part of 64 MiB that is completely full or completely
  empty and lies at such a limit, it stops saving changes, and every later
  mount fails with "The device is not in a valid state to perform this
  request".
  - **What to do:** do not write to such a volume in Windows; attach the disk
    read-only if you have to read it there. 2.0.0-beta8 corrects the volume
    with its first change to it.
  - **If Windows already refuses the volume**, mount it in Linux with `-o ro`
    and copy off your files. What Windows changed last may be missing. Do not
    mount it read-write with this version: Windows left changes in the redo
    log, and this version does not notice them.
  - The same limits are wrong on the other ReFS 3.x versions. Tests with
    Windows Server 2019 (3.4) and 2022 (3.7) did not show the failure, but it
    can probably happen there too.
- **Deleting files can fail on ReFS 3.x volumes that Windows filled for a large
  part** (both drivers, 2.0.0-beta2 to beta7). There are two cases:
  - On ReFS 3.7 and 3.14 Windows writes several completely full parts of 64 MiB
    as one entry in the table of free space. The drivers cannot free anything
    inside such an entry. This was seen on volumes that were about half full.
  - When a volume is nearly full, Windows also uses its last 64 MiB. The drivers
    cannot free file data there (ReFS 3.4, 3.7 and 3.14).

  refs-fuse gives an I/O error; the kernel driver can fail a little later, when
  it saves the changes. The mount can only be read from then on, and the changes
  since the last commit (normally a few seconds) are lost. In the tests with
  refs-fuse the volume itself stayed intact. With 64 KiB clusters the kernel
  driver could write a damaged entry; this was seen in a unit test only. Shrinking
  and overwriting files can fail in the same way. Until 2.0.0-beta8, do not
  write to such volumes.
- **Reserving a large file in one step can stop the mount on ReFS 3.14** (both
  drivers). When the first change to a new file needs more than 138 separate
  pieces of free space, it fails with an I/O error; the mount can only be read
  from then on, and the changes since the last commit are lost. This is
  `fallocate` or `truncate` to more than about 6 GB, or a write on a nearly
  full, scattered volume. Copying a large file works. Fixed in 2.0.0-beta8.
- **Writing can stop on ReFS 3.14 volumes with compressed files** (both
  drivers, since 2.0.0-beta5). When one commit gives back the space of
  compressed data and also fills or empties a part of the volume, it fails
  with an I/O error. The mount can only be read from then on, and the changes
  since the last commit are lost; what was committed before stays intact. The
  fix comes in 2.0.0-beta8; until then, do not write to such volumes.
- **ReFS 3.14 volumes on which Windows' `refsutil leak /a` repaired something**
  are mounted read-only. Windows marks these volumes with a flag this version
  does not know. Reading works as usual, and nothing is damaged. A fix is
  planned.
- The limitations of 2.0.0-beta6 (below) on `refs-efs restore`, on turning
  integrity streams on for large files and on Storage Spaces still apply.

## Release gate

Passed (spec 039 and the gate of releases 2.3 to 2.6), with the exceptions
named here. The gate ran on 25fa280 from 2026-12-30 to 2026-12-31. After
it only documents and four test scripts or lists changed; the driver, the
FUSE driver and the tools are the tested ones.

- write: 701 of 702 steps passed. One test that kills the machine in the
  middle of its work failed because the machine had finished before the
  kill came. The same step passed when it ran again.
- checks: 46 steps passed, 4 failed on the tests themselves: a new
  version of ShellCheck objected to `cp -r` in two test scripts, which
  stopped `make test` and the two integration tests that start with it,
  and two expected refusals were out of date (reparse points on folders,
  which this version may change). With the tests corrected all four
  passed, on the same driver code. Windows Server read the two volumes
  of the last point without an error.
- Storage Spaces, reading and writing: passed 2026-12-30.
- refs-upgrade: passed 2026-12-30, no findings.
- Windows sample, short form, 2026-12-30: Windows Server 2012, 2012 R2,
  2016, 2019, 2022 and 2025 together read 58 of 58 images correctly: the
  9 Storage Spaces pools the gate had written, 8 volumes after the write
  tests and 41 images of simulated power cuts (29 of ReFS 3.4, 3.7 and
  3.14, 12 of 1.1 and 1.2). Not done before this release: the rest of
  the usual 10 % of the power-cut images, and power cuts and error cases
  on mirror spaces checked by Windows. The sample did not show the two
  faults of the warnings above; they turned up in other tests.
- Fuzzing: segments 1 and 2 passed 2026-12-30, segments 3 and 4
  2026-12-31, no findings. They ran for the full time but most fuzzers
  made fewer runs than for 2.0.0-beta6 (67 to 105 % per fuzzer), because
  other work shared the machine and the writer fuzzer now also covers
  1.1 and 1.2.

# linux-refs 2.0.0-beta6 release notes (pre-release)

Release date: 2026-12-24. Release gate: passed (spec 039 and the gate of
releases 2.3 to 2.5), with linux-storage-spaces 2.0.0-beta1 and the
exceptions named here. The gate ran on 2d4d30a on the branch beta6-dev:

- write: passed 2026-12-22. The steps without the kernel driver are from
  the run of 13:19; the 285 kernel steps, the write speed and its baseline
  from the run of 17:33. The first run had booted test kernels with the
  driver of 2.0.0-beta5, so these steps ran again on kernels built from
  2d4d30a. Two journal steps had failed on files left by a stopped run and
  passed from an empty folder.
- checks: 2026-12-22, 39 of 40 steps passed. The style check failed on
  comments and line lengths; the release commit fixes them, the style
  check passes there, and the compiled programs and module are identical
  to 2d4d30a's apart from debug information. After it only documents,
  the write-speed baseline and test scripts changed (tests that need
  files the public source does not have are now skipped there). Two
  tests that had been skipped because their images were missing ran
  separately and passed.
- Storage Spaces: reading and writing, passed 2026-12-22. The kernel step
  of the read part ran again on the kernels built from 2d4d30a, for the
  same reason as in the write part.
- refs-upgrade: passed 2026-12-23, no findings.
- Windows sample, short form, 2026-12-23: Windows read 39 of 39 images
  correctly: the 9 Storage Spaces pools the gate had written (see "Tested
  on Storage Spaces" below), 6 volumes of the writer fuzzer and 24 images
  of simulated power cuts (ReFS 3.4, 3.7 and 3.14). Not done before this
  release: the rest of the usual 10 % of the power-cut images, the
  Windows round trips of the write part, and power cuts and error cases
  on mirror spaces checked by Windows.
- Fuzzing: segment 1 passed 2026-12-23 (every harness without findings;
  its writer fuzzer ran again because 26 of its 37 seed volumes had been
  missing, no failures); segments 2 and 4 passed 2026-12-23 and segment 3
  2026-12-24, no findings. Segments 2 and 3 ran for the full time but
  made fewer runs than for 2.0.0-beta5 (75 to 94 % and 66 to 96 % per
  fuzzer), because other work shared the machine.

The write part used replacement seed images for six volumes made by
`mkfs.refs` and two volumes upgraded by Windows, because the originals had
been deleted by mistake: the same versions and cluster sizes. The step
that uses the upgraded volumes ran again on the original lab images.

The sixth pre-release of the 2.x line (release 2.5 of the plan).
**Which version to use:** the 1.6.x series (or the long-term-support
1.5.x series) stays the recommended, read-only version. 2.0.x is a beta;
writing is **beta** too. Back up the volume or image first, use writing
only on disks and images you can afford to lose, and keep the copy until
Windows has mounted the result.

## Changed since 2.0.0-beta5

- **ReFS on Storage Spaces can be written (experimental).** With the
  separate project linux-storage-spaces 2.0.0-beta1 or later, a ReFS
  volume on a simple space or on a two- or three-way mirror space (one
  column) set up read-write (`sspaces-setup --read-write` with the
  `dm-sspaces` target, or `sspaces-export --read-write` over nbd) is
  mounted read-write by the kernel driver and by `refs-fuse`, and
  written exactly as on a plain disk. linux-storage-spaces writes every
  copy of a mirror and keeps its dirty region table; linux-refs has no
  Storage Spaces code. See "Writing" in USAGE, "ReFS on Storage Spaces".
  linux-storage-spaces is optional: it is needed only to write ReFS on a
  Storage Spaces space; plain disks and images need nothing else.
- **Linux 7.4 is supported.** 2.0.0-beta5 had preliminary support for
  the 7.4 series, built against a release candidate. The module is now
  checked against Linux 7.4 final: it builds without warnings (W=1), and
  the read tests, the write tests, the per-copy reads and the read-write
  refusals pass on it.
- **Windows' own volumes on mirror and parity spaces.** Windows keeps
  ReFS's integrity state on there, which shows in the checkpoint flags:
  0x2680 on ReFS 3.14 and 0x0 on 3.4 and 3.7 (0x2682 and 0x2 elsewhere).
  The writer and the log replay take these volumes and keep the flags as
  found. Up to 2.0.0-beta5 they were refused for writing and for replay.
- **Reading a mirror's good copy (per-copy reads).** With
  linux-storage-spaces' per-copy views (`--copy-views`), named with the
  new mount option `copy=` (the kernel driver and `refs-fuse`, two or
  three times in copy order), a metadata page or integrity data that
  fails to read or to verify is read from every copy, served from one
  that verifies, and reported with each copy's result. Nothing is ever
  written back: repair stays the administrator's choice
  (`--compare-copies --source-copy N` of linux-storage-spaces, or
  Windows). `refs-info --check --copy` reports the same per copy, offline.
- **The refusal of Storage Spaces is gone.** Writing is refused only on a
  device that cannot be written, with the message "read-only device (a
  Storage Spaces space set up without --read-write is read-only)"; the
  same in `refs-upgrade`.
- **Integrity on or off for larger files.** `setfattr -n
  system.refs_integrity` now also works when the file's checksummed rows
  need child pages of the stream table (on), or when its table already
  has them (off), on ReFS 3.4, 3.7 and 3.14, including files in
  compressed containers. Up to 2.0.0-beta5 both were refused with
  `EOPNOTSUPP`.
- **`refs-efs restore` of files whose stream table needs child pages.**
  Sparse files at 4 KiB clusters (one row per cluster without data, such
  as Windows' own 2 MiB and 1,000,000-byte test files with 511 and 245
  rows) and other restores past one table level are written with a stream
  table that grows into child pages like a plain one (level 1, and level
  2 with one inner page at 4 KiB), with the encrypted summary in the
  root, in the layout Windows writes for files born encrypted (H: that
  Windows accepts that layout on a restored file; its own restores lay
  the leaves out slightly differently, F-FEAT-076). Up to 2.0.0-beta5
  they were refused.
- **`refs-efs backup` and `restore` refuse files of 2^32 bytes or
  more**, and the restore raw streams whose chunk offsets go back:
  Windows can neither export nor restore such files.

- **A damaged directory page on a mirror (experimental).** When the
  copies of a mirror differ in a page of a directory (and the volume is
  mounted without `--copy-views`), the read-write mount is no longer
  refused if the volume's older checkpoint does not reach that page:
  changes in that directory and below it fail with `EIO`, the rest of
  the volume is written. If the older checkpoint reaches the page, which
  is the case after linux-refs' own clean unmount, the read-write mount
  stays refused, as do damaged pages of the allocator, the object or
  container tables, the global tables, the system directory or a
  directory's top page; a log replay over such a page is refused. See
  USAGE, "ReFS on Storage Spaces".

## Fixed since 2.0.0-beta5

- **Integrity files: writes stopped with an I/O error after about
  15 MiB** written in one contiguous piece (both drivers, since
  2.0.0-beta4). Checksummed extent rows are now cut at 3,072 bytes of
  checksums, as Windows cuts them; the data written before was never
  affected.
- **Kernel driver: a write over a range the disk cannot read failed.**
  When the writer reused clusters whose old contents the device could
  not read (a bad sector, or on a Storage Spaces mirror a range where the
  copies differ), the kernel driver read the old block before
  overwriting it whole, got an I/O error, stopped writing and turned the
  mount read-only (since 2.0.0-beta2; refs-fuse was not affected). A
  write that covers a whole block no longer reads it first. Nothing was
  ever written wrongly.

## Known limitations

- `refs-efs restore` writes at most 48 pages of a file's stream table
  (the bound of the integrity switch): about 11,800 rows, at 4 KiB a
  sparse file of about 46 MiB (11,840 clusters restore, 12,000 are
  refused, the image unchanged). A named stream next to a data table with
  child pages, a named stream whose own table needs more than one level,
  a restore at 64 KiB clusters with 139 to 577 rows (Windows keeps them in
  a level-0 root, which this writer cannot yet build at 64 KiB), level 2
  at 64 KiB clusters and inner pages that split stay refused (no verified
  fact for tables written this way).

- Switching integrity on writes at most 48 pages of the file's stream
  table in one change (our own bound, within the 64 metadata pages one
  change may write); a larger edit is refused with `EOPNOTSUPP` before
  anything changes. With contiguous data that is more than about 290 MiB
  at 4 KiB clusters (291 MiB switches, 303 MiB is refused) and about
  2.5 GiB at 64 KiB clusters (2,560 MiB switches, 2,816 MiB is refused);
  fragmented files reach it sooner. Switching off is not limited this way
  when the plain rows fit one table level.
- Checksum errors on a mirror are never repaired from the other copy
  (Windows does repair them). Per-copy reads need the views and the
  `copy=` option; they cover metadata pages and integrity data, not
  plain file data (no checksum to choose by), superblocks, checkpoints
  or the log. Without views, a damaged metadata page that the checks at a
  read-write mount read refuses the read-write mount ("the write gates
  failed"); the volume is then read read-only (USAGE describes the
  offline procedure).
- On a thin space only the slabs Windows has allocated can be written. A
  write outside them fails at the space when the data is written out or
  committed, not at the `write()` call; the mount then turns read-only and
  the changes since the last commit are lost as at a crash.
- Parity, tiered, write-back cache, degraded and multi-column mirror
  spaces stay read-only (linux-storage-spaces refuses them for writing).
- linux-storage-spaces up to 2.0.0-beta1 does not compile its kernel
  target on some older kernels (found on Linux 6.18, the first release,
  and 7.0.14; 6.18.64, 7.3.5 and 7.4 are fine). A later release of that
  project fixes it. linux-refs itself builds on all of them.
- Tested on Storage Spaces with Windows' own lab pools, written by the
  kernel driver and read back by the pool's own Windows (pool, space and
  members Healthy, no storage job, `refsutil salvage` and `leak` clean,
  the ReFS integrity scan 0 bytes repaired, every file equal to the
  Linux side): Server 2025 two-way mirror (pool002, through device-mapper
  and through the export), three-way mirror (pool003), simple (pool001)
  and thin simple (pool028, also a write past the allocated slabs);
  Server 2022 two-way mirror (pool019, ReFS 3.7). Also: a Linux session
  killed during writes (marks resynced, every synced file present), five
  such cuts on Linux, and a damaged copy repaired with `--source-copy`.
  The release gate repeated this on nine pools, the five above and
  Server 2025 thin simple (pool006), Server 2022 simple (pool018, ReFS
  3.7) and Server 2016 simple and two-way mirror (pool015 and pool016,
  ReFS 3.1): every file equal, every pool Healthy. The Server 2016 result
  says less: that Windows has no `refsutil`, and most of the test's
  changes were refused with `ENOSPC` (the 3.1 metadata limit), so 62 and
  11 of 200 operations took effect. On pool016 the integrity scan
  repaired 12 KiB of metadata; it does the same on the pool as Windows
  made it.
  Not tested: 3.4 mirrors (Server 2019, Windows 10; no such lab pool),
  Windows 10 22H2 (no ReFS runner), Windows 11 pools, three-way and thin
  through the export, the kernel's own nbd client.

# linux-refs 2.0.0-beta5 release notes (pre-release)

Release date: 2026-12-19. Release gate: passed (spec 039 and the gate of
releases 2.3 and 2.4: the Windows round trips of 3.1, 3.2 and 3.3 and the
Windows sample of crash cuts, writer fuzzing with the new EFS raw and
reparse harnesses, soak runs, the stale-view tests, the WSL file type
steps, the write-speed rule). Every part ran on the release product code;
a part that passed is carried across later commits that changed only
tests, fuzz harnesses, the gate script, the checker or tools, or
documentation, and its report lists the files changed since. The gate ran
on the branch beta5-dev:

- write: on eef7c4d (passed 2026-12-18 04:37). Carried to 4298701, where
  only the format of one kernel warning changed (`fs/refs/refs_inode.c`:
  the inode number printed as a 64-bit number; the same code on x86-64),
  to 002d6ad, where only `refs-extract`, its man page and the test checker
  changed, and to f35d87f, where only the writer fuzzer's test executor
  changed (its steps that use it ran again on f35d87f and passed).
- checks: on 002d6ad (2026-12-18), carried to f35d87f in the same way.
  Every step passed; the write-speed step had failed under load from
  other work on the machine (both runs, with metrics off in both
  directions) and passed when it ran again alone, with no metric worse
  than the baseline (owner decision 2026-12-18).
- Storage Spaces: on 002d6ad (passed 2026-12-18 21:28), carried to
  f35d87f.
- refs-upgrade: on f35d87f (passed 2026-12-18 22:46).
- Fuzzing: segment 1 on 002d6ad (every harness without findings) with its
  writer fuzzer run again on f35d87f (passed 22:48, no failures);
  segments 2 and 3 on f35d87f (passed 2026-12-19 01:43 and 04:53, no
  findings); segment 4 on f35d87f (passed 2026-12-19 08:36, no findings).

The checks part found two faults before this release, both in code new in
2.0.0-beta5 and never released: on kernel 7.3.5 the new warning for WSL
device numbers did not compile, and `refs-extract --xattrs` stopped with
an error on WSL FIFOs, because Linux keeps user xattrs only on files and
folders (it now reports the FIFO's EAs and goes on). The write part found
one older bug, fixed below (a killed process during a commit), a test
model that still expected WSL types to be refused, and a test image that
had moved. Segment 1's writer fuzzer found that its test executor
checked renames in another order than the VFS (a test fault; the kernel
and refs-fuse get these errors from the VFS).

The release commit is the gated f35d87f plus one commit with this
documentation and the stored write-speed baseline; the gate parts are
carried onto it.

The fifth pre-release of the 2.x line (release 2.4 of the plan).
**Which version to use:** the 1.6.x series (or the long-term-support
1.5.x series) stays the recommended, read-only version. 2.0.x is a beta;
writing is **beta** too. Back up the volume or image first, use writing
only on disks and images you can afford to lose, and keep the copy until
Windows has mounted the result.

## Changed since 2.0.0-beta4

- **Writing extended attributes.** EAs on ReFS 3.14 volumes can be set
  and removed (`setxattr`, `removexattr`, the `system.refs_ea.<NAME>`
  names) in the kernel module and in refs-fuse, and `-o wsl` writes the
  `$LX` EAs again. EA lists are padded to 8 bytes as Windows does. EA
  changes, new links and moves also work on files with hard links where
  the format needs no extra field.
- **Reparse points.** `symlink(2)` makes a link Windows can follow: a
  relative target in a form Windows understands becomes a Windows
  symbolic link, any other target becomes a WSL symlink. Sockets and
  FIFOs can be made, and so can character and block devices on ReFS
  3.14 (3.4 and 3.7 answer EOPNOTSUPP for devices). Windows symbolic
  links made on 3.4 and 3.7 are byte-equal to the ones Windows makes.
  Hard links, moves, times and deletes of reparse entries work.
- **New reparse files and folders on 3.4 and 3.7.** New reparse files
  and folders are written in Windows' two-level form on 3.4 and 3.7,
  for every tag we know: Windows symbolic links, WSL symlinks, FIFOs
  and sockets. Devices stay 3.14 only.
- **Setting a reparse point on an existing entry.** Root can set and
  remove `system.refs_reparse` on an existing empty file or folder.
- **Files with stream snapshots can be written.** Writes, truncates,
  zeroing (punch hole), deletes and integrity-file writes on files that
  have stream snapshots (3.7 and 3.14), in the rows Windows writes.
- **Compressed files can be written.** Writes, truncates and deletes in
  files with compressed data on 3.14, including integrity files in
  compressed containers, with the container and root 10 rows kept as
  Windows keeps them. Clusters that hold only zeros in a compressed
  container are released like data clusters.
- **Zeroing: punch hole and zero range.** Work on non-sparse, sparse,
  integrity and compressed files, with Windows' rules: in a non-sparse
  file whole clusters stay allocated and become unwritten, in a sparse
  file they are freed.
- **Integrity files.** The zeroed rows (0xC0) of integrity files can be
  read and written. Integrity can be switched on and off for a plain
  file through the new `system.refs_integrity` xattr (root only).
- **EFS: encrypted files can be changed and restored.** Delete, rename,
  hard links and folder attributes work for EFS files. `refs-efs backup`
  and `refs-efs restore` use the raw form of Windows'
  WriteEncryptedFileRaw: a backup is equal to Windows' own, and a restore
  creates the file in a new transaction. A restore now also works into
  encrypted folders, and covers folders, sparse files and files with
  unwritten ranges (extent rows 0x840), besides files with one named
  stream.
- **Deduplicated volumes can be written.** Windows Server 2025
  deduplicated volumes are writable; the first commit clears the
  checkpoint flag 0x20 as Windows does.
- **WSL file types show as Linux types.** Symlinks, FIFOs and character
  and block devices (with their device numbers) made by WSL show as such
  in the kernel module, in refs-fuse, in refs-ls and in refs-extract,
  where they were plain files before.
- **BitLocker.** The documents now say BitLocker volumes are supported
  through dislocker or `cryptsetup open --type bitlk`: unlock first, then
  use the decrypted device. linux-refs does not decrypt BitLocker itself.

Tested: the Windows round-trip set 6 checked 41 images written by this
version on Windows Server 2025, 2022 and 2019 with 0 failures (EFS files
as the key owner or through the raw export), and the kernel lab (module
and KASAN) passed the WSL write cases of spec 018.

## Fixed since 2.0.0-beta4

- Truncating a plain file to a size inside a cluster left the file's old
  bytes after the new end of that cluster on disk. Windows shows them as
  file content when it later extends the file (on 3.4, 3.7 and 3.14: at
  once with 64 KiB clusters, after a remount with 4 KiB). This affects
  2.0.0-beta2 to beta4. The tail is now zeroed at the truncate, as
  Windows does. Volumes written by those betas: files they truncated may
  hold up to one cluster of their own old data past the end. Copy such
  files (a copy writes a clean tail) or rewrite their last cluster.
- A 3.14 file with integrity on but enforcement off, and data inside its
  record, was read as damaged. It is now accepted.
- Files whose integrity rows were zeroed by Windows (0xC0), or that carry
  more digests than clusters (Windows 3.14), were refused as unsupported
  or damaged. They are now read.
- A reparse-point set that was refused inside a larger change could leak
  a 16 KiB page.
- Kernel driver: a process killed (for example by Ctrl+C or a timeout)
  while its write was being committed could make the commit fail with
  an I/O error, which stopped writing for the whole mount (it went
  read-only; the changes since the last commit were lost, the volume
  stayed consistent). Affects 2.0.0-beta2 to beta4. Reading the volume
  for a commit is no longer interrupted by a signal.
- BitLocker: the documentation now says it works through dislocker or
  `cryptsetup bitlk` underneath.

## Known limitations

- Writing to a file with integrity streams on stops with an I/O error
  once about 15 MiB of it has been written in one contiguous piece (both
  drivers; also in 2.0.0-beta4). The data written before stays intact,
  the volume stays consistent and the mount keeps working. Integrity
  streams are off by default on ReFS on a single disk. Fixed in
  2.0.0-beta6.
- Integrity files on 3.7 that need a tombstone and Set-FileIntegrity on
  compressed files stay refused. So does switching integrity on or off
  for compressed files whose rows would move into a child page, and
  zeroing part of a cluster in compressed files without integrity.
- Writes and deletes that release clusters with deduplication flags
  stay refused; so do new clones.
- Layered files with compressed data stay refused.
- Stream snapshots on 3.4 stay refused.
- EFS: `refs-efs restore` refuses sparse files at 4 KiB clusters that
  need more than one table level, and files with several named streams.
  A volume with an encrypted named stream whose value flags the
  allocator cannot walk stays refused for writing.
- EA changes of a linked file's first or last EA, and the first link or
  move of a file that has EAs, stay refused.
- Reparse points: devices on 3.4 and 3.7, 3.7 folders whose reparse row
  does not fit the root, and other tags than the ones checked (relative
  Windows links, WSL types) are refused.

# linux-refs 2.0.0-beta4 release notes (pre-release)

Release date: 2026-12-17. Release gate: passed (spec 039 and the
gate of release 2.3: the Windows round trips of 3.1, 3.2 and 3.3 and the
Windows sample of crash cuts, writer fuzzing, soak runs, the stale-view
tests, the write-speed rule). Every part ran on the release product code;
a part that passed is carried across later commits that changed only
tests, fuzz harnesses, the gate script, the checker or tools, or
documentation, and its report lists the files changed since. The gate ran
on the branch beta4-dev:

- write and refs-upgrade: on 1537505. Carried to b2c062e: since then only
  `tests/kernel/lab-pass.sh`, `userspace/refs_strict.c` and
  `userspace/refs_recover.c` changed, plus one comment in
  `fs/refs/refs_wtx.c` (the machine code of the module is the same).
- checks: on b2c062e (passed 2026-12-17 00:23). The part had failed once
  on 1537505, for the reasons given below, all fixed.
- Storage Spaces: on b2c062e (passed 2026-12-17 03:10).
- Fuzzing, segments 1 and 2: on b2c062e (passed 03:03 and 05:57, no
  findings). Segment 3: on b2c062e, passed (see the note below).
  Segment 4: on b2c062e, passed (2026-12-17 15:10, no findings).

Segment 3 note: both kernel campaigns of segment 3 hit VM timeouts in 3
of 345 chunks (731, 732 and 739) under host load from other work on the
machine, with no kernel report, oops or hang. The three chunks ran again
in the same campaign folders on b2c062e with no findings, so segment 3
counts as passed (owner decision 2026-12-17).

The first run of the checks part on 1537505 failed on four points: the
lab pass gave the KASAN kernels too little VM time (test; now twice the
time), the checker's slot check S9 judged the file data containers of
Windows' own 3.1 base image (checker; see below), refs-recover read an
old copy of a deleted file whose data was never written (tool; a fault
in code made after 2.0.0-beta3, never released), and one comment in the kernel source named a
format fact that does not exist (no effect on the module).

The release commit is the gated b2c062e plus one commit with this
documentation and the stored write-speed baseline; the gate parts are
carried onto it.

The fourth pre-release of the 2.x line (release 2.3 of the plan).
**Which version to use:** the 1.6.x series (or the long-term-support
1.5.x series) stays the recommended, read-only version. 2.0.x is a beta; writing is **beta** too. Back up the
volume or image first, use writing only on disks and images you can
afford to lose, and keep the copy until Windows has mounted the result.

## Changed since 2.0.0-beta3

- **Preliminary support for the 7.4.x kernel series.** The kernel module
  builds on Linux 7.4, whose VFS hands file systems a
  `const struct mnt_idmap *` (issue #2; the build detects it from the
  kernel headers). On kernels before 7.4 the module's machine code is
  unchanged. Preliminary because 7.4 is still a release candidate: it will
  be checked again against 7.4 final.
- **mkfs.refs makes ReFS 3.1, 3.2 and 3.3.** `-V 3.1`, `3.2` and `3.3`
  make an empty volume at 4 KiB and 64 KiB clusters, at the sizes where
  Windows' own formats were captured (the target rounded down to 64 MiB;
  see `mkfs.refs(8)`); another size is refused with `not supported yet:
  3.N at ...` and the list of sizes. Format puts its pages first fit, not
  where Windows does; Server 2016 (3.1), Windows 10 1703 (3.2) and 1709
  (3.3) accepted all 37 test volumes made that way (F-WR-127 "Where format
  puts its pages"). With `-I` the checkpoint clocks follow the options
  alone (F-WR-130 "Each option alone"): on 3.3 the extra checkpoint needs
  a label and `-I`.

- **Writing volumes Windows 11 last mounted now dismounts cleanly.** A
  3.14 volume whose newest checkpoint Windows 11 24H2 wrote (a volume
  Windows 11 mounted read-write last) is written in Windows 11's own
  checkpoint layout: every commit and the unmount keep the layout they
  find, and the log is left as Windows 11 left it. 2.0.0-beta3 wrote such
  volumes, but its unmount could not write the clean checkpoint (error
  -22), so they were left not shut down cleanly. Server 2025 and Windows
  11 both accept the result; Server 2025 logs event 138 once at its next
  read-write mount when it replaces Windows 11's log, as it does for
  volumes only Windows 11 wrote (format facts F-WR-125 "Q-119 (b)",
  F-CKPT-052). A checkpoint layout the format facts do not describe is
  refused: "not supported yet: a 3.14 checkpoint layout the facts do not
  describe (self offset 0x..)". refs-info --strict reports a 0x38 log on
  3.14 as a warning (it was an info line) and checks the 3.14 checkpoint
  layout.
- **Log replay of Windows 11's own volumes.** The replay in memory
  (`--replay`, `-o ro,replay`) takes a 3.14 volume Windows 11 formatted
  (4 KiB clusters) whose log is in the form Windows 11 writes, and
  replays it as Windows 11 does. 2.0.0-beta3 refused such a volume as
  "an upgraded volume (G-16)", which it is not. A log in Windows 11's
  form on any other 3.14 volume is refused with "a log in Windows 11's
  0x38 form on 3.14 (Q-119)". Server 2025 ignores such a log and shows
  the volume's last checkpoint; the replay shows what Windows 11 shows.
- **Fixed: named streams of files the log replay creates on 3.14.** When
  the replayed part of a 3.14 log created a file with a non-resident
  named stream, 2.0.0-beta3 left that stream's set header at "no
  elements" (F-FEAT-013), so the stream was unreadable (`EUCLEAN`) after
  the replay: in memory (`--replay`, `-o ro,replay`) and, worse, on the
  volume after a read-write mount (`-o rw`, kernel driver and refs-fuse),
  where `refs-info --check --strict` reported "a named stream is
  unreadable". Listings and the files' main data were right. Only a
  replay with `unverified=replay` (`--unverified replay`) got there: the
  log records of such a create include in-place row writes that need
  it. The replay
  now gives that header the same values as the data stream's (one
  element, as Windows' replay does), and the lab test checks every
  replayed volume with `refs-info --check --strict`.

- **Writing ReFS 3.3.** Volumes Windows 10 1709 made (ReFS 3.3) are
  writable in the kernel driver and refs-fuse, after Windows 10 1709
  mounted four written 3.3 volumes cleanly (spec 046 SC-001). Operations
  past the metadata space 3.3 has refuse with `ENOSPC`.
- **3.1 to 3.3: metadata only in the first container (all cluster sizes).**
  Windows Server 2016 failed (event 134 "file size exceeds the limit",
  volume offline, bug check 0xC5) on a 3.1 volume whose metadata pages the
  writer had put into a second container, also at 4 KiB clusters with
  the container's checksum parity (the 16 words at +0x50 of its table
  row, computed from the clusters and exact on three Server 2016
  captures) written right: 72 clusters of such a container pass, 368 and
  more fail, the cause is open (RE 2026-12-16). Until it is explained,
  the writer keeps 3.1, 3.2 and 3.3 metadata in the container
  Windows' format made for it; once it is full, changes fail with
  `ENOSPC` (logged: "metadata outside the format-time container
  (Server 2016 fails, cause open, RE 2026-12-16)"). A run-time container
  that already holds slots (Windows-made) keeps its slots right when a
  commit frees or rewrites clusters in it (3.1 at 4 KiB). `refs-info --strict` checks those slots. This bounds what can be added to such a volume (on a fresh 2
  GiB volume about 1,000 named streams of 5,000 bytes, or some 690 small
  files). The writer keeps room there for one more change and one
  delete, so a volume whose first container has less left answers
  `ENOSPC` for new names and data from the start: Windows' own 8 GiB
  formats with 64 KiB clusters leave 79 pages, the writer needs 86.
  Deleting named streams now leaves the record trees in Windows' own
  forms (fewer levels, merged pages).
- **Pages go into Windows' run-time metadata container (3.4, 3.7, 3.14).**
  On Server 2019 formats of 40 GiB and more the container Windows
  itself puts its run-time metadata in has a non-zero area at +0x50 in
  its container table row. On 3.4 that area is written once at format
  and never maintained or checked. The writer places pages there as
  Windows does (Server 2019, 2022 and 2025 accept it); an attempt to
  skip it made Server 2022's upgrade fail.
- **Writing ReFS 3.1 and 3.2 (beta).** Volumes Windows Server 2016 and
  Windows 10 1703 made (ReFS 3.1, 3.2) and `mkfs.refs -V 3.1`/`3.2`
  volumes are writable in the kernel driver and refs-fuse: creating,
  writing, extending and truncating files (any number of extents),
  mkdir and rmdir, renames and replaces in a folder and across folders,
  moving files and folders, moving a moved file on into another folder
  and back, deleting files, attributes and times, named streams (also
  past one attribute page, and records of up to three levels of pages:
  thousands of named streams), security descriptors of new files, block
  clones, the change journal (also one Server 2016 or Windows 10 1703
  created, whose stream it leaves unwritten), log replay before writing.
  Every file and folder record keeps its rows in leaf pages of its own,
  as those Windows write it (the byte maps of the format facts,
  F-WR-087, F-WR-131, F-WR-132). What the facts do not cover yet is
  refused with "Operation not supported", logged with the open question:
  a file record that would need a fourth level of pages (W-3a; tens of
  thousands of named streams), and a change journal whose unwritten
  part is more than one run (refused at the start, W-13). New files in
  integrity folders carry their own checksum type in the record
  (F-WR-132 W-14). Windows Server 2016 and Windows 10 1703 accepted the
  first two rounds of written 3.1 and 3.2 volumes (spec 046 SC-001,
  F-WR-132); the move on and the deeper records of the third round are
  being checked.
- **refs-upgrade from 3.1, 3.2 and 3.3.** The steps U4 to U12 (3.1, 3.2
  and 3.3 to 3.4 as Server 2019, to 3.7 as Server 2022, to 3.14 as Server
  2025) run, with the container table, its reserved containers and table
  0x21's summary written as those Windows do; each result compares clean,
  field by field, with Windows' own upgrade of the same volume. The
  writer keeps these results read-only.
- **refs-upgrade U13.** The step to 3.14 from a 3.4 volume Server 2022
  upgraded to 3.7 runs (as Server 2025 does it; the container table
  words Server 2025 adds at its first mount are left to it).
- **Finishing a cut upgrade.** Windows Server 2019 finishes a 3.1 to 3.4
  upgrade that was cut off, but leaves the backup boot sector at 3.1;
  `refs-upgrade --to 3.4` writes it. A Server 2019 upgrade cut in the
  middle of its mount is refused with what to do (mount it on Server
  2019 first).
- **Upgraded volumes on 4096-byte sectors at 64 KiB clusters.** The
  writer converts old-form records on 3.4 volumes Windows upgraded to
  3.7 or 3.14 also with 64 KiB clusters on 4096-byte sectors.
- **The root folder of the fifth path.** On a 3.4 volume upgraded by
  Server 2022 and then to 3.14 (by Server 2025 or U13) the root folder's
  record Server 2022 converted is converted as Server 2025 does it, so
  changes in the root folder work there; other records Server 2022
  converted stay refused per change.
- **Log replay of ReFS 3.1, 3.2 and 3.3.** The replay in memory
  (`--replay`, `-o ro,replay`) and the read-write replay before writing
  take the logs of unclean 3.1, 3.2 and 3.3 volumes, with the record and
  stream table forms those versions use. A 3.4 volume Server 2025 upgraded
  to 3.14 (4 KiB clusters) is replayed too; its log writes the new forms
  and converts nothing. A log that names another form is refused.
- **refs-info --strict knows 3.1, 3.2 and 3.3.** The checker applies the
  rules of those versions (3.3 with the rules of 3.4), including the
  checksum slots of 3.1 containers at 4 KiB clusters (S9; a container that
  holds file data is noted, not checked) and the record trees of three
  levels.
- **Files whose record sizes are 0.** Windows sets a file record's sizes
  from its data stream when it opens the file, and its clean dismount can
  leave them at 0. refs-ls, refs-cat, refs-fuse and the kernel driver now
  show the stream's sizes for such a file; refs-info --strict warns
  instead of failing.

## Fixed since 2.0.0-beta3

- 3.14: a folder rename set the change time in the folder's reference row
  only; the record gets the same time now, and every rewrite of a folder's
  standard information writes 0 at +0x58 as Windows does (Windows accepted
  the old form; this matches what it writes).

## Known limitations

- The results of refs-upgrade's steps from 3.1 to 3.3 are not yet
  round-tripped on their target Windows.
- Writing ReFS 3.1 and 3.2: the refusals listed above; the Windows
  round trip of the third round (move on, records of three levels) is
  pending. Metadata stays in the first container (above), at every cluster size: volumes
  whose first container Windows filled (or left too small) answer
  `ENOSPC`, and the read-write log replay of such a volume is refused (5
  of the 15 3.1 to 3.3 lab pairs; reading with `-o ro,replay` still
  works). A volume whose change journal stream has more than one
  unwritten run (as one Server 2016 lab volume has) is refused for
  writing at the mount (W-13). The log replay of one 3.1 lab pair (a delete of large
  files) keeps a file's allocation past its end that Windows trimmed.

---

# linux-refs 2.0.0-beta3 release notes (pre-release)

Release date: 2026-12-13. Release gate: passed (spec 039 with the 2.2
items of spec 042 FR-024: the Windows round trips and the Windows sample
of crash cuts, writer fuzzing, soak runs, the stale-view tests, the
write-speed rule). Every part ran on the release product code; a part
that passed is carried across later commits that changed only tests,
fuzz harnesses, the gate script or documentation, and its report lists
the files changed since:

- checks and write: on ef285bf (the release product code). The write
  part's three failed steps (a race in the crash-test harness) and every
  step that uses the changed test code ran again on 082de4b.
- refs-upgrade: on b10b5f4 (the tool and the code it uses unchanged
  since).
- Storage Spaces: again on e38bc00 (its kernel steps use code that
  changed after b10b5f4).
- Fuzzing, segments 1 to 4: all kernel campaigns on 082de4b; the
  userspace harnesses and the writer fuzzer of segment 2 on 082de4b, of
  segments 1, 3 and 4 on e38bc00 (three findings on 082de4b were faults
  of the test harnesses, fixed in test code; the harnesses that had not
  run yet ran in full).

The gate found three product bugs before this release; they are fixed
(see "Fixed since 2.0.0-beta2").

The release commit is the gated e38bc00 plus one commit with this
documentation and the stored write-speed baseline; the gate parts are
carried onto it.

The third pre-release of the 2.x line (release 2.2 of the plan).
**Which version to use:** the 1.6.x series (or the long-term-support
1.5.x series) stays the recommended, read-only version. 2.0.x is a beta; writing is **beta** too. Back up the
volume or image first, use writing only on disks and images you can
afford to lose, and keep the copy until Windows has mounted the result.

## Safety: plain `rw` replaces the opt-in (spec 042)

- **An explicit `rw` writes; read-only stays the default.** The kernel
  driver writes when the mount says `rw` (`-o rw`, `-w` or `rw` in fstab
  with util-linux 2.39 or later, or `rw` in the data of a `mount(2)`
  call); refs-fuse writes with `-o rw`. A mount that does not ask for
  writing (no option, `defaults`, `ro`) is read-only and writes nothing,
  as in 1.x. `ro` always wins.
- **`experimental_write` is an alias of `rw`.** Every 2.0.0-beta2
  command line, fstab line and script keeps working; each mount that
  gives it logs one notice that it is no longer needed. It stays accepted
  for the whole 2.x line and is never shown in `/proc/mounts`.
- **Changed: an explicit `rw` that 2.0.0-beta1 and beta2 turned read-only
  silently now writes, or fails.** A kernel mount with `-o rw` (fstab
  lines with `rw` included) without the opt-in used to mount read-only
  without a word; it now writes, or fails with `EROFS` and the reason in
  the kernel log when the writer refuses the volume (mount(8) does not
  retry read-only after an explicit `rw`). Check your fstab before you
  upgrade, and add `nofail` to lines that may be refused.
- **Changed: refs-fuse through mount(8) or fstab writes unless it says
  `ro`.** mount(8) passes `rw` to every FUSE helper unless `ro` is given;
  in 1.x and 2.0.0-beta1 and beta2 such a line failed to start, now it
  writes. Write `ro` in lines that must stay read-only.
- **Legacy `mount(2)` callers need the alias.** util-linux before 2.39,
  mount(8) with `LIBMOUNT_FORCE_MOUNT2=always`, busybox and programs
  calling `mount(2)` cannot pass `rw`; their mounts are read-only with
  one kernel log line saying so. Give them `-o experimental_write`.
- **Every refusal stays.** Everything 2.0.0-beta2 refused at the mount
  is still refused, now with "read-write refused: not supported yet:
  ITEM; mount with -o ro to read" (refs-fuse: "use -o ro to read");
  a request for writing never turns into a read-only mount silently. A
  module built without `CONFIG_REFS_FS_WRITE` refuses every request for
  writing ("read-write: built without write support").
- `/proc/mounts` shows `rw` or `ro` as the mount is and `commit=N` for a
  read-write mount; a remount that changes other options only keeps
  `ro` or `rw`; a remount from `ro` to `rw` of a volume that was not shut
  down cleanly is refused ("unmount it and mount it with -o rw").
- New manual page `refs(5)`: the kernel driver's mount options, the `rw`
  rules, fstab and systemd, legacy `mount(2)` callers.

## Log replay: unclean volumes can be written and read (spec 041)

- **A read-write mount replays the log, as Windows does.** A volume that
  was not shut down cleanly (a power cut, a crash, a disk pulled while
  mounted) used to be refused for writing; beta2 told you to let Windows
  mount it first. Now `-o rw` (kernel driver and refs-fuse) replays the
  redo log first, in the order Windows writes it, and then writes as
  usual. A power cut during the replay leaves a volume that the next
  mount replays again. A change journal gets a new ID, as Windows gives
  it.
- **R1: look at the replayed state without writing.** `-o ro,replay`
  (kernel driver), `-o replay` (refs-fuse) and `--replay` (every tool)
  show the volume as Windows shows it after its replay. Nothing is
  written to the image or device. `refs-log --replay-plan` lists every
  transaction of the log with "applied", "skipped" (and why) or the
  reason it is refused, and `refs-info` says whether a replay is
  possible.
- **Checked against Windows.** 24 of the 26 lab images (ReFS 3.4, 3.7 and
  3.14, cut off in the middle of writing or kept live) give the same
  listing and the same file data as Windows' own replay, in R1 and in
  the read-write replay, and the image stays byte for byte the same in
  R1. The other 2 are refused (see Known limitations). No case replayed
  wrongly.
- **Everything the facts do not cover is refused with the reason**, and
  the volume stays as it is. A record whose rule is known only from the
  Windows driver needs `unverified=replay` (`--unverified replay`); it is
  logged, and most logs do not need it.
- A remount from read-only to read-write of a volume that needs a replay,
  or of an R1 mount, is refused ("unmount it and mount it with -o rw").
- Server 2025 ignores such a log and shows the older state; a 3.4 or 3.7
  volume replayed here shows what its own Windows (Server 2019 or 2022)
  shows. `refs-usn --replay` shows the change journal empty, as Windows
  recreates it at the next read-write mount.

## refs-upgrade: upgrade a volume offline (spec 043)

- **New tool `refs-upgrade`** (manual page `refs-upgrade(8)`) upgrades an
  unmounted volume on an image, partition or block device the way the
  Windows of the target version does when it mounts it. Three steps, one
  per run, never chained: 3.4 to 3.7 (as Server 2022), 3.4 to 3.14 and
  3.7 to 3.14 (as Server 2025). Every other pair is refused with a
  message that names the steps from the volume's version.
- `refs-upgrade --check --to 3.14 disk.img` runs every check, prints
  what would change and writes nothing. A real run asks for
  confirmation on the terminal (`-y` answers yes), then runs the strict
  checker on the result.
- **Crash safe:** the new pages go first, then the boot sector, then the
  two checkpoints, flushing after each. A cut leaves the volume as it
  was, as the upgraded volume, or half done; linux-refs reads every such
  state, the strict checker reports a half-done upgrade as `S-UPG`, and
  running the tool again finishes it.
- **Windows mounts all our results cleanly.** Every upgraded volume of
  the test set was mounted by Windows without a ReFS error.
- **The upgrade cannot be undone:** afterwards the Windows of the old
  version cannot mount the volume. Use it on a copy first.
- Records are not converted by the tool. Windows converts each record
  when it first opens it, and linux-refs does the same when a change
  reaches it (next section).

## Writing volumes that Windows or refs-upgrade upgraded (spec 045)

- **Writable now:** 3.4 volumes upgraded to 3.7 (Server 2022), 3.4 volumes
  upgraded to 3.14 and 3.7 volumes upgraded to 3.14 (Server 2025), whether
  Windows or `refs-upgrade` did it. In beta2 a 3.7 volume upgraded to 3.14
  was refused.
- **Old records are converted when a change reaches them**, field by
  field, as Windows does when it opens a record. Files nobody touches
  stay as they are. This works on 4 KiB clusters and on 64 KiB clusters
  for every upgrade except 3.4 to 3.7.
- The writer never changes a volume's version. Writing stays refused for
  volumes upgraded from 3.1 or 3.2, for a volume Windows has marked for
  its own upgrade (a half-done Windows upgrade), and for what is listed
  under Known limitations.

## Everything from 1.6.0 (specs 090 to 096)

The features of the 1.6 series are in this beta too, on both drivers where
the interface allows it. Details are in [docs/USAGE.md](docs/USAGE.md).

- **Markers for compressed and shared data:** `lsattr` shows `c` for a
  file with compressed data, `filefrag -v` flags `encoded`, `shared` and
  `inline` extents (kernel driver), and the read-only xattrs
  `system.refs_compressed` and `system.refs_shared` give the byte counts
  on both drivers.
- **`checkpoint=older` in the kernel driver:** the state one checkpoint
  before the newest, on read-only mounts only. It is refused with
  writing.
- **Idmapped mounts** (kernel driver), read-only and read-write.
- **Errors reported to fanotify** (`FAN_FS_ERROR`): damaged metadata
  (`EUCLEAN`), read errors and data checksum mismatches (`EIO`); on
  read-write mounts also a change that fails that way and the stop of
  writing.
- **NFS export of a read-only mount.** File handles carry the file's
  creation time, so a handle never opens another file. They are new
  handle types: an NFS client of a 1.6 server looks its names up again.
  A **read-write mount cannot be exported**: while it is writable every
  handle gives `ESTALE` (logged) until a remount to read-only.
- **Volume label and UUID** (`refs-info`, `FS_IOC_GETFSLABEL`,
  `FS_IOC_GETFSUUID`); setting the label is not possible.
- **Windows security descriptors** as `system.ntfs_security` and
  `refs-ls --json --security`, read only; setting one is refused
  (`EOPNOTSUPP`). Files the writer makes get the descriptor Windows
  would inherit from their folder.

## Stale views after a commit (spec 042 FR-020)

The five cases of the 2.0.0-beta2 known limitation "on a writable mount,
after a rename, move or hard link in the same mount" are fixed in the
kernel driver: the `.refs-streams` listing is built again after a
commit; xattr, reparse and link-target reads take the file's current
record; the write and readahead paths no longer use state from before a
commit; and entries of `.refs-streams` find their file again after a
commit (a stream file opened before its file was renamed, moved or
linked reads that file's stream, or fails with `ENOENT` once the file is
gone or moved to another folder, never another file's stream; a path of
the folder names the file that has that name now). refs-fuse had the
last case too (a stream file whose file was deleted read the stream of a
new file of the same name; after a move on 3.4 the old place stayed in
the folder): fixed. The VM tests (`tests/kernel/stale-views.sh` on the KASAN kernel)
passed in the gate's checks part on ef285bf (the kernel code is identical
to 082de4b), including case 6: FIEMAP, markers, `lsattr` and `statx`
while commits run.

## Fixed since 2.0.0-beta2

Writer bugs found by the new writer fuzzer and by the tests.

- Unlink of an open file that was moved to another folder (3.7 and 3.14)
  failed with `EBUSY` in refs-fuse; the name is hidden at once and the
  file deleted at the last close, as for other files.
- A rename over an open file that was moved (3.4) replaced it in
  refs-fuse; it fails with `EBUSY` now, as in the kernel driver.
- A move over an existing name on a volume Windows or `refs-upgrade`
  upgraded failed the whole change; the checks now run before the old
  target goes.
- The two container table copies of an upgraded volume are changed
  together now.
- Descriptor rows duplicated on a 3.4 volume upgraded to 3.7; the writer
  reuses the 3.4 row now.
- A free of clusters into an allocator row that had no bitmap (Windows
  leaves such rows) was refused; the writer turns it into a bitmap row as
  Windows does (also helps the replay).
- A remount to read-write after a writer session was refused wrongly
  ("the volume needs its redo log replayed"); fixed.
- Long replays and long transactions could keep a CPU busy so long that
  the kernel reported RCU stalls; the loops now yield. The search for a
  free row slot uses a hash index, which makes the replay about 1.6 times
  faster.
- The five stale views after a commit on writable mounts, listed as known
  limits of 2.0.0-beta2, are fixed (see above).
- refs-fuse no longer crashes on `lsattr` (`FS_IOC_GETFLAGS`) on a file
  opened read-write. It came with the port of the 1.6 markers and was
  never in a release.
- Kernel driver: a use-after-free in FIEMAP (`filefrag`) when a commit ran
  during the call on a writable mount. Same origin as above, never in a
  release.
- Kernel driver: `symlink` and `mknod` of special files on a writable
  mount answer `EOPNOTSUPP`, as refs-fuse does; they were `EPERM`.

## The writer fuzzer is part of the release gate (spec 044)

A new fuzzer runs long random sequences of file operations through the
writer (the core, refs-fuse and the kernel driver), cuts them at the
points a crash could, and checks every commit with the strict checker and
the files against a model. The same sequence always gives the same result,
and failures are cut down to a few operations. It found the writer bugs
above. Its corpus of cut-down failures runs in the gate.

## Windows acceptance

Round trips of volumes written on Linux and mounted by Windows (including
volumes `refs-upgrade` made and volumes Windows upgraded), and the sample
of crash cuts mounted by Windows, all made on the release code:

- Round trips (set 5): 48 of 48 volumes accepted, 24 written by
  `refs-fuse` and 24 by the kernel driver (ReFS 3.4, 3.7 and 3.14 at
  4 KiB and 64 KiB clusters, volumes made by `mkfs.refs` and volumes
  written by random operation sequences, each also after the tools ran).
  Each mounted on its version's Windows Server (2019, 2022, 2025) with no
  error events, no repair and no upgrade, `refsutil salvage` found no
  corruption, `refsutil leak` found no leaked clusters, the content
  equalled our manifest, and Windows wrote on top and dismounted cleanly.
  The 16 volumes at 3.14 were also mounted by Windows 11 24H2: all
  healthy. A health pass of 64 further mounts found every volume healthy
  and not dirty.
- Crash cuts: 24 of 24 accepted (5 cuts of a logged run and 1 cut of a
  killed run for each of 3.4, 3.7, 3.14 at 4 KiB and 3.14 at 64 KiB).
  Windows mounted each without repair, its scan equalled the expected
  content, and no synced operation was missing.

The beta2 round trips (48 of 48 passed) are described in its section
below.

## Not in this beta

- Writing ReFS 3.1 to 3.3 (2.3, 2.0.0-beta4), changes to files that use
  features the writer cannot write yet (extended attributes, reparse
  points, snapshots, compression, EFS; 2.4, 2.0.0-beta5), Storage Spaces
  simple and mirror (2.5), writing ReFS 1.x (2.6), repairs by
  `fsck.refs` for ReFS 3.x and 1.x (2.7) and Storage Spaces parity and
  tiers (2.8).

## Known limitations

- **Log replay refuses 2 of the 26 lab cases:**
  - an unclean volume that Windows had upgraded from 3.4 to 3.14: refused
    by design;
  - one layout in which a file's stream table and its record both have
    pages below them: an implementation gap, not a format question.
  Both are refused with the reason, and the volume is left as it is: mount
  it once in Windows.
- Replay of operation codes known only from the driver's code needs
  `unverified=replay`.
- `refs-upgrade` refuses sources with compression, deduplication,
  extended attributes, EFS or reparse points, and volumes on Storage
  Spaces; 64 KiB clusters on 4096-byte sectors are refused too. Volumes
  upgraded from 3.1 or 3.2 stay refused for writing. A 3.7
  volume that Server 2022 upgraded from 3.4 is not accepted as the source
  of the step to 3.14.
- Old-record conversion is not done on 4Kn volumes (4096-byte sectors) and
  not for 3.4 to 3.7 at 64 KiB clusters. A record whose conversion needs
  something the converter does not cover (reparse points, EFS, extended
  attributes, integrity streams, multi-level stream tables) is refused per
  file with `EOPNOTSUPP`; the rest of the volume stays writable.
- Clusters flagged as deduplicated stay refused for changes.
- NFS export of a writable mount is not supported (see above).
- All limitations of 2.0.0-beta2 that are not listed as fixed above still
  apply (features the writer cannot write yet, symlinks and special files,
  speed of large writes in the kernel driver, and so on); see the
  beta2 notes below.

---

# linux-refs 2.0.0-beta2 release notes (pre-release)

Release date: 2026-12-10. Release gate: passed (spec 039: checks, the
Storage Spaces part, the write part and fuzzing segments 1 to 4), in
parts, with this documented exception. Release commit 78c43fb: 2da74ee with two kernel fixes
for writable mounts (below) and two fuzz harness fixes; this
documentation-only commit follows it, as for beta1. On 78c43fb: checks,
the write part and fuzzing segments 3 and 4: passed (2026-12-10).
Fuzzing segments 1 and 2 passed on 2da74ee, the Storage Spaces part on
fc66bd4; both are carried over by the owner's decisions of 2026-12-09
(the later changes: the writer's allocator, which the Storage Spaces part
does not reach; the two kernel fixes, lock and commit handling that the
checks and the write part cover; the harness fixes of segment 3). Segment
3 first ran on 2da74ee and failed on two harness faults, no driver fault:
fuzz_wobj took the correct refusal of a used-up ID space for a crash,
and fuzz_wusn had no seeds and never ran; both fixed in 78c43fb.

The second
pre-release of the 2.x line (release 2.1 of the plan), published as a
GitHub pre-release from the public branch 2.x, source tarball only.

**Which version to use:** the 1.5.x series stays the recommended,
read-only version and keeps getting bug and security fixes. 2.0.x is a
beta. 2.0.0-beta2 adds writing to existing volumes; writing is
**experimental** and only happens when you ask for it. Back up the volume
or image first, use it only on disks and images you can afford to lose,
and keep the copy until Windows has mounted the result.

## New in 2.0.0-beta2

- **Writing to existing ReFS 3.4, 3.7 and 3.14 volumes**, in both drivers,
  with an explicit opt-in. Without it every mount stays read-only, as in
  1.5 and 2.0.0-beta1. See
  [docs/USAGE.md](docs/USAGE.md#writing-with-refs-fuse-21-experimental).
  - **refs-fuse:** `refs-fuse -o rw,experimental_write image.raw ~/refs`
    (both options are needed). Raw images, partitions of raw disk images
    and block devices.
  - **Kernel driver:** `mount -t refs -o rw,experimental_write,commit=5
    /dev/sdb2 /mnt/refs`. The module needs `CONFIG_REFS_FS_WRITE` (the
    default); a module built without it refuses `experimental_write`.
    Remount `ro` to `rw` needs the opt-in; `fsfreeze` commits and marks the
    volume clean.
- **Volumes Windows upgraded:** ReFS 3.4 volumes that Windows Server 2022
  upgraded to 3.7, or Windows Server 2025 upgraded to 3.14, are writable
  too. They stay in the form Windows left them; the writer never changes
  a volume's version. Other upgrade paths are refused (see Safety).
- **What works:** creating, writing, truncating and extending files,
  `mkdir`, `rmdir`, `unlink` (a file still open keeps its data until the
  last close), `rename` and moves, hard links (3.7 and 3.14), times, the
  Windows read-only attribute (`chmod u-w` and `u+w`) and named streams
  (`user.*` xattrs and files in `.refs-streams`). The kernel driver also
  has shared writable `mmap` and `fallocate` past the end.
- **The change journal is kept:** when a volume has one on, the writer
  adds the records Windows would, with the reasons gathered per open
  handle and a record with `close` at the last close, so backup and
  search software that reads the journal stays correct.
- **Crash safety:** changes are committed as copy on write checkpoints
  every `commit=` seconds (1 to 60, default 5), at `fsync` and at the
  unmount. A crash keeps the last commit; the volume then reads as not
  shut down cleanly and Windows mounts it as it is.
- **Stable inode numbers in refs-fuse:** a file's inode number now comes
  from its file ID, as in the kernel driver. Every name of a file has one
  number for the whole mount, also after the kernel dropped and looked up
  the file again, and files that were not moved keep their numbers across
  mounts and between refs-fuse and the kernel driver. (Before, refs-fuse
  numbered files by a counter, so a number could change within a mount.)
  A file moved on ReFS 3.4 keeps its number for the mount only, in both
  drivers.
- **The Windows read-only attribute** shows as missing write bits: in
  refs-fuse on every mount, in the kernel driver on read-write mounts.
- **Carried over from 2.0.0-beta1:** `mkfs.refs` (experimental) and the
  strict checker, `refs-info --check --strict`. The strict checker now
  knows the states Windows leaves on upgraded volumes (they are warnings,
  not errors), warns on a folder whose row count differs from its rows,
  and prints the reserved total.
- **The release gate has a write part:** step runs per version and
  driver, long and random operation sequences, crash cuts and kills,
  a soak run and the kernel write tests under KASAN; every volume is
  checked with the strict checker and read back.

## Reader fixes (these matter for 1.5.x too)

- **Files below a moved record could not be read** on ReFS 3.4 volumes
  made by Windows Server 2019 or Windows 10, and on volumes Windows
  upgraded from 3.1 to 3.4 to a newer version. There a file or folder
  moved to another folder keeps the pages below its record with the old
  folder's ID, and pages Windows writes later get the new one. The reader
  refused such a file as damaged ("table ID"). On every volume of that
  kind (boot sector flag 0x20 clear) the pages below a record may now
  carry any folder's ID; native 3.7 and 3.14 volumes keep the exact
  check. A 1.5.3 release with this fix follows after 2.0.0-beta2.
- **A folder whose stored row count differs from its rows** (seen on
  volumes Windows Server 2025 upgraded) is listed in full; the count is
  no longer taken as a bound. The strict checker warns about it, and the
  writer refuses changes inside such a folder.

## Not in this beta

- Plain `rw` without the opt-in and log replay of unclean volumes (2.2),
  `refs-upgrade` (2.2), ReFS 3.1 to 3.3 (2.3), changes to files that use
  features the writer cannot write yet (see below; 2.4), `fsck.refs`
  (2.5), Storage Spaces (2.6 and 2.8) and ReFS 1.x (2.7).

## Safety

- Fixed before this release (found by reading the code during the
  gate, not seen in a run), both on a writable kernel mount and both
  reads of freed memory after a commit reopened the volume:
  - `SEEK_DATA` or `SEEK_HOLE` on a file of more than 1,024 extent runs
    while a commit ran: the driver let its lock go part way and went on
    with a stream of the closed volume. It now fetches the stream again.
  - unlink or rename over one name of a file with several names (hard
    links) at the moment a commit was due: the search for the file's
    next name used the state from before the commit. It now takes the
    current state.
  A new VM test (tests/kernel/seek-race.sh, KASAN kernel: SEEK_HOLE over
  a file of 1,600 runs and unlink/rename of linked names while commits
  run) made the unfixed driver report the first one after 80 seconds
  and ran 300 seconds clean with the fixes (3,228 walks, 1,138 link
  rounds).
- Read-only stays the default. `rw` without `experimental_write` (or the
  other way round) is refused with a message naming the option.
- Writing is refused at the mount, with the reason (and in the kernel
  log), and the volume is left unchanged, for:
  - a volume not shut down cleanly (let Windows mount it once first);
  - a version other than 3.4, 3.7 and 3.14 ("not supported yet: writing
    ReFS 3.N");
  - upgrade paths other than Server 2022 and Server 2025 upgrading 3.4:
    a 3.1 or 3.2 volume upgraded to a later 3.x, a Windows 11 upgrade to
    3.14, a 3.7 volume upgraded to 3.14 by Server 2025, a Server 2025
    upgrade whose log is not in the 3.14 form, and a pending upgrade (the
    message names the path);
  - a volume feature, table, schema or container state the writer does
    not know, including compressed or compacted containers (the message
    names it), and a metadata checksum other than CRC-64;
  - `nocsum`, `force_version` and `checkpoint=older` with writing; qcow2,
    VHD and VHDX images (refs-fuse; use a raw image); a kernel module
    built without `CONFIG_REFS_FS_WRITE`.
- ReFS on Storage Spaces cannot be written: linux-storage-spaces 1.0
  serves the virtual disk read-only (its nbd export and device-mapper
  target have no write path), so a mount for writing fails at the device.
  Writing to simple and mirror spaces is planned for 2.6.
- These cases are refused because either the format facts for writing
  them are not stated yet, or writing them in a way Windows does not
  expect could damage the volume. The writer refuses instead of guessing.
- A write error stops writing for the mount (the kernel driver turns the
  mount read-only, as ext4 does with `errors=remount-ro`); reading goes on
  from the last commit.
- A full volume answers `ENOSPC` and keeps room for deletes and renames.

## Windows acceptance

Round-trip set 4: 48 volumes written on Linux (24 through refs-fuse, 24
through the kernel driver; ReFS 3.4, 3.7 and 3.14 at 4 KiB and 64 KiB,
volumes made by Windows and by `mkfs.refs`; 120 operations each from the
step generator, with 3.4 moves, multi-level stream tables, overwrites,
hard links and change journal records, then the tool sequences), each
ending with a clean unmount and `refs-info --check --strict` without
errors, then mounted by Windows: 48 of 48 passed (Windows events and
volume health, `refsutil` leak scan, the files Windows reads equal to the
writer's model). Two `--strict` warnings after Windows' own changes name
clusters Windows itself leaked (as `refsutil leak` reports them). These
volumes were written by commit 2e061f4; the release commit adds one
allocator fix (a full data container that holds metadata pages keeps its
page count), which the gate's write part and fuzzing cover; the Windows
round trips were not repeated for it.

## Known limitations

- On a **writable** mount, after a rename, move or hard link in the same
  mount (owner decision 2026-12-09: fixed in 2.0.0-beta3):
  - the `.refs-streams` folder can keep showing the listing it had when
    first opened (new streams and folders are not shown) until the
    volume is mounted again;
  - a renamed, moved or linked file's named streams, extended
    attributes, reparse data or link target can fail to read (EIO)
    until the next mount; in the worst case a stream file of the folder
    could show another file's stream. File data itself is not affected.
    After such changes, unmount and mount again before reading streams,
    or mount with `streams=xattr`.

- Files that use a feature the writer cannot write yet stay read-only per
  file (reading works), for example compressed or EFS-encrypted files,
  stream snapshots, reparse points and extended attributes; unlink and
  rename of junctions are allowed. Refused with `EOPNOTSUPP` and logged
  once with the operation.
- On a volume that has block-cloned or deduplicated (shared) clusters,
  rewriting or freeing file data is refused (`EOPNOTSUPP`): the writer
  does not keep the clusters' reference counts yet.
- On 3.4 volumes Windows upgraded: the rename, move and delete of a file
  whose number Windows gave to another file after a move are refused
  (`EOPNOTSUPP`); writing its data works.
- Refused with `EOPNOTSUPP`: symlinks, device nodes, FIFOs, sockets,
  punching holes, `RENAME_EXCHANGE`, other `fallocate` modes, and changes
  the writer does not support yet on an entry (logged once with the
  operation). `EINVAL` for names Windows cannot open (trailing dot or
  space, `CON`, `NUL`, `COM1`, and the characters `\ : * ? " < > |`) and
  for `O_DIRECT` writes in the kernel driver.
- A file with the Windows read-only attribute cannot be changed, deleted or
  replaced (`EPERM`) until `chmod u+w`; rename and move are allowed.
- On a volume Windows wrote, a data container that Windows filled
  completely while it also held metadata pages: a later free of one of
  those pages by the writer is refused and the mount turns read-only
  (nothing is written, the volume keeps its last state). Not seen on the
  lab volumes; Windows' exact form of such rows is still being checked.
- A crash can keep the first part of a `write` call that had not returned
  yet (a page-aligned part of its data, or a file emptied by an open with
  `O_TRUNC` that was under way). Data covered by `fsync` or a commit is
  never lost, and the metadata is always the old or the new state.
- Large sequential writes through the kernel driver are slower than
  through refs-fuse: the data is copied through the block device's page
  cache. Small writes, `fsync` and namespace operations need a kernel
  with the CRC library's arch code (`CONFIG_CRC_OPTIMIZATIONS`, which
  distribution kernels have) for full speed. The write speed of this
  release is stored as the baseline; later releases are gated against it.
- refs-fuse: `sync` does not reach the file system (`fsync` a file to
  commit at once), and `ls` or `stat` of an entry changed since the last
  commit may cost a commit.
- Named streams: each change rewrites the whole stream.
- Windows tools: in the test lab, `refsutil` on Windows Server 2022 did not
  finish on a volume with exactly 0 free clusters. Windows itself mounts
  and uses such a volume; free some space before running `refsutil` on
  it.

---
# linux-refs 2.0.0-beta1 release notes (pre-release)

Release date: 2026-12-05. Release gate: passed, in parts on several
commits of the 2.0 development branch, with this documented exception:
the checks (every kernel built, quality, unit and lab tests, every lab
pass including KASAN, the format facts check, perf) passed on 1628999;
the Storage Spaces part and fuzzing segments 1 and 3 on 387d363; fuzzing
segment 4 on 2cab059; fuzzing segment 2 on e42c297, except its
fuzz_strict harness, which ran its full 15 minutes on 2d43cdc after the
fix noted below. The commits after 1628999 change only test scripts (a longer VM timeout for
the KASAN kernel tests), the format facts documents, the allocator
fuzzer's model (it now models an abort after a durable checkpoint
correctly; the allocator itself was right), one unit test (a GCC 16
warning) and the strict checker's handling of empty lists (no sort, copy or compare
call with an empty, unallocated buffer; found by its fuzzer). Fuzzing: the write-path harnesses 33 minutes
each, the read-path harnesses 15 minutes each, 20,000 mutated volumes
per kernel campaign. The first release of the 2.x line, published as a
pre-release.

**Which version to use:** the 1.5.x series stays the recommended,
read-only version and keeps getting bug and security fixes. 2.0.x is the
first release of the 2.x line and may still have bugs; `mkfs.refs` (and
the write support of later 2.x releases) is experimental: use it only on
disks and images you can afford to lose.

## New in 2.0.0

- **`mkfs.refs`** makes an empty ReFS 3.4, 3.7 or 3.14 volume on an image
  file, a partition or a block device, as the Windows of that version formats
  it. `-V` is required (there is no default version): 3.4 needs Windows
  Server 2019 or newer (a newer Windows may upgrade it on mount), 3.7 Server
  2022 or newer, 3.14 Server 2025 or Windows 11 24H2. Options: label (`-L`),
  cluster size 4096 (default) or 65536 (`-c`), integrity streams (`-I`), Dev
  Drive (`--dev-drive`, 3.14), dry run (`-n`), `-f`. `mkfs -t refs --
  --fs-version 3.7 ...` finds it. See
  [docs/USAGE.md](docs/USAGE.md#mkfsrefs-20-experimental).
- **The strict checker**, `refs-info --check --strict` (ReFS 3.4, 3.7, 3.14):
  checks Windows does not make (sizes, link counts, table copies, allocation
  counts). Read-only; never repairs.
- **A shared write core** (pages, checksums, allocator, tree writer, object
  IDs, checkpoints), proven on the volumes `mkfs.refs` makes. It is only used
  by `mkfs.refs`; the readers, `refs-fuse` and the kernel driver still never
  write.

## Not in 2.0

- Writing to existing volumes (2.1), plain `rw` and log replay (2.2),
  ReFS 3.1 to 3.3 (2.3), `fsck.refs` (2.5), 1.x volumes and Storage Spaces.
- SHA-256 checksum volumes, and volumes above 3.75 TiB.

## Safety

- Nothing is written before every check passed. A mounted or held target is
  always refused, also with `-f`.
- A target with a recognised file system or partition table is refused
  without `-f`; the message names what is overwritten, also with `-q`.
- After writing, the result is checked with the strict checker (skip with
  `--no-check`).

## Windows acceptance

Every `mkfs.refs` volume kind was checked on Windows (test lab, December
2026): Windows Server 2019 (3.4), 2022 (3.7) and 2025 (3.14) mount it with
no ReFS events, `refsutil salvage` finds nothing, `refsutil leak` reports 0
and 0, Windows writes files and folders on it, and this release reads them
back as Windows wrote them. Checked: 2, 3, 10 and 40 GiB with 4 KiB
clusters, 2 GiB with 64 KiB clusters, 4096-byte sectors, a label, integrity
streams (`-I`), and Server 2025 mounting 3.4 and 3.7 volumes (it upgrades
them as it does Windows' own).

## Known limitations

- `--dev-drive` and the Windows 11 checkpoint form (`--oracle win11`) are
  refused with `not supported yet` (the Windows 11 24H2 layout is not
  documented yet); 3.14 volumes are made as Server 2025 makes them.
- `-I` with 64 KiB clusters is refused (`not supported yet`).
- Minimum volume 18 containers (1,152 MiB) on every version; maximum
  3.75 TiB.

---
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
