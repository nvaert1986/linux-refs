# How linux-refs 1.0 was tested

linux-refs reads disks that may be damaged or crafted, in the kernel. The
testing below follows from three of its principles
(the project's constitution): read-only always, never wrong data
(an error instead), and every disk is hostile. Release 1.0.0 shipped only
after its release gate passed (section 9).

## 1. Code quality and static checks

`make quality`, clean for every commit of the release:

- `checkpatch.pl --strict` (the Linux kernel's style checker) on all C code.
- kernel-doc on every documented function.
- sparse, the kernel's semantic checker, on the kernel driver.
- SPDX licence identifiers (GPL-2.0-only) on every source file, script
  and Makefile.
- The manual pages through `man --warnings` and mandoc.
- Stack frames: the driver's objects are built with
  `-Wframe-larger-than=1024` and `-Werror`; the B+ tree walkers keep their
  path on the heap (224 to 288 bytes per frame).
- Every kernel build uses `-Werror`.

**Facts check** (run against the format specification, which is kept
private): every format fact the code
cites must be verified on volumes made by Windows, unless the code only
uses it to refuse something. Release 1.0.0: 197 facts cited, 139 verified,
57 verified in their values with a general rule taken from the driver
(listed for review), 1 unverified fact used only for a log message, 0
failures.

## 2. Unit tests

- 24 unit-test suites in userspace (`make test`), KUnit-compatible: the
  boot record, superblock, checkpoints, pages, containers, B+ trees,
  object table, records, the upcase table, the namespace, attributes,
  streams, reparse data, names, the Linux mapping, partitions, memory
  allocation failures and the test helpers.
- 22 KUnit suites in the kernel, most of them the same code built both
  ways, run at every boot of a test kernel and on a real 6.18 host
  (`scripts/kunit-host.sh`).
- A test volume builder writes synthetic ReFS volumes (six layouts,
  invented content) for the tests and for fault injection.

## 3. Lab images and image tests

**The lab.** Scripted, offline Windows virtual machines (Windows Server
2016, 2019, 2022 and 2025 and Windows 11 24H2, never updated) format a
data disk, write an invented, seeded data set and record a manifest:
every path, type, size, SHA-256 of every stream, attributes, timestamps and
link counts, as Windows reports them. The images and manifests stay in a
private cache; they are not distributed. Building the same data set twice
gives the same manifest (checked).

**The images.** The 12 base and feature volumes (3.4, 3.7 and 3.14, 4 KiB
and 64 KiB clusters), four 10 GiB volumes (about 34 GiB of data and
93,121 entries in all), volumes upgraded in place (3.4 and 3.7 to 3.14,
3.1 to later versions), volumes capped at each version from 3.5 to 3.13,
4096-byte sectors, Windows 11 Dev Drives, volumes not shut down cleanly,
compressed volumes, EFS-encrypted files and reparse points.

**`make itest`** (tools and FUSE driver): every image opened, walked in
full, lookups compared with full scans, fallbacks to the second copies of
metadata, `refs-info --check`, the whole tree compared with the manifest,
every file, named stream and snapshot hashed, every integrity checksum
verified, every image extracted with `refs-extract` and mounted with
`refs-fuse`, both compared with the manifest. On the 12 base and feature
volumes alone: 60,448 files, every named stream and every snapshot, 36 of
the files with integrity streams and every data checksum verified.

**`make itest-large`**: the same for the four 10 GiB volumes, including a
full extraction and the whole volume through a FUSE mount.

**A second implementation as oracle.** The independent open-source
refsprogs tools were run (never read) and their output compared: volume
details, listings (names and sizes) and file contents (241 checks, no
difference; where refsprogs cannot read a file, our result was checked
against the manifest).

## 4. The FUSE driver

- `refs-fuse` tests in `make test`: every layout, owner and mode options,
  partitions and offsets, ten kinds of change refused with `EROFS`, a
  failing read, refusals at mount, damaged volumes.
- The whole `make itest` mount pass with an AddressSanitizer and
  UndefinedBehaviorSanitizer build of `refs-fuse`: no report.
- A build and test against libfuse 3.10, the oldest supported version, in
  a container.

## 5. The kernel driver

**Test kernels.** Minimal kernels (tinyconfig plus `tests/kernel/config/`)
built from signature-checked kernel.org sources: Linux 6.18.x, 7.0.14 and
7.3.x, each with the driver built in and as a module; 6.18.0, the first
release of the minimum version, built with `-Werror` (compatibility code
is chosen from the kernel's headers, not its version).

**Lab passes** (`tests/kernel/lab-pass.sh`): each kernel boots in QEMU
with KVM, 4 CPUs and 2 GiB, a static test program as init and the lab
images attached read-only, up to four volumes mounted and walked at once.
For every volume: the listing compared with the manifest (paths, types,
sizes, the four times, link targets, inode numbers: never 0, shared only by
hard links), every entry found by its name in upper case, in lower case
and with its last letter in the other case (each spelling on a mount of its
own, or the dentry cache would answer), the SHA-256 of every file and
stream, holes read as zeros,
the streams folder, xattrs and Windows attributes, the expected refusals,
the `nocsum` reads of damaged copies, and module load and unload for the
module variant. Mount refusals: `rw`, remount to `rw`, a volume that is
not ReFS, damaged volumes.

**Read-only proof.** The disks are attached read-only and the console is
checked for any write attempt to a read-only device; `make itest
ITEST_ARGS=--verify-images` compares every lab image with its recorded
SHA-256 afterwards.

**Sanitizers and stability.** A KASAN kernel (generic, inline) with
UBSAN runs every lab pass with `panic_on_warn=1`, so any memory error,
undefined behaviour or kernel warning fails the run. Every test kernel has
the hung-task detector (a task blocked for 120 s panics the VM) and the
init has a watchdog that dumps all tasks if a volume stops making progress.
Since the 4-CPU correction (section 10), the walkers run truly in parallel,
so mounts, lookups and reads race against each other on several CPUs.

## 6. Hostile input

**Fault injection.** 48 volumes from the test builder with targeted damage
(8 kinds, among them a broken object tree, differing metadata copies, a
damaged superblock, damaged namespace records and boot records of a newer
or older version, on 6 layouts), mounted where they mount and walked;
plus damaged copies of lab volumes with a corrupted integrity file, which
must give `EIO` for exactly that file.

**Userspace fuzzing.** Twelve libFuzzer harnesses with AddressSanitizer
(including LeakSanitizer) and UndefinedBehaviorSanitizer, one for every
parser: `fuzz_vbr` (boot record), `fuzz_supb` (superblock), `fuzz_ckpt`
(checkpoint), `fuzz_page` (metadata pages), `fuzz_btree` (B+ tree walks),
`fuzz_ns` (directories and names), `fuzz_data` (file data, extents,
checksums), `fuzz_dev` (the block reading layer), `fuzz_part` (partition
tables and VHD footers), `fuzz_compress` (compressed data, 1.1),
`fuzz_ea` (extended attributes, 1.2; `fuzz_data` and `fuzz_open` also
read the EAs of their records) and `fuzz_open` (whole volumes). Fuzz builds accept
checksum mismatches so mutated input reaches the parsers. Campaigns during
development ran hundreds of millions of inputs (for example 211 million on
the boot record parser alone); the corpora reached 85.5 % of the lines of
the core's volume and tree parsers when measured (spec 003). The one finding of development (a boot record that gave a
volume of 0 clusters) was fixed with a regression input.

**Kernel image fuzzing** (`tests/kernel/campaign.sh`): damaged volumes
through the real kernel driver.

- Inputs: every volume of the `fuzz_open` corpus turned into a disk image
  (1,090), and seeded mutations of builder and lab volumes
  (`fuzz/mutate.py`: bit flips, random bytes, boundary integers, splices
  and zeroed ranges, aimed at the boot records, page headers and page
  bodies; the same seed always gives the same volume).
- Two kernels: the KASAN kernel, and the "fuzz kernel", the KASAN kernel
  with metadata checksum mismatches accepted (a testing-only option,
  `CONFIG_REFS_FS_FUZZ`, checked off in every release configuration), so
  damage gets past the checksums into the parsers. About half of the
  mutated volumes still mount and are walked and read in full.
- 24 volumes per VM boot; only an oops, a sanitizer report, a hang or a
  write counts as a finding. A chunk with a finding keeps its volumes and
  seeds for reproduction.

## 7. Security review

The threat model is a malicious or damaged disk, read by the kernel
([SECURITY.md](../SECURITY.md)). What the code does about it:

- Every on-disk value is checked before use: offsets and lengths against
  their buffers (overflow-safe helpers, unit-tested at the edges), counts
  and sizes against limits, versions and signatures.
- No unbounded recursion, loops or allocations: tree depths are limited,
  cycles are detected, sizes are capped before allocating.
- Every metadata page is checksummed and the second copy is tried when the
  first is bad; data checksums are verified per unit.
- Only facts verified on real Windows volumes are used to read data
  (section 1); anything else is refused.
- Nothing writes: the core's device interface has only a read
  operation, the kernel driver forces `SB_RDONLY` and refuses any `rw`
  mount or remount, the FUSE driver refuses every change, the tools open
  their input read-only.
- The checks above are what the sanitizers, fault injection and fuzzing
  (sections 4 to 6) attack.

## 8. Reproducing

| What | Command |
|---|---|
| Quality checks | `make quality` |
| Unit and tool tests (no lab needed) | `make test` |
| Image tests (needs the lab cache) | `make itest`, `make itest-large` |
| Test kernels | `tests/kernel/build-kernel.sh VERSION builtin\|module\|kasan\|fuzz` |
| Kernel lab pass | `tests/kernel/lab-pass.sh BZIMAGE` |
| ReFS on Storage Spaces (needs linux-storage-spaces and its lab pools) | `make itest-spaces` (tools and `refs-fuse` over `sspaces-export`), `tests/lab/itest-spaces-kernel.sh` (the kernel driver on the exported spaces), `make itest-spaces-dm` (through `dm-sspaces` in the test VMs; kernels from `SSPACES_DIR=... build-kernel.sh VERSION KIND`) |
| Userspace fuzzing | `make fuzz` (short), or the harnesses in `userspace/build/` |
| Kernel campaign | `tests/kernel/campaign.sh --corpus --count N BZIMAGE DIR` |
| The release gate | `scripts/release-gate.sh all`, then `status` |

The lab images and the lab that makes them are not published. `make itest`
and the kernel lab passes run on any images that come with a manifest in
the documented format (`tests/lab/generator/manifest-schema.md`).

## 9. The release gate

`scripts/release-gate.sh` runs five parts that must all pass on the same
commit; any code change means running them all again.

| Part | Contents | Result |
|---|---|---|
| checks | quality, unit and image tests, the facts check, nine test kernels built, lab passes on 6.18.0 (batch a), 6.18.64, 7.0.14 and 7.3.5 built in, the three modules, all lab passes on the KASAN kernel | passed (23 of 23; every test VM on 4 CPUs; KUnit 22/22 in every boot) |
| segment 1 | `fuzz_btree`, `fuzz_ckpt`, `fuzz_data` for 33 minutes each with 8 workers; the first quarter of the kernel campaign | passed: 38 M, 311 M and 412 M runs |
| segment 2 | `fuzz_dev`, `fuzz_ns`, `fuzz_open`; the second quarter | passed: 2.4 G, 1.6 G and 0.2 M runs |
| segment 3 | `fuzz_page`, `fuzz_part`; the third quarter | passed: 551 M and 557 M runs |
| segment 4 | `fuzz_supb`, `fuzz_vbr`; the fourth quarter | kernel campaign quarter 4 and `fuzz_supb` (327 M runs) passed; `fuzz_vbr` stopped after about a minute by an out-of-date check in its own harness, not a driver error (fixed; not rerun, the owner's decision; section 10) |

For a fix release the part `short` can replace the four segments (owner's
decision per release): the harnesses that reach the changed code, the
writer fuzzer, and a quarter of the corpus volumes and a quarter of the
mutated volumes on each of the two kernels. `--write-harnesses` takes the
harnesses that write, `fuzz_fsck` among them, in place of the usual ones.

The kernel campaign of the gate: the 1,090 corpus volumes and 40,000
mutated volumes on each of the two kernels, with three VMs per kernel.
Results (commit ee3c58a, 2026-11-22): 41,473 volumes per kernel (a few
hundred twice, section 10), 18,714 of them mounted and read in full on the
KASAN kernel and 21,802 on the fuzz kernel; no finding. A bonus run in idle
time added about 15,600 volumes, also without a finding. Userspace: 6.2
billion runs in all, no finding in the core or the tools.

## 10. Corrections

Flaws found while preparing the release, and what was done about them:

- **KASAN was not active** in the first "KASAN" passes (found 2026-11-21):
  the minimal kernel configuration enables `SLUB_TINY`, which excludes
  KASAN, and the build script only warned about options that did not
  survive. Those passes had UBSAN, the hung-task detector and the
  watchdog, not KASAN. Fixed: the KASAN configuration disables
  `SLUB_TINY`, and a requested option missing from a kernel configuration
  now fails the build. All lab passes were repeated with KASAN active.
- **The test VMs used one CPU** (found 2026-11-22): the minimal kernels had
  no ACPI, and without it the guest saw only one of its 4 CPUs, so the
  parallel walkers took turns. Fixed: ACPI is on, and a test run fails if
  the guest does not bring up 4 CPUs. Every kernel result in this document
  and in the release gate comes from 4-CPU runs.
- **`fuzz_vbr` stopped early in the release gate** (2026-11-22): the
  harness checked that an accepted boot record always has 512-byte
  sectors, a rule that stopped being true when 1.0 gained 4096-byte
  sectors on ReFS 3.14 (EXP-022). In segment 4 it found boot records with
  4096-byte sectors that the driver correctly accepts (an unknown later
  version with `force_version`) and stopped its eight workers after about
  a minute. The driver was right; the harness check was out of date. It is
  fixed, with the inputs kept as regression seeds. The owner chose not to
  rerun `fuzz_vbr` for the gate: the boot record parser had over 200
  million fuzzing runs during development, and in the gate it was also
  exercised through `fuzz_open` and the kernel campaign (which mutates
  boot records, under KASAN).
- **Six gaps in the driver's checks** (found 2026-11-23, after the gate,
  while checking the code against new format facts). The serious one: a
  stored name longer than 255 UTF-16 code units, which the format does
  not allow, was not refused, and the kernel driver, `refs-fuse` and
  `refs-extract` copied it into 510-byte buffers, a buffer overflow on a
  hostile volume. The fuzz harnesses exercise the core, which kept such a
  name where it lay, and the kernel campaign's mutations never built a
  valid row with a key that long. The other five were smaller: an extent
  whose first and last clusters lie in different containers, container
  IDs 0 and 1, a snapshot that names element 8, sizes of 2^63 or more,
  and the lower bound of checkpoint root and payload offsets. All six are
  refused as damage now, each with a regression test. After the fixes
  the gate's checks ran again (builds, quality, the unit tests, `make
  itest`, `make itest-large`, and the kernel lab passes on every kernel,
  built in, as a module and with KASAN) with no failure (the 7.3.5
  built-in pass in two parts, as its first run was interrupted). The fuzz
  and kernel campaigns of the gate were not rerun (the owner's decision:
  the fixes only add refusals).
- **A whole compressed volume refused** (found 2026-11-23 on two new lab
  images of Windows 11 volumes with several compressed containers). Two
  causes: the driver bounded the number of container-table rows by the
  containers the volume can hold, but compression adds rows; and it
  refused any row with more than one range when the volume was opened,
  while Windows stores a compressed container in two ranges when its data
  crosses a reserve area. Either way the whole volume was refused instead
  of only its compressed files. The bound is now twice that, and a
  compressed container's row may have up to four ranges (its files are
  refused per file, as before). The unit tests and `make itest` (with both
  images: every file read except the compressed ones) passed after the
  fixes.
- **A kernel crash on a remount with options** (found 2026-11-23 by an
  independent code review). The kernel driver did not set up its option
  storage for a remount, so a remount with any of its options (for
  example `mount -o remount,ro,uid=0`, or libmount repeating the
  `/etc/fstab` options) dereferenced a NULL pointer. Only root can
  remount; it is not reachable from a disk. Fixed: a remount's options
  are checked and kept unchanged. The test VM's mount checks remount with
  options and with a bad one (refused), with no kernel report.

## 11. New in 1.1

What release 1.1 added to the tests, and its release gate (passed on
commit 85f4c8e, 2026-11-23, without exceptions):

- **The release gate.** `checks` (25 of 25: quality, unit and image tests,
  the facts check, every test kernel built, the lab passes on 6.18,
  6.18.64, 7.0.14 and 7.3.5 built in and as modules and under KASAN, and
  the benchmark against release 1.0.0's numbers: nothing slower) and the
  four fuzzing segments, with a budget the owner set for 1.1: 15 minutes
  per harness (1.0: 33) and 20,000 mutated volumes per kernel campaign
  (1.0: 40,000). The eleven userspace harnesses ran 4.26 billion inputs;
  the kernel campaigns tried 21,849 volumes each (1,849 corpus volumes and
  20,000 mutated ones), 10,777 of them mounted and read in full on the
  KASAN kernel and 12,468 on the fuzz kernel. No finding.
- **A finding before the gate.** A fuzzing round on the evening before
  found an out-of-bounds read in the B+ tree code (a page claiming to be
  an inner node without rows; release 1.0.0 has it too); fixed, with a
  unit test and a regression input, before the gate's commit (release
  notes, "Fixed in 1.1.0").

- **ReFS 3.1.** The four Server 2016 volumes (4 KiB and 64 KiB clusters,
  base and features), the volumes captured before their upgrade, and 3.1
  on 4096-byte sectors (4 KiB and 64 KiB clusters) read every file equal
  to the manifest through the tools and `refs-fuse` (`make itest`); the
  test builder has two 3.1 layouts, also in the fault-injected kernel
  batch.
- **Compressed data.** Eight compressed lab volumes made by Windows
  (Server 2025, Windows 11 and volumes capped at 3.12 and 3.13; LZ4 and
  ZSTD; one, two and three compressed containers per volume; a container
  in two ranges) read every file equal to the manifest through `refs-cat`,
  `refs-extract` and `refs-fuse`. The test builder makes compressed
  volumes without a compressor (raw units, hand-made LZ4 blocks and ZSTD
  frames) with 18 kinds of damage, each refused as it must be; forms not
  verified on real volumes when they were written (three or four ranges,
  3.8 to 3.11, format 3, CRC-64 unit checksums) are read on builder
  volumes with their switches on and refused with them off; 3.8 to 3.13
  and CRC-64 units were then verified on Windows volumes and are read by
  default (every minor version from 3.8 to 3.13 has its own lab volume). Builds without liblz4 or without libzstd
  refuse exactly the files of that format. An eleventh fuzz harness,
  `fuzz_compress`, mutates the compression structures and the compressed
  data of builder volumes and drives the codecs directly; its corpus
  reaches every refusal of the compression code that a damaged volume can
  reach. Through the kernel driver (6.18.64 built in, as a module and
  under KASAN) every compressed lab volume reads equal to its manifest,
  and a campaign trial mounted and read 175 of 192 mutated compressed
  volumes on the KASAN and fuzz kernels without a finding.
- **A correction to the kernel campaign's tool.** `fuzz/mutate.py`, which
  makes the mutated copies, lost data when it copied a base image with
  many data extents (it read through a buffered reader while moving the
  same file descriptor with `SEEK_DATA`): those copies missed metadata
  pages, so they were refused at mount and tested only the open checks.
  Found when no mutated compressed volume mounted; fixed (positional
  reads, a copy is byte-identical to its base). Release 1.0's campaign
  used mostly builder volumes (one extent each), and its counts of
  mounted volumes stand; a lab image among its bases could have lost
  pages the same way, which only means fewer of those were read in full.
- **Extended attributes.** `make itest` reads the EA lab volumes (3.10
  and 3.14, Server 2025 and Windows 11) against their manifests; a folder
  holding a subdirectory with EAs lists (the 1.0.0 bug above).
- **The verified-page caches.** All unit suites pass with and without the
  userspace cache; the cache keeps a page only under its exact locations
  and expected checksum (a test reads two references to one location with
  different checksums); `refs-fuse` passes its tests with the cache on and
  off; the kernel cache has its own KUnit suite.
- **The benchmark** (`tests/perf/`): a test VM (4 CPUs, 2 GiB) times the
  kernel driver on seven lab volumes (3.4, 3.7 and 3.14 with 4 KiB and
  64 KiB clusters, and a 10 GiB 3.14 volume): mount, a tree walk, listing
  the largest directory, reading every file, 4 KiB random reads and a stat
  of every file, cold (caches dropped) and warm, three runs each. Release
  1.0.0 and 1.1.0 were measured on the same machine one after the other
  (the numbers are in the release notes); each release's numbers are
  stored once (`tests/perf/baseline/`, with the machine they were
  measured on) and the release gate compares the next release with them:
  a metric more than 10 % and more than 5 ms slower fails it. Releases
  are compared with each other, not with the kernel's NTFS driver: NTFS
  keeps no checksums on its metadata, ReFS does, and every one of them is
  still checked.
- **Two corrections to the test tools found on the way.** The test VM's
  watchdog (no progress for 30 s means a hang) did not count the
  benchmark's own work, so a long benchmark step looked like a hang; it
  counts every entry, read and stat now. And `make itest` now includes the
  volumes with extended attributes.

## 12. New in 1.2

What release 1.2 added to the tests, and its release gate (passed on
commit 0f112c9, 2026-11-24, with one accepted known issue, below):

- **The release gate.** `checks` (24 of 25: quality, unit and image
  tests, the facts check, every test kernel built, the lab passes on
  6.18, 6.18.64, 7.0.14 and 7.3.5 built in and as modules and under
  KASAN) and the four fuzzing segments, with the budget of 1.1 (15 minutes
  per harness, 20,000 mutated volumes per kernel campaign). The twelve
  userspace harnesses ran 6.0 billion inputs; the kernel campaigns tried
  25,559 volumes each (5,559 corpus volumes and 20,000 mutated ones) on
  the KASAN kernel and on the fuzz kernel, 12,529 of them mounted and read
  in full on the KASAN kernel and 15,163 on the fuzz kernel. No finding.
- **The benchmark and the known issue.** The 25th check, the benchmark
  against 1.1.0's stored numbers, failed: while it ran, the test machine
  was also doing other heavy work, and the numbers swung by 10 to 35 %.
  On a quiet machine, 1.1.0 and 1.2.0 were then measured back to back
  (1.1, 1.2, 1.1): 1.2 equals 1.1 except one metric, the cold `stat` of
  every file on the 64 KiB Server 2025 volume, 10 to 14 % slower, while
  1.1 against itself showed no drift. Six alternating runs of that volume
  afterwards put the real difference lower: cold `stat` about 4 %, a cold
  tree walk about 7 % (some 1.5 microseconds per file), warm 8 to 12 %
  faster than 1.1; it came with the ReFS 1.x support (a bisection), and no
  single costly step was found. It is listed as a known issue of 1.2.0. Since
  then a speed failure against stored numbers is checked this way, with
  the previous release measured again alongside, before it counts.
- **ReFS 1.x.** Every lab volume of Windows Server 2012 and 2012 R2 (1.1
  and 1.2, base and feature volumes, volumes later used by Server 2016 to
  2025, and volumes not shut down cleanly) reads every file equal to the
  manifest through the tools, `refs-fuse` and the kernel driver (6.18.64
  built in, as a module and under KASAN, 7.0.14 and 7.3.5). The test
  builder makes 1.1 and 1.2 volumes with six kinds of damage, each refused
  as it must be, also in the fault-injected kernel batch; the fuzz
  harnesses and the kernel campaign have 1.x seeds and bases.
- **Stream snapshots and extended attributes.** The snapshot lab volumes
  (3.7 and 3.14, 4 KiB and 64 KiB clusters) show every snapshot as a file
  with Windows' content, through both drivers and `refs-extract
  --snapshots`; the extended attribute volumes show every EA as an xattr.
  A twelfth fuzz harness, `fuzz_ea`, drives the EA parser.

## 13. New in 1.3

What release 1.3 added to the tests, and its release gate (passed on
commit 4d7103a, 2026-11-25, without exceptions):

- **The release gate.** `checks` (25 of 25: quality, unit and image
  tests, the facts check, every test kernel built, the lab passes on
  6.18, 6.18.64, 7.0.14 and 7.3.5 built in and as modules and under
  KASAN, and the benchmark against 1.2.0's stored numbers: nothing slower)
  and the four fuzzing segments with the budget of 1.1 and 1.2 (15 minutes
  per harness, 20,000 mutated volumes per kernel campaign). The thirteen
  userspace harnesses ran 6.98 billion inputs (`fuzz_efs` alone 1.47
  billion); the kernel campaigns tried 27,730 volumes each (7,730 corpus
  volumes and 20,000 mutated ones), 14,023 of them mounted and read in
  full on the KASAN kernel and 16,978 on the fuzz kernel. No finding.
- **EFS decryption.** Three lab volumes made by Windows Server 2025 with
  their test keys (made for the lab, invented data): one user; users,
  a recovery agent, ECC user keys (metadata version 4); two users and a
  recovery agent. `make itest` reads each with every one of its keys
  through `refs-cat`, `refs-extract` and `refs-fuse`: every file a key
  opens equals the Windows manifest, every other one is refused (never
  read wrong), and an ECC key is refused at start. A unit suite makes its
  own RSA keys and certificates and encrypts test data the way Windows
  does (both metadata versions, recovery agents, damaged and wrong keys);
  the stream layer is tested with a fake decryptor that would show any
  wrong offset, partial unit or decrypted hole. A thirteenth fuzz harness,
  `fuzz_efs`, drives the `$EFS` parser and the key block checks, and
  `fuzz_data` reads encrypted builder records through a fake decryptor.
  An independent review of the key handling found no memory-safety or
  wrong-data problem; its smaller findings (a limit of about 60 open
  encrypted files in `refs-fuse`, wiping, a dump guard) were fixed. Builds
  without OpenSSL pass the unit tests and have no `--pfx` options.
- **Windows sockets.** The AF_UNIX sockets of two lab volumes show as
  sockets through both drivers (opening one fails with `ENXIO`) and are
  skipped by `refs-extract`; both drivers mount with `nodev`.
- **The 1.2 known issue.** Six alternating runs of 1.1 and 1.2 measured
  the cold-`stat` difference at about 4 % (a cold tree walk about 7 %),
  below the gate's limit; it came with the ReFS 1.x code and has no
  single costly step (release notes of 1.2.0).

## 14. New in 1.4

What release 1.4 added to the tests, and its release gate (passed on
commit 1537cea, 2026-11-25, without exceptions):

- **The release gate.** `checks` (as in 1.3: quality, unit and image
  tests, the facts check, every test kernel, the lab passes on 6.18,
  6.18.64, 7.0.14 and 7.3.5 built in and as modules and under KASAN, the
  benchmark against 1.3.0's stored numbers) and the new part `spaces`
  (below). The code of the driver, the FUSE driver and the tools is the
  code of 1.3.0 (only the version line differs), so the four fuzzing
  segments of the 1.3 gate (commit 4d7103a: 6.98 billion userspace inputs,
  27,730 volumes per kernel campaign) count for 1.4 (owner decision); the
  gate script checks that the code is unchanged before it accepts them
  (`--fuzz-from`). Results: `checks` 25 of 25 (the benchmark: no metric
  more than 10 % and 5 ms worse than 1.3.0, none above 1.5 times ntfs3);
  `spaces` 8 of 8 (below); the four segments carried over, the code
  verified unchanged apart from the version line and a unit-test fixture
  made to build with OpenSSL 4 (all 28 unit suites pass with OpenSSL
  3.5.9 and 4.1.0).
- **ReFS on Storage Spaces** (part `spaces`). The 36 lab spaces of
  linux-storage-spaces (28 pools made by Windows Server 2016 to 2025,
  Windows 10 and 11: simple, two- and three-way mirror, single and dual
  parity, fixed and thin; degraded and replaced pools, also with their
  returning stale member):
  - served over nbd by `sspaces-export`, every space read through
    `refs-info --check`, `refs-ls`, `refs-cat`, `refs-extract` and
    `refs-fuse`, every file equal to the pool's manifest (`make
    itest-spaces`);
  - the same exported spaces walked by the kernel driver in the test VMs
    on 6.18.64 (built in, module, KASAN) and 7.3.5
    (`tests/lab/itest-spaces-kernel.sh`);
  - the member disks attached to test VMs, every space set up through the
    `dm-sspaces` target, its ReFS partition mapped and walked by the kernel
    driver on the same four kernels, the target's KUnit suite included
    (`tests/lab/itest-spaces-dm.sh`; kernels built with `SSPACES_DIR`).

## 15. New in 1.5

What release 1.5 adds to the tests (the release gate passed on commit
0ed66d1, 2026-11-26, at the 1.1 to 1.3 fuzz budget; the LTO build fix
8cfd578 after it was checked with the unit, tool and lab tests, the
quality check and 15 minutes of fuzz_img):

- **Disk images** (spec 021). Every base lab image (3.1, 3.4, 3.7, 3.14)
  converted by `qemu-img` to VHDX, dynamic VHD, qcow2 version 2, qcow2
  with zstd-compressed clusters, qcow2 with subclusters, and an empty
  qcow2 overlay over the VHDX: the whole virtual disk through the image
  layer has the SHA-256 of the original, and `refs-info --check`, the
  tree and `refs-cat` pass on each (48 containers, `make
  itest-containers`). Further conversions (fixed and 1 MiB-block VHDX,
  512-byte and 2 MiB qcow2 clusters, deflate) and four backing chains
  written with `qemu-io` (over qcow2, over raw, with subclusters, three
  levels) equal the same writes on a raw copy. A unit suite of 34 cases
  builds images of all three formats from their published documents
  (differencing VHDX and VHD, a VHDX log with data and zero descriptors,
  every refusal) and passes, also under AddressSanitizer and UBSan.
  `fuzz_img`: 28.2 million runs, no finding. Images made by Windows
  (Server 2025: dynamic and fixed VHDX, dynamic VHD, a differencing VHDX
  over its base, a VHDX whose log Windows replayed): the whole virtual
  disk equals the SHA-256 Windows read through \\.\PhysicalDriveN, and
  every file the manifest; a VHDX left with its log (VM powered off while
  writing) replayed in memory equals Windows' replayed copy.
- **ReFS 3.2 and 3.3** (spec 022). The eight lab volumes made by Windows
  10 1703 and 1709 in offline VMs (base and feature volumes, 4 KiB and
  64 KiB clusters) through every tool, `refs-fuse` and the kernel driver
  (6.18.64, 7.3.5): every file and stream equal to the manifest; the
  fifteen captures of volumes upgraded from them by Server 2019, 2022 and
  2025 (cache/upgrade32) likewise.
- **4096-byte sectors** (spec 024). The nine lab volumes of 3.2, 3.3, 3.4,
  3.7 and 3.14 on 4096-byte sectors (cache/4kn) through the tools and the
  kernel driver: every file equal to the manifest; and eight volumes of
  the intermediate versions 3.5, 3.6 and 3.8 to 3.13 on 4096-byte sectors
  (EXP-157 to EXP-164, made by a capped upgrade): `refs-info --check`
  clean (the backup VBR keeps 3.4), every file equal to the manifest (on
  3.5 the files written before the upgrade, which Windows itself cannot
  open there, equal the manifest taken before it, cache/4kn35); 3.6 and
  3.8 to 3.13 through the kernel driver too.
- **The older checkpoint** (spec 023). On the base volumes of 3.4, 3.7
  and 3.14 the tree through the older checkpoint equals the manifest; on
  the six volumes cut off while a writer ran (cache/unclean) every path
  read through it is one state the writer confirmed, never a later one
  than the newest checkpoint gives (`unclean-check.py --older`).
- **Deleted files** (spec 025). The 18 stepped captures of cache/forensics
  (3.4, 3.7, 3.14; 4 KiB and 64 KiB clusters; after deleting, writing new
  files and filling to 95 %), against the RE track's block markers: no
  file reported complete or unverified holds wrong bytes, every deleted
  file whose row survived is found, overwritten and partial files as the
  markers show (`recover-check.py` in `make itest`). `fuzz_recover`: 1.34
  million runs, no finding.
- **The redo log** (spec 026, F3). On the six volumes of cache/unclean
  (3.4, 3.7, 3.14; live snapshot and hard power-off while a writer ran),
  `refs-log` names every file whose last confirmed state at the capture
  moment is newer than the checkpoint's (one rename at the moment of the
  cut excepted, as F-LOG-007 found), and lists nothing as after the
  checkpoint that is not (`log-check.py` in `make itest`). `fuzz_log`
  (the record parser): 8.4 million runs in a minute, no finding.
- **The change journal** (spec 027, F4). On the stepped captures of
  cache/usn (EXP-152 on 3.4, EXP-153 on 3.7, EXP-154 and EXP-155 on
  3.14 with 4 KiB and 64 KiB clusters; EXP-156 on 3.14 after one and two
  wraps, 319,472 and 319,466 records: journal created, files
  written, renamed, 24,000 files created and deleted, journal deleted),
  every record `refs-usn` lists equals Windows' `fsutil usn readjournal`
  CSV taken with the capture, field by field (USN, name, reasons, time,
  attributes, 128-bit file and parent ID, version, length), and the
  journal ends at fsutil's Next USN; the path of every live file in the
  step's manifest is right, and every folder named from the journal is
  one of an earlier step (`usn-check.py` in `make itest`). A unit suite
  covers the record versions, the walk with and without a known end (old
  pages after the end), a start inside a page, the wrap segments with
  EXP-156's values, and refusals. `fuzz_usn` (segments and records):
  379 million runs in 10 minutes, no finding.
- **AddressSanitizer and UBSan on real data.** Every tool and `refs-fuse`
  built with ASan and UBSan (clang, leaks on, stop at the first report)
  through the whole `make itest` (every lab image, cache/usn,
  cache/unclean, cache/replayed, cache/forensics): all passed, no
  report.
- **An independent review** of the image layer and `refs-recover` by a
  separate agent: 18 findings checked and fixed; every test above passed
  again after the fixes.

## 16. New in 2.0 (in development)

2.0 adds `mkfs.refs` (ReFS 3.4, 3.7 and 3.14), the read-only strict checker
(`refs-info --check --strict`) and the shared write core they are built on.
How to run the tests for them:

| What | Command |
|---|---|
| Unit tests of the write core, the layout, the content and the tool, the exit codes of `mkfs.refs` | `make test` (builds the test build, runs `tests/mkfs/exit-codes.sh`) |
| The image matrix: every version at 4 and 64 KiB clusters, 512- and 4096-byte sectors, the sizes of the format grid (and sizes between), each opened by `refs-info` and `refs-ls` and checked with `--check --strict`: zero findings; the same options with `--seed` and `--time` twice give the same bytes | `tests/mkfs/run-matrix.sh [build dir] [sizes in MiB]` |
| Forced format over ext4, F2FS, swap, GPT and ReFS images leaves no old signature (`blkid -p`, `wipefs`); without `-f` the old signature is refused | `tests/mkfs/overwrite.sh [build dir]` |
| The strict checker on the lab image sets: clean images give no error and no warning, every must-find image an error of its check | `tests/lab/strict-check.sh BUILD_DIR [CACHE_DIR]` |
| Integration tests on the lab images | `make itest` (`tests/lab/itest.sh`) |
| `fsck.refs`: every kind of damage it repairs, on ten Windows-made volumes from 1.1 to 3.14: found, repaired, files unchanged, undone byte for byte | `tests/lab/fsck-damage.sh DIR [KIND...]` |
| `mkfs.refs` for 1.1 and 1.2: 11 volumes from 512 MiB to 5 TiB, both sector sizes, a label and integrity; files written with `refs-fuse`, the strict check, `fsck.refs`, the files read back | `tests/lab/mkfs-1x-write.sh [DIR]` |
| The kernel driver on new 1.1 and 1.2 volumes of `mkfs.refs`: 80 operations on each of ten volumes from 512 MiB to 100 GiB, with power cuts | `tests/lab/mkfs-1x-kernel.sh BZIMAGE DIR [CUTS]` |
| The Windows check of a volume (the version's own Windows mounts it, writes to it and checks it) | `tests/lab/w20/wincheck.sh IMAGE [--step FILE] [--out DIR]` |
| The crash harness without a VM: write log, `logdev` (NBD, also against `qemu-io`), the crashlog build (`B=build/crashlog`) recording `mkfs.refs`, cuts with seeded loss, the operation states | `tests/crash/test-crash.sh` (part of `make test`) |
| Power cuts of a recorded run: cut points, strict checker, reader and per-operation old/new state per cut | `tests/crash/crash-run.sh --image SEED --log LOG --out DIR [--step S --ops OPS.json --version V]` |

The two `tests/mkfs` scripts take the build directory that holds
`mkfs.refs.test` (default `userspace/build`; `make test` builds it there and
the other tools in `userspace/build/test`). They use image files in a
temporary directory only, need no root and no lab, and skip a case whose
helper tool is missing.

**The test build.** `mkfs.refs.test` is the same tool linked with
`userspace/tests/refs_mkfs_testvals.c`. Every format-time value now comes
from the format facts, in the shipped tool as in the test build (Q-100); the
test build adds only the test options `--seed`, `--time` and
`--min-containers` (reproducible images, layout corners) and marks its
volumes with `MKFSTEST` (the label without `-L`, and the end of row 0x520 of
the volume information). It is built only by `make test` and
`make -C userspace test`, is never installed and is in no package.
`wincheck.sh` refuses any image that carries the marker: give Windows only
volumes of the shipped `mkfs.refs`.

**The Windows runner.** `wincheck.sh` is run by the lab track, not by
`make test`. It takes a raw partition image, a raw GPT disk or a fixed VHD,
attaches a copy (never the original) in the lab VM that matches the version
(3.4: Server 2019, 3.7: Server 2022, 3.14: Server 2025), lets Windows mount,
scan and optionally run a step file, and brings back `result.json` and the
volume as Windows left it. Exit status 0 only when every stage passed and
Windows reported no ReFS error. The lab and its images are not published.
Windows acceptance of volumes made by the shipped tool is pending (spec 040
part J); since Q-100 the shipped tool makes 3.4, 3.7 and 3.14 volumes.

### The writer in the release gate (spec 039, release 2.1, in development)

`scripts/release-gate.sh write` runs first (from 2.3, before `checks`:
it builds the kernels it uses, 6.18.x module, KASAN, lockdep and
nowrite, itself; `checks` then only brings them up to date) and before
the fuzzing segments; `all` runs write, checks, spaces, upgrade,
segments 1 to 4, and `status` lists `write`. It is never carried over with `--fuzz-from`. Its steps:

- refs-fuse read-write: every step file of the round-trip set (`--rset`,
  default `/mnt/vm/linux-refs-w21/roundtrip-2`) `--rsteps` times through
  `tests/lab/w21/fuse-e2e.sh` (strict checker, reader, live view and step
  model; since 039 T012 also no more leaked-cluster warnings, F-WR-038,
  than the seed), three long sequences per version, `fuse-fuzz.sh` for 30 minutes,
  the crash runs of `fuse-crash.sh` (`--cuts` logged-device cuts and a
  process kill per version) and `tests/soak/fuse-soak.sh`;
- the crash steps (refs-fuse and kernel) run through
  `tests/lab/w21/cut-accept.sh`: they pass when every cut's strict
  checker, reader and replay are clean, the tool reports no failure of
  its own and no cut is "lost" or "other"; "prefix" cuts (data of a
  write no fsync or sync covered, not written back yet: 037 Open 2) are
  counted in the step log, not failed;
- the journal: `tests/lab/w21/journal-run.sh` on the lab's journal step
  images (3.7 exp233, 3.14 exp234): a generated step file through
  `fuse-e2e.sh` (the journal still walks and grew), then a loop of
  create, write, rename and unlink until the 32 MiB journal wrapped; after
  the unmount the strict checker, the walk from a First USN above 0 and
  every whole loop iteration's records (036 T020, T021, the Linux side;
  about 30 s each);
- the fault classes (SC-001): `tests/lab/w21/fault-check.sh` builds the
  tools four times with one fault each (`REFS_TEST_FAULT` 1 to 4: a wrong
  reference row, a checkpoint without its flush, a missing journal
  record, a leaked cluster; never in a normal build) and runs the step
  that must find it (fuse step, fuse crash cuts, journal wrap, fuse
  step); each must fail (about 1 minute after the builds);
- the kernel: `write-itest.sh`, `write-gate-itest.sh` and
  `write-step-itest.sh` on the 6.18.x module and on the KASAN and lockdep
  kernels (`panic_on_warn`), `tests/lab/w21/kernel-crash.sh` (cuts and a
  QEMU kill per version) and `tests/soak/kernel-soak.sh` on KASAN; the test
  VMs take the lab VM lock (`run.sh`); the three write itests boot with
  every KUnit suite and default to `VM_TIMEOUT=900` (KASAN alone needs
  more than run.sh's 300 s on a busy machine); `checks` runs
  `write-itest.sh` on every other kernel it builds too (it ends with new
  3.1, 3.4, 3.7 and 3.14 volumes on which names that differ only in case
  are made, renamed and deleted, as `refs-fuse-rw-test.sh` does with
  `refs-fuse`: the second name is refused with `EEXIST`; then with copies
  of the lab's 1.1 and 1.2 images: the steps of `tests/kernel/v1x-rw.h`,
  which `refs-fuse-rw-test.sh` runs on `refs-fuse`, a full volume, a freeze
  and a disk whose writes fail); long kernel
  sequences: the 3000-operation steps of `--kseq` (default
  `/mnt/vm/linux-refs-w21/kseq-1208n`, 038 T025) through
  `write-step-itest.sh` on KASAN (not with `--quick`);
- the write speed: `tests/perf/wbench.sh` (sequential write, small files,
  a rename and unlink storm, an fsync loop; refs-fuse, then with
  `--kernel` the same benchmarks in one test VM per image on the 6.18.x
  module kernel, `tests/perf/wbench-vm.c` run as a `::rw=soak` command)
  stores
  `tests/perf/baseline/2.1-write.json` with its records and machine file on
  a clean full run once every other step of the part passed (a failed
  part leaves the tree as it was; `tests/perf/save-baseline.sh --write
  --replace 2.1 DIR`: only a run that `compare.py --write` reads, with records of both
  drivers and no pathology). 2.1 has no regression threshold; only the
  pathology bounds of `tests/perf/write-bounds.txt` fail (10 minutes per
  benchmark, 60 s per call). `compare.py --write --baseline
  tests/perf/baseline/2.1-write.json RECORDS` prints a run against it
  (2.2's 10 % rule: exit 1 for a benchmark more than `--margin` and
  `--floor-ms` slower). The read speed check (`perf` in `checks`) never
  takes a `*-write.json` as its baseline.

From 2.2 (spec 042) the `write` part also runs:

- the plain `rw` rules (SC-001, SC-005): `write-itest.sh`'s write checks
  mount every writable test volume through `mount(2)` (data `rw`,
  nothing, `MS_RDONLY`, data `ro`, the alias with and without `ro`) and
  through the new mount API (`fsconfig` flag `rw`, nothing, `ro`, the
  alias) and check the mode, `/proc/mounts` (`rw` with `commit=`, never
  the alias), the kernel's log lines (the alias's notice, the legacy
  `mount(2)` line, the read-write line), a remount with exactly the
  options shown, and the remounts that keep or change `ro` and `rw`;
  `write-gate-itest.sh` checks every refusal's "read-write refused:" line
  and the remount line of a volume that needs its redo log replayed;
- the stale views (FR-020, SC-006): `tests/kernel/stale-views.sh` on
  the KASAN kernel: fresh 3.4, 3.7 and 3.14 volumes, the sequences of
  `tests/kernel/stale-views.c` (the stream folder after a commit, xattrs
  after a second name, writes and readahead while commits run, the
  stream folder's entries after a rename, a move, a link, an unlink and a
  delete of their owner), with and without dropped caches; the same
  program runs through refs-fuse in `make test`
  (`tests/tools/refs-fuse-stale-test.sh`).

Every report line carries the step's run time in seconds, and the console
shows each step's start time. `release-gate.sh --help` prints the options
and the defaults in force (the adopted sizes: `--rsteps 1 --cuts 200
--wsample 10`). `REFS_KERNEL_DIR` (default `/mnt/vm/linux-refs-kernels`,
as for `build-kernel.sh`) moves the kernels the gate builds and uses, for
example for a trial run beside another session's kernels. The `spaces`
part's `itest-spaces-dm.sh` also tries a `rw,experimental_write` mount
(the alias of `rw` since 2.2) of every space and needs it refused
(FR-005; the members are attached read-only).

The Windows round trips (029 B to D) of the step runs and the Windows
sample of the cut images (`--wsample`, percent) are a manual step in the
RE lab; the report names them. The writer fuzz harnesses `fuzz_wns`,
`fuzz_wdata` and `fuzz_wusn` run first in segments 1 to 3 with the
write-path time (`--wtime`). `--dry-run` prints every step's command
without running it (reports under the gate folder's `dry-run/`, no part
marked passed).

### Windows runs of ReFS 1.x writing (spec 057)

`tests/lab/w21/v1x-windows.sh` holds the runs on Server 2012 and 2012 R2 (and
2025 as the second reader of 1.2), one command each. All of it lies in one
folder, with a copy of the scripts and tools, so the source may
change meanwhile. `--rehearse` runs any of them without a Windows, with
`rehearse-wincheck.py` in its place; `test_v1x_windows.py` does that in
`make test` when the test build and the seed set are there.

| What | Command | Starts of Windows |
|---|---|---|
| Cut images of every operation class, both states, and the tools (no VM) | `v1x-windows.sh prepare DIR` | 0 |
| T087: each cut image on its own Windows | `v1x-windows.sh cuts DIR` | 25 |
| T091: Linux and Windows in turn on 1.2, six seeds, three turns | `v1x-windows.sh roundtrip 1.2 DIR` | 18 |
| T092: the same on 1.1 | `v1x-windows.sh roundtrip 1.1 DIR` | 18 |
| T091, T092 with the kernel driver | the same with `--linux kernel:BZIMAGE` | 18 each |
| T093: Server 2025 on copies of the 1.2 results | `v1x-windows.sh second DIR` | 6 per driver |

Volumes of 2 GB stay sparse all the way (a few MB each); a run stops when
the file system is used to 88 %.

### Linux and Windows in turn on one volume (release 2.0, in development)

`tests/lab/w21/pingpong.sh` lets refs-fuse and Windows change the same ReFS
3.4, 3.7 or 3.14 volume in turn with random operations, for as many rounds as
asked. Windows fills the volume first; later turns delete and make large
files, so that whole 64 MiB areas become full and empty again. After every
turn every file and stream is compared with one model of both sides, and
Windows has to mount again, without an error event, what it has just written.
A round needs one start of Windows. A failing round keeps its volumes and
steps, and a run goes on after a power off with `--resume`. The short version,
the three versions with ten rounds each, is `pingpong.sh --short --out DIR`.
`make test` runs the script without a Windows, planted faults included
(`tests/tools/pingpong-test.sh`).

### Writer fuzzing (spec 044, release 2.2, in development)

Random operation sequences against the model of the write test lab,
checked after every commit and at random crash cuts. The parts and how
to run them (details: `tests/lab/wfuzz/README.md`):

| What | Command |
|---|---|
| Step format v2 and the model's refusal rules (T001 to T005) | `python3 -I tests/lab/w20/test_step_v2.py` (in `make test` through `tests/lab/wfuzz/test-wfuzz.sh`) |
| The core executor `refs-wstep` and the loop (T006 to T011, T014), on fresh `mkfs.refs` volumes | `python3 -I tests/lab/wfuzz/test_wfuzz.py` (in `make test`) |
| Fuzz the core for a time or a number of seeds | `tests/lab/wfuzz/wfuzz.sh run --out DIR --rset SET --seconds T --workers N` |
| Reproduce one seed (the same step, write log and verdict, FR-016) | `tests/lab/wfuzz/wfuzz.sh repro --seed S --rset SET --out DIR` |
| Run one step file (a corpus step, a minimized failure) | `tests/lab/wfuzz/wfuzz.sh step FILE --image IMG --version V --out DIR` |
| Minimize a failing step | `python3 -I tests/lab/wfuzz/wmin.py FILE --image IMG --version V --signature SIG --out DIR` |
| The corpus (every gate runs it first) | `tests/lab/wfuzz/wfuzz.sh corpus tests/lab/wfuzz/corpus --out DIR` |
| refs-fuse: v2 sequences, every commit and K cuts of each run | `tests/lab/w21/fuse-fuzz.sh --mntdir M --out DIR --format v2 --cuts K` (the crashlog build) |
| The kernel: a v2 sequence or a corpus step on a test VM | `tests/lab/w21/kernel-crash.sh BZIMAGE --image IMG --version V --format v2 --profile P` or `--step FILE` |
| The libFuzzer harnesses | `userspace/build/fuzz_wseq`, `fuzz_wgate` (`make -C userspace fuzz-build`) |

The release gate runs the core fuzzer for `--qtime` seconds after the
harnesses of each segment (segment 1 with the corpus), and in the
`write` part the corpus on refs-fuse and the kernel, `fuse-fuzz.sh
--format v2 --cuts`, `--kfuzz` kernel sequences per version and the fuzz
images of the Windows sample. Findings and their corpus steps:
`specs/044-writer-fuzzer/FINDINGS.md`.

### ReFS writing on Storage Spaces (spec 056, release 2.5, in development)

ReFS volumes on simple and mirror spaces written through
linux-storage-spaces 2.0 (`--read-write`), then checked by our reader
and by the pool's own Windows. The tooling is written; the runs, and
their part in the release gate, follow. Member images are always copies
on `/mnt/vm` scratch, never the lab cache originals.

| What | Command |
|---|---|
| Linux side: every pool of the matrix through `dm-sspaces` (kernel) and `sspaces-export` (refs-fuse and the kernel on `/dev/nbdX`), step files, then `sspaces-check`, `refs-info --check --strict` and the reader against the model | `make itest-spaces-rw` (`tests/lab/itest-spaces-rw.sh`) |
| A read-only setup refuses `-o rw` with the read-only-device message and writes nothing (host, no VM) | `tests/lab/itest-spaces-rw.sh --host` |
| Windows: pool, space and members Healthy, no storage job, no ReFS repair or checksum event, the ReFS checks of the writer gate | `tests/lab/w20/wincheck.sh --members DISK...` (`Test-RefsWrittenVolume.ps1 -Pool` in the guest) |
| Differing mirror copies: one byte flipped in one copy of a metadata page or an integrity range, then the per-copy check that names the good copy | `python3 -I tests/lab/spaces-flip.py` |
| Crash cuts on mirrors: one logdev log per member disk, cut together by the host clock, applied to member copies, resync, then the crash checks | `tests/crash/crash-run.sh --members ... --logs ...` |

The release gate's part `spaces-rw` (`scripts/release-gate.sh spaces-rw`,
after `spaces`) runs the verdicts (`--host`) and the kernel writer on
every writable space on the 6.18.x module and KASAN kernels; the Windows
round trips, the crash cuts on mirrors and the error paths are manual
steps its report names. It is never carried, also not across a change of
linux-storage-spaces, and gets a trial run (`trial spaces-rw`) before its
first real gate.
