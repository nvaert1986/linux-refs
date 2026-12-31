# Developing linux-refs

Building, testing and fuzzing from the source tree. For installing, see
[INSTALL.md](../INSTALL.md); for what the tests cover, see
[TESTING.md](TESTING.md).

## Make targets and test scripts

| Command | What it does |
|---|---|
| `make lib` | Userspace library `userspace/build/librefs.a` (gcc; `CC=clang` works too) |
| `make tools` | The tools in `userspace/build/` (and the test helper `rb-write`) |
| `make install` | The four tools (and `refs-fuse` where libfuse 3.10+ is found) and their manual pages below `PREFIX` (default `/usr/local`), `DESTDIR` for staging; `make uninstall` removes exactly those. Run `make tools` as a normal user first |
| `make test` | KUnit-style unit tests in userspace (24 suites), then the tool tests on synthetic volumes and disk images (`tests/tools/`: refs-info, refs-ls, refs-cat, partitions, refs-extract, refs-fuse mounted as a normal user, install); needs no lab |
| `make itest` | Integration tests on the cached lab images (`tests/lab/itest.sh`), every image opened without `--offset`: open, values, full walks, lookups against full scans, fallbacks to second copies, `refs-info --check`; the whole tree of `refs-ls -R --json` (attributes, link targets, streams) compared with the image's manifest; every file, named stream and snapshot hashed, integrity files with every checksum verified; every image extracted with `refs-extract` and mounted with `refs-fuse`, each compared with its manifest (`extract-check.py`), and a damaged integrity file reported and removed (and `EIO` through the mount); the same for the images of volumes upgraded in place (`cache/upgrade/`, `cache/upgrade31/`), 4096-byte sectors (`cache/4kn/`) and Windows 11 (`cache/win11/`); volumes not shut down cleanly (`cache/unclean/`) read as their last checkpoint; compressed volumes (`cache/compression/`) read file by file against their manifests (refused only for the forms the release leaves unsupported); the volumes with extended attributes (`cache/ea/`); `REFS_FUSE=` selects another `refs-fuse` build; `ITEST_ARGS=--verify-images` also checks every image's SHA256 afterwards (about 4 minutes) |
| `make itest-large` | The four 10 GiB images in `cache/large/` (3.4, 3.7, 3.14 with 4 KiB and 3.14 with 64 KiB clusters): `refs-info --check`, the whole tree, every file and stream, a full extraction (to `/mnt/vm/linux-refs-extract`, `REFS_EXTRACT_DIR=` to change) and the whole volume through a `refs-fuse` mount, against the manifest |
| `make -C userspace fuse-asan` | `refs-fuse` with ASan and UBSan; `REFS_FUSE=userspace/build/refs-fuse-asan make itest` runs the lab mount pass with it |
| `tests/podman/fuse310-test.sh` | Builds the tools and `refs-fuse` against libfuse 3.10 (the oldest supported) in a cached Ubuntu 22.04 podman image and runs the `refs-fuse` test there |
| `make kmod` | Kernel module `fs/refs/refs.ko` against the running kernel (`KDIR=` for another kernel tree) |
| `make ktest` | Module with the KUnit tests built in; needs a kernel with `CONFIG_KUNIT=y` |
| `scripts/kunit-host.sh <key> <cert>` | As root: sign a copy of the test module, load it, collect the KUnit result (`ktest-results.ktap`), unload it |
| `tests/kernel/build-kernel.sh VER [builtin\|module\|kasan\|fuzz\|perf]` | A minimal test kernel (tinyconfig plus `tests/kernel/config/`, SMP through ACPI so the 4 vCPUs are really used) from a signature-checked kernel.org tarball, with `fs/refs` integrated, in `/mnt/vm/linux-refs-kernels/`; `fuzz` is the KASAN kernel with `CONFIG_REFS_FS_FUZZ` (checksum mismatches of metadata pages accepted, testing only); a requested option missing from the final configuration is an error |
| `tests/kernel/lab-pass.sh BZIMAGE [BATCH...]` | Every lab image through that kernel in QEMU (static init, no busybox): every file's SHA-256, holes, link targets, inode numbers and times against the manifests, the refusals, the damaged copies, 48 fault-injected volumes; `REFS_MODULE=` for the module variant, `REFS_APPEND=panic_on_warn=1` for KASAN. Holds `/run/user/$UID/linux-refs-vm.lock` per VM (never beside a VirtualBox lab VM) |
| `tests/kernel/campaign.sh [--corpus] [--count N] [--seed S] [--chunks A-B[,C-D]] [--vms N] BZIMAGE DIR` | Damaged volumes through the kernel driver: the `fuzz_open` corpus as disk images (`userspace/build/fuzz-image`) and seeded mutations of builder and lab volumes (`fuzz/mutate.py BASE SEED OUT`: VBR, page headers and bodies; the same seed gives the same image), 24 per VM boot, mounted, walked and read in full; only an oops, a sanitizer report, a hang or a write counts. A chunk with a finding keeps its images, seeds and logs; resumable |
| `scripts/release-gate.sh [options] write\|checks\|spaces\|spaces-rw\|upgrade\|short\|segment N\|all\|status` | The release gate (spec 010; `--utime SEC` and `--count N` set the fuzzing budget, for 1.1 900 and 20000), in this order from 2.3: `write` (the writer, spec 039; it builds the kernels it uses itself), `checks` (quality, tests, the facts check, every test kernel built, lab passes on every kernel, the modules and KASAN), `spaces`, `spaces-rw` (ReFS writing on Storage Spaces, spec 056, from 2.5), `upgrade`, `segment 1` to `4` (a quarter of the kernel campaign on the KASAN and the fuzz kernel beside the userspace harnesses and the writer fuzzer), `short` instead of the segments for a fix release (a quarter of the corpus and a quarter of the mutated volumes, and the harnesses of the changed code), `all` back to back in that order without `short`, `rerun` and `carry` the step-level reruns and `trial` the runs before the gate (below); reports in `/mnt/vm/linux-refs-gate/<commit>/`, valid only on a clean, committed tree |
| `tests/perf/bench.sh [--cpus LIST] BZIMAGE DIR VOLUME[:NTFS_TWIN]...` | The benchmark (spec 012): the kernel driver in a test VM on each volume, cold and warm, three runs: mount, a tree walk, listing the largest directory, reading every file, random reads, stat of every file, memory; records in `DIR/records.jsonl`. The volumes are listed in `tests/perf/pairs.txt`. Run it only on an otherwise idle machine |
| `tests/perf/compare.py [--baseline FILE] [--out FILE] RECORDS...` | Medians per volume and the change against a stored baseline; exit 1 when a metric is more than 10 % and more than 5 ms slower |
| `tests/perf/save-baseline.sh VERSION BENCH_DIR BZIMAGE` | Stores a release's numbers once in `tests/perf/baseline/` with the machine they were measured on (`machine.sh`); the gate's speed step compares the next release with the newest one and skips a baseline from another machine |
| `make quality` | `checkpatch.pl --strict`, kernel-doc, SPDX, the manual pages (`man --warnings`, mandoc), and sparse when installed (sparse builds the test module, so `refs.ko` is the test module afterwards) |
| `make fuzz` | All libFuzzer harnesses with ASan and UBSan (clang), `FUZZ_TIME` seconds each (default 10), from the seeds in `fuzz/corpus/` (`fuzz/make-seeds.sh` writes them) |
| `make fuzz-cov FUZZ_COV=fuzz_open` | Line coverage of the core (and the partition scanner) reached by a harness's corpus (`FUZZ_CORPUS=` to choose the corpus) |
| `make clean` | Remove build output |

The kernel tests, the lab passes, the campaign, the release gate and
`make itest-large` write to the work volume `/mnt/vm` (kernel builds,
VM work disks, logs, gate reports, extracted trees). Where `/mnt/vm` is a
separate volume they refuse to start until it is mounted, so nothing is
written to the bare mountpoint; where it is meant to be a plain directory,
`touch /mnt/vm/.linux-refs-workvol` once (`tests/kernel/workvol.sh`).

Gate order (owner lesson, 2026-12-12): `write` runs first, before
`checks`: new product code is tested mostly in `write`, so a failure
there costs least. The parts are still started one at a time by name;
`all` and `status` use this order. `write` stores the write-speed
baseline (`tests/perf/baseline/2.1-write.*`) only when every other step
of the part passed on a clean, full run, so a failed `write` leaves the
tree as it was; the stored files are the part's output (committed with
the release) and do not count as uncommitted changes for the parts
after it.

A segment runs every harness and the writer fuzzer even after a
finding (2026-12-13 lesson: the beta3 gate stopped at the first
finding and lost about 4.5 h to reruns of the harnesses after it). The
report has one line per harness and one for the writer fuzzer (`ok` or
`FAIL` with its output folder) and, when any failed, a last line naming
every finding and the `rerun` that covers them.

Trial runs (owner rule): before the real gate, every new or changed
harness, judge or gate step runs once at its full gate length.
`scripts/release-gate.sh trial write|checks|spaces|spaces-rw|upgrade|short|segment N`
runs a part as the gate does; `scripts/release-gate.sh trial
HARNESS|wfuzz[:N] ...` runs userspace harnesses for `--utime` (or
`--wtime`) and the writer fuzzer of segment N (default 1) for `--qtime`.
Results go to the gate folder's `trial/`; a trial never marks a part
passed and never stores a baseline. `--quick` with `trial` gives a short
check of the trial itself.

Rerunning gate steps (owner rule, 2026-12-13): a fault in a test, a
checker, a harness or the gate script reruns only the failed steps; the
steps that passed are kept and recorded with the commit they passed on.
`scripts/release-gate.sh rerun segment N --from REV [--wfuzz] [HARNESS ...]`
runs only the named harnesses of segment N (and with `--wfuzz` its writer
fuzzer) on the current commit; its report quotes REV's kernel campaign
lines and passed userspace lines as "carried from REV". It refuses (exit
2) when REV's kernel campaigns of that segment did not both pass, when a
harness is not one of the segment's, or when a harness (or the writer
fuzzer) left out did not pass on REV, so nothing is skipped silently.
Since every harness of a segment runs, only the harnesses with a finding
need naming. A rerun, too, runs every named harness and the writer
fuzzer even after a finding.
`scripts/release-gate.sh carry checks|spaces|write|upgrade --from REV
--reason TEXT` counts a part that passed on REV (`PART.passed`; for
`write` also a note given with `--note FILE`) for the current commit.
Both reports list `git diff --stat REV HEAD` and every changed file
outside `tests/`, `fuzz/`, `docs/`, `fs/refs/tests/`, `userspace/tests/`
and the fuzz rules of `userspace/Makefile`, so a reader sees whether
product code changed; `status` marks such parts "(carried from REV)".
Reruns of different segments may run side by side with different
`--ucpus`.

The part `spaces-rw` (spec 056, release 2.5) needs linux-storage-spaces
with `--read-write` at `SSPACES_DIR` (2.0.0-beta1 or later); without it
the part fails, it never skips. It builds the 6.18.64 module and KASAN
device-mapper kernels, runs `tests/lab/itest-spaces-rw.sh --host` (every
lab pool's read-write verdict; a read-only export leaves the members
byte-identical) and then the kernel writer on every writable space on
both kernels; the written members stay in the gate folder's
`spaces-rw/module/` for the Windows round trips. The Windows round trips
(`wincheck.sh --members`), the crash cuts on mirrors (`crash-run.sh
--members`, `--srcuts N`, default 50 on Server 2025 and 20 on the other
versions) and the error paths are manual steps the report lists. The
part is never carried: `carry spaces-rw` is refused, and `status` and
`all` count a passed `spaces-rw` only while linux-storage-spaces is still
at the commit it passed with (`spaces-rw.sspaces` in the gate folder).
Like every new gate step it gets a trial run (`trial spaces-rw`) at its
full length before its first real gate.

Fuzzing by hand: the harnesses are in `userspace/build/fuzz_*` after `make
fuzz`; for long runs start them at low priority, for example `nice -n 19
ionice -c3 taskset -c 12-19 ./fuzz_open -max_total_time=1800 -jobs=5
-workers=5 corpus fuzz/corpus/fuzz_open` (the E-cores of the development
machine; at most 8 workers in total). Fuzz builds define `REFS_FUZZING`,
which makes checksum mismatches non-fatal so mutated inputs reach the
parsers; it is never set for the tools or a kernel for real use (the
gate checks that `CONFIG_REFS_FS_FUZZ` is off in every release
configuration). One harness is built without it: `fuzz_wseq` mutates no
metadata and checks crash cuts, where only the self checksum rejects a
torn checkpoint (F-CKPT-002), so its checksums stay on (`FUZZ_DEFS` in
`userspace/Makefile`).

Source layout: `fs/refs/` holds the shared core and the kernel glue, laid out
so it can be copied into a kernel tree as `fs/refs/` (`fs/refs/tests/`: the
KUnit suites and the test-only volume builder and overlay device);
`userspace/` holds the userspace back end, the partition scanner and shared
tool code, the KUnit-compatible test runner, the tools, the FUSE driver
(`userspace/fuse/`) and the lab test suite; `man/` the manual pages; `fuzz/` the fuzz harnesses and seeds;
`tests/lab/` the Windows test-image lab (see its README) and the
integration test scripts; `tests/tools/` the tool tests and the disk-image
helper `mkdisk.py`; `tests/podman/` the libfuse 3.10 build check.

