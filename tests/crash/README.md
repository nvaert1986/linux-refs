# Crash harness (spec 029 part F)

Test tooling only (constitution Principle VI), no root. A writer is recorded
into a **write log**; the log is cut at chosen points and replayed onto a copy
of the image as it was before the run; every result is checked.

| File | Purpose |
|---|---|
| `logdev.c` | NBD server for the QEMU test VMs: serves an image, records every write and flush (T023) |
| `../../userspace/refs_wlog.[ch]` | the log writer, used by `logdev` and by the crashlog build (T023, T024) |
| `replay.py` | `info`, `points`, `cut`: read a log, choose cuts, make the image after a cut with seeded loss (T025) |
| `opstate.py` | per operation of a step: old or new state in a crash image (T025) |
| `payload1x.py` | ReFS 1.1 and 1.2: the payload words of both checkpoints in a crash image (spec 057 CR-2) |
| `crash-run.sh` | the loop: cuts, `refs-info --check --strict`, the reader, operation states (T025); `--members`/`--logs`: a Storage Spaces space, one log per member disk, cut together by the host clock, resynced by linux-storage-spaces before the checks (spec 056 T016) |
| `synth.py` | logs made by hand, for tests |
| `test-crash.sh`, `test_crash.py`, `test_logdev.py` | the tests; no VM (part of `make test`) |

## The write log

One file, little-endian. Header, 32 bytes: `"RFSWLOG\0"`, u32 version (1),
u32 sector size (512 or 4096: where a torn write may be cut), u64 image size
(0: unknown), u64 start time. Then records of 32 bytes followed by their data:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type: 1 write, 2 flush, 3 marker |
| 1 | 1 | flags; bit 0 on a write: FUA (durable when it completes) |
| 2 | 2 | zero |
| 4 | 4 | data length (the marker's text for a marker; 0 for a flush) |
| 8 | 8 | byte offset on the image (writes) |
| 16 | 8 | time, CLOCK_REALTIME in ns |
| 24 | 4 | sequence number, 0 for the first record |
| 28 | 4 | CRC-32 (IEEE, as zlib) of bytes 0 to 27 and the data |

A reader stops at the first record that is short, out of sequence or fails
its CRC (the writer was killed in the middle of one) and uses what came
before. An *event* is a write or a flush; markers are not events. A cut N
keeps the first N events. The time is the same clock as `ops.json` of
`tests/lab/w20/run-step.py` (`time.time_ns()`), which is how an operation is
tied to the events: it *returned* before a cut when its end time is not
after the first event the cut drops.

## Recording

- **Kernel driver in a QEMU test VM.** `tests/lab/w21/kernel-crash.sh`
  (spec 038 T026) does all of it: `logdev` on a copy of the seed,
  `tests/kernel/run.sh` with the socket as `SOCKET::rw=step::nbd`, the
  step file run by the init, each operation's end stamped with the host
  clock from the serial console, then `crash-run.sh`. By hand: run
  `logdev` on a copy of the image and attach the socket instead of the
  file:

  ```
  cp --reflink=auto SEED work.img
  build/logdev --socket /tmp/nbd.sock work.img run.wlog &      # a short path: sun_path
  qemu-system-x86_64 ... -drive driver=nbd,server.type=unix,server.path=/tmp/nbd.sock,if=none,id=d0 \
      -device virtio-blk-pci,drive=d0
  ```

  Kill QEMU (or cut its power) at the chosen time: `logdev` stays up and its
  log holds everything the guest was told was written. `SIGUSR1` adds a
  marker, `SIGTERM` ends the server. `--once` ends it with the first client.
  Build: `make -C tests/crash`.
- **refs-fuse, mkfs.refs and every tool on the shared core.** Build the
  crashlog variant and name the log:

  ```
  make -C userspace -j20 B=build/crashlog CFLAGS="-O2 -g -DREFS_TEST_WRITE_LOG" tools
  REFS_WRITE_LOG=run.wlog userspace/build/crashlog/mkfs.refs ...
  ```

  Every writable file device then appends its writes and flushes to the log
  (`REFS_WRITE_LOG_SECTOR=4096` for 4096-byte sectors); without
  `REFS_WRITE_LOG` it refuses to open a device for writing, and an existing
  log is never overwritten. Release builds do not contain this code.
  refs-fuse itself is read-only until the write core is mounted
  (`-o rw,experimental_write`, spec 030): its recording is the same
  variable on the same binary then. Not wired and not tested before that.

## Cutting and checking

```
replay.py cut SEED run.wlog --out cut.img --cut N --seed S [--loss none|drop|tear]
crash-run.sh --image SEED --log run.wlog --out results --cuts 200 --seed S \
    --step my.step --ops ops.json --version 3.14
```

The image after cut N: every write before the last flush among the first N
events is applied in order (also every FUA write). The writes after that
flush are pending, and a disk may have lost or torn any of them and applied
the rest in any order, so with `--loss tear` (default) a seeded generator
drops each one, tears it at a sector boundary or keeps it whole, and the
survivors are applied in a seeded order. The same log, N, seed and loss give
the same bytes (FR-006). `--loss drop` only drops or keeps, in order;
`--loss none` keeps all (a plain prefix).

`crash-run.sh` takes K seeded cut points (the whole log is always one, half
sit just before or after a flush), and for each: the replayed image,
`refs-info --check --strict`, the reader (`refs-extract` of the whole volume
then `tests/lab/w20/scan.py`), and with `--step`/`--ops` the state of every
operation (`opstate.py`). It prints one line per cut, writes
`results/report.txt`, `results.tsv` and, per cut, `cut-N/*.txt` (the cut
image and its extraction only with `--keep`), and exits 1 when a cut fails.

On ReFS 1.1 and 1.2 every cut also gets `payload1x.py` (`payload=ok` in its
line): the newest valid checkpoint has payload 0/0 from the first commit of
the run to the end of its last operation, and with `--unmounted` (the log
ends with a clean unmount) the whole log leaves 0x128/0x20 in both. 1.x has
no log, so these words are all that tells an unclean volume. The seeds are
volumes Windows wrote (`tests/lab/w21/roundtrip-set.sh --v1x`); a log comes
from `refs-wstep --log`, from `tests/lab/w21/fuse-crash.sh` (refs-fuse built
with `-DREFS_TEST_WRITE_LOG -DREFS_TEST_HOOKS`) or from `kernel-crash.sh`.

`opstate.py` compares the observed tree with the model's tree after every
prefix of the step. If the image is exactly one of them, the prefix decides
each operation (new, old, either). Otherwise every path is compared with all
the states: an operation whose paths disagree (half a rename), a path no
state explains and a path no operation touches that changed are violations,
and so is an operation that is durable (covered by a later `sync`, or by an
`fsync` of its path, that returned before the cut) and not present.
