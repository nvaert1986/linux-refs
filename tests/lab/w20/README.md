# Write test lab, part B: steps and executors (spec 029)

Test tooling only, Python 3 standard library, run with `python3 -I`.
The step format v1, the executors and the model are defined in
`specs/029-write-test-lab/plan.md` ("Part B"); this file only lists what is
here and the choices the plan left open.

| File | Purpose |
|---|---|
| `step.py` | `parse STEPFILE` (validate, print normalised JSON `{seed, ops}`), `gen --seed N --ops M --version {3.4,3.7,3.14} [--max-size B]` (deterministic, valid in sequence, no `link` on 3.4), `model MANIFEST_BEFORE\|- STEPFILE [--version V]` (expected manifest, POSIX-level fields only) |
| `run-step.py` | Linux executor, plain POSIX calls, `--ops-json OUT`, `--keep-going` |
| `scan.py` | the same manifest subset from a real directory |
| `test_w20.py` | unit tests; the executor on a temp directory must equal the model |
| `../generator/Invoke-RefsStep.ps1` | Windows executor, same format and `ops.json` (`-Step -Root [-OpsJson] [-KeepGoing]`); one handle per operation (F-WR-032) |
| `test_ps_executor.py` | runs the PowerShell executor under `pwsh` on Linux and compares with the model and with `run-step.py` (skipped without pwsh) |

Tests: `cd tests/lab/w20 && TMPDIR=<dir> python3 -I test_w20.py -v`
(`-I -m unittest test_w20` cannot import the module because `-I` drops the
current directory; `-I -m unittest discover -s . -p test_w20.py` works).

## Conventions

- Content: bytes of an operation are
  `labcontent.content(str(seed), key, offset, length)`; `key` is the path at
  the time of the operation without the leading slash (`a/f2`, stream
  `a/f2:s1`); `offset` is the file offset (append: the size before it). A
  missing `seed=` is the step's seed, `pattern=lab` is the only pattern.
- Paths: absolute, `/` separated; `:name` only for `stream` and `delete`.
  Paths cannot contain spaces, `#`, `\` or `:` in a name.
- `create` fails when the path exists. `write` beyond the end and `trunc`
  upwards extend with zeros. `sparse PATH size=N zero=off,len[;off,len]`
  creates the file (content up to N) when missing, otherwise resizes it to
  N, then zeroes the ranges (punch hole). `stream` creates or replaces.
  `overwrite PATH size=N seed=S` opens an existing file with O_TRUNC
  (Windows: TRUNCATE_EXISTING) and writes N bytes of new content; `gen
  --no-overwrite` gives a seed's step as before this operation existed.
- `rename` replaces a file by a file or an empty directory by a directory;
  everything else is an error. Files that are read-only (`setattr
  readonly=1`) refuse write, append, trunc, overwrite, stream, sparse,
  delete and being replaced; `readonly` is modelled for files only.
- Named streams: the Linux executor records them as `unsupported`
  (`STREAM_BACKEND` is the hook for the FUSE mapping); `compare_manifests`
  can ignore streams.
- The manifest from `model` and `scan.py` has `path`, `type`, `size`,
  `sha256`, `streams`, `attributes` (`readonly` only), `link_count` and
  `hardlink_group`; no times, no file IDs. A starting manifest whose data
  cannot be regenerated from the lab content stream (hash mismatch) is kept
  as size and hash; ops that need its bytes are refused.
- Per-version rules are `Rules34`, `Rules37`, `Rules314` in `step.py`
  (`before`/`after` hooks per op, where Windows' time, link and USN rules
  will go).

## PowerShell executor

`Invoke-RefsStep.ps1` uses the C# helpers of `generator/RefsLab.cs` (class
`StepOps`: named streams, `FSCTL_SET_ZERO_DATA`, replacing rename, handle
flush) on Windows. On Linux (host test only) named streams are recorded
`unsupported`, sparse zero ranges are written as zeros (noted), hard links
use `New-Item -ItemType HardLink`. Error names follow `run-step.py`
(`ENOENT`, `EEXIST`, `ENOTEMPTY`, `EACCES`, `EISDIR`, `ENOTDIR`, `EPERM`,
`EBUSY`, `ENOSPC`, `EINVAL`), else the .NET exception type. Windows
differences: a directory renamed over an empty directory deletes the target
first (noted); `fsync` of a read-only file cannot flush through a handle
(noted, recorded ok); `sync` flushes the volume of `-Root` when it has a
drive letter.

## Windows check runner (part C)

| File | Purpose |
|---|---|
| `wincheck.sh IMAGE [--step FILE] [--out DIR] [--keep]` | refuses versions other than 3.4/3.7/3.14 (srv2019/srv2022/srv2025, F-WR-001), takes the VM lock (waits), works on a private copy (raw partition wrapped into a GPT disk, raw GPT disk or fixed VHD, as a fixed VHD on SATA port 1), runs the guest script, brings back `result.json`, `manifest-ro.json`, `manifest-after.json` (with `--step`), `ops.json`, `guest-script.log`, `guest.log` (guest stdout), and `after.raw` (the volume as Windows left it); restores snapshot `clean`. Exit 0 only when `result.json` says `complete` with no error and no stage `ok=false` (complete alone only means every stage ran). Work dir default `/mnt/vm/linux-refs/w20run/<UTC>-<name>`; needs `/mnt/vm` mounted as f2fs. |
| `wrapdisk.py wrap\|unwrap` | raw partition image to a GPT disk (Basic Data partition at 1 MiB, 512-byte sectors, protective MBR, both GPTs with CRCs, sparse) and back, with the sectors of the volume (512 or 4096 bytes); `carrier`, `uncarrier` for 4Kn; `is-vhd FILE` tests for a fixed VHD footer |
| `../generator/Test-RefsWrittenVolume.ps1` | the guest side: read-only mount and scan, read-write mount, event 4 fields, System log ReFS events (133/135, errors, warnings), `refsutil salvage -D` and `leak /d /v` (never a repair mode), optional step plus second scan, clean dismount; all in `result.json` |
| `../generator/guest-usn.ps1` | with `wincheck.sh --usn`: Windows' own list of the change journal (`fsutil usn queryjournal`, `readjournal csv`), before the first scan and after the step; `../usn-check.py` compares it with `refs-usn` |
| `test_wincheck.py` | offline tests: wrap/unwrap round trip, GPT CRCs, `--help`, `bash -n`, shellcheck, pwsh parse of the guest script, refusal of an unreadable image |

`result.json` fields: `stages.<name>` with `ok`, `seconds`, `data` (stages
`mount-ro`, `mount-rw`, `event4`, `systemlog`, `refsutil`, `step`,
`dismount`), `errors` (list of `{step, message}`), `complete` (the script ran
to the end; failures are in `errors`, the disk is taken offline in any case).
Judging the results is part D.

Volumes with 4096-byte sectors (4Kn, raw partition images only): the lab's
virtual disks have 512-byte sectors, where Windows shows such a volume as RAW
(Q-117). `wincheck.sh` attaches a carrier instead (`wrapdisk.py carrier`: a
header and the bytes of a whole 4Kn disk), the guest script runs with
`-Disk4k`, makes a VHDX with 4096-byte sectors of it (`../generator/Disk4k.cs`,
the virtual disk API of Server 2012 and later) and brings back what Windows
changed. Stages `disk-4kn` and `disk-4kn-back` in `result.json`.

## Compare and report (part D)

`compare.py RUNDIR --before IMAGE [--expected MANIFEST] [--build DIR] [--json OUT] [--md OUT]`
evaluates one `wincheck.sh` run directory and writes `report.json` and
`report.md` (result, first failing check on top, then every check with its
evidence). Checks: `guest` (complete, no errors), `windows-events` (no
error/critical ReFS event, no 133/135; event 4 not dirty and restart start
LSN equal to last LSN when the before image has the clean payload; no event 4
is a skip on 3.4), `refsutil` (salvage says "No corruption is detected", leak
reports totals and none is nonzero; the leak exit code is no verdict (21 and 793
occur on clean volumes), only a crash, 0xC0000005, or output without parsable
totals fails; salvage must exit 0), `strict-before` / `strict-after` (`refs-info --strict
--json`; errors fail, warnings warn, exit status 2 skips), `reader-vs-windows`
(`refs-ls -R --json after.raw` through `manifest-check.py` against
`manifest-after.json`, else `manifest-ro.json`) and, with `--expected`,
`model-vs-windows` (`step.compare_manifests`, up to 20 differences). Exit 0
when nothing failed, 1 otherwise, 2 usage. Tests: `test_compare.py` (fake run
directories on a cached lab image, no VM).

On ReFS 1.1 and 1.2 `refsutil` is skipped (there is none) and `--expected` is
compared with `manifest-rw.json`.

## A second mount in the same session (`--again`)

`wincheck.sh --again` takes the volume offline after the step, mounts it for
writing once more, hashes every file into `manifest-again.json` and reads the
event logs again (stages `mount-again`, `scan-again`, `systemlog-again`; the
stage `systemlog` runs before the step). `../w21/pingpong.sh` uses it.
`WINCHECK_TIMEOUT=SECONDS` replaces the hour the guest script may take.

## Sequences (part E)

`sequence.sh IMAGE --steps N --seed S` lets Windows run N steps on one
volume, each from where the last one ended. On ReFS 1.1 and 1.2 (spec 057 T091,
T092) a step is a turn: Linux writes (`--linux fuse`, or
`--linux kernel:BZIMAGE` in the test VM), then Windows checks the volume and
goes on with the same files in the folder `/rt` (`step.py gen --after`). One
model follows both sides, and `listing.py` gives our reader's view with
named streams of every size. `WINCHECK=../w21/rehearse-wincheck.py` tries it
without a Windows. The sets of T087 and T091 to T093 are run by
`../w21/v1x-windows.sh`.

## wincheck.sh options for refs-upgrade (spec 043)

- `--mount-only`: online read-write, idle 60 s, offline, capture `after.raw`.
  No read-only scan, no refsutil, no step file (not with `--step`), so no record
  is converted by the check itself; the guest script stages are `mount-rw`,
  `idle`, `event4`, `systemlog`, `dismount` (`Test-RefsWrittenVolume.ps1 -MountOnly`).
  The volume's root is opened once to see that the file system answers.
- `--vm NAME`: use a VM of `lab.conf` (LAB_VMS) instead of the one the version
  of the image picks (the source's Windows for an upgraded or half-upgraded
  state); an unknown name is refused before anything starts.
