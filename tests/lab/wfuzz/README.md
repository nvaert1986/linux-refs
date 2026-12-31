# The writer fuzzer (spec 044)

Random operation sequences of step format v2 against the model of the
write test lab (`tests/lab/w20/step.py`), on three executors: the core
executor `refs-wstep` (in process, deterministic), refs-fuse and the
kernel driver. Test tooling only; nothing here is installed.

| File | Purpose |
|---|---|
| `wfuzz.py`, `wfuzz.sh` | the loop: seeds, profiles, seed images, the checks, reports, failure folders, the corpus (`wfuzz.sh` pins it to CPUs 12 to 19 under `nice -n 19` and `ionice -c3`) |
| `wmin.py` | the minimizer: ddmin over the operations, the model making each candidate valid again |
| `corpus/` | minimized step files of past failures; every gate runs them first |
| `test_wfuzz.py`, `test-wfuzz.sh` | the tests (part of `make test`) |
| `../../../userspace/tests/refs_wstep.[ch]`, `refs-wstep.c` | the core executor and its library (also in `fuzz_wseq`, `fuzz_wgate`) |

## A run

```
make tools                                  # refs-wstep (and mkfs.refs)
make -C userspace fuzz-build                # refs-wstep-asan, used when built
tests/lab/wfuzz/wfuzz.sh run --out /mnt/vm/wf --rset /mnt/vm/linux-refs-w21/roundtrip-2 \
    --seconds 600 --workers 4 --first-seed 1
```

A seed picks its profile (`mixed`, `namespace`, `data`, `streams`,
`links`, `held`, `fullvol`, `journal`) and a seed image of the set (a
folder with `seed.raw`; `VERSION-journal...` and `VERSION-fullvol...`
folders serve those profiles). The step is `step.py gen --format v2`
below a new folder `wf<seed>`, by default 300 operations of at most
256 KiB, 10 % built to be refused (each with `expect=`). `refs-wstep`
runs it on an in-memory overlay of the seed (the seed is opened
read-only and never written) with the checks after every commit, the
clean unmount and 8 crash cuts; 5 % of the runs fail one device event
(`--fault`).

ReFS 1.1 and 1.2 (spec 057):

```
tests/lab/w21/roundtrip-set.sh --v1x --out /mnt/vm/linux-refs-w21/wfuzz-1x
tests/lab/wfuzz/wfuzz.sh run --out /mnt/vm/wf1 --rset /mnt/vm/linux-refs-w21/wfuzz-1x \
    --versions 1.1,1.2 --seconds 600 --workers 4 --first-seed 57000000
```

The long run of both versions, half of the time each, with a summary per
version (it checks first that every seed is there):

```
tests/lab/wfuzz/campaign-1x.sh 8h --out /mnt/vm/wf1x
```

`mkfs.refs` makes no 1.x, so the seeds are volumes Windows Server 2012 and
2012 R2 wrote (links to the lab captures; the `fullvol` pair is filled by
our writer). With 1.x versions only, the profiles are `mixed`, `names`
(twice), `namespace`, `data`, `held`, `streams` (1.2 only), `fullvol` and
`journal`. All paths come in mixed case, and the name pool has the code
units of F-V1X-042, whose order is not that of 3.x; `--profiles names` does
the same on 3.x. What 1.x has not is left out by rule and named in the
summary. What ends with `EOPNOTSUPP` where the model says ok counts as not
supported yet (per kind in the coverage lines). On 1.x the executor punches the
holes of `falloc punch=1`; on 3.x it refuses them, as before. With every third
seed it also gives files the row counts Windows leaves in their records, too low
or below 0 (`refs-wstep --low-rows`, F-V1X-045 (b)): no checker may say a word
about them, and the writer has to count for itself. The newest checkpoint must have the unclean mark after each commit and
in every cut up to the unmount (`payload:commit`, `payload:cut`).

A `top.txt` beside a `seed.raw` names a folder of the volume in which the run
makes its own: with the folder of EXP-912 or EXP-913 that has integrity
(`/I`, and the journal is on) every new file has checksums. The set has them
as `64k-sums` and `64k-journal-sums`. On 1.x every profile but `fullvol` runs on
the volumes with a change journal too; on 3.x only `journal` does. The two
`64k-journal-full` have 381 MiB of data that every check reads: only `journal`
runs on them, with an eighth of the operations.

The verdict: every operation ends as the model says (ok, or the rule's
errno; a refused operation leaves the open transaction as it was);
after every commit the strict checker finds no error, every folder,
file and named stream reads, and the listing equals the model after
the operations the commit covers; after the unmount the same on a
clean volume with no more leaked clusters than the seed; every cut is
strict-clean, readable and shows each operation old or new (synced
ones new). In a fault run the failing call (`EIO`) was under way at the
kept image: a commit inside it may be on the disk, so that image may
show the call old, new or cut short at a page, as at a crash (seed
10001381). `EOPNOTSUPP` where the model says ok is "not supported yet"
(counted, not applied). Fields the model cannot state are listed as
unchecked in the summary (`step.UNCHECKED`).

Output: `runs.tsv` (one line per run: seed, generator version, profile,
executor, image, version, operations, refusals, commits, cuts, verdict,
seconds), `summary.txt` (totals, failure classes, coverage per kind,
refusal and version against the floor of 200: reported, not failed), and
for each failure `failures/<seed>/` with the step, the minimized step
(`min.step`), the executor's outputs (`exec/ops.json`,
`exec/checks.jsonl`, `exec/result.json`), the write log (`run.wlog`),
the failing image and `report.txt` with the command that reproduces it.

## Reproduce, minimize, keep

```
tests/lab/wfuzz/wfuzz.sh repro --seed 17 --out /tmp/r     # the same verdict and log SHA-256
tests/lab/wfuzz/wfuzz.sh step failures/17/min.step --image IMG --version 3.14 --out /tmp/s
python3 -I tests/lab/wfuzz/wmin.py failures/17/step.txt --image IMG --version 3.14 \
    --signature errno:delete:ok:EBUSY --out /tmp/m --budget 600
```

A fixed failure's minimized step goes into `corpus/NNNN-<class>.step`
with the header lines `# class:`, `# found:`, `# fixed:`, `# image:`
(`rset:<folder>` or `w20:<file>`), `# version:` and `# profile:`, and
`# fault: N` when the step needs a device error (event N fails);
invented names and data only. A corpus step must fail on the code before
its fix and pass after it.

## The other executors

- refs-fuse: `tests/lab/w21/fuse-fuzz.sh --format v2 --cuts K` (the
  crashlog build records each mount; `crash-run.sh` checks K cuts and one
  after every flush), or one step: `fuse-e2e.sh --step FILE`.
- The kernel: `tests/lab/w21/kernel-crash.sh BZIMAGE --format v2
  --profile P ...` or `--step FILE`, in a test VM (it takes the VM lock).

Both check the errno rule with `wfuzz.py errno_check()` and judge cuts
with `cut-accept.sh`'s rule ("prefix" cuts counted).
