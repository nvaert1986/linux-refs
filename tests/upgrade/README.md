<!-- SPDX-License-Identifier: GPL-2.0-only -->
# refs-upgrade tests (spec 043, block I)

Test tooling for `refs-upgrade` (3.4 to 3.7 "U1", 3.4 to 3.14 "U2", 3.7 to 3.14
"U3"; spec 048: U4 to U12 from 3.1, 3.2 and 3.3; G-10: U13, 3.7 of 3.4 origin
to 3.14). Bash and Python 3 standard library only (`python3 -I`). Format facts
only from `docs/format/`. Nothing here starts a VM unless it says so below;
the scripts that need the lab VMs are run by the owner.

Two builds exist: `userspace/build/refs-upgrade` (shipped) runs every step
since F-WR-126 (a step with an open gap would be refused with "not supported
yet: the step ... waits for: ..."); `userspace/build/refs-upgrade.test` also
runs a step with an open gap, but only on volumes of the marker `MKFSTEST`
(made by `mkfs.refs.test`, which Windows never gets: `wincheck.sh` refuses
such images).

Exit 77 means skipped or blocked (a binary is missing, or the shipped tool
refuses on the gaps); a gate runner must count it as "not passed yet".

| Script | What | Gate part (plan "Gate parts") | Runs now | Blocked on |
|---|---|---|---|---|
| `exit-codes.sh [BUILD]` | exit codes 0 to 3, messages, `--check` leaves the image alone, no terminal, `-q`, `--stop-after`, in use, 64 KiB (T004) | upg-unit (part of `make test`) | yes, 2 s, no root | nothing |
| `old-records.sh [BUILD]` | the strict checker counts the records an upgrade left in the old form (F-REC-083), and the writer converts the ones it changes | upg-unit (part of `make test`) | yes, no root | nothing |
| `refusals.sh [--source NAME=IMG]... [--corpus IMG]...` | every refusal of FR-006, FR-008 to FR-016 on copies, image byte-identical, `--check` equal to the run (T050) | upg-refuse, upg-check | the mkfs part yes; lab sources and corpus need images | lab sources: the Windows-made refusal sources (`--source`) |
| `journal.sh [--build DIR] [SOURCE]` | an active change journal: U1 keeps it, U2 restarts it (new ID, no record, Next USN 0), the files and the strict check (T013) | upg-journal | yes with the lab cache (EXP-232 step 3), else 77 | nothing |
| `compare.py`, `test_compare.py` | oracle compare U(S) against W(S) with FR-029's allowed table (T044) | upg-oracle | unit test yes | no tool exposes schema rows, object list, record schemas, container flags (listed in `compare.py` as GAPS) |
| `pairs.sh MANIFEST` | per pair: `refs-upgrade` on a copy, then `compare.py` (T044); `--test-build` runs a row with an open gap on the copy too (spec 048), a result whose only differences are compare.py's OPEN_GAPS is "gap" (exit 77) | upg-oracle | yes: `pairs-lab.txt` (U1 to U3), `pairs-lab-048.txt` (U4 to U12, RE suff22/tr), `pairs-lab-g10.txt` (U13, G-10: tr34-37.m2 against Server 2025's tr3437-314.m2) | nothing |
| `ckpt-oracle.sh SRC:WIN...` | checkpoint form fields of both checkpoints against Windows' capture (T029) | upg-oracle | script yes | captures of `upgrade/nos34-37`, `nos34-314`, `nos37-314` and their rebuilt sources (T041) |
| `roundtrip.sh U-IMAGE STEPFILE` | target Windows on the upgraded volume with a step file, events, refsutil, our reader, manifests (T045) | upg-roundtrip | `--dry-run` only | VMs |
| `states.sh --source IMG...` | FR-022 states 1, 3, 4 (5) mounted by the target and the source Windows (T047) | upg-states | `--dry-run` only | VMs |
| `lib.sh`, `refsraw.py` | shared helpers; raw readers (VBR copies, checkpoints, log control blocks), `make-unclean`, `vbr-set`, `ckpt-fields`, `ckpt-compare` | | | |

`tests/lab/w20/wincheck.sh` got two options for this spec (T042):
`--mount-only` (online read-write, idle 60 s, offline, capture `after.raw`; no
scan, no refsutil, no step file, so no record is converted by the check) and
`--vm NAME` (a VM of `lab.conf`, for the source's Windows). Test with
`cd tests/lab/w20 && python3 -I -m unittest discover -s . -p test_wincheck.py`.

## Run the local part (no VM, no root)

    cd userspace && make -j4 build/refs-upgrade build/refs-upgrade.test \
        build/mkfs.refs.test build/refs-info build/refs-ls build/refs-cat
    tests/upgrade/exit-codes.sh userspace/build
    tests/upgrade/refusals.sh
    python3 -I -m unittest discover -s tests/upgrade -p test_compare.py

## With the lab (the owner runs these)

Lab sources are never given to the test build. All of this is on copies; the
original images are never attached.

1. The shipped tool must run the steps (`refs-upgrade --check --to 3.14 SOURCE`
   exits 0). `refusals.sh --corpus SOURCE...` then compares `--check` with a
   real run for every lab source; add `--source reparse=IMG`,
   `--source snapshot37=IMG`, `--source journal=IMG`, `--source dirty=IMG`,
   `--source mark80=IMG`, `--source ckpt314=IMG`, `--source features=IMG`
   (the Windows-made refusal sources).
2. W(S), one per source and step, on a copy, by the target Windows (U3 twice;
   the second run takes the first run's `after.raw`):

       tests/lab/w20/wincheck.sh COPY-OF-SOURCE --mount-only --vm srv2022   # U1
       tests/lab/w20/wincheck.sh COPY-OF-SOURCE --mount-only --vm srv2025   # U2
       tests/lab/w20/wincheck.sh COPY-OF-SOURCE --mount-only --vm srv2025   # U3, twice

   (without `--vm` the VM is chosen by the image version, which is the source's
   Windows for a source: always pass `--vm` here.)
3. The oracle: write `manifest.txt` with lines `STEP SOURCE WINDOWS_after.raw`
   (STEP U1, U2 or U3), then

       tests/upgrade/pairs.sh manifest.txt
       tests/upgrade/ckpt-oracle.sh SOURCE:WINDOWS_after.raw ...

4. The round trip, per step and sector size (512 and 4096), with U(S) made by
   the shipped tool and a step file from `tests/lab/w20/step.py gen --version
   3.7|3.14`:

       tests/upgrade/roundtrip.sh U-IMAGE STEPFILE

   `--writer-step FILE` needs `WRITER_STEP` (a command that applies a step file
   to an image); without it the script prints "skipped: no --writer-step"
   (since spec 045 the writer converts the old records it changes).
5. The states of FR-022 (checks `/mnt/vm` first, see the owner's rule):

       tests/upgrade/states.sh --source SRC34 --source SRC37 [--with-line-5]

   Edit the `EXPECT` table at the top of `states.sh` when FR-022's table says
   another Windows may meet a state.
