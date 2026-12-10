#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# wbench.sh: the write benchmarks of spec 039 (FR-006, T013 to T015), the
# refs-fuse half. For every IMAGE:VERSION a copy is mounted with
# -o rw,experimental_write and wbench.py runs four benchmarks on it:
#   seq      one large file written sequentially (1 MiB writes), fsynced
#   small    many small files created (4 KiB each)
#   storm    renames and unlinks of those files
#   fsync    a loop of small writes, each followed by fsync
# Every benchmark's time and its slowest single call go to records.jsonl
# (one JSON object per line); the volume is unmounted and must pass
# refs-info --check --strict. 2.1 sets no regression threshold: the run
# fails only on a pathology (BOUNDS: a benchmark over its time bound, or
# one call over the call bound) or a failed check.
# With --kernel BZIMAGE the kernel half follows: the same benchmarks
# (wbench-vm.c, built static, the VM has no Python) on another copy of
# every image, one test VM per image (so the benchmarks never share the
# VM), started through run.sh as a ::rw=soak disk (REFS_SOAK_ROOT, the
# init mounts it experimental_write,commit=5 and runs the program as its
# soak command); the records come back in the VM listing. REFS_MODULE and
# REFS_APPEND pass through to run.sh (the gate uses the 6.18.64 module
# kernel, not KASAN). After each VM: the unmount and the program's exit
# status from the listing, run.sh's own checks, refs-info --check --strict.
#
# Usage: tests/perf/wbench.sh --out DIR [--bounds FILE] [--size MIB]
#                             [--files N] [--kernel BZIMAGE] IMAGE:VERSION...
# Results: DIR/records.jsonl (fuse and kernel records), DIR/summary.json
# ({"kind": "write", "fuse": [...], "kernel": [...], "pathologies": N}),
# DIR/machine.txt, DIR/<n>/{fuse.log,strict.txt},
# DIR/k<n>/{run.txt,vm-*.log*,strict.txt}. Exit status: 0 passed, 1 a
# pathology or a failed check, 2 usage or setup.
set -uo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
tools=${REFS_TOOLS:-$repo/userspace/build}
out='' bounds=$repo/tests/perf/write-bounds.txt size=256 files=2000 bz=''
die() { echo "wbench: $*" >&2; exit 2; }
while [[ ${1:-} == --* ]]; do
	case $1 in
	--out) out=${2:?}; shift ;;
	--bounds) bounds=${2:?}; shift ;;
	--size) size=${2:?}; shift ;;
	--files) files=${2:?}; shift ;;
	--kernel) bz=${2:?}; shift ;;
	*) die "unknown option $1" ;;
	esac
	shift
done
[[ -n $out && $# -gt 0 && -f $bounds ]] || die "usage: wbench.sh --out DIR [--bounds FILE] [--size MIB] [--files N] [--kernel BZIMAGE] IMAGE:VERSION..."
[[ -z $bz || -f $bz ]] || die "no kernel $bz"
for t in refs-fuse refs-info; do
	[[ -x $tools/$t ]] || die "$tools/$t missing"
done
# shellcheck disable=SC1090 # the bounds file: two shell assignments
. "$bounds"
[[ ${BENCH_MAX_S:-} =~ ^[0-9.]+$ && ${CALL_MAX_S:-} =~ ^[0-9.]+$ ]] ||
	die "$bounds: BENCH_MAX_S and CALL_MAX_S needed"
mkdir -p "$out" || die "cannot make $out"
mnt=$(mktemp -d "${TMPDIR:-/tmp}/refs-wbench.XXXXXX") || die "no mount folder"
pid=
umount_now() {
	if findmnt -n "$mnt" >/dev/null 2>&1; then
		fusermount3 -u "$mnt" 2>/dev/null || fusermount3 -uz "$mnt"
	fi
	if [[ -n $pid ]]; then
		wait "$pid" 2>/dev/null
		pid=
	fi
}
trap 'umount_now; rmdir "$mnt" 2>/dev/null' EXIT

{
	echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')"
	echo "kernel: $(uname -r)"
	echo "tools: $(git -C "$repo" rev-parse --short=12 HEAD)"
	echo "copies on: $(findmnt -n -o FSTYPE --target "$out" 2>/dev/null)"
	[[ -n $bz ]] && echo "vm kernel: $bz${REFS_MODULE:+ (module $REFS_MODULE)}"
} >"$out/machine.txt"
: >"$out/records.jsonl"
fail=0 n=0
for arg; do
	img=${arg%:*} ver=${arg##*:} n=$((n + 1))
	d=$out/$n
	mkdir -p "$d"
	vol=$d/volume.raw
	if ! cp --sparse=always "$img" "$vol" || ! chmod u+w "$vol"; then
		die "copy of $img failed"
	fi
	"$tools/refs-fuse" -f -o rw,experimental_write "$vol" "$mnt" >"$d/fuse.log" 2>&1 &
	pid=$!
	for _ in $(seq 50); do
		findmnt -n "$mnt" >/dev/null 2>&1 && break
		sleep 0.1
	done
	findmnt -n "$mnt" >/dev/null 2>&1 || { pid=; die "mount of $img failed"; }
	python3 -I "$repo/tests/perf/wbench.py" --dir "$mnt/wbench" \
		--driver fuse --version "$ver" --image "$(basename "$(dirname "$img")")" \
		--size "$size" --files "$files" --bench-max "$BENCH_MAX_S" \
		--call-max "$CALL_MAX_S" >>"$out/records.jsonl" || fail=1
	umount_now
	if ! "$tools/refs-info" --check --strict "$vol" >"$d/strict.txt" 2>&1; then
		echo "wbench: $img: the strict check failed ($d/strict.txt)"
		fail=1
	fi
	rm -f "$vol"
done
# the kernel half: one VM per image, the program as its soak command
if [[ -n $bz ]]; then
	root=$out/kroot
	rm -rf "$root"
	mkdir -p "$root/soak/bin" || die "cannot make $root"
	gcc -static -O2 -o "$root/soak/bin/wbench-vm" "$repo/tests/perf/wbench-vm.c" ||
		die "wbench-vm build failed"
	n=0
	for arg; do
		img=${arg%:*} ver=${arg##*:} n=$((n + 1))
		d=$out/k$n
		rm -rf "$d"
		mkdir -p "$d"
		vol=$d/volume.raw
		if ! cp --sparse=always "$img" "$vol" || ! chmod u+w "$vol"; then
			die "copy of $img failed"
		fi
		(IFS=$'\t'; echo "/soak/bin/wbench-vm	@D/soak/wbench	kernel	$ver	$(basename "$(dirname "$img")")	$size	$files	$BENCH_MAX_S	$CALL_MAX_S") \
			>"$root/soak/cmds"
		# no KUnit at this boot; a warning is a failure
		if ! REFS_NO_KUNIT=1 REFS_APPEND="kunit.enable=0 panic_on_warn=1 ${REFS_APPEND:-}" \
			REFS_SOAK_ROOT=$root REFS_LOG_DIR=$d \
			"$repo/tests/kernel/run.sh" "$bz" "$vol::rw=soak" >"$d/run.txt" 2>&1; then
			echo "wbench: $img: the VM failed ($d/run.txt)"
			fail=1
		fi
		listing=$(find "$d" -maxdepth 1 -name "vm-*.log.listing" | head -1)
		if [[ -z $listing ]]; then
			echo "wbench: $img: no VM listing ($d)"
			fail=1
		else
			grep '^SOAKLOG rwsoak0 0: {' "$listing" |
				sed 's/^SOAKLOG rwsoak0 0: //' >"$d/records.jsonl"
			[[ $(wc -l <"$d/records.jsonl") -eq 4 ]] ||
				{ echo "wbench: $img: not 4 kernel records"; fail=1; }
			cat "$d/records.jsonl" >>"$out/records.jsonl"
			grep -q '{"soak":"rwsoak0","cmd":0,.*"status":0}' "$listing" ||
				{ echo "wbench: $img: wbench-vm failed in the VM"; fail=1; }
			grep -q '{"soak":"rwsoak0","umount":0}' "$listing" ||
				{ echo "wbench: $img: the VM unmount failed"; fail=1; }
		fi
		if ! "$tools/refs-info" --check --strict "$vol" >"$d/strict.txt" 2>&1; then
			echo "wbench: $img: the strict check after the VM failed ($d/strict.txt)"
			fail=1
		fi
		rm -f "$vol"
	done
	rm -rf "$root"
fi
python3 -I - "$out/records.jsonl" >"$out/summary.json" <<'EOF' || fail=1
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
bad = [r for r in recs if r.get("pathology")]
json.dump({"kind": "write",
           "fuse": [r for r in recs if r.get("driver") == "fuse"],
           "kernel": [r for r in recs if r.get("driver") == "kernel"],
           "pathologies": len(bad)},
          sys.stdout, indent=1)
print()
sys.exit(1 if bad else 0)
EOF
((fail)) && echo "wbench: FAILED (records $out/records.jsonl)" || echo "wbench: passed"
exit $fail
