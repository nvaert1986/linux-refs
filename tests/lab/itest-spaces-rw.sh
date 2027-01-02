#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# itest-spaces-rw.sh: ReFS writing on Storage Spaces (spec 056 T012; TR-001
# Linux side, TR-004, TR-010). For every lab pool of linux-storage-spaces
# (or the POOLs named) whose space linux-storage-spaces accepts for
# writing (`sspaces-setup --table --read-write`, exit status 3 = refused,
# listed, not failed):
#
#  1. the members are copied to scratch (never the cache originals);
#  2. before: the space served read-only (`sspaces-export --once`) and
#     copied with qemu-img into before.img; its ReFS version and a
#     read-only refs-fuse scan (before.json);
#  3. a step file (tests/lab/w20/step.py gen, the volume's version) is run
#     by the kernel writer in a test VM through dm-sspaces (run.sh
#     REFS_SPACES_RW: sspaces-setup --read-write, the ReFS partition
#     mapped writable, init.c spaces_rw() -> step_disk());
#  4. after: sspaces-check on the members (0 = copies equal, table clean),
#     the space exported read-only again into after.img,
#     `refs-info --check --strict` with the clean payload, the read-only
#     refs-fuse scan and refs-extract against the step model
#     (tests/kernel/step-check.py);
#  5. with --kernel-nbd, a second step through `sspaces-export
#     --read-write`, QEMU's nbd client and the kernel driver in a VM
#     (run.sh ::nbd::rw=nbdspace; rootless), then the checks of 4 again
#     (tag knbd; model: the volume after step 3);
#  6. with --fuse-nbd (root only: nbd-client), a second step through
#     `sspaces-export --read-write`, nbd-client and `refs-fuse -o rw`, then
#     the checks of 4 again (model: step.py model of the volume as it was).
#
# The members then stay in OUT/<pool>/ for the Windows check
# (tests/lab/w20/wincheck.sh --members, spec 056 T014).
#
# --host: no VM and no writing: every pool's read-write verdict, and a
# read-only export that leaves every member byte-identical (TR-004 host
# part).
#
# Usage: tests/lab/itest-spaces-rw.sh [--host] [--mnt DIR] [--out DIR]
#            [--variant V] [--seed S] [--ops N] [--kernel-nbd] [--fuse-nbd]
#            [POOL...]
#   --mnt     an empty directory for the read-only FUSE mounts (needed
#             without --host)
#   --out     results and the written members (default a new folder in
#             SSPACES_WORK)
#   --variant a device-mapper kernel build (default 6.18.x-module; the
#             folder is VERSION-KIND-dm)
#   --seed, --ops  the generated step (default seed 5601, 200 operations)
#   SSPACES_DIR (default ~/Projects/linux-storage-spaces), SSPACES_CACHE,
#   SSPACES_WORK (default /mnt/vm/linux-storage-spaces/work/refs-rw),
#   REFS_KERNEL_DIR, REFS_TOOLS (default userspace/build)
# Exit status: 0 passed (refused pools do not fail), 1 a check failed,
# 2 usage or a missing tool.
set -u
cd "$(dirname "$0")/../.." || exit 2
# shellcheck source=tests/kernel/kernels.sh
. tests/kernel/kernels.sh
repo=$PWD
export SSPACES_DIR=${SSPACES_DIR:-$HOME/Projects/linux-storage-spaces}
ss=$SSPACES_DIR
cache=${SSPACES_CACHE:-/mnt/vm/linux-storage-spaces/cache}/spaces
kernels=${REFS_KERNEL_DIR:-/mnt/vm/linux-refs-kernels}/build
tools=${REFS_TOOLS:-$repo/userspace/build}
w20=$repo/tests/lab/w20
host=0 fusenbd=0 kernelnbd=0 mnt='' out='' variant=$REFS_K618-module seed=5601 ops=200
pools=()
while (($#)); do
	case $1 in
	--host) host=1 ;;
	--fuse-nbd) fusenbd=1 ;;
	--kernel-nbd) kernelnbd=1 ;;
	--mnt) mnt=${2:?}; shift ;;
	--out) out=${2:?}; shift ;;
	--variant) variant=${2:?}; shift ;;
	--seed) seed=${2:?}; shift ;;
	--ops) ops=${2:?}; shift ;;
	-*) echo "itest-spaces-rw: unknown option $1"; exit 2 ;;
	*) pools+=("$1") ;;
	esac
	shift
done
findmnt /mnt/vm >/dev/null || { echo "itest-spaces-rw: /mnt/vm is not mounted"; exit 2; }
for t in "$ss/build/sspaces-export" "$ss/build/sspaces-setup" \
	"$ss/build/sspaces-check" "$tools/refs-info" "$tools/refs-fuse" \
	"$tools/refs-extract" qemu-img; do
	command -v "$t" >/dev/null ||
		{ echo "itest-spaces-rw: $t is missing" >&2; exit 2; }
done
((host)) || [[ -d $mnt ]] || { echo "itest-spaces-rw: --mnt DIR is needed"; exit 2; }
if ((fusenbd)) && [[ $(id -u) != 0 ]]; then
	echo "itest-spaces-rw: --fuse-nbd needs root (nbd-client)"; exit 2
fi
work=${SSPACES_WORK:-/mnt/vm/linux-storage-spaces/work}/refs-rw
mkdir -p "$work"
[[ -n $out ]] || out=$(mktemp -d -p "$work" run.XXXXXX)
mkdir -p "$out/steps"
tmp=$(mktemp -d -p "$work" tmp.XXXXXX)
trap '[[ -n $mnt ]] && findmnt -n "$mnt" >/dev/null 2>&1 && fusermount3 -u "$mnt"; rm -rf "$tmp"' EXIT
fails=0 refused=0 skipped=0 done_=0

if ((${#pools[@]} == 0)); then
	for p in "$cache"/pool[0-9][0-9][0-9]; do pools+=("${p##*/}"); done
fi

# serve DISKS read-only and copy the space into IMAGE (rootless)
export_ro() {	# IMAGE DISKS...
	local img=$1 sock=$tmp/ro.sock pid i
	shift
	rm -f "$img" "$sock"
	"$ss/build/sspaces-export" --socket "$sock" --once "$@" \
		2>"$tmp/export.err" &
	pid=$!
	for i in $(seq 20); do [ -S "$sock" ] && break; sleep 0.5; done
	if ! [ -S "$sock" ] || ! qemu-img convert -f raw -O raw \
		"nbd+unix:///?socket=$sock" "$img" 2>"$tmp/qemu.err"; then
		kill "$pid" 2>/dev/null
		wait "$pid" 2>/dev/null
		return 1
	fi
	wait "$pid"
}

# the read-only refs-fuse scan of IMAGE into JSON
scan_ro() {	# IMAGE JSON
	: >"$2"
	"$tools/refs-fuse" -o ro,streams=xattr "$1" "$mnt" >"$tmp/fuse.log" 2>&1 ||
		return 1
	python3 -I "$w20/scan.py" --streams xattr "$mnt" >"$2"
	fusermount3 -u "$mnt"
}

# the checks after a write: members, strict checker, reader, model
after_checks() {	# NAME DIR TAG STEP VERSION BEFORE LISTING SERIAL
	local name=$1 o=$2 tag=$3 step=$4 ver=$5 bef=$6 log=$7 serial=$8 bad=0
	local disks=("$o"/m*.raw)

	"$ss/build/sspaces-check" "${disks[@]}" >"$o/$tag-sscheck.txt" 2>&1 ||
		{ echo "  $name $tag: sspaces-check not consistent"; bad=1; }
	if ! export_ro "$o/$tag-after.img" "${disks[@]}"; then
		echo "  $name $tag: no read-only export after the write"
		return 1
	fi
	if ! "$tools/refs-info" --check --strict "$o/$tag-after.img" \
		>"$o/$tag-strict.txt" 2>&1; then
		echo "  $name $tag: strict checker FAILED"; bad=1
	fi
	grep -q "Clean payload: *yes" "$o/$tag-strict.txt" ||
		{ echo "  $name $tag: clean payload missing"; bad=1; }
	scan_ro "$o/$tag-after.img" "$o/$tag-after.json" ||
		{ echo "  $name $tag: read-only refs-fuse failed"; bad=1; }
	rm -rf "$tmp/x"
	: >"$o/$tag-reader.json"
	"$tools/refs-extract" "$o/$tag-after.img" / "$tmp/x" >/dev/null 2>&1 &&
		python3 -I "$w20/scan.py" "$tmp/x" >"$o/$tag-reader.json"
	rm -rf "$tmp/x"
	if [[ -n $log ]]; then
		mkdir -p "$o/$tag"	# step-check.py writes its ops.json there
		python3 -I "$repo/tests/kernel/step-check.py" "$step" "$log" \
			"$serial" "$ver" "$bef" "$o/$tag-after.json" \
			"$o/$tag-reader.json" "$o/$tag" >"$o/$tag-checks.txt" 2>&1 ||
			{ echo "  $name $tag: step check FAILED"; bad=1; }
	else
		# refs-fuse run: the model kept for the report (operations that
		# failed are in fuse-ops.json); the two read-only views must agree
		python3 -I "$w20/step.py" model "$bef" "$step" --version "$ver" \
			>"$o/$tag-expected.json" 2>"$o/$tag-model.err"
		cmp -s <(python3 -I -c 'import json,sys; print(json.dumps(sorted(json.load(open(sys.argv[1])), key=lambda e: e["path"]), sort_keys=True))' "$o/$tag-after.json") \
			<(python3 -I -c 'import json,sys; print(json.dumps(sorted(json.load(open(sys.argv[1])), key=lambda e: e["path"]), sort_keys=True))' "$o/$tag-reader.json") ||
			{ echo "  $name $tag: refs-fuse view differs from the reader"; bad=1; }
	fi
	return $bad
}

# 1. verdicts, copies, the before state, the step files
declare -A pver pdir
list=()
i=0
for n in "${pools[@]}"; do
	p=$cache/$n
	disks=("$p"/disk*.raw)
	[[ -e ${disks[0]} ]] || { echo "skip $n: no members"; continue; }
	"$ss/build/sspaces-setup" --table --read-write "${disks[@]}" \
		>/dev/null 2>"$tmp/verdict.err"
	rc=$?
	if ((rc == 3)); then
		echo "refused $n: $(head -1 "$tmp/verdict.err")"
		refused=$((refused + 1))
		continue
	elif ((rc)) && grep -q "more than one virtual disk" "$tmp/verdict.err"; then
		# a pool of several spaces: this test writes pools of one
		# (per-space runs with --space are not written yet); not a failure
		echo "skip $n: more than one virtual disk (not covered by this test)"
		skipped=$((skipped + 1))
		continue
	elif ((rc)); then
		echo "FAIL $n: sspaces-setup --table --read-write ($rc): $(head -1 "$tmp/verdict.err")"
		fails=$((fails + 1))
		continue
	fi
	if ((host)); then
		# TR-004 host part: a read-only export writes nothing
		sha256sum "${disks[@]}" >"$tmp/sum.before"
		if export_ro "$tmp/ro.img" "${disks[@]}" &&
			sha256sum -c --quiet "$tmp/sum.before" >/dev/null 2>&1; then
			echo "ok   $n: writable verdict; read-only export left the members unchanged"
		else
			echo "FAIL $n: read-only export or member checksums"
			fails=$((fails + 1))
		fi
		rm -f "$tmp/ro.img"
		continue
	fi
	o=$out/$n
	mkdir -p "$o"
	j=0
	for d in "${disks[@]}"; do
		cp --sparse=always "$d" "$o/m$j.raw" && chmod u+w "$o/m$j.raw" ||
			{ echo "FAIL $n: cannot copy the members"; exit 1; }
		j=$((j + 1))
	done
	if ! export_ro "$o/before.img" "$o"/m*.raw; then
		echo "FAIL $n: no read-only export before: $(head -1 "$tmp/export.err")"
		fails=$((fails + 1))
		continue
	fi
	ver=$("$tools/refs-info" --json "$o/before.img" 2>/dev/null |
		sed -n 's/.*"version": *"\([0-9.]*\)".*/\1/p' | head -1)
	[[ -n $ver ]] || { echo "FAIL $n: no ReFS version"; fails=$((fails + 1)); continue; }
	scan_ro "$o/before.img" "$o/before.json" ||
		{ echo "FAIL $n: before scan"; fails=$((fails + 1)); continue; }
	python3 -I "$w20/step.py" gen --seed "$((seed + i))" --ops "$ops" \
		--version "$ver" >"$o/step.txt" &&
		python3 -I "$repo/tests/kernel/step-flat.py" "$o/step.txt" \
			>"$out/steps/rwsp$i.ops" ||
		{ echo "FAIL $n: step file"; fails=$((fails + 1)); continue; }
	pver[$n]=$ver
	pdir[$n]=$i
	list+=("$n")
	i=$((i + 1))
done
((host)) && { echo "itest-spaces-rw --host: $fails failures, $refused refused, $skipped skipped"; ((fails == 0)); exit; }

# 2. the kernel writer through dm-sspaces, VMs of at most 24 members
kb=$kernels/$variant-dm
env=(VM_TIMEOUT=1800 SSPACES_DIR="$ss" REFS_STEP_DIR="$out/steps")
[[ $variant == *-module ]] && env+=(REFS_MODULE="$kb/fs/refs/refs.ko")
[[ $variant == *-kasan ]] && env+=(REFS_APPEND="panic_on_warn=1")
declare -A plog
batch=() members=0 b=0
run_batch() {
	((${#batch[@]})) || return 0
	b=$((b + 1))
	printf '%s\n' "${batch[@]}" >"$out/spaces-rw-$b.txt"
	env "${env[@]}" REFS_SPACES_RW="$out/spaces-rw-$b.txt" \
		REFS_LOG_DIR="$out/logs-$b" \
		tests/kernel/run.sh "$kb/arch/x86/boot/bzImage" >"$out/vm-$b.txt" 2>&1 ||
		echo "  VM $b: run.sh reported a failure (log $out/vm-$b.txt)"
	local l
	l=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$out/vm-$b.txt" | head -1).listing
	for line in "${batch[@]}"; do plog[${line%% *}]=$l; done
	batch=() members=0
}
for n in "${list[@]}"; do
	o=$out/$n
	disks=("$o"/m*.raw)
	((members + ${#disks[@]} > 24)) && run_batch
	batch+=("$n rwsp${pdir[$n]} ${disks[*]}")
	members=$((members + ${#disks[@]}))
done
run_batch

# 3. the checks after the kernel run; 4. refs-fuse over nbd (root)
for n in "${list[@]}"; do
	o=$out/$n
	bad=0
	if [[ ! -f ${plog[$n]:-} ]]; then
		echo "FAIL $n: no VM listing"; fails=$((fails + 1)); continue
	fi
	grep -q "REFS-INFO: $n: sspaces-setup --read-write refused" "$out"/vm-*.txt \
		"${plog[$n]%.listing}" 2>/dev/null &&
		{ echo "refused $n: in the VM"; refused=$((refused + 1)); continue; }
	after_checks "$n" "$o" kernel "$o/step.txt" "${pver[$n]}" \
		"$o/before.json" "${plog[$n]}" "rwsp${pdir[$n]}" || bad=1
	# the export path (linux-storage-spaces T037): a second step through
	# sspaces-export --read-write, QEMU's nbd client and the kernel
	# driver in a VM; no root needed
	if ((kernelnbd && !bad)); then
		sock=$tmp/kn.sock
		rm -f "$sock"
		python3 -I "$w20/step.py" gen --seed "$((seed + 2000 + ${pdir[$n]}))" \
			--ops "$ops" --version "${pver[$n]}" >"$o/step-knbd.txt" &&
			mkdir -p "$out/steps-knbd" &&
			python3 -I "$repo/tests/kernel/step-flat.py" "$o/step-knbd.txt" \
				>"$out/steps-knbd/rwnbdsp0.ops"
		"$ss/build/sspaces-export" --read-write --socket "$sock" --once \
			"$o"/m*.raw 2>"$o/knbd-export.err" &
		epid=$!
		for _ in $(seq 40); do [ -S "$sock" ] && break; sleep 0.5; done
		env "${env[@]}" REFS_STEP_DIR="$out/steps-knbd" \
			REFS_LOG_DIR="$out/logs-knbd-$n" \
			tests/kernel/run.sh "$kb/arch/x86/boot/bzImage" "$sock::nbd::rw=nbdspace" \
			>"$out/vm-knbd-$n.txt" 2>&1 ||
			echo "  $n knbd: run.sh reported a failure (log $out/vm-knbd-$n.txt)"
		kill -TERM "$epid" 2>/dev/null	# --once ends at the disconnect anyway
		wait "$epid"
		kl=$(sed -n 's/.*(console: \(.*\))$/\1/p' "$out/vm-knbd-$n.txt" | head -1).listing
		after_checks "$n" "$o" knbd "$o/step-knbd.txt" "${pver[$n]}" \
			"$o/kernel-after.json" "$kl" rwnbdsp0 || bad=1
	fi
	if ((fusenbd && !bad)); then
		sock=$tmp/rw.sock
		python3 -I "$w20/step.py" gen --seed "$((seed + 1000 + ${pdir[$n]}))" \
			--ops "$ops" --version "${pver[$n]}" >"$o/step-fuse.txt"
		"$ss/build/sspaces-export" --read-write --socket "$sock" --once \
			"$o"/m*.raw 2>"$o/fuse-export.err" &
		epid=$!
		for _ in $(seq 20); do [ -S "$sock" ] && break; sleep 0.5; done
		nbd=$(for d in /sys/block/nbd*; do
			[[ $(cat "$d/size" 2>/dev/null) == 0 ]] && { echo "/dev/${d##*/}"; break; }
		done)
		if [[ -n $nbd ]] && nbd-client -unix "$sock" "$nbd" >/dev/null 2>&1 &&
			"$tools/refs-fuse" -o rw "$nbd" "$mnt" >"$o/fuse-rw.log" 2>&1; then
			python3 -I "$w20/run-step.py" --keep-going \
				--ops-json "$o/fuse-ops.json" "$o/step-fuse.txt" "$mnt" \
				>"$o/fuse-step.log" 2>&1
			fusermount3 -u "$mnt"
			nbd-client -d "$nbd" >/dev/null 2>&1
			wait "$epid"
			after_checks "$n" "$o" fuse "$o/step-fuse.txt" "${pver[$n]}" \
				"$o/kernel-after.json" "" "" || bad=1
		else
			echo "  $n fuse: no writable nbd mount (log $o/fuse-rw.log)"
			[[ -n $nbd ]] && nbd-client -d "$nbd" >/dev/null 2>&1
			kill "$epid" 2>/dev/null
			wait "$epid" 2>/dev/null
			bad=1
		fi
	fi
	if ((bad)); then
		echo "FAIL $n (v${pver[$n]}; $o)"
		fails=$((fails + 1))
	else
		echo "ok   $n (v${pver[$n]}; members in $o for wincheck.sh --members)"
		done_=$((done_ + 1))
	fi
done
echo "itest-spaces-rw: $done_ passed, $fails failures, $refused refused, $skipped skipped"
((fails == 0))
