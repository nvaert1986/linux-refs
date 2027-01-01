#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# wincheck.sh: let the version's own Windows check a ReFS image (spec 029,
# part C, T018). Runs generator/Test-RefsWrittenVolume.ps1 in the lab VM and
# brings back result.json, the manifests and the volume as Windows left it
# (after.raw). Evaluation of the results is part D (compare.py); the exit
# status here only says whether the Windows check itself passed.
#
# Usage: wincheck.sh IMAGE [--step FILE | --mount-only] [--vm NAME] [--out DIR] [--keep]
#                    [--accept-test] [--expected MANIFEST] [--usn] [--unread] [--again]
#                    [--show-vm]
#
#   IMAGE   a raw partition image (the ReFS volume alone), a raw GPT disk or a
#           fixed VHD (a whole disk). The original is never attached: a copy is.
#   --step  a step file (format v1) that the guest executes on the volume
#   --mount-only
#           bring the volume online read-write, leave it idle for 60 s, take it
#           offline and capture after.raw (spec 043 T042). No scan, no refsutil,
#           no step file, so no record is converted by opening it: what the
#           capture shows is what Windows' mount itself did. Not with --step.
#   --vm NAME
#           run on this lab VM instead of the one the volume version picks
#           (for a state the source's own Windows must mount, spec 043 T047);
#           NAME must be a VM of the lab config (lab.conf, LAB_VMS)
#   --out   work and result directory
#           (default /mnt/vm/linux-refs/w20run/<UTC timestamp>-<basename>)
#   --keep  keep the VHD copy that was attached (default: only after.raw stays)
#   --accept-test
#           let a volume of the test build of mkfs.refs (marker MKFSTEST) through
#           (spec 047 T027, acceptance runs for the open gaps). result.json then
#           records test_build=true, accept_test=true and a note: such a run is
#           evidence for a gap, never a release gate result. Without this option
#           a marked volume is refused.
#   --usn   list the volume's change journal with Windows' own fsutil, before
#           the first scan (and before anything writes) and once more at the end,
#           after the step file (spec 057 T081). The lists come back as
#           before.usn.csv and after.usn.csv, with before.usn-query.txt and
#           after.usn-query.txt (fsutil usn queryjournal). A volume without a
#           journal fails the run; comparing the records with ours is
#           usn-check.py's. Not with --mount-only.
#   --unread
#           for a volume upgraded from an older version whose files nobody has
#           opened since (ReFS 3.7 and 3.14): Windows converts a file's record
#           when it opens the file, and does not read such files from a
#           read-only disk, after its own upgrade neither (2026-12-27). What the first read-only scan says is
#           only recorded (stage unread-ro); then every file is read on the
#           volume mounted for writing (manifest-rw.json), and after that the
#           read-only scan has to pass. Not with --mount-only.
#   --again after the step (or the checks) take the volume offline, mount it for
#           writing once more in the same session, list and hash every file
#           (manifest-again.json) and look at the event logs again: a volume that
#           Windows changed has to survive Windows' next mount (pingpong.sh). Not with
#           --mount-only, and not on ReFS 1.x, which mounts twice already.
#   --show-vm
#           print the VM the image would run on and stop (no VM, no lock)
#
# WINCHECK_LOCK_HELD=1: the caller holds the VM lock itself, for several
# sessions in a row with no other VM in between:
#   flock -o LOCK_FILE env WINCHECK_LOCK_HELD=1 PROGRAM...
#
# ReFS 1.x (spec 057 T013, RT-1 to RT-3): Windows Server 2012 and 2012 R2 have
# no refsutil, and the guest script does not try a read-only mount there. It
# scans the volume mounted for writing before anything writes to it
# (manifest-rw.json, what --expected compares with), asks for the volume's
# health and dirty bit, writes, changes and deletes files of its own in the
# folder "wincheck" (not with --step), mounts the volume again and scans it once
# more (manifest-after.json). Here the boot sector, its backup and the versions
# in both checkpoints must be those of IMAGE (native1x.py, native.txt), and what
# differs from MANIFEST besides type, size and hash (times but the last access,
# attributes, file IDs, links) goes into expected-extra.txt, without a verdict:
# compare it with the same file of an image that Linux never wrote.
# --vm: 1.1 runs on srv2012 only, a newer Windows makes a mixed volume of it
# (F-V1X-040); 1.2 also on srv2025, which leaves it plain 1.2 (F-V1X-023, RT-4).
# after.raw of such a run is evidence, never the input of another 1.x run.
#
# A volume with 4096-byte sectors (057 T091; raw partition image only) reaches
# the guest as the data of a 512-byte sector disk (wrapdisk.py carrier); the guest
# script makes a VHDX with 4096-byte sectors of it (generator/Disk4k.cs) and
# brings back what Windows changed.
#
# Storage Spaces pools (spec 056 T014, TR-001):
#
#        wincheck.sh --members DISK... (--pool-version N | --vm NAME) [--space NAME]
#                    [--step FILE | --mount-only] [--out DIR] [--keep]
#
#   --members  every positional argument is a member disk of one pool (a raw
#           whole disk or a fixed VHD; copies are attached, one per SATA
#           port, never the originals). The guest runs the pool checks first
#           (Test-RefsWrittenVolume.ps1 -Pool: pool, space and members
#           Healthy, no storage job, Storage Spaces events only 207, ReFS
#           events 132 and 133 fail) and then the ReFS checks on the space's
#           disk. Every member comes back as afterN.raw (N = its position,
#           from 0), for sspaces-check on the host.
#   --pool-version N
#           pick the pool's own Windows by its pool version (pool.md of
#           linux-storage-spaces, its fact DB-003): 19 srv2016, 22 srv2019, 27 srv2022, 28 w11,
#           29 srv2025; 25 (Windows 10 22H2) is refused: no ReFS runner
#           (spec 056 OQ-07). With --members, --pool-version or --vm is
#           required (the ReFS version cannot be read from the members).
#   --space NAME
#           the space (virtual disk friendly name) to check when the pool has
#           more than one
#   The members are searched for the marker MKFSTEST as a whole; a marked
#   member is refused (--accept-test is for single images only).
#
# Version to VM (F-WR-001): 1.1 srv2012, 1.2 srv2012r2; 3.4 srv2019, 3.7 srv2022, 3.14 srv2025; the
# older versions (sources of refs-upgrade, spec 048) on their own Windows:
# 3.1 srv2016, 3.2 w1703 (Windows 10 1703), 3.3 w1709 (Windows 10 1709);
# anything else is refused. Takes the VM lock (VirtualBox and KVM never run together)
# and waits for it. Exit status: 0 only when result.json says complete AND no
# stage has ok=false AND there are no errors (a volume Windows cannot read, a
# ReFS error event 133/135 or a failed scan is a failure); 1 otherwise.
# "complete" alone only means all stages ran.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=../common.sh
. "$HERE/../common.sh"
# shellcheck source-path=SCRIPTDIR source=../vm/vbox.sh
. "$LAB_ROOT/vm/vbox.sh"

GEN_DIR="$LAB_ROOT/generator"
REFS_INFO="${REFS_INFO:-$HERE/../../../userspace/build/refs-info}"
WRAPDISK="$HERE/wrapdisk.py"
NATIVE1X="$HERE/native1x.py"
LOCK_FILE=/run/user/1000/linux-refs-vm.lock
RUN_ROOT=/mnt/vm/linux-refs/w20run
GUEST_GEN='C:\lab\gen'
GUEST_OUT='C:\lab\out'
GUEST_STEP='C:\lab\step'
GUEST_PS='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
# jq filter: true only for a complete run with no error and no failed stage
PASS_FILTER='.complete == true and ((.errors // []) | length) == 0 and ([.stages[]? | select(.ok != true)] | length) == 0'
# jq filter: what --accept-test adds to result.json of a marked volume
ACCEPT_TEST_FILTER='. + {test_build: true, accept_test: true, evidence: "test-build volume: evidence for a gap, not a release gate result"}'
READY_TIMEOUT=300
RUN_TIMEOUT="${WINCHECK_TIMEOUT:-3600}"	# seconds; a step of many GiB needs more

usage() {
	cat >&2 <<'USAGE'
usage: wincheck.sh IMAGE [--step FILE | --mount-only] [--vm NAME] [--out DIR] [--keep] [--accept-test]
                   [--expected MANIFEST] [--usn] [--unread] [--again] [--show-vm]
       wincheck.sh --members DISK... (--pool-version N | --vm NAME) [--space NAME]
                   [--step FILE | --mount-only] [--out DIR] [--keep]
  IMAGE: raw partition image, raw GPT disk or fixed VHD (never attached itself)
  --members    the arguments are the member disks of one Storage Spaces pool
               (raw whole disks or fixed VHDs); pool checks, then ReFS on the
               space; every member comes back as afterN.raw
  --pool-version N  VM by pool version: 19 srv2016, 22 srv2019, 27 srv2022,
               28 w11, 29 srv2025 (25, Windows 10 22H2: no ReFS runner, OQ-07)
  --space NAME the space to check when the pool has more than one
  --expected MANIFEST  the scan Windows makes (manifest-ro.json) must equal
               this manifest (step.py model shape, as itest-spaces-rw.sh's
               kernel-after.json): every path, its type, size and SHA-256;
               written to expected.txt, a difference fails the run
               (ReFS 1.x: manifest-rw.json; other differences: expected-extra.txt)
  --usn        Windows' own list of the change journal before the first scan and
               at the end: before.usn.csv, after.usn.csv, *.usn-query.txt
  --unread     an upgraded volume whose files nobody opened since: the read-only
               scan may fail before the files were read on the volume mounted
               for writing, and has to pass afterwards
  --again      after the step: offline, mounted for writing once more, every file
               listed and hashed (manifest-again.json), the event logs once more
  --show-vm    print the VM the image would run on and stop
  --step FILE  step file (format v1) executed in the guest
  --mount-only online read-write, idle 60 s, offline, capture; no scan, no step
  --vm NAME    use this lab VM (a key of lab.conf LAB_VMS) instead of the version's
  --out DIR    work/result directory (default /mnt/vm/linux-refs/w20run/<UTC>-<name>)
  --keep       keep the attached VHD copy
  --accept-test  let a test-build mkfs volume (marker MKFSTEST) through; result.json
               records test_build=true (evidence for a gap, no release gate result)
Version to VM: 1.1 srv2012, 1.2 srv2012r2, 3.1 srv2016, 3.2 w1703, 3.3 w1709, 3.4 srv2019, 3.7 srv2022,
3.14 srv2025 (others refused).
Exit 0 when result.json says complete with no failed stage and no error, else 1.
USAGE
}

image=""
step=""
out=""
keep=0
mount_only=0
vm_override=""
accept_test=0
members_mode=0
test_build=0	# set for single images below; read after the run in both modes
pool_version=""
space_name=""
expected=""
show_vm=0
usn=0
unread=0
again=0
v1x=0	# a ReFS 1.x volume (spec 057)
disk4k=0	# a volume with 4096-byte sectors, in a carrier
positional=()
while (($#)); do
	case "$1" in
	-h | --help)
		usage
		exit 0
		;;
	--step)
		step="${2:-}"
		shift 2 || lab_die "--step needs a file"
		;;
	--mount-only)
		mount_only=1
		shift
		;;
	--vm)
		vm_override="${2:-}"
		shift 2 || lab_die "--vm needs a VM name"
		;;
	--out)
		out="${2:-}"
		shift 2 || lab_die "--out needs a directory"
		;;
	--keep)
		keep=1
		shift
		;;
	--accept-test)
		accept_test=1
		shift
		;;
	--members)
		members_mode=1
		shift
		;;
	--pool-version)
		pool_version="${2:-}"
		shift 2 || lab_die "--pool-version needs a number"
		;;
	--space)
		space_name="${2:-}"
		shift 2 || lab_die "--space needs a name"
		;;
	--expected)
		expected="${2:-}"
		shift 2 || lab_die "--expected needs a manifest"
		[[ -f "$expected" ]] || lab_die "no such manifest: $expected"
		;;
	--usn)
		usn=1
		shift
		;;
	--unread)
		unread=1
		shift
		;;
	--again)
		again=1
		shift
		;;
	--show-vm)
		show_vm=1
		shift
		;;
	-*)
		usage
		lab_die "unknown option $1"
		;;
	*)
		positional+=("$1")
		shift
		;;
	esac
done
if ((members_mode)); then
	((${#positional[@]})) || { usage; echo "wincheck.sh: --members needs at least one member disk" >&2; exit 2; }
	members=("${positional[@]}")
else
	((${#positional[@]} <= 1)) || { usage; lab_die "one image only"; }
	image="${positional[0]:-}"
	[[ -n "$image" ]] || { usage; exit 2; }
	if [[ -n "$pool_version" || -n "$space_name" ]]; then
		usage
		echo "wincheck.sh: --pool-version and --space need --members" >&2
		exit 2
	fi
fi
if ((mount_only)) && [[ -n "$step" ]]; then
	usage
	echo "wincheck.sh: --mount-only cannot be combined with --step (it runs no scan and no step)" >&2
	exit 2
fi
if ((mount_only && usn)); then
	usage
	echo "wincheck.sh: --mount-only cannot be combined with --usn (it lets nothing read the volume)" >&2
	exit 2
fi
if ((mount_only && unread)); then
	usage
	echo "wincheck.sh: --mount-only cannot be combined with --unread (it lets nothing read the volume)" >&2
	exit 2
fi
if ((again && (mount_only || members_mode))); then
	usage
	echo "wincheck.sh: --again cannot be combined with --mount-only or --members" >&2
	exit 2
fi
if [[ -n "$vm_override" ]] && [[ -z "${LAB_VM_NAME[$vm_override]:-}" ]]; then
	echo "wincheck.sh: unknown VM '$vm_override' (known: ${!LAB_VM_NAME[*]})" >&2
	exit 2
fi

# --- Storage Spaces members (spec 056 T014) ------------------------------------
# pool version to the pool's own Windows (pool.md of linux-storage-spaces, its fact DB-003)
pool_vm() {
	case "$1" in
	19) echo srv2016 ;;
	22) echo srv2019 ;;
	27) echo srv2022 ;;
	28) echo w11 ;;
	29) echo srv2025 ;;
	25)
		echo "wincheck.sh: pool version 25 (Windows 10 22H2): no ReFS runner (spec 056 OQ-07)" >&2
		return 1
		;;
	*)
		echo "wincheck.sh: pool version '$1' has no Windows runner (19, 22, 27, 28, 29)" >&2
		return 1
		;;
	esac
}
if ((members_mode)); then
	if ((accept_test)); then
		usage
		echo "wincheck.sh: --accept-test is for single images only, not with --members" >&2
		exit 2
	fi
	if [[ -n "$pool_version" ]]; then
		vm=$(pool_vm "$pool_version") || exit 2
		[[ -n "${LAB_VM_NAME[$vm]:-}" ]] || {
			echo "wincheck.sh: pool version $pool_version needs the lab VM $vm: add it to LAB_VM_NAME in lab.conf (or lab.conf.local)" >&2
			exit 2
		}
	elif [[ -z "$vm_override" ]]; then
		usage
		echo "wincheck.sh: --members needs --pool-version N or --vm NAME" >&2
		exit 2
	fi
	[[ -z "$vm_override" ]] || vm="$vm_override"
	((${#members[@]} <= 29)) || lab_die "at most 29 members (SATA ports 1 to 29)"
	for m in "${members[@]}"; do
		[[ -f "$m" || -b "$m" ]] || lab_die "no such member disk: $m"
		[[ -f "$m" ]] || lab_die "member $m: only image files are accepted (copy the device to an image)"
		# the whole member: the volume's metadata may lie anywhere in it
		if grep -a -q MKFSTEST -- "$m"; then
			lab_die "member $m carries the test-build mkfs marker MKFSTEST: refused (use the shipped mkfs.refs)"
		fi
	done
	command -v jq >/dev/null || lab_die "jq is needed"
	command -v VBoxManage >/dev/null || lab_die "VBoxManage is needed"
	ver="pool $pool_version"
	[[ -n "$pool_version" ]] || ver="pool (VM $vm)"
fi

if ((!members_mode)); then
[[ -f "$image" ]] || lab_die "no such image: $image"
# Volumes from the test build of mkfs.refs (userspace/build/mkfs.refs.test)
# carry the marker MKFSTEST in their metadata (test options, seeded random
# values): never give them to Windows as evidence; use the shipped mkfs.refs.
# Only --accept-test (spec 047 T027) lets one through, and result.json records it.
# (grep without -q: with -q grep leaves early, head dies of SIGPIPE and pipefail
# makes the test false, so the marker was never found)
test_build=0
if head -c $((128 << 20)) "$image" | grep -a MKFSTEST >/dev/null; then
	((accept_test)) || lab_die "test-build mkfs image refused (marker MKFSTEST): $image (--accept-test for an acceptance run)"
	test_build=1
	lab_log "test-build volume accepted (--accept-test): the result is evidence for a gap only"
fi
[[ -z "$step" || -f "$step" ]] || lab_die "no such step file: $step"
# VBoxManage does not find a relative path
[[ -z "$step" ]] || step=$(realpath -- "$step")
[[ -x "$REFS_INFO" ]] || lab_die "refs-info not built: $REFS_INFO"
# a copy of the scripts that lacks a file fails in the guest, after the VM started
for f in Test-RefsWrittenVolume.ps1 \
	$(sed -n "s/.*PSScriptRoot '\([^']*\.ps[m1]*\)'.*/\1/p" "$GEN_DIR"/*.ps1) \
	$(grep -o "'[A-Za-z0-9]*\.cs'" "$GEN_DIR/RefsLab.psm1" | tr -d "'"); do
	[[ -f "$GEN_DIR/$f" ]] || lab_die "incomplete copy of the lab scripts: $GEN_DIR/$f is missing"
done
command -v jq >/dev/null || lab_die "jq is needed"
command -v VBoxManage >/dev/null || lab_die "VBoxManage is needed"

# --- the volume version picks the VM (F-WR-001) ---------------------------
ver=$("$REFS_INFO" --json "$image" 2>/dev/null | jq -r '.version // empty') || ver=""
case "$ver" in
1.1) vm=srv2012 v1x=1 ;;
1.2) vm=srv2012r2 v1x=1 ;;
3.1) vm=srv2016 ;;
3.2) vm=w1703 ;;
3.3) vm=w1709 ;;
3.4) vm=srv2019 ;;
3.7) vm=srv2022 ;;
3.14) vm=srv2025 ;;
"") lab_die "cannot read the ReFS version of $image (refs-info failed)" ;;
*) lab_die "ReFS version $ver has no Windows oracle (only 1.1, 1.2, 3.1 to 3.4, 3.7, 3.14; F-WR-001)" ;;
esac
# a version's VM missing from the lab config: name the VM to add
[[ -n "${LAB_VM_NAME[$vm]:-}" ]] ||
	lab_die "ReFS $ver needs the lab VM $vm: add it to LAB_VM_NAME in lab.conf (or lab.conf.local)"

if [[ -n "$vm_override" ]]; then
	case "$ver:$vm_override" in
	1.1:srv2012 | 1.2:srv2012r2 | 1.2:srv2025) ;;
	1.*) lab_die "ReFS $ver on $vm_override refused: 1.1 runs on srv2012 only, 1.2 on srv2012r2 and srv2025 (057 RT-4)" ;;
	esac
	vm="$vm_override"
fi
if ((again && v1x)); then
	lab_die "--again is not for ReFS $ver: its check mounts the volume twice already"
fi
if ((show_vm)); then
	echo "$vm"
	exit 0
fi

# --- image kind ------------------------------------------------------------
if python3 -I "$WRAPDISK" is-vhd "$image"; then
	kind=vhd
elif [[ "$(dd if="$image" bs=1 skip=512 count=8 2>/dev/null | tr -d '\0')" == "EFI PART" ]]; then
	kind=gptraw
elif [[ "$(tail -c 512 "$image" | head -c 8 | tr -d '\0')" == "conectix" ]]; then
	lab_die "only fixed VHDs are accepted (convert $image to a fixed VHD or raw first)"
elif [[ "$(dd if="$image" bs=1 skip=4096 count=8 2>/dev/null | tr -d '\0')" == "EFI PART" ]]; then
	lab_die "$image: a whole disk with 4096-byte sectors: give the volume alone (wrapdisk.py unwrap)"
else
	kind=partraw
	[[ "$(python3 -I "$WRAPDISK" sector "$image")" != 4096 ]] || disk4k=1
fi
fi # single image

# --- work place ------------------------------------------------------------
[[ "$(findmnt -n -o FSTYPE /mnt/vm 2>/dev/null)" == "f2fs" ]] ||
	lab_die "/mnt/vm is not mounted as the f2fs lab disk (mount it first)"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
if ((members_mode)); then
	base=$(basename -- "${members[0]}")
	base="pool-${base%.*}"
	total=0
	for m in "${members[@]}"; do
		# allocated bytes: the copies are sparse
		total=$((total + $(du -B1 -- "$m" | cut -f1)))
	done
else
	base=$(basename -- "$image")
	# allocated bytes: the copies are sparse
	total=$(du -B1 -- "$image" | cut -f1)
fi
[[ -n "$out" ]] || out="$RUN_ROOT/$stamp-${base%.*}"
mkdir -p -- "$out"
need=$((total * 3 + 1073741824))
avail=$(df -B1 --output=avail "$out" | tail -1 | tr -d ' ')
((avail >= need)) || lab_die "not enough room in $out (need $need bytes, have $avail)"

vbox_exists "$vm" || lab_die "VM $vm does not exist (vm/create-vm.sh $vm)"
name=$(vbox_name "$vm")

# --- the VM lock -------------------------------------------------------------
exec 9>"$LOCK_FILE"
if [[ "${WINCHECK_LOCK_HELD:-0}" == 1 ]]; then
	# the caller holds it for a row of sessions: see WINCHECK_LOCK_HELD above
	if flock -n 9; then
		lab_die "WINCHECK_LOCK_HELD=1, but nobody holds $LOCK_FILE"
	fi
elif ! flock -n 9; then
	lab_log "waiting for the VM lock ($LOCK_FILE)"
	flock 9
fi
# VBoxSVC may start from here and outlive this script: it must not take the
# lock with it
# shellcheck disable=SC2329 # called by vbox.sh too
VBoxManage() { command VBoxManage "$@" 9>&-; }
case "$(vbox_state "$vm")" in
poweroff) ;;
aborted) # the host went down with the VM running: the snapshot is restored below
	lab_log "VM $name was cut off in an earlier run; it starts from its snapshot" ;;
*) lab_die "VM $name must be powered off" ;;
esac

disk="$out/disk.vhd"
# the attached VHD copies, one per SATA port from 1 (one for a single image)
disks=()
attached=0
# shellcheck disable=SC2329 # called through the EXIT trap
cleanup() {
	local rc=$? i
	if [[ "$(vbox_state "$vm")" != "poweroff" ]]; then
		VBoxManage controlvm "$name" poweroff >/dev/null 2>&1 || true
		sleep 3
	fi
	if ((attached)); then
		for ((i = 1; i <= attached; i++)); do
			VBoxManage storageattach "$name" --storagectl SATA --port "$i" --device 0 \
				--medium none >/dev/null 2>&1 || true
		done
	fi
	for d in "${disks[@]}"; do
		VBoxManage closemedium disk "$d" >/dev/null 2>&1 || true
	done
	VBoxManage snapshot "$name" restore clean >/dev/null 2>&1 || true
	((rc == 0)) || lab_log "failed (exit $rc); work dir kept: $out"
}
trap cleanup EXIT

# a raw whole disk or a fixed VHD as a private fixed VHD copy: SRC DEST
member_vhd() {
	if python3 -I "$WRAPDISK" is-vhd "$1"; then
		cp --sparse=always -- "$1" "$2"
		VBoxManage internalcommands sethduuid "$2" >/dev/null
	else
		# sparse (convertfromraw writes every byte: 8 GiB per lab member)
		python3 -I "$WRAPDISK" fixed-vhd "$1" "$2" >/dev/null
		VBoxManage internalcommands sethduuid "$2" >/dev/null
	fi
}

if ((members_mode)); then
	lab_log "Storage Spaces pool, ${#members[@]} members, on $vm, work dir $out"
	for ((i = 0; i < ${#members[@]}; i++)); do
		disks+=("$out/member$i.vhd")
		member_vhd "${members[$i]}" "$out/member$i.vhd"
	done
	lab_log "restoring snapshot 'clean' of $name"
	VBoxManage snapshot "$name" restore clean >/dev/null
	# the lab VMs have 4 SATA ports (create-vm.sh); more members need more
	# (the snapshot restore at the end gives the VM its 4 back)
	if ((${#members[@]} + 1 > 4)); then
		VBoxManage storagectl "$name" --name SATA --portcount $((${#members[@]} + 1))
	fi
	for ((i = 0; i < ${#members[@]}; i++)); do
		VBoxManage storageattach "$name" --storagectl SATA --port $((i + 1)) --device 0 \
			--type hdd --medium "${disks[$i]}"
		attached=$((i + 1))
	done
else
disks=("$disk")
big=0
VHD_MAX=${WINCHECK_VHD_MAX:-$((2040 << 30))}	# another limit only in the tests
# --- a private copy as a fixed VHD -------------------------------------------
lab_log "ReFS $ver on $vm, image kind $kind, work dir $out"
case "$kind" in
vhd)
	cp --sparse=always -- "$image" "$disk"
	VBoxManage internalcommands sethduuid "$disk" >/dev/null
	;;
gptraw | partraw)
	if [[ "$kind" == partraw ]]; then
		python3 -I "$WRAPDISK" wrap "$image" "$out/disk.raw" >/dev/null
	else
		cp --sparse=always -- "$image" "$out/disk.raw"
	fi
	if ((disk4k)); then
		python3 -I "$WRAPDISK" carrier "$out/disk.raw" "$out/carrier.raw" >/dev/null
		mv -- "$out/carrier.raw" "$out/disk.raw"
	fi
	if (($(stat -c %s "$out/disk.raw") > VHD_MAX)); then
		# too large for a VHD: a flat VMDK on the raw disk itself, which
		# stays (spec 059: 5 TiB; OUT-DIR on tmpfs, f2fs stops at 3.94 TiB)
		big=1
		disk=$out/disk.vmdk
		disks=("$disk")
		python3 -I "$WRAPDISK" flat-vmdk "$out/disk.raw" "$disk" >/dev/null
	else
		# sparse: convertfromraw writes every byte, 100 GiB for the large volumes
		python3 -I "$WRAPDISK" fixed-vhd "$out/disk.raw" "$disk" >/dev/null
		VBoxManage internalcommands sethduuid "$disk" >/dev/null
		rm -f -- "$out/disk.raw"
	fi
	;;
esac

lab_log "restoring snapshot 'clean' of $name"
VBoxManage snapshot "$name" restore clean >/dev/null
VBoxManage storageattach "$name" --storagectl SATA --port 1 --device 0 \
	--type hdd --medium "$disk"
attached=1
fi # single image
VBoxManage startvm "$name" --type headless >/dev/null
vbox_wait_ready "$vm" "$READY_TIMEOUT"

vbox_guest_mkdir "$vm" "$GUEST_GEN"
vbox_guest_mkdir "$vm" "$GUEST_OUT"
vbox_guest_copyto "$vm" "$GUEST_GEN" "$GEN_DIR"/*.cs "$GEN_DIR"/*.psm1 "$GEN_DIR"/*.ps1
args=(-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$GUEST_GEN\\Test-RefsWrittenVolume.ps1"
	-OutDir "$GUEST_OUT")
if ((mount_only)); then
	args+=(-MountOnly)
fi
if ((v1x)); then
	args+=(-V1x)
fi
if ((usn)); then
	args+=(-Usn)
fi
if ((unread)); then
	args+=(-Unread)
fi
if ((again)); then
	args+=(-Again)
fi
if ((disk4k)); then
	args+=(-Disk4k)
fi
if ((members_mode)); then
	args+=(-Pool)
	[[ -z "$space_name" ]] || args+=(-SpaceName "$space_name")
fi
if [[ -n "$step" ]]; then
	vbox_guest_mkdir "$vm" "$GUEST_STEP"
	vbox_guest_copyto "$vm" "$GUEST_STEP" "$step"
	args+=(-Step "$GUEST_STEP\\$(basename -- "$step")" -OpsJson "$GUEST_OUT\\ops.json")
fi

lab_log "running the Windows check"
set +e
vbox_guest_run "$vm" "$RUN_TIMEOUT" "$GUEST_PS" "${args[@]}" 2>&1 | tr -d '\r' >"$out/guest.log"
set -e

back=(result.json manifest-ro.json manifest-rw.json manifest-after.json ops.json guest-script.log)
if ((again)); then
	back+=(manifest-again.json)
fi
if ((usn)); then
	back+=(before.usn-query.txt before.usn.csv after.usn-query.txt after.usn.csv)
fi
for f in "${back[@]}"; do
	vbox_guest_copyfrom "$vm" "$out" "$GUEST_OUT\\$f" >/dev/null 2>&1 || true
done

if ! vbox_shutdown "$vm" 300; then
	lab_log "guest shutdown hung; powering off (the script took the disk offline)"
	VBoxManage controlvm "$name" poweroff >/dev/null
	sleep 3
fi
for ((i = 1; i <= attached; i++)); do
	VBoxManage storageattach "$name" --storagectl SATA --port "$i" --device 0 --medium none
done
attached=0
for d in "${disks[@]}"; do
	VBoxManage closemedium disk "$d" >/dev/null
done

if ((members_mode)); then
	# every member back as a raw whole disk: a fixed VHD is the raw disk
	# followed by its 512-byte footer
	for ((i = 0; i < ${#members[@]}; i++)); do
		d="${disks[$i]}"
		if python3 -I "$WRAPDISK" is-vhd "$d"; then
			cp --sparse=always -- "$d" "$out/after$i.raw"
			truncate -s $(($(stat -c %s "$d") - 512)) "$out/after$i.raw"
		else
			lab_log "member $i: $d is no fixed VHD; not brought back"
		fi
		((keep)) || rm -f -- "$d"
	done
else
	whole="$disk"
	((!big)) || whole="$out/disk.raw"
	if ((disk4k)); then
		whole="$out/disk.raw"
		python3 -I "$WRAPDISK" uncarrier "$disk" "$whole" >/dev/null || true
	fi
	python3 -I "$WRAPDISK" unwrap "$whole" "$out/after.raw" >/dev/null ||
		lab_log "could not take the volume out of the disk (see above)"
	((!disk4k)) || rm -f -- "$whole"
	((keep)) || rm -f -- "$disk"
	((keep || !big)) || rm -f -- "$whole"
fi

# --- one-line summary ---------------------------------------------------------
if [[ ! -s "$out/result.json" ]]; then
	lab_log "no result.json (see $out/guest.log)"
	exit 1
fi
if ((test_build)); then
	jq "$ACCEPT_TEST_FILTER" "$out/result.json" >"$out/result.json.new" &&
		mv -- "$out/result.json.new" "$out/result.json"
fi
# complete = all stages ran; failed = stages with ok=false plus recorded errors.
jq -r --arg vm "$vm" --arg ver "$ver" --arg out "$out" \
	'(.errors | length) as $n
	| ([.stages | to_entries[] | select(.value.ok != true) | .key] | join(",")) as $bad
	| "wincheck \($vm) ReFS \($ver): complete=\(.complete) errors=\(.error_count // $n) failed_stages=[\($bad)] -> \($out)"' \
	"$out/result.json"
jq -r '[.errors[]? | "  error in \(.step): \(.message)"] | .[:20][]' "$out/result.json" >&2
if ! jq -e "$PASS_FILTER" "$out/result.json" >/dev/null; then
	lab_log "the Windows check FAILED (see result.json, $out/guest.log)"
	exit 1
fi
if ((usn)); then
	for f in before.usn.csv after.usn.csv; do
		if [[ ! -s "$out/$f" ]]; then
			lab_log "$f did not come back from the guest (see $out/guest.log)"
			exit 1
		fi
	done
fi
if ((again)) && [[ ! -s "$out/manifest-again.json" ]]; then
	lab_log "manifest-again.json did not come back from the guest (see $out/guest.log)"
	exit 1
fi
# ReFS 1.x: no newer Windows may have raised a version in it
if ((v1x)); then
	if ! python3 -I "$NATIVE1X" "$image" "$out/after.raw" >"$out/native.txt" 2>&1; then
		lab_log "the volume is no longer native ReFS $ver (see $out/native.txt)"
		head -5 "$out/native.txt" >&2
		exit 1
	fi
	cat "$out/native.txt"
fi
# --expected: Windows' own scan against the Linux side's manifest
if [[ -n "$expected" ]]; then
	scanned="$out/manifest-ro.json"
	extra=()
	if ((v1x)); then
		scanned="$out/manifest-rw.json"
		extra=("$out/expected-extra.txt")
	fi
	if ! python3 -I - "$scanned" "$expected" "${extra[@]}" >"$out/expected.txt" <<'PY'
import json, sys
def load(p):
    m = json.load(open(p, encoding="utf-8-sig"))
    if isinstance(m, dict):
        m = m.get("entries", m)
    return {e["path"]: e for e in m}
w, l = load(sys.argv[1]), load(sys.argv[2])
bad = []
for p in sorted(set(w) | set(l)):
    if p not in w or p not in l:
        bad.append("%s: only on %s" % (p, "Windows" if p in w else "Linux"))
        continue
    for k in ("type", "size", "sha256"):
        if w[p].get(k) != l[p].get(k):
            bad.append("%s: %s %r (Windows) %r (Linux)" % (p, k, w[p].get(k), l[p].get(k)))
if len(sys.argv) > 3:
    # recorded only; the last access time is Windows' to change
    keys = ("attributes_raw", "file_id", "link_count", "hardlink_group", "streams",
            "reparse_tag", "link_target")
    with open(sys.argv[3], "w") as f:
        for p in sorted(set(w) & set(l)):
            for k in keys:
                if w[p].get(k) != l[p].get(k):
                    f.write("%s: %s %r (Windows) %r (expected)\n" % (p, k, w[p].get(k), l[p].get(k)))
            for k in ("creation", "last_write", "change"):
                a, b = (e[p].get("times", {}).get(k) for e in (w, l))
                if a != b:
                    f.write("%s: %s %r (Windows) %r (expected)\n" % (p, k, a, b))
files = sum(1 for e in l.values() if e.get("type") == "file")
print("expected: %d paths, %d files, %d differences" % (len(l), files, len(bad)))
for b in bad[:50]:
    print("  " + b)
sys.exit(1 if bad else 0)
PY
	then
		lab_log "the Windows scan differs from $expected (see $out/expected.txt)"
		head -5 "$out/expected.txt" >&2
		exit 1
	fi
	cat "$out/expected.txt"
fi
exit 0
