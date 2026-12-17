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
#                    [--accept-test]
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
#
# Version to VM (F-WR-001): 3.4 srv2019, 3.7 srv2022, 3.14 srv2025; the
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
RUN_TIMEOUT=3600

usage() {
	cat >&2 <<'USAGE'
usage: wincheck.sh IMAGE [--step FILE | --mount-only] [--vm NAME] [--out DIR] [--keep] [--accept-test]
  IMAGE: raw partition image, raw GPT disk or fixed VHD (never attached itself)
  --step FILE  step file (format v1) executed in the guest
  --mount-only online read-write, idle 60 s, offline, capture; no scan, no step
  --vm NAME    use this lab VM (a key of lab.conf LAB_VMS) instead of the version's
  --out DIR    work/result directory (default /mnt/vm/linux-refs/w20run/<UTC>-<name>)
  --keep       keep the attached VHD copy
  --accept-test  let a test-build mkfs volume (marker MKFSTEST) through; result.json
               records test_build=true (evidence for a gap, no release gate result)
Version to VM: 3.1 srv2016, 3.2 w1703, 3.3 w1709, 3.4 srv2019, 3.7 srv2022,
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
	-*)
		usage
		lab_die "unknown option $1"
		;;
	*)
		[[ -z "$image" ]] || { usage; lab_die "one image only"; }
		image="$1"
		shift
		;;
	esac
done
[[ -n "$image" ]] || { usage; exit 2; }
if ((mount_only)) && [[ -n "$step" ]]; then
	usage
	echo "wincheck.sh: --mount-only cannot be combined with --step (it runs no scan and no step)" >&2
	exit 2
fi
if [[ -n "$vm_override" ]] && [[ -z "${LAB_VM_NAME[$vm_override]:-}" ]]; then
	echo "wincheck.sh: unknown VM '$vm_override' (known: ${!LAB_VM_NAME[*]})" >&2
	exit 2
fi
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
[[ -x "$REFS_INFO" ]] || lab_die "refs-info not built: $REFS_INFO"
command -v jq >/dev/null || lab_die "jq is needed"
command -v VBoxManage >/dev/null || lab_die "VBoxManage is needed"

# --- the volume version picks the VM (F-WR-001) ---------------------------
ver=$("$REFS_INFO" --json "$image" 2>/dev/null | jq -r '.version // empty') || ver=""
case "$ver" in
3.1) vm=srv2016 ;;
3.2) vm=w1703 ;;
3.3) vm=w1709 ;;
3.4) vm=srv2019 ;;
3.7) vm=srv2022 ;;
3.14) vm=srv2025 ;;
"") lab_die "cannot read the ReFS version of $image (refs-info failed)" ;;
*) lab_die "ReFS version $ver has no Windows oracle (only 3.1 to 3.4, 3.7, 3.14; F-WR-001)" ;;
esac
# a version's VM missing from the lab config: name the VM to add
[[ -n "${LAB_VM_NAME[$vm]:-}" ]] ||
	lab_die "ReFS $ver needs the lab VM $vm: add it to LAB_VM_NAME in lab.conf (or lab.conf.local)"

if [[ -n "$vm_override" ]]; then
	vm="$vm_override"
fi

# --- image kind ------------------------------------------------------------
if python3 -I "$WRAPDISK" is-vhd "$image"; then
	kind=vhd
elif [[ "$(dd if="$image" bs=1 skip=512 count=8 2>/dev/null | tr -d '\0')" == "EFI PART" ]]; then
	kind=gptraw
elif [[ "$(tail -c 512 "$image" | head -c 8 | tr -d '\0')" == "conectix" ]]; then
	lab_die "only fixed VHDs are accepted (convert $image to a fixed VHD or raw first)"
else
	kind=partraw
fi

# --- work place ------------------------------------------------------------
[[ "$(findmnt -n -o FSTYPE /mnt/vm 2>/dev/null)" == "f2fs" ]] ||
	lab_die "/mnt/vm is not mounted as the f2fs lab disk (mount it first)"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
base=$(basename -- "$image")
[[ -n "$out" ]] || out="$RUN_ROOT/$stamp-${base%.*}"
mkdir -p -- "$out"
need=$(($(stat -c %s "$image") * 2 + 1073741824))
avail=$(df -B1 --output=avail "$out" | tail -1 | tr -d ' ')
((avail >= need)) || lab_die "not enough room in $out (need $need bytes, have $avail)"

vbox_exists "$vm" || lab_die "VM $vm does not exist (vm/create-vm.sh $vm)"
name=$(vbox_name "$vm")

# --- the VM lock -------------------------------------------------------------
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
	lab_log "waiting for the VM lock ($LOCK_FILE)"
	flock 9
fi
[[ "$(vbox_state "$vm")" == "poweroff" ]] || lab_die "VM $name must be powered off"

disk="$out/disk.vhd"
attached=0
# shellcheck disable=SC2329 # called through the EXIT trap
cleanup() {
	local rc=$?
	if [[ "$(vbox_state "$vm")" != "poweroff" ]]; then
		VBoxManage controlvm "$name" poweroff >/dev/null 2>&1 || true
		sleep 3
	fi
	if ((attached)); then
		VBoxManage storageattach "$name" --storagectl SATA --port 1 --device 0 \
			--medium none >/dev/null 2>&1 || true
	fi
	VBoxManage closemedium disk "$disk" >/dev/null 2>&1 || true
	VBoxManage snapshot "$name" restore clean >/dev/null 2>&1 || true
	((rc == 0)) || lab_log "failed (exit $rc); work dir kept: $out"
}
trap cleanup EXIT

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
	VBoxManage convertfromraw "$out/disk.raw" "$disk" --format VHD --variant Fixed >/dev/null
	rm -f -- "$out/disk.raw"
	;;
esac

lab_log "restoring snapshot 'clean' of $name"
VBoxManage snapshot "$name" restore clean >/dev/null
VBoxManage storageattach "$name" --storagectl SATA --port 1 --device 0 \
	--type hdd --medium "$disk"
attached=1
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
if [[ -n "$step" ]]; then
	vbox_guest_mkdir "$vm" "$GUEST_STEP"
	vbox_guest_copyto "$vm" "$GUEST_STEP" "$step"
	args+=(-Step "$GUEST_STEP\\$(basename -- "$step")" -OpsJson "$GUEST_OUT\\ops.json")
fi

lab_log "running the Windows check"
set +e
vbox_guest_run "$vm" "$RUN_TIMEOUT" "$GUEST_PS" "${args[@]}" 2>&1 | tr -d '\r' >"$out/guest.log"
set -e

for f in result.json manifest-ro.json manifest-after.json ops.json guest-script.log; do
	vbox_guest_copyfrom "$vm" "$out" "$GUEST_OUT\\$f" >/dev/null 2>&1 || true
done

if ! vbox_shutdown "$vm" 300; then
	lab_log "guest shutdown hung; powering off (the script took the disk offline)"
	VBoxManage controlvm "$name" poweroff >/dev/null
	sleep 3
fi
VBoxManage storageattach "$name" --storagectl SATA --port 1 --device 0 --medium none
attached=0
VBoxManage closemedium disk "$disk" >/dev/null

python3 -I "$WRAPDISK" unwrap "$disk" "$out/after.raw" >/dev/null ||
	lab_log "could not take the volume out of the disk (see above)"
((keep)) || rm -f -- "$disk"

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
exit 0
