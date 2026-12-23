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
members_mode=0
test_build=0	# set for single images below; read after the run in both modes
pool_version=""
space_name=""
expected=""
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
	total=$(stat -c %s "$image")
fi
[[ -n "$out" ]] || out="$RUN_ROOT/$stamp-${base%.*}"
mkdir -p -- "$out"
need=$((total * 2 + 1073741824))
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

for f in result.json manifest-ro.json manifest-after.json ops.json guest-script.log; do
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
	python3 -I "$WRAPDISK" unwrap "$disk" "$out/after.raw" >/dev/null ||
		lab_log "could not take the volume out of the disk (see above)"
	((keep)) || rm -f -- "$disk"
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
# --expected: Windows' own scan against the Linux side's manifest
if [[ -n "$expected" ]]; then
	if ! python3 -I - "$out/manifest-ro.json" "$expected" >"$out/expected.txt" <<'PY'
import json, sys
def load(p):
    m = json.load(open(p))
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
