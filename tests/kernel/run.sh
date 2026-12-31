#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# run.sh: boot a test kernel in QEMU with our static init (spec 008 T005).
# KVM through /dev/kvm, or through "sg kvm" in a session started before
# the user joined the kvm group, else TCG. The console goes to a log;
# checked for the init's end marker, oopses, KASAN/UBSAN reports and the
# KUnit totals.
#
# Usage: tests/kernel/run.sh BZIMAGE [IMAGE[::OPT...]|ZERO...]
# The images are attached read-only as /dev/vda, /dev/vdb, ... (.vhd as
# VHD, others raw); ZERO is a 64 MiB empty disk that must be refused. The
# init walks every image; listing-check.py compares each with the
# image's manifest. OPT: manifest=FILE (another manifest), refused=N
# (exactly N files refused as not supported), damaged=PATH (that file
# must fail with EIO, every other file read), extra_hashes=META (files
# the manifest lacks, named in META with their SHA-256), refs_version=V
# (the image's ReFS version, when the manifest is of another stage),
# copymain and copyview (spec 056: a damaged volume and the read-only views
# of its mirror copies, in copy order; copies_check() in the init),
# hostile (a fault-injected volume: mounted and walked, no manifest; only
# a kernel report, hang or write counts), nocsum (mounted with nocsum: with damaged=,
# that file must read, only its content differs; spec 009 FR-041),
# rw (spec 038: the image is attached writable, serial rw<N>; the init
# runs its write checks and namespace changes on it, no listing; the
# caller checks the image after the VM), rw=keep (the same, serial
# rwkeep<N>: no change made, the image must stay as it was), rw=step
# (serial rwstep<N>: the init runs REFS_STEP_DIR/rwstep<N>.ops, see
# write-step-itest.sh), rw=frz with rw=copy right after it (the freeze
# check and the disk it copies to), rw=fill (filled to ENOSPC), rw=int
# (writes into a bad integrity unit), rw=usn7 and rw=usn14 (F-USN-010 on
# a journal image of that version), rw=pend (killed with a pending
# delete, kernel-crash.sh --pending), rw=gate and rw=gatero (the gates
# must refuse read-write; gatero attached read-only), rw=gatereplay
# (serial rwgatereplay<N>: the remount to read-write refused, the
# read-write mount replays the log, walked, unmounted cleanly), rw=gatepass
# (serial rwgatepass<N>: written through the remount to read-write, then
# mounted read-write again; the caller checks the image), rw=soak (serial
# rwsoak<N>: the soak commands of REFS_SOAK_ROOT run on it, all soak disks
# at once; tests/soak/kernel-soak.sh; rw=soakwsl: serial rwsoak<N>wsl,
# mounted with -o wsl), rw=p16 (serial rwp16<N>: the 1.6
# features on a writable mount, 2.2; write-itest.sh checks the image),
# rw=case (serial rwcase<N>: names that differ only in case, the same),
# rw=small (serial rwsmall<N>: small data on a nearly full volume),
# rw=long (serial rwlong<N>: long folder names, long_checks() in the init),
# rw=v1x, rw=v1full, rw=v1err, rw=v1cut, rw=v1torn, rw=v1bad (spec 057:
# writing 1.1 and 1.2, see v1x_checks() in the init; every write to a v1err
# disk fails), rw=v1case (rw=case on one of them),
# rw=nbdspace (with nbd: a Storage Spaces space served by sspaces-export
# --read-write; the init runs the step file on its ReFS partition, serial
# rwnbdsp<N>), nbd (with rw=...: IMAGE is the
# unix socket of an NBD server, tests/crash/logdev), older (1.6, spec
# 091: mounted with checkpoint=older, compared by older-check.py with
# the tools' view of that checkpoint, no manifest), replay (spec 041
# T027: mounted with replay,unverified=replay, R1; compared with
# manifest=FILE, or with oracle=IMAGE: the tools' view of that image,
# Windows' replayed volume, by older-check.py --plain), replay=ref (the
# R1 mount must be refused; the caller checks the reason), rw=replay
# (serial rwreplay<N>: the read-write mount replays the log, walked,
# unmounted cleanly; the caller checks the image), rw=replayref (that
# mount must be refused), bench=refs or
# bench=ntfs3 (spec 012 T003: timed by the init with that
# file system, no manifest; the records are in the listing,
# LOGDIR/vm-<kernel>.log.listing, as {"bench":...} lines).
# REFS_NO_KUNIT=1: no KUnit results expected (campaign boots, spec 010).
# REFS_SPACES=FILE (spec 020): Storage Spaces, one per line
# "NAME MANIFEST MEMBER-IMAGE...": the members attached read-only (serials
# member<N>), the init loads the kernel build's sspaces/dm-sspaces.ko (see
# build-kernel.sh, SSPACES_DIR), sets each space up with sspaces-setup
# (built static from SSPACES_DIR) and walks its ReFS volume; the listing
# named NAME is compared with MANIFEST.
# REFS_SOAK_ROOT=DIR: a folder copied into the initramfs as it is (the
# soak programs, their libraries and /soak/cmds). REFS_VM_MEM: the guest's
# memory in MiB (default 2048).
# REFS_MODULE=FILE: the driver as a module (the module variant), loaded
# and unloaded by the init; REFS_APPEND: more kernel arguments (the KASAN
# variant: panic_on_warn=1).
# (LOGDIR from REFS_LOG_DIR, default /mnt/vm/linux-refs-logs; the initramfs
# and the output disk in a temporary folder under /mnt/vm/linux-refs-work)
# Exit status: 0 the VM ran and everything passed, 1 not.
set -uo pipefail
bz=${1:?usage: run.sh BZIMAGE [IMAGE...]}
shift
repo=$(cd "$(dirname "$0")/../.." && pwd)
logdir=${REFS_LOG_DIR:-/mnt/vm/linux-refs-logs}
# shellcheck source=tests/kernel/workvol.sh
. "$repo/tests/kernel/workvol.sh"
refs_workvol_check run /mnt/vm/linux-refs-work "$logdir"
mkdir -p /mnt/vm/linux-refs-work
work=$(mktemp -d -p /mnt/vm/linux-refs-work run.XXXXXX)
trap 'rm -rf "$work"' EXIT
disks=()
serials=()
# the init sees vda to vdz, one of them the output disk
(($# <= 25)) || { echo "run: $# images, at most 25 per VM"; exit 1; }
i=0
for arg in "$@"; do
	img=${arg%%::*}
	# every disk gets a serial (img<N>, or zero): the guest names its
	# listing by it, so the device order does not matter
	serial=img$i
	[[ $arg == *::hostile* ]] && serial=hostile$i
	[[ $arg == *::nocsum* ]] && serial=img${i}nocsum
	[[ $arg == *::wsl* ]] && serial=img${i}wsl
	[[ $arg == *::older* ]] && serial=img${i}older
	[[ $arg == *::replay* ]] && serial=img${i}replay
	[[ $arg == *::replay=ref* ]] && serial=img${i}replayref
	[[ $arg == *::bench=refs* ]] && serial=bench-refs$i
	[[ $arg == *::bench=ntfs3* ]] && serial=bench-ntfs3$i
	# spec 056 T079: a volume and the views of its mirror copies, in order
	[[ $arg == *::copymain* ]] && serial=copymain$i
	[[ $arg == *::copyview* ]] && serial=copyview$i
	ro=on
	if [[ $arg == *::rw* ]]; then
		serial=rw$i
		[[ $arg == *::rw=keep* ]] && serial=rwkeep$i
		[[ $arg == *::rw=step* ]] && serial=rwstep$i
		[[ $arg == *::rw=frz* ]] && serial=rwfrz$i
		[[ $arg == *::rw=copy* ]] && serial=rwcopy$i
		[[ $arg == *::rw=fill* ]] && serial=rwfill$i
		[[ $arg == *::rw=int* ]] && serial=rwint$i
		[[ $arg == *::rw=pend* ]] && serial=rwpend$i
		[[ $arg == *::rw=usn7* ]] && serial=rwusn7x$i
		[[ $arg == *::rw=usn14* ]] && serial=rwusn14x$i
		[[ $arg == *::rw=soak* ]] && serial=rwsoak$i
		[[ $arg == *::rw=soakwsl* ]] && serial=rwsoak${i}wsl
		[[ $arg == *::rw=p16* ]] && serial=rwp16$i
		[[ $arg == *::rw=case* ]] && serial=rwcase$i
		[[ $arg == *::rw=small* ]] && serial=rwsmall$i
		[[ $arg == *::rw=long* ]] && serial=rwlong$i
		[[ $arg =~ ::rw=v1(x|full|err|case|cut|torn|bad) ]] && serial=rwv1${BASH_REMATCH[1]}$i
		[[ $arg =~ ::rw=wsl([0-9]+) ]] && serial=rwwsl${BASH_REMATCH[1]}x$i
		[[ $arg == *::rw=replay* ]] && serial=rwreplay$i
		[[ $arg == *::rw=replayref* ]] && serial=rwreplayref$i
		ro=off
		[[ $arg == *::rw=gate* ]] && serial=rwgate$i
		[[ $arg == *::rw=gatero* ]] && { serial=rwgatero$i; ro=on; }
		[[ $arg == *::rw=gatereplay* ]] && serial=rwgatereplay$i
		[[ $arg == *::rw=gatepass* ]] && serial=rwgatepass$i
		# spec 056 T037 (linux-storage-spaces): a whole Storage Spaces
		# space through sspaces-export --read-write (IMAGE::nbd, the
		# export's socket); the init maps its ReFS partition and runs
		# REFS_STEP_DIR/rwnbdsp<N>.ops on it
		[[ $arg == *::rw=nbdspace* ]] && serial=rwnbdsp$i
		# spec 056 T041: a space's members back to back under
		# dm-log-writes, and its log disk (REFS_STEP_DIR/rwlwall<N>.ops
		# names the member count and size)
		[[ $arg == *::rw=lwall* ]] && serial=rwlwall$i
		[[ $arg == *::rw=lwlog* ]] && serial=rwlwlog$i
	fi
	serials[i]=$serial
	if [[ $img == ZERO ]]; then
		img=$work/zero.img
		truncate -s 64M "$img"
		serial=zero
	fi
	fmt=raw
	[[ $img == *.vhd ]] && fmt=vpc
	dev="virtio-blk-pci,drive=d$i,serial=$serial"
	# 4096-byte logical sectors (F-VBR-008)
	[[ $img == */4kn/* ]] && dev+=",logical_block_size=4096,physical_block_size=4096"
	if [[ $arg == *::nbd* ]]; then
		# IMAGE is the unix socket of an NBD server (tests/crash/logdev)
		disks+=(-drive "driver=nbd,server.type=unix,server.path=$img,if=none,id=d$i,cache=none"
			-device "$dev")
	elif [[ $arg == *::rw=v1err* ]]; then
		# every write of the guest fails (EIO), reads go on
		disks+=(-drive "driver=raw,file.driver=blkdebug,file.image.driver=file,file.image.filename=$img,file.inject-error.0.event=none,file.inject-error.0.iotype=write,file.inject-error.0.errno=5,if=none,id=d$i"
			-device "$dev")
	else
		disks+=(-drive "file=$img,format=$fmt,if=none,id=d$i,readonly=$ro" -device "$dev")
	fi
	i=$((i + 1))
done
# Storage Spaces: their members, after the images
spaces=()
if [[ -n ${REFS_SPACES:-} ]]; then
	m=0
	: >"$work/spaces.txt"
	while read -r sname sman smembers; do
		[[ -z $sname || $sname == \#* ]] && continue
		line=$sname
		for simg in $smembers; do
			disks+=(-drive "file=$simg,format=raw,if=none,id=m$m,readonly=on"
				-device "virtio-blk-pci,drive=m$m,serial=member$m")
			line+=" member$m"
			m=$((m + 1))
		done
		echo "$line" >>"$work/spaces.txt"
		spaces+=("$sname $sman")
	done <"$REFS_SPACES"
	(($# + m <= 25)) || { echo "run: $(($# + m)) disks, at most 25 per VM"; exit 1; }
fi
# Storage Spaces written (spec 056 T013): REFS_SPACES_RW=FILE, lines
# "NAME STEP MEMBER-IMAGE...": the members attached WRITABLE (serials
# member<N>, after those of REFS_SPACES), the step file STEP.ops from
# REFS_STEP_DIR; the init sets each space up with sspaces-setup
# --read-write and runs the step on its ReFS partition. The members must
# be scratch copies: a path inside a cache folder is refused.
if [[ -n ${REFS_SPACES_RW:-} ]]; then
	m=${m:-0}
	[[ -n ${REFS_STEP_DIR:-} ]] ||
		{ echo "run: REFS_SPACES_RW needs REFS_STEP_DIR"; exit 1; }
	: >"$work/spaces-rw.txt"
	while read -r sname sstep smembers; do
		[[ -z $sname || $sname == \#* ]] && continue
		[[ -n $sstep && -n $smembers ]] ||
			{ echo "run: REFS_SPACES_RW line without step or members: $sname"; exit 1; }
		line="$sname $sstep"
		for simg in $smembers; do
			case $(realpath -m "$simg") in
			*/cache/*) echo "run: $simg: a cache image is never written; use a copy"
				exit 1 ;;
			esac
			disks+=(-drive "file=$simg,format=raw,if=none,id=m$m,readonly=off"
				-device "virtio-blk-pci,drive=m$m,serial=member$m")
			line+=" member$m"
			m=$((m + 1))
		done
		echo "$line" >>"$work/spaces-rw.txt"
	done <"$REFS_SPACES_RW"
	(($# + m <= 25)) || { echo "run: $(($# + m)) disks, at most 25 per VM"; exit 1; }
fi
# the output disk (serial out): the init's listing, NUL-padded
truncate -s 1G "$work/out.img"
disks+=(-drive "file=$work/out.img,format=raw,if=none,id=dout"
	-device "virtio-blk-pci,drive=dout,serial=out")
mkdir -p "$logdir" "$work/root"
log=$logdir/vm-$(basename "$(dirname "$(dirname "$(dirname "$(dirname "$bz")")")")").log

gcc -static -O2 -I"$repo/fs/refs" -I"$repo/userspace" -o "$work/root/init" \
	"$repo/tests/kernel/init.c" "$repo/userspace/refs_sha256.c" ||
	{ echo "run: cannot build init"; exit 1; }
# step files for ::rw=step disks (spec 038, write-step-itest.sh)
if [[ -n ${REFS_STEP_DIR:-} ]]; then
	mkdir -p "$work/root/steps"
	cp "$REFS_STEP_DIR"/*.ops "$work/root/steps/" ||
		{ echo "run: no step files in $REFS_STEP_DIR"; exit 1; }
fi
# the soak programs (tests/soak/kernel-soak.sh)
if [[ -n ${REFS_SOAK_ROOT:-} ]]; then
	cp -a "$REFS_SOAK_ROOT"/. "$work/root/" ||
		{ echo "run: cannot copy $REFS_SOAK_ROOT"; exit 1; }
fi
if [[ -n ${REFS_MODULE:-} ]]; then
	cp "$REFS_MODULE" "$work/root/refs.ko" ||
		{ echo "run: no module $REFS_MODULE"; exit 1; }
	# the other modules of that build (the CRC library Kconfig selects)
	mkdir -p "$work/root/deps"
	# (not dm-sspaces.ko of a device-mapper build: the init loads it)
	find "${REFS_MODULE%/fs/refs/refs.ko}" -name '*.ko' ! -name refs.ko \
		! -path '*/sspaces/*' -exec cp {} "$work/root/deps/" \;
fi
lwspace=0
for arg in "$@"; do [[ $arg == *::rw=lwall* ]] && lwspace=1; done
if ((${#spaces[@]})) || [[ -s $work/spaces-rw.txt ]] || ((lwspace)); then
	ss=${SSPACES_DIR:?run: REFS_SPACES and REFS_SPACES_RW need SSPACES_DIR}
	kmod=$(dirname "$(dirname "$(dirname "$(dirname "$bz")")")")/sspaces/dm-sspaces.ko
	cp "$kmod" "$work/root/dm-sspaces.ko" ||
		{ echo "run: no $kmod (build-kernel.sh with SSPACES_DIR)"; exit 1; }
	[[ -s $work/spaces.txt ]] && cp "$work/spaces.txt" "$work/root/spaces.txt"
	[[ -s $work/spaces-rw.txt ]] &&
		cp "$work/spaces-rw.txt" "$work/root/spaces-rw.txt"
	gcc -static -O2 -std=gnu11 -D_GNU_SOURCE -I"$ss/include" -I"$ss/lib" \
		-I"$ss/dm" -o "$work/root/sspaces-setup" \
		"$ss/tools/sspaces-setup.c" "$ss"/lib/*.c "$ss/dm/sspaces_core.c" ||
		{ echo "run: cannot build sspaces-setup"; exit 1; }
fi
(cd "$work/root" && find . | cpio -o -H newc --quiet) >"$work/initramfs.cpio"

# VirtualBox (the lab VMs) and KVM corrupt each other's VMX state when
# both run (host "kvm_intel: vmread failed", the guest loses interrupts
# and hangs): one exclusive lock for both, held for each VM's lifetime
# A second lock, held while waiting, makes the waiting take turns: the
# RE session takes it briefly before each run (flock QUEUE true && flock
# LOCK command), so its next run cannot jump ahead of a waiting batch
# QEMU VMs only clash with VirtualBox, not with each other: run.sh takes
# the lock shared (several test VMs side by side, spec 010 clarification
# 5), the RE session exclusive
vmlock=${REFS_VM_LOCK:-/run/user/$(id -u)/linux-refs-vm.lock}
exec 8>>"${vmlock%.lock}.queue" 9>>"$vmlock"
flock 8
if ! flock -s -n 9; then
	echo "run: waiting for $vmlock (a lab VM is running)"
	flock -s 9
fi
flock -u 8
# a lab VM that was just shut down: its process ends a little later
for ((i = 0; i < 30; i++)); do
	ps -C VBoxHeadless >/dev/null || break
	sleep 1
done
ps -C VBoxHeadless >/dev/null &&
	{ echo "run: a VirtualBox VM runs without holding $vmlock"; exit 1; }
accel=(-accel tcg)
# 4 vCPUs on the performance cores (default CPUs 0 to 7: four P-cores
# with their siblings; REFS_VM_CPUS for another list, for example
# 0,2,4,6,8,10: every P-core without its hyperthread sibling); the init
# walks up to four disks at once; 2 GiB for four walkers
qemu=(taskset -c "${REFS_VM_CPUS:-0-7}" qemu-system-x86_64 -m "${REFS_VM_MEM:-2048}" -smp 4 -nographic -no-reboot
	-kernel "$bz" -initrd "$work/initramfs.cpio"
	-append "console=ttyS0 panic=-1 oops=panic refs.test_any_container_size=1 ${REFS_APPEND:-}"
	-serial "file:$log" -monitor none "${disks[@]}")
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
	timeout "${VM_TIMEOUT:-300}" "${qemu[@]}" -accel kvm -cpu host >"$log.qemu" 2>&1
elif sg kvm -c 'test -w /dev/kvm' 2>/dev/null; then
	printf -v cmd '%q ' "${qemu[@]}" -accel kvm -cpu host
	timeout "${VM_TIMEOUT:-300}" sg kvm -c "$cmd" >"$log.qemu" 2>&1
else
	timeout 900 "${qemu[@]}" "${accel[@]}" >/dev/null 2>&1
fi

tr -d '\000' <"$work/out.img" >"$log.listing"
fail=0
grep -q 'REFS-INIT: done' "$log" || { echo "run: the init did not finish"; fail=1; }
# the walkers must run in parallel: a guest on one CPU never tests the
# driver under SMP (the lab passes up to spec 010 T011 did, see
# tests/kernel/config/base.config)
grep -q 'smp: Brought up 1 node, 4 CPUs' "$log" ||
	{ echo "run: the guest did not bring up 4 CPUs"; fail=1; }
tests=$(grep -ac 'REFS-TEST: ok' "$log")
# anywhere in a line: a kernel line may be printed right before it
if grep -aq 'REFS-TEST: FAIL' "$log"; then
	grep -a 'REFS-TEST: FAIL' "$log"
	fail=1
fi
((tests)) && echo "run: $tests init checks passed"
# the init's own count: kernel lines on the same console can split a
# check's line in the middle of "FAIL" itself (the counts above vary for
# the same reason)
nfail=$(sed -n 's/^.*REFS-INIT: done, \([0-9]*\) failed.*$/\1/p' "$log" | tail -1)
if [[ -n $nfail && $nfail != 0 ]]; then
	echo "run: the init counted $nfail failed checks"
	fail=1
fi
if grep -qE 'Kernel panic|Oops|BUG:|KASAN|UBSAN|WARNING: CPU|blocked for more than|write to read-only|possible (circular|recursive) locking|inconsistent lock state|sleeping function called' "$log"; then
	echo "run: kernel report:"
	grep -E -m5 'Kernel panic|Oops|BUG:|KASAN|UBSAN|WARNING: CPU|blocked for more than|write to read-only|possible (circular|recursive) locking|inconsistent lock state|sleeping function called' "$log"
	fail=1
fi
read -r suites bad results announced \
	< <("$repo/tests/kernel/kunit-count.sh" "$log")
echo "run: KUnit: $suites suites passed, $bad failed (console: $log)"
((bad)) && fail=1
# dm-sspaces runs its own KUnit suite when it loads
if ((${#spaces[@]})) && grep -q '^CONFIG_KUNIT=y' \
	"$(dirname "$(dirname "$(dirname "$(dirname "$bz")")")")/.config"; then
	grep -qE 'dm-sspaces-core: pass:[1-9][0-9]* fail:0 ' "$log" ||
		{ echo "run: the dm-sspaces KUnit suite did not pass"; fail=1; }
fi
# REFS_NO_KUNIT=1: campaign boots run with kunit.enable=0
if [[ -z ${REFS_NO_KUNIT:-} ]]; then
	((suites)) || { echo "run: no KUnit results"; fail=1; }
	# a suite whose result is not in the log did not pass (with
	# kunit.enable=0 the kernel announces its suites and runs none)
	if [[ $announced != - && $announced != "$results" ]]; then
		echo "run: KUnit: $results results, the kernel announced $announced suites"
		fail=1
	fi
fi
# every image's tree against its manifest
i=0
for arg in "$@"; do
	d=${serials[i]}
	i=$((i + 1))
	img=${arg%%::*}
	[[ $img == ZERO || $arg == *::hostile* || $arg == *::bench=* ||
		$arg == *::rw* || $arg == *::copy* ]] &&
		continue
	if [[ $arg == *::replay* ]]; then
		[[ $arg == *::replay=ref* ]] && continue
		oracle=$(sed -n 's/.*::oracle=\([^:]*\).*/\1/p' <<<"$arg")
		if [[ -n $oracle ]]; then
			if ! python3 -I "$repo/tests/kernel/older-check.py" --plain \
				--disk "$d" "$repo/userspace/build" "$oracle" \
				"$log.listing" >"$work/lc" 2>&1; then
				echo "run: FAIL $d ($(basename "$img"), replay):"
				sed 's/^/    /' "$work/lc" | head -10
				fail=1
			else
				echo "run: $d ($(basename "$img"), replay): $(cat "$work/lc")"
			fi
			continue
		fi
	fi
	if [[ $arg == *::older* ]]; then
		if ! python3 -I "$repo/tests/kernel/older-check.py" --disk "$d" \
			"$repo/userspace/build" "$img" "$log.listing" >"$work/lc" 2>&1; then
			echo "run: FAIL $d ($(basename "$img"), older):"
			sed 's/^/    /' "$work/lc" | head -10
			fail=1
		else
			echo "run: $d ($(basename "$img"), older): $(cat "$work/lc")"
		fi
		continue
	fi
	man=${img%.*}.manifest.json
	extra=()
	rest=${arg#"$img"}
	while [[ $rest == ::* ]]; do
		rest=${rest#::}
		opt=${rest%%::*}
		rest=${rest#"$opt"}
		case $opt in
		manifest=*) man=${opt#manifest=} ;;
		refused=* | damaged=*) extra+=("--${opt%%=*}" "${opt#*=}") ;;
		extra_hashes=*) extra+=(--extra-hashes "${opt#*=}") ;;
		refs_version=*) extra+=(--refs-version "${opt#*=}") ;;
		nocsum) extra+=(--nocsum) ;;
		wsl) extra+=(--wsl) ;;
		replay) ;;
		*) echo "run: unknown option $opt"; exit 1 ;;
		esac
	done
	[[ -f $man ]] || { echo "run: $d: no manifest for $img"; fail=1; continue; }
	if ! python3 -I "$repo/tests/kernel/listing-check.py" --disk "$d" \
		"${extra[@]}" "$man" "$log.listing" >"$work/lc" 2>&1; then
		echo "run: FAIL $d ($(basename "$img")):"
		sed 's/^/    /' "$work/lc" | head -10
		fail=1
	else
		echo "run: $d ($(basename "$img")): $(cat "$work/lc")"
	fi
done
# every space's tree against its pool's manifest
for sp in "${spaces[@]}"; do
	read -r sname sman <<<"$sp"
	if ! python3 -I "$repo/tests/kernel/listing-check.py" --disk "$sname" \
		"$sman" "$log.listing" >"$work/lc" 2>&1; then
		echo "run: FAIL $sname:"
		sed 's/^/    /' "$work/lc" | head -10
		fail=1
	else
		echo "run: $sname: $(cat "$work/lc")"
	fi
done
exit $fail
