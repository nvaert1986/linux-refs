#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# states.sh: the intermediate states of FR-022 mounted by the Windows of the
# target and of the source version (spec 043 T047, SC-004, plan block I.6, gate
# part upg-states). Needs the lab VMs; the owner runs it. Never touches an
# original image: every state is a copy and wincheck.sh attaches another copy.
#
# For every step (U1 3.4 to 3.7, U2 3.4 to 3.14, U3 3.7 to 3.14) of the given
# sources, the images of FR-022 lines 1, 3 and 4 (and 5 with --with-line-5)
# are made with the SHIPPED refs-upgrade's hidden
# --stop-after, so they carry no MKFSTEST. Then each state is mounted with
#     wincheck.sh STATE --mount-only --vm <target VM>
#     wincheck.sh STATE --mount-only --vm <source VM>
# (online read-write, idle 60 s, offline; no scan, no record converted) and the
# result goes into REPORT (tab separated) with the expectation of FR-022:
#
#   state   target Windows   source Windows
#   1       must accept      must accept     (the volume is still the source)
#   3       must accept      recorded        (VBR target, checkpoints source;
#                                             U2, U3: the new log written)
#   4       must accept      recorded        (newest checkpoint target)
#   5       must accept      recorded        (the result: line 5 is the last)
#
# "recorded" means FR-022 does not say that the source's Windows may meet the
# state; the result is kept for the gate report (G-6). The exit status is
# non-zero when a Windows refuses a state it must accept. Edit EXPECT below if
# FR-022's table changes (the order is changed before release when a Windows
# refuses state 3 or 4).
#
# When a step has an open format gap (none since F-WR-126) the shipped
# refs-upgrade refuses it; the script then prints "blocked on G-n: the shipped
# refs-upgrade refuses the step" and exits 77 without starting anything.
#
# Usage: states.sh [--build DIR] [--tool PATH] [--out DIR] [--steps U1,U2,U3]
#                  [--with-line-5] [--dry-run] --source IMAGE...
#
#   --source IMAGE  a lab source (3.4: U1 and U2; 3.7: U3); repeatable; never written
#   --tool PATH     refs-upgrade to use (default: the shipped build)
#   --out DIR       work and report directory (default /mnt/vm/linux-refs/w20run/upg-states-<UTC>)
#   --dry-run       make the state images and print the wincheck commands; starts no VM
#                   (with a test-build --tool and mkfs images this tests the script itself)
#
# Exit status: 0 every state accepted as expected, 1 a refusal of a state that
# must be accepted or an infrastructure error, 2 usage, 77 blocked on the gaps
# or a needed binary is missing.

set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

B="$UPG_REPO/userspace/build"
TOOL=""
OUT=""
STEPS="U1,U2,U3"
LINE5=0
DRY=0
declare -a SOURCES=()
while (($#)); do
	case "$1" in
	--build) B="${2:?--build needs a directory}"; shift 2 ;;
	--tool) TOOL="${2:?--tool needs a path}"; shift 2 ;;
	--out) OUT="${2:?--out needs a directory}"; shift 2 ;;
	--steps) STEPS="${2:?--steps needs U1,U2,U3}"; shift 2 ;;
	--with-line-5) LINE5=1; shift ;;
	--dry-run) DRY=1; shift ;;
	--source) SOURCES+=("${2:?--source needs an image}"); shift 2 ;;
	-h | --help) sed -n '3,45p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "states: unknown argument $1" >&2; exit 2 ;;
	esac
done
[[ -n "$TOOL" ]] || TOOL="$B/refs-upgrade"
WINCHECK="$UPG_REPO/tests/lab/w20/wincheck.sh"
upg_need_bins "$TOOL" "$B/refs-info" "$WINCHECK"
((${#SOURCES[@]})) || { echo "states: no --source (see --help)" >&2; exit 2; }
command -v jq >/dev/null || upg_skip "jq is missing"
upg_tmpdir

# the expectation of FR-022 per state and role (must | recorded)
declare -A EXPECT=(
	["1,target"]=must ["1,source"]=must
	["3,target"]=must ["3,source"]=recorded
	["4,target"]=must ["4,source"]=recorded
	["5,target"]=must ["5,source"]=recorded
)

if ((!DRY)); then
	[[ -n "$OUT" ]] || OUT="/mnt/vm/linux-refs/w20run/upg-states-$(date -u +%Y%m%dT%H%M%SZ)"
else
	[[ -n "$OUT" ]] || OUT="$TMP/out"
fi
REPORT="$OUT/report.tsv"
out_ready=0
# ensure_out: called before the first image is made, so a blocked run touches nothing
ensure_out() {
	((out_ready)) && return 0
	if ((!DRY)); then
		findmnt /mnt/vm >/dev/null 2>&1 || { echo "states: /mnt/vm is not mounted; mount it first (nothing was started)" >&2; exit 77; }
	fi
	mkdir -p -- "$OUT"
	printf 'step\tstate\twindows\tvm\texpectation\tresult\tdetail\n' >"$REPORT"
	out_ready=1
}

declare -A SRC_VM=([U1]=srv2019 [U2]=srv2019 [U3]=srv2022)
declare -A TGT_VM=([U1]=srv2022 [U2]=srv2025 [U3]=srv2025)
declare -A TO=([U1]=3.7 [U2]=3.14 [U3]=3.14)
declare -A FROM=([U1]=3.4 [U2]=3.4 [U3]=3.7)

ran=0 blocked=0 failed=0 refused_must=0
for src in "${SOURCES[@]}"; do
	[[ -f "$src" ]] || { echo "states: no such source $src" >&2; exit 2; }
	if ((!DRY)) && upg_has_marker "$src"; then
		echo "states: $src carries MKFSTEST; Windows never gets such an image" >&2
		exit 2
	fi
	have=$(upg_version "$src" "$B")
	for step in U1 U2 U3; do
		[[ ",$STEPS," == *",$step,"* && "${FROM[$step]}" == "$have" ]] || continue
		to=${TO[$step]}
		# is the step available? (the shipped tool refuses on the format gaps)
		w="$TMP/$step.src.img"
		upg_copy "$src" "$w"
		rc=0
		"$TOOL" --check --to "$to" "$w" >"$TMP/check.out" 2>"$TMP/check.err" </dev/null || rc=$?
		if ((rc == 1)) && grep -q "not supported yet: the step" "$TMP/check.err"; then
			gaps=$(grep -o 'G-[0-9]*' "$TMP/check.err" | sort -u | tr '\n' ' ')
			echo "blocked on ${gaps}: the shipped refs-upgrade refuses the step $step ($(basename -- "$src"))"
			blocked=$((blocked + 1))
			continue
		fi
		if ((rc != 0)); then
			echo "FAIL: $step $(basename -- "$src"): refs-upgrade --check exits $rc: $(head -c 300 "$TMP/check.err" | tr '\n' ' ')"
			failed=$((failed + 1))
			continue
		fi
		ensure_out
		lines=(1 3 4)
		((LINE5)) && lines+=(5)
		for line in "${lines[@]}"; do
			st="$OUT/$step-$(basename -- "${src%.*}")-state$line.img"
			upg_copy "$src" "$st"
			if ! "$TOOL" -y -q --stop-after "$line" --to "$to" "$st" </dev/null; then
				echo "FAIL: $step state $line: --stop-after $line failed"
				failed=$((failed + 1))
				continue
			fi
			for role in target source; do
				if [[ $role == target ]]; then vm=${TGT_VM[$step]}; else vm=${SRC_VM[$step]}; fi
				exp=${EXPECT["$line,$role"]}
				cmd=("$WINCHECK" "$st" --mount-only --vm "$vm" --out "$OUT/win-$step-state$line-$role")
				if ((DRY)); then
					echo "would run: ${cmd[*]}   (expectation: $role Windows $exp accept)"
					continue
				fi
				ran=$((ran + 1))
				rc=0
				"${cmd[@]}" >"$OUT/win-$step-state$line-$role.log" 2>&1 || rc=$?
				res="$OUT/win-$step-state$line-$role/result.json"
				if [[ ! -s "$res" ]]; then
					result=error
					detail="no result.json (infrastructure; see $OUT/win-$step-state$line-$role.log)"
					failed=$((failed + 1))
				elif ((rc == 0)); then
					result=accepted
					detail=$(jq -r '"events " + ([.stages.systemlog.data.events[]? | .id] | map(tostring) | unique | join(","))' "$res")
				else
					result=refused
					detail=$(jq -r '[.errors[]? | .message][:2] | join(" | ")' "$res" | head -c 300)
					[[ $exp == must ]] && refused_must=$((refused_must + 1))
				fi
				verdict=ok
				[[ $result == refused && $exp == must ]] && verdict=FAIL
				[[ $result == error ]] && verdict=FAIL
				printf '%s\tstate %s\t%s\t%s\t%s\t%s\t%s\n' "$step" "$line" "$role" "$vm" "$exp" "$result" "$detail" >>"$REPORT"
				printf '%s: %s state %s on the %s Windows (%s): %s, %s\n' "$verdict" "$step" "$line" "$role" "$vm" "$result" "$exp"
			done
		done
	done
done

if ((DRY)); then
	echo "states (dry run): images in $OUT, $blocked step(s) blocked"
	if ((blocked > 0 && !out_ready)); then
		exit 77
	fi
	exit 0
fi
if ((ran == 0 && failed == 0)); then
	((blocked > 0)) && exit 77
	echo "states: nothing ran (no source fits the steps)" >&2
	exit 2
fi
printf 'states: %d Windows runs, %d must-accept refusals, %d errors; report %s\n' "$ran" "$refused_must" "$failed" "$REPORT"
((refused_must == 0 && failed == 0))
