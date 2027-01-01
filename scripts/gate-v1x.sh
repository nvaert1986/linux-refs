# SPDX-License-Identifier: GPL-2.0-only
# shellcheck shell=bash
# shellcheck disable=SC2154 # the variables are those of release-gate.sh
#
# gate-v1x.sh: the steps of release-gate.sh for writing ReFS 1.1 and 1.2 (spec
# 057, 2.0.0-beta7). mkfs.refs makes no 1.x volume, so all of them work on
# copies of volumes Windows wrote: the seed set $rset1x (roundtrip-set.sh
# --v1x) and the lab images of tests/lab/strict-1x.conf. A seed or image that
# is not there fails its step; nothing is left out in silence.
#
# Sourced by release-gate.sh, which has step(), $G, $K, $report and the sizes.
# Every step has a name of its own, so that one that failed runs again alone:
#   release-gate.sh trial v1x:NAME...	(v1x:list prints the names)
# The steps of a part need seeds and, for refs-fuse, tools; both are steps of
# the part too, and trial runs them first.

# the folders of the seed set, VERSION-64k-NAME; "sums" and "journal-sums" have
# a top.txt: the runs go below that folder, where every new file has checksums
V1X_SEEDS="fresh moved integ sums leaves pairs case large 4kn fullvol journal journal-ns journal-full journal-sums"
# FOLDER:PROFILE of the refs-fuse runs (v1: step format v1)
V1X_FUSE="fresh:v1 fresh:mixed moved:namespace integ:data leaves:names pairs:names case:names large:mixed 4kn:mixed 4kn:data moved:held fullvol:fullvol"
V1X_FUSE+=" sums:data sums:namespace journal:mixed journal:data journal:held journal-ns:namespace journal-sums:data"
# these get every crash cut of --cuts, the others a quarter
V1X_CUTS_ALL=" fresh leaves 4kn fullvol journal journal-sums "
V1X_KILLS="fresh moved fullvol journal"
# kernel crash runs: a VM each
V1X_KERNEL="fresh leaves 4kn fullvol sums journal journal-sums"
V1X_KPROF=(mixed held namespace names data streams)
V1X_KFUZZ=(moved fresh journal journal-ns)	# number modulo 4

# v1x_names PART: the names of the steps of write or checks, in their order;
# a folder's "-" is a "_" there
v1x_names() {
	local v x p
	case $1 in
	checks) echo strict; echo refusals ;;
	fuse)
		for v in 1.1 1.2; do
			for x in $V1X_FUSE; do
				p=${x%:*}
				echo "fuse-$v-${p//-/_}-${x#*:}"
			done
			# 1.1 has no named streams: there the refusals
			echo "fuse-$v-fresh-streams"
			echo "fuse-$v-journal-streams"
		done
		for v in 1.1 1.2; do
			for x in $V1X_SEEDS; do echo "cuts-$v-${x//-/_}"; done
			for x in $V1X_KILLS; do echo "kill-$v-$x"; done
		done ;;
	kernel)
		for v in 1.1 1.2; do
			for x in $V1X_KERNEL; do echo "kcuts-$v-${x//-/_}"; done
			for x in $V1X_KILLS; do echo "kkill-$v-$x"; done
			for ((p = 1; p <= kfuzz; p++)); do echo "kfuzz-$v-$p"; done
		done ;;
	esac
}

# v1x_seeds: every seed of the set is there
v1x_seeds() {
	tests/lab/w21/roundtrip-set.sh --v1x --check --out "$rset1x"
}

# v1x_tools: refs-fuse with the write log for the crash runs, as for 3.x
v1x_tools() {
	nice -n 19 ionice -c3 make -s -C userspace -j"$bjobs" \
		B=build/crashlog CFLAGS="-O2 -g -DREFS_TEST_WRITE_LOG" tools
}

# v1x_refusals: all the writer refuses on 1.1 and 1.2 (needs refs-kunit too)
v1x_refusals() {
	make -s -C userspace -j"$bjobs" build/refs-kunit &&
		tests/lab/w21/v1x-refusals.sh --rset "$rset1x" \
			--bin userspace/build --out "$G/v1x-refusals" \
			--mkfs userspace/build/mkfs.refs
}

# v1x_step NAME MNT: one step; MNT is an empty folder to mount on
v1x_step() {
	local name=$1 mnt=$2 W=$G/write/v1x v x p n args=() bz top=()
	local cut=tests/lab/w21/cut-accept.sh
	local crashlog=$PWD/userspace/build/crashlog
	bz=$K/$REFS_K618-kasan/arch/x86/boot/bzImage
	IFS=- read -r _ v x p <<<"$name"
	x=${x//_/-}
	if [[ -f $rset1x/$v-64k-$x/top.txt ]]; then
		top=(--prefix "@$(sed 's:^/::' "$rset1x/$v-64k-$x/top.txt")")
	fi
	# a number per step, for its seed: the same in a repeat
	n=$(v1x_names fuse | grep -nxF -- "$name" | cut -d: -f1)
	case $name in
	strict)
		step "1.x strict checker (every lab image)" env \
			REFS_CACHE="$C" REFS_RSET_1X="$rset1x" \
			tests/lab/strict-1x.py userspace/build --jobs 4 ;;
	refusals)
		step "1.x refusals (errno, message, volume)" v1x_refusals ;;
	fuse-*)
		[[ $p == v1 ]] || args=(--format v2 --profile "$p")
		step "1.x $name" \
			tests/lab/w21/fuse-e2e.sh --tools userspace/build \
			--image "$rset1x/$v-64k-$x/seed.raw" --version "$v" \
			--mnt "$mnt" --seed $((58000000 + n)) --ops "$v1xops" \
			--prefix "wf$((58000000 + n))" "${top[@]}" "${args[@]}" \
			--out "$W/$name" ;;
	cuts-*)
		n=$cuts
		[[ $V1X_CUTS_ALL == *" $x "* ]] || n=$(((cuts + 3) / 4))
		step "1.x $name ($n)" env \
			REFS_CRASHLOG="$crashlog" \
			$cut "$W/$name" -- tests/lab/w21/fuse-crash.sh \
			--image "$rset1x/$v-64k-$x/seed.raw" --version "$v" \
			--mnt "$mnt" --cuts "$n" --seed 1 --ops 80 "${top[@]}" \
			--out "$W/$name" ;;
	kill-*)
		step "1.x $name" env \
			REFS_CRASHLOG="$crashlog" \
			$cut "$W/$name" -- tests/lab/w21/fuse-crash.sh \
			--image "$rset1x/$v-64k-$x/seed.raw" --version "$v" \
			--mnt "$mnt" --seed 2 --kill --out "$W/$name" ;;
	kcuts-*)
		step "1.x $name ($cuts)" $cut "$W/$name" -- \
			env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh \
			"$bz" --image "$rset1x/$v-64k-$x/seed.raw" --version "$v" \
			--cuts "$cuts" --seed 1 --ops 80 "${top[@]}" --out "$W/$name" ;;
	kkill-*)
		step "1.x $name" $cut "$W/$name" -- \
			env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh \
			"$bz" --image "$rset1x/$v-64k-$x/seed.raw" --version "$v" \
			--seed 2 --kill --out "$W/$name" ;;
	kfuzz-*)	# x: the number of the run; seeds 61,000,000 upward
		n=$((61000000 + ${v#1.} * 1000 + x))
		p=${V1X_KPROF[$(((x - 1) % ${#V1X_KPROF[@]}))]}
		step "1.x $name ($p)" $cut "$W/$name" -- \
			env REFS_APPEND=panic_on_warn=1 tests/lab/w21/kernel-crash.sh \
			"$bz" --image "$rset1x/$v-64k-${V1X_KFUZZ[$((x % ${#V1X_KFUZZ[@]}))]}/seed.raw" \
			--version "$v" --format v2 --profile "$p" --prefix "wf$n" \
			--ops "$( ((quick)) && echo 200 || echo 1000)" \
			--cuts "$( ((quick)) && echo "$qcuts" || echo 40)" \
			--seed "$n" --out "$W/$name" ;;
	*) return 2 ;;
	esac
}

# v1x_part PART MNT: the steps of PART (fuse, kernel or checks), then the
# line that says what ran and what did not
v1x_part() {
	local name all=0
	for name in $(v1x_names "$1"); do
		v1x_step "$name" "$2"
		all=$((all + 1))
	done
	v1x_line "$1" "$all" >>"$report"
}

# v1x_line PART STEPS: the report line of PART
v1x_line() {
	local seeds
	# shellcheck disable=SC2086 # a list of words
	seeds=$(printf '%s, ' $V1X_SEEDS)
	case $1 in
	fuse) echo "- 1.x with refs-fuse: $2 steps on 1.1 and 1.2, seeds ${seeds%, }; not run: soak and write speed (3.x only)" ;;
	kernel) echo "- 1.x in the kernel: $2 steps on the KASAN kernel, and the 1.x volumes of the write itests; not run: step files and soak (3.x only)" ;;
	checks) echo "- 1.x lab images: $(grep -vc '^#' tests/lab/strict-1x.conf) in tests/lab/strict-1x.conf, all needed" ;;
	esac
}

# v1x_fuzz_core N NAME: the writer fuzzer on 1.1 and 1.2 for q1time seconds
# as segment N, results in wfuzz/NAME-1x; seeds 57,000,000 + N * 100,000.
# A seed folder that no run took fails it: a missing one is not seen by
# wfuzz.py, and a short run says nothing about the folders it left out.
v1x_fuzz_core() {
	local n=$1 d=$G/wfuzz/$2-1x rc bad v
	if ((dry)); then
		echo "wfuzz 1.x: would run $q1time s, $workers workers on CPUs $ucpus, seeds $((57000000 + n * 100000)).., $qcuts cuts per run, versions 1.1,1.2 of $rset1x"
		return 0
	fi
	v1x_seeds || return 1
	mkdir -p "$d"
	WFUZZ_CPUS=$ucpus "$repo/tests/lab/wfuzz/wfuzz.sh" run --out "$d" \
		--rset "$rset1x" --versions 1.1,1.2 --seconds "$q1time" \
		--workers "$workers" --first-seed $((57000000 + n * 100000)) \
		--cuts "$qcuts" >"$d/run.log" 2>&1
	rc=$?
	sed -n '/^wfuzz: /,$p' "$d/run.log"
	bad=$(v1x_unused "$d/runs.tsv")
	if [[ -n $bad ]]; then
		echo "  no run on: $bad"
		((quick)) || rc=1
	fi
	return $rc
}

# v1x_unused RUNS.TSV [VERSION]: the seed folders (of VERSION)
# without a passed run; also for tests/lab/wfuzz/campaign-1x.sh
v1x_unused() {
	local v x none=()
	for v in ${2:-1.1 1.2}; do
		for x in $V1X_SEEDS; do
			awk -F'\t' -v f="$v-64k-$x" '$5 == f && $11 == "pass" { n = 1 }
				END { exit !n }' "$1" 2>/dev/null || none+=("$v-64k-$x")
		done
	done
	echo "${none[*]}"
}
