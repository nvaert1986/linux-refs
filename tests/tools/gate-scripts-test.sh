#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# gate-scripts-test.sh: the parts of the kernel test and gate scripts that
# need no VM: the KUnit count of a console log (tests/kernel/kunit-count.sh),
# the chunks of the kernel campaign each gate part runs
# (scripts/gate-chunks.sh), and the batches of the lab passes
# (tests/kernel/lab-pass.sh) against the gate's list; what stops a part before
# it starts (scripts/gate-ready.sh), and --resume, with dry runs of the gate in
# a repository of its own. Invented logs only.
# Run by "make test". Exit status: 0 all passed, 1 a test failed.
set -u
cd "$(dirname "$0")/../.." || exit 1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
fail() {
	echo "gate-scripts-test: FAIL: $*"
	fails=$((fails + 1))
}

# ---- kunit-count.sh ----
# count WANT WHAT: the log on stdin
count() {
	local got
	cat >"$tmp/log"
	got=$(tests/kernel/kunit-count.sh "$tmp/log")
	[[ $got == "$1" ]] || fail "KUnit count, $2: $got, want $1"
}
count "2 0 2 2" "a plain log" <<'EOF'
[    0.100000] KTAP version 1
[    0.100001] 1..2
[    0.100002]     KTAP version 1
[    0.100003]     1..7
[    0.100004]     ok 1 one_case
[    0.100005] ok 1 refs_one
[    0.200000] ok 2 refs_two
EOF
count "3 0 3 3" "a result inside a line of the init" <<'EOF'
[    0.100001] 1..3
[    0.100005] ok 1 refs_one
REFS-INFO: hosti[   36.840000] ok 2 refs_two
le1: not mounted
REFS-TEST: ok img0[   36.850000] ok 3 refs_three
EOF
count "1 0 1 2" "the announcement inside a line, a result missing" <<'EOF'
REFS-INF[    0.100001] 1..2
[    0.100005] ok 1 refs_one
EOF
count "1 1 2 2" "a failed suite inside a line" <<'EOF'
[    0.100001] 1..2
[    0.100005] ok 1 refs_one
REFS-INFO: x[    0.200000] not ok 2 refs_two
EOF
count "2 0 3 3" "modules: none built in, the driver, another module" <<'EOF'
[    0.100000] 1..0
[    0.300000] 1..2
[    0.300001] ok 1 refs_one
[    0.300002] ok 2 refs_two
[    0.400000] 1..1
[    0.400001] ok 1 other_module
EOF
count "0 0 0 -" "no KUnit at all" <<'EOF'
[    0.100000] refs: loaded
REFS-INIT: done, 0 failed
EOF

# ---- gate-chunks.sh ----
# shellcheck source=scripts/gate-chunks.sh
. scripts/gate-chunks.sh
list() {	# the chunks of the ranges given, one per line
	local p
	for p in ${1//,/ }; do
		[[ ${p%-*} -le ${p#*-} ]] && seq "${p%-*}" "${p#*-}"
	done
}
for sizes in "13786 40000" "13786 20000" "0 40000" "24 96" "40 60" "5000 0" \
	"4801 4799"; do
	read -r corpus count <<<"$sizes"
	total=$((corpus + count))
	nch=$(((total + 23) / 24))
	for ((n = 1; n <= 4; n++)); do
		list "$(chunks_of "$n" "$total")"
	done >"$tmp/seg"
	seq 0 $((nch - 1)) | cmp -s - "$tmp/seg" ||
		fail "segments of $sizes: not every chunk exactly once"
	short=$(short_chunks "$corpus" "$count")
	list "$short" >"$tmp/short"
	[[ $(sort -u "$tmp/short" | wc -l) == "$(wc -l <"$tmp/short")" ]] &&
		! awk -v n="$nch" '$1 >= n { bad = 1 } END { exit !bad }' "$tmp/short" ||
		fail "short of $sizes ($short): a chunk twice or past the end"
	read -r c _ _ _ _ m _ < <(chunk_images "$short" "$corpus" "$count")
	# a quarter of each, up to one chunk more by rounding up
	((c * 4 >= corpus && c <= corpus / 4 + 24)) ||
		fail "short of $sizes: $c of $corpus corpus inputs"
	((m <= count / 4 + 24 && (m + 24) * 4 >= count)) ||
		fail "short of $sizes: $m of $count mutated volumes"
done

# ---- the lab batches ----
listed=$(sed -n 's/^LAB_BATCHES="\(.*\)"$/\1/p' scripts/release-gate.sh |
	tr ' ' '\n' | sort | paste -sd ' ')
defined=$(tests/kernel/lab-pass.sh --batches)
[[ -n $defined && $listed == "$defined" ]] ||
	fail "lab batches defined: $defined; in the gate: $listed"

# ---- the 1.x steps (scripts/gate-v1x.sh) ----
kfuzz=4
# shellcheck source=scripts/gate-v1x.sh
. scripts/gate-v1x.sh
{ v1x_names checks; v1x_names fuse; v1x_names kernel; } >"$tmp/names"
[[ -s $tmp/names && -z $(sort "$tmp/names" | uniq -d) ]] ||
	fail "1.x step names: none, or one twice"
# every folder the steps name is one of the set, and one a set can be made with
while IFS=- read -r _ v x _; do
	[[ " $V1X_SEEDS " == *" ${x//_/-} "* ]] || fail "1.x step on no seed folder: $x"
	grep -q "\"$v-64k-${x//_/-} EXP-" tests/lab/w21/roundtrip-set.sh ||
		fail "roundtrip-set.sh does not make $v-64k-${x//_/-}"
done < <(grep -v '^strict$\|^refusals$\|^kfuzz-' "$tmp/names")
for x in "${V1X_KFUZZ[@]}"; do
	[[ " $V1X_SEEDS " == *" $x "* ]] || fail "1.x kernel fuzz on no seed folder: $x"
done
# one passed run on every folder but one
for v in 1.1 1.2; do
	for x in $V1X_SEEDS; do
		r=pass
		[[ $v-$x == 1.2-pairs ]] && r="FAIL invented"
		printf '1\t3\tmixed\tcore\t%s-64k-%s\t%s\t9\t0\t1\t1\t%s\t0.1\n' \
			"$v" "$x" "$v" "$r"
	done
done >"$tmp/runs.tsv"
got=$(v1x_unused "$tmp/runs.tsv")
[[ $got == 1.2-64k-pairs ]] || fail "folders without a passed run: $got"
[[ -z $(v1x_unused "$tmp/runs.tsv" 1.1) ]] || fail "1.1 has every folder"
# a missing seed or image is a failure, with its name
mkdir -p "$tmp/none/1.1-64k-fresh"
{ printf '\0\0\0ReFS'; head -c 33 /dev/zero; printf '\1\2'; } \
	>"$tmp/none/1.1-64k-fresh/seed.raw"
tests/lab/w21/roundtrip-set.sh --v1x --check --out "$tmp/none" >"$tmp/out" &&
	fail "an empty seed set is accepted"
grep -q '^1.1-64k-fresh: no ReFS 1.1' "$tmp/out" ||
	fail "a 1.2 volume in a 1.1 folder is accepted"
grep -q '^1.1-64k-sums: no top.txt' "$tmp/out" ||
	fail "a folder without its top.txt is accepted"
if [[ -x userspace/build/refs-info ]]; then
	echo "1.1 clean seeds:none/seed.raw" >"$tmp/list"
	REFS_CACHE=$tmp REFS_LAB_EXP=$tmp REFS_RSET_1X=$tmp \
		tests/lab/strict-1x.py userspace/build --list "$tmp/list" \
		>"$tmp/out" && fail "strict-1x.py accepts a missing image"
	grep -q 'seeds:none/seed.raw: missing' "$tmp/out" ||
		fail "strict-1x.py: $(cat "$tmp/out")"
fi

# every batch has its number of disks
for x in $defined; do
	grep -q "\[$x\]=[1-9]" tests/kernel/lab-pass.sh || fail "lab batch $x: no number of disks"
done

# ---- gate-ready.sh ----
# shellcheck source=scripts/gate-ready.sh
. scripts/gate-ready.sh
# versions_agree: all the same, and one file of each kind that is not
v=$tmp/v
mkdir -p "$v/userspace" "$v/fs/refs" "$v/man"
versions() {	# versions NOTES TOOLS MODULE MAN
	echo "# linux-refs $1 release notes (pre-release)" >"$v/RELEASE-NOTES.md"
	echo "VERSION ?= $2" >"$v/userspace/Makefile"
	echo "MODULE_VERSION(\"$3\");" >"$v/fs/refs/refs_module.c"
	echo ".TH INVENTED 1 2026-01-01 \"linux-refs $4\" \"User Commands\"" >"$v/man/invented.1"
}
versions 9.0.0 9.0.0 9.0.0 9.0.0
versions_agree "$v" >"$tmp/out" || fail "equal versions refused: $(cat "$tmp/out")"
for x in "9.0.1 9.0.0 9.0.0 9.0.0" "9.0.0 9.0.1 9.0.0 9.0.0" \
	"9.0.0 9.0.0 9.0.1 9.0.0" "9.0.0 9.0.0 9.0.0 9.0.1"; do
	# shellcheck disable=SC2086 # four words
	versions $x
	versions_agree "$v" >/dev/null && fail "versions $x accepted"
	scripts/set-version.sh --check "$v" >/dev/null && fail "set-version --check: $x accepted"
	scripts/set-version.sh "$v" >"$tmp/out" || fail "set-version: $x: $(cat "$tmp/out")"
	versions_agree "$v" >"$tmp/out" || fail "set-version left $x: $(cat "$tmp/out")"
	[[ $(head -1 "$v/RELEASE-NOTES.md") == "# linux-refs ${x%% *} "* ]] ||
		fail "set-version changed the release notes"
done
# a page without the version, and notes without one, do not pass as set
versions 9.0.0 9.0.0 9.0.0 9.0.0
echo '.TH INVENTED 1 2026-01-01' >"$v/man/other.1"
scripts/set-version.sh "$v" >/dev/null && fail "set-version: a page without a version accepted"
rm "$v/man/other.1"
echo '# linux-refs release notes' >"$v/RELEASE-NOTES.md"
scripts/set-version.sh "$v" >/dev/null && fail "set-version: notes without a version accepted"
# switches_agree: a version that is off is named, one that is on is not
switch_() {	# switch_ 1.1-READY 1.2-READY NOTE
	printf '\t{ REFS_WVER_1%d, REFS_RF_1X, %s, false, NULL },\n' \
		1 "$1" 2 "$2" >"$v/fs/refs/refs_wver.c"
	printf '# linux-refs 9.0.0 release notes\n%s\n# linux-refs 8.0.0 release notes\nReFS 1.2 stays read-only\n' \
		"$3" >"$v/RELEASE-NOTES.md"
	switches_agree "$v" >"$tmp/out"
}
switch_ false true "ReFS 1.1 stays read-only" || fail "switches: $(cat "$tmp/out")"
switch_ true true "" || fail "switches, both on: $(cat "$tmp/out")"
switch_ false true "" && fail "a version that is off and not named is accepted"
switch_ true true "ReFS 1.1 stays read-only" && fail "a version that is on is named read-only"
switches_agree >"$tmp/out" || fail "switches of this tree: $(cat "$tmp/out")"
# seeds_there names what is missing
mkdir -p "$tmp/seeds/one" "$tmp/seeds/two"
echo x >"$tmp/seeds/one/seed.raw"
seeds_there "$tmp/seeds" seed.raw one >/dev/null || fail "a seed that is there is missed"
seeds_there "$tmp/seeds" seed.raw one two >"$tmp/out" && fail "a missing seed is accepted"
grep -q 'two/seed.raw$' "$tmp/out" || fail "the missing seed has no name"
# skipped_in: a known one passes, any other fails
echo "tests/review/g10e-sd-hash.sh: skipped" >"$tmp/log"
skipped_in "$tmp/log" >/dev/null || fail "the known skipped test fails"
echo "tests/review/invented.sh: skipped" >>"$tmp/log"
skipped_in "$tmp/log" >/dev/null && fail "a skipped test is accepted"

# ---- release-gate.sh: refused, and --resume ----
if git -C . rev-parse --git-dir >/dev/null 2>&1 &&
	[[ -e /mnt/vm/.linux-refs-workvol ]]; then
	r=$tmp/repo
	mkdir -p "$r"
	git ls-files -z -- scripts tests/kernel tests/lab/w21 userspace/Makefile \
		fs/refs/refs_module.c fs/refs/refs_wver.c man RELEASE-NOTES.md |
		xargs -0 cp --parents -t "$r"
	cp scripts/gate-ready.sh "$r/scripts/"
	(cd "$r" && git init -q && git add -A && git -c user.name=test \
		-c user.email=test@invalid commit -q -m invented) || fail "no repository"
	gate() { (cd "$r" && REFS_GATE_DIR=$tmp/gate scripts/release-gate.sh "$@"); }
	echo x >>"$r/scripts/gate-chunks.sh"
	gate upgrade >"$tmp/out" 2>&1
	[[ $? == 2 ]] && grep -q 'uncommitted changes' "$tmp/out" ||
		fail "a changed tree is not refused: $(head -3 "$tmp/out")"
	git -C "$r" checkout -q -- scripts/gate-chunks.sh
	echo x >"$r/scripts/new.sh"
	gate upgrade >"$tmp/out" 2>&1
	[[ $? == 2 ]] && grep -q 'scripts/new.sh' "$tmp/out" ||
		fail "a new file in the tree is not refused"
	rm "$r/scripts/new.sh"
	# a power cut in the middle: two steps are lost, one had failed
	gate --dry-run upgrade >/dev/null 2>&1 || fail "the dry run failed"
	rep=$(echo "$tmp"/gate/*/dry-run/upgrade.md)
	all=$(grep -c '^- ok ' "$rep")
	sed -i -e '/upg-style/d' -e '/^Ended/d' -e '/upg-journal/s/^- ok  /- FAIL/' "$rep"
	gate --dry-run --resume upgrade >"$tmp/out" 2>&1 || fail "--resume failed"
	[[ $(grep -c 'would run' "$tmp/out") == 2 ]] ||
		fail "--resume ran $(grep -c 'would run' "$tmp/out") steps, not 2"
	[[ $(grep -c '^- ok ' "$rep") == "$all" && -f $rep.1 ]] ||
		fail "the report after --resume"
	gate --dry-run --resume upgrade >"$tmp/out" 2>&1
	grep -q 'would run' "$tmp/out" && fail "a step kept once is not kept again"
	gate --dry-run --resume --cuts 7 upgrade >/dev/null 2>&1 &&
		fail "--resume with other sizes is accepted"
fi

if ((fails)); then
	echo "gate-scripts-test: $fails failed"
	exit 1
fi
echo "gate-scripts-test: all passed"
