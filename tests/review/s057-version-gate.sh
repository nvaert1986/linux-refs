#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Spec 057 SC-006, T003: ReFS 1.1 and 1.2 have the minor versions of 3.1
# and 3.2, so writer code that asks the minor version gives them the 3.x
# rules without a word. In refs_w*.[ch] and refs_alloc*.[ch]:
#  - no read of a "minor" field or parameter, no "v1x" test and no ordered test of a
#    version key; ask refs_wver_key(), the record form or
#    refs_wver_3x_from();
#  - no record offset REFS_WREC_SI_* outside refs_wrec.[ch] and the
#    conversion of 3.x records, refs_wconv.c.
# And nowhere in the driver, the FUSE driver and the tools is a per-version
# function asked with a minor version.
#
# Each check runs on a planted copy first.
# Exit: 0 pass, 1 a finding.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

# file@regex of the line@why it may stay
allowed='
refs_wver.h@v->(minor|v1x)@refs_wver_key() itself
refs_wver.h@vkey < REFS_WVER_1X && vkey >= minor;@refs_wver_3x_from() itself
refs_wformat.c@.@the 3.x boot sector and format; its own table of 3.4, 3.7, 3.14
refs_wformat.h@.@the same
refs_wver.h@unsigned int vkey, unsigned int minor\)@refs_wver_3x_from() itself
refs_wea.[ch]@u32 major, u32 minor\)@a device number
refs_alloc_fmt.c@\bl->minor\b@mkfs layout, 3.4, 3.7 and 3.14 only
refs_(alloc_cls|wpolicy|wpolicy_data|wpolicy_feat|wpolicy_ns|wpolicy_obj)\.c@^[[:space:]]*\.minor = @a table row
refs_(alloc_cls|wckpt|wgate|wpolicy|wpolicy_data|wpolicy_feat|wpolicy_ns|wpolicy_obj)\.c@\]\.minor == (vkey|refs_wver_key\(v\))( &&|\))@the lookup of a table row
refs_wckpt.c@REFS_CKPT_MINOR_OFF, t?v->minor\);@the version words on disk
refs_wckpt.c@ck->minor != (v->minor|in->to_minor)@the version words on disk
refs_wckpt.c@tv->minor = in->to_minor@the target of refs-upgrade
refs_w1x_ckpt.c@ck->minor != v->minor@the version words on disk
refs_wckpt.c@ver->minor == 14@the row of the layout check
refs_wckpt.c@target_lcn == a_lcn@the copy of a checkpoint, both forms of page header
refs_wgate.c@v->major, v->minor, gaps@the text of a message
refs_wgate.c@vol->ck.minor != v->minor@the version words on disk
refs_wgate.c@!ret && ck->minor != v->minor@the version words on disk
refs_wtx.c@tx->base.minor != v->minor@the version words on disk
refs_wns.c@^[[:space:]]*d->minor\);@a device number
refs_wconv.c@!out_len .*v->v1x@refs-upgrade, 3.x only
refs_wnode.c@(v|pg)->v1x@the page header form
'

# per-version functions: the first or third argument is the key
fns='refs_wver_(recform|known|ready|old_layout|rf[0-9a-z_]+|3x_from)|refs_wckpt_(ver_get|root_allowed|required|check_changed)|refs_w(ns_|data_|obj_)?policy(_feat)?_get|refs_ver_rules|refs_alloc_(state_word|r6)|refs_arow_fmt|refs_wbulk_emb_size|refs_wnode_inkey_schema|refs_wallow_[a-z0-9_]+|refs_wgate_path|refs_wrc_(marks_void|row_ok|old_rule)|refs_wrec_(i30|name)_row|refs_wconv_(kind|old_row)|refs_wr_ckpt_ref_size'

may_stay() {
	local file=$1 text=$2 line f re why

	while IFS= read -r line; do
		[[ -n $line ]] || continue
		f=${line%%@*}
		why=${line##*@}
		re=${line#"$f"@}
		re=${re%"@$why"}
		[[ $file =~ ^$f$ && $text =~ $re ]] && return 0
	done <<< "$allowed"
	return 1
}

# the writer's files of one folder; comments are not code
version() {
	local dir=$1 hit file text bad=0
	local key='(vkey|refs_wver_key\([^()]*\))'

	while IFS= read -r hit; do
		file=${hit%%:*}
		text=${hit#*:*:}
		[[ $text =~ ^[[:space:]]*(/\*|\*) ]] && continue
		may_stay "$file" "$text" && continue
		echo "$hit"
		bad=1
	done < <(cd "$dir" && grep -HnE \
		"(->|\.)(minor|v1x)\b|(u8|u32|int) minor[,)]|\b${key}[[:space:]]*[<>]=?[^<>]|[^<>-][<>]=?[[:space:]]*$key" \
		refs_w*.[ch] refs_alloc*.[ch] 2> /dev/null)
	return $bad
}

# a minor version given to a per-version function
# mkfs.refs (spec 059): @minor of its options and its layout input holds the key
# REFS_WVER_11 or REFS_WVER_12 for 1.x (refs_mkfs.h), never 1 or 2 for them
# and so does the harness of those options
mkfs_key='/(refs_mkfs[a-z0-9_]*|fuzz_mkfs_opts)\.c:[0-9]+:.*\brefs_wver_rf1x\((in|o)(->|\.)minor\)'
callers() {
	local bad=0

	grep -nE "\b($fns|refs_wusn_init|refs_alloc_init|refs_arow_decode)\([^;]*(->|\.)minor\b" \
		"$@" | grep -vE 'refs_w?format|\bl->minor\b' |
		grep -vE "$mkfs_key" && bad=1
	return $bad
}

offsets() {
	local dir=$1 n bad=0 f

	for f in "$dir"/refs_w*.[ch] "$dir"/refs_alloc*.[ch]; do
		case ${f##*/} in
		refs_wrec.[ch] | refs_wconv.c) continue ;;
		esac
		[[ -f $f ]] || continue
		n=$(grep -cE '\bREFS_WREC_SI_' "$f")
		[[ $n -eq 0 ]] && continue
		echo "$f: $n lines with REFS_WREC_SI_*"
		bad=1
	done
	return $bad
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/s057g.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT

plant() {
	local want=$1 file=$2 text=$3

	cp "$repo/fs/refs/$file" "$tmp"/
	printf '\nstatic int planted(void)\n{\n\t%s\n}\n' "$text" >> "$tmp/$file"
	if [[ $want == callers ]]; then
		callers "$tmp/$file" > "$tmp/out"
	else
		"$want" "$tmp" > "$tmp/out"
	fi
	[[ $want == offsets ]] && text=REFS_WREC_SI_
	if ! grep -qF -- "$text" "$tmp/out"; then
		echo "s057-version-gate: planted and not found: $text" >&2
		exit 1
	fi
	[[ ${SHOW_PLANTED:-} ]] && echo "planted:" && cat "$tmp/out"
	rm -f "$tmp/$file"
}

plant version refs_wtx.c 'return v->minor == 2;'
plant version refs_wckpt.c 'return vol->vbr.minor < 7;'
plant version refs_wns.c 'if (v->v1x) return 1;'
plant version refs_alloc_map.c 'return al->vkey >= 7;'
plant version refs_wdata.c 'return refs_wver_key(v) < 14;'
plant version refs_wpage.c 'return 7 <= vkey;'
plant version refs_wsd.c 'return f(u8 minor);'
plant callers refs_kns.c 'return !refs_ver_rules(vol->vbr.minor);'
plant offsets refs_wdata.c 'return refs_le32(si + REFS_WREC_SI_SIZE);'
plant offsets refs_wns.c 'return refs_le32(si + REFS_WREC_SI_SIZE);'

rc=0
if ! version "$repo"/fs/refs; then
	echo "s057-version-gate: a version test outside the tables" >&2
	rc=1
fi
if ! callers "$repo"/fs/refs/*.c "$repo"/userspace/*.c "$repo"/userspace/fuse/*.c \
	"$repo"/fuzz/*.c; then
	echo "s057-version-gate: a minor version given for a version key" >&2
	rc=1
fi
if ! offsets "$repo"/fs/refs; then
	echo "s057-version-gate: record offsets outside refs_wrec" >&2
	rc=1
fi
exit $rc
