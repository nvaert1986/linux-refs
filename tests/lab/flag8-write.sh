#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# flag8-write.sh: writing to a 3.14 volume whose checkpoint has flag 0x8, as
# Windows leaves it when `refsutil leak /a` repaired something (F-CKPT-051).
#
# Usage: flag8-write.sh DIR
#
# Two volumes Windows itself gave the flag, and four other Windows-made ones (4 and
# 64 KiB clusters, two with a log to replay), each once as it is and once with the flag: refs-fuse writes, renames and
# deletes the same on both. The flag must be kept, the strict check must find
# nothing new, and the files must be those of the volume without the flag. Then
# a cluster is lost, and fsck.refs gives it back.
#
# DIR/NAME.img stays when KEEP=1 (for a run on Windows). Exit status: 0 all ok,
# 1 one failed, 2 usage or setup.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
bin=$repo/userspace/build
CACHE=${CACHE:-$repo/../linux-refs-images/cache}
# EXP-404: Server 2025 ran refsutil leak /a on both
FLAG8=${FLAG8:-/mnt/vm/linux-refs-work/ckpt-0x268a}
export here bin CACHE KEEP=${KEEP:-0}

[[ $# == 1 && $1 != -* ]] || { sed -n '/^# Usage:/,/^# 1 one/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
mkdir -p "$1" && dir=$(cd "$1" && pwd) || exit 2
export dir
for t in refs-fuse refs-info fsck.refs rb-damage; do
	[[ -x $bin/$t ]] || { echo "flag8-write: $bin/$t: not built" >&2; exit 2; }
done

flags() { "$bin/refs-info" "$1" 2>/dev/null | awk '/^  Flags: /{print $2}'; }
check() { "$bin/fsck.refs" -n "$1" 2>&1 | grep -E '^(Errors: |No damage)'; }

# -f and wait: fusermount3 comes back before the last commit is written
mount_it() { # MODE IMAGE MNT LOG: sets pid
	"$bin/refs-fuse" -f -o "$1" "$2" "$3" >>"$4" 2>&1 &
	pid=$!
	until mountpoint -q "$3"; do
		kill -0 "$pid" 2>/dev/null || { wait "$pid"; return 1; }
		sleep 0.05
	done
}
unmount_it() { # MNT
	fusermount3 -u "$1" && wait "$pid" && rmdir "$1"
}

work() { # IMAGE OUT: the same changes on every volume, then what is there
	local mnt rc=0 i pid
	: >"$2.log"
	mnt=$(mktemp -d "$dir/mnt.XXXXXX") || return 1
	mount_it rw "$1" "$mnt" "$2.log" || { rmdir "$mnt"; return 1; }
	{
		mkdir "$mnt/flag8" "$mnt/flag8/sub" || rc=1
		for i in {1..40}; do
			head -c $((i * 3000)) /dev/zero | tr '\0' "$((i % 10))" >"$mnt/flag8/f$i" || rc=1
		done
		sync -f "$mnt" || rc=1
		for i in {1..10}; do rm "$mnt/flag8/f$i" || rc=1; done
		for i in {11..20}; do mv "$mnt/flag8/f$i" "$mnt/flag8/sub/g$i" || rc=1; done
		truncate -s 100 "$mnt/flag8/f30" || rc=1
		printf more >>"$mnt/flag8/f31" || rc=1
	} 2>>"$2.log"
	unmount_it "$mnt" || rc=1
	((rc == 0)) || return 1
	mnt=$(mktemp -d "$dir/mnt.XXXXXX") || return 1
	mount_it ro "$1" "$mnt" "$2.log" || { rmdir "$mnt"; return 1; }
	(cd "$mnt" && find . -type f -print0 | sort -z | xargs -0 sha256sum) >"$2" 2>>"$2.log" || rc=1
	unmount_it "$mnt" || rc=1
	return $rc
}

one() { # NAME SEED
	local n=$1 seed=$2 why='' v
	[[ $seed == /* ]] || seed=$CACHE/$seed
	for v in "$n" "$n-plain"; do
		cp --sparse=always -- "$seed" "$dir/$v.img" && chmod u+w "$dir/$v.img" || return 2
	done
	# The volume from Windows has it already; its twin is then the same volume.
	# In windows-count the free count is one too high, from the damage made for
	# that run, and no commit is made on that: first the repair
	for v in "$n" "$n-plain"; do
		[[ $n != windows-count ]] || REFS_TEST_FSCK_ALL=1 "$bin/fsck.refs" --repair -y --no-undo \
			"$dir/$v.img" >"$dir/$v.fsck0" 2>&1
	done
	[[ $(flags "$dir/$n.img") == 0x0000268a ]] ||
		"$bin/rb-damage" leak-flag "$dir/$n.img" >/dev/null 2>&1 || why="the flag could not be set"
	[[ -n $why || $(flags "$dir/$n.img") == 0x0000268a ]] || why="the flag is not there"
	for v in "$n" "$n-plain"; do
		[[ -n $why ]] || work "$dir/$v.img" "$dir/$v.list" || why="writing failed on $v: $(tail -1 "$dir/$v.list.log")"
	done
	if [[ -z $why ]]; then
		cmp -s "$dir/$n.list" "$dir/$n-plain.list" || why="the files differ"
		[[ $(flags "$dir/$n.img") == 0x0000268a ]] || why+=" the flag is gone: $(flags "$dir/$n.img")"
		v=$(check "$dir/$n.img")
		[[ -n $v && $v == "$(check "$dir/$n-plain.img")" ]] || why+=" check: ${v:-no result}"
	fi
	if [[ -z $why ]] && "$bin/rb-damage" leak "$dir/$n.img" >/dev/null 2>&1; then
		REFS_TEST_FSCK_ALL=1 "$bin/fsck.refs" --repair -y --undo-file "$dir/$n.undo" \
			"$dir/$n.img" >"$dir/$n.fsck" 2>&1
		[[ $(check "$dir/$n.img") == 'No damage'* ]] ||
			why="after fsck.refs: $(check "$dir/$n.img")"
		[[ $(flags "$dir/$n.img") == 0x0000268a ]] || why+=" the flag is gone after fsck.refs"
	fi
	v=$(check "$dir/$n.img")
	rm -f -- "$dir/$n-plain.img" "$dir/$n.undo"
	[[ $KEEP == 1 ]] || rm -f -- "$dir/$n.img"
	echo "$n: ${why:-ok} ($(cat "$dir/$n.list" 2>/dev/null | wc -l) files, ${v:-no result of fsck.refs})"
	[[ -z $why ]]
}
export -f flags check mount_it unmount_it work one

for f in objtab alloc-leak; do
	[[ -r $FLAG8/exp404-$f.after.raw ]] ||
		{ echo "flag8-write: $FLAG8/exp404-$f.after.raw: not there" >&2; exit 2; }
done
printf '%s\n' "windows $FLAG8/exp404-objtab.after.raw" \
	"windows-count $FLAG8/exp404-alloc-leak.after.raw" \
	'3.14-4k forensics/exp144_step03.raw' '3.14-64k forensics/exp145_step03.raw' \
	'3.14-4k-cut unclean/exp044_cut.raw' '3.14-4k-live unclean/exp044_live.raw' |
	xargs -P "${JOBS:-4}" -L 1 bash -c 'one "$@"' _ || exit 1
