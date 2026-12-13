#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# volinfo-check.sh: the volume label (spec 095) and the security
# descriptors (spec 096) through the tools, on the lab volumes with a
# manifest (no VM; the kernel's FS_IOC_GETFSLABEL and system.ntfs_security
# run in the kernel lab):
#  - ReFS 3.4, 3.7 and 3.14: refs-info --json "label" equals the label
#    Windows reported (manifest volume.label); refs-ls -R --json --security
#    gives every entry a descriptor of the documented form (revision 1,
#    self-relative, owner and group offsets inside it, F-WR-044);
#  - other versions: no label and no descriptor offered.
# Usage: tests/lab/volinfo-check.sh [BUILD]   (default userspace/build/test)
# Exit: 0 clean, 1 a difference, 77 no lab images or tools.
set -uo pipefail
B=${1:-userspace/build/test}
C=${REFS_CACHE:-$HOME/Projects/linux-refs-images/cache}
command -v python3 >/dev/null || exit 77
[[ -x $B/refs-ls && -x $B/refs-info ]] || exit 77
imgs=()
for v in 3.1 3.2 3.3 3.4 3.7 3.14; do
	for i in "$C"/refs-$v/*.vhd; do
		[[ -f $i && -f ${i%.vhd}.manifest.json ]] && imgs+=("$i")
	done
done
((${#imgs[@]})) || exit 77
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
for i in "${imgs[@]}"; do
	n=$(basename "$i")
	if ! "$B/refs-info" --json "$i" >"$tmp/info" 2>"$tmp/err" ||
	   ! "$B/refs-ls" -R --json --security "$i" >"$tmp/ls" 2>>"$tmp/err"; then
		echo "volinfo: FAIL: $n: $(head -2 "$tmp/err")"
		fails=1
		continue
	fi
	python3 -I - "$tmp/info" "$tmp/ls" "${i%.vhd}.manifest.json" "$n" <<'EOF' || fails=1
import json, struct, sys
info = json.load(open(sys.argv[1]))
ls = json.load(open(sys.argv[2]))
man = json.load(open(sys.argv[3], encoding="utf-8-sig"))
name = sys.argv[4]
known = info["version"] in ("3.4", "3.7", "3.14")
bad = 0
def fail(msg):
    global bad
    print("volinfo: FAIL: %s: %s" % (name, msg))
    bad = 1
want = (man.get("volume") or {}).get("label")
if known:
    if want is not None and info.get("label") != want:
        fail("label %r, Windows %r" % (info.get("label"), want))
elif "label" in info:
    fail("a label on ReFS %s" % info["version"])
for e in ls:
    p = e["path"]
    if not known:
        if "security" in e or "security_error" in e:
            fail("%s: a descriptor on ReFS %s" % (p, info["version"]))
        continue
    if e.get("error"):
        continue
    if "security" not in e:
        fail("%s: no descriptor (%s)" % (p, e.get("security_error")))
        continue
    sd = bytes.fromhex(e["security"])
    rev, ctl, own, grp, sacl, dacl = struct.unpack_from("<BxHIIII", sd)
    if rev != 1 or not ctl & 0x8000 or any(o >= len(sd) for o in (own, grp)
                                             if o) or not own:
        fail("%s: descriptor form (rev %d, control 0x%x)" % (p, rev, ctl))
sys.exit(bad)
EOF
done
exit $fails
