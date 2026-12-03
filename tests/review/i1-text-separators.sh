#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Review item "text listings: separators can be spoofed by a stored name"
# (1.5.1): refs-log, refs-usn and refs-recover print '>' and '/' of a stored
# name escaped (\x3e, \x2f) in text output, per name and before the joining;
# --json stays exact. There is no builder volume with a journal, a log or
# deleted files, so this compiles the printing functions of the three tools
# (cut out of their sources) and feeds them crafted records. refs-ls has its
# own case in tests/tools/refs-ls-test.sh.
# Usage: i1-text-separators.sh [TESTBUILD]   Exit: 0 clean, 1 a difference,
# 77 no cc, python3 or library.
set -u
root=$(cd "$(dirname "$0")/../.." && pwd)
B=${1:-$root/userspace/build/test}
command -v cc >/dev/null && command -v python3 >/dev/null || exit 77
[[ -f $B/librefs.a ]] || B=$root/userspace/build
[[ -f $B/librefs.a ]] || exit 77
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 -I - "$root/userspace" "$tmp" <<'PY' || exit 1
import sys
u, out = sys.argv[1:]

def cut(src, first, last=None):
    s = open(u + "/tools/" + src).read()
    head = s[:s.index("static struct refs_tool tool")]
    a = s.index(first)
    b = s.index(last, a) if last else len(s)
    return head, s[a:b]

# refs-recover: report()
head, body = cut("refs-recover.c", "static void json_str(", "int main(")
open(out + "/rec.c", "w").write(head + body + r'''
int main(int argc, char **argv)
{
	struct refs_rr_file rf = { .dir_id = 1, .file_number = 2 };
	struct refs_rr_result r = { .size = 5 };

	report(stdout, argv[1][0] == 'j', "d/a  -> b", &rf, &r, "d/a  -> b");
	return 0;
}
''')

# refs-usn: dir_path() and each()
head, body = cut("refs-usn.c", "/*\n * Directories: object ID", "struct journal {")
open(out + "/usn.c", "w").write(head + body + r'''
static void put64(u8 *p, u64 v)
{
	int i;

	for (i = 0; i < 8; i++)
		p[i] = (u8)(v >> (8 * i));
}

int main(int argc, char **argv)
{
	struct dir d[2] = {
		{ .id = 0x601, .parent = REFS_NS_ROOT, .name = "a>b" },
		{ .id = 0x602, .parent = 0x601, .name = "c/d" },
	};
	struct dirs ds = { .d = d, .n = 2, .cap = 2 };
	struct ctx c = { .ds = &ds, .json = argv[1][0] == 'j' };
	const char *nm = "x -> y/z";
	u8 name[32] = "";
	struct refs_usn_rec r = { .major = 3, .usn = 7, .reason = 1,
				  .name = name };
	size_t i;

	for (i = 0; nm[i]; i++)
		name[2 * i] = (u8)nm[i];
	r.name_units = (u16)i;
	put64(r.parent + 8, 0x602);
	return each(&c, &r);
}
''')

# refs-log: each()
head, body = cut("refs-log.c", "struct ctx {", "int main(")
open(out + "/log.c", "w").write(head + body + r'''
static void p32(u8 *p, u32 v)
{
	p[0] = (u8)v;
	p[1] = (u8)(v >> 8);
	p[2] = (u8)(v >> 16);
	p[3] = (u8)(v >> 24);
}

static u8 *put_name(u8 *p, const char *s)
{
	size_t i;

	p[0] = 0x30;
	for (i = 0; s[i]; i++)
		p[4 + 2 * i] = (u8)s[i];
	return p + 4 + 2 * i;
}

/* a record: 0x0C -> path table, 0x14 -> value table; element = holder,
 * schema, 0 and a name key */
static void rec(u8 *b, u32 *len, const char *const *path, u32 np,
		const char *val)
{
	u32 pos = 0x100, i, tab = 0x40, vtab = 0x80;

	memset(b, 0, 1024);
	p32(b + 0x0C, tab);
	p32(b + 0x14, vtab);
	for (i = 0; i < np; i++) {
		u8 *e = b + pos, *end;

		e[0] = 1;			/* holder schema */
		e[4] = 2;			/* row schema */
		end = put_name(e + 12, path[i]);
		p32(b + tab + 8 * i, pos);
		p32(b + tab + 8 * i + 4, (u32)(end - e));
		pos += (u32)(end - e);
	}
	if (val) {
		u8 *e = b + pos, *end = put_name(e, val);

		p32(b + vtab + 8, pos);		/* value 1 */
		p32(b + vtab + 12, (u32)(end - e));
		p32(b + vtab, pos);		/* value 0, same bytes */
		p32(b + vtab + 4, (u32)(end - e));
		pos += (u32)(end - e);
	}
	*len = pos;
}

int main(int argc, char **argv)
{
	static const char *const path[2] = { "a>b", "c/d" };
	struct ctx c = { .json = argv[1][0] == 'j' };
	struct refs_log_rec r = { .op = 0x05, .lsn = 1, .npath = 2, .nval = 2 };
	u8 buf[1024];
	u32 len;

	rec(buf, &len, path, 2, "x -> y");
	r.rec = buf;
	r.len = len;
	each(&c, &r);
	/* an open table, then a record without a path (works on it) */
	r.op = 0x00;
	r.nval = 0;
	rec(buf, &len, path, 2, NULL);
	r.len = len;
	each(&c, &r);
	r.op = 0x04;
	r.npath = 0;
	each(&c, &r);
	return 0;
}
''')
PY
fails=0
for t in rec usn log; do
	cc -std=gnu11 -D_GNU_SOURCE -DREFS_VERSION='"t"' -DREFS_HAVE_LZ4 \
		-DREFS_HAVE_ZSTD -DREFS_HAVE_EFS -DREFS_HAVE_ZLIB \
		-I"$root/fs/refs" -I"$root/userspace" -I"$root/userspace/efs" \
		-w -o "$tmp/$t" "$tmp/$t.c" "$B/librefs.a" \
		-llz4 -lzstd -lcrypto -lz -lpthread || {
		echo "i1: FAIL: cannot build $t"; fails=1; continue; }
	"$tmp/$t" t >"$tmp/$t.txt" || { echo "i1: FAIL: $t text run"; fails=1; }
	"$tmp/$t" j >"$tmp/$t.json" || { echo "i1: FAIL: $t json run"; fails=1; }
done
((fails)) && exit 1
chk() {	# FILE FIXED-STRING WHAT
	grep -qF -- "$2" "$tmp/$1" || { echo "i1: FAIL: $3 (no '$2' in $1)"; fails=1; }
}
no() {	# FILE FIXED-STRING WHAT
	grep -qF -- "$2" "$tmp/$1" && { echo "i1: FAIL: $3 ('$2' in $1)"; fails=1; }
}
chk rec.txt 'd/a  -\x3e b  -> d/a  -\x3e b' "recover text"
chk rec.json '"path":"d/a  -> b"' "recover json path"
chk rec.json '"copied_to":"d/a  -> b"' "recover json copied"
chk usn.txt 'a\x3eb/c\x2fd/x -\x3e y\x2fz' "usn text"
no usn.txt '>' "usn text raw '>'"
chk usn.json '"name":"x -> y/z"' "usn json name"
chk usn.json '"folder":"a>b/c/d"' "usn json folder"
chk log.txt 'name "a\x3eb" / name "c\x2fd"  -> name "x -\x3e y"' "log text"
chk log.txt '[name "a\x3eb" / name "c\x2fd"]' "log text open table"
chk log.json '"path":"name \"a>b\" / name \"c/d\""' "log json path"
chk log.json '"detail":"-> name \"x -> y\""' "log json detail"
chk log.json '"path":"[name \"a>b\" / name \"c/d\"]"' "log json open table"
((fails)) || echo "i1: ok"
exit $fails
