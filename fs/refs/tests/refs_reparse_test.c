// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_reparse_test.c - KUnit tests for reparse points (spec 006 T005;
 * F-REC-043, F-REC-077, F-REC-079, F-REC-087, F-REC-088): the reparse
 * buffer of symlinks, junctions and other tags, every refusal, and the
 * 0xC0 attribute of file and directory records on every layout. Targets
 * and names are invented.
 */
#include <kunit/test.h>

#include "../refs_reparse.h"
#include "../refs_wrp.h"	/* the LX tags only (refs_wrp.o is the writer's) */
#include "../refs_le.h"
#include "../refs_util.h"
#include "refs_build.h"

#define HOLDER	0x701
#define BMAX	512

/* A symlink (flags >= 0) or junction (flags < 0) buffer; its length */
static u32 link_buf(u8 *b, u32 tag, const char *subst, const char *print,
		    int flags)
{
	u32 sl = 2 * strlen(subst), pl = 2 * strlen(print), i;
	u32 names = flags >= 0 ? 12 : 8;
	u8 *p = b + 8 + names;

	memset(b, 0, BMAX);
	rb_put32(b, tag);
	rb_put16(b + 4, names + sl + pl);
	rb_put16(b + 8, 0);		/* substitute first, print after it */
	rb_put16(b + 10, sl);
	rb_put16(b + 12, sl);
	rb_put16(b + 14, pl);
	if (flags >= 0)
		rb_put32(b + 16, flags);
	for (i = 0; subst[i]; i++)
		rb_put16(p + 2 * i, (u8)subst[i]);
	for (i = 0; print[i]; i++)
		rb_put16(p + sl + 2 * i, (u8)print[i]);
	return 8 + names + sl + pl;
}

/* @r's name equals the ASCII text @s */
static bool name_is(const u8 *n, u16 units, const char *s)
{
	u16 i;

	if (units != strlen(s))
		return false;
	for (i = 0; i < units; i++)
		if (refs_le16(n + 2 * i) != (u8)s[i])
			return false;
	return true;
}

static void parse_links(struct kunit *test)
{
	struct refs_reparse r;
	u8 b[BMAX];
	u32 n;

	/* a relative file symlink (F-REC-087) */
	n = link_buf(b, REFS_TAG_SYMLINK, "..\\sizes\\a.bin", "..\\sizes\\a.bin",
		     1);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, r.tag, REFS_TAG_SYMLINK);
	KUNIT_EXPECT_TRUE(test, r.relative);
	KUNIT_EXPECT_TRUE(test, name_is(r.subst, r.subst_len,
					"..\\sizes\\a.bin"));
	KUNIT_EXPECT_TRUE(test, name_is(r.print, r.print_len,
					"..\\sizes\\a.bin"));
	KUNIT_EXPECT_NULL(test, r.guid);

	/* absolute: NT prefix in the substitute name only; slack ignored */
	n = link_buf(b, REFS_TAG_SYMLINK, "\\??\\D:\\x\\b.txt", "D:\\x\\b.txt",
		     0);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n + 8, &r), 0);
	KUNIT_EXPECT_FALSE(test, r.relative);
	KUNIT_EXPECT_TRUE(test, name_is(r.subst, r.subst_len,
					"\\??\\D:\\x\\b.txt"));
	KUNIT_EXPECT_TRUE(test, name_is(r.print, r.print_len, "D:\\x\\b.txt"));

	/* print name differs from the target: both kept as stored */
	n = link_buf(b, REFS_TAG_SYMLINK, "plain.txt", "shown-name.txt", 1);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_TRUE(test, name_is(r.subst, r.subst_len, "plain.txt"));
	KUNIT_EXPECT_TRUE(test, name_is(r.print, r.print_len,
					"shown-name.txt"));

	/* UNC */
	n = link_buf(b, REFS_TAG_SYMLINK, "\\??\\UNC\\server\\share\\f.txt",
		     "\\\\server\\share\\f.txt", 0);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, r.subst_len, 26);

	/* a junction: no flags field */
	n = link_buf(b, REFS_TAG_JUNCTION, "\\??\\D:\\sizes", "D:\\sizes", -1);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, r.tag, REFS_TAG_JUNCTION);
	KUNIT_EXPECT_FALSE(test, r.relative);
	KUNIT_EXPECT_TRUE(test, name_is(r.subst, r.subst_len,
					"\\??\\D:\\sizes"));
	KUNIT_EXPECT_TRUE(test, name_is(r.print, r.print_len, "D:\\sizes"));

	/* a junction to a volume GUID path: empty print name */
	n = link_buf(b, REFS_TAG_JUNCTION,
		     "\\??\\Volume{00000000-0000-0000-0000-000000000001}\\", "",
		     -1);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, r.print_len, 0);
	KUNIT_EXPECT_EQ(test, r.subst_len, 49);
}

static void parse_other_tags(struct kunit *test)
{
	static const u8 data[6] = { 1, 2, 3, 4, 5, 6 };
	struct refs_reparse r;
	u8 b[BMAX] = {};
	u32 i;

	/* a Microsoft tag (F-REC-088): header, then the data */
	rb_put32(b, 0x80000023);
	rb_put16(b + 4, sizeof(data));
	memcpy(b + 8, data, sizeof(data));
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, 8 + sizeof(data), &r), 0);
	KUNIT_EXPECT_EQ(test, r.tag, 0x80000023);
	KUNIT_EXPECT_PTR_EQ(test, r.data, b + 8);
	KUNIT_EXPECT_EQ(test, r.data_len, sizeof(data));
	KUNIT_EXPECT_NULL(test, r.guid);
	KUNIT_EXPECT_NULL(test, r.subst);

	/* a non-Microsoft tag: the GUID form */
	rb_put32(b, 0x00001234);
	for (i = 0; i < 16; i++)
		b[8 + i] = 0xA0 + i;
	memcpy(b + 24, data, sizeof(data));
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, 24 + sizeof(data), &r), 0);
	KUNIT_EXPECT_PTR_EQ(test, r.guid, b + 8);
	KUNIT_EXPECT_PTR_EQ(test, r.data, b + 24);
	KUNIT_EXPECT_EQ(test, r.data_len, sizeof(data));
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, 23 + sizeof(data), &r),
			-EUCLEAN);
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, 20, &r), -EUCLEAN);
}

static void parse_refusals(struct kunit *test)
{
	struct refs_reparse r;
	u8 b[BMAX];
	u32 n;

	n = link_buf(b, REFS_TAG_SYMLINK, "t.txt", "t.txt", 1);
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, 7, &r), -EUCLEAN);
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n - 1, &r), -EUCLEAN);

	rb_put32(b, 0);					/* tag 0 */
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EUCLEAN);

	n = link_buf(b, REFS_TAG_SYMLINK, "t.txt", "t.txt", 1);
	rb_put16(b + 4, 11);			/* shorter than the fields */
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EUCLEAN);

	n = link_buf(b, REFS_TAG_SYMLINK, "t.txt", "t.txt", 1);
	rb_put16(b + 8, 1);				/* odd offset */
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EUCLEAN);

	n = link_buf(b, REFS_TAG_SYMLINK, "t.txt", "t.txt", 1);
	rb_put16(b + 14, 12);			/* print name past the end */
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EUCLEAN);

	n = link_buf(b, REFS_TAG_SYMLINK, "t.txt", "t.txt", 1);
	rb_put16(b + 12, 0xFFFE);		/* print offset past the end */
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EUCLEAN);

	n = link_buf(b, REFS_TAG_SYMLINK, "t.txt", "t.txt", 1);
	rb_put16(b + 10, 0);				/* empty target */
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EUCLEAN);

	n = link_buf(b, REFS_TAG_SYMLINK, "t.txt", "t.txt", 3);
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EOPNOTSUPP);

	n = link_buf(b, REFS_TAG_JUNCTION, "\\??\\D:\\d", "D:\\d", -1);
	rb_put16(b + 4, 7);
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(b, n, &r), -EUCLEAN);
}

/* The target of a link buffer for @drive and @depth equals @want */
static void target_is(struct kunit *test, u32 tag, const char *subst,
		      int flags, u16 drive, u32 depth, const char *want)
{
	struct refs_reparse r;
	u8 b[BMAX], out[2 * BMAX];
	u32 n, units;

	n = link_buf(b, tag, subst, "", flags);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_ASSERT_EQ(test, refs_reparse_target(&r, drive, depth, out, BMAX,
						  &units), 0);
	KUNIT_EXPECT_TRUE(test, name_is(out, units, want));
}

/* Linux symlink texts (spec 006 FR-023, spec 007 FR-013; F-REC-087) */
static void link_targets(struct kunit *test)
{
	struct refs_reparse r;
	u8 b[BMAX], out[16];
	u32 n, units;

	/* relative: every backslash becomes '/', drive and depth unused */
	target_is(test, REFS_TAG_SYMLINK, "..\\sizes\\a.bin", 1, 'D', 3,
		  "../sizes/a.bin");
	target_is(test, REFS_TAG_SYMLINK, ".\\plain.txt", 1, 0, 0,
		  "./plain.txt");
	/* absolute on the drive: into the volume, by depth */
	target_is(test, REFS_TAG_SYMLINK, "\\??\\D:\\sizes\\a.bin", 0, 'D',
		  1, "../sizes/a.bin");
	target_is(test, REFS_TAG_SYMLINK, "\\??\\d:\\sizes\\a.bin", 0, 'D',
		  0, "sizes/a.bin");
	target_is(test, REFS_TAG_JUNCTION, "\\??\\D:\\sizes", -1, 'd', 2,
		  "../../sizes");
	/* the drive root itself */
	target_is(test, REFS_TAG_JUNCTION, "\\??\\D:\\", -1, 'D', 1, "../.");
	target_is(test, REFS_TAG_JUNCTION, "\\??\\D:", -1, 'D', 0, ".");
	/* everything else as stored */
	target_is(test, REFS_TAG_SYMLINK, "\\??\\C:\\Windows\\win.ini", 0,
		  'D', 1, "\\??\\C:\\Windows\\win.ini");
	target_is(test, REFS_TAG_SYMLINK, "\\??\\D:\\x", 0, 0, 1,
		  "\\??\\D:\\x");
	target_is(test, REFS_TAG_SYMLINK, "\\??\\UNC\\server\\share\\f", 0,
		  'D', 1, "\\??\\UNC\\server\\share\\f");
	target_is(test, REFS_TAG_JUNCTION,
		  "\\??\\Volume{00000000-0000-0000-0000-000000000001}\\", -1,
		  'D', 1, "\\??\\Volume{00000000-0000-0000-0000-000000000001}\\");
	target_is(test, REFS_TAG_SYMLINK, "\\??\\D:x", 0, 'D', 1,
		  "\\??\\D:x");

	/* limits: too small for each form; no link */
	n = link_buf(b, REFS_TAG_SYMLINK, "..\\0123456789", "", 1);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_reparse_target(&r, 0, 0, out, 8, &units),
			-ENAMETOOLONG);
	n = link_buf(b, REFS_TAG_SYMLINK, "\\??\\D:\\x", "", 0);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_reparse_target(&r, 'D', 3, out, 8, &units),
			-ENAMETOOLONG);
	KUNIT_EXPECT_EQ(test, refs_reparse_target(&r, 0, 0, out, 6, &units),
			-ENAMETOOLONG);
	KUNIT_EXPECT_EQ(test, refs_reparse_target(&r, 'D', 2, out, 8, &units),
			0);
	KUNIT_EXPECT_EQ(test, units, 7);
	memset(&r, 0, sizeof(r));
	KUNIT_EXPECT_EQ(test, refs_reparse_target(&r, 'D', 0, out, 8, &units),
			-EINVAL);
}

/* A record with optional 0xC0 value and standard information tag @tag */
static int rec_with(struct kunit *test, const struct refs_bparams *bp,
		    bool dir, const u8 *val, u32 vlen, u32 tag,
		    struct refs_recval *rv)
{
	static const u64 lcns[4] = { 0x40, 0x41, 0x42, 0x43 };
	struct refs_record src = { .link_count = 1, .file_number = 2,
				   .reparse_tag = tag };
	struct rb_row row;
	u8 key[16] = {}, *page = kunit_kzalloc(test, rb_page_size(bp),
					       GFP_KERNEL);
	bool simple = bp->minor < 7;
	struct rb_iroot ir = { rb_rec_schema(bp, dir), 0, val ? 1 : 0 };

	KUNIT_ASSERT_NOT_NULL(test, page);
	rv->val = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, rv->val);
	/* prefix (F-REC-027), then the logical key (F-REC-077) */
	rb_put32(key, vlen);
	if (simple) {
		rb_put16(key + 8, REFS_ATTR_REPARSE);
	} else {
		rb_put16(key + 8, 1);
		rb_put16(key + 10, 0x8000);
		rb_put16(key + 12, REFS_ATTR_REPARSE);
	}
	row = (struct rb_row){ key, simple ? 14 : 16, val, vlen, 0, false };
	rb_page(page, bp, lcns, HOLDER, 0, &ir, &row, val ? 1 : 0);
	rv->len = rb_record_from_root(rv->val, page, bp, dir, &src);
	rv->holder = HOLDER;
	return refs_record_parse(rv->val, rv->len,
				 dir ? REFS_REC_DIR : REFS_REC_FILE, &rv->rec);
}

/* The value of F-REC-043 around a reparse buffer, padded to 8 */
static u32 c0_value(u8 *v, const u8 *buf, u32 len)
{
	u32 vl = (0x0C + len + 7) & ~7U;

	memset(v, 0, vl);
	rb_put32(v + 4, len);
	rb_put16(v + 8, 0x0C);
	memcpy(v + 0x0C, buf, len);
	return vl;
}

static void read_records(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_volume *vol = NULL;
		struct refs_recval rv = {};
		struct refs_reparse r;
		struct refs_dev *dev;
		u8 b[BMAX], v[BMAX + 16];
		u32 n, vl;

		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);

		/* a file symlink */
		n = link_buf(b, REFS_TAG_SYMLINK, "..\\deep", "..\\deep", 1);
		vl = c0_value(v, b, n);
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, v, vl,
					       REFS_TAG_SYMLINK, &rv), 0);
		KUNIT_EXPECT_EQ_MSG(test, refs_reparse_read_rec(vol, &rv, &r),
				    0, "layout %u", i);
		KUNIT_EXPECT_EQ(test, r.tag, REFS_TAG_SYMLINK);
		KUNIT_EXPECT_TRUE(test, r.relative);
		KUNIT_EXPECT_TRUE(test, name_is(r.subst, r.subst_len,
						"..\\deep"));
		KUNIT_EXPECT_EQ(test, r.buf_len, n);
		refs_reparse_free(&r);
		KUNIT_EXPECT_NULL(test, r.buf);

		/* a directory's own record with a junction */
		n = link_buf(b, REFS_TAG_JUNCTION, "\\??\\D:\\d", "D:\\d", -1);
		vl = c0_value(v, b, n);
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, true, v, vl,
					       REFS_TAG_JUNCTION, &rv), 0);
		KUNIT_ASSERT_EQ(test, refs_reparse_read_rec(vol, &rv, &r), 0);
		KUNIT_EXPECT_EQ(test, r.tag, REFS_TAG_JUNCTION);
		refs_reparse_free(&r);

		/* no reparse point */
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, NULL, 0, 0,
					       &rv), 0);
		KUNIT_EXPECT_EQ(test, refs_reparse_read_rec(vol, &rv, &r),
				-ENODATA);
		/* the tag without the attribute */
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, NULL, 0,
					       REFS_TAG_SYMLINK, &rv), 0);
		KUNIT_EXPECT_EQ(test, refs_reparse_read_rec(vol, &rv, &r),
				-EUCLEAN);
		/* the attribute without (or with another) tag */
		n = link_buf(b, REFS_TAG_SYMLINK, "a", "a", 1);
		vl = c0_value(v, b, n);
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, v, vl, 0, &rv),
				0);
		KUNIT_EXPECT_EQ(test, refs_reparse_read_rec(vol, &rv, &r),
				-EUCLEAN);
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, v, vl,
					       REFS_TAG_JUNCTION, &rv), 0);
		KUNIT_EXPECT_EQ(test, refs_reparse_read_rec(vol, &rv, &r),
				-EUCLEAN);
		/* value header: body offset, body past the value */
		rb_put16(v + 8, 0x10);
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, v, vl,
					       REFS_TAG_SYMLINK, &rv), 0);
		KUNIT_EXPECT_EQ(test, refs_reparse_read_rec(vol, &rv, &r),
				-EUCLEAN);
		rb_put16(v + 8, 0x0C);
		rb_put32(v + 4, vl - 0x0C + 1);
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, v, vl,
					       REFS_TAG_SYMLINK, &rv), 0);
		KUNIT_EXPECT_EQ(test, refs_reparse_read_rec(vol, &rv, &r),
				-EUCLEAN);
		/* a value shorter than its header */
		KUNIT_ASSERT_EQ(test, rec_with(test, bp, false, v, 8,
					       REFS_TAG_SYMLINK, &rv), 0);
		KUNIT_EXPECT_EQ(test, refs_reparse_read_rec(vol, &rv, &r),
				-EUCLEAN);

		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/*
 * The Linux file type from the tag alone (spec 018 T001): links, Windows'
 * AF_UNIX socket on a file (not on a directory), other tags and none; the
 * tag of the record wins over the name reference's
 */
static void entry_ftypes(struct kunit *test)
{
	static const struct {
		u32 rec_tag, ref_tag;
		bool dir;
		enum refs_ftype want;
	} c[] = {
		{ REFS_TAG_SYMLINK, 0, false, REFS_FT_LINK },
		{ REFS_TAG_SYMLINK, 0, true, REFS_FT_LINK },
		{ REFS_TAG_JUNCTION, 0, true, REFS_FT_LINK },
		{ 0, REFS_TAG_JUNCTION, true, REFS_FT_LINK },
		{ REFS_TAG_AF_UNIX, 0, false, REFS_FT_SOCK },
		{ 0, REFS_TAG_AF_UNIX, false, REFS_FT_SOCK },
		{ REFS_TAG_AF_UNIX, 0, true, REFS_FT_DIR },
		{ 0x9000001A, 0, false, REFS_FT_REG },	/* cloud: as 1.0 */
		{ 0x0000ABCD, 0, true, REFS_FT_DIR },
		{ 0, 0, false, REFS_FT_REG },
		{ 0, 0, true, REFS_FT_DIR },
		{ 0x9000001A, REFS_TAG_AF_UNIX, false, REFS_FT_REG },
		/* WSL's tags (FR-001, F-FEAT-058): on files only */
		{ REFS_TAG_LX_SYMLINK, 0, false, REFS_FT_LXLINK },
		{ 0, REFS_TAG_LX_SYMLINK, false, REFS_FT_LXLINK },
		{ REFS_TAG_LX_SYMLINK, 0, true, REFS_FT_DIR },
		{ REFS_TAG_LX_FIFO, 0, false, REFS_FT_FIFO },
		{ REFS_TAG_LX_CHR, 0, false, REFS_FT_CHR },
		{ REFS_TAG_LX_BLK, 0, false, REFS_FT_BLK },
		{ 0, REFS_TAG_LX_BLK, false, REFS_FT_BLK },
		{ REFS_TAG_LX_FIFO, 0, true, REFS_FT_DIR },
		{ REFS_TAG_LX_CHR, 0, true, REFS_FT_DIR },
		{ 0x80000027, 0, false, REFS_FT_REG },	/* next tag: as 1.0 */
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		struct refs_entry e = {};

		e.rec.reparse_tag = c[i].rec_tag;
		e.ref_reparse_tag = c[i].ref_tag;
		e.is_dir = c[i].dir;
		KUNIT_EXPECT_EQ_MSG(test, refs_entry_ftype(&e), c[i].want,
				    "case %u", i);
		KUNIT_EXPECT_EQ(test, refs_entry_tag(&e),
				c[i].rec_tag ? c[i].rec_tag : c[i].ref_tag);
	}
}

/*
 * The type a tag gives (refs_tag_ftype()): the kernel sets a new reparse
 * point on a live inode only when it keeps the type (spec 051, F-WR-134
 * R-1): any tag on a directory, a regular-file tag on a file
 */
static void tag_ftypes(struct kunit *test)
{
	static const u32 reg[] = { 0, 0x80001234U, 0x00001234U, 0x8000001BU,
				   0x80000018U, 0x9000001AU };
	static const u32 other[] = { REFS_TAG_AF_UNIX, REFS_TAG_LX_SYMLINK,
				     REFS_TAG_LX_FIFO, REFS_TAG_LX_CHR,
				     REFS_TAG_LX_BLK };
	u32 i;

	for (i = 0; i < ARRAY_SIZE(reg); i++) {
		KUNIT_EXPECT_EQ(test, refs_tag_ftype(reg[i], false),
				REFS_FT_REG);
		KUNIT_EXPECT_EQ(test, refs_tag_ftype(reg[i], true),
				REFS_FT_DIR);
	}
	for (i = 0; i < ARRAY_SIZE(other); i++) {
		KUNIT_EXPECT_NE(test, refs_tag_ftype(other[i], false),
				REFS_FT_REG);
		KUNIT_EXPECT_EQ(test, refs_tag_ftype(other[i], true),
				REFS_FT_DIR);
	}
	KUNIT_EXPECT_EQ(test, refs_tag_ftype(REFS_TAG_SYMLINK, true),
			REFS_FT_LINK);
	KUNIT_EXPECT_EQ(test, refs_tag_ftype(REFS_TAG_JUNCTION, false),
			REFS_FT_LINK);
}

/* Which types have no data and which are Linux symlinks (spec 018) */
static void ftype_classes(struct kunit *test)
{
	KUNIT_EXPECT_FALSE(test, refs_ftype_special(REFS_FT_REG));
	KUNIT_EXPECT_FALSE(test, refs_ftype_special(REFS_FT_DIR));
	KUNIT_EXPECT_FALSE(test, refs_ftype_special(REFS_FT_LINK));
	KUNIT_EXPECT_FALSE(test, refs_ftype_special(REFS_FT_LXLINK));
	KUNIT_EXPECT_TRUE(test, refs_ftype_special(REFS_FT_SOCK));
	KUNIT_EXPECT_TRUE(test, refs_ftype_special(REFS_FT_FIFO));
	KUNIT_EXPECT_TRUE(test, refs_ftype_special(REFS_FT_CHR));
	KUNIT_EXPECT_TRUE(test, refs_ftype_special(REFS_FT_BLK));
	KUNIT_EXPECT_TRUE(test, refs_ftype_symlink(REFS_FT_LINK));
	KUNIT_EXPECT_TRUE(test, refs_ftype_symlink(REFS_FT_LXLINK));
	KUNIT_EXPECT_FALSE(test, refs_ftype_symlink(REFS_FT_REG));
	KUNIT_EXPECT_FALSE(test, refs_ftype_symlink(REFS_FT_SOCK));
}

/* An LX_SYMLINK buffer: header, u32 @ver, then @tlen bytes of @t */
static u32 lx_buf(u8 *b, u32 ver, const char *t, u32 tlen)
{
	refs_put_le32(b, REFS_TAG_LX_SYMLINK);
	refs_put_le16(b + 4, 4 + tlen);
	refs_put_le16(b + 6, 0);
	refs_put_le32(b + 8, ver);
	memcpy(b + 12, t, tlen);
	return 12 + tlen;
}

/*
 * LX_SYMLINK's target (FR-001, F-FEAT-058: u32 version 2, UTF-8 without a
 * terminator): absolute, relative, non-ASCII and non-UTF-8 bytes are
 * passed on; another version, an empty target, a NUL byte, a short buffer
 * and another tag are refused
 */
static void lx_targets(struct kunit *test)
{
	static const char *const ok[] = {
		"/etc/passwd", "../a/b", "x", "a\\b", "caf\xc3\xa9", "\xff\xfe",
	};
	struct refs_reparse r;
	const u8 *t;
	u8 b[64];
	u32 len, n, i;

	for (i = 0; i < ARRAY_SIZE(ok); i++) {
		n = lx_buf(b, 2, ok[i], strlen(ok[i]));
		KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
		KUNIT_ASSERT_EQ(test, refs_reparse_lx_target(&r, &t, &len), 0);
		KUNIT_EXPECT_EQ(test, len, (u32)strlen(ok[i]));
		KUNIT_EXPECT_EQ(test, memcmp(t, ok[i], len), 0);
	}
	n = lx_buf(b, 1, "/a", 2);		/* another version */
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_reparse_lx_target(&r, &t, &len),
			-EUCLEAN);
	n = lx_buf(b, 2, "", 0);		/* no target */
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_reparse_lx_target(&r, &t, &len),
			-EUCLEAN);
	n = lx_buf(b, 2, "a\0b", 3);		/* a NUL byte */
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_reparse_lx_target(&r, &t, &len),
			-EUCLEAN);
	n = lx_buf(b, 2, "/a", 2);		/* data shorter than the version */
	refs_put_le16(b + 4, 3);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_reparse_lx_target(&r, &t, &len),
			-EUCLEAN);
	n = lx_buf(b, 2, "/a", 2);		/* another tag */
	refs_put_le32(b, REFS_TAG_LX_FIFO);
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, n, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_reparse_lx_target(&r, &t, &len), -EINVAL);
}

static struct kunit_case refs_reparse_test_cases[] = {
	KUNIT_CASE(parse_links),
	KUNIT_CASE(parse_other_tags),
	KUNIT_CASE(parse_refusals),
	KUNIT_CASE(link_targets),
	KUNIT_CASE(read_records),
	KUNIT_CASE(entry_ftypes),
	KUNIT_CASE(ftype_classes),
	KUNIT_CASE(tag_ftypes),
	KUNIT_CASE(lx_targets),
	{}
};

static struct kunit_suite refs_reparse_test_suite = {
	.name = "refs_reparse",
	.test_cases = refs_reparse_test_cases,
};

kunit_test_suite(refs_reparse_test_suite);
