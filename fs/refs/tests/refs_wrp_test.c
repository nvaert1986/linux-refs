// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wrp_test.c - KUnit tests of the reparse writer's buffers and rows
 * (spec 051 T004 to T006): the checks of FR-004 and FR-005, the 0xC0 rows
 * of FR-003 (padding, split, keys per record form), the LX and special
 * buffers and the symlink form of owner decision O-1. Invented buffers
 * and targets only.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_page.h"
#include "../refs_reparse.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_wrp.h"

static u32 put_ms(u8 *b, u32 tag, u32 dlen)
{
	u32 i;

	refs_put_le32(b, tag);
	refs_put_le16(b + 4, dlen);
	refs_put_le16(b + 6, 0);
	for (i = 0; i < dlen; i++)
		b[8 + i] = (u8)(i * 13 + 1);
	return 8 + dlen;
}

static u32 put_guid(u8 *b, u32 tag, u32 dlen)
{
	u32 i;

	refs_put_le32(b, tag);
	refs_put_le16(b + 4, dlen);
	refs_put_le16(b + 6, 0);
	for (i = 0; i < 16; i++)
		b[8 + i] = (u8)(0xA0 + i);
	for (i = 0; i < dlen; i++)
		b[24 + i] = (u8)(i * 5 + 3);
	return 24 + dlen;
}

static void wrp_check_accepts(struct kunit *test)
{
	static const u32 ms[] = {
		REFS_TAG_AF_UNIX, REFS_TAG_LX_FIFO, REFS_TAG_LX_CHR,
		REFS_TAG_LX_BLK, 0x80001234, 0x9000001A, 0x80000017,
	};
	static u8 b[REFS_WRP_MAX + 64];
	u32 i, len, tag;

	for (i = 0; i < ARRAY_SIZE(ms); i++) {
		len = put_ms(b, ms[i], 0);
		KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, &tag), 0);
		KUNIT_EXPECT_EQ(test, tag, ms[i]);
		len = put_ms(b, ms[i], 100);
		KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
	}
	/* LX_SYMLINK with data, F-REC-090 */
	len = put_ms(b, REFS_TAG_LX_SYMLINK, 12);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
	/* Windows' 24-byte AF_UNIX form (F-REC-090) */
	memset(b, 0, 24);
	refs_put_le32(b, REFS_TAG_AF_UNIX);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, 24, &tag), 0);
	KUNIT_EXPECT_EQ(test, tag, REFS_TAG_AF_UNIX);
	/* GUID form, empty folder and data (F-REC-088) */
	len = put_guid(b, 0xABCD, 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
	len = put_guid(b, 0x1234, 333);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, &tag), 0);
	KUNIT_EXPECT_EQ(test, tag, 0x1234);
	/* the limit in both forms (F-WR-128 item 5) */
	len = put_ms(b, 0x80001234, REFS_WRP_MAX - 8);
	KUNIT_EXPECT_EQ(test, len, REFS_WRP_MAX);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
	len = put_ms(b, 0x80001234, REFS_WRP_MAX - 9);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
	len = put_guid(b, 0x1234, REFS_WRP_MAX - 24);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
}

static void wrp_check_refuses(struct kunit *test)
{
	static u8 b[REFS_WRP_MAX + 64];
	u32 len, tag = 0x55;

	KUNIT_EXPECT_EQ(test, refs_wrp_check(NULL, 8, NULL), -EINVAL);
	len = put_ms(b, 0x80001234, 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, 7, NULL), -EINVAL);
	/* 16,385 bytes (F-WR-074) */
	len = put_ms(b, 0x80001234, REFS_WRP_MAX - 7);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, &tag), -E2BIG);
	KUNIT_EXPECT_EQ(test, tag, 0x55);
	len = put_guid(b, 0x1234, REFS_WRP_MAX - 23);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -E2BIG);
	/* a non-Microsoft tag in the Microsoft form (F-WR-128 item 5) */
	len = put_ms(b, 0x1234, 16);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	len = put_ms(b, 0x1234, 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	/* tags 0 and 1 (ours) */
	len = put_ms(b, 0, 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	len = put_guid(b, 1, 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	/* links and mount points until R-2, deduplication always */
	len = put_ms(b, REFS_TAG_SYMLINK, 40);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	len = put_ms(b, REFS_TAG_JUNCTION, 40);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	len = put_ms(b, REFS_TAG_DEDUP, 40);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	/* length against data length and reserved (R-4) */
	len = put_ms(b, 0x80001234, 20);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len + 4, NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len - 1, NULL), -EINVAL);
	refs_put_le16(b + 6, 1);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	len = put_guid(b, 0x1234, 20);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len - 2, NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, 20, NULL), -EINVAL);
	/* the 24-byte form only for AF_UNIX and only zero */
	memset(b, 0, 24);
	refs_put_le32(b, REFS_TAG_LX_FIFO);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, 24, NULL), -EINVAL);
	refs_put_le32(b, REFS_TAG_AF_UNIX);
	b[23] = 1;
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, 24, NULL), -EINVAL);
}

static void wrp_rows_case(struct kunit *test, const struct refs_vbr *v,
			  bool simple, u32 len, u32 want)
{
	static u8 b[REFS_WRP_MAX], out[REFS_WRP_MAX + 512];
	static u8 joined[REFS_WRP_MAX + 64];
	struct refs_row rows[8];
	struct refs_reparse r;
	u32 klen = simple ? 14 : 16, n, nr, k, off, vlen, need;

	put_ms(b, 0x80001234, len - 8);
	need = refs_wrp_rows_buf(v, simple, len, &nr);
	KUNIT_ASSERT_TRUE(test, need <= sizeof(out));
	KUNIT_EXPECT_EQ(test, nr, want);
	KUNIT_ASSERT_EQ(test, refs_wrp_rows(v, simple, b, len, rows, 8, &n,
					    out, need), 0);
	KUNIT_ASSERT_EQ(test, n, want);
	vlen = 12 + ((len + 7) & ~7U);
	for (k = 0, off = 0; k < n; k++) {
		const struct refs_row *row = &rows[k];

		KUNIT_EXPECT_EQ(test, row->key_len, klen);
		KUNIT_EXPECT_EQ(test, refs_le32(row->key), vlen);
		KUNIT_EXPECT_EQ(test, refs_le32(row->key + 4), off);
		if (simple) {
			KUNIT_EXPECT_EQ(test, refs_le16(row->key + 8), 0xC0);
			KUNIT_EXPECT_EQ(test, refs_le32(row->key + 10), 0);
		} else {
			KUNIT_EXPECT_EQ(test, refs_le16(row->key + 8), 1);
			KUNIT_EXPECT_EQ(test, refs_le16(row->key + 10), 0x8000);
			KUNIT_EXPECT_EQ(test, refs_le16(row->key + 12), 0xC0);
			KUNIT_EXPECT_EQ(test, refs_le16(row->key + 14), 0);
		}
		if (k + 1 < n)
			KUNIT_EXPECT_EQ(test, row->val_len, 4080);
		KUNIT_ASSERT_TRUE(test, off + row->val_len <= sizeof(joined));
		memcpy(joined + off, row->val, row->val_len);
		off += row->val_len;
	}
	KUNIT_EXPECT_EQ(test, off, vlen);
	/* the value header and the padding (F-REC-043, F-REC-090) */
	KUNIT_EXPECT_EQ(test, refs_le32(joined), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(joined + 4), len);
	KUNIT_EXPECT_EQ(test, refs_le32(joined + 8), 12);
	KUNIT_EXPECT_EQ(test, memcmp(joined + 12, b, len), 0);
	for (k = 12 + len; k < vlen; k++)
		KUNIT_EXPECT_EQ(test, joined[k], 0);
	/* the reader takes it back */
	KUNIT_EXPECT_EQ(test, refs_reparse_parse(joined + 12, len, &r), 0);
	KUNIT_EXPECT_EQ(test, r.tag, 0x80001234);
	KUNIT_EXPECT_EQ(test, r.data_len, len - 8);
	if (n > 1)
		KUNIT_EXPECT_EQ(test, refs_wrp_rows(v, simple, b, len, rows,
						    n - 1, &n, out, need),
				-ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_wrp_rows(v, simple, b, len, rows, 8, &n,
					    out, need - 1), -ENOSPC);
}

static void wrp_rows(struct kunit *test)
{
	struct refs_vbr v4 = { .minor = 4, .page_size = 16384,
			       .cluster_size = 4096 };
	struct refs_vbr v14 = { .minor = 14, .page_size = 16384,
				.cluster_size = 4096 };
	static u8 b[64], out[256];
	struct refs_row rows[2];
	u32 n;

	/* one row up to 4,080 value bytes, five for 16,384 (F-WR-074) */
	wrp_rows_case(test, &v4, true, 8, 1);
	wrp_rows_case(test, &v4, true, 13, 1);
	wrp_rows_case(test, &v14, false, 4064, 1);
	wrp_rows_case(test, &v14, false, 4065, 2);
	wrp_rows_case(test, &v4, true, 4068, 2);
	wrp_rows_case(test, &v14, false, 324, 1);
	wrp_rows_case(test, &v4, true, 16384, 5);
	wrp_rows_case(test, &v14, false, 16384, 5);
	wrp_rows_case(test, &v14, false, 16383, 5);
	/*
	 * a buffer of a wrong shape makes no rows; the tag policy is
	 * refs_wrp_check()'s (symlink(2) stores its own links)
	 */
	put_ms(b, REFS_TAG_SYMLINK, 16);
	KUNIT_EXPECT_EQ(test, refs_wrp_rows(&v14, false, b, 20, rows, 2, &n,
					    out, sizeof(out)), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrp_rows(&v14, false, b, 24, rows, 2, &n,
					    out, sizeof(out)), 0);
}

static void wrp_special(struct kunit *test)
{
	static const u32 tags[] = {
		REFS_TAG_LX_FIFO, REFS_TAG_LX_CHR, REFS_TAG_LX_BLK,
	};
	u8 b[32];
	u32 i, len, tag;

	for (i = 0; i < ARRAY_SIZE(tags); i++) {
		memset(b, 0xEE, sizeof(b));
		KUNIT_ASSERT_EQ(test, refs_wrp_build_special(tags[i], b,
							     sizeof(b), &len),
				0);
		KUNIT_EXPECT_EQ(test, len, 8);
		KUNIT_EXPECT_EQ(test, refs_le32(b), tags[i]);
		KUNIT_EXPECT_EQ(test, refs_le32(b + 4), 0);
		KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, &tag), 0);
		KUNIT_EXPECT_EQ(test, b[8], 0xEE);
	}
	memset(b, 0xEE, sizeof(b));
	KUNIT_ASSERT_EQ(test, refs_wrp_build_special(REFS_TAG_AF_UNIX, b,
						     sizeof(b), &len), 0);
	KUNIT_EXPECT_EQ(test, len, 24);
	KUNIT_EXPECT_EQ(test, refs_le32(b), REFS_TAG_AF_UNIX);
	for (i = 4; i < 24; i++)
		KUNIT_EXPECT_EQ(test, b[i], 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_special(REFS_TAG_AF_UNIX, b, 23,
						     &len), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_special(REFS_TAG_LX_SYMLINK, b,
						     sizeof(b), &len), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_special(0x80001234, b,
						     sizeof(b), &len), -EINVAL);
}

static void wrp_lx_link(struct kunit *test)
{
	static u8 t[REFS_WRP_LX_TARGET_MAX + 2], b[REFS_WRP_MAX + 16];
	const char *tg = "../data/f.txt";
	u32 len, tag;

	KUNIT_ASSERT_EQ(test, refs_wrp_build_lx_link((const u8 *)tg,
						     strlen(tg), b, sizeof(b),
						     &len), 0);
	KUNIT_EXPECT_EQ(test, len, 12 + strlen(tg));
	KUNIT_EXPECT_EQ(test, refs_le32(b), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, refs_le16(b + 4), 4 + strlen(tg));
	KUNIT_EXPECT_EQ(test, refs_le16(b + 6), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(b + 8), 2);
	KUNIT_EXPECT_EQ(test, memcmp(b + 12, tg, strlen(tg)), 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, &tag), 0);
	KUNIT_EXPECT_EQ(test, tag, REFS_TAG_LX_SYMLINK);
	/* the readers' target is the one written (spec 018 FR-001) */
	{
		struct refs_reparse r;
		const u8 *rt;
		u32 rlen;

		KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, len, &r), 0);
		KUNIT_ASSERT_EQ(test, refs_reparse_lx_target(&r, &rt, &rlen),
				0);
		KUNIT_EXPECT_EQ(test, rlen, (u32)strlen(tg));
		KUNIT_EXPECT_EQ(test, memcmp(rt, tg, rlen), 0);
	}
	/* the longest target makes a 16,384-byte buffer */
	memset(t, 'x', sizeof(t));
	KUNIT_ASSERT_EQ(test, refs_wrp_build_lx_link(t, REFS_WRP_LX_TARGET_MAX,
						     b, sizeof(b), &len), 0);
	KUNIT_EXPECT_EQ(test, len, REFS_WRP_MAX);
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_lx_link(t, REFS_WRP_LX_TARGET_MAX +
						     1, b, sizeof(b), &len),
			-ENAMETOOLONG);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_lx_link(t, 0, b, sizeof(b), &len),
			-EINVAL);
	t[3] = 0;
	KUNIT_EXPECT_EQ(test, refs_wrp_build_lx_link(t, 8, b, sizeof(b), &len),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_lx_link((const u8 *)tg,
						     strlen(tg), b, 12, &len),
			-ENOSPC);
}

static u32 form(const char *s)
{
	return refs_wrp_link_form((const u8 *)s, strlen(s));
}

static void wrp_link_form(struct kunit *test)
{
	/* O-1: relative targets Windows can name */
	KUNIT_EXPECT_EQ(test, form("f.txt"), REFS_TAG_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("../data/f.txt"), REFS_TAG_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("./a/b"), REFS_TAG_SYMLINK);
	KUNIT_EXPECT_EQ(test, form(".."), REFS_TAG_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("d\xc3\xa9j\xc3\xa0/x"), REFS_TAG_SYMLINK);
	/* every other target */
	KUNIT_EXPECT_EQ(test, form("/etc/x"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("a//b"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("a/"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("a\\b"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("a:b"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("x/con"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("name."), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("..."), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("a\x01"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form("\xff"), REFS_TAG_LX_SYMLINK);
	KUNIT_EXPECT_EQ(test, form(""), 0);
	KUNIT_EXPECT_EQ(test, refs_wrp_link_form((const u8 *)"a\0b", 3), 0);
}

/* F-WR-134 R-2: the buffer `mklink` makes for a relative target */
static void wrp_win_link(struct kunit *test)
{
	static const u8 name[] = { '.', 0, '.', 0, '\\', 0, 'd', 0, '\\', 0,
				   'f', 0 };
	static const u8 link[] = { '.', 0, '.', 0, '/', 0, 'd', 0, '/', 0,
				   'f', 0 };
	struct refs_vbr v14 = { .minor = 14, .page_size = 16384,
				.cluster_size = 4096 };
	static u8 out[256];
	struct refs_reparse r;
	struct refs_row rows[2];
	u8 b[64], back[64];
	u32 len = 0, n = 0, units = 0;

	KUNIT_ASSERT_EQ(test, refs_wrp_build_win_link((const u8 *)"../d/f", 6,
						      b, sizeof(b), &len), 0);
	KUNIT_EXPECT_EQ(test, len, 8U + 12 + 2 * sizeof(name));
	KUNIT_EXPECT_EQ(test, refs_le32(b), REFS_TAG_SYMLINK);
	KUNIT_EXPECT_EQ(test, refs_le16(b + 4), 12 + 2 * sizeof(name));
	KUNIT_EXPECT_EQ(test, refs_le16(b + 6), 0);
	/* substitute after the print name, both the same, flags 1 */
	KUNIT_EXPECT_EQ(test, refs_le16(b + 8), sizeof(name));
	KUNIT_EXPECT_EQ(test, refs_le16(b + 10), sizeof(name));
	KUNIT_EXPECT_EQ(test, refs_le16(b + 12), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(b + 14), sizeof(name));
	KUNIT_EXPECT_EQ(test, refs_le32(b + 16), 1U);
	KUNIT_EXPECT_EQ(test, memcmp(b + 20, name, sizeof(name)), 0);
	KUNIT_EXPECT_EQ(test, memcmp(b + 20 + sizeof(name), name,
				     sizeof(name)), 0);
	/* the raw interface still refuses links (FR-010) */
	KUNIT_EXPECT_EQ(test, refs_wrp_check(b, len, NULL), -EINVAL);
	/* symlink(2) stores the writer's own link: its rows are built */
	KUNIT_EXPECT_EQ(test, refs_wrp_rows(&v14, false, b, len, rows, 2, &n,
					    out, sizeof(out)), 0);
	KUNIT_EXPECT_EQ(test, n, 1U);
	/* readlink gives the target back */
	KUNIT_ASSERT_EQ(test, refs_reparse_parse(b, len, &r), 0);
	KUNIT_ASSERT_EQ(test, refs_reparse_target(&r, 0, 0, back,
						  ARRAY_SIZE(back) / 2,
						  &units), 0);
	KUNIT_EXPECT_EQ(test, units, 6U);
	KUNIT_EXPECT_EQ(test, memcmp(back, link, sizeof(link)), 0);
	/* targets O-1 stores as LX_SYMLINK */
	KUNIT_EXPECT_EQ(test, refs_wrp_build_win_link((const u8 *)"/etc", 4, b,
						      sizeof(b), &len),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_win_link((const u8 *)"a\\b", 3, b,
						      sizeof(b), &len),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrp_build_win_link((const u8 *)"../d/f", 6,
						      b, 30, &len),
			-ENOSPC);
}

static struct kunit_case refs_wrp_test_cases[] = {
	KUNIT_CASE(wrp_check_accepts),
	KUNIT_CASE(wrp_check_refuses),
	KUNIT_CASE(wrp_rows),
	KUNIT_CASE(wrp_special),
	KUNIT_CASE(wrp_lx_link),
	KUNIT_CASE(wrp_link_form),
	KUNIT_CASE(wrp_win_link),
	{}
};

static struct kunit_suite refs_wrp_test_suite = {
	.name = "refs_wrp",
	.test_cases = refs_wrp_test_cases,
};

kunit_test_suite(refs_wrp_test_suite);
