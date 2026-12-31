// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_ext_test.c - KUnit tests of the extent rows and the stream
 * summary of ReFS 1.1 and 1.2 (spec 057 T043; FR-036, FR-037, FR-053,
 * FR-055). The rows of whole volumes go through the same code in
 * userspace/tests/refs_w1x_page_test.c.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_w1x_ext.h"
#include "../refs_wext.h"
#include "../refs_wver.h"

#define TBL_LEN		352

static void geom(struct kunit *test, u8 minor, struct refs_wext_geom *g)
{
	struct refs_vbr *v = kunit_kzalloc(test, sizeof(*v), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, v);
	v->v1x = true;
	v->major = 1;
	v->minor = minor;
	v->cluster_size = 65536;
	v->csum_type = REFS_CSUM_TYPE_DEFAULT;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(v, g), 0);
}

static void put_row(u8 *r, u64 vcn, u64 count, u64 block, bool csum)
{
	u32 i;

	memset(r, 0, 0x20);
	refs_put_le64(r, vcn);
	refs_put_le64(r + 8, count);
	refs_put_le64(r + 16, block);
	refs_put_le32(r + 24, csum ? 0x08020001 : 0x08000000);
	refs_put_le32(r + 28, csum ? 8 * (u32)count : 0);
	for (i = 0; csum && i < 8 * count; i++)
		r[32 + i] = (u8)(i * 3 + 1);
}

/* Blocks on the disk, clusters in the map, and back to the same bytes */
static void w1x_ext_rows(struct kunit *test)
{
	static const struct {
		u64 vcn, count, block;
		bool csum;
	} c[] = {
		{ 0, 4, 0x1000, false },
		{ 8, 64, 0x123454, false },
		{ 0x4000000, 0x100000, 0x7FFFFFFC, false },
		{ 0, 4, 0x2004, true },
		{ 40, 24, 0x2008, true },
	};
	u8 *r = kunit_kzalloc(test, 512, GFP_KERNEL);
	u8 *o = kunit_kzalloc(test, 512, GFP_KERNEL);
	struct refs_wext_geom g;
	struct refs_wext e;
	u32 i, len, want;
	u8 minor;

	KUNIT_ASSERT_TRUE(test, r && o);
	for (minor = 1; minor <= 2; minor++) {
		geom(test, minor, &g);
		KUNIT_EXPECT_EQ(test, g.unit, 16384U);
		KUNIT_EXPECT_EQ(test, g.dsize, 8U);
		for (i = 0; i < ARRAY_SIZE(c); i++) {
			want = 32 + (c[i].csum ? 8 * (u32)c[i].count : 0);
			put_row(r, c[i].vcn, c[i].count, c[i].block, c[i].csum);
			KUNIT_ASSERT_EQ(test, refs_wext_row_parse(&g, r, want,
								  &e), 0);
			KUNIT_EXPECT_EQ(test, e.vcn, c[i].vcn / 4);
			KUNIT_EXPECT_EQ(test, (u64)e.n, c[i].count / 4);
			KUNIT_EXPECT_EQ(test, e.vlcn, c[i].block / 4);
			KUNIT_EXPECT_EQ(test, (int)e.flags, c[i].csum ?
					(int)g.csum_flag : REFS_WEXT_WRITTEN);
			KUNIT_EXPECT_TRUE(test, e.dig == (c[i].csum ? r + 32 :
							  NULL));
			KUNIT_EXPECT_EQ(test, refs_wext_row_len(&g, &e), want);
			memset(o, 0xEE, 512);
			KUNIT_ASSERT_EQ(test, refs_wext_row_build(&g, &e, o, want,
								  &len), 0);
			KUNIT_EXPECT_EQ(test, len, want);
			KUNIT_EXPECT_EQ(test, memcmp(o, r, want), 0);
			KUNIT_EXPECT_EQ(test, (int)o[want], 0xEE);
			KUNIT_EXPECT_EQ(test, refs_wext_row_build(&g, &e, o,
								  want - 1, &len),
					-ENOSPC);
		}
	}
}

/* A row the facts do not have is not edited */
static void w1x_ext_refused(struct kunit *test)
{
	static const struct {
		u32 off, val, len;
		bool csum;
		int ret;
	} c[] = {
		/* parts of a cluster: VCN, count, place */
		{ 0x00, 2, 32, false, -EOPNOTSUPP },
		{ 0x08, 3, 32, false, -EOPNOTSUPP },
		{ 0x08, 6, 32, false, -EOPNOTSUPP },
		{ 0x10, 0x1001, 32, false, -EOPNOTSUPP },
		/* nothing, or past the end of the numbers */
		{ 0x08, 0, 32, false, -REFS_EFSCORRUPTED },
		{ 0x04, 0xFFFFFFFF, 32, false, -REFS_EFSCORRUPTED },
		{ 0x0C, 4, 32, false, -REFS_EFSCORRUPTED },
		/* the checksum header */
		{ 0x18, 0x08000001, 32, false, -EOPNOTSUPP },
		{ 0x18, 0x08000002, 32, false, -EOPNOTSUPP },
		{ 0x18, 0x08000100, 32, false, -EOPNOTSUPP },
		{ 0x18, 0x08020000, 32, false, -EOPNOTSUPP },
		{ 0x18, 0x00000000, 32, false, -EOPNOTSUPP },
		{ 0x18, 0x08010001, 64, true, -EOPNOTSUPP },
		/* lengths */
		{ 0x1C, 8, 32, false, -REFS_EFSCORRUPTED },
		{ 0x1C, 24, 64, true, -REFS_EFSCORRUPTED },
		{ 0x1C, 32, 56, true, -REFS_EFSCORRUPTED },
		{ 0x1C, 0, 40, false, -REFS_EFSCORRUPTED },
		{ 0x1C, 0, 31, false, -REFS_EFSCORRUPTED },
	};
	u8 *r = kunit_kzalloc(test, 512, GFP_KERNEL);
	struct refs_wext_geom g;
	struct refs_wext e;
	u32 i, len;

	KUNIT_ASSERT_NOT_NULL(test, r);
	geom(test, 2, &g);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		put_row(r, 0, 4, 0x1000, c[i].csum);
		refs_put_le32(r + c[i].off, c[i].val);
		KUNIT_EXPECT_EQ_MSG(test, refs_wext_row_parse(&g, r, c[i].len, &e),
				    c[i].ret, "case %u", i);
	}
	/* what the writer must not build */
	put_row(r, 0, 4, 0x1000, false);
	KUNIT_ASSERT_EQ(test, refs_wext_row_parse(&g, r, 32, &e), 0);
	e.flags = REFS_WEXT_UNWRITTEN;	/* 1.x has none (FR-038) */
	KUNIT_EXPECT_EQ(test, refs_wext_row_build(&g, &e, r, 512, &len), -EINVAL);
	e.flags = g.csum_flag;		/* without its checksums */
	KUNIT_EXPECT_EQ(test, refs_wext_row_build(&g, &e, r, 512, &len), -EINVAL);
	e.flags = REFS_WEXT_WRITTEN;
	e.vlcn = 1ULL << 62;
	KUNIT_EXPECT_EQ(test, refs_wext_row_build(&g, &e, r, 512, &len), -EINVAL);
}

/* The template of an empty stream table (F-V1X-046) with these values */
static void put_sum(u8 *t, bool integ, bool sparse, u64 alloc, u64 size, u64 vdl,
		    u64 bytes)
{
	memset(t, 0, TBL_LEN);
	refs_put_le32(t, 0x88);
	refs_put_le16(t + 0x04, 0x28);
	refs_put_le16(t + 0x06, 1);
	refs_put_le32(t + 0x0C, REFS_SCHEMA_STREAM_120);
	refs_put_le32(t + 0x10, REFS_SCHEMA_STREAM_120);
	refs_put_le32(t + 0x14, integ ? 0x20002 : 2);
	refs_put_le32(t + 0x28, sparse ? 0x80000001 : 1);
	refs_put_le64(t + 0x34, alloc);
	refs_put_le64(t + 0x3C, size);
	refs_put_le64(t + 0x44, vdl);
	refs_put_le64(t + 0x4C, bytes);
}

/* A plain, a not wholly written and a sparse stream (F-V1X-046 (f), 052) */
static void w1x_ext_summary(struct kunit *test)
{
	static const struct refs_w1x_sum c[] = {
		{ false, 0, 0, 0, 0 },
		{ false, 0x40000, 200000, 200000, 0 },
		{ false, 0x40000, 200000, 70000, 0 },
		{ true, 0x100000, 0x100000, 0x100000, 0xC0000 },
	};
	u8 *t = kunit_kzalloc(test, TBL_LEN, GFP_KERNEL);
	u8 *o = kunit_kzalloc(test, TBL_LEN, GFP_KERNEL);
	struct refs_w1x_sum s;
	u32 i;

	KUNIT_ASSERT_TRUE(test, t && o);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		put_sum(t, i & 1, c[i].sparse, c[i].alloc, c[i].size, c[i].vdl,
			c[i].bytes);
		memset(&s, 0xEE, sizeof(s));
		KUNIT_ASSERT_EQ(test, refs_w1x_sum_get(t, TBL_LEN, &s), 0);
		KUNIT_EXPECT_EQ(test, s.sparse, c[i].sparse);
		KUNIT_EXPECT_EQ(test, s.alloc, c[i].alloc);
		KUNIT_EXPECT_EQ(test, s.size, c[i].size);
		KUNIT_EXPECT_EQ(test, s.vdl, c[i].vdl);
		KUNIT_EXPECT_EQ(test, s.bytes, c[i].bytes);
		/* put changes the fields and nothing else */
		put_sum(o, i & 1, !c[i].sparse, 1, 2, 3, 4);
		KUNIT_ASSERT_EQ(test, refs_w1x_sum_put(o, TBL_LEN, &c[i]), 0);
		KUNIT_EXPECT_EQ(test, memcmp(t, o, TBL_LEN), 0);
	}
}

static void w1x_ext_summary_refused(struct kunit *test)
{
	static const struct {
		u32 off, val;
		int ret;
	} c[] = {
		{ 0x00, 0x50, -REFS_EFSCORRUPTED },
		{ 0x04, 0x10020, -REFS_EFSCORRUPTED },
		{ 0x0C, 0x130, -EOPNOTSUPP },
		/* checksums not enforced (FR-053), another type (FR-055) */
		{ 0x08, 0x2, -EOPNOTSUPP },
		{ 0x14, 0x10002, -EOPNOTSUPP },
		{ 0x14, 0x40002, -EOPNOTSUPP },
		/* summary flags: not there, compressed, unknown */
		{ 0x28, 0, -EOPNOTSUPP },
		{ 0x28, 0x00010001, -EOPNOTSUPP },
		{ 0x28, 0x3, -EOPNOTSUPP },
		/* sizes: negative, not allocated, written past the end */
		{ 0x38, 0x80000000, -REFS_EFSCORRUPTED },
		{ 0x40, 0x80000000, -REFS_EFSCORRUPTED },
		{ 0x48, 0x80000000, -REFS_EFSCORRUPTED },
		{ 0x50, 0x80000000, -REFS_EFSCORRUPTED },
		{ 0x34, 0x30000, -REFS_EFSCORRUPTED },
		{ 0x44, 200001, -EOPNOTSUPP },
	};
	u8 *t = kunit_kzalloc(test, TBL_LEN, GFP_KERNEL);
	struct refs_w1x_sum s;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, t);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		put_sum(t, false, false, 0x40000, 200000, 200000, 0);
		refs_put_le32(t + c[i].off, c[i].val);
		KUNIT_EXPECT_EQ_MSG(test, refs_w1x_sum_get(t, TBL_LEN, &s),
				    c[i].ret, "case %u", i);
	}
	put_sum(t, false, false, 0, 0, 0, 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_sum_get(t, 0x87, &s), -REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_w1x_sum_get(NULL, TBL_LEN, &s),
			-REFS_EFSCORRUPTED);
}

/*
 * Rows with checksums (FR-041): one that was read stays as long as it is, a new
 * cluster in its middle leaves three, and neighbours never become one again
 */
static void w1x_ext_sums(struct kunit *test)
{
	u8 *r = kunit_kzalloc(test, 32 + 32 * 200, GFP_KERNEL);
	u8 dig[64];
	struct refs_wext_map m, was;
	struct refs_wext_geom g;
	struct refs_wext e = { .vcn = 100, .n = 1, .dig = dig };
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, r);
	memset(dig, 0xAB, sizeof(dig));
	geom(test, 2, &g);
	/* longer than what the writer makes on 3.x */
	put_row(r, 0, 800, 0x4000, true);
	for (i = 0; i < 800; i++)
		refs_put_le64(r + 32 + 8 * i, i);
	refs_wext_init(&m, &g);
	KUNIT_ASSERT_EQ(test, refs_wext_load_row(&m, r, 32 + 8 * 800), 0);
	KUNIT_ASSERT_EQ(test, refs_wext_clone(&was, &m), 0);
	e.flags = g.csum_flag;
	e.vlcn = 0x9000;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 100, 1, &e, 1, NULL, NULL), 0);
	KUNIT_ASSERT_EQ(test, m.n, 3);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 100);
	KUNIT_EXPECT_EQ(test, m.r[1].n, 1);
	KUNIT_EXPECT_EQ(test, m.r[2].n, 99);
	KUNIT_EXPECT_EQ(test, m.r[2].vlcn, 0x1000 + 101);
	KUNIT_EXPECT_EQ(test, refs_le64(m.r[2].dig), 404);
	KUNIT_EXPECT_EQ(test, refs_wext_row_len(&g, &m.r[1]), 64);
	/* the clusters of before again, one by one: they stay rows of their own */
	e.vlcn = 0x1000 + 100;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 100, 1, &e, 1, NULL, NULL), 0);
	KUNIT_EXPECT_EQ(test, m.n, 3);
	e.vcn++;
	e.vlcn++;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 101, 1, &e, 1, NULL, NULL), 0);
	KUNIT_EXPECT_EQ(test, m.n, 4);
	/* a smaller size cuts the row and its checksums */
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 50, 150, NULL, 0, NULL, NULL), 0);
	KUNIT_ASSERT_EQ(test, m.n, 1);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 50);
	KUNIT_EXPECT_EQ(test, refs_wext_row_len(&g, &m.r[0]), 32 + 32 * 50);
	KUNIT_EXPECT_EQ(test, was.n, 1);
	refs_wext_free(&m);
	refs_wext_free(&was);
}

static struct kunit_case refs_w1x_ext_test_cases[] = {
	KUNIT_CASE(w1x_ext_rows),
	KUNIT_CASE(w1x_ext_refused),
	KUNIT_CASE(w1x_ext_sums),
	KUNIT_CASE(w1x_ext_summary),
	KUNIT_CASE(w1x_ext_summary_refused),
	{}
};

static struct kunit_suite refs_w1x_ext_test_suite = {
	.name = "refs_w1x_ext",
	.test_cases = refs_w1x_ext_test_cases,
};

kunit_test_suite(refs_w1x_ext_test_suite);
