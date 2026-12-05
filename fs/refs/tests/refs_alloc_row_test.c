// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_row_test.c - KUnit tests for the allocator row codec (spec 031
 * T002 to T005): decode and encode of schema 0xE010 rows (F-WR-016), each
 * refusal, rows with and without a bitmap, the free count rule. The same
 * codec on every row of the Windows grid images is in
 * userspace/tests/refs_alloc_grid_test.c. Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_le.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "refs_alloc_fix.h"

#define VALMAX	4200

/* test buffers kept off the stack (the kernel warns at 2 KiB frames) */
static u8 buf[VALMAX];
static u8 bm[4096];

/* A row value; the key is its first 16 bytes (F-BTREE-066) */
struct rv {
	u8 b[VALMAX];
	struct refs_row row;
};

/* Fill @v with a row; @bm of @bmlen bytes behind the fixed part when set */
static void rv_make(struct rv *v, u64 start, u64 len, u16 free, u16 flags,
		    u8 bmoff, u8 fmt, u16 nc, const u8 *bmbytes, u32 bmlen)
{
	memset(v, 0, sizeof(*v));
	refs_put_le64(v->b, start);
	refs_put_le64(v->b + 8, len);
	refs_put_le16(v->b + REFS_AROW_FREE_OFF, free);
	refs_put_le16(v->b + REFS_AROW_FLAGS_OFF, flags);
	v->b[REFS_AROW_BMOFF_OFF] = bmoff;
	v->b[REFS_AROW_FMT_OFF] = fmt;
	refs_put_le16(v->b + REFS_AROW_NC_OFF, nc);
	if (bmbytes)
		memcpy(v->b + REFS_AROW_BM_OFF, bmbytes, bmlen);
	v->row.key = v->b;
	v->row.key_len = REFS_AROW_KEY_LEN;
	v->row.val = v->b;
	v->row.val_len = REFS_AROW_BM_OFF + bmlen;
}

/* decode, encode, compare bytes; returns the decode result */
static int rv_round(struct kunit *test, struct rv *v, unsigned int minor,
		    enum refs_atab tbl, struct refs_arow *out)
{
	u32 len = 0;
	int ret = refs_arow_decode(&v->row, minor, 0x4000, tbl, out);

	if (ret)
		return ret;
	KUNIT_ASSERT_EQ(test, refs_arow_encode(out, buf, sizeof(buf), &len), 0);
	KUNIT_EXPECT_EQ(test, len, v->row.val_len);
	KUNIT_EXPECT_EQ(test, refs_arow_val_len(out), v->row.val_len);
	KUNIT_EXPECT_MEMEQ(test, buf, v->b, v->row.val_len);
	return 0;
}

/* A bitmap of @len clusters with the first @set bits and bit @extra set */
static u32 make_bm(u8 *dst, u64 len, u32 set, int extra)
{
	u32 i, n = refs_arow_bm_bytes(len);

	memset(dst, 0, n);
	for (i = 0; i < set; i++)
		dst[i >> 3] |= 1u << (i & 7);
	if (extra >= 0)
		dst[extra >> 3] |= 1u << (extra & 7);
	return n;
}

static void arow_sizes(struct kunit *test)
{
	/* F-WR-016: 2,072 bytes of value at 4 KiB clusters, 152 at 64 KiB */
	KUNIT_EXPECT_EQ(test, refs_arow_bm_bytes(0x4000), 2048);
	KUNIT_EXPECT_EQ(test, refs_arow_bm_bytes(0x400), 128);
	/* the 12-cluster row of table 0x22 holds 8 bytes (grid images) */
	KUNIT_EXPECT_EQ(test, refs_arow_bm_bytes(0xC), 8);
	KUNIT_EXPECT_EQ(test, refs_arow_bm_bytes(0x3), 8);
	KUNIT_EXPECT_EQ(test, refs_arow_bm_bytes(64), 8);
	KUNIT_EXPECT_EQ(test, refs_arow_bm_bytes(65), 16);
}

static void arow_with_bitmap(struct kunit *test)
{
	static const u64 lens[] = { 0x4000, 0x400, 0xC };
	static const u32 vlen[] = { 2072, 152, 32 };
	struct rv *v = refs_zalloc(sizeof(*v));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, v);
	for (i = 0; i < ARRAY_SIZE(lens); i++) {
		struct refs_arow a;
		u32 n = make_bm(bm, lens[i], 5, 7 + (int)i);

		rv_make(v, 0x8000, lens[i], (u16)(lens[i] - 6), REFS_AF_BITMAP,
			0x18, 1, 0x11, bm, n);
		KUNIT_EXPECT_EQ(test, v->row.val_len, vlen[i]);
		KUNIT_ASSERT_EQ(test, rv_round(test, v, 7, REFS_AT_CONTAINER,
					       &a), 0);
		KUNIT_EXPECT_EQ(test, a.start, 0x8000);
		KUNIT_EXPECT_EQ(test, a.len, lens[i]);
		KUNIT_EXPECT_EQ(test, a.free, lens[i] - 6);
		KUNIT_EXPECT_EQ(test, a.flags, REFS_AF_BITMAP);
		KUNIT_EXPECT_EQ(test, a.bmoff, 0x18);
		KUNIT_EXPECT_EQ(test, a.fmt, 1);
		KUNIT_EXPECT_EQ(test, a.nc, 0x11);
		KUNIT_EXPECT_EQ(test, a.bm_len, n);
		KUNIT_EXPECT_FALSE(test, a.pinned);
		KUNIT_EXPECT_EQ(test, refs_arow_set_bits(&a), 6);
		KUNIT_EXPECT_EQ(test, refs_arow_free_clusters(&a), lens[i] - 6);
		KUNIT_EXPECT_FALSE(test, refs_arow_is_used(&a));
		KUNIT_EXPECT_TRUE(test, a.bm != v->b + 0x18);
		refs_arow_release(&a);
		KUNIT_EXPECT_NULL(test, a.bm);
	}
	refs_free(v);
}

static void arow_without_bitmap(struct kunit *test)
{
	struct rv *v = refs_zalloc(sizeof(*v));
	struct refs_arow a;

	KUNIT_ASSERT_NOT_NULL(test, v);
	/* used: free 0, +0x16 0xFFFF (V) */
	rv_make(v, 0x4000, 0x4000, 0, REFS_AF_WHOLE, 0, 2, 0xFFFF, NULL, 0);
	KUNIT_EXPECT_EQ(test, v->row.val_len, 24);
	KUNIT_ASSERT_EQ(test, rv_round(test, v, 14, REFS_AT_MEDIUM, &a), 0);
	KUNIT_EXPECT_TRUE(test, refs_arow_is_used(&a));
	KUNIT_EXPECT_EQ(test, refs_arow_free_clusters(&a), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_set_bits(&a), 0x4000);
	KUNIT_EXPECT_FALSE(test, a.pinned);
	KUNIT_EXPECT_NULL(test, a.bm);
	/* all free, the length fits */
	rv_make(v, 0x8000, 0x1000, 0x1000, REFS_AF_WHOLE, 0, 2, 0, NULL, 0);
	KUNIT_ASSERT_EQ(test, rv_round(test, v, 7, REFS_AT_MEDIUM, &a), 0);
	KUNIT_EXPECT_FALSE(test, refs_arow_is_used(&a));
	KUNIT_EXPECT_EQ(test, refs_arow_free_clusters(&a), 0x1000);
	KUNIT_EXPECT_EQ(test, refs_arow_set_bits(&a), 0);
	/* long all-free row: the count saturates (V, F-WR-016, F-WR-034) */
	rv_make(v, 0x44000, 0x34000, 0xFFFF, REFS_AF_WHOLE, 0, 1, 1, NULL, 0);
	KUNIT_ASSERT_EQ(test, rv_round(test, v, 4, REFS_AT_MEDIUM, &a), 0);
	KUNIT_EXPECT_EQ(test, a.free, 0xFFFF);
	KUNIT_EXPECT_EQ(test, refs_arow_free_clusters(&a), 0x34000);
	refs_free(v);
}

static void arow_refusals(struct kunit *test)
{
	struct rv *v = refs_zalloc(sizeof(*v));
	struct refs_arow a;
	u32 n;
	u8 other[16];

	KUNIT_ASSERT_NOT_NULL(test, v);
	n = make_bm(bm, 0x4000, 3, -1);
	rv_make(v, 0x4000, 0x4000, 0x4000 - 3, REFS_AF_BITMAP, 0x18, 2, 4, bm, n);
	KUNIT_ASSERT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a), 0);
	refs_arow_release(&a);

	/* the value does not repeat the key */
	memcpy(other, v->b, sizeof(other));
	other[0] ^= 1;
	v->row.key = other;
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	memcpy(other, v->b, sizeof(other));
	other[8] ^= 0x80;
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	v->row.key = v->b;
	/* key of another length, value shorter than the fixed part */
	v->row.key_len = 8;
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	v->row.key_len = 16;
	v->row.val_len = 0x17;
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);

	/* free count against the bitmap */
	rv_make(v, 0x4000, 0x4000, 0x4000 - 2, REFS_AF_BITMAP, 0x18, 2, 4, bm, n);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* a short bitmap */
	rv_make(v, 0x4000, 0x4000, 0x4000 - 3, REFS_AF_BITMAP, 0x18, 2, 4, bm,
		n - 1);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* +0x14 other than 0 or 0x18 */
	rv_make(v, 0x4000, 0x4000, 0x4000 - 3, REFS_AF_BITMAP, 0x10, 2, 4, bm, n);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* a row with a bitmap too long for the u16 free count */
	rv_make(v, 0, 0x10000, 0xFFFF, REFS_AF_BITMAP, 0x18, 2, 4, bm, 0);
	v->row.val_len = 0x18 + 0x2000;
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* empty and overflowing ranges */
	rv_make(v, 0x4000, 0, 0, REFS_AF_WHOLE, 0, 2, 0xFFFF, NULL, 0);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	rv_make(v, ~0ULL - 5, 10, 0, REFS_AF_WHOLE, 0, 2, 0xFFFF, NULL, 0);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* without bitmap: free neither 0 nor the length, a longer value */
	rv_make(v, 0x4000, 0x4000, 0x123, REFS_AF_WHOLE, 0, 2, 0, NULL, 0);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	rv_make(v, 0x4000, 0x20000, 0xFFFE, REFS_AF_WHOLE, 0, 2, 0, NULL, 0);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	rv_make(v, 0x4000, 0x4000, 0, REFS_AF_WHOLE, 0, 2, 0xFFFF, NULL, 0);
	v->row.val_len = 0x20;
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	refs_free(v);
}

static void arow_formats(struct kunit *test)
{
	unsigned int minor;
	int t;

	/* D, F-WR-016: 2 only in table 0x21 on 3.7 and 3.14 */
	for (t = 0; t < REFS_AT_COUNT; t++) {
		KUNIT_EXPECT_EQ(test, refs_arow_fmt(4, t), 1);
		KUNIT_EXPECT_EQ(test, refs_arow_fmt(7, t),
				t == REFS_AT_MEDIUM ? 2 : 1);
		KUNIT_EXPECT_EQ(test, refs_arow_fmt(14, t),
				t == REFS_AT_MEDIUM ? 2 : 1);
	}
	for (minor = 4; minor <= 14; minor += minor == 4 ? 3 : 7) {
		struct rv *v = refs_zalloc(sizeof(*v));
		struct refs_arow a;

		KUNIT_ASSERT_NOT_NULL(test, v);
		for (t = 0; t < REFS_AT_COUNT; t++) {
			u8 good = refs_arow_fmt(minor, t);

			rv_make(v, 0x4000, 0x4000, 0, REFS_AF_WHOLE, 0, good,
				0xFFFF, NULL, 0);
			KUNIT_EXPECT_EQ(test, rv_round(test, v, minor, t, &a), 0);
			rv_make(v, 0x4000, 0x4000, 0, REFS_AF_WHOLE, 0, 3 - good,
				0xFFFF, NULL, 0);
			KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, minor, 0x4000, t,
							       &a),
					-REFS_EFSCORRUPTED);
			rv_make(v, 0x4000, 0x4000, 0, REFS_AF_WHOLE, 0, 0,
				0xFFFF, NULL, 0);
			KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, minor, 0x4000, t,
							       &a),
					-REFS_EFSCORRUPTED);
		}
		refs_free(v);
	}
	/* a version outside 3.4, 3.7 and 3.14, a table that does not exist */
	{
		struct rv *v = refs_zalloc(sizeof(*v));
		struct refs_arow a;

		KUNIT_ASSERT_NOT_NULL(test, v);
		rv_make(v, 0x4000, 0x4000, 0, REFS_AF_WHOLE, 0, 1, 0, NULL, 0);
		KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 5,
						       0x4000,
						       REFS_AT_MEDIUM, &a),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 8,
						       0x4000,
						       REFS_AT_MEDIUM, &a),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14,
						       0x4000,
						       REFS_AT_COUNT, &a),
				-EINVAL);
		refs_free(v);
	}
}

static void arow_flags(struct kunit *test)
{
	static const u16 reserve[] = { 0x5, 0x9 };
	static const u16 unknown[] = { 0x3, 0x7, 0xD, 0x8001, 0x10, 0x4, 0x8, 0 };
	struct rv *v = refs_zalloc(sizeof(*v));
	unsigned int minor;
	struct refs_arow a;
	u32 n, i;

	KUNIT_ASSERT_NOT_NULL(test, v);
	n = make_bm(bm, 0x4000, 0, -1);
	for (minor = 4; minor <= 14; minor += minor == 4 ? 3 : 7) {
		u8 fmt = refs_arow_fmt(minor, REFS_AT_MEDIUM);

		/* 0x1 and 0x5 on every version, 0x9 on 3.14 only (V) */
		for (i = 0; i < ARRAY_SIZE(reserve); i++) {
			rv_make(v, 0x28000, 0x4000, 0x4000, reserve[i], 0x18,
				fmt, 0, bm, n);
			if (reserve[i] == 0x9 && minor != 14) {
				KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row,
								       minor,
								       0x4000,
								       REFS_AT_MEDIUM,
								       &a),
						-REFS_EFSCORRUPTED);
				continue;
			}
			KUNIT_ASSERT_EQ(test, rv_round(test, v, minor,
						       REFS_AT_MEDIUM, &a), 0);
			KUNIT_EXPECT_EQ(test, a.flags, reserve[i]);
			KUNIT_EXPECT_TRUE(test, a.pinned);
			refs_arow_release(&a);
		}
		/* anything else is unknown and refused, with or without bitmap */
		for (i = 0; i < ARRAY_SIZE(unknown); i++) {
			rv_make(v, 0x28000, 0x4000, 0x4000, unknown[i], 0x18,
				fmt, 0, bm, n);
			KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, minor,
							       0x4000,
							       REFS_AT_MEDIUM, &a),
					-REFS_EFSCORRUPTED);
			rv_make(v, 0x4000, 0x4000, 0, unknown[i], 0, fmt,
				0xFFFF, NULL, 0);
			KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, minor,
							       0x4000,
							       REFS_AT_MEDIUM, &a),
					-REFS_EFSCORRUPTED);
		}
		/* the bitmap flag without a bitmap, and the reverse */
		rv_make(v, 0x4000, 0x4000, 0, REFS_AF_BITMAP, 0, fmt, 0xFFFF,
			NULL, 0);
		KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, minor, 0x4000,
						       REFS_AT_MEDIUM, &a),
				-REFS_EFSCORRUPTED);
		rv_make(v, 0x28000, 0x4000, 0x4000, REFS_AF_WHOLE, 0x18, fmt, 0,
			bm, n);
		KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, minor, 0x4000,
						       REFS_AT_MEDIUM, &a),
				-REFS_EFSCORRUPTED);
		/* the plain values do not pin */
		rv_make(v, 0x28000, 0x4000, 0x4000, REFS_AF_BITMAP, 0x18, fmt,
			0, bm, n);
		KUNIT_ASSERT_EQ(test, rv_round(test, v, minor, REFS_AT_MEDIUM,
					       &a), 0);
		KUNIT_EXPECT_FALSE(test, a.pinned);
		refs_arow_release(&a);
	}
	refs_free(v);
}

/*
 * A bitmap longer than a container is refused, a row without bitmap may be
 * any length (F-WR-016: long all-free and merged all-used rows)
 */
static void arow_long_rows(struct kunit *test)
{
	struct rv *v = refs_zalloc(sizeof(*v));
	struct refs_arow a;

	KUNIT_ASSERT_NOT_NULL(test, v);
	memset(bm, 0, sizeof(bm));
	rv_make(v, 0, 0x8000, 0x8000, REFS_AF_BITMAP, 0x18, 2, 0, bm, 0x1000);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000,
					       REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* a 64 KiB volume: 0x400 is the longest bitmap row */
	rv_make(v, 0, 0x800, 0x800, REFS_AF_BITMAP, 0x18, 2, 0, bm, 0x100);
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x400,
					       REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* a bitmap of the wrong length for its row */
	rv_make(v, 0, 0x4000, 0x4000, REFS_AF_BITMAP, 0x18, 2, 0, bm, 0x1000);
	v->row.val_len = 0x18 + 0x1000;
	KUNIT_EXPECT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000,
					       REFS_AT_MEDIUM, &a),
			-REFS_EFSCORRUPTED);
	/* rows without bitmap of any length: used, and all free (saturated) */
	rv_make(v, 0x40000, 0x10000, 0, REFS_AF_WHOLE, 0, 2, 0xFFFF, NULL, 0);
	KUNIT_ASSERT_EQ(test, rv_round(test, v, 14, REFS_AT_MEDIUM, &a), 0);
	rv_make(v, 0x44000, 0x34CC4000ULL, 0xFFFF, REFS_AF_WHOLE, 0, 2, 0, NULL,
		0);
	KUNIT_ASSERT_EQ(test, rv_round(test, v, 14, REFS_AT_MEDIUM, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_free_clusters(&a), 0x34CC4000ULL);
	rv_make(v, 0x44000, 0x34CC4000ULL, 0xFFFF, REFS_AF_WHOLE, 0, 1, 1, NULL,
		0);
	KUNIT_ASSERT_EQ(test, rv_round(test, v, 4, REFS_AT_MEDIUM, &a), 0);
	/* an unknown container size: a bitmap row of one 4 KiB container */
	rv_make(v, 0, 0x4000, 0x4000, REFS_AF_BITMAP, 0x18, 2, 0, bm, 0x800);
	KUNIT_ASSERT_EQ(test, refs_arow_decode(&v->row, 14, 0,
					       REFS_AT_MEDIUM, &a), 0);
	refs_arow_release(&a);
	refs_free(v);
}

/*
 * The 12-cluster rows of table 0x22 (F-WR-016): 8 bytes of bitmap, the bits
 * after the 12 set to the end of the byte (3.7, 3.14) or of the u32 (3.4),
 * the rest 0; only the 12 clusters count
 */
static void arow_short_rows(struct kunit *test)
{
	static const struct { unsigned int minor; u8 bytes[8]; } want[] = {
		{ 4, { 0x00, 0xF0, 0xFF, 0xFF, 0, 0, 0, 0 } },
		{ 7, { 0x00, 0xF0, 0, 0, 0, 0, 0, 0 } },
		{ 14, { 0x00, 0xF0, 0, 0, 0, 0, 0, 0 } },
	};
	struct rv *v = refs_zalloc(sizeof(*v));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, v);
	for (i = 0; i < ARRAY_SIZE(want); i++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_arow r = {}, a;
		u8 out[64];
		u32 len = 0;

		/* a row made by the allocator */
		r.start = 0x24;
		r.len = 12;
		r.minor = want[i].minor;
		KUNIT_ASSERT_EQ(test, refs_arow_make_bitmap(&r), 0);
		KUNIT_EXPECT_EQ(test, r.bm_len, 8);
		KUNIT_EXPECT_MEMEQ(test, r.bm, want[i].bytes, 8);
		r.free = 12;
		r.flags = REFS_AF_BITMAP;
		r.bmoff = REFS_AROW_BMOFF_BITMAP;
		r.fmt = 1;
		r.table = REFS_AT_SMALL;
		/* the pad bits are not clusters: count, free and runs ignore them */
		KUNIT_EXPECT_EQ(test, refs_arow_set_bits(&r), 0);
		KUNIT_ASSERT_EQ(test, refs_arow_set(&r, 0x24, 12, false, NULL), 0);
		KUNIT_EXPECT_EQ(test, r.free, 0);
		KUNIT_EXPECT_EQ(test, refs_arow_set_bits(&r), 12);
		KUNIT_EXPECT_EQ(test, r.bm[0], 0xFF);
		KUNIT_EXPECT_EQ(test, r.bm[1], 0xFF);
		KUNIT_ASSERT_EQ(test, refs_arow_clear(&r, 0x24, 12, false, NULL), 0);
		KUNIT_EXPECT_MEMEQ(test, r.bm, want[i].bytes, 8);
		/* encode writes exactly that, decode accepts it */
		KUNIT_ASSERT_EQ(test, refs_arow_encode(&r, out, sizeof(out), &len), 0);
		KUNIT_EXPECT_EQ(test, len, 32);
		KUNIT_EXPECT_MEMEQ(test, out + 0x18, want[i].bytes, 8);
		rv_make(v, 0x24, 12, 12, REFS_AF_BITMAP, 0x18, 1, 7, want[i].bytes, 8);
		KUNIT_ASSERT_EQ(test, rv_round(test, v, want[i].minor,
					       REFS_AT_SMALL, &a), 0);
		KUNIT_EXPECT_EQ(test, a.free, 12);
		KUNIT_EXPECT_EQ(test, refs_arow_set_bits(&a), 0);
		refs_arow_release(&a);
		refs_arow_release(&r);

		/* through the table: an all-free row gets the same padding */
		KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, want[i].minor, 0x20000,
						      0x4000), 0);
		KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_SMALL, 0x24, 12, false), 0);
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_SMALL, 0x26, 2,
						      false), 0);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_SMALL].rows[0].bm[1] & 0xF0, 0xF0);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_SMALL].rows[0].bm[2],
				want[i].bytes[2]);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_SMALL].rows[0].free, 10);
		refs_alloc_release(alp);
	}
	refs_free(v);
}

/* One case per entry of the version table: decode then encode is identical */
static void arow_round_trip_entries(struct kunit *test)
{
	static const unsigned int minors[] = { 4, 7, 14 };
	struct rv *v = refs_zalloc(sizeof(*v));
	u32 m, n;
	int t;

	KUNIT_ASSERT_NOT_NULL(test, v);
	for (m = 0; m < ARRAY_SIZE(minors); m++) {
		for (t = 0; t < REFS_AT_COUNT; t++) {
			u8 fmt = refs_arow_fmt(minors[m], t);
			struct refs_arow a;

			/* bitmap row at 4 KiB with an odd +0x16 */
			n = make_bm(bm, 0x4000, 100, 0x3FFF);
			rv_make(v, 0x30000, 0x4000, 0x4000 - 101, REFS_AF_BITMAP,
				0x18, fmt, 0xA, bm, n);
			KUNIT_EXPECT_EQ(test, rv_round(test, v, minors[m], t, &a),
					0);
			refs_arow_release(&a);
			/* bitmap row at 64 KiB */
			n = make_bm(bm, 0x400, 7, -1);
			rv_make(v, 0x3000, 0x400, 0x400 - 7, REFS_AF_BITMAP,
				0x18, fmt, 7, bm, n);
			KUNIT_EXPECT_EQ(test, rv_round(test, v, minors[m], t, &a),
					0);
			refs_arow_release(&a);
			/* the 12-cluster row at 0x24 with 8 bytes of bitmap */
			n = make_bm(bm, 12, 0, -1);
			rv_make(v, 0x24, 12, 12, REFS_AF_BITMAP, 0x18, fmt, 7,
				bm, n);
			KUNIT_EXPECT_EQ(test, v->row.val_len, 32);
			KUNIT_EXPECT_EQ(test, rv_round(test, v, minors[m], t, &a),
					0);
			refs_arow_release(&a);
			/* used and free rows without bitmap */
			rv_make(v, 0x4000, 0x8000, 0, REFS_AF_WHOLE, 0, fmt,
				0xFFFF, NULL, 0);
			KUNIT_EXPECT_EQ(test, rv_round(test, v, minors[m], t, &a),
					0);
			rv_make(v, 0x20000, 0x60000, 0xFFFF, REFS_AF_WHOLE, 0,
				fmt, 0x1234, NULL, 0);
			KUNIT_EXPECT_EQ(test, rv_round(test, v, minors[m], t, &a),
					0);
		}
	}
	refs_free(v);
}

static void arow_encode_guards(struct kunit *test)
{
	struct rv *v = refs_zalloc(sizeof(*v));
	struct refs_arow a;
	u32 n, len = 0;

	KUNIT_ASSERT_NOT_NULL(test, v);
	n = make_bm(bm, 0x4000, 1, -1);
	rv_make(v, 0x4000, 0x4000, 0x3FFF, REFS_AF_BITMAP, 0x18, 2, 1, bm, n);
	KUNIT_ASSERT_EQ(test, refs_arow_decode(&v->row, 14, 0x4000, REFS_AT_MEDIUM, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_encode(&a, buf, 2071, &len), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_arow_encode(&a, buf, 2072, &len), 0);
	KUNIT_EXPECT_EQ(test, len, 2072);
	a.bmoff = 0;
	KUNIT_EXPECT_EQ(test, refs_arow_encode(&a, buf, sizeof(buf), &len),
			-EINVAL);
	a.bmoff = 0x18;
	a.bm_len = 100;
	KUNIT_EXPECT_EQ(test, refs_arow_encode(&a, buf, sizeof(buf), &len),
			-EINVAL);
	a.bm_len = n;
	/* an untouched +0x16 and unknown flag bits are written as held */
	a.nc = 0xBEEF;
	a.flags = 0x8001;
	KUNIT_EXPECT_EQ(test, refs_arow_encode(&a, buf, sizeof(buf), &len), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(buf + 0x16), 0xBEEF);
	KUNIT_EXPECT_EQ(test, refs_le16(buf + 0x12), 0x8001);
	refs_arow_release(&a);
	refs_free(v);
}

/* T005: the free count rule, in one function */
static void arow_free_rule(struct kunit *test)
{
	/* with a bitmap: length minus set bits */
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x4000, 0, true, false), 0x4000);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x4000, 0x4000, true, false), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x4000, 3, true, false), 0x3FFD);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x400, 1, true, false), 0x3FF);
	/* without bitmap: 0 when used, else the length */
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x4000, 0, false, true), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x4000, 0, false, false), 0x4000);
	/* the boundaries of the u16: 0xFFFF fits, 0x10000 saturates */
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0xFFFE, 0, false, false), 0xFFFE);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0xFFFF, 0, false, false), 0xFFFF);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x10000, 0, false, false), 0xFFFF);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x34000, 0, false, false), 0xFFFF);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(0x10000, 0, false, true), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_free_of(1, 0, false, false), 1);
}

static void arow_questions(struct kunit *test)
{
	int q;

	for (q = 0; q < REFS_AQ_COUNT; q++) {
		const char *s = refs_alloc_qtext(q);

		KUNIT_ASSERT_NOT_NULL(test, s);
		KUNIT_EXPECT_TRUE(test, s[0] != 0);
	}
	/* an unknown question gets the neutral text, not a crash */
	KUNIT_EXPECT_PTR_EQ(test, refs_alloc_qtext(REFS_AQ_COUNT),
			    refs_alloc_qtext(REFS_AQ_NONE));
	KUNIT_EXPECT_TRUE(test, refs_alloc_qtext(REFS_AQ_FREE_USED) !=
				refs_alloc_qtext(REFS_AQ_FREE_ROWLESS));
}

static struct kunit_case refs_alloc_row_test_cases[] = {
	KUNIT_CASE(arow_sizes),
	KUNIT_CASE(arow_with_bitmap),
	KUNIT_CASE(arow_without_bitmap),
	KUNIT_CASE(arow_refusals),
	KUNIT_CASE(arow_formats),
	KUNIT_CASE(arow_flags),
	KUNIT_CASE(arow_long_rows),
	KUNIT_CASE(arow_short_rows),
	KUNIT_CASE(arow_round_trip_entries),
	KUNIT_CASE(arow_encode_guards),
	KUNIT_CASE(arow_free_rule),
	KUNIT_CASE(arow_questions),
	{}
};

static struct kunit_suite refs_alloc_row_test_suite = {
	.name = "refs_alloc_row",
	.test_cases = refs_alloc_row_test_cases,
};

kunit_test_suite(refs_alloc_row_test_suite);
