// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_refcount_test.c - the block reference count reader (spec 090 FR-002;
 * F-WR-046, F-CKPT-035) on builder volumes with rows in global root 6.
 * The rows and their counts are invented test data.
 */
#include <kunit/test.h>
#include "../refs_refcount.h"
#include "../refs_util.h"
#include "../refs_volume.h"
#include "refs_build.h"

#define RCT_VAL		2080
#define RCT_ENT		0x1C

struct rct_row {
	u8 key[16];
	u8 val[RCT_VAL];
};

/* One row of 0x400 clusters from @start, all entries 0 */
static void rct_row(struct rct_row *r, u64 start)
{
	memset(r, 0, sizeof(*r));
	rb_put64(r->key, start);
	rb_put64(r->key + 8, 0x400);
	memcpy(r->val, r->key, 16);
	rb_put32(r->val + 0x10, 1);
	rb_put32(r->val + 0x14, 1);
}

static void rct_set(struct rct_row *r, u32 i, u16 e)
{
	rb_put16(r->val + RCT_ENT + 2 * i, e);
}

/*
 * Row A from 0x800: clusters 0 to 15 at count 1 (two names), 16 flagged
 * 0x4000 (never with a count: not shared, 055 FR-013), 17 a deduplicated
 * cluster of three names (0x8002), 18 a deduplicated cluster of one name
 * (0x8000). Row B from 0xC00: clusters 0x100 to 0x104 at count 2.
 */
static void rct_rows(struct rct_row *rr, struct rb_row *rows)
{
	u32 i;

	rct_row(&rr[0], 0x800);
	for (i = 0; i < 16; i++)
		rct_set(&rr[0], i, 1);
	rct_set(&rr[0], 16, 0x4000);
	rct_set(&rr[0], 17, 0x8002);
	rct_set(&rr[0], 18, 0x8000);
	rct_row(&rr[1], 0xC00);
	for (i = 0x100; i < 0x105; i++)
		rct_set(&rr[1], i, 2);
	for (i = 0; i < 2; i++)
		rows[i] = (struct rb_row){ rr[i].key, 16, rr[i].val, RCT_VAL,
					   0, false };
}

static int rct_open(struct kunit *test, const struct refs_bparams *bp,
		    const struct rb_row *rows, u32 n, struct refs_dev **dev,
		    struct refs_volume **vol)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .rc_rows = rows,
				 .rc_n = n };

	KUNIT_ASSERT_EQ(test, rb_volume_ex_dev(bp, &o, dev), 0);
	return refs_volume_open(*dev, NULL, vol);
}

static u64 rct_shared(struct refs_volume *vol, u64 vlcn, u64 count, int *ret)
{
	u64 n = ~0ULL;

	*ret = refs_refcount_shared(vol, vlcn, count, &n);
	return n;
}

/* Counts over ranges inside, across, between and past the rows */
static void refcount_ranges(struct kunit *test)
{
	struct rct_row *rr = kunit_kzalloc(test, 2 * sizeof(*rr), GFP_KERNEL);
	struct rb_row rows[2];
	unsigned int i;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, rr);
	rct_rows(rr, rows);
	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;

		if (bp->minor != 4 && bp->minor != 7 && bp->minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, rct_open(test, bp, rows, 2, &dev, &vol), 0);
		KUNIT_EXPECT_TRUE(test, refs_refcount_known(vol));
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0x800, 0x400, &ret), 17);
		KUNIT_EXPECT_EQ(test, ret, 0);
		/* starting before row A: its first 16 clusters */
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0x7F0, 0x20, &ret), 16);
		/* between the rows, and past the last one */
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0xA00, 0x100, &ret), 0);
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0x1000, 0x10, &ret), 0);
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0, 0x100, &ret), 0);
		KUNIT_EXPECT_EQ(test, ret, 0);
		/* across both rows */
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0x700, 0x700, &ret), 22);
		/* a part of row B */
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0xD00, 3, &ret), 3);
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0xD03, 0, &ret), 0);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/* An empty table, and the versions without a verified layout */
static void refcount_empty_and_versions(struct kunit *test)
{
	unsigned int i;
	int ret;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		bool known = bp->minor == 4 || bp->minor == 7 ||
			     bp->minor == 14;
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;

		KUNIT_ASSERT_EQ(test, rct_open(test, bp, NULL, 0, &dev, &vol), 0);
		KUNIT_EXPECT_EQ(test, refs_refcount_known(vol), known);
		KUNIT_EXPECT_EQ(test, rct_shared(vol, 0x800, 0x400, &ret), 0);
		KUNIT_EXPECT_EQ(test, ret, known ? 0 : -EOPNOTSUPP);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/* Rows of another form are refused, damaged rows reported */
static void refcount_bad_rows(struct kunit *test)
{
	struct rct_row *rr = kunit_kzalloc(test, sizeof(*rr), GFP_KERNEL);
	static const int want[3] = { -REFS_EFSCORRUPTED, -EOPNOTSUPP,
				     -REFS_EFSCORRUPTED };
	const struct refs_bparams *bp = &rb_layouts[2];	/* 3.14, 4 KiB */
	unsigned int f;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, rr);
	for (f = 0; f < 3; f++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		struct rb_row row;

		rct_row(rr, 0x800);
		rct_set(rr, 0, 1);
		row = (struct rb_row){ rr->key, 16, rr->val, RCT_VAL, 0, false };
		if (f == 0)		/* value one byte short */
			row.vlen = RCT_VAL - 1;
		else if (f == 1)	/* a range of another size */
			rb_put64(rr->key + 8, 0x200);
		else			/* the value's key copy differs */
			rr->val[0] ^= 1;
		KUNIT_ASSERT_EQ(test, rct_open(test, bp, &row, 1, &dev, &vol), 0);
		rct_shared(vol, 0x800, 0x10, &ret);
		KUNIT_EXPECT_EQ(test, ret, want[f]);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

static struct kunit_case refs_refcount_cases[] = {
	KUNIT_CASE(refcount_ranges),
	KUNIT_CASE(refcount_empty_and_versions),
	KUNIT_CASE(refcount_bad_rows),
	{}
};

static struct kunit_suite refs_refcount_suite = {
	.name = "refs_refcount",
	.test_cases = refs_refcount_cases,
};

kunit_test_suite(refs_refcount_suite);
