// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_map_test.c - KUnit tests for the bit operations and the tables
 * (spec 031 T007 to T010): set, clear, count and find a run on a row, the
 * state change of a row without bitmap, the refused frees and the tables as
 * sorted row arrays. Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "refs_alloc_fix.h"

/* test buffers kept off the stack (the kernel warns at 2 KiB frames) */
static u8 before[2048];
static u8 save[2048];

static struct refs_arow *row(struct refs_alloc *al, enum refs_atab t, u32 i)
{
	return &al->t[t].rows[i];
}

static void expect_clean(struct kunit *test, struct refs_alloc *al)
{
	struct refs_acheck rep = {};

	KUNIT_EXPECT_EQ(test, refs_alloc_check(al, &rep), 0);
	KUNIT_EXPECT_EQ(test, rep.code, REFS_ACK_OK);
}

/* T007: runs across byte and word borders, the free count after each call */
static void map_set_clear(struct kunit *test)
{
	static const struct { u64 at; u32 n; } runs[] = {
		{ 0, 1 }, { 1, 3 }, { 5, 10 }, { 60, 8 }, { 100, 64 },
		{ 0x3FF0, 16 }, { 200, 1 }, { 0x1000, 0x800 },
	};
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;
	u32 i, total = 0;
	u64 set;

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x10000, 0x4000), 0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	for (i = 0; i < ARRAY_SIZE(runs); i++) {
		KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x10000 + runs[i].at,
						    runs[i].n, false, NULL), 0);
		total += runs[i].n;
		KUNIT_EXPECT_EQ(test, r->free, 0x4000 - total);
		KUNIT_EXPECT_EQ(test, refs_arow_set_bits(r), total);
		KUNIT_ASSERT_EQ(test, refs_arow_count(r, 0x10000 + runs[i].at,
						      runs[i].n, &set), 0);
		KUNIT_EXPECT_EQ(test, set, runs[i].n);
	}
	/* the first byte: bits 0 to 3 and 5 to 14 set, bit 4 clear */
	KUNIT_EXPECT_EQ(test, r->bm[0], 0xEF);
	KUNIT_EXPECT_EQ(test, r->bm[1], 0x7F);
	KUNIT_EXPECT_EQ(test, r->bm[2], 0x00);
	for (i = ARRAY_SIZE(runs); i > 0; i--) {
		KUNIT_ASSERT_EQ(test, refs_arow_clear(r, 0x10000 + runs[i - 1].at,
						      runs[i - 1].n, false, NULL), 0);
		total -= runs[i - 1].n;
		KUNIT_EXPECT_EQ(test, r->free, 0x4000 - total);
		KUNIT_EXPECT_EQ(test, refs_arow_set_bits(r), total);
	}
	/* back to all clear, still a bitmap row (never collapsed) */
	KUNIT_EXPECT_NOT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->free, 0x4000);
	for (i = 0; i < r->bm_len; i++)
		KUNIT_EXPECT_EQ(test, r->bm[i], 0);
	refs_alloc_release(alp);
}

static void map_guards(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;
	u64 set;

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 7, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x4000, 0x4000), 0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x4010, 8, false, NULL), 0);
	memcpy(before, r->bm, sizeof(before));

	/* a cluster already allocated: nothing changes */
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x4014, 8, false, NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x400F, 2, false, NULL), -EINVAL);
	/* a cluster already free (double free) */
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, 0x4008, 8, false, NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, 0x4010, 9, false, NULL), -EINVAL);
	/* outside the row */
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x3FFF, 2, false, NULL), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x7FFF, 2, false, NULL), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x8000, 1, false, NULL), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, ~0ULL, 2, false, NULL), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_arow_count(r, 0x7FFF, 2, &set), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x4000, 0, false, NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, r->free, 0x4000 - 8);
	KUNIT_EXPECT_MEMEQ(test, r->bm, before, sizeof(before));
	/* the last cluster of the row is inside it */
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x7FFF, 1, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, 0x7FFF, 1, false, NULL), 0);
	/* the free count must stay inside the row */
	r->free = 4;
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x5000, 8, false, NULL),
			-REFS_EFSCORRUPTED);
	r->free = 0x4000;
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, 0x4010, 8, false, NULL),
			-REFS_EFSCORRUPTED);
	r->free = 0x4000 - 8;
	/* a pinned row is never changed */
	r->pinned = true;
	KUNIT_EXPECT_EQ(test, refs_arow_set(r, 0x5000, 1, false, NULL), -EPERM);
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, 0x4010, 1, false, NULL), -EPERM);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 1, 0, &set), -EPERM);
	KUNIT_EXPECT_MEMEQ(test, r->bm, before, sizeof(before));
	refs_alloc_release(alp);
}

static void map_find_run(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;
	u64 at;

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x8000, 0x4000), 0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	/* an empty row: the run is at the row start, also from below it */
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 4, 0, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0x8000);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 0x4000, 0x8000, &at), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 0x4001, 0x8000, &at), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 0, 0x8000, &at), -EINVAL);
	/* first fit in the middle: a hole of 3 is skipped for a run of 4 */
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x8000, 10, false, NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x800D, 20, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 3, 0, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0x800A);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 4, 0, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0x8021);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 1, 0x8030, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0x8030);
	/* a run that starts in a byte of 0xFF skip and ends in the next */
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x8021, 0x100, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 8, 0, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0x8121);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x800A, 3, false, NULL), 0);
	/* the end: only the last 3 clusters are free, never across the end */
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x8121, 0x4000 - 0x121 - 3, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 3, 0, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0xBFFD);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 4, 0, &at), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 1, 0xC000, &at), -ENOSPC);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0xBFFD, 3, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 1, 0, &at), -ENOSPC);
	KUNIT_EXPECT_EQ(test, r->free, 0);
	/* a row whose length is not a multiple of 8 */
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_SMALL, 0x24, 0xC), 0);
	r = row(alp, REFS_AT_SMALL, 0);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x24, 9, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 3, 0, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0x2D);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 4, 0, &at), -ENOSPC);
	/* rows without bitmap: all free gives the start, all used none */
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_CONTAINER, 0x1000, 0x100, false),
			0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_CONTAINER, 0x2000, 0x100, true),
			0);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(row(alp, REFS_AT_CONTAINER, 0),
						 0x100, 0, &at), 0);
	KUNIT_EXPECT_EQ(test, at, 0x1000);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(row(alp, REFS_AT_CONTAINER, 0),
						 0x101, 0, &at), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(row(alp, REFS_AT_CONTAINER, 0),
						 4, 0x10FE, &at), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_arow_find_run(row(alp, REFS_AT_CONTAINER, 1),
						 1, 0, &at), -ENOSPC);
	refs_alloc_release(alp);
}

/* T008: a row without bitmap that gets its first allocation */
static void map_first_allocation(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x4000, 0x4000, false),
			0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	r->nc = 0x0;
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x4003, 1, false, NULL), 0);
	/* the fields exactly as the plan says */
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->bmoff, 0x18);
	KUNIT_EXPECT_EQ(test, r->free, 0x3FFF);
	KUNIT_EXPECT_EQ(test, r->fmt, 2);
	KUNIT_EXPECT_EQ(test, r->nc, 0);
	KUNIT_EXPECT_EQ(test, r->bm_len, 2048);
	KUNIT_EXPECT_EQ(test, r->start, 0x4000);
	KUNIT_EXPECT_EQ(test, r->len, 0x4000);
	KUNIT_EXPECT_EQ(test, r->bm[0], 0x08);
	for (i = 1; i < r->bm_len; i++)
		KUNIT_EXPECT_EQ(test, r->bm[i], 0);
	KUNIT_EXPECT_FALSE(test, r->pinned);
	/* fill the row completely: it stays a bitmap row with free 0 */
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x4000, 3, false, NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x4004, 0x4000 - 4, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, r->free, 0);
	KUNIT_EXPECT_NOT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->bmoff, 0x18);
	KUNIT_EXPECT_FALSE(test, refs_arow_is_used(r));
	for (i = 0; i < r->bm_len; i++)
		KUNIT_EXPECT_EQ(test, r->bm[i], 0xFF);
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, 0x4100, 1, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, r->free, 1);
	refs_alloc_release(alp);

	/* the length of the bitmap follows the row length */
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 4, 0x20000, 0x400), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x400, 0x400, false), 0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x400, 1, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, r->bm_len, 128);
	KUNIT_EXPECT_EQ(test, r->fmt, 1);
	refs_alloc_release(alp);
}

static void map_first_allocation_refused(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x40000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0, 0x4000, true), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x4000, 0x30000, false),
			0);
	/* a used row: the cluster is already allocated */
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 5, 1, false), -EINVAL);
	/*
	 * a long all-free row (the rest of the volume) is split on its first
	 * allocation, in the middle: the piece of the container becomes a
	 * bitmap row, the rest stays all free on each side (F-WR-100)
	 */
	r = row(alp, REFS_AT_MEDIUM, 1);
	KUNIT_EXPECT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->free, 0xFFFF);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x10005, 3, false), 0);
	KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 4);
	r = row(alp, REFS_AT_MEDIUM, 1);
	KUNIT_EXPECT_EQ(test, r->start, 0x4000);
	KUNIT_EXPECT_EQ(test, r->len, 0xC000);
	KUNIT_EXPECT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_WHOLE);
	KUNIT_EXPECT_EQ(test, r->free, 0xC000);
	r = row(alp, REFS_AT_MEDIUM, 2);
	KUNIT_EXPECT_EQ(test, r->start, 0x10000);
	KUNIT_EXPECT_EQ(test, r->len, 0x4000);
	KUNIT_EXPECT_NOT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->bmoff, REFS_AROW_BMOFF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->free, 0x4000 - 3);
	KUNIT_EXPECT_EQ(test, r->fmt, 2);
	r = row(alp, REFS_AT_MEDIUM, 3);
	KUNIT_EXPECT_EQ(test, r->start, 0x14000);
	KUNIT_EXPECT_EQ(test, r->len, 0x20000);
	KUNIT_EXPECT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->free, 0xFFFF);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* the first container of the row: no left piece */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4000, 1, true), 0);
	KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 5);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 1)->len, 0x4000);
	KUNIT_EXPECT_NOT_NULL(test, row(alp, REFS_AT_MEDIUM, 1)->bm);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 1)->nc, 1);
	/* the last container of the row: no right piece */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x33FFF, 1, false), 0);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 5)->start, 0x30000);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 5)->len, 0x4000);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* a run over two containers of the row: both pieces split in turn */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x17FFE, 4, false), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* an abort restores the long row, the summary included */
	refs_alloc_release(alp);
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x40000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0, 0x4000, true), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x4000, 0x30000, false), 0);
	fx_sums(alp);
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x10005, 3, false), 0);
	KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 4);
	refs_alloc_abort(alp);
	KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 2);
	r = row(alp, REFS_AT_MEDIUM, 1);
	KUNIT_EXPECT_EQ(test, r->start, 0x4000);
	KUNIT_EXPECT_EQ(test, r->len, 0x30000);
	KUNIT_EXPECT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);
	/* a row not aligned to the container size is not split */
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x40000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x4010, 0x30000, false), 0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4010, 1, false),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_LONG_ROW);
	KUNIT_EXPECT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 1);
	{
		u64 at;

		KUNIT_EXPECT_EQ(test, refs_arow_find_run(r, 1, 0, &at), -ENOSPC);
	}
	refs_alloc_release(alp);
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x40000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x4000, 0x30000, false), 0);
	/* an all-free row cannot be freed again */
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4000, 1, false),
			-EINVAL);
	refs_alloc_release(alp);
}

/*
 * A free into a used row over several containers, as Windows merges full
 * ones on 3.14 (F-WR-139): only the container of the freed clusters gets a
 * bitmap, the rest stays one used row on each side; every row can be written
 * and is valid. With 64 KiB clusters the bitmap of the whole row would
 * have fitted a page.
 */
static void map_free_long_used(struct kunit *test)
{
	static const u32 conts[] = { 0x4000, 0x400 };
	static const u16 ncs[] = { 0, REFS_AROW_NC_USED };
	struct refs_alloc *alp = fx_new(test);
	u32 i;

	for (i = 0; i < 4; i++) {
		u32 cc = conts[i & 1], len, k;
		u16 nc = ncs[i >> 1];
		struct refs_arow *r;
		u8 *val;

		val = kunit_kzalloc(test, 8192, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, val);
		KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 8ULL * cc, cc), 0);
		KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, cc, 6ULL * cc,
					       true), 0);
		row(alp, REFS_AT_MEDIUM, 0)->nc = nc;
		fx_sums(alp);
		/* in the middle, then over the end of one container */
		KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM,
							3 * cc + 5, 2, false), 0);
		KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 3);
		r = row(alp, REFS_AT_MEDIUM, 0);
		KUNIT_EXPECT_EQ(test, r->len, 2 * cc);
		KUNIT_EXPECT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->free, 0);
		KUNIT_EXPECT_EQ(test, r->nc, nc);
		r = row(alp, REFS_AT_MEDIUM, 1);
		KUNIT_EXPECT_EQ(test, r->start, 3 * cc);
		KUNIT_EXPECT_EQ(test, r->len, cc);
		KUNIT_EXPECT_NOT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->free, 2);
		r = row(alp, REFS_AT_MEDIUM, 2);
		KUNIT_EXPECT_EQ(test, r->start, 4 * cc);
		KUNIT_EXPECT_EQ(test, r->len, 3 * cc);
		KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_WHOLE);
		KUNIT_EXPECT_EQ(test, r->free, 0);
		KUNIT_EXPECT_EQ(test, r->nc, nc);
		KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM,
							6 * cc - 2, 4, false), 0);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 5);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, 6);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		for (k = 0; k < alp->t[REFS_AT_MEDIUM].n; k++) {
			r = row(alp, REFS_AT_MEDIUM, k);
			KUNIT_EXPECT_EQ(test, refs_arow_encode(r, val, 8192, &len),
					0);
			KUNIT_EXPECT_TRUE(test, !r->bm || r->len == cc);
		}
		/* taken back whole by an abort */
		KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
		KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 2 * cc,
							1, false), 0);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 6);
		refs_alloc_abort(alp);
		KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 5);
		KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 0)->len, 2 * cc);
		/* a count that does not say whose clusters it counts: refused */
		row(alp, REFS_AT_MEDIUM, 0)->nc = 7;
		KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, cc, 1,
							false), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_FREE_USED);
		/* the first and the last container, and one freed whole */
		refs_alloc_release(alp);
		KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 8ULL * cc, cc), 0);
		KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, cc, 6ULL * cc,
					       true), 0);
		row(alp, REFS_AT_MEDIUM, 0)->nc = nc;
		fx_sums(alp);
		KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, cc, 1,
							false), 0);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 2);
		KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM,
							7 * cc - 1, 1, false), 0);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 3);
		KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 4 * cc,
							cc, false), 0);
		KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 5);
		r = row(alp, REFS_AT_MEDIUM, 2);
		KUNIT_EXPECT_EQ(test, r->start, 4 * cc);
		KUNIT_EXPECT_EQ(test, r->len, cc);
		KUNIT_EXPECT_EQ(test, r->free, cc);
		KUNIT_EXPECT_EQ(test, r->nc, 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		refs_alloc_release(alp);
	}
}

/*
 * A page freed in a container full of pages, +0x16 0xFFFF (F-WR-139, F-WR-140):
 * the bitmap row counts the pages that are left
 */
static void map_free_full_meta(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x4000, 0xC000, true),
			0);
	fx_sums(alp);
	alp->sum[REFS_AT_MEDIUM].meta = 0xC000;
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 0)->nc, REFS_AROW_NC_USED);
	/* the middle one of three merged containers */
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x8100, 4, true),
			0);
	KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 3);
	r = row(alp, REFS_AT_MEDIUM, 1);
	KUNIT_EXPECT_NOT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->free, 4);
	KUNIT_EXPECT_EQ(test, r->nc, 0x4000 - 4);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 0)->nc, REFS_AROW_NC_USED);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 2)->nc, REFS_AROW_NC_USED);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].meta, 0xC000 - 4);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);
}

/*
 * +0x16 counts file data too, as on a part that 2.0.0-beta2 to beta9 marked
 * with 0xFFFF and Windows freed something in: freeing data keeps it within the
 * set bits, and an undo brings the old count back
 */
static void map_free_counted_data(struct kunit *test)
{
	struct refs_alloc *alp = kunit_kzalloc(test, sizeof(*alp), GFP_KERNEL);
	struct refs_arow *r;

	KUNIT_ASSERT_NOT_NULL(test, alp);
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 7, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x8000, 0x4000), 0);
	fx_sums(alp);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x8000, 0x100,
					      false), 0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	r->nc = 0x100;
	KUNIT_ASSERT_EQ(test, refs_alloc_check(alp, NULL), 0);

	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x8010, 0x20,
						false), 0);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 0)->nc, 0xE0);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_abort(alp);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 0)->nc, 0x100);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);

	/* a count that is right stays as it is */
	row(alp, REFS_AT_MEDIUM, 0)->nc = 0x40;
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x8010, 0x20,
						false), 0);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 0)->nc, 0x40);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);
}

/*
 * T009, Q-115 G-25: a free into a used row without bitmap turns it into a
 * bitmap row in place (+0x16 kept, 0xFFFF becomes 0); a free into a 3.4
 * range with no 0x21 row adds a bitmap row for the container (+0x16 the
 * clock of the commit's checkpoint); table 0x20 rows and overlapped 3.4
 * ranges stay refused
 */
static void map_free_unknown_states(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;
	u64 set;

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x4000, 0x4000, true),
			0);
	/* a used row of the format-time container: +0x16 its metadata */
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x8000, 0x4000, true),
			0);
	row(alp, REFS_AT_MEDIUM, 1)->nc = 0x7C;
	fx_sums(alp);
	alp->sum[REFS_AT_MEDIUM].meta = 0x7C;
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4100, 4, false),
			0);
	r = row(alp, REFS_AT_MEDIUM, 0);
	KUNIT_ASSERT_NOT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->start, 0x4000);
	KUNIT_EXPECT_EQ(test, r->len, 0x4000);
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->bmoff, REFS_AROW_BMOFF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->free, 4);
	KUNIT_EXPECT_EQ(test, r->nc, 0);
	KUNIT_EXPECT_EQ(test, refs_arow_count(r, 0x4000, 0x4000, &set), 0);
	KUNIT_EXPECT_EQ(test, set, 0x4000 - 4);
	KUNIT_EXPECT_EQ(test, refs_arow_count(r, 0x4100, 4, &set), 0);
	KUNIT_EXPECT_EQ(test, set, 0);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, 4);
	/* a metadata page freed in the format-time container: +0x16 counts */
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x8010, 2, true),
			0);
	r = row(alp, REFS_AT_MEDIUM, 1);
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->free, 2);
	KUNIT_EXPECT_EQ(test, r->nc, 0x7C - 2);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, 6);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* a failed free in an open transaction takes the expansion back */
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0xC000, 0x4000, true),
			0);
	fx_sums(alp);
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_EXPECT_NE(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0xFFFE, 4, false),
			0);
	r = row(alp, REFS_AT_MEDIUM, 2);
	KUNIT_EXPECT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_WHOLE);
	KUNIT_EXPECT_EQ(test, r->nc, REFS_AROW_NC_USED);
	refs_alloc_commit(alp);
	/* table 0x20: still refused */
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_CONTAINER, 0x10000, 0x4000,
				       true), 0);
	fx_sums(alp);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_CONTAINER, 0x10100, 4,
						false), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_FREE_USED);
	KUNIT_EXPECT_NOT_NULL(test, refs_alloc_qtext(alp->why));
	KUNIT_EXPECT_FALSE(test, alp->txn.active);
	refs_alloc_release(alp);

	/* 3.4: a range with no 0x21 row is allocated (F-WR-100) */
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 4, 0x20000, 0x4000), 0);
	alp->clock = 0x52;
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x8000, 0x4000), 0);
	fx_sums(alp);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x100, 4, false),
			0);
	KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 2);
	r = row(alp, REFS_AT_MEDIUM, 0);
	KUNIT_ASSERT_NOT_NULL(test, r->bm);
	KUNIT_EXPECT_EQ(test, r->start, 0);
	KUNIT_EXPECT_EQ(test, r->len, 0x4000);
	KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->bmoff, REFS_AROW_BMOFF_BITMAP);
	KUNIT_EXPECT_EQ(test, r->fmt, 1);
	KUNIT_EXPECT_EQ(test, r->free, 4);
	KUNIT_EXPECT_EQ(test, r->nc, 0x53);
	KUNIT_EXPECT_EQ(test, r->bm_len, 2048);
	KUNIT_EXPECT_EQ(test, refs_arow_count(r, 0, 0x4000, &set), 0);
	KUNIT_EXPECT_EQ(test, set, 0x4000 - 4);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, 0x4000 + 4);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* a clear across a bitmap row and the rowless range behind it */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0xBFFC, 4, false), 0);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0xBFFC, 8, false),
			0);
	KUNIT_ASSERT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 3);
	r = row(alp, REFS_AT_MEDIUM, 2);
	KUNIT_EXPECT_EQ(test, r->start, 0xC000);
	KUNIT_EXPECT_EQ(test, r->free, 4);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 1)->free, 0x4000);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, 0x4000 + 8);
	/* setting a rowless range is a double allocation */
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x10100, 4, false),
			-EINVAL);
	refs_alloc_release(alp);

	/* 3.4: a short row in the container's range: refused, nothing changed */
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 4, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x4000, 0x100), 0);
	fx_sums(alp);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x5000, 4, false),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_FREE_ROWLESS);
	KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 1);
	KUNIT_EXPECT_EQ(test, alp->txn.n, 0);
	refs_alloc_release(alp);

	/* 3.7: a gap in the rows is damage, not "allocated" */
	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 7, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x8000, 0x4000), 0);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x100, 4, false),
			-ENOENT);
	KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_NONE);
	refs_alloc_release(alp);
}

/* T010: lookup at row edges and in gaps, overlapping rows refused */
static void map_tables(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_atable *t;
	struct refs_arow r = {};

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 4, 0x40000, 0x4000), 0);
	/* inserted out of order, 3.4 style with gaps */
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x8000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x10000, 0x8000, false),
			0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x4000, 0x4000), 0);
	t = &alp->t[REFS_AT_MEDIUM];
	KUNIT_ASSERT_EQ(test, t->n, 4);
	KUNIT_EXPECT_EQ(test, t->rows[0].start, 0);
	KUNIT_EXPECT_EQ(test, t->rows[1].start, 0x4000);
	KUNIT_EXPECT_EQ(test, t->rows[2].start, 0x8000);
	KUNIT_EXPECT_EQ(test, t->rows[3].start, 0x10000);
	expect_clean(test, alp);
	/* edges: first and last cluster of each row */
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0x3FFF), 0);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0x4000), 1);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0xBFFF), 2);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0x10000), 3);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0x17FFF), 3);
	/* gaps and beyond the last row */
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0xC000), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0xFFFF), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0x18000), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, ~0ULL), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_atable_lower(t, 0xC000), 3);
	KUNIT_EXPECT_EQ(test, refs_atable_lower(t, 0x18000), 4);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(&alp->t[REFS_AT_SMALL], 0), -ENOENT);

	/* overlap with the row before, inside, after, spanning, and equal */
	r.table = REFS_AT_MEDIUM;
	r.len = 0x100;
	r.free = 0x100;
	r.flags = REFS_AF_WHOLE;
	r.fmt = 1;
	r.start = 0x3F80;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EEXIST);
	r.start = 0x4100;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EEXIST);
	r.start = 0xBF80;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EEXIST);
	r.start = 0xFF80;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EEXIST);
	r.start = 0x3000;
	r.len = 0x20000;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EEXIST);
	r.start = 0;
	r.len = 0x4000;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EEXIST);
	/* bad rows: wrong table, empty, overflow, bitmap offset without bitmap */
	r.start = 0xC000;
	r.len = 0x100;
	r.table = REFS_AT_SMALL;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	r.table = REFS_AT_MEDIUM;
	r.len = 0;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	r.len = 10;
	r.start = ~0ULL - 3;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	r.start = 0xC000;
	r.len = 0x100;
	r.bmoff = 0x18;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	r.bmoff = 0;
	KUNIT_EXPECT_EQ(test, t->n, 4);
	/* the gap takes a row that fits, also exactly */
	r.start = 0xC000;
	r.len = 0x4000;
	r.free = 0x4000;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), 0);
	KUNIT_EXPECT_EQ(test, t->n, 5);
	KUNIT_EXPECT_EQ(test, refs_atable_lookup(t, 0xFFFF), 3);
	expect_clean(test, alp);

	/* replace: same key only */
	memset(&r, 0, sizeof(r));
	r.table = REFS_AT_MEDIUM;
	r.start = 0xC000;
	r.len = 0x4000;
	r.free = 0;
	r.flags = REFS_AF_WHOLE;
	r.fmt = 1;
	r.nc = 5;
	KUNIT_EXPECT_EQ(test, refs_atable_replace(alp, REFS_AT_MEDIUM, &r), 0);
	KUNIT_EXPECT_TRUE(test, refs_arow_is_used(&t->rows[3]));
	KUNIT_EXPECT_EQ(test, t->rows[3].nc, 5);
	r.start = 0xC001;
	r.table = REFS_AT_MEDIUM;
	r.len = 0x4000;
	KUNIT_EXPECT_EQ(test, refs_atable_replace(alp, REFS_AT_MEDIUM, &r), -ENOENT);
	r.start = 0x20000;
	KUNIT_EXPECT_EQ(test, refs_atable_replace(alp, REFS_AT_MEDIUM, &r), -ENOENT);
	r.start = 0xC000;
	r.len = 0x2000;
	KUNIT_EXPECT_EQ(test, refs_atable_replace(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	r.len = 0x4000;
	r.table = REFS_AT_SMALL;
	KUNIT_EXPECT_EQ(test, refs_atable_replace(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	KUNIT_EXPECT_EQ(test, t->n, 5);
	refs_alloc_release(alp);
}

/* A run over two rows, taken and given back, summaries following */
static void map_across_rows(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_atable *t;

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 14), 0);
	t = &alp->t[REFS_AT_MEDIUM];
	/* rows[1] ends at 0x8000, rows[2] (all free, no bitmap) starts there */
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x7FFE, 2, false), 0);
	KUNIT_EXPECT_EQ(test, t->rows[1].free, 0x4000 - 8 - 2);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x7FFE, 2, false), 0);
	KUNIT_EXPECT_EQ(test, t->rows[1].free, 0x4000 - 8);
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x7FFE, 4, false), 0);
	KUNIT_EXPECT_EQ(test, t->rows[1].free, 0x4000 - 8 - 2);
	KUNIT_EXPECT_EQ(test, t->rows[2].free, 0x4000 - 2);
	KUNIT_EXPECT_NOT_NULL(test, t->rows[2].bm);
	expect_clean(test, alp);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x7FFE, 4, false), 0);
	expect_clean(test, alp);

	/* failure midway: the second part is already allocated */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0xC004, 1, false), 0);
	{
		u64 free_before = alp->sum[REFS_AT_MEDIUM].free;

		KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0xBFFE, 8, false),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, t->rows[3].free, 0x4000 - 3 - 1);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, free_before);
		KUNIT_EXPECT_FALSE(test, alp->txn.active);
		KUNIT_EXPECT_EQ(test, alp->txn.n, 0);
	}
	/* outside the volume and empty runs */
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x1FFFF, 2, false),
			-ERANGE);
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x10, 0, false), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, 5, 0x10, 1, false), -ERANGE);
	expect_clean(test, alp);
	refs_alloc_release(alp);
}

/* The summary free count follows 0x21 and 0x20, table 0x22's stays (H) */
static void map_summaries(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 7), 0);
	alp->sum[REFS_AT_SMALL].have = true;
	alp->sum[REFS_AT_SMALL].free = 0x4000;
	alp->sum[REFS_AT_SMALL].total = 0x400C;
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4100, 10, false), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_CONTAINER, 0x18000, 4, false), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_SMALL, 0x24, 4, false), 0);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_SMALL].free, 0x4000);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_SMALL].total, 0x400C);
	expect_clean(test, alp);
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4100, 10, false), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_CONTAINER, 0x18000, 4, false),
			0);
	expect_clean(test, alp);
	/* rows entering and leaving: the summaries follow */
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_CONTAINER, 0x20000, 0x100, false),
			0);
	expect_clean(test, alp);
	{
		struct refs_arow r = {};

		r.bm_len = refs_arow_bm_bytes(0x4000);
		r.bm = refs_zalloc(r.bm_len);
		KUNIT_ASSERT_NOT_NULL(test, r.bm);
		r.start = 0;
		r.len = 0x4000;
		r.free = 0x4000;
		r.flags = REFS_AF_BITMAP;
		r.bmoff = REFS_AROW_BMOFF_BITMAP;
		r.fmt = 2;
		r.table = REFS_AT_MEDIUM;
		KUNIT_ASSERT_EQ(test, refs_atable_replace(alp, REFS_AT_MEDIUM, &r), 0);
	}
	expect_clean(test, alp);
	/* a summary that disagrees with its rows: the call fails, nothing moves */
	alp->sum[REFS_AT_MEDIUM].free = 3;
	{
		memcpy(save, alp->t[REFS_AT_MEDIUM].rows[3].bm, sizeof(save));
		KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0xD000, 8, false),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_MEMEQ(test, alp->t[REFS_AT_MEDIUM].rows[3].bm, save,
				   sizeof(save));
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, 3);
	}
	refs_alloc_release(alp);
}

/* +0x16 follows the metadata clusters of a row of format 2 (D, F-WR-016) */
static void map_metadata_counter(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow *r;

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 14), 0);
	r = row(alp, REFS_AT_MEDIUM, 1);
	KUNIT_EXPECT_EQ(test, r->nc, 8);
	/* metadata counts, data does not */
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x5000, 10, true, NULL), 0);
	KUNIT_EXPECT_EQ(test, r->nc, 18);
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x6000, 5, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, r->nc, 18);
	KUNIT_ASSERT_EQ(test, refs_arow_clear(r, 0x5000, 4, true, NULL), 0);
	KUNIT_EXPECT_EQ(test, r->nc, 14);
	KUNIT_ASSERT_EQ(test, refs_arow_clear(r, 0x6000, 5, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, r->nc, 14);
	/* more metadata freed than the row holds: refused, nothing changes */
	KUNIT_ASSERT_EQ(test, refs_arow_set(r, 0x7000, 20, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_clear(r, 0x7000, 20, true, NULL),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, r->nc, 14);
	KUNIT_EXPECT_EQ(test, r->free, 0x4000 - 8 - 6 - 20);
	KUNIT_ASSERT_EQ(test, refs_arow_clear(r, 0x7000, 20, false, NULL), 0);
	/* the row calls left the summaries behind: take them from the rows */
	fx_sums(alp);
	alp->sum[REFS_AT_MEDIUM].meta = 14;
	/* the table call: freeing metadata keeps the check true (nc <= set) */
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x5004, 6, true),
			0);
	KUNIT_EXPECT_EQ(test, r->nc, 8);
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4010, 8, true),
			0);
	KUNIT_EXPECT_EQ(test, r->nc, 0);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].meta, 0);
	/*
	 * the same free as data would leave nc above the set bits: it is cut to
	 * them, as Windows does (F-WR-140 (b)); the summary keeps its count
	 */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4010, 8, true),
			0);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].meta, 8);
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4010, 8, false),
			0);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 1)->nc, 0);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 1)->free, 0x4000);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].meta, 8);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_abort(alp);
	r = row(alp, REFS_AT_MEDIUM, 1);
	KUNIT_EXPECT_EQ(test, r->nc, 8);
	KUNIT_EXPECT_EQ(test, r->free, 0x4000 - 8);
	expect_clean(test, alp);
	/* a metadata free that the summary cannot take */
	alp->sum[REFS_AT_MEDIUM].meta = 3;
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4010, 8, true),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, r->nc, 8);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].meta, 3);
	refs_alloc_release(alp);

	/* the first allocation in an all-free row, then an abort */
	KUNIT_ASSERT_EQ(test, fx_volume(alp, 14), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x8000, 4, true), 0);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 2)->nc, 4);
	refs_alloc_abort(alp);
	KUNIT_EXPECT_NULL(test, row(alp, REFS_AT_MEDIUM, 2)->bm);
	KUNIT_EXPECT_EQ(test, row(alp, REFS_AT_MEDIUM, 2)->nc, 0);
	refs_alloc_release(alp);

	/* format 1 (3.4, and tables 0x20 and 0x22): +0x16 is left as found */
	KUNIT_ASSERT_EQ(test, fx_volume(alp, 4), 0);
	r = row(alp, REFS_AT_MEDIUM, 1);
	r->nc = 0xA;
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x5000, 4, true), 0);
	KUNIT_EXPECT_EQ(test, r->nc, 0xA);
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x5000, 4, true),
			0);
	KUNIT_EXPECT_EQ(test, r->nc, 0xA);
	refs_alloc_release(alp);
}

/* Rows inserted or replaced with a bitmap shorter than their length */
static void map_short_bitmap_rows(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow r = {};

	KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 14, 0x20000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0, 0x4000), 0);
	r.bm_len = 2047;
	r.bm = refs_zalloc(r.bm_len);
	KUNIT_ASSERT_NOT_NULL(test, r.bm);
	r.start = 0x4000;
	r.len = 0x4000;
	r.free = 0x4000;
	r.flags = REFS_AF_BITMAP;
	r.bmoff = REFS_AROW_BMOFF_BITMAP;
	r.fmt = 2;
	r.table = REFS_AT_MEDIUM;
	KUNIT_EXPECT_EQ(test, refs_atable_insert(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	r.start = 0;
	KUNIT_EXPECT_EQ(test, refs_atable_replace(alp, REFS_AT_MEDIUM, &r), -EINVAL);
	KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 1);
	refs_free(r.bm);
	refs_alloc_release(alp);
}

static struct kunit_case refs_alloc_map_test_cases[] = {
	KUNIT_CASE(map_set_clear),
	KUNIT_CASE(map_guards),
	KUNIT_CASE(map_find_run),
	KUNIT_CASE(map_first_allocation),
	KUNIT_CASE(map_first_allocation_refused),
	KUNIT_CASE(map_free_long_used),
	KUNIT_CASE(map_free_full_meta),
	KUNIT_CASE(map_free_counted_data),
	KUNIT_CASE(map_free_unknown_states),
	KUNIT_CASE(map_tables),
	KUNIT_CASE(map_across_rows),
	KUNIT_CASE(map_summaries),
	KUNIT_CASE(map_metadata_counter),
	KUNIT_CASE(map_short_bitmap_rows),
	{}
};

static struct kunit_suite refs_alloc_map_test_suite = {
	.name = "refs_alloc_map",
	.test_cases = refs_alloc_map_test_cases,
};

kunit_test_suite(refs_alloc_map_test_suite);
