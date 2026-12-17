// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_tx_test.c - KUnit tests for the undo log and the self check of
 * the allocator (spec 031 T011, T012): random operations then abort leave
 * every row byte identical, and every invariant the check knows is reported
 * when it is broken. Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "refs_alloc_fix.h"

#define SERMAX	(96 * 1024)

/* All rows of all tables and the summaries as bytes, for comparing states */
static u32 ser(const struct refs_alloc *al, u8 *buf)
{
	u32 t, i, off = 0, len;

	for (t = 0; t < REFS_AT_COUNT; t++) {
		for (i = 0; i < al->t[t].n; i++) {
			const struct refs_arow *r = &al->t[t].rows[i];

			buf[off++] = (u8)t;
			if (refs_arow_encode(r, buf + off, SERMAX - off, &len))
				return 0;
			off += len;
			buf[off++] = r->pinned;
		}
		buf[off++] = 0xEE;
	}
	memcpy(buf + off, al->sum, sizeof(al->sum));
	return off + sizeof(al->sum);
}

static u64 rnd(u64 *s)
{
	*s ^= *s << 13;
	*s ^= *s >> 7;
	*s ^= *s << 17;
	return *s;
}

/* One random operation; the result is not checked, a failure is part of it */
static void random_op(struct refs_alloc *al, u64 *seed, u64 *runs, u32 *nruns)
{
	enum refs_atab tbl = rnd(seed) % 3 ? REFS_AT_MEDIUM : REFS_AT_CONTAINER;
	u64 base = tbl == REFS_AT_MEDIUM ? 0x4000 : 0x18000;
	u32 n = 1 + rnd(seed) % 40;
	u64 lcn = base + rnd(seed) % (tbl == REFS_AT_MEDIUM ? 0xC000 : 0x8000);

	switch (rnd(seed) % 6) {
	case 0:
	case 1:
		if (!refs_atable_set(al, tbl, lcn, n, false) && *nruns < 32) {
			runs[2 * *nruns] = tbl;
			runs[2 * *nruns + 1] = lcn << 8 | n;
			(*nruns)++;
		}
		break;
	case 2:
		if (*nruns) {
			u32 k = rnd(seed) % *nruns;

			refs_atable_clear(al, runs[2 * k],
					  runs[2 * k + 1] >> 8,
					  runs[2 * k + 1] & 0xFF, false);
		}
		break;
	case 3:
		refs_atable_clear(al, tbl, lcn, n, false);
		break;
	case 4: {
		/* a new small row, or a duplicate that is refused */
		if (fx_bitmap(al, REFS_AT_SMALL, 0x100 + 0x40 * (rnd(seed) % 8),
			      0x10) == -ENOMEM)
			break;
		break;
	}
	default: {
		/* replace the used row at 0 with a fresh bitmap row */
		struct refs_arow r = {};

		r.bm_len = refs_arow_bm_bytes(0x4000);
		r.bm = refs_zalloc(r.bm_len);
		if (!r.bm)
			break;
		r.start = 0;
		r.len = 0x4000;
		r.free = 0x4000;
		r.flags = REFS_AF_BITMAP;
		r.bmoff = REFS_AROW_BMOFF_BITMAP;
		r.fmt = refs_arow_fmt(al->minor, REFS_AT_MEDIUM);
		r.table = REFS_AT_MEDIUM;
		if (refs_atable_replace(al, REFS_AT_MEDIUM, &r))
			refs_arow_release(&r);
		break;
	}
	}
}

/* T011: random operations in a transaction, abort, rows byte identical */
static void tx_abort_restores(struct kunit *test)
{
	static const unsigned int minors[] = { 4, 7, 14 };
	u8 *a = refs_zalloc(SERMAX), *b = refs_zalloc(SERMAX);
	u32 m, round, i, la, lb;

	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	for (m = 0; m < ARRAY_SIZE(minors); m++) {
		for (round = 0; round < 12; round++) {
			struct refs_alloc *alp = fx_new(test);
			u64 seed = 0x9E3779B97F4A7C15ULL + 977 * round + m;
			u64 runs[64];
			u32 nruns = 0;

			KUNIT_ASSERT_EQ(test, fx_volume(alp, minors[m]), 0);
			la = ser(alp, a);
			KUNIT_ASSERT_TRUE(test, la > 0);
			KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
			KUNIT_EXPECT_EQ(test, refs_alloc_begin(alp), -EBUSY);
			for (i = 0; i < 300; i++)
				random_op(alp, &seed, runs, &nruns);
			KUNIT_EXPECT_GT(test, alp->txn.n, 0);
			KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
			refs_alloc_abort(alp);
			KUNIT_EXPECT_FALSE(test, alp->txn.active);
			KUNIT_EXPECT_EQ(test, alp->txn.n, 0);
			lb = ser(alp, b);
			KUNIT_ASSERT_EQ(test, lb, la);
			KUNIT_EXPECT_MEMEQ(test, a, b, la);
			KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);

			/* commit keeps, a second abort goes back to the commit */
			nruns = 0;
			KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
			for (i = 0; i < 100; i++)
				random_op(alp, &seed, runs, &nruns);
			refs_alloc_commit(alp);
			KUNIT_EXPECT_FALSE(test, alp->txn.active);
			la = ser(alp, a);
			KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
			for (i = 0; i < 100; i++)
				random_op(alp, &seed, runs, &nruns);
			refs_alloc_abort(alp);
			lb = ser(alp, b);
			KUNIT_ASSERT_EQ(test, lb, la);
			KUNIT_EXPECT_MEMEQ(test, a, b, la);
			refs_alloc_release(alp);
		}
	}
	refs_free(a);
	refs_free(b);
}

/* A call that fails midway inside a transaction leaves no trace of itself */
static void tx_failed_call_midway(struct kunit *test)
{
	u8 *a = refs_zalloc(SERMAX), *b = refs_zalloc(SERMAX);
	struct refs_alloc *alp = fx_new(test);
	u32 la, mark;

	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_EQ(test, fx_volume(alp, 7), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4100, 4, false), 0);
	mark = refs_atxn_mark(alp);
	la = ser(alp, a);
	/* rows[1] ends at 0x8000, rows[2] is all free: the run touches it */
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x7FF0, 0x20, false), 0);
	refs_atxn_rollback(alp, mark);
	KUNIT_EXPECT_EQ(test, refs_atxn_mark(alp), mark);
	/* the rollback restored the bits and the touched row; summaries are the
	 * caller's, so compare the rows only
	 */
	alp->sum[REFS_AT_MEDIUM].free += 0x20;
	KUNIT_EXPECT_EQ(test, ser(alp, b), la);
	KUNIT_EXPECT_MEMEQ(test, a, b, la);
	/* a failing call: the double allocation of a cluster after a good part */
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x7FF0, 0x20, false), 0);
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x7FE0, 0x20, false),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_abort(alp);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	KUNIT_EXPECT_NULL(test, alp->t[REFS_AT_MEDIUM].rows[2].bm);
	refs_alloc_release(alp);
	refs_free(a);
	refs_free(b);
}

/* The places a transaction took itself, from the log */
static void tx_took(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 14), 0);
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 4));
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 4));
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x5000, 4, false), 0);
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 4));
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5001, 2));
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 5));
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_CONTAINER, 0x5000, 4));
	/* a cluster of the base state (set before the transaction) is not ours */
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x4010, 1));
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x5001, 1, false), 0);
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 4));
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5002, 2));
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x5001, 1, false), 0);
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 4));
	refs_alloc_commit(alp);
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 4));
	refs_alloc_release(alp);
}

static void expect_code(struct kunit *test, const struct refs_alloc *al,
			enum refs_ack code, enum refs_atab tbl)
{
	struct refs_acheck rep = { .code = REFS_ACK_OK };

	KUNIT_EXPECT_EQ(test, refs_alloc_check(al, &rep), -REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, rep.code, code);
	KUNIT_EXPECT_EQ(test, rep.table, tbl);
	KUNIT_EXPECT_NOT_NULL(test, refs_acheck_text(rep.code));
}

/* T012: each broken invariant is reported, and the good state is clean */
static void chk_invariants(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_atable *t;
	struct refs_arow tmp;
	u16 keep16;
	u64 keep64;
	u32 keep32;
	u8 *keepp;

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 7), 0);
	t = &alp->t[REFS_AT_MEDIUM];
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);

	/* the free count against the bits */
	keep16 = t->rows[1].free;
	t->rows[1].free++;
	expect_code(test, alp, REFS_ACK_FREE, REFS_AT_MEDIUM);
	t->rows[1].free = keep16;
	/* and without bitmap: neither 0 nor the length */
	t->rows[2].free = 5;
	expect_code(test, alp, REFS_ACK_FREE, REFS_AT_MEDIUM);
	t->rows[2].free = 0x4000;
	/* the bitmap */
	t->rows[1].bmoff = 0;
	expect_code(test, alp, REFS_ACK_BITMAP, REFS_AT_MEDIUM);
	t->rows[1].bmoff = 0x18;
	keep32 = t->rows[1].bm_len;
	t->rows[1].bm_len = 100;
	expect_code(test, alp, REFS_ACK_BITMAP, REFS_AT_MEDIUM);
	t->rows[1].bm_len = keep32;
	keepp = t->rows[1].bm;
	t->rows[1].bm = NULL;
	expect_code(test, alp, REFS_ACK_BITMAP, REFS_AT_MEDIUM);
	t->rows[1].bm = keepp;
	keep64 = t->rows[1].len;
	t->rows[1].len = 0;
	expect_code(test, alp, REFS_ACK_BITMAP, REFS_AT_MEDIUM);
	t->rows[1].len = keep64;
	/* +0x16 above the set bits (fmt 2) */
	keep16 = t->rows[1].nc;
	t->rows[1].nc = 9;
	expect_code(test, alp, REFS_ACK_NC, REFS_AT_MEDIUM);
	t->rows[1].nc = 8;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	t->rows[1].nc = keep16;
	/* order and overlap */
	tmp = t->rows[0];
	t->rows[0] = t->rows[1];
	t->rows[1] = tmp;
	expect_code(test, alp, REFS_ACK_ORDER, REFS_AT_MEDIUM);
	tmp = t->rows[0];
	t->rows[0] = t->rows[1];
	t->rows[1] = tmp;
	keep64 = t->rows[2].start;
	t->rows[2].start = 0x7000;
	expect_code(test, alp, REFS_ACK_OVERLAP, REFS_AT_MEDIUM);
	t->rows[2].start = keep64;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* the same in table 0x20 and 0x22 */
	alp->t[REFS_AT_CONTAINER].rows[1].start = 0x19000;
	expect_code(test, alp, REFS_ACK_OVERLAP, REFS_AT_CONTAINER);
	alp->t[REFS_AT_CONTAINER].rows[1].start = 0x1C000;
	alp->t[REFS_AT_SMALL].rows[0].free = 1;
	expect_code(test, alp, REFS_ACK_FREE, REFS_AT_SMALL);
	alp->t[REFS_AT_SMALL].rows[0].free = 0xC;

	/* the summaries of 0x21 and 0x20; table 0x22's is never checked */
	alp->sum[REFS_AT_MEDIUM].total++;
	expect_code(test, alp, REFS_ACK_SUM_TOTAL, REFS_AT_MEDIUM);
	alp->sum[REFS_AT_MEDIUM].total--;
	alp->sum[REFS_AT_MEDIUM].free--;
	expect_code(test, alp, REFS_ACK_SUM_FREE, REFS_AT_MEDIUM);
	alp->sum[REFS_AT_MEDIUM].free++;
	alp->sum[REFS_AT_CONTAINER].total += 4;
	expect_code(test, alp, REFS_ACK_SUM_TOTAL, REFS_AT_CONTAINER);
	alp->sum[REFS_AT_CONTAINER].total -= 4;
	alp->sum[REFS_AT_CONTAINER].free += 4;
	expect_code(test, alp, REFS_ACK_SUM_FREE, REFS_AT_CONTAINER);
	alp->sum[REFS_AT_CONTAINER].free -= 4;
	alp->sum[REFS_AT_SMALL].have = true;
	alp->sum[REFS_AT_SMALL].free = 0x4000;
	alp->sum[REFS_AT_SMALL].total = 0x400C;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	alp->sum[REFS_AT_MEDIUM].have = false;
	alp->sum[REFS_AT_MEDIUM].free = 7;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	alp->sum[REFS_AT_MEDIUM].have = true;
	fx_sums(alp);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);

	/* the hold list: unsorted, overlapping, an empty run */
	alp->hold.runs = refs_zalloc(3 * sizeof(*alp->hold.runs));
	KUNIT_ASSERT_NOT_NULL(test, alp->hold.runs);
	alp->hold.cap = 3;
	alp->hold.n = 3;
	alp->hold.runs[0] = (struct refs_hold_run){ 0x100, 4, 1 };
	alp->hold.runs[1] = (struct refs_hold_run){ 0x104, 4, 1 };
	alp->hold.runs[2] = (struct refs_hold_run){ 0x200, 8, 2 };
	alp->hold.total = 16;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* the running sum must match the runs */
	alp->hold.total = 17;
	expect_code(test, alp, REFS_ACK_HOLD, REFS_AT_COUNT);
	alp->hold.total = 16;
	alp->hold.runs[1].start = 0x102;
	expect_code(test, alp, REFS_ACK_HOLD, REFS_AT_COUNT);
	alp->hold.runs[1].start = 0x104;
	alp->hold.runs[2].start = 0x50;
	expect_code(test, alp, REFS_ACK_HOLD, REFS_AT_COUNT);
	alp->hold.runs[2].start = 0x200;
	alp->hold.runs[2].len = 0;
	alp->hold.total = 8;
	expect_code(test, alp, REFS_ACK_HOLD, REFS_AT_COUNT);
	alp->hold.runs[2].len = 8;
	alp->hold.total = 16;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);
}

/* The container counters are live on 3.4 only (F-WR-019, F-WR-078) */
static void chk_container_counters(struct kunit *test)
{
	static const struct refs_acont good[2] = {
		{ .start = 0x4000, .len = 0x4000, .alloc = 8, .meta = 2,
		  .live = true },
		{ .start = 0xC000, .len = 0x4000, .alloc = 3, .meta = 3,
		  .live = true },
	};
	struct refs_alloc *alp = fx_new(test);

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 4), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(alp, good, 2), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	alp->cont[0].alloc = 9;
	expect_code(test, alp, REFS_ACK_CONT, REFS_AT_MEDIUM);
	alp->cont[0].alloc = 8;
	alp->cont[1].meta = 4;
	expect_code(test, alp, REFS_ACK_CONT, REFS_AT_MEDIUM);
	alp->cont[1].meta = 3;
	/* a container that is not live is not checked */
	alp->cont[0].alloc = 99;
	alp->cont[0].live = false;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	alp->cont[0].live = true;
	alp->cont[0].alloc = 8;
	/* the counters follow the bits when the allocator changes them */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4100, 2, false), 0);
	KUNIT_EXPECT_EQ(test, alp->cont[0].alloc, 10);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4100, 2, false), 0);
	KUNIT_EXPECT_EQ(test, alp->cont[0].alloc, 8);
	KUNIT_EXPECT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4010, 1, false), -EINVAL);
	refs_alloc_abort(alp);
	KUNIT_EXPECT_EQ(test, alp->cont[0].alloc, 10);
	KUNIT_EXPECT_EQ(test, alp->cont[1].alloc, 3);
	refs_alloc_release(alp);

	/* 3.7: the counters are all-ones and never checked */
	KUNIT_ASSERT_EQ(test, fx_volume(alp, 7), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(alp, good, 2), 0);
	alp->cont[0].alloc = 1234;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_set_conts(alp, NULL, 0), 0);
	KUNIT_EXPECT_EQ(test, alp->ncont, 0);
	refs_alloc_release(alp);
}

/* The 3.4 +0x20 rule on used rows, rows without a row and free rows */
static void chk_container_alloc_rule(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_acont c[4] = {
		{ .start = 0, .len = 0x4000, .alloc = 0x4000, .live = true },
		{ .start = 0x8000, .len = 0x4000, .alloc = 0, .live = true },
		{ .start = 0x10000, .len = 0x4000, .alloc = 0, .live = true },
		{ .start = 0x20000, .len = 0x4000, .alloc = 0x4000, .live = true },
	};

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 4), 0);
	/* container 0: a used 0x21 row; 0x8000: a free row without bitmap;
	 * 0x20000: no 0x21 row at all (handed to table 0x20 or 0x22); 0x10000:
	 * inside a long free row
	 */
	KUNIT_EXPECT_EQ(test, refs_alloc_cont_alloc(alp, 0, 0x4000), 0x4000);
	KUNIT_EXPECT_EQ(test, refs_alloc_cont_alloc(alp, 0x8000, 0x4000), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_cont_alloc(alp, 0x20000, 0x4000), 0x4000);
	KUNIT_EXPECT_EQ(test, refs_alloc_cont_alloc(alp, 0x10000, 0x4000), 0);
	/* a container half over a bitmap row and half over a gap */
	KUNIT_EXPECT_EQ(test, refs_alloc_cont_alloc(alp, 0x1E000, 0x4000), 0x2000);
	/* a container past the volume's end is refused (Principle III) */
	KUNIT_EXPECT_EQ(test, refs_alloc_set_conts(alp, c, 4), -EINVAL);
	/* with the volume one container longer the copy is taken (the rest
	 * of the case keeps the rows of the 0x20000-cluster volume)
	 */
	alp->clusters = 0x24000;
	KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(alp, c, 4), 0);
	alp->clusters = 0x20000;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	alp->cont[0].alloc = 0x3FFF;
	expect_code(test, alp, REFS_ACK_CONT, REFS_AT_MEDIUM);
	alp->cont[0].alloc = 0x4000;
	alp->cont[3].alloc = 0;
	expect_code(test, alp, REFS_ACK_CONT, REFS_AT_MEDIUM);
	alp->cont[3].alloc = 0x4000;
	/* +0x28 above +0x20 */
	alp->cont[0].meta = 0x4001;
	expect_code(test, alp, REFS_ACK_CONT, REFS_AT_MEDIUM);
	alp->cont[0].meta = 0x4000;
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);
}

static void chk_init(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);

	KUNIT_EXPECT_EQ(test, refs_alloc_init(alp, 5, 0x1000, 0x400), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_alloc_init(alp, 8, 0x1000, 0x400), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_alloc_init(alp, 6, 0x1000, 0x400), -EOPNOTSUPP);
	/* 3.1 to 3.3 have rules (spec 046) */
	KUNIT_EXPECT_EQ(test, refs_alloc_init(alp, 1, 0x1000, 0x400), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_init(alp, 3, 0x1000, 0x400), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_init(alp, 14, 0x1000, 0x400), 0);
	KUNIT_EXPECT_EQ(test, alp->minor, 14);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);
}

/* Abort puts the container counters back exactly, +0x28 included (3.4) */
static void tx_cont_snapshot(struct kunit *test)
{
	static const struct refs_acont good[2] = {
		{ .start = 0x4000, .len = 0x4000, .alloc = 8, .meta = 2,
		  .live = true },
		{ .start = 0xC000, .len = 0x4000, .alloc = 3, .meta = 3,
		  .live = true },
	};
	struct refs_alloc *alp = fx_new(test);
	struct refs_acont keep[2];

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 4), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(alp, good, 2), 0);
	memcpy(keep, alp->cont, sizeof(keep));
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	/* no new counters while a transaction is open */
	KUNIT_EXPECT_EQ(test, refs_alloc_set_conts(alp, good, 2), -EBUSY);
	/* metadata taken in both containers, then metadata freed in one */
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4100, 4, true), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0xC100, 6, true), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0xC200, 2, false), 0);
	KUNIT_EXPECT_EQ(test, alp->cont[0].alloc, 12);
	KUNIT_EXPECT_EQ(test, alp->cont[0].meta, 6);
	KUNIT_EXPECT_EQ(test, alp->cont[1].alloc, 11);
	KUNIT_EXPECT_EQ(test, alp->cont[1].meta, 9);
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0xC100, 2, true), 0);
	KUNIT_EXPECT_EQ(test, alp->cont[1].meta, 7);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_abort(alp);
	KUNIT_EXPECT_MEMEQ(test, alp->cont, keep, sizeof(keep));
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* commit keeps them */
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x4100, 4, true), 0);
	refs_alloc_commit(alp);
	KUNIT_EXPECT_EQ(test, alp->cont[0].alloc, 12);
	KUNIT_EXPECT_EQ(test, alp->cont[0].meta, 6);
	/* only the containers a run overlaps are refreshed: a stale counter
	 * elsewhere is left alone
	 */
	alp->cont[0].alloc = 999;
	alp->cont[1].alloc = 888;
	refs_alloc_cont_refresh(alp, 0x4100, 1);
	KUNIT_EXPECT_EQ(test, alp->cont[0].alloc, 12);
	KUNIT_EXPECT_EQ(test, alp->cont[1].alloc, 888);
	refs_alloc_cont_refresh(alp, 0x7FFF, 2);
	KUNIT_EXPECT_EQ(test, alp->cont[1].alloc, 888);
	refs_alloc_cont_refresh(alp, 0xC000, 0x4000);
	KUNIT_EXPECT_EQ(test, alp->cont[1].alloc, 3);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	/* metadata freed beyond +0x28: refused, the bits stay */
	alp->cont[0].meta = 1;
	KUNIT_EXPECT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x4100, 4, true),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, alp->cont[0].meta, 1);
	KUNIT_EXPECT_EQ(test, alp->cont[0].alloc, 12);
	refs_alloc_release(alp);
}

/* A run taken in pieces, partly freed and taken again, with a long log */
static void tx_took_large(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	u32 i;

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 14), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	/* 2,000 clusters in 8 pieces, from the middle of a bitmap row */
	for (i = 0; i < 8; i++)
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM,
						      0x5000 + 250 * i, 250, false), 0);
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 2000));
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5100, 1500));
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 2001));
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x4FFF, 2));
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x5200, 100, false),
			0);
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 2000));
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 0x200));
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5264, 1000));
	KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, 0x5200, 100, false), 0);
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x5000, 2000));
	/* a base cluster inside the run spoils it */
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, 0x4010, 0x1000));
	refs_alloc_abort(alp);
	refs_alloc_release(alp);
}

/* A rollback of an inserted or replaced row puts the summary back too */
static void tx_rollback_sums(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_arow r = {};
	struct refs_asum keep[REFS_AT_COUNT];
	u32 mark;

	KUNIT_ASSERT_EQ(test, fx_volume(alp, 7), 0);
	memcpy(keep, alp->sum, sizeof(keep));
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
	mark = refs_atxn_mark(alp);
	KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_CONTAINER, 0x20000, 0x100, false),
			0);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_CONTAINER].total,
			keep[REFS_AT_CONTAINER].total + 0x100);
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
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free,
			keep[REFS_AT_MEDIUM].free + 0x4000);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_atxn_rollback(alp, mark);
	KUNIT_EXPECT_MEMEQ(test, alp->sum, keep, sizeof(keep));
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_abort(alp);
	refs_alloc_release(alp);
}

static struct kunit_case refs_alloc_tx_test_cases[] = {
	KUNIT_CASE(tx_abort_restores),
	KUNIT_CASE(tx_failed_call_midway),
	KUNIT_CASE(tx_took),
	KUNIT_CASE(tx_took_large),
	KUNIT_CASE(tx_cont_snapshot),
	KUNIT_CASE(tx_rollback_sums),
	KUNIT_CASE(chk_invariants),
	KUNIT_CASE(chk_container_counters),
	KUNIT_CASE(chk_container_alloc_rule),
	KUNIT_CASE(chk_init),
	{}
};

static struct kunit_suite refs_alloc_tx_test_suite = {
	.name = "refs_alloc_tx",
	.test_cases = refs_alloc_tx_test_cases,
};

kunit_test_suite(refs_alloc_tx_test_suite);
