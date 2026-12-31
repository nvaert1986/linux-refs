// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_hold_test.c - KUnit tests for the hold list and its use by free
 * and take (spec 031 T020 to T022, T025). Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "refs_alloc_fix.h"

static void hold_list(struct kunit *test)
{
	struct refs_hold h = {};
	u64 end = 0;

	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 100, 10, 1), 0);
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 120, 5, 1), 0);
	KUNIT_EXPECT_EQ(test, h.n, 2);
	/* adjacent runs of the same sequence merge, in both directions */
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 110, 10, 1), 0);
	KUNIT_EXPECT_EQ(test, h.n, 1);
	KUNIT_EXPECT_EQ(test, h.runs[0].start, 100);
	KUNIT_EXPECT_EQ(test, h.runs[0].len, 25);
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 95, 5, 1), 0);
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 125, 5, 1), 0);
	KUNIT_EXPECT_EQ(test, h.n, 1);
	KUNIT_EXPECT_EQ(test, h.runs[0].start, 95);
	KUNIT_EXPECT_EQ(test, h.runs[0].len, 35);
	/* another sequence does not merge */
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 130, 4, 2), 0);
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 90, 5, 2), 0);
	KUNIT_EXPECT_EQ(test, h.n, 3);
	KUNIT_EXPECT_EQ(test, refs_hold_clusters(&h), 44);
	/* overlap at the edges */
	KUNIT_EXPECT_FALSE(test, refs_hold_overlaps(&h, 80, 10, &end));
	KUNIT_EXPECT_TRUE(test, refs_hold_overlaps(&h, 80, 11, &end));
	KUNIT_EXPECT_EQ(test, end, 95);
	KUNIT_EXPECT_TRUE(test, refs_hold_overlaps(&h, 94, 1, &end));
	KUNIT_EXPECT_TRUE(test, refs_hold_overlaps(&h, 129, 1, &end));
	KUNIT_EXPECT_EQ(test, end, 130);
	KUNIT_EXPECT_TRUE(test, refs_hold_overlaps(&h, 133, 5, &end));
	KUNIT_EXPECT_FALSE(test, refs_hold_overlaps(&h, 134, 5, NULL));
	KUNIT_EXPECT_FALSE(test, refs_hold_overlaps(&h, 0, 90, NULL));
	/* a second insert over a held run, and an empty run, are refused */
	KUNIT_EXPECT_EQ(test, refs_hold_insert(&h, 100, 1, 3), -EEXIST);
	KUNIT_EXPECT_EQ(test, refs_hold_insert(&h, 300, 0, 3), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_hold_insert(&h, U64_MAX - 1, 5, 3), -EINVAL);
	/* remove: trim, split, and a range inside nothing */
	refs_hold_remove(&h, 90, 3);
	KUNIT_EXPECT_EQ(test, h.runs[0].start, 93);
	KUNIT_EXPECT_EQ(test, h.runs[0].len, 2);
	refs_hold_remove(&h, 100, 10);
	KUNIT_EXPECT_EQ(test, h.n, 4);
	KUNIT_EXPECT_EQ(test, h.runs[1].start, 95);
	KUNIT_EXPECT_EQ(test, h.runs[1].len, 5);
	KUNIT_EXPECT_EQ(test, h.runs[2].start, 110);
	KUNIT_EXPECT_EQ(test, h.runs[2].len, 20);
	refs_hold_remove(&h, 500, 10);
	KUNIT_EXPECT_EQ(test, h.n, 4);
	/* release by sequence: seq 1 and below */
	KUNIT_EXPECT_EQ(test, refs_hold_release(&h, 1), 25);
	KUNIT_EXPECT_EQ(test, h.n, 2);
	KUNIT_EXPECT_EQ(test, h.runs[0].seq, 2);
	KUNIT_EXPECT_EQ(test, refs_hold_release(&h, 1), 0);
	KUNIT_EXPECT_EQ(test, refs_hold_release(&h, 2), 6);
	KUNIT_EXPECT_EQ(test, h.n, 0);
	refs_free(h.runs);
}

/* Undoing inserts newest first leaves the list as it was */
static void hold_undo(struct kunit *test)
{
	struct refs_hold h = {};
	u64 seed = 0x2545F4914F6CDD1DULL;
	u64 i;

	KUNIT_ASSERT_EQ(test, refs_hold_reserve(&h, 4), 0);
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 10, 10, 1), 0);
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&h, 30, 10, 1), 0);
	for (i = 0; i < 200; i++) {
		struct refs_hold_run before[8];
		u32 nb, k;
		u64 start;

		seed ^= seed << 13;
		seed ^= seed >> 7;
		seed ^= seed << 17;
		start = 20 + seed % 10;
		if (start != 20 && start != 29)
			continue;
		nb = h.n;
		memcpy(before, h.runs, nb * sizeof(*before));
		KUNIT_ASSERT_EQ(test, refs_hold_reserve(&h, 2), 0);
		if (refs_hold_insert(&h, 20, start == 20 ? 10 : 9, 1))
			continue;
		refs_hold_remove(&h, 20, start == 20 ? 10 : 9);
		KUNIT_ASSERT_EQ(test, h.n, nb);
		for (k = 0; k < nb; k++) {
			KUNIT_EXPECT_EQ(test, h.runs[k].start, before[k].start);
			KUNIT_EXPECT_EQ(test, h.runs[k].len, before[k].len);
		}
	}
	refs_free(h.runs);
}

static const unsigned int minors[3] = { 4, 7, 14 };

/* Free a place from the base state: bit clear, held, take skips it */
static void hold_free_take(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place a, b;
		u64 first;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &a), 0);
		first = a.lcn;
		refs_alloc_durable(alp);		/* the base state */
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, first, 4), 0);
		/* the bit is clear at once (the next checkpoint shows it) */
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, first));
		KUNIT_EXPECT_FALSE(test, refs_alloc_can_reuse(alp, first));
		KUNIT_EXPECT_EQ(test, alp->hold.n, 1);
		KUNIT_EXPECT_EQ(test, alp->hold.runs[0].seq, 2);
		/* take skips the held run, the same size or smaller */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &b), 0);
		KUNIT_EXPECT_NE(test, b.lcn, first);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 1, &b), 0);
		KUNIT_EXPECT_TRUE(test, b.lcn < first || b.lcn >= first + 4);
		/* take and free in one transaction: not held */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &b), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, b.lcn, 4), 0);
		KUNIT_EXPECT_EQ(test, alp->hold.n, 1);
		KUNIT_EXPECT_TRUE(test, refs_alloc_can_reuse(alp, b.lcn));
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, b.lcn));
		/* and may be taken again at once */
		KUNIT_ASSERT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, b.lcn, 4,
							 &b), 0);
		/* abort puts the bits back and drops the hold */
		refs_alloc_abort(alp);
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, first));
		KUNIT_EXPECT_TRUE(test, refs_alloc_can_reuse(alp, first));
		refs_alloc_release(alp);
	}
}

/* durable(): the sequence decides, not the clock (T022) */
static void hold_durable(struct kunit *test)
{
	int m, jump;

	for (m = 0; m < 3; m++) {
		for (jump = 0; jump < 2; jump++) {
			struct refs_alloc *alp = fx_new(test);
			struct refs_walloc_ops ops;
			struct refs_walloc_place a, b;
			u64 lcn, clock = 40;
			int n;

			KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
			refs_alloc_walloc_ops(&ops);
			KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &a), 0);
			lcn = a.lcn;
			ops.durable(alp, clock);		/* checkpoint 1 */
			clock += jump ? 5 : 1;
			/* freed by checkpoint 2 */
			KUNIT_ASSERT_EQ(test, ops.free_at(alp, REFS_WA_PAGE, lcn, 4, NULL), 0);
			KUNIT_EXPECT_FALSE(test, ops.can_reuse(alp, lcn));
			/* taken in checkpoint 2's transaction: never returned */
			for (n = 0; n < 50; n++) {
				KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &b), 0);
				KUNIT_EXPECT_TRUE(test, b.lcn + 4 <= lcn || b.lcn >= lcn + 4);
			}
			ops.durable(alp, clock);		/* checkpoint 2 */
			clock += jump ? 5 : 1;
			/* checkpoint 3's transaction: still held (N + 1 not durable) */
			KUNIT_EXPECT_FALSE(test, ops.can_reuse(alp, lcn));
			for (n = 0; n < 50; n++) {
				KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &b), 0);
				KUNIT_EXPECT_TRUE(test, b.lcn + 4 <= lcn || b.lcn >= lcn + 4);
			}
			ops.durable(alp, clock);		/* checkpoint 3 */
			/* the held run is released with the second durable */
			KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
			KUNIT_EXPECT_TRUE(test, ops.can_reuse(alp, lcn));
			KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, lcn, 4,
								 &b), 0);
			ops.abort(alp);
			refs_alloc_release(alp);
		}
	}
}

/*
 * A commit that does not flush (sync false): the allocator's transaction
 * ends at the checkpoint write (checkpointed), durable() of that checkpoint
 * runs inside the next commit. A free in the next commit of a place the
 * previous one took is held; the next commit's abort undoes only its own
 * changes, also after the durable() that ran inside it.
 */
static void hold_async(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_ops ops;
		struct refs_walloc_place x, y, z;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		refs_alloc_walloc_ops(&ops);
		KUNIT_ASSERT_NOT_NULL(test, ops.checkpointed);
		/* commit 1 takes X; its checkpoint is written, not flushed */
		KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &x), 0);
		ops.checkpointed(alp);
		KUNIT_EXPECT_FALSE(test, alp->txn.active);
		KUNIT_EXPECT_EQ(test, alp->seq, 1);
		KUNIT_EXPECT_EQ(test, alp->dseq, 0);
		/* commit 2: an abort before anything leaves commit 1 alone */
		KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &y), 0);
		ops.abort(alp);
		KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, x.lcn));
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, y.lcn));
		/* commit 2 frees X: checkpoint 1 names it, so it is held */
		KUNIT_ASSERT_EQ(test, ops.free_at(alp, REFS_WA_PAGE, x.lcn, 4, NULL), 0);
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, x.lcn));
		KUNIT_EXPECT_FALSE(test, ops.can_reuse(alp, x.lcn));
		KUNIT_ASSERT_EQ(test, alp->hold.n, 1);
		KUNIT_EXPECT_EQ(test, alp->hold.runs[0].seq, 2);
		KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &y), 0);
		KUNIT_EXPECT_TRUE(test, y.lcn + 4 <= x.lcn || y.lcn >= x.lcn + 4);
		/* commit 2's first flush makes checkpoint 1 durable */
		ops.durable(alp, 0);
		KUNIT_EXPECT_TRUE(test, alp->txn.active);
		KUNIT_EXPECT_EQ(test, alp->dseq, 1);
		KUNIT_EXPECT_FALSE(test, ops.can_reuse(alp, x.lcn));
		/* its checkpoint write fails: abort undoes commit 2 only */
		ops.abort(alp);
		KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, x.lcn));
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, y.lcn));
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		KUNIT_EXPECT_TRUE(test, ops.can_reuse(alp, x.lcn));
		/* commit 2 again: free X, checkpoint 2 written */
		KUNIT_ASSERT_EQ(test, ops.free_at(alp, REFS_WA_PAGE, x.lcn, 4, NULL), 0);
		ops.checkpointed(alp);
		KUNIT_EXPECT_EQ(test, alp->seq, 2);
		/* commit 3 makes checkpoint 2 durable: X stays held */
		KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &z), 0);
		KUNIT_EXPECT_TRUE(test, z.lcn + 4 <= x.lcn || z.lcn >= x.lcn + 4);
		ops.durable(alp, 0);
		KUNIT_EXPECT_FALSE(test, ops.can_reuse(alp, x.lcn));
		ops.checkpointed(alp);
		/* checkpoint 3 durable: freed by 2, available now */
		ops.durable(alp, 0);
		KUNIT_EXPECT_EQ(test, alp->seq, 3);
		KUNIT_EXPECT_EQ(test, alp->dseq, 3);
		KUNIT_EXPECT_TRUE(test, ops.can_reuse(alp, x.lcn));
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, x.lcn, 4,
							 &z), 0);
		ops.abort(alp);
		refs_alloc_release(alp);
	}
}

/*
 * B2: the took set answers like the log: many own places freed in any order
 * go back without a hold, also in pieces, and after a failed free (which
 * rolls back and rebuilds the set); a base place is held
 */
static void hold_took_many(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place pl[64], base;
	u32 i, held;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 14), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &base), 0);
	refs_alloc_durable(alp);
	for (i = 0; i < ARRAY_SIZE(pl); i++)
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl[i]),
				0);
	KUNIT_EXPECT_FALSE(test, alp->txn.took_bad);
	/* a failed free in the middle: rolled back, the set rebuilt */
	KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0x1000, 4),
			-EINVAL);
	/* every other one, from the end */
	for (i = ARRAY_SIZE(pl); i > 0; i -= 2)
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE,
							 pl[i - 1].lcn, 4), 0);
	/* the rest in two halves each */
	for (i = 0; i < ARRAY_SIZE(pl); i += 2) {
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE,
							 pl[i].lcn + 2, 2), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE,
							 pl[i].lcn, 2), 0);
	}
	KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
	/* the base page is held, and a place half own, half base is too */
	KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, base.lcn, 4),
			0);
	KUNIT_EXPECT_EQ(test, alp->hold.n, 1);
	held = alp->hold.total;
	KUNIT_EXPECT_EQ(test, held, 4);
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, base.lcn, 4));
	KUNIT_ASSERT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, pl[0].lcn, 4,
						 &pl[0]), 0);
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, pl[0].lcn, 4));
	KUNIT_EXPECT_TRUE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, pl[0].lcn + 1,
					       2));
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, pl[0].lcn - 1,
						2));
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, pl[0].lcn + 3,
						2));
	refs_alloc_abort(alp);
	KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
	KUNIT_EXPECT_FALSE(test, refs_atxn_took(alp, REFS_AT_MEDIUM, pl[0].lcn, 4));
	refs_alloc_release(alp);
}

/* After poison every change refuses; durable and checkpointed do nothing */
static void hold_poison(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_ops ops;
	struct refs_walloc_place a;
	u64 seq;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 14), 0);
	refs_alloc_walloc_ops(&ops);
	KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &a), 0);
	ops.checkpointed(alp);
	KUNIT_ASSERT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &a), 0);
	KUNIT_EXPECT_EQ(test, ops.status(alp), 0);
	ops.poison(alp);
	KUNIT_EXPECT_FALSE(test, alp->txn.active);
	/* not rolled back: the checkpoint may be on disk */
	KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, a.lcn));
	KUNIT_EXPECT_EQ(test, ops.status(alp), -EIO);
	KUNIT_EXPECT_EQ(test, ops.take(alp, REFS_WA_PAGE, 4, NULL, &a), -EIO);
	KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, 0x50, 4, &a),
			-EIO);
	KUNIT_EXPECT_EQ(test, ops.free_at(alp, REFS_WA_PAGE, a.lcn, 4, NULL), -EIO);
	KUNIT_EXPECT_EQ(test, ops.settle(alp, NULL), -EIO);
	KUNIT_EXPECT_EQ(test, refs_alloc_begin(alp), -EIO);
	seq = alp->seq;
	ops.checkpointed(alp);
	ops.durable(alp, 0);
	KUNIT_EXPECT_EQ(test, alp->seq, seq);
	KUNIT_EXPECT_EQ(test, alp->dseq, 0);
	refs_alloc_release(alp);
}

/* An unknown hold blocks take until a checkpoint is durable */
static void hold_unknown(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place a;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 14), 0);
	alp->hold_unknown = true;
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &a), -EROFS);
	KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, 0x50, 4, &a),
			-EROFS);
	refs_alloc_durable(alp);
	KUNIT_EXPECT_FALSE(test, alp->hold_unknown);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &a), 0);
	refs_alloc_abort(alp);
	refs_alloc_release(alp);
}

/* Freed data stays out of the free space figure until released (T025) */
static void hold_data(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place a;
		u64 before, mid;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 256, &a), 0);
		refs_alloc_durable(alp);
		before = refs_alloc_free_data(alp);
		/* only the data container counts as free space */
		KUNIT_EXPECT_EQ(test, before, CV_CONT - 256);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, a.lcn, 256),
				0);
		mid = refs_alloc_free_data(alp);
		KUNIT_EXPECT_EQ(test, mid, before);
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_data(alp), before);
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_data(alp), before + 256);
		refs_alloc_release(alp);
	}
}

/*
 * The undo log never overflows: a free after other takes of the same
 * transaction (heap overflow found by review: the free reserved one entry,
 * the clear pushed its own and the hold entry had no room)
 */
static void hold_log_room(struct kunit *test)
{
	int m;
	u32 k;

	for (m = 0; m < 3; m++) {
		for (k = 0; k < 24; k++) {
			struct refs_alloc *alp = fx_new(test);
			struct refs_walloc_place pl;
			u64 base;
			u32 i;

			KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
			KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
			base = pl.lcn;
			refs_alloc_durable(alp);
			for (i = 0; i < k; i++)
				KUNIT_ASSERT_EQ(test,
						refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl),
						0);
			KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, base, 4), 0);
			KUNIT_EXPECT_TRUE(test, alp->txn.n <= alp->txn.cap);
			KUNIT_EXPECT_EQ(test, alp->hold.n, 1);
			/* and a second free right behind it (own page: no hold) */
			if (k)
				KUNIT_ASSERT_EQ(test,
						refs_alloc_free_at(alp, REFS_WA_PAGE,
								   pl.lcn, 4), 0);
			KUNIT_EXPECT_TRUE(test, alp->txn.n <= alp->txn.cap);
			refs_alloc_abort(alp);
			KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
			KUNIT_EXPECT_EQ(test, alp->hold.total, 0);
			KUNIT_EXPECT_FALSE(test, alp->txn.active);
			refs_alloc_release(alp);
		}
	}
}

/* A failed clear takes its hold entry back (the free is all or nothing) */
static void hold_free_failure(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place pl;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 14), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	refs_alloc_durable(alp);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	refs_alloc_durable(alp);
	/* the first free works; part of a second run is free: -EINVAL, no hold */
	KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, pl.lcn, 4), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, pl.lcn - 2, 4),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, alp->hold.n, 1);
	KUNIT_EXPECT_EQ(test, alp->hold.total, 4);
	KUNIT_EXPECT_EQ(test, alp->txn.freed, 4);
	refs_alloc_abort(alp);
	KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
	/* a free that fails in a fresh transaction leaves none open */
	KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0x1000, 4), -EINVAL);
	KUNIT_EXPECT_FALSE(test, alp->txn.active);
	KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
	refs_alloc_release(alp);
}

static struct kunit_case refs_alloc_hold_test_cases[] = {
	KUNIT_CASE(hold_list),
	KUNIT_CASE(hold_undo),
	KUNIT_CASE(hold_free_take),
	KUNIT_CASE(hold_async),
	KUNIT_CASE(hold_poison),
	KUNIT_CASE(hold_took_many),
	KUNIT_CASE(hold_durable),
	KUNIT_CASE(hold_unknown),
	KUNIT_CASE(hold_data),
	KUNIT_CASE(hold_log_room),
	KUNIT_CASE(hold_free_failure),
	{}
};

static struct kunit_suite refs_alloc_hold_test_suite = {
	.name = "refs_alloc_hold",
	.test_cases = refs_alloc_hold_test_cases,
};

kunit_test_suite(refs_alloc_hold_test_suite);
