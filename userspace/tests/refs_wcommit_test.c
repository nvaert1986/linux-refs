// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wcommit_test.c - KUnit-style tests of the commit and the cut hook
 * (spec 030 T034 to T039, with the cut loop of T041 at unit level): the
 * order of the events of a commit (F-WR-040), the control block slot, the
 * unwritten flag, the page cache, failing events, and every cut point of
 * the standard transactions, as a prefix, as a seeded subset of the
 * unflushed writes and as a checkpoint write torn at each sector. After
 * every cut the reader opens the old or the new state, never a mix.
 * On ReFS 1.1 and 1.2 (spec 057 T029) also: in whose cluster a page is placed,
 * the second index roots, which roots may change. Userspace only; the volumes
 * are the builder's, the data is invented.
 */
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_pcache.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_w1x_own.h"
#include "refs_wdev.h"
#include "refs_wtx_int.h"
#include "tests/refs_wfix.h"

#define NLAYOUT	6
#define SECTOR	512

/* A volume under test with the recording device between the core and memory */
struct cenv {
	struct kunit *test;
	struct wfx *w;
	struct refs_wdev *wd;
	u8 *scratch;
	u64 old_clock;
};

static struct cenv *cenv_open(struct kunit *test, int layout, bool nosync)
{
	struct cenv *c = kunit_kzalloc(test, sizeof(*c), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, c);
	c->test = test;
	c->w = wfx_make(test, layout);
	c->w->nosync = nosync;
	wfx_mem(c->w);
	KUNIT_ASSERT_EQ(test, refs_wdev_create(c->w->mem, &c->wd), 0);
	c->w->dev = &c->wd->dev;
	wfx_open(c->w);
	c->old_clock = c->w->vol->ck.clock;
	c->scratch = kunit_kzalloc(test, c->w->isz, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, c->scratch);
	return c;
}

static void cenv_close(struct cenv *c)
{
	wfx_free(c->w);
	refs_wdev_free(c->wd);
}

/* Rows of object 0x500 in the old and the new state of a variant */
static u32 rows_old(void)
{
	return 2;
}

static u32 rows_new(int variant)
{
	return variant == WFX_TX_ROWS ? 5 : 2;
}

enum { ST_OLD, ST_NEW, ST_BAD };

/*
 * The state an image is in: opened by the readers, every tree walked. Old
 * or new, with the rows of the variant; anything else is a mix or damage.
 */
static int classify_n(struct cenv *c, const u8 *image, int variant,
		      u32 max_delta)
{
	struct refs_dev *d = NULL;
	struct refs_volume *vol = NULL;
	u32 rows = 0;
	int ret, st = ST_BAD;

	if (refs_memdev_create(image, c->w->isz, &d))
		return ST_BAD;
	ret = refs_volume_open(d, NULL, &vol);
	if (!ret && !wfx_walk(vol, 0x500, &rows)) {
		if (vol->ck.clock == c->old_clock && rows == rows_old())
			st = ST_OLD;
		else if (vol->ck.clock > c->old_clock &&
			 vol->ck.clock <= c->old_clock + max_delta &&
			 rows == rows_new(variant))
			st = ST_NEW;
	}
	if (vol)
		refs_volume_close(vol);
	refs_dev_put(d);
	return st;
}

static int classify(struct cenv *c, const u8 *image, int variant)
{
	return classify_n(c, image, variant, 1);
}

/* Run the standard transaction through the wrapper; the commit's result */
static int run(struct cenv *c, int variant)
{
	return wfx_tx_standard_ret(c->w, variant);
}

/* Index of the checkpoint write: the last write event */
static u32 ckpt_event(struct cenv *c)
{
	u32 i = refs_wdev_nevents(c->wd);

	while (i--)
		if (refs_wdev_event(c->wd, i)->kind == REFS_WEV_WRITE)
			return i;
	return 0;
}

static bool in_ranges(const struct wfx *w, u64 lcn)
{
	u32 r;

	for (r = 0; r < w->al.nar; r++)
		if (lcn >= w->al.start[r] && lcn < w->al.end[r])
			return true;
	return false;
}

/* T034: page writes, flush, checkpoint write, flush: nothing else */
static void wcommit_events(struct kunit *test)
{
	int l, v;

	for (l = 0; l < NLAYOUT; l++) {
		for (v = 0; v <= WFX_TX_OBJ; v++) {
			struct cenv *c = cenv_open(test, l, false);
			struct wfx *w = c->w;
			u32 cs = w->bp.cluster_size, pages, n, i;
			u64 off, lcn;
			u8 *after;

			KUNIT_ASSERT_EQ(test, run(c, v), 0);
			n = refs_wdev_nevents(c->wd);
			pages = w->tx.page_writes;
			KUNIT_ASSERT_TRUE(test, pages > 3);
			KUNIT_ASSERT_EQ(test, n, pages + 3);
			for (i = 0; i < pages; i++) {
				const struct refs_wev *e = refs_wdev_event(c->wd, i);

				KUNIT_EXPECT_EQ(test, e->kind, REFS_WEV_WRITE);
				KUNIT_EXPECT_EQ(test, e->len, w->vol->vbr.page_size);
				/* new places only: free clusters of the allocator */
				KUNIT_EXPECT_EQ(test, e->off % cs, 0);
				KUNIT_EXPECT_TRUE(test, in_ranges(w, e->off / cs));
			}
			KUNIT_EXPECT_EQ(test, refs_wdev_event(c->wd, pages)->kind,
					REFS_WEV_FLUSH);
			off = refs_wdev_event(c->wd, pages + 1)->off;
			KUNIT_EXPECT_EQ(test, refs_wdev_event(c->wd, pages + 1)->kind,
					REFS_WEV_WRITE);
			KUNIT_EXPECT_EQ(test, refs_wdev_event(c->wd, pages + 1)->len, cs);
			/* into the slot of the older checkpoint (F-WR-022) */
			KUNIT_EXPECT_EQ(test, off, RB_CKPT_LCN0 * (u64)cs);
			KUNIT_EXPECT_EQ(test, refs_wdev_event(c->wd, pages + 2)->kind,
					REFS_WEV_FLUSH);
			/* the allocator heard of the flush once */
			KUNIT_EXPECT_EQ(test, w->al.ndurable, 1);
			KUNIT_EXPECT_EQ(test, w->al.durable_clock, c->old_clock + 1);
			KUNIT_EXPECT_FALSE(test, w->tx.ckpt_unflushed);

			/* nothing else was written: only those pages and that slot differ */
			after = c->scratch;
			wfx_read_all(w, after);
			for (lcn = 0; lcn < w->bp.clusters; lcn++) {
				if (!memcmp(after + lcn * cs, w->img + lcn * cs, cs))
					continue;
				KUNIT_EXPECT_TRUE(test, in_ranges(w, lcn) ||
						  lcn == RB_CKPT_LCN0);
			}
			cenv_close(c);
		}
	}
}

/* Without sync the flush after the checkpoint waits for the next flush */
static void wcommit_flush_rules(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, true);
		struct wfx *w = c->w;
		u32 n, pages;

		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
		n = refs_wdev_nevents(c->wd);
		/* ends with the checkpoint write: no flush after it yet */
		KUNIT_EXPECT_EQ(test, refs_wdev_event(c->wd, n - 1)->kind, REFS_WEV_WRITE);
		KUNIT_EXPECT_TRUE(test, w->tx.ckpt_unflushed);
		KUNIT_EXPECT_EQ(test, w->al.ndurable, 0);
		/* the allocator's transaction ended at the checkpoint write */
		KUNIT_EXPECT_EQ(test, w->al.nckpted, 1);
		/* the next commit flushes before its checkpoint: the first one is durable */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, false), 0);
		KUNIT_EXPECT_EQ(test, w->al.nckpted, 2);
		KUNIT_EXPECT_EQ(test, w->al.ndurable, 1);
		KUNIT_EXPECT_EQ(test, w->al.durable_clock, c->old_clock + 1);
		/* a flush lies between every two checkpoint writes (F-WR-040 rule 3) */
		{
			u32 i, last_ck = 0, flushes = 0, cks = 0;

			for (i = 0; i < refs_wdev_nevents(c->wd); i++) {
				const struct refs_wev *e = refs_wdev_event(c->wd, i);

				if (e->kind == REFS_WEV_FLUSH) {
					flushes++;
				} else if (e->len == w->bp.cluster_size &&
					   (e->off == RB_CKPT_LCN0 * (u64)e->len ||
					    e->off == RB_CKPT_LCN1 * (u64)e->len)) {
					if (cks)
						KUNIT_EXPECT_GT(test, flushes, last_ck);
					last_ck = flushes;
					cks++;
				}
			}
			KUNIT_EXPECT_EQ(test, cks, 2);
		}
		/* the explicit flush: the second checkpoint is durable */
		pages = refs_wdev_nevents(c->wd);
		KUNIT_ASSERT_EQ(test, refs_wtx_flush(&w->tx), 0);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), pages + 1);
		KUNIT_EXPECT_EQ(test, w->al.ndurable, 2);
		KUNIT_EXPECT_EQ(test, w->al.durable_clock, c->old_clock + 2);
		KUNIT_EXPECT_FALSE(test, w->tx.ckpt_unflushed);
		/* the slots alternate: the second checkpoint went to the other slot */
		KUNIT_EXPECT_EQ(test, w->tx.target_lcn, RB_CKPT_LCN0);
		cenv_close(c);
	}
}

struct ctl {
	struct cenv *c;
	u32 calls;
	u32 events;
	u64 lsn;
	int ret;
	enum refs_wev_kind last;
};

static int ctl_cb(void *ctx, u64 lsn)
{
	struct ctl *x = ctx;
	u32 n = refs_wdev_nevents(x->c->wd);

	x->calls++;
	x->events = n;
	x->lsn = lsn;
	x->last = n ? refs_wdev_event(x->c->wd, n - 1)->kind : REFS_WEV_WRITE;
	return x->ret;
}

/* T035: the control block slot runs between the flush and the checkpoint */
static void wcommit_ctl(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, false);
		struct ctl x = { .c = c };
		struct wfx *w = c->w;
		u8 *img;

		w->opts.ctl = ctl_cb;
		w->opts.ctl_ctx = &x;
		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
		KUNIT_EXPECT_EQ(test, x.calls, 1);
		KUNIT_EXPECT_EQ(test, w->tx.ctl_calls, 1);
		/* all pages and the flush are behind it, the checkpoint is not */
		KUNIT_EXPECT_EQ(test, x.events, w->tx.page_writes + 1);
		KUNIT_EXPECT_EQ(test, x.last, REFS_WEV_FLUSH);
		/* with the previous checkpoint's log position (F-WR-040 rule 2) */
		KUNIT_EXPECT_EQ(test, x.lsn, WFX_LOG_POS);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), x.events + 2);
		cenv_close(c);

		/* an error from it fails the commit before the checkpoint is written */
		c = cenv_open(test, l, false);
		x = (struct ctl){ .c = c, .ret = -EIO };
		w = c->w;
		w->opts.ctl = ctl_cb;
		w->opts.ctl_ctx = &x;
		KUNIT_EXPECT_EQ(test, run(c, WFX_TX_ROWS), -EIO);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
		img = c->scratch;
		wfx_read_all(w, img);
		KUNIT_EXPECT_EQ(test, classify(c, img, WFX_TX_ROWS), ST_OLD);
		/* the checkpoint was not written */
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), x.events);
		cenv_close(c);
	}
}

/* T036: an extent written after the last flush is named unwritten */
static void wcommit_unwritten(struct kunit *test)
{
	struct cenv *c = cenv_open(test, 2, false);
	struct wfx *w = c->w;
	u32 token;

	KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
	token = refs_wtx_data_written(&w->tx);
	/* before a flush: 0x40, the written flags (0x50, 0x150) are not used */
	KUNIT_EXPECT_EQ(test, refs_wtx_data_flags(&w->tx, token, 0x50), 0x40);
	KUNIT_EXPECT_EQ(test, refs_wtx_data_flags(&w->tx, token, 0x150), 0x40);
	KUNIT_ASSERT_EQ(test, refs_wtx_flush(&w->tx), 0);
	/* after it: unchanged */
	KUNIT_EXPECT_EQ(test, refs_wtx_data_flags(&w->tx, token, 0x50), 0x50);
	KUNIT_EXPECT_EQ(test, refs_wtx_data_flags(&w->tx, token, 0x150), 0x150);
	/* data written later is unflushed again */
	token = refs_wtx_data_written(&w->tx);
	KUNIT_EXPECT_EQ(test, refs_wtx_data_flags(&w->tx, token, 0x50), 0x40);
	cenv_close(c);
}

/* A hash of every row of every tree, for comparing two readers of one volume */
static int hash_row(void *ctx, const struct refs_row *row)
{
	u64 *h = ctx;
	u32 i;

	for (i = 0; i < row->key_len; i++)
		*h = (*h ^ row->key[i]) * 0x100000001b3ULL;
	for (i = 0; i < row->val_len; i++)
		*h = (*h ^ row->val[i]) * 0x100000001b3ULL;
	return 0;
}

static u64 volume_hash(struct kunit *test, struct refs_volume *vol)
{
	u64 h = 0xcbf29ce484222325ULL;
	u32 i;

	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		const struct refs_global_root *g = &refs_global_roots[i];
		struct refs_wtx_tbl tbl;
		struct refs_tree t = {};

		refs_wtx_global_tbl(i, &tbl);
		t.pc = &vol->pc;
		t.cmap = g->real ? NULL : &vol->cmap;
		t.root = &vol->ck.roots[i];
		t.table_id = g->table_id;
		t.cmp = tbl.cmp;
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, hash_row, &h, NULL), 0);
	}
	return h;
}

/* T037: read, commit, read in one pctx with a page cache: the new state is seen */
static void wcommit_cache(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = wfx_make(test, l);
		struct refs_open_opts oo = { .pcache = &refs_user_pcache_ops,
					     .pcache_bytes = 4 << 20 };
		struct refs_volume *fresh;
		struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
		u64 h_before, h_cached, h_fresh;
		u32 i, rows = 0;

		KUNIT_ASSERT_NOT_NULL(test, ck);
		wfx_mem(w);
		KUNIT_ASSERT_EQ(test, refs_volume_open(w->dev, &oo, &w->vol), 0);
		KUNIT_ASSERT_NOT_NULL(test, w->vol->pc.cache);
		h_before = volume_hash(test, w->vol);
		KUNIT_ASSERT_EQ(test, wfx_obj_rows(w, 0x500), 2);
		/* four commits: the places of earlier ones come back (reuse) */
		for (i = 0; i < 4; i++) {
			if (i == 0)
				KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			else
				KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
			if (i == 0) {
				static const u64 ids[] = { 3, 4, 5 };

				wfx_add_rows(w, 0x500, ids, ARRAY_SIZE(ids));
			}
			wfx_touch_required(w);
			KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
			/* the same pctx and cache, the newest checkpoint */
			KUNIT_ASSERT_EQ(test, refs_ckpt_read(w->dev, &w->vol->vbr,
							     &w->vol->sb, ck), 0);
			w->vol->ck = *ck;
			h_cached = volume_hash(test, w->vol);
			/* a reader without the cache */
			KUNIT_ASSERT_EQ(test, refs_volume_open(w->dev, NULL, &fresh), 0);
			h_fresh = volume_hash(test, fresh);
			KUNIT_EXPECT_EQ(test, h_cached, h_fresh);
			KUNIT_EXPECT_EQ(test, wfx_walk(fresh, 0x500, &rows), 0);
			KUNIT_EXPECT_EQ(test, rows, 5);
			refs_volume_close(fresh);
			/* the second reading of every page comes from the cache */
			KUNIT_EXPECT_EQ(test, volume_hash(test, w->vol), h_cached);
		}
		KUNIT_EXPECT_NE(test, h_before, h_cached);
		wfx_free(w);
	}
}

/* T038: a failing event leaves the old checkpoint newest, or fails the handle */
static void wcommit_errors(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *probe = cenv_open(test, l, false);
		u32 n, ck, k;

		KUNIT_ASSERT_EQ(test, run(probe, WFX_TX_ROWS), 0);
		n = refs_wdev_nevents(probe->wd);
		ck = ckpt_event(probe);
		cenv_close(probe);
		for (k = 0; k < n; k++) {
			struct cenv *c = cenv_open(test, l, false);
			int st;

			refs_wdev_fail_at(c->wd, k);
			KUNIT_EXPECT_EQ(test, run(c, WFX_TX_ROWS), -EIO);
			KUNIT_EXPECT_EQ(test, c->w->tx.state, REFS_WTX_FAILED);
			/*
			 * before the checkpoint write the allocator is rolled
			 * back; from the write on it is poisoned instead (the
			 * checkpoint may be on disk) and a new handle on it is
			 * refused until the volume is reopened
			 */
			KUNIT_EXPECT_EQ(test, c->w->al.naborts, k < ck ? 1 : 0);
			KUNIT_EXPECT_EQ(test, c->w->al.npoison, k < ck ? 0 : 1);
			KUNIT_EXPECT_EQ(test, c->w->al.nckpted, k > ck ? 1 : 0);
			/* final: nothing more is written, whatever is called */
			KUNIT_EXPECT_EQ(test, refs_wtx_commit(&c->w->tx, true), -EIO);
			KUNIT_EXPECT_EQ(test, refs_wtx_flush(&c->w->tx), -EIO);
			if (k >= ck) {
				struct refs_wtx tx2;

				KUNIT_EXPECT_EQ(test,
						refs_wtx_begin(&tx2, &c->w->vol->pc,
							       &c->w->vol->cmap,
							       &c->w->vol->sb,
							       &wfx_alloc_ops,
							       &c->w->al, NULL),
						-EIO);
				KUNIT_EXPECT_EQ(test, tx2.state, REFS_WTX_NONE);
				KUNIT_EXPECT_EQ(test, refs_wtx_commit(&tx2, true),
						-EINVAL);
				refs_wtx_release(&tx2);
			}
			KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), k);
			wfx_read_all(c->w, c->scratch);
			st = classify(c, c->scratch, WFX_TX_ROWS);
			/*
			 * before the checkpoint write, and when it fails: the old
			 * state; when only the flush after it fails: the new one
			 */
			KUNIT_EXPECT_EQ(test, st, k > ck ? ST_NEW : ST_OLD);
			cenv_close(c);
		}
	}
}

/* Every cut of the commit as a prefix, and a live cut at the same point */
static void wcommit_cuts(struct kunit *test)
{
	int l, v;

	for (l = 0; l < NLAYOUT; l++) {
		for (v = 0; v <= WFX_TX_OBJ; v++) {
			struct cenv *c = cenv_open(test, l, false);
			u32 n, ck, k;

			KUNIT_ASSERT_EQ(test, run(c, v), 0);
			n = refs_wdev_nevents(c->wd);
			ck = ckpt_event(c);
			KUNIT_EXPECT_EQ(test, classify(c, c->w->img, v), ST_OLD);
			for (k = 0; k <= n; k++) {
				memcpy(c->scratch, c->w->img, c->w->isz);
				KUNIT_ASSERT_EQ(test, refs_wdev_replay(c->wd, k, c->scratch,
								       c->w->isz), 0);
				/* the new state exactly when the checkpoint write is in */
				KUNIT_EXPECT_EQ(test, classify(c, c->scratch, v),
						k > ck ? ST_NEW : ST_OLD);
			}
			cenv_close(c);
			if (v != WFX_TX_ROWS)
				continue;
			/* the live cut hook: the same points, the commit is cut short */
			for (k = 0; k <= n; k++) {
				struct cenv *x = cenv_open(test, l, false);
				int ret;

				refs_wdev_cut_at(x->wd, k);
				ret = run(x, v);
				KUNIT_EXPECT_EQ(test, ret, k < n ? -EIO : 0);
				KUNIT_EXPECT_EQ(test, refs_wdev_nevents(x->wd), k);
				wfx_read_all(x->w, x->scratch);
				KUNIT_EXPECT_EQ(test, classify(x, x->scratch, v),
						k > ck ? ST_NEW : ST_OLD);
				cenv_close(x);
			}
		}
	}
}

/*
 * The cache may lose or reorder what a flush has not made durable: over a
 * chain of two commits without a flush after the checkpoint, the second
 * commit's flush is what makes the first checkpoint durable
 */
static void wcommit_subsets(struct kunit *test)
{
	int l, v;

	for (l = 0; l < NLAYOUT; l++) {
		for (v = 0; v <= WFX_TX_OBJ; v++) {
			struct cenv *c = cenv_open(test, l, true);
			u32 n, k, seed, first;

			KUNIT_ASSERT_EQ(test, run(c, v), 0);
			first = refs_wdev_nevents(c->wd);
			/* the second commit: its pages are the same roots again */
			KUNIT_ASSERT_EQ(test, wfx_next(c->w), 0);
			wfx_touch_required(c->w);
			KUNIT_ASSERT_EQ(test, refs_wtx_commit(&c->w->tx, false), 0);
			n = refs_wdev_nevents(c->wd);
			KUNIT_ASSERT_TRUE(test, n > first);
			for (k = 0; k <= n; k++) {
				for (seed = 1; seed <= 6; seed++) {
					int st;

					memcpy(c->scratch, c->w->img, c->w->isz);
					KUNIT_ASSERT_EQ(test,
							refs_wdev_replay_subset(c->wd, k, seed,
										c->scratch,
										c->w->isz), 0);
					st = classify_n(c, c->scratch, v, 2);
					KUNIT_EXPECT_NE(test, st, ST_BAD);
				}
			}
			cenv_close(c);
		}
	}
}

/*
 * The harness finds a broken order: pages, no flush, the checkpoint. Some
 * subset has the checkpoint without its pages (F-WR-040 rule 1).
 */
static void wcommit_wrong_order(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, false);
		struct cenv *bad = cenv_open(test, l, false);
		u32 n, i, seed, found = 0;

		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
		n = refs_wdev_nevents(c->wd);
		/* the same writes in the same order, the flush left out */
		for (i = 0; i < n; i++) {
			const struct refs_wev *e = refs_wdev_event(c->wd, i);

			if (e->kind == REFS_WEV_WRITE)
				KUNIT_ASSERT_EQ(test, refs_dev_write(&bad->wd->dev, e->off,
								     refs_wdev_data(c->wd, e),
								     e->len), 0);
		}
		n = refs_wdev_nevents(bad->wd);
		for (seed = 1; seed <= 64; seed++) {
			memcpy(bad->scratch, c->w->img, c->w->isz);
			KUNIT_ASSERT_EQ(test, refs_wdev_replay_subset(bad->wd, n, seed,
								      bad->scratch,
								      c->w->isz), 0);
			if (classify(bad, bad->scratch, WFX_TX_ROWS) == ST_BAD)
				found++;
		}
		KUNIT_EXPECT_GT(test, found, 0);
		cenv_close(bad);
		cenv_close(c);
	}
}

/*
 * T039: the checkpoint write torn at every sector: the old state each time,
 * until every sector that differs from the slot's old content has arrived (a
 * sector with the same bytes as before changes nothing)
 */
static void wcommit_torn(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, false);
		u32 cs = c->w->bp.cluster_size, nsec = cs / SECTOR, ck, bytes, seed, s;
		const struct refs_wev *e;
		const u8 *old, *nw;
		u32 last_diff = 0;

		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
		ck = ckpt_event(c);
		e = refs_wdev_event(c->wd, ck);
		KUNIT_ASSERT_EQ(test, e->len, cs);
		old = c->w->img + e->off;
		nw = refs_wdev_data(c->wd, e);
		for (s = 0; s < nsec; s++)
			if (memcmp(old + s * SECTOR, nw + s * SECTOR, SECTOR))
				last_diff = s + 1;
		/* the new checkpoint differs from the old content in a few sectors */
		KUNIT_ASSERT_TRUE(test, last_diff > 0 && last_diff < nsec);
		/* a prefix of the write, at each sector boundary */
		for (bytes = 0; bytes <= cs; bytes += SECTOR) {
			memcpy(c->scratch, c->w->img, c->w->isz);
			KUNIT_ASSERT_EQ(test, refs_wdev_replay_torn(c->wd, ck, bytes,
								    c->scratch,
								    c->w->isz), 0);
			/* the self checksum rejects it, the reader takes the other slot */
			KUNIT_EXPECT_EQ(test, classify(c, c->scratch, WFX_TX_ROWS),
					bytes >= last_diff * SECTOR ? ST_NEW : ST_OLD);
		}
		/* sectors that arrived in any order */
		for (seed = 1; seed <= 48; seed++) {
			u32 x = seed * 2654435761U;
			bool all = true;

			memcpy(c->scratch, c->w->img, c->w->isz);
			KUNIT_ASSERT_EQ(test, refs_wdev_replay(c->wd, ck, c->scratch,
							       c->w->isz), 0);
			for (s = 0; s < nsec; s++) {
				x = x * 1103515245U + 12345U;
				if ((x >> 16) & 1)
					memcpy(c->scratch + e->off + s * SECTOR,
					       nw + s * SECTOR, SECTOR);
				else if (memcmp(old + s * SECTOR, nw + s * SECTOR, SECTOR))
					all = false;
			}
			KUNIT_EXPECT_EQ(test, classify(c, c->scratch, WFX_TX_ROWS),
					all ? ST_NEW : ST_OLD);
		}
		/* with the differing sectors one by one missing: always the old state */
		for (s = 0; s < nsec; s++) {
			if (!memcmp(old + s * SECTOR, nw + s * SECTOR, SECTOR))
				continue;
			memcpy(c->scratch, c->w->img, c->w->isz);
			KUNIT_ASSERT_EQ(test, refs_wdev_replay(c->wd, ck, c->scratch,
							       c->w->isz), 0);
			memcpy(c->scratch + e->off, nw, cs);
			memcpy(c->scratch + e->off + s * SECTOR, old + s * SECTOR, SECTOR);
			KUNIT_EXPECT_EQ(test, classify(c, c->scratch, WFX_TX_ROWS), ST_OLD);
		}
		cenv_close(c);
	}
}

/*
 * T030: a commit never touches the VBR, the superblocks or the clusters
 * below the checkpoints, nor the checkpoint it is made from
 */
static void wcommit_untouched(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, false);
		struct wfx *w = c->w;
		u32 cs = w->bp.cluster_size;
		u64 clusters = w->bp.clusters;

		wfx_tx_standard(w, WFX_TX_ROWS);
		wfx_read_all(w, c->scratch);
		/* the first 0x20 clusters: VBR, superblock at 0x1E (F-WR-040 rule 6) */
		KUNIT_EXPECT_MEMEQ(test, c->scratch, w->img, 0x20 * (u64)cs);
		/* the superblock copies and the backup VBR at the end */
		KUNIT_EXPECT_MEMEQ(test, c->scratch + (clusters - 4) * cs,
				   w->img + (clusters - 4) * cs, 4 * (u64)cs);
		/* the checkpoint the new one was made from */
		KUNIT_EXPECT_MEMEQ(test, c->scratch + RB_CKPT_LCN1 * (u64)cs,
				   w->img + RB_CKPT_LCN1 * (u64)cs, cs);
		KUNIT_EXPECT_NE(test, memcmp(c->scratch + RB_CKPT_LCN0 * (u64)cs,
					     w->img + RB_CKPT_LCN0 * (u64)cs, cs), 0);
		cenv_close(c);
	}
}

/* One transaction without a test assertion in the way: the first error */
static int try_tx(struct wfx *w)
{
	static const u64 ids[] = { 3, 4 };
	struct refs_wtx_tbl tbl;
	struct refs_object o;
	struct refs_wnode n;
	struct refs_pageref nr, old;
	u32 need = refs_wckpt_required(w->bp.minor), i, j;
	int ret = wfx_begin(w);

	if (ret)
		return ret;
	/* a row into the leaf of object 0x500, its table row in both copies */
	ret = refs_obj_lookup(w->vol, 0x500, &o);
	if (ret)
		return ret;
	wfx_tbl_of_obj(0x500, &tbl);
	ret = refs_wtx_load(&w->tx, &tbl, &o.root, true, &n);
	if (ret)
		return ret;
	for (j = 0; j < ARRAY_SIZE(ids); j++) {
		u8 key[16], val[8];

		rb_obj_key(key, ids[j]);
		rb_put64(val, rb_tree_val(ids[j]));
		ret = refs_wnode_add(&n, key, 16, val, 8, 0);
		if (ret)
			break;
	}
	n.tree_rows += ARRAY_SIZE(ids);
	if (!ret)
		ret = refs_wtx_put(&w->tx, &n, &o.root, &nr);
	if (ret) {
		refs_wnode_release(&n);
		return ret;
	}
	ret = refs_wtx_obj_root(&w->tx, 0x500, &nr);
	/* the roots every step changes, each rewritten as it is */
	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		if (!(need & (1U << i)) || (w->tx.changed & (1U << i)))
			continue;
		ret = refs_wtx_global_tbl(i, &tbl);
		old = *refs_wtx_root(&w->tx, i);
		if (!ret)
			ret = refs_wtx_load(&w->tx, &tbl, &old, true, &n);
		if (!ret) {
			ret = refs_wtx_put(&w->tx, &n, &old, &nr);
			if (ret)
				refs_wnode_release(&n);
		}
		if (!ret)
			ret = refs_wtx_set_root(&w->tx, i, &nr);
	}
	if (ret)
		return ret;
	return refs_wtx_commit(&w->tx, true);
}

/*
 * Every allocation of a transaction failing in turn (the grow paths of the
 * dirty set, the slots and the freed list included): -ENOMEM, a failed
 * handle, and nothing leaked or freed twice (the sanitizer runs
 * this too)
 */
static void wcommit_enomem(struct kunit *test)
{
	static const int lays[] = { 0, 2, 5 };
	u32 li, n;

	for (li = 0; li < ARRAY_SIZE(lays); li++) {
		bool done = false;

		for (n = 0; n < 3000 && !done; n++) {
			struct wfx *w = wfx_make(test, lays[li]);
			int ret;

			wfx_mem(w);
			wfx_open(w);
			refs_user_fail_alloc_after(n);
			ret = try_tx(w);
			refs_user_fail_alloc_after(-1);
			if (!ret) {
				done = true;
				KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_COMMITTED);
			} else {
				KUNIT_EXPECT_EQ(test, ret, -ENOMEM);
				/* a handle that failed is final */
				if (w->tx.base_buf && w->tx.state == REFS_WTX_FAILED)
					KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true),
							-EIO);
			}
			wfx_free(w);
		}
		KUNIT_EXPECT_TRUE(test, done);
	}
}

#define MAX_PAIRS	32

struct pairs {
	const char *check[MAX_PAIRS];
	const char *fact[MAX_PAIRS];
	u32 n;
};

static bool pair_in(const struct pairs *p, const char *check, const char *fact)
{
	u32 i;

	for (i = 0; i < p->n; i++)
		if (!strcmp(p->check[i], check) && !strcmp(p->fact[i], fact))
			return true;
	return false;
}

/* The (check, fact) pairs the strict checker reports on an image */
static void strict_pairs(struct cenv *c, const u8 *image, struct pairs *out)
{
	struct refs_strict_report r = {};
	struct refs_dev *d = NULL;
	struct refs_volume *vol = NULL;
	u32 i;

	memset(out, 0, sizeof(*out));
	KUNIT_ASSERT_EQ(c->test, refs_memdev_create(image, c->w->isz, &d), 0);
	KUNIT_ASSERT_EQ(c->test, refs_volume_open(d, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(c->test, refs_strict_run(vol, &r), 0);
	for (i = 0; i < r.n && out->n < MAX_PAIRS; i++)
		if (!pair_in(out, r.f[i].check, r.f[i].fact)) {
			out->check[out->n] = r.f[i].check;
			out->fact[out->n++] = r.f[i].fact;
		}
	refs_strict_free(&r);
	refs_volume_close(vol);
	refs_dev_put(d);
}

/*
 * The strict checker on the result (spec 030 T029, T040 at unit level): no
 * finding beyond what the unchanged builder volume has, with every payload
 * choice; in particular none of S10 (the payload fields)
 */
static void wcommit_strict(struct kunit *test)
{
	int l, v, m;

	for (l = 0; l < NLAYOUT; l++) {
		for (v = 0; v <= WFX_TX_OBJ; v++) {
			for (m = REFS_WCKPT_PL_KEEP; m <= REFS_WCKPT_PL_NONE; m++) {
				struct cenv *c = cenv_open(test, l, false);
				struct pairs base, cur;
				u32 i;

				c->w->opts.payload = m;
				strict_pairs(c, c->w->img, &base);
				KUNIT_ASSERT_EQ(test, run(c, v), 0);
				wfx_read_all(c->w, c->scratch);
				strict_pairs(c, c->scratch, &cur);
				for (i = 0; i < cur.n; i++) {
					/* S8 needs a clean payload: reported as not checked */
					if (m == REFS_WCKPT_PL_NONE &&
					    !strcmp(cur.check[i], "S8"))
						continue;
					/*
					 * the builders write no log: S11 says so on a
					 * clean volume, S15 on one without the clean
					 * payload
					 */
					if (!strcmp(cur.check[i], "S15") &&
					    !strcmp(cur.fact[i], "F-LOG-001") &&
					    pair_in(&base, "S11", "F-LOG-001"))
						continue;
					KUNIT_EXPECT_TRUE(test, pair_in(&base, cur.check[i],
									cur.fact[i]));
					KUNIT_EXPECT_NE(test, strcmp(cur.check[i], "S10"), 0);
				}
				cenv_close(c);
			}
		}
	}
}

/* The checkpoint in slot @slot of an image, parsed; 0 when it is valid */
static int ckpt_at(struct cenv *c, const u8 *image, u64 lcn,
		   struct refs_ckpt *ck)
{
	const struct wfx *w = c->w;

	return refs_ckpt_parse(image + lcn * w->bp.cluster_size,
			       &w->vol->vbr, lcn, ck);
}

static const u64 dm_usn[REFS_WCKPT_USN_COUNT] = {
	0x1000, 0x2D40, 0, 0
};

/*
 * Spec 030 (2.1 part, 037 T015): the clean dismount after a commit is a
 * flush, a checkpoint with the clean payload, a flush, the second one, a
 * flush (F-WR-010, F-WR-040 rules 3 and 4); both slots then carry the
 * payload with the USN values handed in (F-CKPT-048, F-USN-004), the same
 * roots, clocks one apart; the handle goes on (a freeze) and its next
 * commit has no payload again (F-WR-007)
 */
static void wcommit_dismount(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, true);
		struct wfx *w = c->w;
		struct refs_ckpt *a, *b;
		u32 cs = w->bp.cluster_size, n0, n, i, pl;
		u64 slot_a;
		const u8 *pa, *pb;

		a = kunit_kzalloc(test, sizeof(*a), GFP_KERNEL);
		b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
		KUNIT_ASSERT_TRUE(test, a && b);
		/* the writer's payload choice (F-WR-007) */
		w->opts.payload = REFS_WCKPT_PL_NONE;
		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
		/* a mid-session checkpoint: no payload (F-WR-006, F-WR-007) */
		wfx_read_all(w, c->scratch);
		KUNIT_ASSERT_EQ(test, ckpt_at(c, c->scratch, RB_CKPT_LCN0, a), 0);
		KUNIT_EXPECT_EQ(test, a->pl_off, 0);
		KUNIT_EXPECT_EQ(test, a->pl_len, 0);
		n0 = refs_wdev_nevents(c->wd);
		slot_a = w->tx.target_lcn;
		KUNIT_ASSERT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), 0);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_COMMITTED);
		n = refs_wdev_nevents(c->wd);
		KUNIT_ASSERT_EQ(test, n, n0 + 5);
		for (i = 0; i < 5; i++) {
			const struct refs_wev *e = refs_wdev_event(c->wd, n0 + i);

			KUNIT_EXPECT_EQ(test, e->kind,
					i % 2 ? REFS_WEV_WRITE : REFS_WEV_FLUSH);
			if (i % 2) {
				KUNIT_EXPECT_EQ(test, e->len, cs);
				KUNIT_EXPECT_EQ(test, e->off,
						(i == 1 ? slot_a :
						 (slot_a == RB_CKPT_LCN0 ?
						  RB_CKPT_LCN1 : RB_CKPT_LCN0)) * (u64)cs);
			}
		}
		/* two more checkpoints, each durable */
		KUNIT_EXPECT_EQ(test, w->al.nckpted, 3);
		KUNIT_EXPECT_EQ(test, w->al.ndurable, 3);
		KUNIT_EXPECT_FALSE(test, w->tx.ckpt_unflushed);
		wfx_read_all(w, c->scratch);
		KUNIT_ASSERT_EQ(test, ckpt_at(c, c->scratch, RB_CKPT_LCN0, a), 0);
		KUNIT_ASSERT_EQ(test, ckpt_at(c, c->scratch, RB_CKPT_LCN1, b), 0);
		pl = w->bp.minor >= 14 ? 0x388 : 0x680;
		KUNIT_EXPECT_EQ(test, a->pl_off, pl);
		KUNIT_EXPECT_EQ(test, b->pl_off, pl);
		KUNIT_EXPECT_EQ(test, a->pl_len, REFS_WCKPT_PAYLOAD_LEN);
		KUNIT_EXPECT_EQ(test, b->pl_len, REFS_WCKPT_PAYLOAD_LEN);
		KUNIT_EXPECT_FALSE(test, a->unclean);
		KUNIT_EXPECT_FALSE(test, b->unclean);
		pa = c->scratch + RB_CKPT_LCN0 * (u64)cs;
		pb = c->scratch + RB_CKPT_LCN1 * (u64)cs;
		for (i = 0; i < REFS_WCKPT_USN_COUNT; i++) {
			KUNIT_EXPECT_EQ(test, refs_le64(pa + pl + 8 * i), dm_usn[i]);
			KUNIT_EXPECT_EQ(test, refs_le64(pb + pl + 8 * i), dm_usn[i]);
		}
		/* clocks one apart, above the commit's; roots the same (F-WR-010) */
		KUNIT_EXPECT_EQ(test, a->clock > b->clock ? a->clock - b->clock :
				b->clock - a->clock, 1);
		KUNIT_EXPECT_EQ(test, a->clock > b->clock ? a->clock : b->clock,
				c->old_clock + 3);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++)
			KUNIT_EXPECT_EQ(test, memcmp(&a->roots[i], &b->roots[i],
						     sizeof(a->roots[i])), 0);
		KUNIT_EXPECT_EQ(test, classify_n(c, c->scratch, WFX_TX_ROWS, 3),
				ST_NEW);
		/* a freeze goes on: the next commit has no payload again */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		wfx_read_all(w, c->scratch);
		KUNIT_ASSERT_EQ(test, ckpt_at(c, c->scratch, w->tx.base.lcn, a), 0);
		KUNIT_EXPECT_EQ(test, a->pl_len, 0);
		KUNIT_EXPECT_EQ(test, a->clock, c->old_clock + 4);
		/* without USN values the payload is four zeros */
		KUNIT_ASSERT_EQ(test, refs_wtx_dismount(&w->tx, NULL), 0);
		wfx_read_all(w, c->scratch);
		KUNIT_ASSERT_EQ(test, ckpt_at(c, c->scratch, w->tx.base.lcn, a), 0);
		KUNIT_EXPECT_EQ(test, a->pl_len, REFS_WCKPT_PAYLOAD_LEN);
		pa = c->scratch + w->tx.base.lcn * (u64)cs;
		for (i = 0; i < REFS_WCKPT_USN_COUNT; i++)
			KUNIT_EXPECT_EQ(test, refs_le64(pa + pl + 8 * i), 0);
		cenv_close(c);
	}
}

/* What the dismount refuses, and its cut points */
static void wcommit_dismount_cuts(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, false);
		struct wfx *w = c->w;
		u8 *base;
		u32 n0, n, k;

		/* a handle never begun */
		KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), -EINVAL);
		/* an open transaction with changes: commit it first */
		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_OBJ), 0);
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		n0 = refs_wdev_nevents(c->wd);
		KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), -EBUSY);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), n0);
		/* an aborted handle may dismount: the base is unchanged */
		refs_wtx_abort(&w->tx);
		KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), 0);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), n0 + 5);
		cenv_close(c);

		/* every cut of commit plus dismount: old, new not clean, new clean */
		c = cenv_open(test, l, false);
		w = c->w;
		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
		n0 = refs_wdev_nevents(c->wd);
		KUNIT_ASSERT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), 0);
		n = refs_wdev_nevents(c->wd);
		base = kunit_kzalloc(test, w->isz, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, base);
		for (k = 0; k <= n; k++) {
			struct refs_dev *d = NULL;
			struct refs_volume *vol = NULL;
			int st;

			memcpy(c->scratch, w->img, w->isz);
			KUNIT_ASSERT_EQ(test, refs_wdev_replay(c->wd, k, c->scratch,
							       w->isz), 0);
			st = classify_n(c, c->scratch, WFX_TX_ROWS, 3);
			KUNIT_EXPECT_NE(test, st, ST_BAD);
			if (k >= n0)
				KUNIT_EXPECT_EQ(test, st, ST_NEW);
			/* clean exactly once the first dismount checkpoint is in */
			KUNIT_ASSERT_EQ(test, refs_memdev_create(c->scratch, w->isz,
								 &d), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(d, NULL, &vol), 0);
			if (k >= n0 + 2)
				KUNIT_EXPECT_FALSE(test, vol->ck.unclean);
			refs_volume_close(vol);
			refs_dev_put(d);
		}
		cenv_close(c);

		/* a write error in the sequence poisons; the volume reads whole */
		for (k = 0; k < 5; k++) {
			c = cenv_open(test, l, false);
			w = c->w;
			KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
			n0 = refs_wdev_nevents(c->wd);
			refs_wdev_fail_at(c->wd, n0 + k);
			KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), -EIO);
			KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
			KUNIT_EXPECT_EQ(test, w->al.npoison, k ? 1 : 0);
			KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), -EIO);
			KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), n0 + k);
			wfx_read_all(w, c->scratch);
			KUNIT_EXPECT_EQ(test, classify_n(c, c->scratch, WFX_TX_ROWS, 3),
					ST_NEW);
			cenv_close(c);
		}
	}
}

/*
 * The poison path (2.1: 034 FR-036, 037 FR-009, 038 FR-006): an error after
 * an operation's first change drops the open transaction, nothing is
 * written, every later change and the dismount fail with -EIO, a new
 * handle on the allocator is refused, and the volume reads as committed
 * before, not clean
 */
static void wcommit_poison(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct cenv *c = cenv_open(test, l, false);
		struct wfx *w = c->w;
		struct refs_wtx tx2;
		u32 n0;

		w->opts.payload = REFS_WCKPT_PL_NONE;
		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_ROWS), 0);
		/* the next operation changes pages, then fails */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_ASSERT_TRUE(test, w->tx.ndirty > 0);
		n0 = refs_wdev_nevents(c->wd);
		KUNIT_EXPECT_EQ(test, refs_wtx_poison(&w->tx, -EBADMSG), -EBADMSG);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
		KUNIT_EXPECT_EQ(test, w->tx.ndirty, 0);
		KUNIT_EXPECT_EQ(test, w->al.naborts, 1);
		KUNIT_EXPECT_EQ(test, w->al.npoison, 1);
		/* sticky: the first error stays, nothing more is written */
		KUNIT_EXPECT_EQ(test, refs_wtx_poison(&w->tx, -ENOSPC), -EBADMSG);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_next(&w->tx), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, dm_usn), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_begin(&tx2, &w->vol->pc,
						     &w->vol->cmap, &w->vol->sb,
						     &wfx_alloc_ops, &w->al, NULL),
				-EIO);
		refs_wtx_release(&tx2);
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(c->wd), n0);
		/* reads go on from the last commit; the volume is not clean */
		wfx_read_all(w, c->scratch);
		KUNIT_EXPECT_EQ(test, classify(c, c->scratch, WFX_TX_ROWS), ST_NEW);
		{
			struct refs_dev *d = NULL;
			struct refs_volume *vol = NULL;

			KUNIT_ASSERT_EQ(test, refs_memdev_create(c->scratch, w->isz,
								 &d), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(d, NULL, &vol), 0);
			KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
			refs_volume_close(vol);
			refs_dev_put(d);
		}
		/* a committed handle poisons the same way; 0 means -EIO */
		cenv_close(c);
		c = cenv_open(test, l, false);
		KUNIT_ASSERT_EQ(test, run(c, WFX_TX_OBJ), 0);
		KUNIT_EXPECT_EQ(test, refs_wtx_poison(&c->w->tx, 0), -EIO);
		KUNIT_EXPECT_EQ(test, c->w->al.naborts, 0);
		KUNIT_EXPECT_EQ(test, c->w->al.npoison, 1);
		KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&c->w->tx, NULL), -EIO);
		cenv_close(c);
	}
}

/* ---- ReFS 1.1 and 1.2 (spec 057 T029) ---- */

#define V1_BS		REFS_V1X_BLOCK_SIZE
#define V1_DOCS		0x701	/* a folder of one page with one file */
#define V1_DEEP		0x702	/* its many.bin has a page of its own */
#define V1_REC_OWN	0x320	/* a file's clusters in its record (F-V1X-051) */
#define V1_REF_OFF	0x98	/* the root references of a checkpoint */
#define V1_LOG		64

/* What the allocator was asked, in order */
struct v1_call {
	bool take;
	enum refs_walloc_kind k;
	const struct refs_w1x_own *own;
	u64 block;
};

/*
 * The simplest allocator that keeps the rules of 1.x: a page goes to a clear
 * block of a cluster of its owner that nothing left in this transaction, else
 * to the next new cluster; an allocator page to the next block of the runs
 */
struct v1_alloc {
	struct v1_call log[V1_LOG];
	u32 n;
	u64 next;	/* new cluster */
	u64 run;	/* new block of the runs */
	u32 checks;
	u32 aborts;
	u32 poisons;
	u32 ckpts;
	u32 durables;
	bool keep_gone;	/* settle forgets the clusters without a page */
};

static bool v1_left(const struct v1_alloc *a, u64 block)
{
	u32 i;

	for (i = 0; i < a->n; i++)
		if (!a->log[i].take && a->log[i].block == block)
			return true;
	return false;
}

static int v1_take(void *ctx, enum refs_walloc_kind k, u32 n,
		   struct refs_w1x_own *own, struct refs_walloc_place *out)
{
	struct v1_alloc *a = ctx;
	u64 b = 0;
	u32 i, c;

	/* one block, and an owner exactly where F-V1X-051 has one */
	if (n != 1 || !(k == REFS_WA_PAGE) != !own || k == REFS_WA_PAGE_CONT ||
	    a->n == V1_LOG)
		return -EINVAL;
	if (!own)
		b = a->run++;
	for (i = 0; own && !b && i < own->n; i++)
		for (c = 0; !b && c < 4; c++)
			if (!(own->rows[i].set & (1U << c)) &&
			    !v1_left(a, own->rows[i].start + c)) {
				own->rows[i].set |= 1U << c;
				own->rows[i].gone = false;
				b = own->rows[i].start + c;
			}
	if (own && !b) {
		if (own->n == own->cap)
			return -EFBIG;
		b = a->next;
		a->next += 4;
		own->rows[own->n].start = b;
		own->rows[own->n].gone = false;
		own->rows[own->n++].set = 1;
	}
	a->log[a->n++] = (struct v1_call){ true, k, own, b };
	*out = (struct refs_walloc_place){ b, b, 1 };
	return 0;
}

static int v1_free_at(void *ctx, enum refs_walloc_kind k, u64 lcn, u32 n,
		      struct refs_w1x_own *own)
{
	struct v1_alloc *a = ctx;
	u32 i;

	if (n != 1 || !(k == REFS_WA_PAGE) != !own || a->n == V1_LOG)
		return -EINVAL;
	for (i = 0; own && i < own->n; i++)
		if (own->rows[i].start == (lcn & ~3ULL))
			break;
	if (own && (i == own->n || !(own->rows[i].set & (1U << (lcn & 3)))))
		return -EROFS;
	if (own) {
		own->rows[i].set &= ~(1U << (lcn & 3));
		own->rows[i].gone = !own->rows[i].set;
	}
	a->log[a->n++] = (struct v1_call){ false, k, own, lcn };
	return 0;
}

static int v1_settle(void *ctx, struct refs_wtx *tx)
{
	struct v1_alloc *a = ctx;
	struct refs_w1x_own *own;
	u32 i = 0, k, w;

	while (!a->keep_gone && (own = refs_wtx_own_next(tx, &i))) {
		for (k = 0, w = 0; k < own->n; k++)
			if (!own->rows[k].gone)
				own->rows[w++] = own->rows[k];
		own->n = w;
	}
	return 0;
}

static void v1_durable(void *ctx, u64 clock)
{
	((struct v1_alloc *)ctx)->durables++;
}

static void v1_abort(void *ctx)
{
	((struct v1_alloc *)ctx)->aborts++;
}

static void v1_ckpted(void *ctx)
{
	((struct v1_alloc *)ctx)->ckpts++;
	((struct v1_alloc *)ctx)->n = 0;
}

static void v1_poison(void *ctx)
{
	((struct v1_alloc *)ctx)->poisons++;
}

static int v1_status(void *ctx)
{
	return ((struct v1_alloc *)ctx)->poisons ? -EIO : 0;
}

static int v1_own_check(void *ctx, const struct refs_w1x_own *own)
{
	((struct v1_alloc *)ctx)->checks++;
	return 0;
}

static const struct refs_walloc_ops v1_ops = {
	.take = v1_take,
	.free_at = v1_free_at,
	.settle = v1_settle,
	.durable = v1_durable,
	.abort = v1_abort,
	.checkpointed = v1_ckpted,
	.poison = v1_poison,
	.status = v1_status,
	.own_check = v1_own_check,
};

struct v1env {
	struct kunit *test;
	u8 *img;	/* as built */
	u8 *scratch;
	u64 bytes;
	struct refs_dev *mem;
	struct refs_wdev *wd;
	struct refs_volume *vol;
	struct v1_alloc al;
	struct refs_wtx tx;
};

static int v1_begin(struct v1env *e)
{
	struct refs_wtx_opts o = { .payload = REFS_WCKPT_PL_NONE };

	return refs_wtx_begin(&e->tx, &e->vol->pc, &e->vol->cmap, &e->vol->sb,
			      &v1_ops, &e->al, &o);
}

static void v1_open(struct kunit *test, struct v1env *e, u8 minor)
{
	memset(e, 0, sizeof(*e));
	e->test = test;
	e->img = rb_v1x_volume(minor, RB_V1X_MORE, &e->bytes);
	KUNIT_ASSERT_NOT_NULL(test, e->img);
	e->scratch = malloc(e->bytes);
	KUNIT_ASSERT_NOT_NULL(test, e->scratch);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(e->img, e->bytes, &e->mem), 0);
	KUNIT_ASSERT_EQ(test, refs_wdev_create(e->mem, &e->wd), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(&e->wd->dev, NULL, &e->vol), 0);
	e->al.next = 0x800;
	e->al.run = 0x50;
	KUNIT_ASSERT_EQ(test, v1_begin(e), 0);
}

static void v1_close(struct v1env *e)
{
	refs_wtx_release(&e->tx);
	refs_volume_close(e->vol);
	refs_wdev_free(e->wd);
	refs_dev_put(e->mem);
	refs_free(e->img);
	free(e->scratch);
}

/* The root page of a folder as the transaction has it */
static void v1_root(struct v1env *e, u64 dir, struct refs_wtx_tbl *tbl,
		    struct refs_pageref *ref, struct refs_wnode *n)
{
	struct refs_object o;

	KUNIT_ASSERT_EQ(e->test, refs_obj_lookup(e->vol, dir, &o), 0);
	*tbl = (struct refs_wtx_tbl){ .table_id = dir, .schema = 0x130 };
	*ref = o.root;
	KUNIT_ASSERT_EQ(e->test, refs_wtx_load(&e->tx, tbl, ref, true, n), 0);
}

/* The root page of a folder of one page goes to a new place */
static int v1_move(struct v1env *e, u64 dir)
{
	struct refs_pageref ref, nw;
	struct refs_wtx_tbl tbl;
	struct refs_wnode n;
	int ret;

	v1_root(e, dir, &tbl, &ref, &n);
	ret = refs_wtx_put(&e->tx, &n, &ref, &nw);
	if (ret)
		refs_wnode_release(&n);
	return ret ? ret : refs_wtx_obj_root(&e->tx, dir, &nw);
}

/* The row of the file whose record names the most, by its record's length */
static struct refs_wrow *v1_file_row(struct refs_wnode *n, u32 nth)
{
	u32 i;

	for (i = 0; i < n->nrows; i++)
		if (n->rows[i].val_len == RB_V1X_REC_LEN &&
		    !(refs_le32(n->rows[i].val + 8) & 1) && !nth--)
			return &n->rows[i];
	return NULL;
}

/* What a commit writes and in which order; what stays (FR-017, FR-024) */
static void wcommit_v1x_page(struct kunit *test)
{
	struct v1env e;
	u8 minor;

	for (minor = 1; minor <= 2; minor++) {
		const struct refs_w1x_own *own;
		struct refs_object o, o2;
		struct refs_volume *v2;
		struct refs_ckpt base;
		struct refs_dev *d;
		struct refs_wtx_tbl tbl;
		struct refs_pageref ref;
		struct refs_wnode n;
		u8 want[V1_BS];
		u32 i, k;
		u64 ck;

		v1_open(test, &e, minor);
		base = e.tx.base;
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(e.vol, V1_DOCS, &o), 0);
		KUNIT_ASSERT_EQ(test, v1_move(&e, V1_DOCS), 0);
		KUNIT_EXPECT_EQ(test, e.tx.changed, REFS_WCKPT_ROOT(0));
		/* the folder's page beside its old place, in its own cluster */
		KUNIT_ASSERT_EQ(test, e.al.n, 4);
		KUNIT_EXPECT_TRUE(test, e.al.log[0].take && e.al.log[2].take);
		KUNIT_EXPECT_EQ(test, e.al.log[0].block, o.root.lcn[0] + 1);
		KUNIT_EXPECT_EQ(test, e.al.log[1].block, o.root.lcn[0]);
		KUNIT_EXPECT_EQ(test, e.al.log[2].block, base.roots[0].lcn[0] + 1);
		KUNIT_EXPECT_NE(test, (long)e.al.log[0].own, (long)e.al.log[2].own);
		KUNIT_EXPECT_EQ(test, e.al.checks, 2);
		KUNIT_ASSERT_EQ(test, refs_wdev_nevents(e.wd), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&e.tx, true), 0);

		/* two pages, flush, the older checkpoint, flush: one block each */
		KUNIT_ASSERT_EQ(test, refs_wdev_nevents(e.wd), 5);
		for (i = 0; i < 5; i++) {
			const struct refs_wev *ev = refs_wdev_event(e.wd, i);

			KUNIT_ASSERT_EQ(test, ev->kind, i == 2 || i == 4 ?
					REFS_WEV_FLUSH : REFS_WEV_WRITE);
			if (ev->kind == REFS_WEV_WRITE)
				KUNIT_ASSERT_EQ(test, ev->len, V1_BS);
		}
		KUNIT_EXPECT_EQ(test, refs_wdev_event(e.wd, 0)->off,
				(o.root.lcn[0] + 1) * V1_BS);
		KUNIT_EXPECT_EQ(test, refs_wdev_event(e.wd, 1)->off,
				(base.roots[0].lcn[0] + 1) * V1_BS);
		ck = e.vol->sb.ckpt_lcn[1 - base.copy];
		KUNIT_EXPECT_EQ(test, refs_wdev_event(e.wd, 3)->off, ck * V1_BS);
		KUNIT_EXPECT_EQ(test, e.al.ckpts, 1);
		KUNIT_EXPECT_EQ(test, e.al.durables, 1);

		/* the checkpoint: the base with a clock, a root, no payload */
		KUNIT_ASSERT_EQ(test, refs_dev_read(e.mem, ck * V1_BS, e.scratch,
						    V1_BS), 0);
		memcpy(want, e.img + base.lcn * V1_BS, V1_BS);
		refs_put_le64(want, ck);
		refs_put_le64(want + 0x08, base.clock + 1);
		refs_put_le64(want + REFS_V1X_CKPT_CLOCK_OFF, base.clock + 1);
		refs_put_le64(want + REFS_V1X_CKPT_PAYLOAD_OFF, 0);
		memcpy(want + 0x80, e.scratch + 0x80, 0x18);
		memcpy(want + V1_REF_OFF, e.scratch + V1_REF_OFF, 0x18);
		KUNIT_EXPECT_MEMEQ(test, e.scratch, want, V1_BS);

		/* the readers, and the second roots: one page, the new one */
		KUNIT_ASSERT_EQ(test, refs_dev_read(e.mem, 0, e.scratch, e.bytes),
				0);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(e.scratch, e.bytes, &d), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(d, NULL, &v2), 0);
		KUNIT_EXPECT_EQ(test, v2->ck.clock, base.clock + 1);
		KUNIT_EXPECT_TRUE(test, v2->ck.unclean);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(v2, V1_DOCS, &o2), 0);
		KUNIT_EXPECT_EQ(test, o2.root.lcn[0], o.root.lcn[0] + 1);
		refs_volume_close(v2);
		refs_dev_put(d);
		KUNIT_ASSERT_EQ(test, refs_wtx_next(&e.tx), 0);
		tbl = (struct refs_wtx_tbl){ .table_id = V1_DOCS, .schema = 0x130 };
		KUNIT_ASSERT_EQ(test, refs_wtx_load(&e.tx, &tbl, &o2.root, true, &n),
				0);
		own = n.own;
		KUNIT_ASSERT_EQ(test, own->n, 1);
		KUNIT_EXPECT_EQ(test, own->rows[0].set, 2);
		refs_wnode_release(&n);
		KUNIT_ASSERT_EQ(test, refs_wtx_tbl(&e.tx, 0, &tbl), 0);
		ref = *refs_wtx_root(&e.tx, 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_load(&e.tx, &tbl, &ref, true, &n), 0);
		KUNIT_EXPECT_EQ(test, n.own->rows[0].set, 2);
		refs_wnode_release(&n);

		/* nothing else changed on the volume */
		for (k = 0; k < e.bytes / V1_BS; k++) {
			bool may = k == ck || k == o.root.lcn[0] + 1 ||
				   k == base.roots[0].lcn[0] + 1;

			KUNIT_ASSERT_TRUE(test, may ||
					  !memcmp(e.scratch + (u64)k * V1_BS,
						  e.img + (u64)k * V1_BS, V1_BS));
		}

		/* the clean unmount: both slots, no root changed (FR-027) */
		KUNIT_ASSERT_EQ(test, refs_wtx_dismount(&e.tx, NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_ckpt_read(&e.wd->dev, &e.vol->vbr,
						     &e.vol->sb, &base), 0);
		KUNIT_EXPECT_FALSE(test, base.unclean);
		KUNIT_EXPECT_EQ(test, base.clock, e.tx.base.clock);
		KUNIT_EXPECT_EQ(test, base.other_clock + 1, base.clock);
		for (i = 0; i < 2; i++) {
			KUNIT_ASSERT_EQ(test,
					refs_dev_read(e.mem, e.vol->sb.ckpt_lcn[i] *
						      V1_BS, e.scratch, V1_BS), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(e.scratch +
							REFS_V1X_CKPT_PAYLOAD_OFF),
					0x128);
			KUNIT_EXPECT_EQ(test, refs_le32(e.scratch +
							REFS_V1X_CKPT_PAYLOAD_LEN),
					0x20);
		}
		v1_close(&e);
	}
}

/* A page place is asked with the right owner, or not at all (FR-021) */
static void wcommit_v1x_owner(struct kunit *test)
{
	static const u8 key[24] = { 1 };
	struct refs_wtx_own *dir, *file, *none = NULL;
	struct refs_pageref ref, leaf, nw;
	struct refs_wtx_tbl tbl, at;
	struct refs_wnode n, p;
	struct refs_wrow *r;
	struct v1env e;
	u64 page;
	u32 i;

	v1_open(test, &e, 2);
	/* a new page that is not a root: nobody can guess its owner */
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&p, &e.vol->vbr, V1_DOCS, 0x120, 0,
					      false, NULL, 0, NULL, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wtx_put(&e.tx, &p, NULL, &nw), -EINVAL);
	v1_root(&e, V1_DOCS, &tbl, &ref, &n);
	KUNIT_ASSERT_EQ(test, refs_wtx_own_table(&e.tx, &tbl, &ref, &dir), 0);
	KUNIT_ASSERT_NOT_NULL(test, dir);
	KUNIT_EXPECT_EQ(test, refs_wtx_put(&e.tx, &p, NULL, &nw), -EINVAL);

	/* its folder's page and its file's page: the same ID, other clusters */
	r = v1_file_row(&n, 0);
	KUNIT_ASSERT_NOT_NULL(test, r);
	KUNIT_ASSERT_EQ(test, refs_wtx_own_file(&e.tx, V1_DOCS, r->key, r->key_len,
						r->val, r->val_len, &file), 0);
	KUNIT_ASSERT_NOT_NULL(test, file);
	KUNIT_EXPECT_NE(test, (long)dir, (long)file);
	KUNIT_ASSERT_EQ(test, refs_wtx_put_own(&e.tx, &p, NULL, file, &leaf), 0);
	KUNIT_EXPECT_EQ(test, leaf.lcn[0], 0x800);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&p, &e.vol->vbr, V1_DOCS, 0x130, 0,
					      false, NULL, 0, NULL, NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_put_own(&e.tx, &p, NULL, dir, &nw), 0);
	KUNIT_EXPECT_EQ(test, nw.lcn[0], ref.lcn[0] + 1);
	KUNIT_EXPECT_NE(test, (long)e.al.log[0].own, (long)e.al.log[1].own);
	/* the owner of a dirty page is known, another one is refused */
	KUNIT_EXPECT_EQ(test, refs_wtx_drop_own(&e.tx, V1_DOCS, &leaf, dir),
			-EINVAL);
	KUNIT_ASSERT_EQ(test, refs_wtx_drop(&e.tx, V1_DOCS, &leaf), 0);
	KUNIT_EXPECT_EQ(test, (long)e.al.log[2].own, (long)e.al.log[0].own);

	/* a record that is a folder's has no clusters, nor has other bytes */
	for (i = 0; i < n.nrows; i++)
		if (n.rows[i].val_len != RB_V1X_REC_LEN ||
		    (refs_le32(n.rows[i].val + 8) & 1))
			KUNIT_EXPECT_EQ(test,
					refs_wtx_own_file(&e.tx, V1_DOCS, key, 24,
							  n.rows[i].val,
							  n.rows[i].val_len,
							  &none), -EINVAL);
	refs_wnode_release(&n);

	/* the allocator tables have no owner; a put with one is refused */
	KUNIT_ASSERT_EQ(test, refs_wtx_tbl(&e.tx, 2, &at), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_own_table(&e.tx, &at,
						 refs_wtx_root(&e.tx, 2), &none), 0);
	KUNIT_EXPECT_NULL(test, none);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&e.tx, &at, refs_wtx_root(&e.tx, 2),
					    true, &p), 0);
	KUNIT_EXPECT_EQ(test, refs_wtx_put_own(&e.tx, &p, refs_wtx_root(&e.tx, 2),
					       dir, &nw), -EINVAL);
	KUNIT_ASSERT_EQ(test, refs_wtx_put(&e.tx, &p, refs_wtx_root(&e.tx, 2),
					   &nw), 0);
	KUNIT_EXPECT_EQ(test, nw.lcn[0], 0x50);
	refs_wtx_abort(&e.tx);

	/*
	 * the page of a stream table: the clusters are in the file's record,
	 * not in the folder's root page, which has the page's ID
	 */
	KUNIT_ASSERT_EQ(test, refs_wtx_next(&e.tx), 0);
	e.al.n = 0;
	v1_root(&e, V1_DEEP, &tbl, &ref, &n);
	KUNIT_ASSERT_EQ(test, n.level, 1);
	page = 0;
	for (i = 0; !page && i < n.nrows; i++) {
		u32 k;

		KUNIT_ASSERT_EQ(test, refs_pageref_parse(n.rows[i].val, 24, 24, 0,
							 &leaf), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_load(&e.tx, &tbl, &leaf, false, &p),
				0);
		for (k = 0; !page && (r = v1_file_row(&p, k)); k++) {
			KUNIT_ASSERT_EQ(test,
					refs_wtx_own_file(&e.tx, V1_DEEP, r->key,
							  r->key_len, r->val,
							  r->val_len, &file), 0);
			if (e.tx.own[e.tx.nown - 1]->rows.n)
				page = e.tx.own[e.tx.nown - 1]->rows.rows[0].start;
		}
		refs_wnode_release(&p);
	}
	refs_wnode_release(&n);
	KUNIT_ASSERT_NE(test, page, 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(e.mem, page * V1_BS, e.scratch, V1_BS),
			0);
	leaf = (struct refs_pageref){};
	{
		u64 lcn[REFS_REF_LCNS] = { page };

		KUNIT_ASSERT_EQ(test, refs_pageref_build(&leaf, REFS_CSUM_CRC64, lcn,
							 1, e.scratch, V1_BS), 0);
	}
	tbl.schema = 0x120;
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&e.tx, &tbl, &leaf, false, &p), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_put_own(&e.tx, &p, &leaf, file, &nw), 0);
	KUNIT_EXPECT_EQ(test, nw.lcn[0], page + 1);
	refs_wtx_abort(&e.tx);
	KUNIT_EXPECT_EQ(test, e.tx.nown, 0);
	v1_close(&e);
}

/* The clusters reach the root page and the record before the seal */
static void wcommit_v1x_stored(struct kunit *test)
{
	struct refs_pageref ref, nref, leaf;
	struct refs_wtx_own *file;
	struct refs_w1x_own own;
	struct refs_wtx_tbl tbl;
	struct refs_wnode n, p;
	struct refs_wrow *r;
	struct v1env e;
	int mode;

	/* 0: as it should; 1: the record is not put; 2: a cluster is kept */
	for (mode = 0; mode < 3; mode++) {
		v1_open(test, &e, 1);
		e.al.keep_gone = mode == 2;
		v1_root(&e, V1_DOCS, &tbl, &ref, &n);
		r = v1_file_row(&n, 0);
		KUNIT_ASSERT_NOT_NULL(test, r);
		KUNIT_ASSERT_EQ(test, refs_wtx_own_file(&e.tx, V1_DOCS, r->key,
							r->key_len, r->val,
							r->val_len, &file), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&p, &e.vol->vbr, V1_DOCS,
						      0x120, 0, false, NULL, 0,
						      NULL, NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_put_own(&e.tx, &p, NULL, file, &leaf),
				0);
		if (mode == 2)
			KUNIT_ASSERT_EQ(test, refs_wtx_drop(&e.tx, V1_DOCS, &leaf),
					0);
		if (mode != 1) {
			KUNIT_ASSERT_EQ(test, refs_wtx_put(&e.tx, &n, &ref, &nref),
					0);
			KUNIT_ASSERT_EQ(test, refs_wtx_obj_root(&e.tx, V1_DOCS,
								&nref), 0);
		} else {
			refs_wnode_release(&n);
		}
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&e.tx, true),
				mode ? -EINVAL : 0);
		if (mode) {
			KUNIT_EXPECT_EQ(test, refs_wdev_nevents(e.wd), 0);
			KUNIT_EXPECT_EQ(test, e.al.aborts, 1);
			v1_close(&e);
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_wtx_next(&e.tx), 0);
		refs_volume_close(e.vol);
		KUNIT_ASSERT_EQ(test, refs_volume_open(&e.wd->dev, NULL, &e.vol), 0);
		refs_wtx_release(&e.tx);
		{
			struct refs_wtx_opts o = {
				.payload = REFS_WCKPT_PL_NONE,
				.flags = REFS_WTX_SESSION,
				.session_clock = e.vol->ck.clock,
			};

			KUNIT_ASSERT_EQ(test, refs_wtx_begin(&e.tx, &e.vol->pc,
							     &e.vol->cmap,
							     &e.vol->sb, &v1_ops,
							     &e.al, &o), 0);
		}
		v1_root(&e, V1_DOCS, &tbl, &ref, &n);
		KUNIT_EXPECT_EQ(test, n.own->n, 1);
		KUNIT_EXPECT_EQ(test, n.own->rows[0].set, 2);
		r = v1_file_row(&n, 0);
		KUNIT_ASSERT_EQ(test,
				refs_w1x_own_decode(&own, r->val + V1_REC_OWN,
						    r->val_len - V1_REC_OWN,
						    RB_V1X_BLOCKS, true), 0);
		KUNIT_ASSERT_EQ(test, own.n, 1);
		KUNIT_EXPECT_EQ(test, own.rows[0].start, 0x800);
		KUNIT_EXPECT_EQ(test, own.rows[0].set, 1);
		refs_w1x_own_release(&own);
		refs_wnode_release(&n);
		v1_close(&e);
	}
}

/* Which roots may change (FR-025) and what a caller may ask (FR-027) */
static void wcommit_v1x_roots(struct kunit *test)
{
	struct v1env e;
	u8 minor;
	u32 i;

	for (minor = 1; minor <= 2; minor++) {
		struct refs_wtx_opts bad[6] = {
			{ .payload = REFS_WCKPT_PL_CLEAN },
			{ .payload = REFS_WCKPT_PL_NONE,
			  .flags = REFS_WTX_FORMAT },
			{ .payload = REFS_WCKPT_PL_NONE,
			  .flags = REFS_WTX_REPLAY, .log_pos = 0x1000 },
			{ .payload = REFS_WCKPT_PL_NONE, .log_floor = 1 },
			{ .payload = REFS_WCKPT_PL_NONE, .log_pos = 1 },
			{ .payload = REFS_WCKPT_PL_NONE, .roots_extra = 1 << 4 },
		};
		struct refs_wtx_tbl tbl;

		v1_open(test, &e, minor);
		for (i = 0; i < 8; i++) {
			const struct refs_pageref r = e.tx.base.roots[i % 6];
			bool ok = i < 4 || (i == 5 && minor == 2);

			KUNIT_EXPECT_EQ(test, refs_wtx_set_root(&e.tx, i, &r),
					ok ? 0 : -EINVAL);
			KUNIT_EXPECT_EQ(test, refs_wtx_tbl(&e.tx, i, &tbl),
					i < 6 ? 0 : -EINVAL);
			if (i < 6)
				KUNIT_EXPECT_EQ(test, tbl.table_id,
						refs_global_roots_v1x[i].table_id);
		}
		/* a role that 1.x has elsewhere, or not at all */
		KUNIT_EXPECT_EQ(test, refs_wtx_role(&e.tx, REFS_ROOT_OBJECT), 0);
		KUNIT_EXPECT_EQ(test, refs_wtx_role(&e.tx, REFS_ROOT_PARENT_CHILD),
				5);
		KUNIT_EXPECT_EQ(test, refs_wtx_role(&e.tx, REFS_ROOT_OBJECT2),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, refs_wtx_role(&e.tx, REFS_ROOT_CONTAINER),
				-ENOENT);
		refs_wtx_release(&e.tx);
		for (i = 0; i < ARRAY_SIZE(bad); i++) {
			KUNIT_EXPECT_EQ(test,
					refs_wtx_begin(&e.tx, &e.vol->pc,
						       &e.vol->cmap, &e.vol->sb,
						       &v1_ops, &e.al, &bad[i]),
					-EINVAL);
			refs_wtx_release(&e.tx);
		}
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(e.wd), 0);
		v1_close(&e);
	}
}

static int v1_count(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

/* Every event fails once: the old state or the new one, never a mix */
static void wcommit_v1x_errors(struct kunit *test)
{
	struct v1env e;
	u32 k;

	for (k = 0; k < 5; k++) {
		struct refs_volume *vol;
		struct refs_object o;
		struct refs_tree t = { .root = &o.root, .table_id = V1_DOCS };
		u32 rows = 0;

		v1_open(test, &e, 2);
		KUNIT_ASSERT_EQ(test, v1_move(&e, V1_DOCS), 0);
		refs_wdev_fail_at(e.wd, k);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&e.tx, true), -EIO);
		KUNIT_EXPECT_EQ(test, e.tx.state, REFS_WTX_FAILED);
		KUNIT_EXPECT_EQ(test, e.tx.nown, 0);
		KUNIT_EXPECT_EQ(test, e.al.aborts, k < 3 ? 1 : 0);
		KUNIT_EXPECT_EQ(test, e.al.poisons, k < 3 ? 0 : 1);
		KUNIT_ASSERT_EQ(test, refs_volume_open(e.mem, NULL, &vol), 0);
		KUNIT_EXPECT_EQ(test, vol->ck.clock, e.vol->ck.clock + (k == 4));
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, V1_DOCS, &o), 0);
		t.pc = &vol->pc;
		KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, v1_count, &rows, NULL), 0);
		KUNIT_EXPECT_GT(test, rows, 3);
		refs_volume_close(vol);
		v1_close(&e);
	}
}

static struct kunit_case refs_wcommit_test_cases[] = {
	KUNIT_CASE(wcommit_events),
	KUNIT_CASE(wcommit_flush_rules),
	KUNIT_CASE(wcommit_ctl),
	KUNIT_CASE(wcommit_unwritten),
	KUNIT_CASE(wcommit_enomem),
	KUNIT_CASE(wcommit_cache),
	KUNIT_CASE(wcommit_errors),
	KUNIT_CASE(wcommit_cuts),
	KUNIT_CASE(wcommit_subsets),
	KUNIT_CASE(wcommit_wrong_order),
	KUNIT_CASE(wcommit_torn),
	KUNIT_CASE(wcommit_untouched),
	KUNIT_CASE(wcommit_strict),
	KUNIT_CASE(wcommit_dismount),
	KUNIT_CASE(wcommit_dismount_cuts),
	KUNIT_CASE(wcommit_poison),
	KUNIT_CASE(wcommit_v1x_page),
	KUNIT_CASE(wcommit_v1x_owner),
	KUNIT_CASE(wcommit_v1x_stored),
	KUNIT_CASE(wcommit_v1x_roots),
	KUNIT_CASE(wcommit_v1x_errors),
	{}
};

static struct kunit_suite refs_wcommit_test_suite = {
	.name = "refs_wcommit",
	.test_cases = refs_wcommit_test_cases,
};

kunit_test_suite(refs_wcommit_test_suite);
