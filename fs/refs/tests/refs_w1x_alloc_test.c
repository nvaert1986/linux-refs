// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_alloc_test.c - KUnit tests of the allocator of ReFS 1.1 and 1.2
 * (spec 057 T031): load of the three tables and the words of their rows, the
 * free space of statfs, the budget of the runs, a range that is not in use
 * yet, and damage refused at the load or when a table is opened. The random
 * takes and frees against plain arrays are in refs_w1x_own_test.c. The
 * volume is the builder's (invented content).
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_obj.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "../refs_volume.h"
#include "../refs_w1x_alloc.h"
#include "../refs_w1x_walk.h"
#include "../refs_wtx.h"
#include "../refs_wver.h"
#include "refs_build.h"

#define BS	REFS_V1X_BLOCK_SIZE

struct av {
	struct kunit *test;
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ckpt ck;	/* the roots as built */
	u8 *pg;			/* room for a block */
};

static void av_open_kind(struct kunit *test, struct av *w, u8 minor, int kind)
{
	struct refs_open_opts opts = {};
	u64 bytes;
	u8 *img;

	memset(w, 0, sizeof(*w));
	w->test = test;
	img = rb_v1x_volume(minor, kind, &bytes);
	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, bytes, &w->dev), 0);
	refs_free(img);
	KUNIT_ASSERT_EQ(test, refs_volume_open(w->dev, &opts, &w->vol), 0);
	w->ck = w->vol->ck;
	w->pg = refs_alloc(BS);
	KUNIT_ASSERT_NOT_NULL(test, w->pg);
}

static void av_open(struct kunit *test, struct av *w, u8 minor)
{
	av_open_kind(test, w, minor, RB_V1X_MORE);
}

static void av_close(struct av *w)
{
	refs_free(w->pg);
	refs_volume_close(w->vol);
	refs_dev_put(w->dev);
}

/* The value of row @i of the one-page table of root @idx in @w->pg */
static u8 *av_row(struct av *w, u32 idx, u32 i)
{
	u64 block = w->ck.roots[idx].lcn[0];
	u8 *h, *r;

	KUNIT_ASSERT_EQ(w->test, refs_read_v1x_block(w->dev, &w->vol->vbr, block,
						     w->pg), 0);
	h = w->pg + 0x30 + refs_le32(w->pg + 0x30);
	KUNIT_ASSERT_TRUE(w->test, i < refs_le32(h + 0x14));
	r = h + refs_le32(h + refs_le32(h + 0x10) + 4 * i);
	return r + refs_le16(r + 0x0A);
}

/* @w->pg becomes the page of root @idx, at @block, its checksum right */
static void av_root(struct av *w, u32 idx, u64 block)
{
	u64 lcn[REFS_REF_LCNS] = { block };

	refs_put_le64(w->pg, block);
	KUNIT_ASSERT_EQ(w->test, refs_dev_write_block(w->dev, &w->vol->vbr, block,
						      w->pg), 0);
	KUNIT_ASSERT_EQ(w->test, refs_pageref_build(&w->vol->ck.roots[idx],
						    REFS_CSUM_CRC64, lcn, 1,
						    w->pg, BS), 0);
}

/* The page of root @idx as built again */
static void av_undo(struct av *w, u32 idx, const u8 *old)
{
	memcpy(w->pg, old, BS);
	av_root(w, idx, w->ck.roots[idx].lcn[0]);
}

static void alloc_load(struct kunit *test)
{
	static const u32 nrows[3] = { 1, 1, 3 };
	struct refs_w1x_alloc a;
	struct av w;
	u8 minor, buf[0x38 + 128];
	u32 t, i, k, clear, now, held;

	for (minor = 1; minor <= 2; minor++) {
		av_open(test, &w, minor);
		KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, w.vol), 0);
		KUNIT_EXPECT_EQ(test, a.nblocks, RB_V1X_BLOCKS);
		for (t = 0; t < 3; t++) {
			KUNIT_ASSERT_EQ(test, a.tab[t].n, nrows[t]);
			for (i = 0; i < nrows[t]; i++) {
				const struct refs_w1x_arow *r = &a.tab[t].rows[i];
				const u8 *v = av_row(&w, 1 + t, i);
				u32 size = refs_w1x_arow_size(r);

				KUNIT_ASSERT_TRUE(test, size <= sizeof(buf));
				KUNIT_EXPECT_EQ(test, refs_w1x_arow_encode(t, r, buf,
									   size - 1),
						-ENOSPC);
				KUNIT_ASSERT_EQ(test, refs_w1x_arow_encode(t, r, buf,
									   size), 0);
				KUNIT_EXPECT_MEMEQ(test, buf, v, size);
			}
		}
		/* FR-023: one range in use, so the clear bits of its row */
		av_row(&w, 2, 0);
		clear = 0;
		for (k = 0; k < 1024; k++)
			clear += !(a.tab[1].rows[0].bm[k / 8] >> (k % 8) & 1);
		KUNIT_EXPECT_EQ(test, a.free, clear);
		refs_w1x_run_room(&a, &now, &held);
		KUNIT_EXPECT_GT(test, now, 0);
		KUNIT_EXPECT_EQ(test, held, 0);
		refs_w1x_alloc_release(&a);
		KUNIT_EXPECT_NULL(test, a.tab[0].rows);
		av_close(&w);
	}
}

/*
 * Each word of a row of each table changed (checksums right): refused, before
 * anything could be written; and tables that disagree
 */
static void alloc_damage(struct kunit *test)
{
	struct refs_w1x_alloc a;
	struct av w;
	u8 *old, *v;
	u32 t, k;

	av_open(test, &w, 2);
	old = refs_alloc(BS);
	KUNIT_ASSERT_NOT_NULL(test, old);
	for (t = 0; t < 3; t++) {
		av_row(&w, 1 + t, 0);
		memcpy(old, w.pg, BS);
		for (k = 0; k < 0x38 + 8; k += 4) {
			v = av_row(&w, 1 + t, 0);
			v[k] ^= 0x40;
			av_root(&w, 1 + t, w.ck.roots[1 + t].lcn[0]);
			KUNIT_EXPECT_EQ_MSG(test, refs_w1x_alloc_load(&a, w.vol),
					    /* who asked for the row: any value */
					    k == 0x28 || k == 0x2C ? 0 :
							-REFS_EFSCORRUPTED,
					    "table %u +0x%x", t, k);
			if (k == 0x28 || k == 0x2C)
				refs_w1x_alloc_release(&a);
			KUNIT_EXPECT_NULL(test, a.tab[0].rows);
			av_undo(&w, 1 + t, old);
		}
	}
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, w.vol), 0);
	refs_w1x_alloc_release(&a);

	/* the range of the only row of table 0x0D, not in use in table 0x0E */
	v = av_row(&w, 1, 0);
	memcpy(old, w.pg, BS);
	v[0x38] = 0;
	refs_put_le32(v + 0x1C, 1);
	refs_put_le32(v + 0x24, 1);
	av_root(&w, 1, w.ck.roots[1].lcn[0]);
	KUNIT_EXPECT_EQ(test, refs_w1x_alloc_load(&a, w.vol), -REFS_EFSCORRUPTED);
	av_undo(&w, 1, old);

	/* a cluster of a run, free in table 0x0D, the words following */
	v = av_row(&w, 2, 0);
	memcpy(old, w.pg, BS);
	v[0x38] &= 0xFE;
	refs_w1x_bm_words(v + 0x38, 1024, &t, &k, &a.nlog);
	refs_put_le32(v + 0x1C, t);
	refs_put_le32(v + 0x20, k);
	refs_put_le32(v + 0x24, a.nlog);
	av_root(&w, 2, w.ck.roots[2].lcn[0]);
	KUNIT_EXPECT_EQ(test, refs_w1x_alloc_load(&a, w.vol), -EROFS);
	av_undo(&w, 2, old);

	/* the superblock's block, free in table 0x0C */
	v = av_row(&w, 3, 0);
	memcpy(old, w.pg, BS);
	v[0x38 + 3] &= 0xBF;
	refs_w1x_bm_words(v + 0x38, refs_le32(v + 0x14), &t, &k, &a.nlog);
	refs_put_le32(v + 0x1C, t);
	refs_put_le32(v + 0x20, k);
	refs_put_le32(v + 0x24, a.nlog);
	av_root(&w, 3, w.ck.roots[3].lcn[0]);
	KUNIT_EXPECT_EQ(test, refs_w1x_alloc_load(&a, w.vol), -EROFS);
	av_undo(&w, 3, old);

	/* OQ-26: a page of an allocator table outside the runs, or free there */
	for (t = 1; t <= 3; t++) {
		av_row(&w, t, 0);
		memcpy(old, w.pg, BS);
		av_root(&w, t, 0x800);
		KUNIT_EXPECT_EQ(test, refs_w1x_alloc_load(&a, w.vol), -EOPNOTSUPP);
		av_root(&w, t, w.ck.roots[t].lcn[0] + 8);
		KUNIT_EXPECT_EQ(test, refs_w1x_alloc_load(&a, w.vol), -EROFS);
		av_undo(&w, t, old);
	}
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, w.vol), 0);
	refs_w1x_alloc_release(&a);
	refs_free(old);
	av_close(&w);
}

/* The runs: full, held, given back after the flush and not before (FR-021) */
static void alloc_budget(struct kunit *test)
{
	struct refs_w1x_alloc a;
	u32 now, held, i, n;
	struct av w;
	u64 b, first = 0;

	av_open(test, &w, 1);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, w.vol), 0);
	refs_w1x_run_room(&a, &n, &held);
	for (i = 0; i < n; i++) {
		KUNIT_ASSERT_EQ(test, refs_w1x_run_take(&a, &b), 0);
		if (!i)
			first = b;
	}
	KUNIT_EXPECT_EQ(test, refs_w1x_run_take(&a, &b), -ENOSPC);
	KUNIT_EXPECT_EQ(test, a.nlog, n);
	KUNIT_ASSERT_EQ(test, refs_w1x_run_free(&a, first), 0);
	refs_w1x_run_room(&a, &now, &held);
	KUNIT_EXPECT_EQ(test, now, 0);
	KUNIT_EXPECT_EQ(test, held, 1);
	KUNIT_EXPECT_EQ(test, refs_w1x_run_take(&a, &b), -EBUSY);
	refs_w1x_alloc_checkpointed(&a);
	KUNIT_EXPECT_EQ(test, refs_w1x_run_take(&a, &b), -EBUSY);
	refs_w1x_alloc_durable(&a);
	KUNIT_ASSERT_EQ(test, refs_w1x_run_take(&a, &b), 0);
	KUNIT_EXPECT_EQ(test, b, first);
	/* no row of table 0x0D changed: the clusters of the runs stay in use */
	KUNIT_EXPECT_FALSE(test, a.tab[1].rows[0].dirty);
	KUNIT_EXPECT_TRUE(test, a.tab[2].rows[0].dirty || a.tab[2].rows[1].dirty);
	/* outside the runs */
	KUNIT_EXPECT_EQ(test, refs_w1x_run_free(&a, 0x800), -EROFS);
	a.poisoned = true;
	KUNIT_EXPECT_EQ(test, refs_w1x_run_take(&a, &b), -EIO);
	KUNIT_EXPECT_EQ(test, refs_w1x_run_free(&a, first), -EIO);
	refs_w1x_alloc_release(&a);
	av_close(&w);
}

/*
 * A second range without a row: counted as free; the row and the bit of table
 * 0x0E come and go with the first cluster (FR-022). A range is not begun when
 * the runs have no room for the pages its row may need
 */
static void alloc_new_range(struct kunit *test)
{
	struct refs_w1x_alloc a;
	struct refs_w1x_arow *e;
	struct av w;
	u32 got, mark, n;
	u64 c, was;

	av_open(test, &w, 2);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, w.vol), 0);
	a.nblocks += 4096;
	a.free += 1024;
	e = a.tab[0].rows;
	e->bits++;
	e->clear++;
	n = 0;
	while (a.free > 1024) {
		KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&a, 1, 64, &c, &got), 0);
		KUNIT_ASSERT_TRUE(test, c < 1024);
		n += got;
	}
	KUNIT_EXPECT_EQ(test, a.tab[1].n, 1);
	KUNIT_EXPECT_GT(test, n, 500);

	mark = refs_w1x_alloc_mark(&a);
	while (!refs_w1x_commit_room(&a))
		KUNIT_ASSERT_EQ(test, refs_w1x_run_take(&a, &was), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_take(&a, 1, 1, &c, &got), -ENOSPC);
	KUNIT_EXPECT_EQ(test, a.tab[1].n, 1);
	refs_w1x_alloc_undo(&a, mark);

	refs_w1x_alloc_checkpointed(&a);
	e->dirty = false;
	mark = refs_w1x_alloc_mark(&a);
	was = a.free;
	KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&a, 2, 3, &c, &got), 0);
	KUNIT_EXPECT_EQ(test, c, 1024);
	KUNIT_EXPECT_EQ(test, got, 3);
	KUNIT_ASSERT_EQ(test, a.tab[1].n, 2);
	KUNIT_EXPECT_TRUE(test, a.tab[1].rows[1].added && a.tab[1].rows[1].dirty);
	KUNIT_EXPECT_EQ(test, a.tab[1].rows[1].w28, 0xFFFD);
	KUNIT_EXPECT_EQ(test, a.nadded, 1);
	KUNIT_EXPECT_EQ(test, a.tab[1].rows[1].clear, 1021);
	KUNIT_EXPECT_EQ(test, e->bm[0], 3);
	KUNIT_EXPECT_TRUE(test, e->dirty);
	KUNIT_EXPECT_EQ(test, a.free, was - 3);
	refs_w1x_alloc_undo(&a, mark);
	KUNIT_EXPECT_EQ(test, a.tab[1].n, 1);
	KUNIT_EXPECT_EQ(test, a.nadded, 0);
	KUNIT_EXPECT_EQ(test, e->bm[0], 1);
	KUNIT_EXPECT_FALSE(test, e->dirty);
	KUNIT_EXPECT_EQ(test, a.free, was);
	/* emptied again, the row stays */
	KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&a, 1, 1024, &c, &got), 0);
	KUNIT_EXPECT_EQ(test, got, 1024);
	KUNIT_ASSERT_EQ(test, refs_w1x_data_free(&a, c, got), 0);
	KUNIT_EXPECT_EQ(test, a.tab[1].n, 2);
	KUNIT_EXPECT_EQ(test, a.tab[1].rows[1].clear, 1024);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_take(&a, 1, 1, &c, &got), -EBUSY);
	refs_w1x_alloc_checkpointed(&a);
	refs_w1x_alloc_durable(&a);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_take(&a, 1, 1, &c, &got), -EBUSY);
	refs_w1x_alloc_durable(&a);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_take(&a, 1, 1, &c, &got), 0);
	refs_w1x_alloc_release(&a);
	av_close(&w);
}

/*
 * FR-051: a used cluster marked free is found when its table or its file is
 * opened for a change, and a page the table does not own when it is moved;
 * nothing is changed then
 */
static void alloc_used_free(struct kunit *test)
{
	struct refs_w1x_alloc a;
	struct refs_w1x_own o;
	struct av w;
	u32 got;
	u64 c, b;

	av_open(test, &w, 1);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, w.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&o, 0x968), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_take(&o, &a, &b), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&a, 1, 8, &c, &got), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_check(&o, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_check(&a, c, got), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_check(&a, c, 0), -REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_check(&a, 1020, 5),
			-REFS_EFSCORRUPTED);
	/* a run's cluster is no one's */
	KUNIT_EXPECT_EQ(test, refs_w1x_data_check(&a, 1023, 1), -EROFS);

	a.tab[1].rows[0].bm[b / 32] &= (u8)~(1U << (b / 4 % 8));
	KUNIT_EXPECT_EQ(test, refs_w1x_own_check(&o, &a), -EROFS);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_take(&o, &a, &c), -EROFS);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_free(&o, &a, b), -EROFS);
	KUNIT_EXPECT_EQ(test, o.rows[0].set, 1);
	a.tab[1].rows[0].bm[b / 32] |= (u8)(1U << (b / 4 % 8));
	KUNIT_EXPECT_EQ(test, refs_w1x_own_free(&o, &a, b + 1), -EROFS);
	KUNIT_EXPECT_EQ(test, refs_hold_clusters(&a.hold), 0);

	/* a second root of level 1 takes no change before its leaves are read */
	o.raw = refs_zalloc(0x968);
	KUNIT_ASSERT_NOT_NULL(test, o.raw);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_check(&o, &a), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_take(&o, &a, &c), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_free(&o, &a, b), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_drop(&o, &a), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_room(&o, &a, 1, 0, false), -EINVAL);
	refs_w1x_own_release(&o);
	refs_w1x_alloc_release(&a);
	av_close(&w);
}

/* ---- the last checkpoint is whole (T097) ---- */

struct pages {
	u64 at[128];
	u32 n;
};

static void page_note(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct pages *p = ctx;
	u32 i;

	for (i = 0; i < p->n; i++)
		if (p->at[i] == lcns[0])
			return;
	if (p->n < ARRAY_SIZE(p->at))
		p->at[p->n++] = lcns[0];
}

/*
 * FR-009: the plain volume, one with every kind of object, one with the page
 * of a file that was moved. Each page is damaged in turn, and each cluster in
 * use marked free in turn: not one of them goes unseen.
 */
static void intact(struct kunit *test)
{
	static const int kind[] = { RB_V1X_OK, RB_V1X_MORE, RB_V1X_RARE,
				    RB_V1X_OLD_FOLDER };
	struct pages *p = kunit_kzalloc(test, sizeof(*p), GFP_KERNEL);
	u8 *old = kunit_kzalloc(test, BS, GFP_KERNEL);
	u32 i, k, c, clear, from, run, used;
	struct av w;
	u8 b, *v;

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_NOT_NULL(test, old);
	for (i = 0; i < 2 * ARRAY_SIZE(kind); i++) {
		av_open_kind(test, &w, 1 + i % 2, kind[i / 2]);
		KUNIT_EXPECT_FALSE(test, refs_w1x_dirty(w.vol));
		p->n = 0;
		w.vol->pc.seen = page_note;
		w.vol->pc.seen_ctx = p;
		KUNIT_ASSERT_EQ(test, refs_w1x_intact(w.vol), 0);
		KUNIT_EXPECT_PTR_EQ(test, w.vol->pc.seen_ctx, (void *)p);
		w.vol->pc.seen = NULL;
		/* three tables, the objects, the leaves of Deep, many.bin's page */
		KUNIT_EXPECT_GT(test, p->n, 12);
		KUNIT_ASSERT_TRUE(test, p->n < ARRAY_SIZE(p->at));
		for (k = 0; k < p->n; k++) {
			const u64 at = p->at[k] * BS + 0x3FF0;

			KUNIT_ASSERT_EQ(test, refs_dev_read(w.dev, at, &b, 1), 0);
			b ^= 1;
			KUNIT_ASSERT_EQ(test, refs_dev_write(w.dev, at, &b, 1), 0);
			KUNIT_EXPECT_EQ_MSG(test, refs_w1x_intact(w.vol),
					    -REFS_EFSBADCRC, "block 0x%llx",
					    (unsigned long long)p->at[k]);
			b ^= 1;
			KUNIT_ASSERT_EQ(test, refs_dev_write(w.dev, at, &b, 1), 0);
		}
		av_row(&w, 2, 0);
		memcpy(old, w.pg, BS);
		for (c = 0, used = 0; c < 1024; c++) {
			v = av_row(&w, 2, 0);
			if (!(v[0x38 + c / 8] >> (c % 8) & 1))
				continue;
			v[0x38 + c / 8] &= (u8)~(1U << (c % 8));
			refs_w1x_bm_words(v + 0x38, 1024, &clear, &from, &run);
			refs_put_le32(v + 0x1C, clear);
			refs_put_le32(v + 0x20, from);
			refs_put_le32(v + 0x24, run);
			av_root(&w, 2, w.ck.roots[2].lcn[0]);
			KUNIT_EXPECT_EQ_MSG(test, refs_w1x_intact(w.vol), -EROFS,
					    "volume %u, cluster 0x%x", i, c);
			av_undo(&w, 2, old);
			used++;
		}
		KUNIT_EXPECT_GT(test, used, 20);
		KUNIT_EXPECT_EQ(test, refs_w1x_intact(w.vol), 0);
		av_close(&w);
	}
}

/* ---- settle: the changed rows into the three tables (T035) ---- */

struct sv {
	struct av w;
	struct refs_w1x_alloc a;
	struct refs_wtx tx;
};

static int sv_begin(struct sv *s)
{
	struct refs_wtx_opts o = { .payload = REFS_WCKPT_PL_NONE };

	return refs_wtx_begin(&s->tx, &s->w.vol->pc, &s->w.vol->cmap,
			      &s->w.vol->sb, &refs_w1x_walloc_ops, &s->a, &o);
}

static struct sv *sv_open(struct kunit *test, u8 minor)
{
	struct sv *s = refs_zalloc(sizeof(*s));

	KUNIT_ASSERT_NOT_NULL(test, s);
	av_open(test, &s->w, minor);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&s->a, s->w.vol), 0);
	return s;
}

static void sv_close(struct sv *s)
{
	refs_wtx_release(&s->tx);
	refs_w1x_alloc_release(&s->a);
	av_close(&s->w);
	refs_free(s);
}

/* The root page of folder Docs goes to a new place */
static void sv_move(struct sv *s, u64 *from, u64 *to)
{
	struct kunit *test = s->w.test;
	struct refs_wtx_tbl tbl = { .table_id = 0x701, .schema = 0x130 };
	struct refs_pageref nw;
	struct refs_object o;
	struct refs_wnode n;

	KUNIT_ASSERT_EQ(test, refs_obj_lookup(s->w.vol, 0x701, &o), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&s->tx, &tbl, &o.root, true, &n), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_put(&s->tx, &n, &o.root, &nw), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_obj_root(&s->tx, 0x701, &nw), 0);
	*from = o.root.lcn[0];
	*to = nw.lcn[0];
}

/* The tables as committed hold the rows in memory, and the roots their sums */
static void sv_same(struct sv *s)
{
	struct kunit *test = s->w.test;
	struct refs_w1x_alloc b;
	struct refs_volume *vol;
	u32 t, i;

	KUNIT_ASSERT_EQ(test, refs_volume_open(s->w.dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&b, vol), 0);
	KUNIT_EXPECT_EQ(test, b.free, s->a.free);
	for (t = 0; t < REFS_W1X_TABS; t++) {
		u64 blocks = 0, clear = 0;

		KUNIT_ASSERT_EQ(test, b.tab[t].n, s->a.tab[t].n);
		for (i = 0; i < b.tab[t].n; i++) {
			const struct refs_w1x_arow *r = &b.tab[t].rows[i];
			const struct refs_w1x_arow *q = &s->a.tab[t].rows[i];

			KUNIT_EXPECT_FALSE(test, q->dirty || q->added);
			KUNIT_ASSERT_EQ(test, r->bits, q->bits);
			KUNIT_EXPECT_EQ(test, r->w28, q->w28);
			KUNIT_EXPECT_MEMEQ(test, r->bm, q->bm, r->bits / 8);
			blocks += (u64)r->bits << (t == 0 ? 12 : t == 1 ? 2 : 0);
			clear += (u64)r->clear << (t == 0 ? 12 : t == 1 ? 2 : 0);
		}
		KUNIT_ASSERT_EQ(test,
				refs_read_v1x_block(s->w.dev, &vol->vbr,
						    vol->ck.roots[1 + t].lcn[0],
						    s->w.pg), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(s->w.pg + 0x30 + 0x28), blocks);
		KUNIT_EXPECT_EQ(test, refs_le64(s->w.pg + 0x30 + 0x30), clear);
	}
	refs_w1x_alloc_release(&b);
	refs_volume_close(vol);
}

static void settle_commit(struct kunit *test)
{
	u8 minor;

	for (minor = 1; minor <= 2; minor++) {
		struct sv *s = sv_open(test, minor);
		u64 c, from, to, used, r0[3];
		u32 got, i, now, held, room;

		KUNIT_EXPECT_EQ(test, s->a.pages, 3);
		used = s->a.free;
		refs_w1x_run_room(&s->a, &room, &held);
		for (i = 0; i < 3; i++)
			r0[i] = s->w.vol->ck.roots[1 + i].lcn[0];
		KUNIT_ASSERT_EQ(test, sv_begin(s), 0);

		/* a page beside its old place: no allocator row changes */
		sv_move(s, &from, &to);
		KUNIT_EXPECT_EQ(test, to, from + 1);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
		KUNIT_EXPECT_EQ(test, s->tx.base.roots[1].lcn[0], r0[0]);
		KUNIT_EXPECT_EQ(test, s->tx.base.roots[2].lcn[0], r0[1]);
		KUNIT_EXPECT_EQ(test, s->tx.base.roots[3].lcn[0], r0[2]);
		KUNIT_EXPECT_EQ(test, s->a.free, used);
		sv_same(s);

		/* two clusters: table 0x0D and, for its new page, 0x0C */
		KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
		KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&s->a, 2, 2, &c, &got), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
		KUNIT_EXPECT_EQ(test, s->tx.base.roots[1].lcn[0], r0[0]);
		KUNIT_EXPECT_NE(test, s->tx.base.roots[2].lcn[0], r0[1]);
		KUNIT_EXPECT_NE(test, s->tx.base.roots[3].lcn[0], r0[2]);
		KUNIT_EXPECT_EQ(test, s->a.free, used - 2);
		refs_w1x_run_room(&s->a, &now, &held);
		KUNIT_EXPECT_EQ(test, now, room);
		KUNIT_EXPECT_EQ(test, held, 0);
		sv_same(s);

		/* given back; and an abort leaves nothing behind */
		KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
		KUNIT_ASSERT_EQ(test, refs_w1x_data_free(&s->a, c, 2), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
		KUNIT_EXPECT_EQ(test, s->a.free, used);
		sv_same(s);
		KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
		KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&s->a, 1, 9, &c, &got), 0);
		refs_wtx_abort(&s->tx);
		KUNIT_EXPECT_EQ(test, s->a.free, used);
		sv_same(s);
		sv_close(s);
	}
}

struct sv_val {
	u8 b[0x38 + 128];
	u32 len;
};

static int sv_get(void *ctx, const struct refs_row *row)
{
	struct sv_val *v = ctx;

	v->len = row->val_len;
	if (v->len <= sizeof(v->b))
		memcpy(v->b, row->val, v->len);
	return 0;
}

/* A new range: its row and its bit in one commit (FR-022) */
static void settle_new_range(struct kunit *test)
{
	struct sv *s = sv_open(test, 2);
	struct refs_w1x_arow *e = s->a.tab[REFS_W1X_0E].rows;
	struct refs_tree t = { .pc = &s->w.vol->pc };
	struct refs_ckpt ck;
	u8 key[16] = {};
	struct sv_val v = {};
	u32 got;
	u64 c, root1;

	/* as if the volume had a second range, and the first one were full */
	s->a.nblocks += 4096;
	s->a.free += 1024;
	e->bits++;
	e->clear++;
	e->added = true;	/* a longer row has another key */
	while (s->a.tab[REFS_W1X_0D].n == 1)
		KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&s->a, 1, 1024, &c, &got),
				0);
	root1 = s->w.vol->ck.roots[1].lcn[0];
	KUNIT_ASSERT_EQ(test, sv_begin(s), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(s->w.dev, &s->w.vol->vbr,
					     &s->w.vol->sb, &ck), 0);
	KUNIT_EXPECT_NE(test, ck.roots[1].lcn[0], root1);
	t.root = &ck.roots[1];
	t.table_id = 0x0E;
	t.cmp = refs_cmp_u64_pair;
	refs_put_le64(key + 8, 8192);
	KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 16, sv_get, &v, NULL), 0);
	KUNIT_EXPECT_EQ(test, v.b[0x38], 3);
	t.root = &ck.roots[2];
	t.table_id = 0x0D;
	refs_put_le64(key, 4096);
	refs_put_le64(key + 8, 4096);
	KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 16, sv_get, &v, NULL), 0);
	KUNIT_EXPECT_EQ(test, v.len, 0x38 + 128);
	KUNIT_EXPECT_EQ(test, refs_le32(v.b + 0x1C), 1024 - got);
	KUNIT_EXPECT_EQ(test, refs_le32(v.b + 0x28), 0xFFFD);
	/* the row is there now: the next change of it is an update */
	KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_data_free(&s->a, c, 1), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
	KUNIT_EXPECT_EQ(test, s->a.tab[REFS_W1X_0D].n, 2);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(s->w.dev, &s->w.vol->vbr,
					     &s->w.vol->sb, &ck), 0);
	KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 16, sv_get, &v, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(v.b + 0x1C), 1025 - got);
	sv_close(s);
}

/* A row of table 0x0D keeps the word it has when its bits change */
static void settle_word_kept(struct kunit *test)
{
	struct sv *s = sv_open(test, 1);
	u64 from, to;

	s->a.tab[REFS_W1X_0D].rows[0].w28 = 0x100000001ULL;
	s->a.tab[REFS_W1X_0D].rows[0].dirty = true;
	KUNIT_ASSERT_EQ(test, sv_begin(s), 0);
	sv_move(s, &from, &to);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
	sv_same(s);
	KUNIT_EXPECT_EQ(test, s->a.tab[REFS_W1X_0D].rows[0].w28, 0x100000001ULL);
	sv_close(s);
}

struct seps {
	struct kunit *test;
	u64 prev;	/* the separator before, plus 1 */
	u32 n, last, rows;
};

/* An inner row: (last block of the child's last range, 1), the last one empty */
static int sep_row(struct seps *p, struct refs_volume *vol, const struct refs_row *row)
{
	struct kunit *test = p->test;
	struct refs_pageref ref;
	struct refs_page *pg;
	struct refs_row a, b;
	int ret;

	ret = refs_pageref_parse(row->val, row->val_len, REFS_V1X_REF_SIZE, 0, &ref);
	if (!ret)
		ret = refs_page_read(&vol->pc, NULL, &ref, 0x0D, 0, &pg);
	if (ret)
		return ret;
	refs_page_row(pg, 0, &a);
	refs_page_row(pg, pg->nrows - 1, &b);
	KUNIT_EXPECT_GE(test, refs_le64(a.key), p->prev);
	if (row->key_len) {
		KUNIT_EXPECT_EQ(test, row->key_len, 16);
		KUNIT_EXPECT_EQ(test, refs_le64(row->key),
				refs_le64(b.key) + 0xFFF);
		KUNIT_EXPECT_EQ(test, refs_le64(row->key + 8), 1);
		p->prev = refs_le64(row->key) + 1;
		p->n++;
	} else {
		KUNIT_EXPECT_EQ(test, row->flags, 2);
		p->last++;
	}
	p->rows += pg->nrows;
	refs_page_put(pg);
	return 0;
}

/*
 * More ranges than one page of table 0x0D has rows for: the root goes to
 * level 1 and its separators are as on the 100 GiB volumes of Windows
 * (EXP-916, EXP-917: the last block of the child's last range, then 1)
 */
static void settle_split(struct kunit *test)
{
	struct sv *s = sv_open(test, 1);
	struct refs_w1x_atab *d = &s->a.tab[REFS_W1X_0D];
	struct refs_w1x_arow *e = s->a.tab[REFS_W1X_0E].rows;
	struct seps p = { .test = test };
	struct refs_ckpt ck;
	struct refs_page *pg;
	struct refs_row row;
	u32 got, i, k;
	u64 c;
	u8 *bm;

	/* as if the volume had 200 ranges */
	bm = refs_zalloc(32);
	KUNIT_ASSERT_NOT_NULL(test, bm);
	bm[0] = e->bm[0];
	refs_free(e->bm);
	e->bm = bm;
	s->a.nblocks += 199 * 4096;
	s->a.free += 199 * 1024;
	e->bits += 199;
	e->clear += 199;
	e->added = true;	/* a longer row has another key */
	KUNIT_ASSERT_EQ(test, sv_begin(s), 0);
	while (d->n < 160) {
		/* few at a time: the runs of a volume of 64 MiB are small */
		for (k = d->n + 2; d->n < k;)
			KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&s->a, 1, 1024, &c,
								 &got), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
		KUNIT_EXPECT_EQ(test, s->a.nadded, 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
	}
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(s->w.dev, &s->w.vol->vbr,
					     &s->w.vol->sb, &ck), 0);
	KUNIT_ASSERT_EQ(test, refs_page_read(&s->w.vol->pc, NULL, &ck.roots[2], 0x0D,
					     REFS_PAGE_ROOT, &pg), 0);
	KUNIT_ASSERT_EQ(test, pg->level, 1);
	KUNIT_ASSERT_TRUE(test, pg->nrows >= 3);
	for (i = 0; i < pg->nrows; i++) {
		refs_page_row(pg, i, &row);
		KUNIT_ASSERT_EQ(test, sep_row(&p, s->w.vol, &row), 0);
	}
	KUNIT_EXPECT_EQ(test, p.last, 1);
	KUNIT_EXPECT_EQ(test, p.rows, d->n);
	refs_page_put(pg);
	sv_close(s);
}

static void sv_reopen(struct sv *s)
{
	struct kunit *test = s->w.test;

	refs_wtx_release(&s->tx);
	refs_w1x_alloc_release(&s->a);
	refs_volume_close(s->w.vol);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->w.dev, NULL, &s->w.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&s->a, s->w.vol), 0);
}

/*
 * Table 0x0D over three leaves, the middle one without a row, as 1.2 leaves
 * them (F-V1X-044): read, and a change writes the root and one leaf
 */
static void settle_deep(struct kunit *test)
{
	struct refs_w1x_arow *e;
	static const u8 tsa[0x10];
	struct sv *s = sv_open(test, 2);
	const struct refs_vbr *v = &s->w.vol->vbr;
	struct refs_pageref ref[3], nw, root;
	struct refs_wtx_tbl tbl;
	struct refs_wnode old, n;
	struct refs_ckpt ck;
	struct refs_wtx_opts again = {
		.payload = REFS_WCKPT_PL_NONE,
		.flags = REFS_WTX_SESSION,
	};
	u8 key[16];
	u64 c, leaf0;
	u32 got, i;

	KUNIT_ASSERT_EQ(test, sv_begin(s), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_tbl(&s->tx, 2, &tbl), 0);
	root = *refs_wtx_root(&s->tx, 2);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&s->tx, &tbl, &root, true, &old), 0);
	for (i = 0; i < 3; i++) {
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, v, 0x0D, tbl.schema, 0,
						      false, NULL, 0, tbl.cmp,
						      NULL), 0);
		if (!i)
			KUNIT_ASSERT_EQ(test, refs_wnode_move_rows(&n, &old, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_put(&s->tx, &n, NULL, &ref[i]), 0);
	}
	refs_wnode_release(&old);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, v, 0x0D, tbl.schema, 1, true, tsa,
					      sizeof(tsa), tbl.cmp, NULL), 0);
	for (i = 0; i < 3; i++) {
		/* a range's last block and 1; nothing for the last leaf */
		refs_put_le64(key, 0x1000 * (i + 1) - 1);
		refs_put_le64(key + 8, 1);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&n, key, i < 2 ? 16 : 0,
							   &ref[i], i == 2), 0);
	}
	n.pages_below = 3;
	n.tree_rows = 1;
	KUNIT_ASSERT_EQ(test, refs_wtx_put(&s->tx, &n, &root, &nw), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&s->tx, 2, &nw), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);

	/* the words of the hand-made root are wrong until a settle writes them */
	sv_reopen(s);
	KUNIT_EXPECT_EQ(test, s->a.pages, 6);
	KUNIT_EXPECT_EQ(test, s->a.tab[REFS_W1X_0D].n, 1);
	KUNIT_EXPECT_EQ(test, refs_w1x_commit_room(&s->a), 0);
	again.session_clock = s->w.vol->ck.clock;
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(&s->tx, &s->w.vol->pc,
					     &s->w.vol->cmap, &s->w.vol->sb,
					     &refs_w1x_walloc_ops, &s->a, &again),
			0);
	KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&s->a, 1, 3, &c, &got), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
	/* the root and the leaf of table 0x0D, the page of table 0x0C */
	KUNIT_EXPECT_EQ(test, s->tx.page_writes, 3);
	sv_same(s);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(s->w.dev, &s->w.vol->vbr,
					     &s->w.vol->sb, &ck), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&s->tx, &tbl, &ck.roots[2], true, &n), 0);
	KUNIT_EXPECT_EQ(test, n.level, 1);
	KUNIT_EXPECT_EQ(test, n.nrows, 3);
	KUNIT_EXPECT_EQ(test, n.pages_below, 3);
	KUNIT_EXPECT_EQ(test, n.tree_rows, 1);
	leaf0 = refs_le64(n.rows[0].val);
	KUNIT_EXPECT_NE(test, leaf0, ref[0].lcn[0]);
	KUNIT_EXPECT_EQ(test, refs_le64(n.rows[1].val), ref[1].lcn[0]);
	KUNIT_EXPECT_EQ(test, refs_le64(n.rows[2].val), ref[2].lcn[0]);
	refs_wnode_release(&n);

	/* as if the volume had a second range: its row goes into the empty leaf */
	s->a.nblocks += 4096;
	s->a.free += 1024;
	e = s->a.tab[REFS_W1X_0E].rows;
	e->bits++;
	e->clear++;
	e->added = true;	/* a longer row has another key */
	while (s->a.tab[REFS_W1X_0D].n == 1)
		KUNIT_ASSERT_EQ(test, refs_w1x_data_take(&s->a, 1, 1024, &c, &got),
				0);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(s->w.dev, &s->w.vol->vbr,
					     &s->w.vol->sb, &ck), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&s->tx, &tbl, &ck.roots[2], true, &n), 0);
	KUNIT_EXPECT_EQ(test, n.nrows, 3);
	KUNIT_EXPECT_EQ(test, n.pages_below, 3);
	KUNIT_EXPECT_EQ(test, n.tree_rows, 2);
	KUNIT_EXPECT_NE(test, refs_le64(n.rows[1].val), ref[1].lcn[0]);
	KUNIT_EXPECT_EQ(test, refs_le64(n.rows[2].val), ref[2].lcn[0]);
	refs_wnode_release(&n);
	sv_close(s);
}

/* What data may take, and the room a commit needs (FR-021, FR-023) */
static void settle_room(struct kunit *test)
{
	struct sv *s = sv_open(test, 1);
	const struct refs_walloc_ops *ops = &refs_w1x_walloc_ops;
	struct refs_w1x_alloc *a = &s->a;
	struct refs_walloc_place p, q;
	struct refs_w1x_own o;
	u32 now, held;
	u64 nb, free, b;

	/* the sizes and versions of F-V1X-058, and the unknown ones between */
	nb = a->nblocks;
	a->nblocks = 11264 * 4;
	refs_w1x_set_keep(a, REFS_WVER_12, 0);
	KUNIT_EXPECT_EQ(test, a->keep, 2140);
	a->nblocks += 4096;
	refs_w1x_set_keep(a, REFS_WVER_12, 0);
	KUNIT_EXPECT_EQ(test, a->keep, 6640);
	refs_w1x_set_keep(a, REFS_WVER_11, 0);
	KUNIT_EXPECT_EQ(test, a->keep, 2140);
	refs_w1x_set_keep(a, REFS_WVER_11, 2141);
	KUNIT_EXPECT_EQ(test, a->keep, 2141);
	a->nblocks = nb;

	/* nothing for data on a volume this small, but a page finds a place */
	KUNIT_EXPECT_EQ(test, refs_w1x_free_data(a), 0);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_DATA, 1, NULL, &p), -ENOSPC);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&o, 0x968), 0);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_PAGE, 1, NULL, &p), -EINVAL);
	KUNIT_ASSERT_EQ(test, ops->take(a, REFS_WA_PAGE, 1, &o, &p), 0);
	b = p.lcn;
	KUNIT_EXPECT_EQ(test, b % 4, 0);
	KUNIT_EXPECT_EQ(test, o.n, 1);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_PAGE_ALLOC, 1, &o, &p), -EINVAL);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_PAGE_CONT, 1, NULL, &p), -EINVAL);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_PAGE, 2, &o, &p), -EINVAL);

	/* down to the last cluster of what is kept, and no further */
	free = a->free;
	a->keep = free - 3;
	KUNIT_EXPECT_EQ(test, refs_w1x_free_data(a), 3);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_DATA, 4, NULL, &p), -ENOSPC);
	KUNIT_ASSERT_EQ(test, ops->take(a, REFS_WA_DATA, 3, NULL, &p), 0);
	KUNIT_EXPECT_EQ(test, p.n, 3);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_DATA, 1, NULL, &q), -ENOSPC);
	a->keep_open = true;
	KUNIT_EXPECT_EQ(test, refs_w1x_free_data(a), free - 3);
	a->keep_open = false;
	/* given back it is held: free on disk, not to be had */
	KUNIT_ASSERT_EQ(test, ops->free_at(a, REFS_WA_DATA, p.lcn, 3, NULL), 0);
	KUNIT_EXPECT_FALSE(test, ops->can_reuse(a, p.lcn));
	KUNIT_EXPECT_EQ(test, a->free, free);
	KUNIT_EXPECT_EQ(test, refs_w1x_free_data(a), 0);
	/* a page of a cluster that stays in use is no free cluster */
	KUNIT_ASSERT_EQ(test, ops->free_at(a, REFS_WA_PAGE, b, 1, &o), 0);
	a->keep = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_free_data(a), free - 3);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_trim(&o, a), 0);
	KUNIT_EXPECT_EQ(test, a->free, free + 1);
	KUNIT_EXPECT_EQ(test, refs_w1x_free_data(a), free - 3);
	ops->checkpointed(a);
	ops->durable(a, 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_free_data(a), free + 1);
	KUNIT_EXPECT_TRUE(test, ops->can_reuse(a, p.lcn));

	/* the runs: three pages of three tables need three clear blocks */
	refs_w1x_run_room(a, &now, &held);
	while (now-- > 3)
		KUNIT_ASSERT_EQ(test, refs_w1x_run_take(a, &b), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_commit_room(a), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_run_take(a, &b), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_commit_room(a), -ENOSPC);
	KUNIT_ASSERT_EQ(test, refs_w1x_run_free(a, b), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_commit_room(a), -EBUSY);
	ops->poison(a);
	KUNIT_EXPECT_EQ(test, ops->status(a), -EIO);
	KUNIT_EXPECT_EQ(test, ops->take(a, REFS_WA_DATA, 1, NULL, &p), -EIO);
	refs_w1x_own_release(&o);
	sv_close(s);
}

/*
 * The runs are nearly full: a range without a row needs a block of them for
 * its row, so it is passed over while others have room, and else asked for
 * before anything changes. Rows that were added before are in the table after
 * a commit
 */
static void settle_run_budget(struct kunit *test)
{
	struct sv *s = sv_open(test, 1);
	struct refs_w1x_alloc *a = &s->a;
	struct refs_w1x_arow *e = a->tab[REFS_W1X_0E].rows;
	u32 now, held, got, nlog;
	u64 c, b, free;

	/* as if the volume had three ranges, the first one with a row */
	a->nblocks += 2 * 4096;
	a->free += 2 * 1024;
	e->bits += 2;
	e->clear += 2;
	e->added = true;	/* a longer row has another key */
	KUNIT_ASSERT_EQ(test, sv_begin(s), 0);
	refs_w1x_run_room(a, &now, &held);
	/* the three tables, one row and a root that grows: 3 + 2 */
	while (now-- > 5)
		KUNIT_ASSERT_EQ(test, refs_w1x_run_take(a, &b), 0);
	KUNIT_ASSERT_EQ(test, refs_w1x_data_take(a, 1024, 1024, &c, &got), 0);
	KUNIT_EXPECT_EQ(test, c, 1024);
	KUNIT_EXPECT_EQ(test, a->nadded, 1);
	/* the next one needs a block more: after a commit */
	free = a->free;
	nlog = a->nlog;
	KUNIT_EXPECT_EQ(test, refs_w1x_data_take(a, 1024, 1024, &c, &got), -EBUSY);
	KUNIT_EXPECT_EQ(test, a->free, free);
	KUNIT_EXPECT_EQ(test, a->nlog, nlog);
	KUNIT_EXPECT_EQ(test, a->tab[REFS_W1X_0D].n, 2);
	KUNIT_EXPECT_EQ(test, refs_w1x_range_room(a, free), -EBUSY);
	KUNIT_EXPECT_EQ(test, refs_w1x_range_room(a, free - 1024), 0);
	/* range 0 has room */
	KUNIT_ASSERT_EQ(test, refs_w1x_data_take(a, 1, 1, &c, &got), 0);
	KUNIT_EXPECT_LT(test, c, 1024);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(&s->tx, true), 0);

	/* the same again with a block less: only what has a row */
	KUNIT_ASSERT_EQ(test, refs_wtx_next(&s->tx), 0);
	refs_w1x_run_room(a, &now, &held);
	while (now-- > 4)
		KUNIT_ASSERT_EQ(test, refs_w1x_run_take(a, &b), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_data_take(a, 1024, 1024, &c, &got), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_w1x_range_room(a, a->free), -ENOSPC);
	KUNIT_ASSERT_EQ(test, refs_w1x_data_free(a, 1024 + 5, 1), 0);
	refs_w1x_alloc_checkpointed(a);
	refs_w1x_alloc_durable(a);
	while (!refs_w1x_data_take(a, 1, 1024, &c, &got))
		KUNIT_EXPECT_LT(test, c, 2048);
	KUNIT_EXPECT_EQ(test, a->free, 1024);
	KUNIT_EXPECT_EQ(test, a->nadded, 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_range_room(a, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_w1x_range_room(a, 1), -ENOSPC);
	sv_close(s);
}

static struct kunit_case refs_w1x_alloc_test_cases[] = {
	KUNIT_CASE(alloc_load),
	KUNIT_CASE(alloc_damage),
	KUNIT_CASE(alloc_budget),
	KUNIT_CASE(alloc_new_range),
	KUNIT_CASE(alloc_used_free),
	KUNIT_CASE(intact),
	KUNIT_CASE(settle_commit),
	KUNIT_CASE(settle_new_range),
	KUNIT_CASE(settle_word_kept),
	KUNIT_CASE(settle_split),
	KUNIT_CASE(settle_deep),
	KUNIT_CASE(settle_room),
	KUNIT_CASE(settle_run_budget),
	{}
};

static struct kunit_suite refs_w1x_alloc_test_suite = {
	.name = "refs_w1x_alloc",
	.test_cases = refs_w1x_alloc_test_cases,
};

kunit_test_suite(refs_w1x_alloc_test_suite);
