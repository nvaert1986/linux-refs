// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_load_test.c - KUnit tests for opening the allocator on a
 * volume (spec 031 T023, T028, T029): builder volumes whose allocator
 * tables are replaced by invented rows, an older checkpoint that reaches a
 * page the newest one does not, the refusals and the summary areas. Test
 * data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc_load.h"
#include "../refs_btree.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_obj.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "refs_alloc_fix.h"
#include "refs_build.h"

#define AV_MAXC		512
#define AV_AREA		0x40

enum av_bad {
	AV_OK,
	AV_BAD_FREE,		/* a 0x21 row whose free count is wrong */
	AV_OVERLAP,		/* two 0x21 rows overlap */
	AV_OUTSIDE,		/* a 0x21 row beyond the volume */
	AV_COMPRESSED,		/* container 4 compressed */
	AV_EXTRA_MARKED,	/* the older-only page is marked in the bitmap */
	AV_OLDER_BAD,		/* the older checkpoint is damaged */
	AV_NO_EXTRA,		/* both checkpoints reach the same pages */
	AV_OLDER_PAGE_BAD,	/* the older-only page fails its checksum */
	AV_SLOTS,		/* container 4's row holds checksum slots */
};

struct av {
	struct refs_bparams bp;
	u8 *img;
	u8 set[AV_MAXC];	/* pages of the newest checkpoint and the fixed set */
	u64 extra[8];		/* real clusters of the older-only page */
	u32 nextra;
	u8 area[REFS_AT_COUNT][AV_AREA];
};

static void av_root_tree(struct refs_volume *vol, int root, struct refs_tree *t)
{
	const struct refs_global_root *g = &vol->ck.groots[root];

	memset(t, 0, sizeof(*t));
	t->pc = &vol->pc;
	t->cmap = g->real ? NULL : &vol->cmap;
	t->root = &vol->ck.roots[root];
	t->table_id = g->table_id;
}

/* The oracle: every page of the global tables and the objects' trees */
struct ow {
	struct refs_volume *vol;
	u8 *set;
};

static void ow_seen(void *ctx, const u64 *lcns, u32 n, const struct refs_page *pg)
{
	struct ow *o = ctx;
	u32 i;

	for (i = 0; i < n; i++)
		if (lcns[i] < AV_MAXC)
			o->set[lcns[i]] = 1;
}

static int ow_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

static int ow_obj(void *ctx, const struct refs_object *ob)
{
	struct ow *o = ctx;
	struct refs_tree t = { .pc = &o->vol->pc, .cmap = &o->vol->cmap,
			       .root = &ob->root, .table_id = ob->id };

	return refs_tree_iter(&t, ow_none, NULL, NULL);
}

static int ow_walk(struct refs_volume *vol, u8 *set)
{
	struct ow o = { vol, set };
	struct refs_tree t;
	u32 i;
	int ret = 0;

	vol->pc.seen = ow_seen;
	vol->pc.seen_ctx = &o;
	for (i = 0; i < vol->ck.nroots; i++) {
		av_root_tree(vol, i, &t);
		ret = refs_tree_iter(&t, ow_none, NULL, NULL);
		if (ret < 0)
			break;
	}
	if (ret >= 0)
		ret = refs_obj_iter(vol, ow_obj, &o);
	vol->pc.seen = NULL;
	return ret < 0 ? ret : 0;
}

/* One allocator row with a bitmap: key, value and length of the value */
static u32 av_row(const struct av *a, enum refs_atab tbl, u64 start, u64 len,
		  u8 *key, u8 *val, bool bad_free)
{
	struct refs_arow r = {};
	u32 vlen = 0, k;
	u64 set = 0;

	r.start = start;
	r.len = len;
	r.minor = a->bp.minor;
	r.table = tbl;
	r.fmt = refs_arow_fmt(a->bp.minor, tbl);
	if (refs_arow_make_bitmap(&r))
		return 0;
	for (k = 0; k < len; k++) {
		if (start + k < AV_MAXC && a->set[start + k] && tbl == REFS_AT_MEDIUM) {
			r.bm[k >> 3] |= 1u << (k & 7);
			set++;
		}
	}
	r.free = len - set;
	r.flags = REFS_AF_BITMAP;
	r.bmoff = REFS_AROW_BMOFF_BITMAP;
	refs_put_le64(key, start);
	refs_put_le64(key + 8, len);
	if (refs_arow_encode(&r, val, 4096, &vlen))
		vlen = 0;
	if (bad_free)
		refs_put_le16(val + REFS_AROW_FREE_OFF, r.free + 1);
	refs_arow_release(&r);
	return vlen;
}

/* A root page of table @root with @rows, area @area, written into the image */
static int av_put_table(struct av *a, struct refs_volume *vol, int root,
			const struct rb_row *rows, u32 n, const u8 *area)
{
	const struct refs_global_root *g = &vol->ck.groots[root];
	const struct refs_pageref *ref = &vol->ck.roots[root];
	u64 lcns[REFS_REF_LCNS] = {}, real[REFS_REF_LCNS] = {};
	u32 cpp = rb_cpp(&a->bp), i, cs = a->bp.cluster_size;
	struct rb_iroot ir = { g->schema, 0, n };
	u8 gref[REFS_REF_SIZE_SMALL], *page;

	for (i = 0; i < cpp; i++) {
		lcns[i] = ref->lcn[i];
		real[i] = lcns[i];
		if (!g->real && refs_vlcn_to_lcn(&vol->cmap, lcns[i], &real[i]))
			return -EINVAL;
	}
	page = refs_zalloc(rb_page_size(&a->bp));
	if (!page)
		return -ENOMEM;
	rb_page(page, &a->bp, lcns, g->table_id, 0, &ir, rows, n);
	memcpy(page + REFS_HDR_SIZE + REFS_IROOT_MIN_FIXED, area, AV_AREA);
	rb_put_page(a->img, &a->bp, real, page);
	rb_page_ref(gref, REFS_REF_SIZE_SMALL, &a->bp, page, lcns);
	for (i = 0; i < 2; i++)
		rb_ckpt_set_root(a->img + (i ? RB_CKPT_LCN1 : RB_CKPT_LCN0) * cs,
				 &a->bp, root, gref);
	refs_free(page);
	return 0;
}

static void av_free(struct av *a)
{
	refs_free(a->img);
	a->img = NULL;
}

/* A builder volume with allocator tables; @bad says what is wrong with it */
static int av_build(struct av *a, const struct refs_bparams *bp, enum av_bad bad)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
				 .ns_dirs = true };
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct rb_row rows[8];
	u8 keys[8][16], (*vals)[4096] = NULL;
	u64 total, free = 0, i, cont = RB_CONT_CLUSTERS;
	u32 cpp = rb_cpp(bp), n = 0, cs = bp->cluster_size;
	int ret, t;

	memset(a, 0, sizeof(*a));
	a->bp = *bp;
	if (bp->cluster_size == 4096)
		a->bp.clusters = RB_BIG_CLUSTERS;
	if (bad == AV_COMPRESSED)
		o.cont4_flags = REFS_CONT_FLAG_COMPRESSED;
	if (bad == AV_SLOTS)
		o.cont4_slot = 0x5A;
	a->img = rb_volume_ex(&a->bp, &o);
	if (!a->img)
		return -ENOMEM;
	ret = refs_memdev_create(a->img, rb_bytes(&a->bp), &dev);
	if (ret)
		return ret;
	ret = refs_volume_open(dev, NULL, &vol);
	if (ret) {
		refs_dev_put(dev);
		return ret;
	}
	vals = refs_zalloc(8 * sizeof(*vals));
	if (!vals) {
		ret = -ENOMEM;
		goto out;
	}
	ret = ow_walk(vol, a->set);
	if (ret && bad == AV_COMPRESSED)
		ret = 0;	/* the pages of a compressed container: not walked */
	if (ret)
		goto out;
	total = a->bp.clusters;
	/* the fixed set of this layout: start, checkpoints, last clusters */
	for (i = 0; i < 0x24; i++)
		a->set[i] = 1;
	for (i = 0; i < cpp; i++) {
		a->set[RB_CKPT_LCN0 + i] = 1;
		a->set[RB_CKPT_LCN1 + i] = 1;
	}
	for (i = total - 4; i < total; i++)
		a->set[i] = 1;
	/* the older checkpoint also reaches one more page (root 9's table) */
	if (bad != AV_NO_EXTRA) {
		const struct refs_global_root *g = &refs_global_roots[REFS_ROOT_SCHEMA2];
		struct rb_iroot ir = { g->schema, 0, 0 };
		u64 lcns[REFS_REF_LCNS] = {}, real[REFS_REF_LCNS] = {};
		u8 ref[REFS_REF_SIZE_SMALL], *page;

		for (i = 0; i < cpp; i++) {
			real[i] = RB_CONT3_START + RB_CONT3_LEN - cpp + i;
			lcns[i] = real[i] + RB_CONT3_VDELTA;
			a->extra[a->nextra++] = real[i];
			if (a->set[real[i]]) {
				ret = -EEXIST;
				goto out;
			}
			if (bad == AV_EXTRA_MARKED)
				a->set[real[i]] = 1;
		}
		page = refs_zalloc(rb_page_size(&a->bp));
		if (!page) {
			ret = -ENOMEM;
			goto out;
		}
		rb_page(page, &a->bp, lcns, g->table_id, 0, &ir, NULL, 0);
		rb_put_page(a->img, &a->bp, real, page);
		rb_page_ref(ref, REFS_REF_SIZE_SMALL, &a->bp, page, lcns);
		rb_ckpt_set_root(a->img + RB_CKPT_LCN0 * cs, &a->bp,
				 REFS_ROOT_SCHEMA2, ref);
		if (bad == AV_OLDER_PAGE_BAD)
			a->img[real[0] * cs + 0x60] ^= 0xFF;
		refs_free(page);
	}
	/* table 0x21: a bitmap row per container-sized chunk */
	for (i = 0; i < total; i += cont) {
		u32 vl = av_row(a, REFS_AT_MEDIUM, i, cont, keys[n], vals[n],
				bad == AV_BAD_FREE && !n);

		for (t = 0; t < (int)cont; t++)
			free += !a->set[i + t];
		rows[n] = (struct rb_row){ keys[n], 16, vals[n], vl, 0, false };
		n++;
	}
	if (bad == AV_OVERLAP) {
		/* a second row that starts inside the first */
		rows[n] = rows[0];
		refs_put_le64(keys[n], 8);
		refs_put_le64(vals[n], 8);
		n++;
		/* keep the key order: the new row goes second */
		{
			struct rb_row tmp = rows[n - 1];

			memmove(&rows[2], &rows[1], (n - 2) * sizeof(rows[0]));
			rows[1] = tmp;
		}
	}
	if (bad == AV_OUTSIDE) {
		u32 vl = av_row(a, REFS_AT_MEDIUM, total, cont, keys[n], vals[n],
				false);

		rows[n] = (struct rb_row){ keys[n], 16, vals[n], vl, 0, false };
		n++;
	}
	memset(a->area, 0, sizeof(a->area));
	refs_put_le64(a->area[REFS_AT_MEDIUM], 2);
	refs_put_le64(a->area[REFS_AT_MEDIUM] + 0x08, total);
	refs_put_le64(a->area[REFS_AT_MEDIUM] + 0x10, free);
	refs_put_le64(a->area[REFS_AT_MEDIUM] + 0x20, 0x55);
	refs_put_le64(a->area[REFS_AT_MEDIUM] + 0x38, 0x1110000);	/* kept as found */
	ret = av_put_table(a, vol, REFS_ROOT_ALLOC_MEDIUM, rows, n,
			   a->area[REFS_AT_MEDIUM]);
	if (ret)
		goto out;
	/* table 0x20: one all-free row; table 0x22: the 12 cluster row */
	n = 0;
	{
		u32 vl;

		vl = av_row(a, REFS_AT_CONTAINER, 104, 8, keys[0], vals[0], false);
		rows[0] = (struct rb_row){ keys[0], 16, vals[0], vl, 0, false };
		refs_put_le64(a->area[REFS_AT_CONTAINER] + 0x08, 8);
		refs_put_le64(a->area[REFS_AT_CONTAINER] + 0x10, 8);
		refs_put_le64(a->area[REFS_AT_CONTAINER] + 0x30, 0xABCD);
		ret = av_put_table(a, vol, REFS_ROOT_ALLOC_CONTAINER, rows, 1,
				   a->area[REFS_AT_CONTAINER]);
		if (ret)
			goto out;
		vl = av_row(a, REFS_AT_SMALL, 24, 12, keys[0], vals[0], false);
		rows[0] = (struct rb_row){ keys[0], 16, vals[0], vl, 0, false };
		refs_put_le64(a->area[REFS_AT_SMALL] + 0x08, 0x400C);
		refs_put_le64(a->area[REFS_AT_SMALL] + 0x10, 0x4000);
		ret = av_put_table(a, vol, REFS_ROOT_ALLOC_SMALL, rows, 1,
				   a->area[REFS_AT_SMALL]);
	}
	if (!ret && bad == AV_OLDER_BAD)
		a->img[RB_CKPT_LCN0 * cs + 0x40] ^= 0xFF;
out:
	refs_free(vals);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return ret;
}

static int av_open(struct av *a, const struct refs_aopen_opts *oo,
		   struct refs_alloc *al, struct refs_volume **volp,
		   struct refs_dev **devp)
{
	int ret = refs_memdev_create(a->img, rb_bytes(&a->bp), devp);

	if (ret)
		return ret;
	ret = refs_volume_open(*devp, NULL, volp);
	if (ret) {
		refs_dev_put(*devp);
		return ret;
	}
	ret = refs_alloc_open(*volp, oo, al);
	if (ret) {
		refs_volume_close(*volp);
		refs_dev_put(*devp);
	}
	return ret;
}

static const struct refs_aopen_opts no_log = { .flags = REFS_AOPEN_NO_LOG };

static bool real_layout(const struct refs_bparams *bp)
{
	return bp->minor == 4 || bp->minor == 7 || bp->minor == 14;
}

/* T028: tables, container rows, summaries, fixed set */
static void load_open(struct kunit *test)
{
	u32 l, done = 0;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		const struct refs_bparams *bp = &rb_layouts[l];
		struct av a;
		struct refs_alloc *alp = fx_new(test);
		struct refs_volume *vol;
		struct refs_dev *dev;
		struct refs_acheck rep = {};
		u32 cpp, i;
		int ret;

		if (!real_layout(bp))
			continue;
		cpp = rb_cpp(bp);
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_OK), 0);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		KUNIT_EXPECT_EQ(test, alp->minor, bp->minor);
		KUNIT_EXPECT_EQ(test, alp->clusters, a.bp.clusters);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, a.bp.clusters / RB_CONT_CLUSTERS);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_CONTAINER].n, 1);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_SMALL].n, 1);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_SMALL].rows[0].len, 12);
		/* the container rows, in order, with their states */
		KUNIT_ASSERT_EQ(test, alp->ncont, vol->cmap.count);
		for (i = 0; i < alp->ncont; i++) {
			KUNIT_EXPECT_EQ(test, alp->cont[i].id, vol->cmap.e[i].id);
			KUNIT_EXPECT_EQ(test, alp->cont[i].start, vol->cmap.e[i].start);
			KUNIT_EXPECT_EQ(test, alp->cont[i].len, vol->cmap.e[i].len);
			KUNIT_EXPECT_EQ(test, alp->cont[i].live, bp->minor == 4);
		}
		/* the summaries as the pages hold them */
		KUNIT_EXPECT_TRUE(test, alp->sum[REFS_AT_MEDIUM].have);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].total, a.bp.clusters);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].meta, 0x55);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_CONTAINER].total, 8);
		KUNIT_EXPECT_EQ(test, alp->area[REFS_AT_MEDIUM].len, AV_AREA);
		/* the fixed set: the checkpoints of the builder's superblock */
		KUNIT_EXPECT_EQ(test, alp->fixed.part[REFS_FP_CKPT0].start, RB_CKPT_LCN0);
		KUNIT_EXPECT_EQ(test, alp->fixed.part[REFS_FP_CKPT1].start, RB_CKPT_LCN1);
		KUNIT_EXPECT_EQ(test, alp->fixed.part[REFS_FP_CKPT0].len, cpp);
		KUNIT_EXPECT_EQ(test, alp->fixed.part[REFS_FP_TAIL].start,
				a.bp.clusters - 4);
		KUNIT_EXPECT_FALSE(test, alp->fixed.have_log);
		KUNIT_EXPECT_FALSE(test, alp->fixed.dual);
		/* the self check: on 3.4 the builder's counters are zeros */
		ret = refs_alloc_check(alp, &rep);
		if (bp->minor == 4)
			KUNIT_EXPECT_EQ(test, rep.code, REFS_ACK_CONT);
		else
			KUNIT_EXPECT_EQ(test, ret, 0);
		/* without the option a volume with no log table is refused */
		refs_alloc_release(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_open(vol, NULL, alp), -ENOENT);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);
		done++;
	}
	KUNIT_EXPECT_EQ(test, done, 6);
}

/*
 * Q-116 (e): a container table row with a non-zero +0x50 area (F-CONT-010)
 * is marked as holding checksum slots
 */
static void load_slots(struct kunit *test)
{
	u32 l, done = 0, withfour = 0;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		const struct refs_bparams *bp = &rb_layouts[l];
		struct av a;
		struct refs_alloc *alp = fx_new(test);
		struct refs_volume *vol;
		struct refs_dev *dev;
		u32 i, marked = 0, four = 0;

		if (!real_layout(bp))
			continue;
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_SLOTS), 0);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		for (i = 0; i < alp->ncont; i++) {
			KUNIT_EXPECT_EQ(test, alp->cont[i].slots,
					alp->cont[i].id == 4);
			marked += alp->cont[i].slots;
			four += alp->cont[i].id == 4;
		}
		/* the layouts with fewer containers have no container 4 */
		KUNIT_EXPECT_EQ(test, marked, four);
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);
		done++;
		withfour += four;
	}
	KUNIT_EXPECT_EQ(test, done, 6);
	KUNIT_EXPECT_GE(test, withfour, 3);
}

/* T023: the hold seeded from the older checkpoint */
static void load_seed(struct kunit *test)
{
	u32 l;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		const struct refs_bparams *bp = &rb_layouts[l];
		struct av a;
		struct refs_alloc *alp = fx_new(test);
		struct refs_volume *vol;
		struct refs_dev *dev;
		struct refs_walloc_place pl;
		u32 cpp, i;

		if (!real_layout(bp))
			continue;
		cpp = rb_cpp(bp);
		/* the older checkpoint reaches a page the newest bitmap shows free */
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_OK), 0);
		KUNIT_ASSERT_EQ(test, a.nextra, cpp);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		KUNIT_EXPECT_FALSE(test, alp->hold_unknown);
		KUNIT_ASSERT_EQ(test, alp->hold.n, 1);
		KUNIT_EXPECT_EQ(test, alp->hold.runs[0].start, a.extra[0]);
		KUNIT_EXPECT_EQ(test, alp->hold.runs[0].len, cpp);
		KUNIT_EXPECT_EQ(test, alp->hold.runs[0].seq, 0);
		for (i = 0; i < cpp; i++)
			KUNIT_EXPECT_FALSE(test, refs_alloc_can_reuse(alp, a.extra[i]));
		KUNIT_EXPECT_TRUE(test, refs_alloc_can_reuse(alp, a.extra[0] - 1));
		/* the first durable checkpoint of the session releases it */
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);

		/* marked in the newest bitmap: nothing to hold */
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_EXTRA_MARKED), 0);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		KUNIT_EXPECT_FALSE(test, alp->hold_unknown);
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);

		/* both checkpoints reach the same pages */
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_NO_EXTRA), 0);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);

		/* a page of the older checkpoint that fails its checksum: the walk fails */
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_OLDER_PAGE_BAD), 0);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		KUNIT_EXPECT_TRUE(test, alp->hold_unknown);
		KUNIT_EXPECT_EQ(test, alp->hold.n, 0);
		alp->no_log = false;
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), -EROFS);
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);

		/* an unreadable older checkpoint blocks take */
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_OLDER_BAD), 0);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		KUNIT_EXPECT_TRUE(test, alp->hold_unknown);
		/* the missing log table refuses too: take it out of the way */
		alp->no_log = false;
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), -EROFS);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA, 40, 1, &pl), -EROFS);
		refs_alloc_durable(alp);
		KUNIT_EXPECT_FALSE(test, alp->hold_unknown);
		KUNIT_EXPECT_NE(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), -EROFS);
		refs_alloc_abort(alp);
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);
	}
}

/* One case per refusal */
static void load_refuse(struct kunit *test)
{
	static const struct {
		enum av_bad bad;
		int ret;
		bool only4k;
	} cases[] = {
		{ AV_BAD_FREE, -REFS_EFSCORRUPTED, false },
		{ AV_OVERLAP, -REFS_EFSCORRUPTED, false },
		{ AV_OUTSIDE, -REFS_EFSCORRUPTED, false },
		{ AV_COMPRESSED, -EOPNOTSUPP, true },
	};
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_alloc *alp = fx_new(test);
	struct refs_aopen_opts few = { .flags = REFS_AOPEN_NO_LOG, .max_rows = 1 };
	u32 l, k;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		const struct refs_bparams *bp = &rb_layouts[l];

		if (!real_layout(bp))
			continue;
		for (k = 0; k < ARRAY_SIZE(cases); k++) {
			struct av a;
			int ret;

			if (cases[k].only4k && bp->cluster_size != 4096)
				continue;
			KUNIT_ASSERT_EQ(test, av_build(&a, bp, cases[k].bad), 0);
			ret = av_open(&a, &no_log, alp, &vol, &dev);
			KUNIT_EXPECT_EQ_MSG(test, ret, cases[k].ret,
					    "layout %u case %u", l, k);
			if (!ret) {
				refs_alloc_release(alp);
				refs_volume_close(vol);
				refs_dev_put(dev);
			}
			av_free(&a);
		}
		/* more rows than the cap */
		{
			struct av a;

			KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_OK), 0);
			KUNIT_EXPECT_EQ(test, av_open(&a, &few, alp, &vol, &dev), -EFBIG);
			av_free(&a);
		}
	}
	/* a version the allocator does not know: ReFS 1.x */
	KUNIT_ASSERT_EQ(test, rb_volume_dev(&rb_layouts[6], &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_open(vol, &no_log, alp), -EOPNOTSUPP);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

/* T029: the summary areas are kept as found, the V words follow the rows */
static void load_asum(struct kunit *test)
{
	u32 l;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		const struct refs_bparams *bp = &rb_layouts[l];
		struct av a;
		struct refs_alloc *alp = fx_new(test);
		struct refs_volume *vol;
		struct refs_dev *dev;
		u8 out[REFS_AAREA_MAX];
		u32 len, t;
		u64 free0 = 0;

		if (!real_layout(bp))
			continue;
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_OK), 0);
		KUNIT_ASSERT_EQ(test, av_open(&a, &no_log, alp, &vol, &dev), 0);
		for (t = 0; t < REFS_AT_COUNT; t++) {
			KUNIT_ASSERT_EQ(test,
					refs_alloc_asum_emit(alp, t, out,
							     sizeof(out), &len),
					0);
			KUNIT_EXPECT_EQ(test, len, AV_AREA);
			KUNIT_EXPECT_EQ(test, memcmp(out, a.area[t], AV_AREA), 0);
		}
		/* too little room */
		KUNIT_EXPECT_EQ(test, refs_alloc_asum_emit(alp, 0, out, 8, &len),
				-ENOSPC);
		/* after a take the free word moves, nothing else does */
		if (bp->minor != 4) {
			struct refs_walloc_place pl;
			u8 out2[REFS_AAREA_MAX];

			free0 = alp->sum[REFS_AT_MEDIUM].free;
			KUNIT_ASSERT_EQ(test,
					refs_alloc_asum_emit(alp, REFS_AT_MEDIUM,
							     out, sizeof(out), &len),
					0);
			/* no log table: the allocator does not write */
			KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl),
					-EROFS);
			KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, 40, 4),
					-EROFS);
			alp->no_log = false;
			/* the builder's containers are not 64 MiB: no known reserve */
			KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_RESERVE);
			alp->area[REFS_AT_MEDIUM].len = 0;
			KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), 0);
			alp->area[REFS_AT_MEDIUM].len = AV_AREA;
			KUNIT_ASSERT_EQ(test,
					refs_alloc_asum_emit(alp, REFS_AT_MEDIUM,
							     out2, sizeof(out2), &len),
					0);
			KUNIT_EXPECT_EQ(test, refs_le64(out2 + 0x10), free0 - 4);
			KUNIT_EXPECT_EQ(test, refs_le64(out2 + 0x08), a.bp.clusters);
			KUNIT_EXPECT_EQ(test, memcmp(out2, out, 0x10), 0);
			refs_alloc_abort(alp);
		}
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
		av_free(&a);
	}
}

/*
 * T024's helper: every page the older checkpoint reaches still verifies
 * (read through the normal readers on a volume opened as of that checkpoint)
 */
static int fallback_intact(struct refs_dev *dev)
{
	struct refs_open_opts oo = { .older_ckpt = true };
	struct refs_volume *old;
	u8 *set = refs_zalloc(AV_MAXC);
	int ret;

	if (!set)
		return -ENOMEM;
	ret = refs_volume_open(dev, &oo, &old);
	if (!ret) {
		ret = ow_walk(old, set);
		refs_volume_close(old);
	}
	refs_free(set);
	return ret;
}

static void load_fallback(struct kunit *test)
{
	u32 l;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		const struct refs_bparams *bp = &rb_layouts[l];
		struct av a;
		struct refs_dev *dev;
		u8 *img;
		u32 cs;

		if (!real_layout(bp))
			continue;
		cs = bp->cluster_size;
		KUNIT_ASSERT_EQ(test, av_build(&a, bp, AV_OK), 0);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(a.img, rb_bytes(&a.bp), &dev), 0);
		KUNIT_EXPECT_EQ(test, fallback_intact(dev), 0);
		refs_dev_put(dev);
		/* a damaged page of the older checkpoint is found */
		img = a.img;
		img[a.extra[0] * cs + 0x60] ^= 0xFF;
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, rb_bytes(&a.bp), &dev), 0);
		KUNIT_EXPECT_NE(test, fallback_intact(dev), 0);
		refs_dev_put(dev);
		av_free(&a);
	}
}

static struct kunit_case refs_alloc_load_test_cases[] = {
	KUNIT_CASE(load_open),
	KUNIT_CASE(load_slots),
	KUNIT_CASE(load_seed),
	KUNIT_CASE(load_refuse),
	KUNIT_CASE(load_asum),
	KUNIT_CASE(load_fallback),
	{}
};

static struct kunit_suite refs_alloc_load_test_suite = {
	.name = "refs_alloc_load",
	.test_cases = refs_alloc_load_test_cases,
};

kunit_test_suite(refs_alloc_load_test_suite);
