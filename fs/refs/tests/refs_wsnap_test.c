// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wsnap_test.c - KUnit tests of the writer for files with stream
 * snapshots (spec 052 T001 to T010): the feature table, the layered rows
 * of the extent map, the chain checks, the tombstone and punch rows per
 * version, and a model test: random writes, extends, truncates, punches
 * and snapshots (made by the test as Windows makes them, F-WR-076) on a
 * builder volume, after every step the live file and every snapshot read
 * through an independent layer walk equal the model, no lower element is
 * changed, and the clusters taken equal the union of every element's
 * owning rows (F-WR-035: nothing leaked, nothing freed twice). Data is
 * generated from seeds.
 */
#include <kunit/test.h>

#include "../refs_cont.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_walloc.h"
#include "../refs_wdata.h"
#include "../refs_wext.h"
#include "../refs_le.h"
#include "../refs_wfeat.h"
#include "../refs_wrc.h"
#include "../refs_wsnap.h"
#include "refs_wfix.h"

/* T001: the feature table */
static void wsnap_policy(struct kunit *test)
{
	const struct refs_wpolicy_feat *p;

	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(4, &p), 0);
	KUNIT_EXPECT_FALSE(test, p->snap_write);
	KUNIT_EXPECT_FALSE(test, p->cz_write);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(7, &p), 0);
	KUNIT_EXPECT_TRUE(test, p->snap_write);
	KUNIT_EXPECT_EQ(test, p->tomb_flags, 0x58);
	KUNIT_EXPECT_EQ(test, p->tomb_lcn, REFS_WFEAT_TOMB_LOWER);
	KUNIT_EXPECT_FALSE(test, p->cz_write);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(14, &p), 0);
	KUNIT_EXPECT_TRUE(test, p->snap_write);
	KUNIT_EXPECT_EQ(test, p->tomb_flags, 0x48);
	KUNIT_EXPECT_EQ(test, p->tomb_lcn, REFS_WFEAT_TOMB_START_VCN);
	KUNIT_EXPECT_TRUE(test, p->cz_write);
	KUNIT_EXPECT_TRUE(test, p->cz_free_known);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_feat_get(5, &p), -EOPNOTSUPP);
	/* a 0x58 row may name freed own clusters (F-FEAT-073 S-3 (b)) */
	KUNIT_EXPECT_FALSE(test, refs_wsnap_owns(0x58));
	KUNIT_EXPECT_TRUE(test, refs_wsnap_owns(0x450));
	KUNIT_EXPECT_FALSE(test, refs_wsnap_owns(0x48));
	KUNIT_EXPECT_FALSE(test, refs_wsnap_owns(0x60));
	KUNIT_EXPECT_FALSE(test, refs_wsnap_own_row(0x450));
	KUNIT_EXPECT_FALSE(test, refs_wsnap_own_row(0x58));
	KUNIT_EXPECT_TRUE(test, refs_wsnap_own_row(0x40));
}

static void geom(struct refs_wext_geom *g, bool layered)
{
	memset(g, 0, sizeof(*g));
	g->cluster_size = 4096;
	g->unit = 4096;
	g->units_per_cluster = 1;
	g->dsize = 4;
	g->csum_flag = 0xD0;
	g->layered = layered;
}

static void put_row(u8 *r, u64 lcn, u16 flags, u64 vcn, u32 n)
{
	memset(r, 0, REFS_WEXT_ROW_LEN);
	r[0] = lcn;
	r[1] = lcn >> 8;
	r[8] = flags;
	r[9] = flags >> 8;
	r[0xA] = REFS_WEXT_ROW_LEN;
	r[0xC] = vcn;
	r[0x14] = n;
}

/* The layered rows: only in a layered map, never merged, 0x48 cut */
static void wsnap_rows(struct kunit *test)
{
	static const u16 fl[] = { 0x48, 0x58, 0x450 };
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_wext e, *d = NULL;
	u8 row[REFS_WEXT_ROW_LEN];
	u32 i, nd = 0;

	for (i = 0; i < ARRAY_SIZE(fl); i++) {
		geom(&g, false);
		put_row(row, 7, fl[i], 7, 4);
		KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, sizeof(row),
							  &e), -EOPNOTSUPP);
		geom(&g, true);
		KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, sizeof(row),
							  &e), 0);
	}
	/* two adjacent tombstones stay two rows; a cut keeps the VCN rule */
	geom(&g, true);
	refs_wext_init(&m, &g);
	put_row(row, 10, 0x48, 10, 4);
	KUNIT_ASSERT_EQ(test, refs_wext_load_row(&m, row, sizeof(row)), 0);
	put_row(row, 14, 0x48, 14, 4);
	KUNIT_ASSERT_EQ(test, refs_wext_load_row(&m, row, sizeof(row)), 0);
	e = (struct refs_wext){ .vcn = 12, .vlcn = 500, .n = 1, .flags = 0x50 };
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 12, 1, &e, 1, &d, &nd), 0);
	refs_wext_free_runs(d, nd);
	KUNIT_ASSERT_EQ(test, m.n, 4u);
	KUNIT_EXPECT_EQ(test, m.r[2].vcn, 13ULL);
	KUNIT_EXPECT_EQ(test, m.r[2].vlcn, 13ULL);	/* its own start VCN */
	KUNIT_EXPECT_EQ(test, m.r[3].vlcn, 14ULL);
	refs_wext_free(&m);
	/*
	 * a 0x60 row cut in a layered map: every part keeps its own start
	 * VCN (F-FEAT-073 S-8); a plain map still refuses the cut
	 */
	for (i = 0; i < 2; i++) {
		geom(&g, i);
		refs_wext_init(&m, &g);
		put_row(row, 20, 0x60, 20, 8);
		KUNIT_ASSERT_EQ(test, refs_wext_load_row(&m, row, sizeof(row)),
				0);
		e = (struct refs_wext){ .vcn = 22, .vlcn = 500, .n = 1,
					.flags = 0x50 };
		if (!i) {
			KUNIT_EXPECT_EQ(test, refs_wext_replace(&m, 22, 1, &e, 1,
								NULL, NULL),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, m.n, 1u);
			refs_wext_free(&m);
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 22, 1, &e, 1, NULL,
							NULL), 0);
		KUNIT_ASSERT_EQ(test, m.n, 3u);
		KUNIT_EXPECT_EQ(test, m.r[0].vlcn, 20ULL);
		KUNIT_EXPECT_EQ(test, m.r[0].n, 2u);
		KUNIT_EXPECT_EQ(test, m.r[2].vcn, 23ULL);
		KUNIT_EXPECT_EQ(test, m.r[2].vlcn, 23ULL);
		KUNIT_EXPECT_EQ(test, m.r[2].flags, 0x60);
		refs_wext_free(&m);
	}
}

/* T003: the chain from the live element to the base (F-FEAT-016) */
static void wsnap_chain(struct kunit *test)
{
	const struct refs_wpolicy_feat *p;
	struct refs_wext_geom g;
	struct refs_wext_map live, m;
	struct refs_wsnap s;

	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(14, &p), 0);
	geom(&g, true);
	refs_wext_init(&live, &g);
	/* 0x1000 -> 0x1002 -> 0x1001 -> 8 */
	refs_wsnap_init(&s, &live, 0x1002, p);
	refs_wext_init(&m, &g);
	KUNIT_ASSERT_EQ(test, refs_wsnap_add(&s, 0x1001, 8, &m), 0);
	KUNIT_ASSERT_EQ(test, refs_wsnap_add(&s, 0x1002, 0x1001, &m), 0);
	KUNIT_ASSERT_EQ(test, refs_wsnap_finish(&s), 0);
	KUNIT_EXPECT_EQ(test, s.nchain, 2u);
	KUNIT_EXPECT_EQ(test, s.lay[s.chain[0]].elem, 0x1002ULL);
	refs_wsnap_free(&s);
	/* a loop */
	refs_wsnap_init(&s, &live, 0x1002, p);
	KUNIT_ASSERT_EQ(test, refs_wsnap_add(&s, 0x1001, 0x1002, &m), 0);
	KUNIT_ASSERT_EQ(test, refs_wsnap_add(&s, 0x1002, 0x1001, &m), 0);
	KUNIT_EXPECT_EQ(test, refs_wsnap_finish(&s), -REFS_EFSCORRUPTED);
	refs_wsnap_free(&s);
	/* a missing element, element 8 and the live ID as layers */
	refs_wsnap_init(&s, &live, 0x1005, p);
	KUNIT_ASSERT_EQ(test, refs_wsnap_add(&s, 0x1001, 8, &m), 0);
	KUNIT_EXPECT_EQ(test, refs_wsnap_finish(&s), -REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_wsnap_add(&s, 8, 8, &m), -REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_wsnap_add(&s, 0x1000, 8, &m),
			-REFS_EFSCORRUPTED);
	refs_wsnap_free(&s);
	refs_wext_free(&live);
}

/* ---- the model test ------------------------------------------------- */

#define SM_MAX		(48 * 4096)
#define SM_SNAPS	6

struct smodel {
	struct kunit *test;
	struct wfx *w;
	struct refs_wext_geom g;
	struct refs_wext_map live;
	struct refs_wsnap s;
	struct refs_wdata_ctx c;
	const struct refs_wpolicy_feat *pol;
	u8 *cur;			/* the live file's bytes */
	u8 *snap[SM_SNAPS];		/* each snapshot's bytes */
	u64 ssize[SM_SNAPS];
	u64 selem[SM_SNAPS];
	u32 nsnap;
	u64 next_elem;
	u32 base_used;
	u8 *cl;
};

/* An independent layer walk (F-FEAT-014, F-FEAT-060) from element @elem */
static const struct refs_wext *sm_find(const struct smodel *sm, u64 elem,
				       u64 vcn)
{
	u32 depth = 0, i, k;

	while (elem != REFS_WSNAP_NONE && depth++ <= sm->s.nlay + 1) {
		const struct refs_wext_map *m = NULL;
		u64 parent = REFS_WSNAP_NONE;

		if (elem == REFS_WSNAP_LIVE) {
			m = sm->s.live;
			parent = sm->s.live_parent;
		}
		for (i = 0; !m && i < sm->s.nlay; i++)
			if (sm->s.lay[i].elem == elem) {
				m = &sm->s.lay[i].m;
				parent = sm->s.lay[i].parent;
			}
		if (!m)
			return NULL;
		for (k = 0; k < m->n; k++)
			if (vcn >= m->r[k].vcn && vcn < m->r[k].vcn + m->r[k].n)
				return &m->r[k];
		elem = parent;
	}
	return NULL;
}

static int sm_compose(struct smodel *sm, u64 elem, u64 off, u8 *buf, u32 len)
{
	while (len) {
		u64 vcn = off / 4096, lcn;
		u32 co = off % 4096, n = 4096 - co < len ? 4096 - co : len;
		const struct refs_wext *e = sm_find(sm, elem, vcn);
		int ret;

		if (e && (e->flags & 0x10) && !(e->flags & 0x28)) {
			ret = refs_vlcn_to_lcn(sm->c.cmap,
					       e->vlcn + (vcn - e->vcn), &lcn);
			if (!ret)
				ret = refs_dev_read(sm->c.dev, lcn * 4096,
						    sm->cl, 4096);
			if (ret)
				return ret;
			memcpy(buf, sm->cl + co, n);
		} else {
			memset(buf, 0, n);
		}
		buf += n;
		off += n;
		len -= n;
	}
	return 0;
}

/* The read callback: the file as it is, through the walk above */
static int sm_read(void *ctx, u64 off, u8 *buf, u32 len)
{
	return sm_compose(ctx, REFS_WSNAP_LIVE, off, buf, len);
}

static u32 sm_used(const struct wfx *w)
{
	u32 r, n = 0;
	u64 l;

	for (r = 0; r < w->al.nar; r++)
		for (l = w->al.start[r]; l < w->al.end[r]; l++)
			n += w->al.cur.used[l];
	return n;
}

static void sm_check(struct smodel *sm)
{
	struct kunit *test = sm->test;
	struct refs_wsnap_iv *iv = NULL;
	u32 niv = 0, cap = 0, i;
	u64 uni = 0;
	u8 *back = kunit_kzalloc(test, SM_MAX, GFP_KERNEL);

	KUNIT_ASSERT_TRUE(test, back);
	KUNIT_ASSERT_EQ(test, refs_wext_check(sm->s.live, false), 0);
	if (sm->c.size)
		KUNIT_ASSERT_EQ(test, sm_compose(sm, REFS_WSNAP_LIVE, 0, back,
						 (u32)sm->c.size), 0);
	KUNIT_ASSERT_EQ(test, memcmp(back, sm->cur, sm->c.size), 0);
	for (i = 0; i < sm->nsnap; i++) {
		if (sm->ssize[i])
			KUNIT_ASSERT_EQ(test, sm_compose(sm, sm->selem[i], 0,
							 back,
							 (u32)sm->ssize[i]),
					0);
		KUNIT_ASSERT_EQ(test, memcmp(back, sm->snap[i], sm->ssize[i]),
				0);
	}
	/* taken clusters = the union of every element's owning rows */
	KUNIT_ASSERT_EQ(test, refs_wsnap_union(&iv, &niv, &cap, sm->s.live), 0);
	for (i = 0; i < sm->s.nlay; i++)
		KUNIT_ASSERT_EQ(test, refs_wsnap_union(&iv, &niv, &cap,
						       &sm->s.lay[i].m), 0);
	KUNIT_ASSERT_EQ(test, refs_wsnap_union_done(iv, &niv), 0);
	for (i = 0; i < niv; i++)
		uni += iv[i].n;
	refs_free(iv);
	KUNIT_ASSERT_EQ(test, (u64)(sm_used(sm->w) - sm->base_used), uni);
}

/* A snapshot as Windows takes one (F-WR-076 "Create") */
static void sm_snapshot(struct smodel *sm)
{
	struct kunit *test = sm->test;
	u64 e = sm->next_elem++;

	KUNIT_ASSERT_EQ(test, refs_wsnap_add(&sm->s, e, sm->s.live_parent,
					     &sm->live), 0);
	refs_wext_init(&sm->live, &sm->g);
	sm->s.live_parent = e;
	refs_free(sm->s.chain);
	refs_free(sm->s.others);
	sm->s.chain = NULL;
	sm->s.others = NULL;
	sm->s.nchain = 0;
	sm->s.nothers = 0;
	KUNIT_ASSERT_EQ(test, refs_wsnap_finish(&sm->s), 0);
	sm->snap[sm->nsnap] = kunit_kzalloc(test, SM_MAX, GFP_KERNEL);
	KUNIT_ASSERT_TRUE(test, sm->snap[sm->nsnap]);
	memcpy(sm->snap[sm->nsnap], sm->cur, sm->c.size);
	sm->ssize[sm->nsnap] = sm->c.size;
	sm->selem[sm->nsnap++] = e;
}

static u64 sm_rng(u64 *r)
{
	*r ^= *r << 13;
	*r ^= *r >> 7;
	*r ^= *r << 17;
	return *r;
}

static void wsnap_model_one(struct kunit *test, int layout, bool sparse)
{
	struct smodel *sm = kunit_kzalloc(test, sizeof(*sm), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 5 * 4096, GFP_KERNEL);
	u64 rng = 0x9E3779B97F4A7C15ULL + layout * 2 + sparse;
	u32 step, k, done[4] = {};

	KUNIT_ASSERT_TRUE(test, sm && buf);
	sm->test = test;
	sm->w = wfx_make(test, layout);
	sm->cur = kunit_kzalloc(test, SM_MAX, GFP_KERNEL);
	sm->cl = kunit_kzalloc(test, 4096, GFP_KERNEL);
	KUNIT_ASSERT_TRUE(test, sm->cur && sm->cl);
	wfx_mem(sm->w);
	wfx_open(sm->w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&sm->w->vol->vbr, &sm->g), 0);
	sm->g.layered = 1;
	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(sm->w->vol->vbr.minor,
						    &sm->pol), 0);
	refs_wext_init(&sm->live, &sm->g);
	refs_wsnap_init(&sm->s, &sm->live, REFS_WSNAP_NONE, sm->pol);
	KUNIT_ASSERT_EQ(test, refs_wsnap_finish(&sm->s), 0);
	sm->next_elem = 0x1001;
	sm->c.dev = sm->w->mem;
	sm->c.v = &sm->w->vol->vbr;
	sm->c.cmap = &sm->w->vol->cmap;
	sm->c.al = &wfx_alloc_ops;
	sm->c.al_ctx = &sm->w->al;
	sm->c.m = &sm->live;
	sm->c.sparse = sparse;
	sm->base_used = sm_used(sm->w);
	for (step = 0; step < 400; step++) {
		struct refs_wsnap_op x = { .c = &sm->c, .s = &sm->s,
					   .read = sm_read, .rctx = sm };
		u32 op = sm_rng(&rng) % 16, len;
		u64 off;
		int ret;

		if (op < 7) {
			off = (rng >> 8) % (sm->c.size + 2 * 4096 + 1);
			len = 1 + (u32)((rng >> 24) % (5 * 4096));
			if (off + len > SM_MAX)
				continue;
			for (k = 0; k < len; k++)
				buf[k] = (u8)(rng >> (k % 37)) + k;
			ret = refs_wsnap_write(&x, off, buf, len);
			if (ret == -EOPNOTSUPP && sparse)
				continue;	/* a lower layer in the gap */
			KUNIT_ASSERT_EQ(test, ret, 0);
			memcpy(sm->cur + off, buf, len);
			done[0]++;
		} else if (op < 9) {
			off = sm->c.size + (rng >> 8) % (3 * 4096);
			if (off > SM_MAX)
				continue;
			ret = refs_wsnap_extend(&x, off);
			if (ret == -EOPNOTSUPP && sparse)
				continue;
			KUNIT_ASSERT_EQ(test, ret, 0);
			done[1]++;
		} else if (op < 12) {
			off = sm->c.size ? (rng >> 8) % (sm->c.size + 1) : 0;
			ret = refs_wsnap_truncate(&x, off);
			if (ret == -EOPNOTSUPP && !sm->s.nchain)
				continue;
			KUNIT_ASSERT_EQ(test, ret, 0);
			memset(sm->cur + off, 0, SM_MAX - off);
			done[2]++;
		} else if (op < 14) {
			off = (rng >> 8) % 40 * 4096;
			len = (1 + (rng >> 20) % 4) * 4096;
			/* a range that starts or ends inside a cluster */
			if (!((rng >> 56) % 3)) {
				off += (rng >> 12) % 4096;
				len -= (u32)((rng >> 36) % 4096);
			}
			/* mostly aimed inside a row of the parent (FR-009) */
			if (sm->s.nchain && (rng >> 40) % 4) {
				const struct refs_wext_map *pm =
					&sm->s.lay[sm->s.chain[0]].m;

				if (pm->n) {
					const struct refs_wext *pr =
						&pm->r[(rng >> 44) % pm->n];
					u64 a = pr->vcn + (rng >> 50) % pr->n;

					off = a * 4096;
					len = (1 + (u32)((rng >> 30) %
						   (pr->vcn + pr->n - a))) * 4096;
				}
			}
			ret = refs_wsnap_punch(&x, off, len);
			/* only past the last cluster (F-FEAT-073 S-4) */
			if (ret == -EOPNOTSUPP &&
			    off + len > (sm->c.size + 4095) / 4096 * 4096)
				continue;
			KUNIT_ASSERT_EQ(test, ret, 0);
			if (off < sm->c.size)
				memset(sm->cur + off, 0,
				       off + len < sm->c.size ? len :
				       sm->c.size - off);
			done[3]++;
		} else if (sm->nsnap < SM_SNAPS) {
			sm_snapshot(sm);
		}
		sm_check(sm);
	}
	KUNIT_EXPECT_GT(test, sm->nsnap, 2u);
	KUNIT_EXPECT_GT(test, done[0], 100u);
	KUNIT_EXPECT_GT(test, done[1], 20u);
	KUNIT_EXPECT_GT(test, done[2], 30u);
	KUNIT_EXPECT_GT(test, done[3], 0u);
	refs_wsnap_free(&sm->s);
	refs_wext_free(&sm->live);
	wfx_free(sm->w);
}

/* T004, T005, T007 to T009: 3.7 and 3.14, plain and sparse files */
static void wsnap_model(struct kunit *test)
{
	wsnap_model_one(test, 1, false);
	wsnap_model_one(test, 1, true);
	wsnap_model_one(test, 2, false);
	wsnap_model_one(test, 2, true);
}

/* The dry run's check: the ranges a change would release, with kinds */
struct rc_seen {
	u64 n;
	u32 calls;
	u16 flags;
};

static int rc_seen_cb(void *ctx, u64 vlcn, u64 n, u16 flags)
{
	struct rc_seen *s = ctx;

	s->n += n;
	s->calls++;
	s->flags = flags;
	return 0;
}

/*
 * Root 6 and a layered file (052 FR-006 with spec 055, 055 T007): the
 * dry run hands every released range to its check; the real run lowers
 * the count of a cluster root 6 counts as shared instead of freeing it
 * and frees the others. Four live clusters over a snapshot, counts 1, 0,
 * 2, 0: a truncate to 0 frees two and leaves counts 0 and 1.
 */
static void wsnap_release_rc(struct kunit *test)
{
	struct smodel *sm = kunit_kzalloc(test, sizeof(*sm), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 4 * 4096, GFP_KERNEL);
	static const u16 cnt[4] = { 1, 0, 2, 0 };
	struct refs_wrc_row row = {};
	struct refs_wrc rc = {};
	struct rc_seen seen = {};
	u64 v0, start;
	u32 used, k;

	KUNIT_ASSERT_TRUE(test, sm && buf);
	sm->test = test;
	sm->w = wfx_make(test, 1);
	sm->cur = kunit_kzalloc(test, SM_MAX, GFP_KERNEL);
	sm->cl = kunit_kzalloc(test, 4096, GFP_KERNEL);
	row.val = kunit_kzalloc(test, REFS_WRC_VAL_LEN, GFP_KERNEL);
	KUNIT_ASSERT_TRUE(test, sm->cur && sm->cl && row.val);
	wfx_mem(sm->w);
	wfx_open(sm->w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&sm->w->vol->vbr, &sm->g), 0);
	sm->g.layered = 1;
	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(sm->w->vol->vbr.minor,
						    &sm->pol), 0);
	refs_wext_init(&sm->live, &sm->g);
	refs_wsnap_init(&sm->s, &sm->live, REFS_WSNAP_NONE, sm->pol);
	KUNIT_ASSERT_EQ(test, refs_wsnap_finish(&sm->s), 0);
	sm->next_elem = 0x1001;
	sm->c.dev = sm->w->mem;
	sm->c.v = &sm->w->vol->vbr;
	sm->c.cmap = &sm->w->vol->cmap;
	sm->c.al = &wfx_alloc_ops;
	sm->c.al_ctx = &sm->w->al;
	sm->c.m = &sm->live;
	memset(buf, 0x5A, 4 * 4096);
	{
		struct refs_wsnap_op x = { .c = &sm->c, .s = &sm->s,
					   .read = sm_read, .rctx = sm };

		KUNIT_ASSERT_EQ(test, refs_wsnap_write(&x, 0, buf, 4 * 4096), 0);
		memcpy(sm->cur, buf, 4 * 4096);
		sm_snapshot(sm);
		memset(buf, 0xA5, 4 * 4096);
		KUNIT_ASSERT_EQ(test, refs_wsnap_write(&x, 0, buf, 4 * 4096), 0);
		memcpy(sm->cur, buf, 4 * 4096);
	}
	/* the live element's own clusters, one run of four in one row */
	KUNIT_ASSERT_EQ(test, sm->live.n, 1u);
	KUNIT_ASSERT_EQ(test, sm->live.r[0].n, 4u);
	v0 = sm->live.r[0].vlcn;
	start = v0 & ~(u64)(REFS_WRC_RANGE - 1);
	if (v0 + 4 > start + REFS_WRC_RANGE)
		kunit_skip(test, "the run crosses a root 6 row");
	refs_put_le64(row.val, start);
	refs_put_le64(row.val + 8, REFS_WRC_RANGE);
	refs_put_le32(row.val + REFS_WRC_HDR_OFF, 1);
	refs_put_le32(row.val + REFS_WRC_ONE_OFF, 1);
	refs_put_le32(row.val + REFS_WRC_SUM_OFF, 3);
	for (k = 0; k < 4; k++)
		refs_put_le16(row.val + REFS_WRC_ENT_OFF + 2 * (v0 - start + k),
			      cnt[k]);
	row.start = start;
	rc.minor = sm->w->vol->vbr.minor;
	rc.n = 1;
	rc.cap = 1;
	rc.r = &row;
	sm->c.size = 4 * 4096;
	/* the dry run reports what it would release, changes nothing */
	{
		struct refs_wdata_ctx dc = sm->c;
		struct refs_wsnap ds = sm->s;
		struct refs_wext_map m;
		struct refs_wsnap_op x = { .c = &dc, .s = &ds, .dry = true,
					   .fake = REFS_WSNAP_FAKE,
					   .check = rc_seen_cb, .cctx = &seen };

		KUNIT_ASSERT_EQ(test, refs_wext_clone(&m, &sm->live), 0);
		ds.live = &m;
		dc.m = &m;
		KUNIT_EXPECT_EQ(test, refs_wsnap_truncate(&x, 0), 0);
		refs_wext_free(&m);
	}
	KUNIT_EXPECT_EQ(test, seen.n, 4u);
	KUNIT_EXPECT_EQ(test, seen.flags, REFS_WEXT_WRITTEN);
	KUNIT_EXPECT_FALSE(test, row.dirty);
	/* the real run: two decrements, two frees */
	used = sm_used(sm->w);
	sm->c.rc = &rc;
	{
		struct refs_wsnap_op x = { .c = &sm->c, .s = &sm->s,
					   .read = sm_read, .rctx = sm };

		KUNIT_EXPECT_EQ(test, refs_wsnap_truncate(&x, 0), 0);
	}
	KUNIT_EXPECT_EQ(test, used - sm_used(sm->w), 2u);
	KUNIT_EXPECT_TRUE(test, row.dirty);
	KUNIT_EXPECT_EQ(test, refs_wrc_entry(&rc, v0), 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_entry(&rc, v0 + 1), 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_entry(&rc, v0 + 2), 1);
	KUNIT_EXPECT_EQ(test, refs_le32(row.val + REFS_WRC_SUM_OFF), 1u);
	refs_wsnap_free(&sm->s);
	refs_wext_free(&sm->live);
	wfx_free(sm->w);
}

/* T008, T009: the rows of a truncate and of a punch, per version */
static void wsnap_rows_per_version(struct kunit *test)
{
	int layout;

	for (layout = 1; layout <= 2; layout++) {
		struct smodel *sm = kunit_kzalloc(test, sizeof(*sm), GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 64 * 4096, GFP_KERNEL);
		struct refs_wsnap_op x;
		const struct refs_wext *r;
		u64 lower;
		u32 k;

		KUNIT_ASSERT_TRUE(test, sm && buf);
		sm->test = test;
		sm->w = wfx_make(test, layout);
		sm->cur = kunit_kzalloc(test, SM_MAX, GFP_KERNEL);
		sm->cl = kunit_kzalloc(test, 4096, GFP_KERNEL);
		KUNIT_ASSERT_TRUE(test, sm->cur && sm->cl);
		wfx_mem(sm->w);
		wfx_open(sm->w);
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&sm->w->vol->vbr,
							 &sm->g), 0);
		sm->g.layered = 1;
		KUNIT_ASSERT_EQ(test,
				refs_wpolicy_feat_get(sm->w->vol->vbr.minor,
						      &sm->pol), 0);
		refs_wext_init(&sm->live, &sm->g);
		refs_wsnap_init(&sm->s, &sm->live, REFS_WSNAP_NONE, sm->pol);
		KUNIT_ASSERT_EQ(test, refs_wsnap_finish(&sm->s), 0);
		sm->next_elem = 0x1001;
		sm->c = (struct refs_wdata_ctx){
			.dev = sm->w->mem, .v = &sm->w->vol->vbr,
			.cmap = &sm->w->vol->cmap, .al = &wfx_alloc_ops,
			.al_ctx = &sm->w->al, .m = &sm->live, .sparse = true };
		x = (struct refs_wsnap_op){ .c = &sm->c, .s = &sm->s,
					    .read = sm_read, .rctx = sm };
		sm->base_used = sm_used(sm->w);
		/* 32 clusters of data in one row, then a snapshot */
		for (k = 0; k < 32 * 4096; k++)
			buf[k] = (u8)(k * 7 + layout);
		KUNIT_ASSERT_EQ(test, refs_wsnap_write(&x, 0, buf, 32 * 4096),
				0);
		memcpy(sm->cur, buf, 32 * 4096);
		KUNIT_ASSERT_EQ(test, sm->live.n, 1u);
		lower = sm->live.r[0].vlcn;
		sm_snapshot(sm);
		/* a punch inside the lower row (F-WR-128 item 4) */
		KUNIT_ASSERT_EQ(test, refs_wsnap_punch(&x, 8 * 4096, 4 * 4096),
				0);
		memset(sm->cur + 8 * 4096, 0, 4 * 4096);
		KUNIT_ASSERT_EQ(test, sm->live.n, 2u);
		r = &sm->live.r[0];
		KUNIT_EXPECT_EQ(test, r->vcn, 8ULL);
		KUNIT_EXPECT_EQ(test, r->n, 4u);
		KUNIT_EXPECT_EQ(test, r->flags, layout == 2 ? 0x48 : 0x58);
		KUNIT_EXPECT_EQ(test, r->vlcn, layout == 2 ? 8ULL : lower + 8);
		r = &sm->live.r[1];
		KUNIT_EXPECT_EQ(test, r->vcn, 12ULL);
		KUNIT_EXPECT_EQ(test, r->n, 20u);
		KUNIT_EXPECT_EQ(test, r->flags, 0x450);
		KUNIT_EXPECT_EQ(test, r->vlcn, lower + 12);
		KUNIT_EXPECT_EQ(test, refs_wsnap_bytes(&sm->live, 4096), 0ULL);
		/* the punched range again: its tombstone stays, nothing new */
		KUNIT_EXPECT_EQ(test, refs_wsnap_punch(&x, 8 * 4096, 4096), 0);
		KUNIT_EXPECT_EQ(test, sm->live.n, 2u);
		sm_check(sm);
		/*
		 * a truncate into the lower row (F-FEAT-073 S-3): the cluster
		 * holding the new end copied, one tombstone per piece, the
		 * live rows' bounds kept, the live tombstone as it was
		 */
		KUNIT_ASSERT_EQ(test, refs_wsnap_truncate(&x, 5 * 4096 + 100),
				0);
		memset(sm->cur + 5 * 4096 + 100, 0, SM_MAX - 5 * 4096 - 100);
		KUNIT_ASSERT_EQ(test, sm->live.n, 4u);
		KUNIT_EXPECT_EQ(test, sm->live.r[0].vcn, 5ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[0].flags, 0x50);
		r = &sm->live.r[1];
		KUNIT_EXPECT_EQ(test, r->vcn, 6ULL);
		KUNIT_EXPECT_EQ(test, r->n, 2u);
		KUNIT_EXPECT_EQ(test, r->flags, layout == 2 ? 0x48 : 0x58);
		KUNIT_EXPECT_EQ(test, r->vlcn, layout == 2 ? 6ULL : lower + 6);
		KUNIT_EXPECT_EQ(test, sm->live.r[2].vcn, 8ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[2].n, 4u);
		r = &sm->live.r[3];
		KUNIT_EXPECT_EQ(test, r->vcn, 12ULL);
		KUNIT_EXPECT_EQ(test, r->n, 20u);
		KUNIT_EXPECT_EQ(test, r->flags, layout == 2 ? 0x48 : 0x58);
		KUNIT_EXPECT_EQ(test, r->vlcn, layout == 2 ? 12ULL : lower + 12);
		sm_check(sm);
		/* an extend over the tombstone: one 0x40 run (FR-007) */
		sm->c.sparse = false;
		KUNIT_ASSERT_EQ(test, refs_wsnap_extend(&x, 20 * 4096), 0);
		/* the old last cluster copied, the 0x40 run, the rest kept */
		KUNIT_ASSERT_EQ(test, sm->live.n, 3u);
		KUNIT_EXPECT_EQ(test, sm->live.r[0].vcn, 5ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[0].flags, 0x50);
		r = &sm->live.r[1];
		KUNIT_EXPECT_EQ(test, r->flags, 0x40);
		KUNIT_EXPECT_EQ(test, r->vcn, 6ULL);
		KUNIT_EXPECT_EQ(test, r->vcn + r->n, 20ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[2].vcn, 20ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[2].flags,
				layout == 2 ? 0x48 : 0x58);
		sm_check(sm);
		refs_wsnap_free(&sm->s);
		refs_wext_free(&sm->live);
		wfx_free(sm->w);
	}
}

/*
 * Q-117 S-2: an extend over two lower rows and the gap between them gets
 * three 0x40 rows, cut at the lower rows' bounds; S-1 lives in refs_wns.c
 */
static void wsnap_extend_cuts(struct kunit *test)
{
	int layout;

	for (layout = 1; layout <= 2; layout++) {
		struct smodel *sm = kunit_kzalloc(test, sizeof(*sm), GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 16 * 4096, GFP_KERNEL);
		struct refs_wsnap_op x;
		u32 k;

		KUNIT_ASSERT_TRUE(test, sm && buf);
		sm->test = test;
		sm->w = wfx_make(test, layout);
		sm->cur = kunit_kzalloc(test, SM_MAX, GFP_KERNEL);
		sm->cl = kunit_kzalloc(test, 4096, GFP_KERNEL);
		KUNIT_ASSERT_TRUE(test, sm->cur && sm->cl);
		wfx_mem(sm->w);
		wfx_open(sm->w);
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&sm->w->vol->vbr,
							 &sm->g), 0);
		sm->g.layered = 1;
		KUNIT_ASSERT_EQ(test,
				refs_wpolicy_feat_get(sm->w->vol->vbr.minor,
						      &sm->pol), 0);
		refs_wext_init(&sm->live, &sm->g);
		refs_wsnap_init(&sm->s, &sm->live, REFS_WSNAP_NONE, sm->pol);
		KUNIT_ASSERT_EQ(test, refs_wsnap_finish(&sm->s), 0);
		sm->next_elem = 0x1001;
		sm->c = (struct refs_wdata_ctx){
			.dev = sm->w->mem, .v = &sm->w->vol->vbr,
			.cmap = &sm->w->vol->cmap, .al = &wfx_alloc_ops,
			.al_ctx = &sm->w->al, .m = &sm->live, .sparse = true };
		x = (struct refs_wsnap_op){ .c = &sm->c, .s = &sm->s,
					    .read = sm_read, .rctx = sm };
		sm->base_used = sm_used(sm->w);
		/* two lower rows, [0, 16) and [20, 32), a hole between */
		for (k = 0; k < 16 * 4096; k++)
			buf[k] = (u8)(k * 5 + layout);
		KUNIT_ASSERT_EQ(test, refs_wsnap_write(&x, 0, buf, 16 * 4096),
				0);
		memcpy(sm->cur, buf, 16 * 4096);
		KUNIT_ASSERT_EQ(test, refs_wsnap_write(&x, 20 * 4096, buf,
						       12 * 4096), 0);
		memcpy(sm->cur + 20 * 4096, buf, 12 * 4096);
		KUNIT_ASSERT_EQ(test, sm->live.n, 2u);
		sm_snapshot(sm);
		/* cut to two clusters, then grown again without data */
		KUNIT_ASSERT_EQ(test, refs_wsnap_truncate(&x, 2 * 4096), 0);
		memset(sm->cur + 2 * 4096, 0, SM_MAX - 2 * 4096);
		sm_check(sm);
		sm->c.sparse = false;
		KUNIT_ASSERT_EQ(test, refs_wsnap_extend(&x, 32 * 4096), 0);
		KUNIT_ASSERT_EQ(test, sm->live.n, 3u);
		KUNIT_EXPECT_EQ(test, sm->live.r[0].vcn, 2ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[1].vcn, 16ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[2].vcn, 20ULL);
		KUNIT_EXPECT_EQ(test, sm->live.r[2].vcn + sm->live.r[2].n,
				32ULL);
		for (k = 0; k < 3; k++)
			KUNIT_EXPECT_EQ(test, sm->live.r[k].flags, 0x40);
		sm_check(sm);
		refs_wsnap_free(&sm->s);
		refs_wext_free(&sm->live);
		wfx_free(sm->w);
	}
}

/* ---- F-FEAT-073 (spec 052 S-3, S-4, S-5, S-8) ------------------------ */

/* A model on a builder volume of @layout (1: 3.7, 2: 3.14) */
static struct smodel *sm_new(struct kunit *test, int layout, bool sparse)
{
	struct smodel *sm = kunit_kzalloc(test, sizeof(*sm), GFP_KERNEL);

	KUNIT_ASSERT_TRUE(test, sm);
	sm->test = test;
	sm->w = wfx_make(test, layout);
	sm->cur = kunit_kzalloc(test, SM_MAX, GFP_KERNEL);
	sm->cl = kunit_kzalloc(test, 4096, GFP_KERNEL);
	KUNIT_ASSERT_TRUE(test, sm->cur && sm->cl);
	wfx_mem(sm->w);
	wfx_open(sm->w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&sm->w->vol->vbr, &sm->g), 0);
	sm->g.layered = 1;
	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(sm->w->vol->vbr.minor,
						    &sm->pol), 0);
	refs_wext_init(&sm->live, &sm->g);
	refs_wsnap_init(&sm->s, &sm->live, REFS_WSNAP_NONE, sm->pol);
	KUNIT_ASSERT_EQ(test, refs_wsnap_finish(&sm->s), 0);
	sm->next_elem = 0x1001;
	sm->c = (struct refs_wdata_ctx){
		.dev = sm->w->mem, .v = &sm->w->vol->vbr,
		.cmap = &sm->w->vol->cmap, .al = &wfx_alloc_ops,
		.al_ctx = &sm->w->al, .m = &sm->live, .sparse = sparse };
	sm->base_used = sm_used(sm->w);
	return sm;
}

static void sm_done(struct smodel *sm)
{
	refs_wsnap_free(&sm->s);
	refs_wext_free(&sm->live);
	wfx_free(sm->w);
}

static struct refs_wsnap_op sm_op(struct smodel *sm)
{
	return (struct refs_wsnap_op){ .c = &sm->c, .s = &sm->s,
				       .read = sm_read, .rctx = sm };
}

/* Write @n clusters at cluster @vcn as a row of their own */
static void sm_put(struct smodel *sm, u64 vcn, u32 n, u8 seed)
{
	struct refs_wsnap_op x = sm_op(sm);
	u8 *b = kunit_kzalloc(sm->test, (size_t)n * 4096, GFP_KERNEL);
	u32 k;

	KUNIT_ASSERT_TRUE(sm->test, b);
	for (k = 0; k < n * 4096; k++)
		b[k] = (u8)(k * 13 + seed);
	x.cut = true;
	KUNIT_ASSERT_EQ(sm->test, refs_wsnap_write(&x, vcn * 4096, b, n * 4096),
			0);
	memcpy(sm->cur + vcn * 4096, b, (size_t)n * 4096);
}

/* The live row that starts at @vcn */
static const struct refs_wext *sm_row(struct smodel *sm, u64 vcn)
{
	u32 i;

	for (i = 0; i < sm->live.n; i++)
		if (sm->live.r[i].vcn == vcn)
			return &sm->live.r[i];
	/* no live row starts there */
	KUNIT_ASSERT_TRUE(sm->test, false);
	return &sm->live.r[0];
}

/*
 * S-3 (t-multi, t-own): eleven lower rows of 4 clusters, an own row over
 * one of them and an own append; a cut to 25 clusters gives one
 * tombstone per piece (the rest of row 6, rows 7 to 10, the own row with
 * its bounds, the append with its bounds); 3.14 0x48 with the start VCN,
 * 3.7 0x58 with the lower or the freed own address; the own clusters are
 * freed (sm_check(): the taken clusters equal the union). Then a cut
 * inside a cluster copies that cluster (64 KiB form).
 */
static void wsnap_s3_trunc(struct kunit *test)
{
	int layout;

	for (layout = 1; layout <= 2; layout++) {
		struct smodel *sm = sm_new(test, layout, false);
		struct refs_wsnap_op x = sm_op(sm);
		const struct refs_wext *r;
		u64 low[11], own, app;
		u32 k, used;
		bool v314 = layout == 2;

		for (k = 0; k < 11; k++) {
			sm_put(sm, 4 * k, 4, k);
			low[k] = sm_row(sm, 4 * k)->vlcn;
		}
		sm->c.size = 44 * 4096;
		sm_snapshot(sm);
		sm_put(sm, 32, 4, 50);
		own = sm_row(sm, 32)->vlcn;
		sm_put(sm, 44, 2, 51);
		app = sm_row(sm, 44)->vlcn;
		sm->c.size = 46 * 4096;
		sm_check(sm);
		used = sm_used(sm->w);
		KUNIT_ASSERT_EQ(test, refs_wsnap_truncate(&x, 25 * 4096), 0);
		memset(sm->cur + 25 * 4096, 0, SM_MAX - 25 * 4096);
		KUNIT_EXPECT_EQ(test, used - sm_used(sm->w), 6u);
		KUNIT_ASSERT_EQ(test, sm->live.n, 6u);
		r = sm_row(sm, 25);
		KUNIT_EXPECT_EQ(test, r->n, 3u);
		KUNIT_EXPECT_EQ(test, r->flags, v314 ? 0x48 : 0x58);
		KUNIT_EXPECT_EQ(test, r->vlcn, v314 ? 25ULL : low[6] + 1);
		for (k = 7; k < 11; k++) {
			r = sm_row(sm, 4 * k);
			KUNIT_EXPECT_EQ(test, r->n, 4u);
			KUNIT_EXPECT_EQ(test, r->vlcn,
					v314 ? 4ULL * k : k == 8 ? own : low[k]);
		}
		r = sm_row(sm, 44);
		KUNIT_EXPECT_EQ(test, r->n, 2u);
		KUNIT_EXPECT_EQ(test, r->flags, v314 ? 0x48 : 0x58);
		KUNIT_EXPECT_EQ(test, r->vlcn, v314 ? 44ULL : app);
		sm_check(sm);
		/* a cut inside a cluster a lower row decides: a new 0x50 */
		KUNIT_ASSERT_EQ(test, refs_wsnap_truncate(&x, 20 * 4096 + 100),
				0);
		memset(sm->cur + 20 * 4096 + 100, 0, SM_MAX - 20 * 4096 - 100);
		r = sm_row(sm, 20);
		KUNIT_EXPECT_EQ(test, r->flags, 0x50);
		KUNIT_EXPECT_EQ(test, r->n, 1u);
		KUNIT_EXPECT_NE(test, r->vlcn, low[5]);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 21)->n, 3u);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 24)->n, 1u);
		sm_check(sm);
		/* a cut where only a live tombstone lies writes nothing */
		k = sm->live.n;
		sm->c.size = 46 * 4096;
		KUNIT_ASSERT_EQ(test, refs_wsnap_truncate(&x, 45 * 4096), 0);
		KUNIT_EXPECT_EQ(test, sm->live.n, k);
		sm_done(sm);
	}
}

/*
 * S-4 (p-own-sparse, p-own-plain): lower rows [8, 12), [12, 16), [16, 20),
 * an own row over [12, 16); zeroing clusters 10 to 17. Sparse: tombstones
 * [10, 12), [12, 16) (own clusters freed), [16, 18), the weak copy
 * [18, 20) of the last lower row, nothing before. Not sparse: the own row
 * kept in place as 0x40, 0x40 rows of new clusters over the lower data
 * (not Windows' aliasing rows: root 6 would count them), the same weak
 * copy. Then a range inside one cluster: that cluster copied.
 */
static void wsnap_s4_zero(struct kunit *test)
{
	int run;

	for (run = 0; run < 4; run++) {
		int layout = 1 + run % 2;
		bool sparse = run < 2, v314 = layout == 2;
		struct smodel *sm = sm_new(test, layout, sparse);
		struct refs_wsnap_op x = sm_op(sm);
		const struct refs_wext *r;
		u64 low[5], own;
		u32 k, used;

		for (k = 0; k < 5; k++) {
			sm_put(sm, 4 * k, 4, k + 9);
			low[k] = sm_row(sm, 4 * k)->vlcn;
		}
		sm->c.size = 20 * 4096;
		sm_snapshot(sm);
		sm_put(sm, 12, 4, 60);
		own = sm_row(sm, 12)->vlcn;
		used = sm_used(sm->w);
		KUNIT_ASSERT_EQ(test, refs_wsnap_punch(&x, 10 * 4096, 8 * 4096),
				0);
		memset(sm->cur + 10 * 4096, 0, 8 * 4096);
		KUNIT_ASSERT_EQ(test, sm->live.n, 4u);
		if (sparse)
			KUNIT_EXPECT_EQ(test, used - sm_used(sm->w), 4u);
		else
			KUNIT_EXPECT_EQ(test, sm_used(sm->w) - used, 4u);
		r = sm_row(sm, 10);
		KUNIT_EXPECT_EQ(test, r->n, 2u);
		if (sparse) {
			KUNIT_EXPECT_EQ(test, r->flags, v314 ? 0x48 : 0x58);
			KUNIT_EXPECT_EQ(test, r->vlcn, v314 ? 10ULL : low[2] + 2);
		} else {
			KUNIT_EXPECT_EQ(test, r->flags, 0x40);
			KUNIT_EXPECT_NE(test, r->vlcn, low[2] + 2);
		}
		r = sm_row(sm, 12);
		KUNIT_EXPECT_EQ(test, r->n, 4u);
		KUNIT_EXPECT_EQ(test, r->flags, !sparse ? 0x40 :
				v314 ? 0x48 : 0x58);
		KUNIT_EXPECT_EQ(test, r->vlcn, sparse && v314 ? 12ULL : own);
		r = sm_row(sm, 16);
		KUNIT_EXPECT_EQ(test, r->n, 2u);
		if (sparse)
			KUNIT_EXPECT_EQ(test, r->vlcn, v314 ? 16ULL : low[4]);
		else
			KUNIT_EXPECT_NE(test, r->vlcn, low[4]);
		r = sm_row(sm, 18);
		KUNIT_EXPECT_EQ(test, r->n, 2u);
		KUNIT_EXPECT_EQ(test, r->flags, 0x450);
		KUNIT_EXPECT_EQ(test, r->vlcn, low[4] + 2);
		sm_check(sm);
		/* inside one cluster a lower row decides: a new 0x50 */
		KUNIT_ASSERT_EQ(test, refs_wsnap_punch(&x, 5 * 4096 + 100, 300),
				0);
		memset(sm->cur + 5 * 4096 + 100, 0, 300);
		r = sm_row(sm, 5);
		KUNIT_EXPECT_EQ(test, r->flags, 0x50);
		KUNIT_EXPECT_EQ(test, r->n, 1u);
		sm_check(sm);
		/* past the last cluster: refused */
		KUNIT_EXPECT_EQ(test, refs_wsnap_punch(&x, 19 * 4096, 2 * 4096),
				-EOPNOTSUPP);
		sm_done(sm);
	}
}

/*
 * S-5 (w2-plain, w2-zero): a second write to the live element's own 0x50
 * row goes in place, the same clusters, nothing taken; a write over a
 * 0x40 row that aliases lower clusters (as Windows' zeroing leaves it)
 * gets new clusters, the rest of that row stays 0x40, the lower clusters
 * stay
 */
static void wsnap_s5_inplace(struct kunit *test)
{
	int layout;

	for (layout = 1; layout <= 2; layout++) {
		struct smodel *sm = sm_new(test, layout, false);
		struct refs_wsnap_op x = sm_op(sm);
		u8 *b = kunit_kzalloc(test, 4 * 4096, GFP_KERNEL);
		struct refs_wext e;
		u64 own, low;
		u32 used;

		KUNIT_ASSERT_TRUE(test, b);
		sm_put(sm, 0, 16, 3);
		low = sm_row(sm, 0)->vlcn;
		sm->c.size = 16 * 4096;
		sm_snapshot(sm);
		sm_put(sm, 0, 4, 70);
		own = sm_row(sm, 0)->vlcn;
		KUNIT_EXPECT_NE(test, own, low);
		used = sm_used(sm->w);
		memset(b, 0x3C, 4 * 4096);
		KUNIT_ASSERT_EQ(test, refs_wsnap_write(&x, 2 * 4096 + 7, b, 4096),
				0);
		memcpy(sm->cur + 2 * 4096 + 7, b, 4096);
		KUNIT_EXPECT_EQ(test, sm_used(sm->w), used);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 0)->vlcn, own);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 0)->n, 4u);
		sm_check(sm);
		/* Windows' zeroing: 0x40 aliasing; a write there copies */
		e = (struct refs_wext){ .vcn = 8, .vlcn = low + 8, .n = 4,
					.flags = REFS_WEXT_UNWRITTEN };
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&sm->live, 8, 4, &e, 1,
							NULL, NULL), 0);
		memset(sm->cur + 8 * 4096, 0, 4 * 4096);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 8)->flags, 0x40);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 8)->vlcn, low + 8);
		KUNIT_ASSERT_EQ(test, refs_wsnap_write(&x, 9 * 4096, b, 4096), 0);
		memcpy(sm->cur + 9 * 4096, b, 4096);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 8)->n, 1u);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 9)->flags, 0x50);
		KUNIT_EXPECT_NE(test, sm_row(sm, 9)->vlcn, low + 9);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 10)->flags, 0x40);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 10)->vlcn, low + 10);
		sm_check(sm);
		sm_done(sm);
	}
}

/*
 * S-8 (x-far): a live 0x60 row over [16, 48) (an extension after the
 * snapshot, LCN field = start VCN). A write of clusters 30 and 31: 3.14
 * cuts the 0x60 row around them, each part with its own start VCN; 3.7
 * turns the rest of the row into 0x40 rows of new clusters. A truncate
 * to 40 clusters: what lies before stays, the rest becomes tombstones.
 */
static void wsnap_s8_nodata(struct kunit *test)
{
	int layout;

	for (layout = 1; layout <= 2; layout++) {
		struct smodel *sm = sm_new(test, layout, false);
		struct refs_wsnap_op x = sm_op(sm);
		struct refs_wext e = { .vcn = 16, .vlcn = 16, .n = 32,
				       .flags = REFS_WEXT_NODATA };
		bool v314 = layout == 2;
		const struct refs_wext *r;

		sm_put(sm, 0, 16, 5);
		sm->c.size = 16 * 4096;
		sm_snapshot(sm);
		KUNIT_ASSERT_EQ(test, refs_wext_add(&sm->live, &e), 0);
		sm->c.size = 48 * 4096;
		sm_check(sm);
		sm_put(sm, 30, 2, 80);
		KUNIT_ASSERT_EQ(test, sm->live.n, 3u);
		r = sm_row(sm, 16);
		KUNIT_EXPECT_EQ(test, r->n, 14u);
		KUNIT_EXPECT_EQ(test, r->flags, v314 ? 0x60 : 0x40);
		if (v314)
			KUNIT_EXPECT_EQ(test, r->vlcn, 16ULL);
		KUNIT_EXPECT_EQ(test, sm_row(sm, 30)->flags, 0x50);
		r = sm_row(sm, 32);
		KUNIT_EXPECT_EQ(test, r->n, 16u);
		KUNIT_EXPECT_EQ(test, r->flags, v314 ? 0x60 : 0x40);
		if (v314)
			KUNIT_EXPECT_EQ(test, r->vlcn, 32ULL);
		sm_check(sm);
		KUNIT_ASSERT_EQ(test, refs_wsnap_truncate(&x, 40 * 4096), 0);
		memset(sm->cur + 40 * 4096, 0, SM_MAX - 40 * 4096);
		r = sm_row(sm, 32);
		KUNIT_EXPECT_EQ(test, r->n, 8u);
		KUNIT_EXPECT_EQ(test, r->flags, v314 ? 0x60 : 0x40);
		r = sm_row(sm, 40);
		KUNIT_EXPECT_EQ(test, r->n, 8u);
		KUNIT_EXPECT_EQ(test, r->flags, 0x48);
		KUNIT_EXPECT_EQ(test, r->vlcn, 40ULL);
		sm_check(sm);
		sm_done(sm);
	}
}

/* spec 053 T005: runs in compressed or compacted containers (F-FEAT-027) */
static void wcz_runs(struct kunit *test)
{
	struct refs_cont e[3] = {
		{ .id = 2, .start = 0, .len = 64, .flags = 0 },
		{ .id = 3, .start = 64, .len = 40, .flags = 0xA, .cz = 0 },
		{ .id = 4, .start = 128, .len = 64, .flags = 0x440 },
	};
	struct refs_cmap cm = { .n = 64, .count = 3, .e = e };
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_wext r = { .vcn = 0, .vlcn = 2 * 128, .n = 8,
			       .flags = 0x50 };

	geom(&g, false);
	refs_wext_init(&m, &g);
	KUNIT_EXPECT_FALSE(test, refs_wcz_run(&cm, &r));	/* container 2 */
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &r), 0);
	r = (struct refs_wext){ .vcn = 8, .vlcn = 3 * 128 + 5, .n = 4,
				.flags = 0x50 };
	KUNIT_EXPECT_TRUE(test, refs_wcz_run(&cm, &r));	/* container 3 */
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &r), 0);
	r = (struct refs_wext){ .vcn = 12, .vlcn = 4 * 128, .n = 4,
				.flags = 0x50 };
	KUNIT_EXPECT_FALSE(test, refs_wcz_run(&cm, &r));	/* a reserve */
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &r), 0);
	/* a 0x60 row names no clusters (F-REC-070) */
	r = (struct refs_wext){ .vcn = 20, .vlcn = 3 * 128, .n = 4,
				.flags = 0x60 };
	KUNIT_EXPECT_FALSE(test, refs_wcz_run(&cm, &r));
	/* FR-005: only changes that touch clusters 8 to 11 are refused */
	KUNIT_EXPECT_EQ(test, refs_wcz_range(&cm, &m, 0, 8), 0);
	KUNIT_EXPECT_EQ(test, refs_wcz_range(&cm, &m, 12, 100), 0);
	KUNIT_EXPECT_EQ(test, refs_wcz_range(&cm, &m, 11, 1), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wcz_range(&cm, &m, 0, U64_MAX), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wcz_map(&cm, &m), -EOPNOTSUPP);
	refs_wext_free(&m);

	/* Story 2 (F-WR-083 (1)): a released cluster clears its bit once */
	{
		u8 *val = kunit_kzalloc(test, 0x30 + 8, GFP_KERNEL);
		struct refs_wcz_cont zc = { .id = 3, .val = val,
					    .len = 0x30 + 8,
					    .first = 3 * 128, .bits = 64 };
		struct refs_wcz z = { .c = &zc, .n = 1, .cap = 1 };

		KUNIT_ASSERT_TRUE(test, val);
		val[0x30] = 0xE0;	/* bits 5, 6, 7 */
		val[0x31] = 0x01;	/* bit 8 */
		KUNIT_EXPECT_TRUE(test, refs_wcz_owns(&cm, 3 * 128 + 5));
		KUNIT_EXPECT_FALSE(test, refs_wcz_owns(&cm, 2 * 128 + 5));
		KUNIT_EXPECT_EQ(test, refs_wcz_release(&z, &cm, 3 * 128 + 5),
				0);
		KUNIT_EXPECT_EQ(test, refs_wcz_release(&z, &cm, 3 * 128 + 8),
				0);
		KUNIT_EXPECT_EQ(test, zc.freed, 2u);
		KUNIT_EXPECT_EQ(test, val[0x30], 0xC0);
		KUNIT_EXPECT_EQ(test, val[0x31], 0);
		/* twice, a clear bit, outside the bitmap, not prepared */
		KUNIT_EXPECT_EQ(test, refs_wcz_release(&z, &cm, 3 * 128 + 5),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, refs_wcz_release(&z, &cm, 3 * 128 + 60),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, refs_wcz_release(&z, &cm, 3 * 128 + 70),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, refs_wcz_release(&z, &cm, 2 * 128 + 5),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, refs_wcz_release(NULL, &cm, 3 * 128 + 6),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, zc.freed, 2u);
	}
}

static void wcz_key_put(u8 *k, u64 id, u32 index, u32 type)
{
	refs_put_le64(k, id);
	refs_put_le32(k + REFS_CZ_KEY_INDEX_OFF, index);
	refs_put_le32(k + REFS_CZ_KEY_TYPE_OFF, type);
}

/*
 * Root 10 key order (F-FEAT-035): row type, then container ID, then
 * index, all unsigned; the table holds the order of EXP-883 s2's shape
 * (several containers, types 3, 5 and 7, more than one type 7 index).
 */
static void wcz_key_order(struct kunit *test)
{
	static const struct { u64 id; u32 index, type; } rows[] = {
		{ 23, 0, 3 }, { 24, 0, 3 }, { 39, 0, 3 }, { 0x100000000ULL, 0, 3 },
		{ 23, 0, 5 }, { 24, 0, 5 }, { 39, 0, 5 },
		{ 23, 0, 7 }, { 23, 1, 7 }, { 23, 0x80000000U, 7 },
		{ 24, 0, 7 }, { 39, 2, 7 }, { 0, 0, 0x80000000U },
	};
	u8 a[REFS_CZ_KEY_LEN], b[REFS_CZ_KEY_LEN];
	u32 i, j;
	int res, ret;

	for (i = 0; i < ARRAY_SIZE(rows); i++) {
		for (j = 0; j < ARRAY_SIZE(rows); j++) {
			wcz_key_put(a, rows[i].id, rows[i].index, rows[i].type);
			wcz_key_put(b, rows[j].id, rows[j].index, rows[j].type);
			res = 2;
			ret = refs_wcz_key_cmp(NULL, a, REFS_CZ_KEY_LEN, b,
					       REFS_CZ_KEY_LEN, &res);
			KUNIT_ASSERT_EQ(test, ret, 0);
			KUNIT_EXPECT_EQ(test, res, i < j ? -1 : i > j);
		}
	}
	KUNIT_EXPECT_EQ(test, refs_wcz_key_cmp(NULL, a, REFS_CZ_KEY_LEN - 1,
					       b, REFS_CZ_KEY_LEN, &res),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_wcz_key_cmp(NULL, a, REFS_CZ_KEY_LEN,
					       b, REFS_CZ_KEY_LEN + 1, &res),
			-REFS_EFSCORRUPTED);
}

/*
 * F-FEAT-074 C-6 (f): which zeroings of compressed clusters are refused
 * (refs_wdata_punch_cz()): a cluster covered in part without integrity
 * streams and any compressed cluster of a sparse file; whole clusters,
 * the end of the file and plain clusters are not
 */
static void wcz_punch(struct kunit *test)
{
	struct refs_cont e[2] = {
		{ .id = 2, .start = 0, .len = 64, .flags = 0 },
		{ .id = 3, .start = 64, .len = 40, .flags = 0xA, .cz = 0 },
	};
	struct refs_cmap cm = { .n = 64, .count = 2, .e = e };
	const u32 cs = 4096;
	const u64 size = 11 * 4096 + 100;
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_wext r = { .vcn = 0, .vlcn = 2 * 128, .n = 8,
			       .flags = 0x50 };

	geom(&g, false);
	refs_wext_init(&m, &g);
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &r), 0);
	r = (struct refs_wext){ .vcn = 8, .vlcn = 3 * 128 + 5, .n = 4,
				.flags = 0x50 };
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &r), 0);
	/* whole compressed clusters 8 to 10 */
	KUNIT_EXPECT_FALSE(test, refs_wdata_punch_cz(&cm, &m, cs, size, false,
						     false, 8 * cs, 3 * cs));
	/* inside cluster 9: refused without integrity streams only */
	KUNIT_EXPECT_TRUE(test, refs_wdata_punch_cz(&cm, &m, cs, size, false,
						    false, 9 * cs + 100, 200));
	KUNIT_EXPECT_FALSE(test, refs_wdata_punch_cz(&cm, &m, cs, size, false,
						     true, 9 * cs + 100, 200));
	/* the end in compressed cluster 9 */
	KUNIT_EXPECT_TRUE(test, refs_wdata_punch_cz(&cm, &m, cs, size, false,
						    false, 8 * cs, cs + 1));
	/* a plain edge (cluster 7), whole compressed clusters after it */
	KUNIT_EXPECT_FALSE(test, refs_wdata_punch_cz(&cm, &m, cs, size, false,
						     false, 7 * cs + 100,
						     3 * cs - 100));
	/* up to and past the size: the last cluster counts as whole */
	KUNIT_EXPECT_FALSE(test, refs_wdata_punch_cz(&cm, &m, cs, size, false,
						     false, 10 * cs, 8 * cs));
	/* a sparse file: compressed clusters refused, plain ones not */
	KUNIT_EXPECT_TRUE(test, refs_wdata_punch_cz(&cm, &m, cs, size, true,
						    true, 8 * cs, cs));
	KUNIT_EXPECT_FALSE(test, refs_wdata_punch_cz(&cm, &m, cs, size, true,
						     false, 0, 8 * cs));
	/* nothing below the size */
	KUNIT_EXPECT_FALSE(test, refs_wdata_punch_cz(&cm, &m, cs, size, true,
						     false, size, cs));
	refs_wext_free(&m);
}

static struct kunit_case refs_wsnap_test_cases[] = {
	KUNIT_CASE(wcz_runs),
	KUNIT_CASE(wcz_punch),
	KUNIT_CASE(wcz_key_order),
	KUNIT_CASE(wsnap_policy),
	KUNIT_CASE(wsnap_rows),
	KUNIT_CASE(wsnap_chain),
	KUNIT_CASE(wsnap_rows_per_version),
	KUNIT_CASE(wsnap_extend_cuts),
	KUNIT_CASE(wsnap_model),
	KUNIT_CASE(wsnap_release_rc),
	KUNIT_CASE(wsnap_s3_trunc),
	KUNIT_CASE(wsnap_s4_zero),
	KUNIT_CASE(wsnap_s5_inplace),
	KUNIT_CASE(wsnap_s8_nodata),
	{}
};

static struct kunit_suite refs_wsnap_test_suite = {
	.name = "refs_wsnap",
	.test_cases = refs_wsnap_test_cases,
};

kunit_test_suite(refs_wsnap_test_suite);
