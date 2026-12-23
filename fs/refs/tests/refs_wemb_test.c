// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wemb_test.c - KUnit tests for trees whose root is embedded in a row
 * value (spec 032 T035, 2.1): stream tables and records edited through the
 * tree writer, growing from a single embedded root into pages below it and
 * on to several levels (F-WR-054, F-WR-095, F-WR-114 part 2), shrinking
 * again, and the 3.14 refusal past the room of the value. The pages below
 * live in a page store in memory (as refs_wedit_test.c); after every
 * operation the embedded value and its pages are read back by the reader
 * and compared with a model, recounted and checked for leaked pages. Keys
 * and values are invented.
 */
#include <kunit/test.h>

#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wbulk.h"
#include "../refs_wext.h"
#include "../refs_vbr.h"
#include "../refs_wpolicy.h"
#include "../refs_wrec.h"
#include "../refs_wres.h"
#include "../refs_wsplit.h"
#include "../refs_wver.h"
#include "../refs_wtree.h"
#include "../refs_wtx.h"
#include "refs_build.h"
#include "refs_wchk.h"

#define TID		0x701	/* the holding directory (F-REC-008) */
#define ST_FIRST	8
#define VLEN		24
#define MAXM		4096

static const struct refs_bparams embp[4] = {
	{ 4, 4096, 8192 }, { 7, 4096, 8192 }, { 14, 4096, 8192 },
	{ 1, 4096, 8192 },
};

struct eh {
	struct refs_vbr v;
	struct refs_dev *dev;
	struct refs_pctx pc;
	/* the page store */
	u8 *used;
	u32 nslots, next, cpp, inuse;
	u32 *freel, nfree, *pend, npend;
	u64 clock;
	/* the tree */
	u32 schema;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wpolicy pol;
	u8 *emb0;
	u32 emb0_len;
	/* the model: VCNs in order */
	u64 *m;
	u32 nm;
	u8 maxlevel;
	/* the value size of the rows (0: VLEN) */
	u32 vlen;
};

static u32 st_slot(const struct eh *h, const struct refs_pageref *r)
{
	return (r->lcn[0] - ST_FIRST) / h->cpp;
}

static int st_put(void *ctx, const struct refs_wnode *n,
		  const struct refs_pageref *old, struct refs_pageref *out)
{
	struct eh *h = ctx;
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 slot, j;
	int ret;

	if (h->nfree)
		slot = h->freel[--h->nfree];
	else if (h->next < h->nslots)
		slot = h->next++;
	else
		return -ENOSPC;
	h->used[slot] = 1;
	h->inuse++;
	for (j = 0; j < h->cpp; j++)
		lcns[j] = ST_FIRST + (u64)slot * h->cpp + j;
	refs_wnode_args(n, &a);
	a.volsig = RB_VOLSIG;
	a.clock = ++h->clock;
	a.lcns = lcns;
	ret = refs_wpage_init(&pg, &a);
	if (!ret)
		ret = refs_wnode_emit(n, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret)
		ret = refs_dev_write(h->dev, lcns[0] * h->v.cluster_size,
				     pg.data, pg.size);
	if (!ret)
		*out = pg.ref;
	refs_wpage_free(&pg);
	if (!ret && old) {
		slot = st_slot(h, old);
		if (slot >= h->nslots || !h->used[slot])
			return -EINVAL;
		h->used[slot] = 0;
		h->inuse--;
		h->pend[h->npend++] = slot;
	}
	return ret;
}

static int st_free(void *ctx, const struct refs_pageref *old)
{
	struct eh *h = ctx;
	u32 slot = st_slot(h, old);

	if (slot >= h->nslots || !h->used[slot])
		return -EINVAL;
	h->used[slot] = 0;
	h->inuse--;
	h->pend[h->npend++] = slot;
	return 0;
}

static const struct refs_wtree_ops st_ops = {
	.put = st_put,
	.free = st_free,
};

static void st_commit(struct eh *h)
{
	while (h->npend)
		h->freel[h->nfree++] = h->pend[--h->npend];
}

static void mkkey(u64 vcn, u8 *k)
{
	refs_put_le64(k, vcn);
	refs_put_le64(k + 8, 0);
}

static void mkval(u64 vcn, u8 gen, u8 *v)
{
	u32 j;

	for (j = 0; j < VLEN; j++)
		v[j] = (u8)(vcn * 5 + gen * 11 + j);
}

/*
 * A tree of @schema on layout @lay whose root is an embedded value with no
 * rows, as a new record or stream table has it (refs_wbulk_embedded())
 */
static void eh_open(struct kunit *test, struct eh *h, unsigned int lay,
		    u32 schema)
{
	const struct refs_bparams *bp = &embp[lay];
	u8 sec[REFS_VBR_SECTOR_SIZE];
	u8 *zero = refs_zalloc(rb_bytes(bp));
	const struct refs_wpolicy *pol;
	struct refs_wbulk a = {};

	KUNIT_ASSERT_NOT_NULL(test, zero);
	memset(h, 0, sizeof(*h));
	rb_vbr(sec, bp);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp),
					     false, &h->v), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(zero, rb_bytes(bp),
						    &h->dev), 0);
	refs_free(zero);
	h->pc.dev = h->dev;
	h->pc.v = &h->v;
	h->pc.volsig = RB_VOLSIG;
	h->cpp = h->v.clusters_per_page;
	h->nslots = (bp->clusters - ST_FIRST) / h->cpp;
	h->used = refs_zalloc(h->nslots);
	h->freel = refs_zalloc(h->nslots * sizeof(u32));
	h->pend = refs_zalloc(h->nslots * sizeof(u32));
	h->m = refs_zalloc(MAXM * sizeof(u64));
	h->emb0 = refs_zalloc(REFS_WBULK_EMB_MAX);
	KUNIT_ASSERT_TRUE(test, h->used && h->freel && h->pend && h->m &&
			  h->emb0);
	h->schema = schema;
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(bp->minor, &pol), 0);
	h->pol = *pol;
	a.v = &h->v;
	a.table_id = TID;
	a.schema = schema;
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, NULL, 0, h->emb0,
						  REFS_WBULK_EMB_MAX,
						  &h->emb0_len), 0);
	h->t.pc = &h->pc;
	h->t.table_id = TID;
	h->t.cmp = refs_cmp_u64_pair;
	h->t.emb = h->emb0;
	h->t.emb_len = h->emb0_len;
	h->t.compact = schema == 0x1A0 || schema == 0x200;
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
	h->wt.ops = &st_ops;
	h->wt.ops_ctx = h;
}

static void eh_close(struct eh *h)
{
	refs_wtree_close(&h->wt);
	refs_dev_put(h->dev);
	refs_free(h->used);
	refs_free(h->freel);
	refs_free(h->pend);
	refs_free(h->m);
	refs_free(h->emb0);
}

/* The reader's view of the tree as the last edit left it */
static void eh_view(struct eh *h, struct refs_tree *t)
{
	*t = h->t;
	if (h->wt.emb) {
		t->emb = h->wt.emb;
		t->emb_len = h->wt.emb_len;
	}
}

struct eit {
	const struct eh *h;
	u32 i;
	u32 bad;
};

static int eit_row(void *ctx, const struct refs_row *row)
{
	struct eit *c = ctx;
	u8 k[16], v[VLEN];
	u32 j;

	if (c->i >= c->h->nm) {
		c->bad++;
		return 0;
	}
	mkkey(c->h->m[c->i], k);
	if (row->key_len != 16 || memcmp(row->key, k, 16)) {
		c->bad++;
	} else if (c->h->vlen) {
		/* long values: the bytes of mkval() past VLEN as well */
		if (row->val_len != c->h->vlen)
			c->bad++;
		for (j = 0; row->val_len == c->h->vlen && j < c->h->vlen; j++)
			if (row->val[j] != (u8)(c->h->m[c->i] * 5 + j)) {
				c->bad++;
				break;
			}
	} else {
		mkval(c->h->m[c->i], 0, v);
		if (row->val_len != VLEN || memcmp(row->val, v, VLEN))
			c->bad++;
	}
	c->i++;
	return 0;
}

/*
 * After every operation: the reader's rows equal the model, the counters
 * equal a recount, no page leaked, the value has the version's size
 * (fixed on 3.4 and 3.7, fit to size on 3.14, F-WR-095)
 */
static void eh_check(struct kunit *test, struct eh *h)
{
	struct refs_tree t;
	struct refs_tree_info info;
	struct eit c = { h, 0, 0 };
	struct refs_page *root = NULL;
	u64 pb = 0, rows = 0;
	u32 fixed;

	st_commit(h);
	eh_view(h, &t);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, eit_row, &c, &info), 0);
	KUNIT_EXPECT_EQ(test, c.i, h->nm);
	KUNIT_EXPECT_EQ(test, c.bad, 0);
	KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pb, &rows), 0);
	KUNIT_EXPECT_EQ(test, refs_wtree_check(&h->wt), 0);
	{
		const char *why = NULL;
		u32 pages = 0;

		KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&t, WCHK_WRITER, &pages,
							 &why), 0, "checker: %s",
				    why ? why : "?");
		KUNIT_EXPECT_EQ(test, (u64)pages, h->wt.pages_below + 1);
	}
	KUNIT_EXPECT_EQ(test, pb, h->wt.pages_below);
	KUNIT_EXPECT_EQ(test, rows, h->wt.tree_rows);
	KUNIT_EXPECT_EQ(test, rows, h->nm);
	/* every page in the store is below the root: none leaked */
	KUNIT_EXPECT_EQ(test, (u64)h->inuse, h->wt.pages_below);
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &root), 0);
	KUNIT_EXPECT_EQ(test, root->pages_below, h->wt.pages_below);
	KUNIT_EXPECT_EQ(test, root->tree_rows, h->wt.tree_rows);
	if (root->level > h->maxlevel)
		h->maxlevel = root->level;
	/* node flags: root, inner when above leaves, 0x4 for these schemas */
	KUNIT_EXPECT_EQ(test, root->node_flags & 0x3,
			root->level ? 0x3 : 0x2);
	refs_page_put(root);
	if (h->v.minor != 14) {
		KUNIT_ASSERT_EQ(test, refs_wbulk_emb_size(h->v.minor, h->schema,
							  0, &fixed), 0);
		KUNIT_EXPECT_EQ(test, t.emb_len, fixed);
	} else {
		KUNIT_EXPECT_EQ(test, t.emb_len % 8, 0);
		KUNIT_EXPECT_LE(test, t.emb_len, h->wt.emb_cap);
		if (h->schema == 0x200)
			KUNIT_EXPECT_GE(test, t.emb_len, 248);
	}
}

static u32 m_pos(const struct eh *h, u64 vcn)
{
	u32 lo = 0, hi = h->nm;

	while (lo < hi) {
		u32 mid = (lo + hi) / 2;

		if (h->m[mid] < vcn)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

static int eh_insert(struct eh *h, u64 vcn)
{
	u8 k[16], v[VLEN];
	u32 pos, j;
	int ret;

	mkkey(vcn, k);
	if (h->vlen) {
		u8 *lv = refs_alloc(h->vlen);

		if (!lv)
			return -ENOMEM;
		for (j = 0; j < h->vlen; j++)
			lv[j] = (u8)(vcn * 5 + j);
		ret = refs_wtree_insert(&h->wt, k, 16, lv, h->vlen, 0);
		refs_free(lv);
	} else {
		mkval(vcn, 0, v);
		ret = refs_wtree_insert(&h->wt, k, 16, v, VLEN, 0);
	}
	if (ret)
		return ret;
	pos = m_pos(h, vcn);
	memmove(h->m + pos + 1, h->m + pos, (h->nm - pos) * sizeof(u64));
	h->m[pos] = vcn;
	h->nm++;
	return 0;
}

static int eh_delete(struct eh *h, u64 vcn)
{
	u8 k[16];
	u32 pos;
	int ret;

	mkkey(vcn, k);
	ret = refs_wtree_delete(&h->wt, k, 16);
	if (ret)
		return ret;
	pos = m_pos(h, vcn);
	memmove(h->m + pos, h->m + pos + 1, (h->nm - pos - 1) * sizeof(u64));
	h->nm--;
	return 0;
}

/*
 * 3.4 and 3.7 stream tables (0x1A0, 376 bytes fixed, F-WR-095): appends
 * grow the embedded root into a one-row root over a leaf (F-WR-054), then
 * into an inner root over several leaves and on to a third level; the
 * separators are the right leaf's first VCN minus 1 (F-WR-054); deleting
 * everything leaves a valid tree again. Both empty-table policies.
 */
static void wemb_stream_grow(struct kunit *test)
{
	unsigned int lay, pass;

	for (lay = 0; lay < 2; lay++) {
		for (pass = 0; pass < 2; pass++) {
			struct eh *h = refs_zalloc(sizeof(*h));
			u32 i, n = 1500, step = 0;
			u8 level_at_4 = 0;

			KUNIT_ASSERT_NOT_NULL(test, h);
			eh_open(test, h, lay, 0x1A0);
			KUNIT_EXPECT_EQ(test, h->wt.emb_cap, 376);
			if (pass)
				h->pol.empty = REFS_WPOL_EMPTY_COLLAPSE;
			for (i = 0; i < n; i++) {
				/* the first rows fit the value; then it grows */
				KUNIT_ASSERT_EQ(test, eh_insert(h, (u64)i * 8),
						0);
				KUNIT_EXPECT_TRUE(test, h->wt.root_changed);
				if (i < 64 || i % 37 == 0)
					eh_check(test, h);
				if (i == 3)
					level_at_4 = h->maxlevel;
			}
			eh_check(test, h);
			/* a few rows in the value, then levels (F-WR-114 part 2) */
			KUNIT_EXPECT_EQ(test, level_at_4, 1);
			KUNIT_EXPECT_GE(test, h->maxlevel, 2);
			KUNIT_EXPECT_GT(test, h->wt.pages_below, 2);
			/* the middle out first, then the rest from both ends */
			for (i = 0; i < n; i += 2)
				KUNIT_ASSERT_EQ(test, eh_delete(h, (u64)i * 8),
						0);
			eh_check(test, h);
			for (i = 1; i < n; i += 2) {
				u64 vcn = (u64)((i / 2) % 2 ? i : n - i) * 8;

				if (m_pos(h, vcn) < h->nm &&
				    h->m[m_pos(h, vcn)] == vcn)
					KUNIT_ASSERT_EQ(test, eh_delete(h, vcn), 0);
				if (++step % 41 == 0)
					eh_check(test, h);
			}
			while (h->nm)
				KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[0]), 0);
			eh_check(test, h);
			KUNIT_EXPECT_FALSE(test, h->wt.failed);
			/* COLLAPSE takes the rows back into the value */
			if (pass)
				KUNIT_EXPECT_EQ(test, h->wt.pages_below, 0);
			eh_close(h);
			refs_free(h);
		}
	}
}

/*
 * Inserts in shuffled order on 3.4 and 3.7 records (0x180 on 3.4, 0x1C0 on
 * 3.7: 640 and 800 bytes, F-WR-095): the record keeps its size and turns
 * multi-level (F-WR-114 part 2); updates and deletes keep the counters
 */
static void wemb_record_shuffled(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < 2; lay++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		u32 i, n = 700;
		u64 x = 0x9e3779b97f4a7c15ULL + lay;

		KUNIT_ASSERT_NOT_NULL(test, h);
		eh_open(test, h, lay, lay ? 0x1C0 : 0x180);
		KUNIT_EXPECT_EQ(test, h->wt.emb_cap, lay ? 800 : 640);
		for (i = 0; i < n; i++) {
			u64 vcn;

			x ^= x << 13;
			x ^= x >> 7;
			x ^= x << 17;
			vcn = x % 100000;
			if (m_pos(h, vcn) < h->nm && h->m[m_pos(h, vcn)] == vcn)
				continue;
			KUNIT_ASSERT_EQ(test, eh_insert(h, vcn), 0);
			if (i % 23 == 0)
				eh_check(test, h);
		}
		eh_check(test, h);
		KUNIT_EXPECT_GE(test, h->maxlevel, 1);
		/* an update of the same size in place, through the pages */
		{
			u8 k[16], v[VLEN];

			mkkey(h->m[h->nm / 2], k);
			mkval(h->m[h->nm / 2], 0, v);
			KUNIT_EXPECT_EQ(test, refs_wtree_update(&h->wt, k, 16, v,
								VLEN, 0), 0);
			eh_check(test, h);
		}
		while (h->nm > 3)
			KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[h->nm / 3]), 0);
		eh_check(test, h);
		eh_close(h);
		refs_free(h);
	}
}

/*
 * 3.14 (0x200, fit to size, F-WR-095): the value grows in place up to the
 * room the caller gives (default 3,344 bytes, F-WR-114 part 2); a trial
 * edit (REFS_WTREE_EMB_TRY) answers -EFBIG for a row beyond it, nothing
 * changed and the handle still usable; a real edit moves all rows to one
 * page below a one-row root (F-WR-118, F-WR-122: 3.14 records and stream
 * tables turn multi-level; Windows' exact point is H)
 */
static void wemb_314_room(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	u32 i, last = 0;
	int ret = 0;

	KUNIT_ASSERT_NOT_NULL(test, h);
	eh_open(test, h, 2, 0x200);
	KUNIT_EXPECT_EQ(test, h->wt.emb_cap, REFS_WTREE_EMB_314_STREAM_MAX);
	KUNIT_EXPECT_EQ(test, h->emb0_len, 248);
	h->wt.emb_cap = 640;
	h->wt.flags |= REFS_WTREE_EMB_TRY;
	for (i = 0; i < 100 && !ret; i++) {
		ret = eh_insert(h, (u64)i * 16);
		if (!ret) {
			eh_check(test, h);
			/* the value grows by whole rows, rounded up to 8 */
			KUNIT_EXPECT_GE(test, h->wt.emb_len, last);
			last = h->wt.emb_len;
		}
	}
	KUNIT_EXPECT_EQ(test, ret, -EFBIG);
	KUNIT_EXPECT_FALSE(test, h->wt.failed);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 0);
	KUNIT_EXPECT_EQ(test, h->inuse, 0);
	eh_check(test, h);
	/* a delete still works and makes room again */
	KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[0]), 0);
	eh_check(test, h);
	KUNIT_EXPECT_LE(test, h->wt.emb_len, last);
	/* an update that would outgrow the room: the trial answer too */
	{
		u8 k[16], *big = refs_zalloc(1000);

		KUNIT_ASSERT_NOT_NULL(test, big);
		mkkey(h->m[0], k);
		KUNIT_EXPECT_EQ(test, refs_wtree_update(&h->wt, k, 16, big, 1000,
							0), -EFBIG);
		KUNIT_EXPECT_FALSE(test, h->wt.failed);
		eh_check(test, h);
		refs_free(big);
	}
	/* a room the value does not fit is refused, not cut */
	h->wt.emb_cap = 256;
	KUNIT_EXPECT_EQ(test, eh_insert(h, 99999), -EOPNOTSUPP);
	/* a room that is not a multiple of 8 too */
	h->wt.emb_cap = 641;
	KUNIT_EXPECT_EQ(test, eh_insert(h, 99999), -EOPNOTSUPP);
	/* not a trial: the rows move to one page, the root keeps one row */
	h->wt.emb_cap = 640;
	h->wt.flags &= ~REFS_WTREE_EMB_TRY;
	for (i = 0; i < 4 && !h->wt.pages_below; i++)
		KUNIT_ASSERT_EQ(test, eh_insert(h, 99999 + (u64)i * 16), 0);
	KUNIT_EXPECT_FALSE(test, h->wt.failed);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
	KUNIT_EXPECT_EQ(test, h->inuse, 1);
	KUNIT_EXPECT_LT(test, h->wt.emb_len, last);
	eh_check(test, h);
	/* and the tree goes on growing */
	for (i = 0; i < 400; i++)
		KUNIT_ASSERT_EQ(test, eh_insert(h, 100000 + (u64)i * 16), 0);
	eh_check(test, h);
	KUNIT_EXPECT_GE(test, h->wt.pages_below, 1);
	eh_close(h);
	refs_free(h);
}

/*
 * A 3.14 embedded root that is already multi-level (a one-row root over a
 * leaf, as Windows writes it, F-WR-054) is edited as a tree: the leaves
 * split, the root gets their rows and stays fit to size (F-WR-114 part 2)
 */
static void wemb_314_multilevel(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	struct refs_wnode leaf, root;
	struct refs_pageref ref;
	u8 *val = refs_zalloc(REFS_WBULK_EMB_MAX);
	u8 k[16], v[VLEN];
	u32 i, len, tsa_len;

	KUNIT_ASSERT_TRUE(test, h && val);
	eh_open(test, h, 2, 0x200);
	/* a leaf page with 40 rows, under a one-row root */
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&leaf, &h->v, TID, 0x200, 0, false,
					      NULL, 0, refs_cmp_u64_pair, NULL), 0);
	for (i = 0; i < 40; i++) {
		mkkey((u64)i * 4, k);
		mkval((u64)i * 4, 0, v);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&leaf, k, 16, v, VLEN, 0), 0);
		h->m[h->nm++] = (u64)i * 4;
	}
	KUNIT_ASSERT_EQ(test, st_put(h, &leaf, NULL, &ref), 0);
	refs_wnode_release(&leaf);
	KUNIT_ASSERT_EQ(test, refs_wbulk_tsa_len(0x200, &tsa_len), 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&root, &h->v, TID, 0x200, 1, true,
					      NULL, tsa_len, refs_cmp_u64_pair,
					      NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, NULL, 0, &ref, true), 0);
	root.pages_below = 1;
	root.tree_rows = 40;
	KUNIT_ASSERT_EQ(test, refs_wnode_emit_emb(&root, val, REFS_WBULK_EMB_MAX,
						  &len), 0);
	refs_wnode_release(&root);
	st_commit(h);
	h->t.emb = val;
	h->t.emb_len = len;
	refs_wtree_close(&h->wt);
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
	h->wt.ops = &st_ops;
	h->wt.ops_ctx = h;
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
	eh_check(test, h);
	for (i = 0; i < 2000; i++) {
		KUNIT_ASSERT_EQ(test, eh_insert(h, 1000 + (u64)i * 4), 0);
		if (i % 97 == 0)
			eh_check(test, h);
	}
	eh_check(test, h);
	KUNIT_EXPECT_GT(test, h->wt.pages_below, 3);
	KUNIT_EXPECT_GE(test, h->maxlevel, 1);
	for (i = 0; i < 1500; i++)
		KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[h->nm / 2]), 0);
	eh_check(test, h);
	eh_close(h);
	refs_free(val);
	refs_free(h);
}

/* The bytes of refs_wnode_emit_emb() equal those of the bulk builder */
static void wemb_emit_same(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < 3; lay++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		u32 schema = lay == 2 ? 0x200 : 0x1A0, i, len, len2;
		struct refs_row rows[3];
		u8 keys[3][16], vals[3][VLEN];
		u8 *a = refs_zalloc(REFS_WBULK_EMB_MAX);
		struct refs_wbulk b = {};

		KUNIT_ASSERT_TRUE(test, h && a);
		eh_open(test, h, lay, schema);
		for (i = 0; i < 3; i++) {
			KUNIT_ASSERT_EQ(test, eh_insert(h, 10 + i), 0);
			mkkey(10 + i, keys[i]);
			mkval(10 + i, 0, vals[i]);
			rows[i].key = keys[i];
			rows[i].key_len = 16;
			rows[i].val = vals[i];
			rows[i].val_len = VLEN;
			rows[i].flags = 0;
		}
		b.v = &h->v;
		b.table_id = TID;
		b.schema = schema;
		KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&b, rows, 3, a,
							  REFS_WBULK_EMB_MAX,
							  &len), 0);
		len2 = h->wt.emb_len;
		KUNIT_EXPECT_EQ(test, len, len2);
		KUNIT_EXPECT_MEMEQ(test, a, h->wt.emb, len);
		eh_check(test, h);
		refs_free(a);
		eh_close(h);
		refs_free(h);
	}
}

static int count_row(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

/*
 * 3.4 and 3.7: an update that makes a row larger than the value can hold
 * moves the rows to a page below (found by fuzz_wtree: the row was sized
 * against the value's room first)
 */
static void wemb_update_grow(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < 2; lay++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		u8 k[16], *big = refs_zalloc(1000);
		struct refs_tree t;
		struct refs_tree_info info;
		u64 pb, rows;
		u32 n = 0;

		KUNIT_ASSERT_TRUE(test, h && big);
		eh_open(test, h, lay, 0x1A0);
		KUNIT_ASSERT_EQ(test, eh_insert(h, 5), 0);
		KUNIT_ASSERT_EQ(test, eh_insert(h, 9), 0);
		mkkey(5, k);
		KUNIT_ASSERT_EQ(test, refs_wtree_update(&h->wt, k, 16, big, 1000,
							0), 0);
		st_commit(h);
		eh_view(h, &t);
		KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, count_row, &n, &info), 0);
		KUNIT_EXPECT_EQ(test, n, 2);
		KUNIT_EXPECT_EQ(test, info.rows, 2);
		KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pb, &rows), 0);
		KUNIT_EXPECT_EQ(test, rows, 2);
		KUNIT_EXPECT_EQ(test, pb, 1);
		KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
		KUNIT_EXPECT_EQ(test, h->inuse, 1);
		KUNIT_EXPECT_EQ(test, refs_wtree_check(&h->wt), 0);
		refs_free(big);
		eh_close(h);
		refs_free(h);
	}
}

/* The extent rows the reader gives, against a map */
struct xrows {
	const struct refs_wext_map *m;
	u32 i;
	u32 bad;
	u8 row[0x18 + 1024];
};

static int xrow(void *ctx, const struct refs_row *row)
{
	struct xrows *x = ctx;
	u32 len;

	if (x->i >= x->m->n ||
	    refs_wext_row_build(&x->m->g, &x->m->r[x->i], x->row,
				sizeof(x->row), &len) ||
	    !(row->flags & REFS_ROW_FLAG_COMPACT) || len != row->val_len ||
	    memcmp(x->row, row->val, len))
		x->bad++;
	x->i++;
	return 0;
}

static void x_check(struct kunit *test, struct eh *h,
		    const struct refs_wext_map *m)
{
	struct refs_tree t;
	struct xrows *x = kunit_kzalloc(test, sizeof(*x), GFP_KERNEL);
	const char *why = NULL;
	u32 pages = 0;
	u64 pb, rows;

	KUNIT_ASSERT_NOT_NULL(test, x);
	st_commit(h);
	eh_view(h, &t);
	x->m = m;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, xrow, x, NULL), 0);
	KUNIT_EXPECT_EQ(test, x->i, m->n);
	KUNIT_EXPECT_EQ(test, x->bad, 0);
	KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&t, WCHK_WRITER, &pages, &why),
			    0, "checker: %s", why ? why : "?");
	KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pb, &rows), 0);
	KUNIT_EXPECT_EQ(test, rows, m->n);
	KUNIT_EXPECT_EQ(test, (u64)h->inuse, pb);
	KUNIT_EXPECT_EQ(test, refs_wtree_check(&h->wt), 0);
}

/*
 * A 3.14 stream table as Windows leaves a multi-level one (F-WR-054): a
 * one-row root over a leaf with the first 40 runs of @m; @old gets those
 */
static int x_314_tree(struct kunit *test, struct eh *h,
		      const struct refs_wext_map *m, struct refs_wext_map *old)
{
	struct refs_wnode leaf, root;
	struct refs_pageref ref;
	u8 row[0x18 + 64];
	u32 i, len, tsa_len;
	int ret;

	KUNIT_ASSERT_EQ(test, refs_wnode_init(&leaf, &h->v, TID, 0x200, 0, false,
					      NULL, 0, refs_cmp_extent_key, NULL), 0);
	refs_wext_init(old, &m->g);
	for (i = 0; i < 40; i++) {
		KUNIT_ASSERT_EQ(test, refs_wext_row_build(&m->g, &m->r[i], row,
							  sizeof(row), &len), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&leaf, row + 0x0C, 12, row,
						     len, m->r[i].flags), 0);
		KUNIT_ASSERT_EQ(test, refs_wext_add(old, &m->r[i]), 0);
	}
	KUNIT_ASSERT_EQ(test, st_put(h, &leaf, NULL, &ref), 0);
	refs_wnode_release(&leaf);
	KUNIT_ASSERT_EQ(test, refs_wbulk_tsa_len(0x200, &tsa_len), 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&root, &h->v, TID, 0x200, 1, true,
					      NULL, tsa_len, refs_cmp_extent_key,
					      NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, NULL, 0, &ref, true), 0);
	root.pages_below = 1;
	root.tree_rows = 40;
	KUNIT_ASSERT_EQ(test, refs_wnode_emit_emb(&root, h->emb0,
						  REFS_WBULK_EMB_MAX,
						  &h->emb0_len), 0);
	refs_wnode_release(&root);
	st_commit(h);
	h->t.emb = h->emb0;
	h->t.emb_len = h->emb0_len;
	refs_wtree_close(&h->wt);
	ret = refs_wtree_open(&h->wt, &h->t, &h->pol);
	h->wt.ops = &st_ops;
	h->wt.ops_ctx = h;
	return ret;
}

/*
 * 035 T004 and T007: a stream table of compact extent rows (F-BTREE-049,
 * F-REC-063 to F-REC-067, checksummed runs with their digests F-FEAT-025)
 * grown past one leaf on every version by refs_wext_store(), read back by
 * the reader, checker clean; then edits stored as differences only
 */
static void wemb_extents(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < 3; lay++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		struct refs_wext_map empty, m, old;
		struct refs_wext_geom g;
		struct refs_vbr v = {};
		struct refs_wext e = {};
		u8 *dig = refs_zalloc(4 * 64);
		u32 i, k;
		int sret;

		KUNIT_ASSERT_TRUE(test, h && dig);
		eh_open(test, h, lay, lay == 2 ? 0x200 : 0x1A0);
		/* the reader's key order of stream tables */
		h->t.cmp = refs_cmp_extent_key;
		refs_wtree_close(&h->wt);
		KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
		h->wt.ops = &st_ops;
		h->wt.ops_ctx = h;
		v.major = 3;
		v.minor = h->v.minor;
		v.cluster_size = h->v.cluster_size;
		v.csum_type = REFS_CSUM_TYPE_DEFAULT;
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, &g), 0);
		refs_wext_init(&empty, &g);
		refs_wext_init(&m, &g);
		/* runs with a hole between each, every third checksummed */
		for (i = 0; i < 1200; i++) {
			e.vcn = (u64)i * 3;
			e.n = 1 + i % 2;
			e.vlcn = 0x10000 + (u64)i * 7;
			e.flags = i % 3 ? REFS_WEXT_WRITTEN : g.csum_flag;
			e.dig = NULL;
			if (e.flags == g.csum_flag) {
				for (k = 0; k < 4 * e.n; k++)
					dig[k] = (u8)(i + k);
				e.dig = dig;
			}
			KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
		}
		if (lay == 2)
			h->wt.emb_cap = REFS_WTREE_EMB_314_MAX;
		sret = refs_wext_store(&h->wt, &empty, &m);
		if (lay == 2) {
			/* 3.14: past the room the rows move to pages (F-WR-118) */
			KUNIT_EXPECT_EQ(test, sret, 0);
			KUNIT_EXPECT_GT(test, h->wt.pages_below, 1);
			x_check(test, h, &m);
			/* a table Windows made multi-level is edited as a tree */
			eh_close(h);
			eh_open(test, h, lay, 0x200);
			h->t.cmp = refs_cmp_extent_key;
			refs_wtree_close(&h->wt);
			KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t,
							      &h->pol), 0);
			h->wt.ops = &st_ops;
			h->wt.ops_ctx = h;
			KUNIT_ASSERT_EQ(test, x_314_tree(test, h, &m, &old), 0);
			KUNIT_ASSERT_EQ(test, refs_wext_store(&h->wt, &old, &m), 0);
			KUNIT_EXPECT_GT(test, h->wt.pages_below, 1);
			x_check(test, h, &m);
			refs_wext_free(&old);
			refs_wext_free(&m);
			refs_wext_free(&empty);
			eh_close(h);
			refs_free(h);
			refs_free(dig);
			continue;
		}
		KUNIT_ASSERT_EQ(test, sret, 0);
		KUNIT_EXPECT_GT(test, h->wt.pages_below, 1);
		x_check(test, h, &m);
		/* edits: overwrite a range, an unwritten extension, a truncate */
		KUNIT_ASSERT_EQ(test, refs_wext_clone(&old, &m), 0);
		e.vcn = 600;
		e.n = 30;
		e.vlcn = 0x90000;
		e.flags = REFS_WEXT_WRITTEN;
		e.dig = NULL;
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 600, 30, &e, 1, NULL,
							NULL), 0);
		e.vcn = 4000;
		e.n = 100;
		e.vlcn = 0xA0000;
		e.flags = REFS_WEXT_UNWRITTEN;
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 4000, 100, &e, 1, NULL,
							NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 3000, 600, NULL, 0,
							NULL, NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_wext_store(&h->wt, &old, &m), 0);
		x_check(test, h, &m);
		refs_wext_free(&old);
		/* storing an unchanged map changes nothing */
		KUNIT_ASSERT_EQ(test, refs_wext_clone(&old, &m), 0);
		h->wt.root_changed = false;
		KUNIT_ASSERT_EQ(test, refs_wext_store(&h->wt, &old, &m), 0);
		KUNIT_EXPECT_FALSE(test, h->wt.root_changed);
		refs_wext_free(&old);
		refs_wext_free(&m);
		refs_wext_free(&empty);
		eh_close(h);
		refs_free(h);
		refs_free(dig);
	}
}

/*
 * beta6 item 2 (F-FEAT-075, F-FEAT-076 writer rule): an encrypted file's
 * stream table built like a plain one, from an empty embedded root with
 * its rows in VCN order: 0x850 rows for data, one 0x40 row per cluster
 * without data (a sparse restore, F-FEAT-072 F-9). A few rows stay in the
 * root, 139 have moved to a leaf, 581 to more than one (the exact counts
 * need the record's key rule, refs_wtree_emb_key(), which this harness
 * does not model); the reader reads every row back with its flags
 * (x_check()).
 */
static void wemb_efs_tree(struct kunit *test)
{
	static const u32 counts[] = { 50, 139, 581 };
	u32 c;

	for (c = 0; c < ARRAY_SIZE(counts); c++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		struct refs_wext_map empty, m;
		struct refs_wext_geom g;
		struct refs_vbr v = {};
		struct refs_wext e = {};
		u32 i;

		KUNIT_ASSERT_NOT_NULL(test, h);
		eh_open(test, h, 2, 0x200);
		h->t.cmp = refs_cmp_extent_key;
		refs_wtree_close(&h->wt);
		KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol),
				0);
		h->wt.ops = &st_ops;
		h->wt.ops_ctx = h;
		h->wt.emb_cap = REFS_WTREE_EMB_314_MAX;
		v.major = 3;
		v.minor = h->v.minor;
		v.cluster_size = h->v.cluster_size;
		v.csum_type = REFS_CSUM_TYPE_DEFAULT;
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, &g), 0);
		g.efs = 1;
		refs_wext_init(&empty, &g);
		refs_wext_init(&m, &g);
		for (i = 0; i < counts[c]; i++) {
			e.vcn = i;
			e.n = 1;
			e.vlcn = 0x10000 + i;
			e.flags = i < 2 ? REFS_WEXT_EFS : REFS_WEXT_UNWRITTEN;
			KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
		}
		KUNIT_ASSERT_EQ(test, refs_wext_store(&h->wt, &empty, &m), 0);
		if (counts[c] == 50)
			KUNIT_EXPECT_EQ(test, h->wt.pages_below, 0);
		else
			KUNIT_EXPECT_GE(test, h->wt.pages_below,
					counts[c] == 139 ? 1 : 2);
		x_check(test, h, &m);
		refs_wext_free(&m);
		refs_wext_free(&empty);
		eh_close(h);
		refs_free(h);
	}
}

/*
 * One trial (refs_wtree_attach_dry()) of a 3.14 stream table grown from an
 * embedded root to @runs one-cluster runs apart from each other, every
 * third checksummed, with at most @max pages: its answer, *@n the pages it
 * wrote. The trial reads no page of the transaction (all its pages are its
 * own), so a stand-in transaction gives only the page context and clock.
 */
static int dry_grow_try(struct kunit *test, u32 runs, u32 max, u32 *n,
			u32 *cap)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	struct refs_wtree_dry *d = refs_zalloc(sizeof(*d));
	struct refs_wtx *tx = refs_zalloc(sizeof(*tx));
	struct refs_wext_map empty, m;
	struct refs_wext_geom g;
	struct refs_vbr v = {};
	struct refs_wext e = {};
	u8 dig[4];
	u32 i;
	int ret;

	KUNIT_ASSERT_TRUE(test, h && d && tx);
	eh_open(test, h, 2, 0x200);
	h->t.cmp = refs_cmp_extent_key;
	refs_wtree_close(&h->wt);
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
	h->wt.emb_cap = REFS_WTREE_EMB_314_MAX;
	tx->pc = &h->pc;
	tx->new_clock = h->clock + 2;
	d->max = max;
	KUNIT_ASSERT_EQ(test, refs_wtree_attach_dry(&h->wt, d, tx), 0);
	v.major = 3;
	v.minor = h->v.minor;
	v.cluster_size = h->v.cluster_size;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, &g), 0);
	refs_wext_init(&empty, &g);
	refs_wext_init(&m, &g);
	for (i = 0; i < runs; i++) {
		e.vcn = (u64)i * 2;
		e.n = 1;
		e.vlcn = 0x10000 + (u64)i * 3;
		e.flags = i % 3 ? REFS_WEXT_WRITTEN : g.csum_flag;
		e.dig = NULL;
		if (e.flags == g.csum_flag) {
			refs_put_le32(dig, 0xC0DE0000u + i);
			e.dig = dig;
		}
		KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	}
	ret = refs_wext_store(&h->wt, &empty, &m);
	*n = d->n;
	*cap = d->cap;
	refs_wtree_dry_release(d);
	KUNIT_EXPECT_EQ(test, d->n, 0);
	KUNIT_EXPECT_TRUE(test, !d->node && !d->ref);
	refs_wext_free(&m);
	refs_wext_free(&empty);
	eh_close(h);
	refs_free(h);
	refs_free(d);
	refs_free(tx);
	return ret;
}

/*
 * The page list of a trial grows past the old fixed 16 pages up to the
 * caller's bound (REFS_WTREE_DRY_STREAM_MAX for a stream table, the
 * integrity switch's iop_fits()); one page fewer than the edit needs is
 * refused with -EOPNOTSUPP, before anything is written
 */
static void wemb_dry_limit(struct kunit *test)
{
	u32 need = 0, cap = 0, n = 0;

	/* learn what the edit needs with an unbounded trial */
	KUNIT_ASSERT_EQ(test, dry_grow_try(test, 6000, 100000, &need, &cap),
			0);
	KUNIT_EXPECT_GT(test, need, 8);
	KUNIT_EXPECT_GE(test, cap, need);
	KUNIT_EXPECT_EQ(test, dry_grow_try(test, 6000, need, &n, &cap), 0);
	KUNIT_EXPECT_EQ(test, n, need);
	KUNIT_EXPECT_EQ(test, dry_grow_try(test, 6000, need - 1, &n, &cap),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, n, need - 1);
	/* 0: the old default of 16 pages */
	KUNIT_EXPECT_EQ(test, dry_grow_try(test, 6000, 0, &n, &cap),
			need > REFS_WTREE_DRY_MAX ? -EOPNOTSUPP : 0);
	KUNIT_EXPECT_LE(test, n, REFS_WTREE_DRY_MAX);
}

/*
 * 3.14: the bulk builder and the tree writer share F-WR-118's one-level
 * limit of a stream table. A sparse file with one-cluster runs apart from
 * each other: the bulk builder (refs_wres_table()) answers -E2BIG past the
 * limit, never -ENOSPC for the record's 4 KiB buffer (the write of the
 * about 70th extent of a 3.14 file was refused with ENOSPC), and the tree
 * writer grows the table from nothing to the same run count in place,
 * then moves the rows to one leaf with the next run.
 */
static void wemb_314_stream_limit(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	u8 *out = refs_zalloc(REFS_WREC_MAX);
	struct refs_wext_map empty, m, old;
	struct refs_wext_geom g;
	struct refs_vbr v = {};
	struct refs_wext e = {};
	u32 n, len = 0, best = 0, size;
	int ret = 0;

	KUNIT_ASSERT_TRUE(test, h && out);
	KUNIT_EXPECT_EQ(test, refs_wbulk_emb_size(14, 0x200, 4040, &size), 0);
	KUNIT_EXPECT_EQ(test, size, 4040);
	KUNIT_EXPECT_EQ(test, refs_wbulk_emb_size(14, 0x200, 4041, &size),
			-E2BIG);
	/* other 3.14 roots keep the builder's own bound */
	KUNIT_EXPECT_EQ(test, refs_wbulk_emb_size(14, 0x180, 4096, &size), 0);
	KUNIT_EXPECT_EQ(test, refs_wbulk_emb_size(7, 0x1A0, 376, &size), 0);
	v.major = 3;
	v.minor = 14;
	v.cluster_size = 4096;
	v.clusters_per_page = 4;
	v.page_size = 16384;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, &g), 0);
	refs_wext_init(&m, &g);
	e.n = 1;
	e.flags = REFS_WEXT_WRITTEN;
	for (n = 1; n < 400 && !ret; n++) {
		e.vcn = 2 * (u64)(n - 1);
		e.vlcn = 0x1000 + 4 * (u64)(n - 1);
		KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
		ret = refs_wres_table(&v, &m, (e.vcn + 1) * 4096, false, true,
				      out, REFS_WREC_MAX, &len);
		if (!ret) {
			KUNIT_EXPECT_LE(test, len, REFS_WTREE_EMB_314_STREAM_MAX);
			best = n;
		}
	}
	KUNIT_EXPECT_EQ(test, ret, -E2BIG);
	KUNIT_ASSERT_NE(test, best, 0);
	refs_wext_free(&m);

	/* the tree writer: the same count in place, one more moves to a leaf */
	eh_open(test, h, 2, 0x200);
	h->t.cmp = refs_cmp_extent_key;
	refs_wtree_close(&h->wt);
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
	h->wt.ops = &st_ops;
	h->wt.ops_ctx = h;
	KUNIT_EXPECT_EQ(test, h->wt.emb_cap, REFS_WTREE_EMB_314_STREAM_MAX);
	refs_wext_init(&empty, &g);
	refs_wext_init(&m, &g);
	for (n = 0; n < best; n++) {
		e.vcn = 2 * (u64)n;
		e.vlcn = 0x1000 + 4 * (u64)n;
		KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	}
	KUNIT_ASSERT_EQ(test, refs_wext_store(&h->wt, &empty, &m), 0);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 0);
	KUNIT_EXPECT_GT(test, h->wt.emb_len, REFS_WTREE_EMB_314_MAX);
	KUNIT_EXPECT_LE(test, h->wt.emb_len, REFS_WTREE_EMB_314_STREAM_MAX);
	KUNIT_ASSERT_EQ(test, refs_wext_clone(&old, &m), 0);
	e.vcn = 2 * (u64)best;
	e.vlcn = 0x1000 + 4 * (u64)best;
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	KUNIT_ASSERT_EQ(test, refs_wext_store(&h->wt, &old, &m), 0);
	KUNIT_EXPECT_FALSE(test, h->wt.failed);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
	x_check(test, h, &m);
	refs_wext_free(&old);
	refs_wext_free(&m);
	refs_wext_free(&empty);
	eh_close(h);
	refs_free(h);
	refs_free(out);
}

/*
 * F-WR-114 part 2 (G-30): a 3.14 root fit to size grows in place in steps
 * of 8 while it stays at most a quarter of the 16 KiB page, rounded down
 * to 8, less the key of its row in the parent. The limit for a record
 * whose row key is 20 bytes (4,072) at its boundary: limit - 8 and the
 * limit stay at level 0; limit + 8 is refused by a trial (-EFBIG, nothing
 * changed) and moves the rows to a page below in a real edit. Without the
 * key, at 64 KiB pages (H) and on 3.7 the fixed limits stay.
 */
static void wemb_314_fit_rule(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	u8 k[16], *val = refs_zalloc(4096);
	struct refs_vbr v = {};
	u32 lim, vlen, size;

	KUNIT_ASSERT_TRUE(test, h && val);
	v.major = 3;
	v.minor = 14;
	v.cluster_size = 4096;
	v.clusters_per_page = 4;
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x1E0, 20), 4072);
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x1F0, 20), 4072);
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x1E0, 25), 4064);
	/* F-WR-118: 138 extent rows in 4,040 bytes stay, 4,068 moves */
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x200, 40), 4056);
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x1E0, 0),
			REFS_WTREE_EMB_314_MAX);
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x200, 0),
			REFS_WTREE_EMB_314_STREAM_MAX);
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x1E0, 4096), 0);
	v.cluster_size = 65536;
	v.clusters_per_page = 1;
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x1E0, 20),
			REFS_WTREE_EMB_314_MAX);
	v.minor = 7;
	v.cluster_size = 4096;
	v.clusters_per_page = 4;
	KUNIT_ASSERT_EQ(test, refs_wbulk_emb_size(7, 0x1A0, 0, &size), 0);
	KUNIT_EXPECT_EQ(test, refs_wtree_emb_cap(&v, 0x1A0, 20), size);

	eh_open(test, h, 2, 0x1E0);
	KUNIT_EXPECT_EQ(test, h->wt.emb_cap, REFS_WTREE_EMB_314_MAX);
	refs_wtree_emb_key(&h->wt, 20);
	lim = h->wt.emb_cap;
	KUNIT_ASSERT_EQ(test, lim, 4072);
	mkkey(1, k);
	memset(val, 0x5a, 4096);
	KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, k, 16, val, 8, 0), 0);
	KUNIT_ASSERT_TRUE(test, h->wt.emb_len < lim - 8);
	vlen = 8 + (lim - 8 - h->wt.emb_len);
	KUNIT_ASSERT_EQ(test, refs_wtree_update(&h->wt, k, 16, val, vlen, 0), 0);
	KUNIT_EXPECT_EQ(test, h->wt.emb_len, lim - 8);
	vlen += 8;
	KUNIT_ASSERT_EQ(test, refs_wtree_update(&h->wt, k, 16, val, vlen, 0), 0);
	KUNIT_EXPECT_EQ(test, h->wt.emb_len, lim);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 0);
	h->wt.flags |= REFS_WTREE_EMB_TRY;
	KUNIT_EXPECT_EQ(test, refs_wtree_update(&h->wt, k, 16, val, vlen + 8,
						0), -EFBIG);
	KUNIT_EXPECT_FALSE(test, h->wt.failed);
	KUNIT_EXPECT_EQ(test, h->wt.emb_len, lim);
	KUNIT_EXPECT_EQ(test, h->inuse, 0);
	h->wt.flags &= ~REFS_WTREE_EMB_TRY;
	KUNIT_ASSERT_EQ(test, refs_wtree_update(&h->wt, k, 16, val, vlen + 8,
						0), 0);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
	KUNIT_EXPECT_LT(test, h->wt.emb_len, lim);
	KUNIT_EXPECT_EQ(test, refs_wtree_check(&h->wt), 0);
	eh_close(h);
	refs_free(h);
	refs_free(val);
}

/* F-WR-118: what one stream table looks like, root to leaves */
#define SHP_MAX		64
struct shp_leaf {
	u32 rows;
	u8 flags;
	u64 base;
	u32 free;
};

struct shp {
	u8 rlevel;
	u8 rflags;
	u32 rrows;
	u64 rbase;
	u32 rhigh[3];	/* high bits of the root's first entries */
	u32 ninner;
	u8 iflags;
	u32 irows;
	u64 ibase;
	u32 nleaves;
	struct shp_leaf lf[SHP_MAX];
	u32 nsep;
	u64 sep[SHP_MAX];
	u32 sepbad;	/* separators not 16 bytes (u64, 1) with flag 0 */
};

static u32 shp_high(const struct refs_page *pg, u32 i)
{
	return refs_le32(pg->data + pg->kidx + 4 * i) >> 16;
}

static void shp_node(struct kunit *test, const struct refs_tree *t,
		     const struct refs_page *pg, struct shp *s)
{
	u32 i;

	if (!pg->level) {
		struct shp_leaf *l;

		KUNIT_ASSERT_TRUE(test, s->nleaves < SHP_MAX);
		l = &s->lf[s->nleaves++];
		l->rows = pg->nrows;
		l->flags = pg->node_flags;
		l->base = refs_le64(pg->data + pg->ihdr + 0x18);
		l->free = refs_le32(pg->data + pg->ihdr + 0x08);
		return;
	}
	if (!pg->root) {
		s->ninner++;
		s->iflags = pg->node_flags;
		s->irows = pg->nrows;
		s->ibase = refs_le64(pg->data + pg->ihdr + 0x18);
	}
	for (i = 0; i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_page *c = NULL;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		if (pg->level == 1 && i + 1 < pg->nrows) {
			KUNIT_ASSERT_TRUE(test, s->nsep < SHP_MAX);
			s->sep[s->nsep++] = refs_le64(row.key);
			if (row.key_len != 16 || refs_le64(row.key + 8) != 1 ||
			    row.flags)
				s->sepbad++;
		}
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(row.val, row.val_len,
							 REFS_REF_ROW_SIZE,
							 t->pc->v->clusters_per_page,
							 &ref), 0);
		KUNIT_ASSERT_EQ(test, refs_page_read(t->pc, t->cmap, &ref,
						     t->table_id,
						     refs_tree_page_flags(t), &c),
				0);
		shp_node(test, t, c, s);
		refs_page_put(c);
	}
}

static void shp_get(struct kunit *test, struct eh *h, struct shp *s)
{
	struct refs_page *root = NULL;
	struct refs_tree t;
	u32 i;

	memset(s, 0, sizeof(*s));
	st_commit(h);
	eh_view(h, &t);
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &root), 0);
	s->rlevel = root->level;
	s->rflags = root->node_flags;
	s->rrows = root->nrows;
	s->rbase = refs_le64(root->data + root->ihdr + 0x18);
	for (i = 0; i < 3 && i < root->nrows; i++)
		s->rhigh[i] = shp_high(root, i);
	shp_node(test, &t, root, s);
	refs_page_put(root);
}

/* One more extent of one cluster at VCN 16 x @i (64 KiB stride, F-WR-118) */
static void wr118_add(struct kunit *test, struct eh *h,
		      const struct refs_wext_geom *g, u32 i)
{
	struct refs_wext e = { .vcn = 16 * (u64)i, .n = 1,
			       .vlcn = 0x100000 + 16 * (u64)i,
			       .flags = REFS_WEXT_WRITTEN };
	u8 row[0x18 + 64];
	u32 len;

	KUNIT_ASSERT_EQ(test, refs_wext_row_build(g, &e, row, sizeof(row), &len),
			0);
	KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, row + 0x0C, 12, row,
						len, e.flags), 0);
	st_commit(h);
}

static int wr118_floor(void *ctx, const struct refs_row *row);

/*
 * The extent at VCN 16 x @i grows from one cluster to @cnt (a write into
 * the hole behind it): a delete and an insert, as refs_wext_store() does
 */
static void wr118_grow(struct kunit *test, struct eh *h,
		       const struct refs_wext_geom *g, u32 i, u32 cnt)
{
	struct refs_wext e = { .vcn = 16 * (u64)i, .n = 1,
			       .vlcn = 0x100000 + 16 * (u64)i,
			       .flags = REFS_WEXT_WRITTEN };
	u8 row[0x18 + 64];
	u32 len;

	KUNIT_ASSERT_EQ(test, refs_wext_row_build(g, &e, row, sizeof(row), &len),
			0);
	KUNIT_ASSERT_EQ(test, refs_wtree_delete(&h->wt, row + 0x0C, 12), 0);
	e.n = cnt;
	KUNIT_ASSERT_EQ(test, refs_wext_row_build(g, &e, row, sizeof(row), &len),
			0);
	KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, row + 0x0C, 12, row,
						len, e.flags), 0);
	st_commit(h);
}

/* Floor search of @vcn: the start VCN of the extent found */
static u64 wr118_find(struct kunit *test, struct eh *h, u64 vcn)
{
	struct refs_tree t;
	u64 got = U64_MAX;
	u8 key[8];

	eh_view(h, &t);
	refs_put_le64(key, vcn);
	KUNIT_EXPECT_EQ(test, refs_tree_floor(&t, key, 8, wr118_floor, &got,
					      NULL), 0);
	return got;
}

struct wr118_rd {
	u64 next;
	u32 bad;
};

static int wr118_row(void *ctx, const struct refs_row *row)
{
	struct wr118_rd *c = ctx;

	if (row->key_len != 12 || refs_le64(row->key) != c->next ||
	    refs_le32(row->key + 8) < 1 || refs_le32(row->key + 8) > 15)
		c->bad++;
	c->next += 16;
	return 0;
}

/* The floor search finds the extent of a VCN, or none in a hole */
static int wr118_floor(void *ctx, const struct refs_row *row)
{
	*(u64 *)ctx = refs_le64(row->key);
	return 0;
}

/*
 * @n extents in VCN order: the reader reads them all back in order, the
 * strict structure checks hold (with the delta form, F-BTREE-060), the
 * counters are exact, and a floor search of the first and last VCN of a
 * stride (on the extent, in the hole after it) leads to the right extent
 * through the separators (F-BTREE-063)
 */
static void wr118_read(struct kunit *test, struct eh *h, u32 n)
{
	struct wr118_rd c = {};
	struct refs_tree t;
	const char *why = NULL;
	u32 pages = 0, i;
	u64 pb, rows;

	st_commit(h);
	eh_view(h, &t);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, wr118_row, &c, NULL), 0);
	KUNIT_EXPECT_EQ(test, c.next, 16 * (u64)n);
	KUNIT_EXPECT_EQ(test, c.bad, 0);
	KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&t, WCHK_WRITER, &pages, &why),
			    0, "checker: %s", why ? why : "?");
	KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pb, &rows), 0);
	KUNIT_EXPECT_EQ(test, rows, n);
	KUNIT_EXPECT_EQ(test, pb, h->wt.pages_below);
	KUNIT_EXPECT_EQ(test, rows, h->wt.tree_rows);
	KUNIT_EXPECT_EQ(test, (u64)h->inuse, pb);
	for (i = 0; i < n; i += i % 248 == 247 ? 1 : 61) {
		u64 got = U64_MAX, v;
		u8 key[8];
		u32 k;

		for (k = 0; k < 2; k++) {
			v = 16 * (u64)i + (k ? 15 : 0);
			refs_put_le64(key, v);
			KUNIT_ASSERT_EQ(test, refs_tree_floor(&t, key, 8,
							      wr118_floor, &got,
							      NULL), 0);
			KUNIT_EXPECT_EQ(test, got, 16 * (u64)i);
		}
	}
}

/* A tree of extents of version @lay (0: 3.4, 1: 3.7, 2: 3.14) */
static void wr118_open(struct kunit *test, struct eh *h, unsigned int lay,
		       struct refs_wext_geom *g)
{
	eh_open(test, h, lay, lay == 2 ? 0x200 : 0x1A0);
	h->t.cmp = refs_cmp_extent_key;
	refs_wtree_close(&h->wt);
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
	h->wt.ops = &st_ops;
	h->wt.ops_ctx = h;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&h->v, g), 0);
}

/* Leaves of 248 rows but the last, which holds @last rows */
static void wr118_leaves(struct kunit *test, const struct shp *s, u32 nl,
			 u32 last, bool v314)
{
	u32 i;

	KUNIT_ASSERT_EQ(test, s->nleaves, nl);
	KUNIT_EXPECT_EQ(test, s->nsep, nl - 1);
	KUNIT_EXPECT_EQ(test, s->sepbad, 0);
	for (i = 0; i < nl; i++) {
		const struct shp_leaf *l = &s->lf[i];

		KUNIT_EXPECT_EQ(test, l->rows, i + 1 < nl ? 248 : last);
		if (nl == 1 && !v314) {
			/* a single leaf: 0xFFFF entries (F-WR-118) */
			KUNIT_EXPECT_EQ(test, l->flags, 0x04);
			KUNIT_EXPECT_EQ(test, l->base, 0);
			continue;
		}
		/* delta keys, base = the separator to the left (0 first) */
		KUNIT_EXPECT_EQ(test, l->flags, 0x0C);
		KUNIT_EXPECT_EQ(test, l->base, i ? s->sep[i - 1] : 0);
		/* that separator is the left page's last VCN (248 x 16 apart) */
		if (i + 1 < nl)
			KUNIT_EXPECT_EQ(test, s->sep[i],
					16 * (248 * (u64)(i + 1) - 1));
	}
}

#define R10_PAGE	16384	/* the leaf page of R-10 */

/* Keys of r10_record(): ordered by their first byte, then length */
static int r10_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		   u16 blen, int *res)
{
	*res = a[0] != b[0] ? (a[0] < b[0] ? -1 : 1) :
	       alen != blen ? (alen < blen ? -1 : 1) : 0;
	return 0;
}

/*
 * F-WR-134 R-10: the record of a new symbolic link on 3.4 (0x180, 640
 * bytes) and 3.7 (0x1C0, 800 bytes) with its standard information room
 * (the 0x80-byte table-specific area) and the rows of the link (3.4: the
 * data row, 14-byte key, value 376, and the reparse row, 14-byte key,
 * value 76; 3.7: the element row 40/40, the data row 40/376 and the
 * reparse row 16/76; invented bytes) is two-level: the record keeps its
 * size, +0x18 1, +0x20 the leaf's rows, level 1, node flags 0x3, one
 * 64-byte row at 0x28 with flags 0x2, an empty key and a 48-byte page
 * reference, key index 0xFFFF0028; the leaf has the holder's table ID
 * (the parent folder), level 0, node flags 0 and all the rows
 */
static void r10_record(struct kunit *test, u32 rv)
{
	static const u16 klen[2][3] = { { 14, 14 }, { 40, 40, 16 } };
	const u32 vlen[2][3] = { { 376, rv }, { 40, 376, rv } };
	static u8 tsa[0x100];
	unsigned int lay;

	for (lay = 0; lay < 2; lay++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		struct shp *s = refs_zalloc(sizeof(*s));
		u8 *pg = refs_alloc(R10_PAGE);
		u32 n = lay ? 3 : 2, tlen = 0, i;
		struct refs_wbulk a = {};
		const u8 *e, *row;
		u8 k[40], v[376];

		KUNIT_ASSERT_TRUE(test, h && s && pg);
		eh_open(test, h, lay, lay ? 0x1C0 : 0x180);
		/* a new record's root: the standard information room first */
		refs_wtree_close(&h->wt);
		KUNIT_ASSERT_EQ(test, refs_wbulk_tsa_len(h->schema, &tlen), 0);
		KUNIT_ASSERT_TRUE(test, tlen <= sizeof(tsa));
		a.v = &h->v;
		a.table_id = TID;
		a.schema = h->schema;
		a.tsa = tsa;
		a.tsa_len = tlen;
		KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, NULL, 0, h->emb0,
							  REFS_WBULK_EMB_MAX,
							  &h->emb0_len), 0);
		h->t.emb = h->emb0;
		h->t.emb_len = h->emb0_len;
		h->t.cmp = r10_cmp;
		KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol),
				0);
		h->wt.ops = &st_ops;
		h->wt.ops_ctx = h;
		for (i = 0; i < n; i++) {
			memset(k, 0x30 + i, sizeof(k));
			k[0] = (u8)(i + 1);
			memset(v, 0x50 + i, sizeof(v));
			KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, k,
								klen[lay][i], v,
								vlen[lay][i], 0),
					0);
		}
		e = h->wt.emb;
		KUNIT_ASSERT_NOT_NULL(test, e);
		KUNIT_EXPECT_EQ(test, h->wt.emb_len, lay ? 800 : 640);
		KUNIT_EXPECT_EQ(test, refs_le64(e + 0x18), 1);
		KUNIT_EXPECT_EQ(test, refs_le64(e + 0x20), n);
		shp_get(test, h, s);
		KUNIT_EXPECT_EQ(test, s->rlevel, 1);
		KUNIT_EXPECT_EQ(test, s->rflags, 0x03);
		KUNIT_EXPECT_EQ(test, s->rrows, 1);
		KUNIT_ASSERT_EQ(test, s->nleaves, 1);
		KUNIT_EXPECT_EQ(test, s->lf[0].rows, n);
		KUNIT_EXPECT_EQ(test, s->lf[0].flags, 0);
		/* the root's one row: 64 bytes, flags 0x2, no key, 48 value */
		e = h->wt.emb + refs_le32(h->wt.emb);
		KUNIT_EXPECT_EQ(test, refs_le32(e), 0x28);
		KUNIT_EXPECT_EQ(test, refs_le32(e + 4), 0x68);
		KUNIT_EXPECT_EQ(test, refs_le32(e + refs_le32(e + 0x10)),
				0xFFFF0028);
		row = e + 0x28;
		KUNIT_EXPECT_EQ(test, refs_le32(row), 64);
		KUNIT_EXPECT_EQ(test, refs_le16(row + 6), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(row + 8), 0x2);
		KUNIT_EXPECT_EQ(test, refs_le16(row + 0x0C), 48);
		/* the leaf: the holder's table ID (F-REC-008) */
		KUNIT_ASSERT_EQ(test, refs_dev_read(h->dev, refs_le64(row +
					refs_le16(row + 0x0A)) *
					h->v.cluster_size, pg,
					R10_PAGE), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(pg + 0x48), TID);
		eh_close(h);
		refs_free(pg);
		refs_free(s);
		refs_free(h);
	}
}

static void wemb_symlink_r10(struct kunit *test)
{
	r10_record(test, 76);
}

/*
 * F-WR-134 R-11: a new file with any tag on 3.4 and 3.7 has R-10's
 * record; the 0xC0 values Windows wrote: 20 bytes (LX_FIFO, LX_CHR,
 * LX_BLK), 28 (0x80001234 with 4 bytes), 36 (AF_UNIX, LX_SYMLINK
 * `target`), 44 (a GUID tag with 4 bytes), 52 and 84 (symlinks)
 */
static void wemb_rp_r11(struct kunit *test)
{
	static const u32 rv[] = { 20, 28, 36, 44, 52, 84 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(rv); i++)
		r10_record(test, rv[i]);
}

/* Free bytes of an embedded root: after its rows, less the key index */
static u32 r12_free(const u8 *emb, u32 len)
{
	const u8 *e = emb + refs_le32(emb);

	return len - refs_le32(emb) - refs_le32(e + 4) -
	       4 * refs_le32(e + 0x14);
}

/*
 * F-WR-134 R-12 (3.4): an empty folder's own record (schema 0x190, 640
 * bytes; the 0x38 row, 14-byte key, value 100, and the 0x90 index row,
 * 20-byte key, value 148; invented bytes) has 96 bytes free. A new
 * reparse point grows the 0x38 row to 108 and adds the 0xC0 row (14-byte
 * key): a value of 44 bytes still fits (one level, 4 bytes left), 60 and
 * 68 make the record two-level: it keeps 640 bytes, +0x18 1, +0x20 3,
 * level 1, node flags 0x3, one row, 364 bytes free, and the leaf (level
 * 0, node flags 0, the holder's table ID: the folder's own) holds the
 * three rows
 */
static void r12_folder(struct kunit *test, u32 rv)
{
	static const u16 klen[3] = { 14, 20, 14 };
	const u32 vlen[3] = { 108, 148, rv };
	static u8 tsa[0x100];
	struct eh *h = refs_zalloc(sizeof(*h));
	struct shp *s = refs_zalloc(sizeof(*s));
	u8 *pg = refs_alloc(R10_PAGE);
	struct refs_wbulk a = {};
	bool two = ((rv + 7) & ~7U) > 48;
	u32 tlen = 0, i;
	const u8 *e, *row;
	u8 k[3][20], v[148];

	KUNIT_ASSERT_TRUE(test, h && s && pg);
	eh_open(test, h, 0, 0x190);
	refs_wtree_close(&h->wt);
	KUNIT_ASSERT_EQ(test, refs_wbulk_tsa_len(h->schema, &tlen), 0);
	KUNIT_ASSERT_TRUE(test, tlen <= sizeof(tsa));
	a.v = &h->v;
	a.table_id = TID;
	a.schema = h->schema;
	a.tsa = tsa;
	a.tsa_len = tlen;
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, NULL, 0, h->emb0,
						  REFS_WBULK_EMB_MAX,
						  &h->emb0_len), 0);
	h->t.emb = h->emb0;
	h->t.emb_len = h->emb0_len;
	h->t.cmp = r10_cmp;
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
	h->wt.ops = &st_ops;
	h->wt.ops_ctx = h;
	for (i = 0; i < 3; i++) {
		memset(k[i], 0x30 + i, sizeof(k[i]));
		k[i][0] = (u8)(i + 1);
	}
	memset(v, 0x50, sizeof(v));
	/* the empty folder: the 0x38 row (100) and the index row */
	KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, k[0], klen[0], v, 100,
						0), 0);
	KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, k[1], klen[1], v,
						vlen[1], 0), 0);
	KUNIT_ASSERT_NOT_NULL(test, h->wt.emb);
	KUNIT_EXPECT_EQ(test, h->wt.emb_len, 640);
	KUNIT_EXPECT_EQ(test, r12_free(h->wt.emb, h->wt.emb_len), 96);
	/* the reparse point: the 0x38 row grows, the 0xC0 row comes */
	KUNIT_ASSERT_EQ(test, refs_wtree_update(&h->wt, k[0], klen[0], v,
						vlen[0], 0), 0);
	KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, k[2], klen[2], v,
						vlen[2], 0), 0);
	e = h->wt.emb;
	KUNIT_ASSERT_NOT_NULL(test, e);
	KUNIT_EXPECT_EQ(test, h->wt.emb_len, 640);
	KUNIT_EXPECT_EQ(test, refs_le64(e + 0x18), two ? 1 : 0);
	KUNIT_EXPECT_EQ(test, refs_le64(e + 0x20), 3);
	shp_get(test, h, s);
	if (!two) {
		KUNIT_EXPECT_EQ(test, s->rlevel, 0);
		KUNIT_EXPECT_EQ(test, s->rrows, 3);
		KUNIT_EXPECT_EQ(test, r12_free(e, h->wt.emb_len),
				96 - 8 - 16 - 16 - ((rv + 7) & ~7U) - 4);
		goto out;
	}
	KUNIT_EXPECT_EQ(test, s->rlevel, 1);
	KUNIT_EXPECT_EQ(test, s->rflags, 0x03);
	KUNIT_EXPECT_EQ(test, s->rrows, 1);
	KUNIT_EXPECT_EQ(test, r12_free(e, h->wt.emb_len), 364);
	KUNIT_ASSERT_EQ(test, s->nleaves, 1);
	KUNIT_EXPECT_EQ(test, s->lf[0].rows, 3);
	KUNIT_EXPECT_EQ(test, s->lf[0].flags, 0);
	e = h->wt.emb + refs_le32(h->wt.emb);
	row = e + 0x28;
	KUNIT_EXPECT_EQ(test, refs_le32(row), 64);
	KUNIT_EXPECT_EQ(test, refs_le16(row + 6), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(row + 8), 0x2);
	KUNIT_EXPECT_EQ(test, refs_le16(row + 0x0C), 48);
	KUNIT_ASSERT_EQ(test, refs_dev_read(h->dev, refs_le64(row +
				refs_le16(row + 0x0A)) * h->v.cluster_size,
				pg, R10_PAGE), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(pg + 0x48), TID);
out:
	eh_close(h);
	refs_free(pg);
	refs_free(s);
	refs_free(h);
}

/* F-WR-134 R-12: 0xC0 values 44 (one level), 60 and 68 (two-level) */
static void wemb_rp_r12(struct kunit *test)
{
	static const u32 rv[] = { 28, 44, 60, 68 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(rv); i++)
		r12_folder(test, rv[i]);
}

/*
 * F-WR-118 on 3.4 and 3.7 (the fixed 376-byte root): 7 rows in the root,
 * the 8th moves all to one leaf; a 16 KiB leaf holds 580, the 581st splits
 * it 248 / 333 with delta keys and the left page's last VCN as separator;
 * 828 extents are two leaves under the root, 829 three under an inner page
 * (level 2); 1,000 leave 248, 248, 504
 */
static void wemb_wr118_34_37(struct kunit *test)
{
	static const u32 at[] = { 7, 8, 580, 581, 828, 829, 1000 };
	unsigned int lay;

	for (lay = 0; lay < 2; lay++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		struct shp *s = refs_zalloc(sizeof(*s));
		struct refs_wext_geom g;
		u32 n = 0, k;

		KUNIT_ASSERT_TRUE(test, h && s);
		wr118_open(test, h, lay, &g);
		KUNIT_EXPECT_EQ(test, h->wt.emb_cap, 376);
		for (k = 0; k < ARRAY_SIZE(at); k++) {
			while (n < at[k])
				wr118_add(test, h, &g, n++);
			KUNIT_EXPECT_EQ(test, h->wt.emb_len, 376);
			wr118_read(test, h, n);
			shp_get(test, h, s);
			switch (n) {
			case 7:
				KUNIT_EXPECT_EQ(test, s->rlevel, 0);
				KUNIT_EXPECT_EQ(test, s->rflags, 0x06);
				KUNIT_EXPECT_EQ(test, s->rrows, 7);
				KUNIT_EXPECT_EQ(test, s->rhigh[0], 0xFFFF);
				KUNIT_EXPECT_EQ(test, h->wt.pages_below, 0);
				break;
			case 8:
			case 580:
				KUNIT_EXPECT_EQ(test, s->rlevel, 1);
				KUNIT_EXPECT_EQ(test, s->rflags, 0x07);
				KUNIT_EXPECT_EQ(test, s->rrows, 1);
				KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
				KUNIT_ASSERT_EQ(test, s->nleaves, 1);
				KUNIT_EXPECT_EQ(test, s->lf[0].rows, n);
				KUNIT_EXPECT_EQ(test, s->lf[0].flags, 0x04);
				if (n == 580)
					KUNIT_EXPECT_EQ(test, s->lf[0].free, 16);
				break;
			case 581:
			case 828:
				KUNIT_EXPECT_EQ(test, s->rlevel, 1);
				KUNIT_EXPECT_EQ(test, s->rflags, 0x07);
				KUNIT_EXPECT_EQ(test, s->rrows, 2);
				KUNIT_EXPECT_EQ(test, s->rhigh[0], 0xFFFF);
				KUNIT_EXPECT_EQ(test, h->wt.pages_below, 2);
				KUNIT_EXPECT_EQ(test, s->sep[0], 0xF70);
				wr118_leaves(test, s, 2, n - 248, false);
				break;
			default:
				/* 829 and 1,000: an inner page under the root */
				KUNIT_EXPECT_EQ(test, s->rlevel, 2);
				KUNIT_EXPECT_EQ(test, s->rflags, 0x07);
				KUNIT_EXPECT_EQ(test, s->rrows, 1);
				KUNIT_EXPECT_EQ(test, s->ninner, 1);
				KUNIT_EXPECT_EQ(test, s->iflags, 0x05);
				KUNIT_EXPECT_EQ(test, s->irows, 3);
				KUNIT_EXPECT_EQ(test, h->wt.pages_below, 4);
				wr118_leaves(test, s, 3, n - 496, false);
				break;
			}
		}
		/*
		 * the last run of the second leaf grows into the hole behind
		 * it: its separator (in the inner page) follows to the run's
		 * last VCN, every VCN of the run leads to it (F-BTREE-063)
		 */
		wr118_grow(test, h, &g, 495, 6);
		wr118_read(test, h, n);
		shp_get(test, h, s);
		KUNIT_EXPECT_EQ(test, s->sep[1], 16 * 495 + 5);
		KUNIT_EXPECT_EQ(test, s->sep[0], 0xF70);
		KUNIT_EXPECT_EQ(test, wr118_find(test, h, 16 * 495 + 5), 16 * 495);
		KUNIT_EXPECT_EQ(test, wr118_find(test, h, 16 * 495 + 6), 16 * 495);
		KUNIT_EXPECT_EQ(test, wr118_find(test, h, 16 * 496), 16 * 496);
		KUNIT_EXPECT_FALSE(test, h->wt.failed);
		eh_close(h);

		/*
		 * the same with the separator in the root (581 extents): the
		 * right leaf is not rewritten and keeps its base, which the
		 * page holds itself (F-BTREE-060)
		 */
		wr118_open(test, h, lay, &g);
		for (n = 0; n < 581; n++)
			wr118_add(test, h, &g, n);
		wr118_grow(test, h, &g, 247, 3);
		wr118_read(test, h, n);
		shp_get(test, h, s);
		KUNIT_EXPECT_EQ(test, s->rrows, 2);
		KUNIT_EXPECT_EQ(test, s->sep[0], 0xF72);
		KUNIT_EXPECT_EQ(test, s->lf[0].rows, 248);
		KUNIT_EXPECT_EQ(test, s->lf[1].base, 0xF70);
		KUNIT_EXPECT_EQ(test, wr118_find(test, h, 0xF72), 0xF70);
		KUNIT_EXPECT_EQ(test, wr118_find(test, h, 0xF73), 0xF70);
		KUNIT_EXPECT_EQ(test, wr118_find(test, h, 0xF80), 0xF80);
		KUNIT_EXPECT_FALSE(test, h->wt.failed);
		eh_close(h);
		refs_free(h);
		refs_free(s);
	}
}

/*
 * F-WR-118 on 3.14 (root fit to size): delta keys in the root at once, 138
 * rows in 4,040 bytes, the 139th moves all to one leaf (0x0C) and the root
 * to 248 bytes; with two children the root has delta keys with base = the
 * separator's VCN - 1 (0xF6F) and is 328 bytes; 39 children: 3,440 bytes,
 * no delta keys; 46 children (11,740 extents) 4,024 bytes, the 47th leaf
 * (11,741) moves the rows to an inner page, level 2, 48 pages below
 */
static void wemb_wr118_314(struct kunit *test)
{
	static const u32 at[] = { 138, 139, 581, 10000, 11740, 11741 };
	struct eh *h = refs_zalloc(sizeof(*h));
	struct shp *s = refs_zalloc(sizeof(*s));
	struct refs_wext_geom g;
	u32 n = 0, k;

	KUNIT_ASSERT_TRUE(test, h && s);
	wr118_open(test, h, 2, &g);
	for (k = 0; k < ARRAY_SIZE(at); k++) {
		while (n < at[k])
			wr118_add(test, h, &g, n++);
		wr118_read(test, h, n);
		shp_get(test, h, s);
		switch (n) {
		case 138:
			KUNIT_EXPECT_EQ(test, s->rlevel, 0);
			KUNIT_EXPECT_EQ(test, s->rflags, 0x0E);
			KUNIT_EXPECT_EQ(test, s->rbase, 0);
			KUNIT_EXPECT_EQ(test, s->rhigh[1], 16);
			KUNIT_EXPECT_EQ(test, h->wt.emb_len, 4040);
			break;
		case 139:
			KUNIT_EXPECT_EQ(test, s->rlevel, 1);
			KUNIT_EXPECT_EQ(test, s->rflags, 0x07);
			KUNIT_EXPECT_EQ(test, s->rrows, 1);
			KUNIT_EXPECT_EQ(test, h->wt.emb_len, 248);
			wr118_leaves(test, s, 1, 139, true);
			break;
		case 581:
			KUNIT_EXPECT_EQ(test, s->rflags, 0x0F);
			KUNIT_EXPECT_EQ(test, s->rbase, 0xF6F);
			KUNIT_EXPECT_EQ(test, s->rhigh[0], 1);
			KUNIT_EXPECT_EQ(test, s->rhigh[1], 0xFFFF);
			KUNIT_EXPECT_EQ(test, h->wt.emb_len, 328);
			wr118_leaves(test, s, 2, 333, true);
			break;
		case 10000:
			KUNIT_EXPECT_EQ(test, s->rlevel, 1);
			KUNIT_EXPECT_EQ(test, s->rflags, 0x07);
			KUNIT_EXPECT_EQ(test, s->rrows, 39);
			KUNIT_EXPECT_EQ(test, h->wt.emb_len, 3440);
			wr118_leaves(test, s, 39, 10000 - 38 * 248, true);
			break;
		case 11740:
			KUNIT_EXPECT_EQ(test, s->rlevel, 1);
			KUNIT_EXPECT_EQ(test, s->rrows, 46);
			KUNIT_EXPECT_EQ(test, h->wt.emb_len, 4024);
			wr118_leaves(test, s, 46, 11740 - 45 * 248, true);
			break;
		default:
			KUNIT_EXPECT_EQ(test, s->rlevel, 2);
			KUNIT_EXPECT_EQ(test, s->rflags, 0x07);
			KUNIT_EXPECT_EQ(test, s->rrows, 1);
			KUNIT_EXPECT_EQ(test, h->wt.emb_len, 248);
			KUNIT_EXPECT_EQ(test, s->ninner, 1);
			KUNIT_EXPECT_EQ(test, s->iflags, 0x05);
			KUNIT_EXPECT_EQ(test, s->irows, 47);
			KUNIT_EXPECT_EQ(test, h->wt.pages_below, 48);
			wr118_leaves(test, s, 47, 333, true);
			break;
		}
	}
	/*
	 * the first leaf's last run grows into the hole behind it: on 3.14
	 * the delete half merges the leaf with its neighbour (247 + 248 rows
	 * fit one page, F-WR-050) and the run goes into the merged leaf
	 */
	wr118_grow(test, h, &g, 247, 3);
	wr118_read(test, h, n);
	shp_get(test, h, s);
	KUNIT_EXPECT_EQ(test, s->nleaves, 46);
	KUNIT_EXPECT_EQ(test, s->lf[0].rows, 496);
	KUNIT_EXPECT_EQ(test, s->sep[0], 16 * 495);
	KUNIT_EXPECT_EQ(test, s->lf[1].base, 16 * 495);
	KUNIT_EXPECT_EQ(test, wr118_find(test, h, 0xF72), 0xF70);
	KUNIT_EXPECT_EQ(test, wr118_find(test, h, 0xF73), 0xF70);
	KUNIT_EXPECT_EQ(test, wr118_find(test, h, 0xF80), 0xF80);
	KUNIT_EXPECT_FALSE(test, h->wt.failed);
	eh_close(h);
	refs_free(h);
	refs_free(s);
}

/* Rows read back one VCN apart from 0 (wemb_wr118_dense()) */
static int dense_row(void *ctx, const struct refs_row *row)
{
	struct wr118_rd *c = ctx;

	if (row->key_len != 12 || refs_le64(row->key) != c->next ||
	    refs_le32(row->key + 8) != 1)
		c->bad++;
	c->next++;
	return 0;
}

/*
 * 3.14, dense VCNs (one-cluster runs one VCN apart, as a sparse restore's
 * 0x40 rows): at 11,741 rows the inner page under the root takes delta
 * keys, node flags 0x0D, base = its first key less one, as Windows' inner
 * pages (F-FEAT-076 (b), F-FEAT-079 (c)); wemb_wr118_314 keeps 0x05 where
 * the VCNs are too far apart. Every row reads back.
 */
static void wemb_wr118_dense(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	struct shp *s = refs_zalloc(sizeof(*s));
	struct refs_wext_geom g;
	struct wr118_rd c = {};
	struct refs_tree t;
	u8 row[0x18 + 64];
	u32 n, len;

	KUNIT_ASSERT_TRUE(test, h && s);
	wr118_open(test, h, 2, &g);
	for (n = 0; n < 11741; n++) {
		struct refs_wext e = { .vcn = n, .n = 1,
				       .vlcn = 0x100000 + 2 * (u64)n,
				       .flags = REFS_WEXT_WRITTEN };

		KUNIT_ASSERT_EQ(test, refs_wext_row_build(&g, &e, row,
							  sizeof(row), &len),
				0);
		KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h->wt, row + 0x0C, 12,
							row, len, e.flags), 0);
		st_commit(h);
	}
	st_commit(h);
	eh_view(h, &t);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, dense_row, &c, NULL), 0);
	KUNIT_EXPECT_EQ(test, c.next, 11741);
	KUNIT_EXPECT_EQ(test, c.bad, 0);
	shp_get(test, h, s);
	KUNIT_EXPECT_EQ(test, s->rlevel, 2);
	KUNIT_EXPECT_EQ(test, s->rrows, 1);
	KUNIT_EXPECT_EQ(test, s->ninner, 1);
	KUNIT_EXPECT_EQ(test, s->irows, 47);
	KUNIT_EXPECT_EQ(test, s->iflags, 0x0D);
	/* the first key of the inner page: the first leaf's last VCN */
	KUNIT_EXPECT_EQ(test, s->ibase, 247 - 1);
	KUNIT_EXPECT_FALSE(test, h->wt.failed);
	eh_close(h);
	refs_free(h);
	refs_free(s);
}

/*
 * The bulk builder (refs_wres_table()) and the tree writer make the same
 * level-0 root for the same extents: flags, base key and key index (0x06
 * and 0xFFFF on 3.4 and 3.7, 0x0E and delta keys with base 0 on 3.14,
 * F-WR-118); the bulk builder stops where the tree writer moves the rows
 */
static void wemb_wr118_bulk_same(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < 3; lay++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		u8 *out = refs_zalloc(REFS_WREC_MAX);
		u32 last = lay == 2 ? 138 : 7, n, i, len;
		struct refs_wext_geom g;
		struct refs_wext_map m;
		int ret = 0;

		KUNIT_ASSERT_TRUE(test, h && out);
		wr118_open(test, h, lay, &g);
		refs_wext_init(&m, &g);
		for (n = 1; n <= last + 1; n++) {
			struct refs_wext e = { .vcn = 16 * (u64)(n - 1), .n = 1,
					       .vlcn = 0x100000 + 16 * (u64)(n - 1),
					       .flags = REFS_WEXT_WRITTEN };
			struct refs_page *a = refs_zalloc(sizeof(*a));
			struct refs_page *b = refs_zalloc(sizeof(*b));
			struct refs_tree t;

			KUNIT_ASSERT_TRUE(test, a && b);
			KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
			ret = refs_wres_table(&h->v, &m, (e.vcn + 1) * 4096,
					      false, false, out, REFS_WREC_MAX,
					      &len);
			if (n > last) {
				KUNIT_EXPECT_EQ(test, ret, -E2BIG);
				refs_free(a);
				refs_free(b);
				break;
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			wr118_add(test, h, &g, n - 1);
			eh_view(h, &t);
			KUNIT_ASSERT_EQ(test, refs_node_embedded(a, out, len, TID,
								 REFS_PAGE_COMPACT),
					0);
			KUNIT_ASSERT_EQ(test, refs_node_embedded(b, t.emb,
								 t.emb_len, TID,
								 REFS_PAGE_COMPACT),
					0);
			KUNIT_EXPECT_EQ(test, len, t.emb_len);
			KUNIT_EXPECT_EQ(test, a->node_flags, b->node_flags);
			KUNIT_EXPECT_EQ(test, a->node_flags, lay == 2 ? 0x0E : 0x06);
			KUNIT_EXPECT_EQ(test, refs_le64(a->data + a->ihdr + 0x18),
					refs_le64(b->data + b->ihdr + 0x18));
			KUNIT_ASSERT_EQ(test, a->nrows, n);
			KUNIT_ASSERT_EQ(test, b->nrows, n);
			for (i = 0; i < n; i++)
				KUNIT_EXPECT_EQ(test, shp_high(a, i),
						shp_high(b, i));
			refs_page_put(a);
			refs_page_put(b);
		}
		/* the tree writer moves the rows at the same count */
		KUNIT_EXPECT_EQ(test, h->wt.pages_below, 0);
		wr118_add(test, h, &g, last);
		KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
		refs_wext_free(&m);
		eh_close(h);
		refs_free(h);
		refs_free(out);
	}
}

/*
 * 3.1 and 3.2 (spec 046, F-WR-087 byte map and "Record header words and
 * growth"; F-WR-131 W-3a): a 0x110 record of 400 bytes never keeps a row
 * in its root: the first row goes to a leaf page below a one-row root
 * (level 1, flags 0x3, the empty-key row 0x40 bytes at +0xD0 with flag
 * 0x2, the key index entry 0xFFFF0028 at +0x18C, +0x18 = 1, +0x20 = the
 * rows); at the first split the root holds two rows (the left leaf's last
 * key, then the empty key with flag 0x2), from the third leaf on one
 * row over an index page (level 2), and past that index page level 3
 * (wemb_31_record_levels()). A refusal comes before any page is put: the
 * handle stays usable
 */
static u32 emb_rows(const u8 *e)
{
	return refs_le32(e + refs_le32(e) + REFS_IHDR_ROW_COUNT_OFF);
}

static u8 emb_level(const u8 *e)
{
	return e[refs_le32(e) + REFS_IHDR_LEVEL_OFF];
}

static void wemb_31_record_leaf(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	u32 i, inuse, npend, refused = 0, lv;
	bool two = false, index = false;
	u8 k[16], v[VLEN];
	const u8 *e;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, h);
	eh_open(test, h, 3, 0x110);
	KUNIT_EXPECT_EQ(test, h->wt.emb_cap, 400);
	KUNIT_EXPECT_TRUE(test, h->wt.flags & REFS_WTREE_EMB_LEAF);
	KUNIT_ASSERT_EQ(test, eh_insert(h, 7), 0);
	eh_check(test, h);
	e = h->wt.emb;
	KUNIT_ASSERT_EQ(test, h->wt.emb_len, 400);
	KUNIT_EXPECT_EQ(test, refs_le32(e), 0xA8);
	KUNIT_EXPECT_EQ(test, refs_le32(e + 0x0C), 0x110);
	KUNIT_EXPECT_EQ(test, refs_le64(e + 0x18), 1);
	KUNIT_EXPECT_EQ(test, refs_le64(e + 0x20), 1);
	KUNIT_EXPECT_EQ(test, e[0xA8 + REFS_IHDR_LEVEL_OFF], 1);
	KUNIT_EXPECT_EQ(test, refs_le32(e + 0xD0), 0x40);
	KUNIT_EXPECT_EQ(test, refs_le32(e + 0x18C), 0xFFFF0028U);
	for (i = 8; i < 3000 && !refused && (!index || i % 128); i++) {
		inuse = h->inuse;
		npend = h->npend;
		mkkey(i, k);
		mkval(i, 0, v);
		ret = refs_wtree_insert(&h->wt, k, 16, v, VLEN, 0);
		if (ret == -EOPNOTSUPP) {
			refused = i;
			/* nothing put, nothing freed, the handle not failed */
			KUNIT_EXPECT_EQ(test, h->inuse, inuse);
			KUNIT_EXPECT_EQ(test, h->npend, npend);
			KUNIT_EXPECT_FALSE(test, h->wt.failed);
			break;
		}
		KUNIT_ASSERT_EQ(test, ret, 0);
		h->m[h->nm++] = i;
		e = h->wt.emb;
		lv = e[0xA8 + REFS_IHDR_LEVEL_OFF];
		/* the root's forms (F-WR-131 W-3a) */
		KUNIT_ASSERT_TRUE(test, lv == 1 || lv == 2);
		KUNIT_ASSERT_TRUE(test, emb_rows(e) <= (lv == 1 ? 2U : 1U));
		if (lv == 1 && emb_rows(e) == 2)
			two = true;
		if (lv == 2)
			index = true;
		KUNIT_ASSERT_FALSE(test, index && lv == 1);
		if (i % 97 == 0)
			eh_check(test, h);
	}
	KUNIT_EXPECT_TRUE(test, two);
	KUNIT_EXPECT_TRUE(test, index);
	eh_check(test, h);
	/* deletes keep the rows below the root (no row comes back up) */
	for (i = 0; i < 40 && h->nm > 1; i++)
		KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[h->nm - 1]), 0);
	eh_check(test, h);
	KUNIT_EXPECT_TRUE(test, h->wt.emb[0xA8 + REFS_IHDR_LEVEL_OFF] >= 1);
	eh_close(h);
	refs_free(h);
}

/*
 * F-WR-131 W-3a: a full record leaf splits by bytes, the left page keeps
 * the first existing rows up to about half their bytes, the rest and the
 * new row go right (refs_wsplit_half_old(); the fit of Windows' three
 * splits: 2,000-byte streams k = 8 left the data row and three, k = 11
 * leaves of 4, 3 and 5)
 */
static void wemb_31_half_old(struct kunit *test)
{
	struct refs_wnode *n = refs_zalloc(sizeof(*n));
	static const u32 sizes[8] = { 384, 2112, 2112, 2112, 2112, 2112, 2112,
				      2112 };
	u32 left = 0, i;

	KUNIT_ASSERT_NOT_NULL(test, n);
	n->rows = refs_zalloc(8 * sizeof(*n->rows));
	KUNIT_ASSERT_NOT_NULL(test, n->rows);
	n->space = 16384 - 0x80;
	for (i = 0; i < 8; i++) {
		n->rows[i].size = sizes[i];
		n->used += sizes[i] + REFS_WNODE_SLOT;
	}
	n->nrows = 8;
	/* the data row and st01..st07, st08 new at the end: 4 rows left */
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_old(n, 8, 2112, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 4U);
	/* seven equal rows, the eighth new: 3 left (the shorter on a tie) */
	n->rows[0].size = 2112;
	n->nrows = 7;
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_old(n, 7, 2112, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 3U);
	/* the new row inside the left part counts there */
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_old(n, 1, 2112, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 4U);
	n->nrows = 1;
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_old(n, 1, 2112, &left),
			-EINVAL);
	refs_free(n->rows);
	refs_free(n);
}

/*
 * F-WR-132 (b): a full 3.1/3.2 record index page splits by bytes as the
 * leaves do (refs_wsplit_half_index(), the free choice the facts leave):
 * the prefix nearest to half of all bytes, the shorter on a tie, one row
 * at least on each side
 */
static void wemb_31_half_index(struct kunit *test)
{
	struct refs_wnode *n = refs_zalloc(sizeof(*n));
	u32 left = 0, i;

	KUNIT_ASSERT_NOT_NULL(test, n);
	n->rows = refs_zalloc(9 * sizeof(*n->rows));
	KUNIT_ASSERT_NOT_NULL(test, n->rows);
	n->space = 16384 - 0x80;
	n->level = 1;
	for (i = 0; i < 9; i++) {
		n->rows[i].size = 72;
		n->used += 72 + REFS_WNODE_SLOT;
	}
	n->nrows = 8;
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_index(n, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 4U);
	/* nine equal rows: four left (the shorter on a tie) */
	n->nrows = 9;
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_index(n, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 4U);
	/* a long first row: it stays alone on the left */
	n->rows[0].size = 600;
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_index(n, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 1U);
	n->nrows = 1;
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_index(n, &left), -EINVAL);
	n->nrows = 9;
	n->level = 0;
	KUNIT_EXPECT_EQ(test, refs_wsplit_half_index(n, &left), -EINVAL);
	refs_free(n->rows);
	refs_free(n);
}

/* The level-2 index page of a level 3 record tree (F-WR-132 (b)) */
static void lv2_check(struct kunit *test, struct eh *h)
{
	struct refs_page *root = NULL, *p2 = NULL, *p1 = NULL;
	struct refs_pageref ref;
	struct refs_row row, last;
	struct refs_tree t;
	u32 i;

	st_commit(h);
	eh_view(h, &t);
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &root), 0);
	KUNIT_EXPECT_EQ(test, root->level, 3);
	KUNIT_EXPECT_EQ(test, root->node_flags, 0x3);
	KUNIT_ASSERT_EQ(test, root->nrows, 1U);
	refs_page_row(root, 0, &row);
	KUNIT_EXPECT_EQ(test, row.key_len, 0);
	KUNIT_EXPECT_EQ(test, row.flags, REFS_ROW_FLAG_LAST);
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(row.val, row.val_len,
						 REFS_REF_ROW_SIZE,
						 h->v.clusters_per_page, &ref),
			0);
	KUNIT_ASSERT_EQ(test, refs_page_read(&h->pc, NULL, &ref, TID,
					     refs_tree_page_flags(&t), &p2), 0);
	KUNIT_EXPECT_EQ(test, p2->level, 2);
	KUNIT_EXPECT_EQ(test, p2->node_flags, 0x1);
	KUNIT_EXPECT_GE(test, p2->nrows, 2U);
	for (i = 0; i < p2->nrows; i++) {
		refs_page_row(p2, i, &row);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(row.val, row.val_len,
							 REFS_REF_ROW_SIZE,
							 h->v.clusters_per_page,
							 &ref), 0);
		KUNIT_ASSERT_EQ(test, refs_page_read(&h->pc, NULL, &ref, TID,
						     refs_tree_page_flags(&t),
						     &p1), 0);
		KUNIT_EXPECT_EQ(test, p1->level, 1);
		KUNIT_EXPECT_EQ(test, p1->node_flags, 0x1);
		refs_page_row(p1, p1->nrows - 1, &last);
		KUNIT_EXPECT_EQ(test, last.flags, REFS_ROW_FLAG_LAST);
		if (i + 1 < p2->nrows) {
			/* keyed by the child's last key, which it keeps */
			KUNIT_EXPECT_EQ(test, row.flags, 0);
			KUNIT_EXPECT_EQ(test, row.key_len, last.key_len);
			KUNIT_EXPECT_EQ(test, memcmp(row.key, last.key,
						     row.key_len), 0);
		} else {
			KUNIT_EXPECT_EQ(test, row.flags, REFS_ROW_FLAG_LAST);
			KUNIT_EXPECT_EQ(test, row.key_len, 0);
			KUNIT_EXPECT_EQ(test, last.key_len, 0);
		}
		refs_page_put(p1);
	}
	refs_page_put(p2);
	refs_page_put(root);
}

/*
 * F-WR-132 (b): a 3.1/3.2 record tree past one index page. Rows of 2,000
 * bytes (a few per leaf) in key order: the root holds two rows only at
 * level 1 and one row above it; when the level-1 index page splits, the
 * tree grows to level 3, a root of one row over one level-2 index page
 * over the level-1 pages (lv2_check()). Deletes in a scattered order leave
 * a valid tree.
 */
static void wemb_31_record_levels(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	u32 i, lv, at3 = 0;

	KUNIT_ASSERT_NOT_NULL(test, h);
	eh_open(test, h, 3, 0x110);
	h->vlen = 2000;
	for (i = 1; i < 1600 && (!at3 || i < at3 + 200); i++) {
		KUNIT_ASSERT_EQ(test, eh_insert(h, i), 0);
		lv = emb_level(h->wt.emb);
		KUNIT_ASSERT_TRUE(test, lv >= 1 && lv <= 3);
		KUNIT_ASSERT_TRUE(test, emb_rows(h->wt.emb) <=
				  (lv == 1 ? 2U : 1U));
		KUNIT_ASSERT_FALSE(test, at3 && lv != 3);
		if (lv == 3 && !at3) {
			at3 = i;
			eh_check(test, h);
			lv2_check(test, h);
		}
		if (i % 157 == 0)
			eh_check(test, h);
	}
	KUNIT_ASSERT_NE(test, at3, 0U);
	eh_check(test, h);
	lv2_check(test, h);
	/* a scattered delete order: every seventh key first, then the rest */
	for (i = 0; i < h->nm;) {
		if (h->m[i] % 7) {
			i++;
			continue;
		}
		KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[i]), 0);
	}
	eh_check(test, h);
	while (h->nm) {
		KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[h->nm / 2]), 0);
		lv = emb_level(h->wt.emb);
		KUNIT_ASSERT_TRUE(test, lv <= 3);
		KUNIT_ASSERT_TRUE(test, emb_rows(h->wt.emb) <=
				  (lv == 1 ? 2U : 1U));
		if (h->nm % 101 == 0)
			eh_check(test, h);
	}
	eh_check(test, h);
	eh_close(h);
	refs_free(h);
}

/* Per level of a record tree: its pages, and the first key of each leaf */
struct wshape {
	u32 root_level;
	u32 root_rows;
	u32 pages[4];
	u32 top_rows;		/* rows of the one page below the root */
	u64 first[MAXM];	/* first key of each leaf, in key order */
	u32 nleaf;
};

static void ws_walk(struct kunit *test, struct eh *h, const struct refs_tree *t,
		    const struct refs_pageref *ref, struct wshape *s,
		    bool top)
{
	struct refs_page *p = NULL;
	struct refs_pageref cref;
	struct refs_row row;
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_page_read(&h->pc, NULL, ref, TID,
					     refs_tree_page_flags(t), &p), 0);
	KUNIT_ASSERT_TRUE(test, p->level < 4);
	s->pages[p->level]++;
	if (top)
		s->top_rows = p->nrows;
	if (!p->level) {
		refs_page_row(p, 0, &row);
		if (p->nrows && s->nleaf < MAXM)
			s->first[s->nleaf++] = refs_le64(row.key);
		refs_page_put(p);
		return;
	}
	for (i = 0; i < p->nrows; i++) {
		refs_page_row(p, i, &row);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(row.val, row.val_len,
							 REFS_REF_ROW_SIZE,
							 h->v.clusters_per_page,
							 &cref), 0);
		ws_walk(test, h, t, &cref, s, false);
	}
	refs_page_put(p);
}

static void ws_get(struct kunit *test, struct eh *h, struct wshape *s)
{
	struct refs_page *root = NULL;
	struct refs_pageref ref;
	struct refs_row row;
	struct refs_tree t;
	u32 i;

	memset(s, 0, sizeof(*s));
	st_commit(h);
	eh_view(h, &t);
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &root), 0);
	s->root_level = root->level;
	s->root_rows = root->nrows;
	for (i = 0; i < root->nrows; i++) {
		refs_page_row(root, i, &row);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(row.val, row.val_len,
							 REFS_REF_ROW_SIZE,
							 h->v.clusters_per_page,
							 &ref), 0);
		ws_walk(test, h, &t, &ref, s, root->nrows == 1);
	}
	refs_page_put(root);
}

/* Leaves of @s that still hold a key of the model (none split) */
static u32 ws_live(const struct eh *h, const struct wshape *s)
{
	u32 i, j = 0, n = 0;

	for (i = 0; i < s->nleaf; i++) {
		u64 hi = i + 1 < s->nleaf ? s->first[i + 1] : U64_MAX;

		while (j < h->nm && h->m[j] < s->first[i])
			j++;
		if (j < h->nm && h->m[j] < hi)
			n++;
	}
	return n;
}

/*
 * W-15 (a) (EXP-865 Server 2016, EXP-866 Windows 10 1703): deletes from a
 * 3.1/3.2 record tree of level 3, from the end and from the start. Emptied
 * leaves are freed, a leaf merges with a neighbour only when both take at
 * most three quarters of a page (so never more leaves than the original
 * ones that still hold a row, and no two neighbours that would fit that
 * share); an index page below a one-row root that is left with one child
 * goes and the root's level drops, down to level 1 with one row over a
 * single leaf (never back into the record); a page below the root with
 * two rows stays (no two-row root again); the level-1 pages that fit one
 * page become one (Windows' 75-row page after deletes from the end).
 * +0x18 (the pages below the root) follows exactly. The forms against
 * Windows' own: tests/review/s046-w15-delete.sh.
 */
static void wemb_31_record_fold(struct kunit *test)
{
	struct wshape *s0 = refs_zalloc(sizeof(*s0));
	struct wshape *s = refs_zalloc(sizeof(*s));
	u32 order;

	KUNIT_ASSERT_TRUE(test, s0 && s);
	for (order = 0; order < 2; order++) {
		struct eh *h = refs_zalloc(sizeof(*h));
		u32 i, at3 = 0, half = 0, n0;

		KUNIT_ASSERT_NOT_NULL(test, h);
		eh_open(test, h, 3, 0x110);
		h->vlen = 2000;
		for (i = 1; i < 1600 && (!at3 || i < at3 + 200); i++) {
			KUNIT_ASSERT_EQ(test, eh_insert(h, i), 0);
			if (!at3 && emb_level(h->wt.emb) == 3)
				at3 = i;
		}
		KUNIT_ASSERT_NE(test, at3, 0U);
		ws_get(test, h, s0);
		KUNIT_ASSERT_EQ(test, s0->root_level, 3U);
		KUNIT_ASSERT_TRUE(test, s0->pages[1] >= 2);
		n0 = h->nm;
		while (h->nm > 1) {
			KUNIT_ASSERT_EQ(test, eh_delete(h, h->m[order ? 0 :
								  h->nm - 1]),
					0);
			if (h->nm % 37 && h->nm > 8)
				continue;
			ws_get(test, h, s);
			/* never two rows in a root above level 1, no pair again */
			KUNIT_EXPECT_LE(test, s->root_rows, 1U);
			KUNIT_EXPECT_GE(test, s->root_level, 1U);
			/* the page below a one-row root above level 1: 2 rows */
			if (s->root_level >= 2)
				KUNIT_EXPECT_GE(test, s->top_rows, 2U);
			/* leaves: freed when empty, merged only below 3/4 */
			KUNIT_EXPECT_LE(test, s->pages[0], ws_live(h, s0));
			KUNIT_EXPECT_EQ(test, (u64)s->pages[0] + s->pages[1] +
					s->pages[2], h->wt.pages_below);
			if (!half && h->nm <= n0 / 2) {
				/* the level-1 pages fit one: one page, root 2 */
				half = h->nm;
				KUNIT_EXPECT_EQ(test, s->pages[1], 1U);
				KUNIT_EXPECT_EQ(test, s->pages[2], 0U);
				KUNIT_EXPECT_EQ(test, s->root_level, 2U);
			}
			if (h->nm % 111 == 0)
				eh_check(test, h);
		}
		eh_check(test, h);
		ws_get(test, h, s);
		/* one row left (the data row of a record without streams) */
		KUNIT_EXPECT_EQ(test, s->root_level, 1U);
		KUNIT_EXPECT_EQ(test, s->root_rows, 1U);
		KUNIT_EXPECT_EQ(test, s->pages[0], 1U);
		KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1ULL);
		eh_close(h);
		refs_free(h);
	}
	refs_free(s0);
	refs_free(s);
}

/*
 * 3.1 and 3.2, F-WR-131 W-3b: a 0x120 root holds at most 5 extent rows
 * (level 0, node flags 0x6), the 6th moves them to one leaf below a
 * one-row root; the leaf may split, and the root then holds one row over an index page (level 2),
 * never a second reference
 */
static void wemb_31_stream_forms(struct kunit *test)
{
	struct eh *h = refs_zalloc(sizeof(*h));
	u32 i, lv;

	KUNIT_ASSERT_NOT_NULL(test, h);
	eh_open(test, h, 3, 0x120);
	KUNIT_EXPECT_TRUE(test, h->wt.flags & REFS_WTREE_EMB_S31);
	/* level 0: at most 5 rows (fewer when they fill the value) */
	for (i = 0; !emb_level(h->wt.emb ? h->wt.emb : h->t.emb); i++) {
		KUNIT_ASSERT_TRUE(test, i <= REFS_WTREE_ROOT_MAX_S31);
		KUNIT_ASSERT_EQ(test, eh_insert(h, 100 + 3 * i), 0);
		if (!emb_level(h->wt.emb))
			KUNIT_ASSERT_TRUE(test, emb_rows(h->wt.emb) <=
					  REFS_WTREE_ROOT_MAX_S31);
	}
	KUNIT_EXPECT_EQ(test, emb_rows(h->wt.emb), 1U);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below, 1);
	eh_check(test, h);
	for (; i < 1500; i++) {
		KUNIT_ASSERT_EQ(test, eh_insert(h, 100 + 3 * i), 0);
		lv = emb_level(h->wt.emb);
		KUNIT_ASSERT_TRUE(test, lv == 1 || lv == 2);
		KUNIT_ASSERT_EQ(test, emb_rows(h->wt.emb), 1U);
		if (i % 101 == 0)
			eh_check(test, h);
	}
	KUNIT_EXPECT_EQ(test, emb_level(h->wt.emb), 2);
	eh_check(test, h);
	eh_close(h);
	refs_free(h);
}

static struct kunit_case refs_wemb_test_cases[] = {
	KUNIT_CASE(wemb_emit_same),
	KUNIT_CASE(wemb_31_record_leaf),
	KUNIT_CASE(wemb_31_half_old),
	KUNIT_CASE(wemb_31_half_index),
	KUNIT_CASE(wemb_31_record_levels),
	KUNIT_CASE(wemb_31_record_fold),
	KUNIT_CASE(wemb_31_stream_forms),
	KUNIT_CASE(wemb_stream_grow),
	KUNIT_CASE(wemb_record_shuffled),
	KUNIT_CASE(wemb_symlink_r10),
	KUNIT_CASE(wemb_rp_r11),
	KUNIT_CASE(wemb_rp_r12),
	KUNIT_CASE(wemb_314_room),
	KUNIT_CASE(wemb_314_multilevel),
	KUNIT_CASE(wemb_update_grow),
	KUNIT_CASE(wemb_extents),
	KUNIT_CASE(wemb_dry_limit),
	KUNIT_CASE(wemb_efs_tree),
	KUNIT_CASE(wemb_314_stream_limit),
	KUNIT_CASE(wemb_314_fit_rule),
	KUNIT_CASE(wemb_wr118_34_37),
	KUNIT_CASE(wemb_wr118_314),
	KUNIT_CASE(wemb_wr118_dense),
	KUNIT_CASE(wemb_wr118_bulk_same),
	{}
};

static struct kunit_suite refs_wemb_test_suite = {
	.name = "refs_wemb",
	.test_cases = refs_wemb_test_cases,
};

kunit_test_suite(refs_wemb_test_suite);
