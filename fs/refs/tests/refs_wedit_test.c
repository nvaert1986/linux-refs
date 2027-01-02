// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wedit_test.c - KUnit tests for insert, update and delete in the B+
 * tree writer (spec 032 part C, T016 to T028). Trees live in a page store
 * in memory that implements struct refs_wtree_ops: pages are built by the
 * page builder, written to a memory device and read back by the reader.
 * A place freed by an edit is reused only after the next commit of the
 * store, as the transaction of spec 030 does. After every operation the
 * tree is read back and compared with an in-memory model, checked by the
 * F-BTREE-062 checker, recounted and checked for leaked pages. Keys and
 * values are invented.
 */
#include <kunit/test.h>

#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_ns.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wbulk.h"
#include "../refs_wsplit.h"
#include "../refs_wpolicy.h"
#include "../refs_wtree.h"
#include "../refs_wver.h"
#include "refs_build.h"
#include "refs_wchk.h"

#define TID		0x22
#define NLAY		6
#define ST_FIRST	8	/* first cluster of the page store */
#define MAXLEAVES	256
#define V1X_NAMES	1000000	/* IDs of WK_V1X from here on are names */

/* Volumes of the store: large enough for the trees of the tests */
static const struct refs_bparams stbp[NLAY] = {
	{ 4, 4096, 8192 }, { 7, 4096, 8192 }, { 14, 4096, 8192 },
	{ 4, 65536, 512 }, { 7, 65536, 512 }, { 14, 65536, 512 },
};

enum wk { WK_OBJ, WK_NAME, WK_KEYED, WK_V1X };
enum order { ORD_IN, ORD_REV, ORD_SHUF, ORD_N };

struct mrow {
	u64 id;
	u32 plen;
	u8 gen;
};

struct wh {
	const struct refs_bparams *bp;
	struct refs_vbr v;
	struct refs_dev *dev;
	struct refs_pctx pc;
	struct refs_pctx pcs;
	/* the page store */
	u8 *used;
	u32 nslots, next, cpp;
	u32 *freel, nfree, *pend, npend;
	u32 inuse, calls, fail_at;
	u64 clock;
	/* the tree */
	enum wk kind;
	u32 schema, namelen;
	u16 *upcase;
	refs_key_cmp cmp;
	const void *cmp_ctx;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wpolicy pol;
	struct refs_pageref root0;
	/* the model */
	struct mrow *m;
	u32 nm, capm;
	u32 vbase, vvar;
	u64 rng;
	u8 *vbuf, *kbuf;
	/* what the last walk saw */
	u32 empties, nleaves, npages, nflag4, nflag8;
	u32 leafrows[MAXLEAVES];
	u8 maxlevel;
	u32 ops, chk_pages;
	bool sparse;
};

/* The upcase table of the tests: ASCII only */
static u16 *upcase_map(struct kunit *test)
{
	u16 *m = refs_alloc(REFS_UPCASE_ENTRIES * sizeof(*m));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, m);
	for (i = 0; i < REFS_UPCASE_ENTRIES; i++)
		m[i] = i;
	for (i = 'a'; i <= 'z'; i++)
		m[i] = i - 0x20;
	return m;
}

/* --- the page store ---------------------------------------------------- */

static u32 st_slot(const struct wh *h, const struct refs_pageref *r)
{
	return (r->lcn[0] - ST_FIRST) / h->cpp;
}

static int st_take(struct wh *h, u32 *slot)
{
	if (h->nfree)
		*slot = h->freel[--h->nfree];
	else if (h->next < h->nslots)
		*slot = h->next++;
	else
		return -ENOSPC;
	h->used[*slot] = 1;
	h->inuse++;
	return 0;
}

static int st_drop(struct wh *h, u32 slot)
{
	if (slot >= h->nslots || !h->used[slot])
		return -EINVAL;
	h->used[slot] = 0;
	h->inuse--;
	h->pend[h->npend++] = slot;
	return 0;
}

/* The commit: freed places become usable */
static void st_commit(struct wh *h)
{
	while (h->npend)
		h->freel[h->nfree++] = h->pend[--h->npend];
}

static int st_put(void *ctx, const struct refs_wnode *n,
		  const struct refs_pageref *old, struct refs_pageref *out)
{
	struct wh *h = ctx;
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 slot, j;
	int ret;

	if (h->fail_at && ++h->calls == h->fail_at)
		return -EIO;
	ret = st_take(h, &slot);
	if (ret)
		return ret;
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
	if (!ret && old)
		ret = st_drop(h, st_slot(h, old));
	return ret;
}

static int st_free(void *ctx, const struct refs_pageref *old)
{
	struct wh *h = ctx;

	if (h->fail_at && ++h->calls == h->fail_at)
		return -EIO;
	return st_drop(h, st_slot(h, old));
}

static const struct refs_wtree_ops st_ops = {
	.put = st_put,
	.free = st_free,
};

/* --- keys, values and the model ---------------------------------------- */

static u16 mkkey(const struct wh *h, u64 id, u8 *k)
{
	u32 i, nl = h->namelen;
	u64 x = id;

	if (h->kind == WK_V1X && id < V1X_NAMES) {
		/*
		 * a 1.x file-ID row (F-V1X-043): @id gives the low word of
		 * the file number first, so rows in the order of @id are not
		 * in the order of the number
		 */
		memset(k, 0, 24);
		refs_put_le16(k, 0x20);
		refs_put_le16(k + 2, 0x8000);
		refs_put_le64(k + 8, 0x701);
		refs_put_le64(k + 16, (id % 5) << 32 | (id / 5 + 1));
		return 24;
	}
	if (h->schema == REFS_WSEP_SCHEMA_RANGE) {
		/* an allocator table: ranges that do not overlap (F-WR-141) */
		refs_put_le64(k, 16 * id);
		refs_put_le64(k + 8, 16);
		return 16;
	}
	if (h->kind != WK_NAME && h->kind != WK_V1X) {
		rb_obj_key(k, id);
		return 16;
	}
	refs_put_le16(k, 0x30);
	refs_put_le16(k + 2, 1);
	/*
	 * short names: the number first, so that two names differ early and
	 * the separators are short; long names: the number last, so that
	 * the separators are as long as the names
	 */
	for (i = 0; i < nl; i++) {
		bool dig = nl <= 16 ? i < 8 : i >= nl - 8;
		u16 u = 'q';

		if (dig) {
			u = '0' + x / 10000000UL % 10;
			x = (x % 10000000UL) * 10;
		}
		refs_put_le16(k + 4 + 2 * i, u);
	}
	return 4 + 2 * nl;
}

static u32 mkval(const struct wh *h, u64 id, u8 gen, u32 plen, u8 *buf)
{
	u32 off = 0, j;

	if (h->kind == WK_KEYED)
		off = mkkey(h, id, buf);
	for (j = 0; j < plen; j++)
		buf[off + j] = (u8)(id * 7 + gen * 13 + j);
	return off + plen;
}

static u32 plen_of(const struct wh *h, u64 id)
{
	return h->vbase + (h->vvar ? (u32)((id * 2654435761UL >> 7) % h->vvar) : 0);
}

static u32 m_find(const struct wh *h, u64 id, bool *found)
{
	u32 lo = 0, hi = h->nm;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (h->m[mid].id < id)
			lo = mid + 1;
		else
			hi = mid;
	}
	*found = lo < h->nm && h->m[lo].id == id;
	return lo;
}

static void m_put(struct kunit *test, struct wh *h, u64 id, u8 gen, u32 plen)
{
	bool found;
	u32 pos = m_find(h, id, &found);

	if (!found) {
		if (h->nm == h->capm) {
			struct mrow *m;

			h->capm = h->capm ? 2 * h->capm : 256;
			m = refs_alloc(h->capm * sizeof(*m));
			KUNIT_ASSERT_NOT_NULL(test, m);
			if (h->nm)
				memcpy(m, h->m, h->nm * sizeof(*m));
			refs_free(h->m);
			h->m = m;
		}
		memmove(&h->m[pos + 1], &h->m[pos], (h->nm - pos) * sizeof(*h->m));
		h->nm++;
	}
	h->m[pos] = (struct mrow){ id, plen, gen };
}

static u64 rnd(struct wh *h)
{
	h->rng ^= h->rng << 13;
	h->rng ^= h->rng >> 7;
	h->rng ^= h->rng << 17;
	return h->rng;
}

/* --- reading back and checking ------------------------------------------ */

struct itx {
	struct wh *h;
	u32 i;
	u32 bad;
};

static int it_row(void *ctx, const struct refs_row *row)
{
	struct itx *c = ctx;
	struct wh *h = c->h;
	u8 k[512];
	u16 kl;
	u32 vl;

	if (c->i >= h->nm) {
		c->bad++;
		return 0;
	}
	kl = mkkey(h, h->m[c->i].id, k);
	vl = mkval(h, h->m[c->i].id, h->m[c->i].gen, h->m[c->i].plen, h->vbuf);
	if (row->key_len != kl || memcmp(row->key, k, kl) ||
	    row->val_len != vl || memcmp(row->val, h->vbuf, vl))
		c->bad++;
	c->i++;
	return 0;
}

struct fnd {
	struct wh *h;
	u64 id;
	bool ok;
};

static int fnd_row(void *ctx, const struct refs_row *row)
{
	struct fnd *f = ctx;
	bool found;
	u32 pos = m_find(f->h, f->id, &found), vl;

	if (!found)
		return 0;
	vl = mkval(f->h, f->id, f->h->m[pos].gen, f->h->m[pos].plen,
		   f->h->vbuf);
	f->ok = row->val_len == vl && !memcmp(row->val, f->h->vbuf, vl);
	return 0;
}

static void wh_seen(void *ctx, const u64 *lcns, u32 nlcns,
		    const struct refs_page *pg)
{
	struct wh *h = ctx;

	h->npages++;
	if (pg->node_flags & 0x4)
		h->nflag4++;
	if (pg->node_flags & 0x8)
		h->nflag8++;
	if (pg->level > h->maxlevel)
		h->maxlevel = pg->level;
	if (pg->level)
		return;
	if (h->nleaves < MAXLEAVES)
		h->leafrows[h->nleaves] = pg->nrows;
	h->nleaves++;
	if (!pg->nrows && !pg->root)
		h->empties++;
}

/* The view of the tree as it is now */
static void wh_view(struct wh *h, struct refs_tree *t)
{
	*t = h->t;
	t->root = &h->wt.root;
	t->pc = &h->pcs;
}

/*
 * The whole check after an operation: the reader's rows equal the model,
 * the checker passes on every page, the counters equal a recount, no page
 * leaked, no empty leaf below the root (but the one the policy keeps),
 * lookups and floors of a sample agree with the model
 */
static void wh_check(struct kunit *test, struct wh *h)
{
	struct refs_tree t;
	struct refs_tree_info info;
	struct itx c = { h, 0, 0 };
	const char *why = NULL;
	u32 pages = 0, i, step;
	u8 k[512];
	u16 kl;
	bool present;
	int ret;

	st_commit(h);
	wh_view(h, &t);
	h->npages = 0;
	h->nleaves = 0;
	h->empties = 0;
	h->nflag4 = 0;
	h->nflag8 = 0;
	h->maxlevel = 0;
	h->pcs.seen = wh_seen;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, it_row, &c, &info), 0);
	/* the numbers of this walk only */
	h->pcs.seen = NULL;
	KUNIT_EXPECT_EQ(test, c.i, h->nm);
	KUNIT_EXPECT_EQ(test, c.bad, 0);
	KUNIT_EXPECT_EQ(test, info.rows, h->nm);
	ret = refs_wchk_tree(&t, WCHK_WRITER, &pages, &why);
	KUNIT_EXPECT_EQ_MSG(test, ret, 0, "checker: %s", why ? why : "?");
	KUNIT_EXPECT_EQ(test, refs_wtree_check(&h->wt), 0);
	KUNIT_EXPECT_EQ(test, h->wt.tree_rows, h->nm);
	/* no leaked page: what the store holds is what the tree reaches */
	KUNIT_EXPECT_EQ(test, h->inuse, pages);
	KUNIT_EXPECT_EQ(test, h->wt.pages_below + 1, pages);
	if (h->nm || h->pol.empty != REFS_WPOL_EMPTY_KEEP_ROOT)
		KUNIT_EXPECT_EQ(test, h->empties, 0);
	else
		KUNIT_EXPECT_LE(test, h->empties, 1);
	step = h->nm / 12 + 1;
	for (i = 0; i < h->nm; i += step) {
		struct fnd f = { h, h->m[i].id, false };

		kl = mkkey(h, h->m[i].id, k);
		KUNIT_EXPECT_EQ(test, refs_tree_lookup(&t, k, kl, fnd_row, &f,
						       NULL), 0);
		KUNIT_EXPECT_TRUE(test, f.ok);
		/* an absent key: not found; the floor is the row below */
		m_find(h, h->m[i].id + 1, &present);
		if (present)
			continue;
		kl = mkkey(h, h->m[i].id + 1, k);
		KUNIT_EXPECT_EQ(test, refs_tree_lookup(&t, k, kl, fnd_row, &f,
						       NULL), -ENOENT);
		f.ok = false;
		KUNIT_EXPECT_EQ(test, refs_tree_floor(&t, k, kl, fnd_row, &f,
						      NULL), 0);
		KUNIT_EXPECT_TRUE(test, f.ok);
	}
}

/* --- the harness ---------------------------------------------------------- */

static void wh_open(struct kunit *test, struct wh *h, unsigned int lay,
		    enum wk kind, u32 schema, u32 namelen)
{
	const struct refs_bparams *bp = &stbp[lay];
	u8 sec[REFS_VBR_SECTOR_SIZE];
	u8 *zero = refs_zalloc(rb_bytes(bp));
	struct refs_wnode n;
	const struct refs_wpolicy *pol;

	KUNIT_ASSERT_NOT_NULL(test, zero);
	memset(h, 0, sizeof(*h));
	h->bp = bp;
	rb_vbr(sec, bp);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp),
					     false, &h->v), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(zero, rb_bytes(bp), &h->dev),
			0);
	refs_free(zero);
	h->pc.dev = h->dev;
	h->pc.v = &h->v;
	h->pc.volsig = RB_VOLSIG;
	h->pcs = h->pc;
	h->pcs.seen = wh_seen;
	h->pcs.seen_ctx = h;
	h->cpp = h->v.clusters_per_page;
	h->nslots = (bp->clusters - ST_FIRST) / h->cpp;
	h->used = refs_zalloc(h->nslots);
	h->freel = refs_zalloc(h->nslots * sizeof(u32));
	h->pend = refs_zalloc(h->nslots * sizeof(u32));
	h->vbuf = refs_zalloc(0x11000);
	h->kbuf = refs_zalloc(0x1000);
	KUNIT_ASSERT_TRUE(test, h->used && h->freel && h->pend && h->vbuf);
	h->kind = kind;
	h->schema = schema;
	h->namelen = namelen;
	h->rng = 0x9e3779b97f4a7c15UL + lay;
	if (kind == WK_NAME) {
		h->upcase = upcase_map(test);
		h->cmp = refs_ns_key_cmp;
		h->cmp_ctx = h->upcase;
	} else if (kind == WK_V1X) {
		h->upcase = upcase_map(test);
		h->cmp = refs_ns_cmp_of(REFS_WVER_12, false);
		h->cmp_ctx = h->upcase;
	} else {
		h->cmp = schema == REFS_WSEP_SCHEMA_RANGE ? refs_cmp_u64_pair :
			 refs_cmp_obj_key;
	}
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(bp->minor, &pol), 0);
	h->pol = *pol;
	/* the empty table: a root leaf */
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &h->v, TID, schema, 0, true,
					      NULL, 0x40, h->cmp, h->cmp_ctx), 0);
	KUNIT_ASSERT_EQ(test, st_put(h, &n, NULL, &h->root0), 0);
	refs_wnode_release(&n);
	h->t.pc = &h->pc;
	h->t.root = &h->root0;
	h->t.table_id = TID;
	h->t.cmp = h->cmp;
	h->t.cmp_ctx = h->cmp_ctx;
	KUNIT_ASSERT_EQ(test, refs_wtree_open(&h->wt, &h->t, &h->pol), 0);
	h->wt.ops = &st_ops;
	h->wt.ops_ctx = h;
	h->wt.upcase = h->upcase;
	st_commit(h);
}

static void wh_close(struct wh *h)
{
	refs_dev_put(h->dev);
	refs_free(h->used);
	refs_free(h->freel);
	refs_free(h->pend);
	refs_free(h->vbuf);
	refs_free(h->kbuf);
	refs_free(h->upcase);
	refs_free(h->m);
}

/*
 * The whole check after an operation: always for a small tree, after every
 * operation that changed the shape of the tree (a split, a merge, a freed
 * page) and after every error, and otherwise after every sixteenth operation
 * (the checks read the whole tree); a test with a big tree sets
 * @sparse: only the operations it names and every sixteenth are checked
 */
static void after_op(struct kunit *test, struct wh *h, bool force)
{
	st_commit(h);
	h->ops++;
	if (force || (!h->sparse && (h->nm < 60 ||
				     h->wt.pages_below != h->chk_pages)) ||
	    h->ops % 16 == 0) {
		wh_check(test, h);
		h->chk_pages = h->wt.pages_below;
	} else {
		/* what costs nothing: the handle's own counter */
		KUNIT_EXPECT_EQ(test, h->wt.tree_rows, h->nm);
	}
}

/* One operation each, with the model and the check */
static int do_insert(struct kunit *test, struct wh *h, u64 id, u8 gen,
		     u32 plen, bool check)
{
	u8 k[512];
	u16 kl = mkkey(h, id, k);
	u32 vl = mkval(h, id, gen, plen, h->vbuf);
	int ret = refs_wtree_insert(&h->wt, k, kl, h->vbuf, vl, 0);

	st_commit(h);
	if (!ret)
		m_put(test, h, id, gen, plen);
	after_op(test, h, check || ret);
	return ret;
}

static int do_update(struct kunit *test, struct wh *h, u64 id, u8 gen,
		     u32 plen, bool check)
{
	u8 k[512];
	u16 kl = mkkey(h, id, k);
	u32 vl = mkval(h, id, gen, plen, h->vbuf);
	int ret = refs_wtree_update(&h->wt, k, kl, h->vbuf, vl, 0);

	st_commit(h);
	if (!ret)
		m_put(test, h, id, gen, plen);
	after_op(test, h, check || ret);
	return ret;
}

static int do_delete(struct kunit *test, struct wh *h, u64 id, bool check)
{
	u8 k[512];
	u16 kl = mkkey(h, id, k);
	int ret = refs_wtree_delete(&h->wt, k, kl);

	st_commit(h);
	if (!ret) {
		bool found;
		u32 pos = m_find(h, id, &found);

		memmove(&h->m[pos], &h->m[pos + 1],
			(h->nm - pos - 1) * sizeof(*h->m));
		h->nm--;
	}
	after_op(test, h, check || ret);
	return ret;
}

/* @n ids 2, 4, ... in an order */
static void order_ids(struct wh *h, enum order o, u32 n, u64 *ids)
{
	u32 i;

	for (i = 0; i < n; i++)
		ids[i] = o == ORD_REV ? 2 * (n - i) : 2 * (i + 1);
	if (o == ORD_SHUF) {
		for (i = n; i > 1; i--) {
			u32 j = rnd(h) % i;
			u64 t = ids[i - 1];

			ids[i - 1] = ids[j];
			ids[j] = t;
		}
	}
}

static void fill(struct kunit *test, struct wh *h, enum order o, u32 n,
		 u32 every)
{
	u64 *ids = refs_alloc(n * sizeof(*ids));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, ids);
	order_ids(h, o, n, ids);
	for (i = 0; i < n; i++)
		KUNIT_ASSERT_EQ(test, do_insert(test, h, ids[i], 0,
						plen_of(h, ids[i]),
						every && i % every == every - 1), 0);
	wh_check(test, h);
	refs_free(ids);
}

/* --- T016: inserts without a split; duplicates; missing keys ---------------- */

static void wedit_basic(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		u32 j, pages;
		struct refs_page *pg = NULL;

		wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
		h.vbase = rb_page_size(h.bp) / 200 - 32;
		/* one level: rows go into the root leaf */
		for (j = 0; j < 5; j++)
			KUNIT_ASSERT_EQ(test, do_insert(test, &h, 100001 + 2 * j, 0,
							24, true), 0);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 0);
		KUNIT_EXPECT_TRUE(test, h.wt.root_changed);
		KUNIT_EXPECT_EQ(test, do_insert(test, &h, 100003, 1, 24, true),
				-EEXIST);
		KUNIT_EXPECT_EQ(test, do_update(test, &h, 100004, 1, 24, true),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, do_delete(test, &h, 100004, true), -ENOENT);
		KUNIT_EXPECT_FALSE(test, h.wt.failed);
		/* two levels: more rows, then rows that do not split again */
		fill(test, &h, ORD_SHUF, 600, 50);
		KUNIT_EXPECT_GE(test, h.wt.pages_below, 2);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&(struct refs_tree){
			.pc = &h.pc, .root = &h.wt.root, .table_id = TID,
			.cmp = h.cmp }, &pg), 0);
		KUNIT_EXPECT_EQ(test, pg->level, 1);
		KUNIT_EXPECT_EQ(test, pg->node_flags, 0x3);
		refs_page_put(pg);
		pages = h.wt.pages_below;
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 3, 0, 24, true), 0);
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 5, 0, 24, true), 0);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, pages);
		KUNIT_EXPECT_EQ(test, do_insert(test, &h, 3, 0, 24, true),
				-EEXIST);
		wh_close(&h);
	}
}

/* --- T017, T018: splits in the three orders, new roots ------------------- */

static void wedit_split_orders(struct kunit *test)
{
	unsigned int i, o;

	for (i = 0; i < NLAY; i++) {
		for (o = 0; o < ORD_N; o++) {
			static struct wh h;
			u32 j, first = 0, pages = 0;

			wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
			h.vbase = 24;
			h.vvar = 200;
			h.sparse = true;
			/* to the first split, a check after every insert */
			for (j = 0; j < 1000 && !first; j++) {
				u64 id = o == ORD_REV ? 4000 - 2 * j : 2 * (j + 1);

				if (o == ORD_SHUF)
					id = 2 * (rnd(&h) % 100000 + 1);
				if (do_insert(test, &h, id, 0, plen_of(&h, id),
					      false) == -EEXIST)
					continue;
				if (h.wt.pages_below)
					first = j;
			}
			KUNIT_ASSERT_TRUE(test, first > 0);
			wh_check(test, &h);
			/* the split made a root over two leaves */
			KUNIT_EXPECT_EQ(test, h.wt.pages_below, 2);
			KUNIT_EXPECT_EQ(test, h.maxlevel, 1);
			/* then growth to many pages, checked as it goes */
			for (j = 0; j < 500; j++) {
				u64 id = o == ORD_REV ? 3000 - 2 * j - 1 :
					 o == ORD_IN ? 2 * (first + j + 100) + 1 :
					 2 * (rnd(&h) % 100000 + 1) + 1;

				id |= 1;
				if (do_insert(test, &h, id, 0, plen_of(&h, id),
					      j % 20 == 19) == -EEXIST)
					continue;
			}
			wh_check(test, &h);
			pages = h.wt.pages_below;
			KUNIT_EXPECT_GE(test, pages, 3);
			wh_close(&h);
		}
	}
}

/*
 * The first split of a root leaf of equal rows keeps the rows that fit
 * 90 % x body, body being the key index offset less 0x28 of the page as it
 * was (F-WR-050, D); the new row is counted at its place
 */
static void wedit_split_share(struct kunit *test)
{
	unsigned int i, o;

	for (i = 0; i < NLAY; i++) {
		for (o = 0; o < 2; o++) {
			static struct wh h;
			struct refs_wnode n;
			u32 cap, rsz, j, rows, want, total;

			wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
			KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &h.v, TID, 0xE030,
							      0, true, NULL, 0x40,
							      h.cmp, NULL), 0);
			cap = refs_wnode_cap(&n);
			refs_wnode_release(&n);
			rsz = ((cap / 40) & ~7U) - 8;
			h.vbase = rsz - 32;
			for (j = 0; j < 100 && !h.wt.pages_below; j++)
				KUNIT_ASSERT_EQ(test, do_insert(test, &h, o ?
								1000 - 2 * j : 10 + 2 * j,
								0, h.vbase, true), 0);
			KUNIT_ASSERT_EQ(test, h.wt.pages_below, 2);
			total = h.leafrows[0] + h.leafrows[1];
			rows = total - 1;		/* the page before the new row */
			want = (u64)90 * (cap - 4 * rows) / 100 / (rsz + 4);
			KUNIT_EXPECT_EQ(test, h.leafrows[0], want);
			if (o)
				KUNIT_EXPECT_LE(test, h.leafrows[1], total / 10 + 2);
			wh_close(&h);
		}
	}
}

/* Rows as large as the page allows, to build trees of three levels */
static void wedit_three_levels(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		u32 n = i < 3 ? 200 : 300, j;
		struct refs_page *pg = NULL;
		struct refs_tree t;
		u8 k[512];

		wh_open(test, &h, i, WK_NAME, 0x130, 200);
		h.vbase = i < 3 ? 3000 : 20000;
		h.sparse = true;
		fill(test, &h, ORD_IN, n, 25);
		KUNIT_EXPECT_GE(test, h.maxlevel, 2);
		wh_view(&h, &t);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
		KUNIT_EXPECT_EQ(test, pg->level, h.maxlevel);
		KUNIT_EXPECT_EQ(test, pg->node_flags, 0x3);
		KUNIT_EXPECT_EQ(test, pg->pages_below, h.wt.pages_below);
		KUNIT_EXPECT_EQ(test, pg->tree_rows, n);
		refs_page_put(pg);
		/* a reader search finds every key */
		for (j = 0; j < n; j++) {
			struct fnd f = { &h, h.m[j].id, false };
			u16 kl = mkkey(&h, h.m[j].id, k);

			KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, k, kl, fnd_row,
							       &f, NULL), 0);
			KUNIT_EXPECT_TRUE(test, f.ok);
		}
		wh_close(&h);
	}
}

/* --- T019: rows larger than half a page ---------------------------------- */

static void wedit_big_rows(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		u32 ps = rb_page_size(&stbp[i]), j;
		struct refs_tree t;
		u64 ids[12];

		wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
		/* a row that cannot fit an empty page */
		KUNIT_EXPECT_EQ(test, do_insert(test, &h, 10, 0, ps, true),
				-E2BIG);
		KUNIT_EXPECT_EQ(test, do_insert(test, &h, 10, 0, ps - 0x100, true),
				-E2BIG);
		KUNIT_EXPECT_FALSE(test, h.wt.failed);
		KUNIT_EXPECT_EQ(test, h.nm, 0);
		/*
		 * rows of about 45 %, 48 % and 55 % of a page: 1 and 3 share
		 * a page, the 55 % row between them cannot join either
		 */
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 10, 0, ps * 45 / 100,
						true), 0);
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 30, 0, ps * 48 / 100,
						true), 0);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 0);
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 20, 0, ps * 55 / 100,
						true), 0);
		/* the root over three leaves, one row on each */
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 3);
		KUNIT_EXPECT_EQ(test, h.nleaves, 3);
		KUNIT_EXPECT_EQ(test, h.leafrows[0], 1);
		KUNIT_EXPECT_EQ(test, h.leafrows[1], 1);
		KUNIT_EXPECT_EQ(test, h.leafrows[2], 1);
		/* a page that holds only huge rows, in every order */
		for (j = 0; j < 12; j++)
			ids[j] = 100 + 2 * j;
		for (j = 12; j > 1; j--) {
			u32 x = rnd(&h) % j;
			u64 tmp = ids[j - 1];

			ids[j - 1] = ids[x];
			ids[x] = tmp;
		}
		for (j = 0; j < 12; j++)
			KUNIT_ASSERT_EQ(test, do_insert(test, &h, ids[j], 0,
							ps * (30 + ids[j] % 17) / 100,
							true), 0);
		wh_view(&h, &t);
		KUNIT_EXPECT_GE(test, h.nleaves, 8);
		/* the huge rows can be updated to other sizes and deleted */
		KUNIT_ASSERT_EQ(test, do_update(test, &h, 100, 3, ps * 60 / 100,
						true), 0);
		KUNIT_ASSERT_EQ(test, do_update(test, &h, 100, 4, ps * 20 / 100,
						true), 0);
		KUNIT_EXPECT_EQ(test, do_update(test, &h, 100, 5, ps, true),
				-E2BIG);
		for (j = 0; j < 12; j++)
			KUNIT_ASSERT_EQ(test, do_delete(test, &h, ids[j], true), 0);
		wh_close(&h);
	}
}

/* --- T020: updates ------------------------------------------------------------ */

static void wedit_update(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		u32 j, pages, leaves;

		wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
		h.vbase = 64;
		fill(test, &h, ORD_SHUF, 400, 100);
		pages = h.wt.pages_below;
		leaves = h.nleaves;
		/* the same size, a smaller and a slightly larger value */
		for (j = 0; j < 30; j++) {
			u64 id = h.m[(j * 13) % h.nm].id;

			KUNIT_ASSERT_EQ(test, do_update(test, &h, id, 1, 64, true),
					0);
			KUNIT_ASSERT_EQ(test, do_update(test, &h, id, 2, 8, true),
					0);
			KUNIT_ASSERT_EQ(test, do_update(test, &h, id, 3, 72, true),
					0);
		}
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, pages);
		KUNIT_EXPECT_EQ(test, h.nleaves, leaves);
		KUNIT_EXPECT_EQ(test, h.wt.tree_rows, 400);
		/* values that grow far past the page split it */
		for (j = 0; j < 40; j++) {
			u64 id = h.m[(j * 7) % h.nm].id;

			KUNIT_ASSERT_EQ(test, do_update(test, &h, id, 4,
							rb_page_size(h.bp) / 6, true),
					0);
		}
		KUNIT_EXPECT_GT(test, h.nleaves, leaves);
		wh_close(&h);
	}
}

/* The share of the first leaf after a growing update splits a root leaf */
static u32 update_split_rows(struct kunit *test, unsigned int lay, bool flag)
{
	static struct wh h;
	struct refs_wnode n;
	u32 cap, rsz, j, left;

	wh_open(test, &h, lay, WK_OBJ, 0xE030, 0);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &h.v, TID, 0xE030, 0, true,
					      NULL, 0x40, h.cmp, NULL), 0);
	cap = refs_wnode_cap(&n);
	refs_wnode_release(&n);
	rsz = (cap / 25) & ~7U;
	h.vbase = rsz - 32;
	h.wt.flags = flag ? REFS_WTREE_3_14_UPDATE_SPLIT : 0;
	for (j = 0; j < 24; j++)
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 10 + 2 * j, 0, h.vbase,
						true), 0);
	KUNIT_ASSERT_EQ(test, h.wt.pages_below, 0);
	KUNIT_ASSERT_EQ(test, do_update(test, &h, 10 + 2 * 12, 1, 3 * rsz - 32,
					true), 0);
	KUNIT_ASSERT_EQ(test, h.wt.pages_below, 2);
	left = h.leafrows[0];
	wh_close(&h);
	return left;
}

static void wedit_update_split(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		u32 off = update_split_rows(test, i, false);
		u32 on = update_split_rows(test, i, true);

		/* the insert share: about 90 % of 24 rows stay */
		KUNIT_EXPECT_GE(test, off, 19);
		if (stbp[i].minor == 14) {
			/* the 3.14 rule, behind its flag: about half */
			KUNIT_EXPECT_GE(test, on, 10);
			KUNIT_EXPECT_LE(test, on, 14);
		} else {
			KUNIT_EXPECT_EQ(test, on, off);
		}
	}
}

/* --- T021: a Windows page with node flag 0x08 -------------------------------- */

static void wedit_delta_page(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		struct refs_wnode n;
		struct refs_wpage_args a;
		struct refs_wpage pg;
		struct refs_page *rp = NULL;
		struct refs_pageref ref;
		struct refs_tree t;
		u64 lcns[REFS_REF_LCNS] = {};
		u32 j, slot = 0, ent;
		u8 *h8;

		wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
		h.vbase = 40;
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &h.v, TID, 0xE030, 0,
						      true, NULL, 0x40, h.cmp,
						      NULL), 0);
		for (j = 0; j < 12; j++) {
			u8 k[16];
			u32 vl = mkval(&h, 10 + 2 * j, 0, h.vbase, h.vbuf);

			rb_obj_key(k, 10 + 2 * j);
			KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, k, 16, h.vbuf,
							     vl, 0), 0);
			m_put(test, &h, 10 + 2 * j, 0, h.vbase);
		}
		n.tree_rows = 12;
		KUNIT_ASSERT_EQ(test, st_take(&h, &slot), 0);
		for (j = 0; j < h.cpp; j++)
			lcns[j] = ST_FIRST + (u64)slot * h.cpp + j;
		refs_wnode_args(&n, &a);
		a.volsig = RB_VOLSIG;
		a.clock = 5;
		a.lcns = lcns;
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_emit(&n, &pg), 0);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
		/*
		 * Windows' delta form: flag 0x08, a base key, and in each key
		 * index entry the high 16 bits that make the first 8 bytes of
		 * the key (0 here) with the base (F-BTREE-060)
		 */
		h8 = pg.data + pg.ihdr;
		h8[REFS_IHDR_NODE_FLAGS_OFF] |= 0x08;
		refs_put_le64(h8 + 0x18, (u64)-0x10);
		for (j = 0; j < 12; j++) {
			u8 *e = h8 + refs_le32(h8 + REFS_IHDR_KIDX_START_OFF) + 4 * j;

			ent = refs_le32(e);
			refs_put_le32(e, (ent & 0xFFFF) | (0x10U << 16));
		}
		KUNIT_ASSERT_EQ(test, refs_pageref_build(&ref,
							 refs_wr_page_csum_type(),
							 lcns, h.cpp, pg.data,
							 pg.size), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_write(h.dev, lcns[0] *
						     h.v.cluster_size, pg.data,
						     pg.size), 0);
		refs_wpage_free(&pg);
		refs_wnode_release(&n);
		/* the reader takes the page, flag 0x08 and all */
		KUNIT_ASSERT_EQ(test, st_drop(&h, st_slot(&h, &h.root0)), 0);
		h.root0 = ref;
		h.wt.root = ref;
		h.wt.pages_below = 0;
		h.wt.tree_rows = 12;
		wh_view(&h, &t);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &rp), 0);
		KUNIT_EXPECT_EQ(test, rp->node_flags & 0x08, 0x08);
		refs_page_put(rp);
		/* an edit rewrites it plain, with the same rows and the new one */
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 5, 0, h.vbase, true), 0);
		KUNIT_EXPECT_EQ(test, h.nflag8, 0);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &rp), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(rp->data + rp->ihdr + 0x18), 0);
		KUNIT_EXPECT_EQ(test, rp->nrows, 13);
		refs_page_put(rp);
		wh_close(&h);
	}
}

/* --- T022: node flag 0x04 by schema after a split ----------------------------- */

static void wedit_flag4(struct kunit *test)
{
	static const struct {
		u32 schema;
		enum wk kind;
		bool flagged;
	} sch[] = {
		{ 0xE030, WK_OBJ, false }, { 0x130, WK_OBJ, false },
		{ 0x120, WK_OBJ, true }, { 0xE010, WK_KEYED, true },
		{ 0xE0B0, WK_KEYED, true }, { 0xE040, WK_KEYED, false },
	};
	unsigned int i, s;

	for (i = 0; i < NLAY; i++) {
		for (s = 0; s < ARRAY_SIZE(sch); s++) {
			static struct wh h;

			wh_open(test, &h, i, sch[s].kind, sch[s].schema, 0);
			h.vbase = rb_page_size(h.bp) / 200 - 32;
			h.sparse = true;
			fill(test, &h, ORD_SHUF, 500, 0);
			KUNIT_EXPECT_GE(test, h.npages, 3);
			/* every node of the table, root and inner included */
			KUNIT_EXPECT_EQ(test, h.nflag4,
					sch[s].flagged ? h.npages : 0);
			wh_close(&h);
		}
	}
}

/* --- T023, T027, T028: deletes down to an empty table ----------------------- */

static void delete_all(struct kunit *test, unsigned int lay, enum order o,
		       bool collapse)
{
	static struct wh h;
	u32 n = 300, j, every = 7;
	u64 *ids = refs_alloc(n * sizeof(*ids));

	KUNIT_ASSERT_NOT_NULL(test, ids);
	wh_open(test, &h, lay, WK_OBJ, 0xE030, 0);
	h.vbase = rb_page_size(h.bp) / 150 - 32;
	h.vvar = 40;
	h.sparse = true;
	if (collapse)
		h.pol.empty = REFS_WPOL_EMPTY_COLLAPSE;
	fill(test, &h, ORD_SHUF, n, 0);
	KUNIT_ASSERT_TRUE(test, h.wt.pages_below >= 2);
	order_ids(&h, o, n, ids);
	for (j = 0; j < n; j++) {
		KUNIT_ASSERT_EQ(test, do_delete(test, &h, ids[j],
						j % every == 0 || j > n - 30), 0);
		KUNIT_ASSERT_FALSE(test, h.wt.failed);
	}
	wh_check(test, &h);
	KUNIT_EXPECT_EQ(test, h.nm, 0);
	KUNIT_EXPECT_EQ(test, h.wt.tree_rows, 0);
	if (collapse) {
		/* a root leaf with no rows */
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 0);
		KUNIT_EXPECT_EQ(test, h.maxlevel, 0);
	} else {
		/* a root over one leaf, the leaf with no rows (Q-095) */
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 1);
		KUNIT_EXPECT_EQ(test, h.maxlevel, 1);
		KUNIT_EXPECT_EQ(test, h.nleaves, 1);
	}
	/* an emptied table takes rows again */
	for (j = 0; j < 30; j++)
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 2 * j + 2, 0, 56,
						true), 0);
	for (j = 0; j < 30; j++)
		KUNIT_ASSERT_EQ(test, do_delete(test, &h, 2 * j + 2, true), 0);
	KUNIT_EXPECT_EQ(test, do_delete(test, &h, 2, true), -ENOENT);
	refs_free(ids);
	wh_close(&h);
}

static void wedit_delete_all(struct kunit *test)
{
	unsigned int i, o;

	for (i = 0; i < NLAY; i++)
		for (o = 0; o < ORD_N; o++) {
			delete_all(test, i, o, false);
			delete_all(test, i, o, true);
		}
}

/* A root over one child collapses by refs_wtree_shrink() under the policy */
static void wedit_shrink(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		u32 j;

		wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
		h.vbase = rb_page_size(h.bp) / 175 - 32;
		fill(test, &h, ORD_IN, 700, 0);
		KUNIT_ASSERT_TRUE(test, h.wt.pages_below >= 2);
		/* in order deletes leave one leaf under the root (root kept) */
		for (j = 0; j < 690; j++)
			KUNIT_ASSERT_EQ(test, do_delete(test, &h, 2 * j + 2,
							j % 50 == 0), 0);
		wh_check(test, &h);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 1);
		/* the default policy keeps the root: shrink changes nothing */
		KUNIT_ASSERT_EQ(test, refs_wtree_shrink(&h.wt), 0);
		wh_check(test, &h);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 1);
		h.pol.empty = REFS_WPOL_EMPTY_COLLAPSE;
		KUNIT_ASSERT_EQ(test, refs_wtree_shrink(&h.wt), 0);
		wh_check(test, &h);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 0);
		KUNIT_EXPECT_EQ(test, h.nm, 10);
		KUNIT_ASSERT_EQ(test, refs_wtree_shrink(&h.wt), 0);
		wh_check(test, &h);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 0);
		wh_close(&h);
	}
}

/*
 * Rewrites the pages of an inner level in place so that the last row of
 * every inner node that is not the rightmost of its level has an empty key,
 * as the builder and Windows write them (F-BTREE-046); the digests follow up
 * to the root. Returns the new reference of @ref, @fixed counts the rows
 * emptied.
 */
static int empty_keys(struct wh *h, const struct refs_pageref *ref, bool root,
		      bool rightmost, struct refs_pageref *out, u32 *fixed)
{
	struct refs_wpage_args a;
	struct refs_wpage pg;
	struct refs_page *rp = NULL;
	struct refs_wnode n;
	struct refs_pageref last;
	u64 clock;
	int ret;
	u32 i;

	ret = refs_page_read(&h->pc, NULL, ref, TID, root ? REFS_PAGE_ROOT : 0, &rp);
	if (ret)
		return ret;
	clock = refs_le64(rp->data + REFS_HDR_CLOCK_OFF);
	ret = refs_wnode_load(&n, &h->v, rp, h->schema, h->cmp, h->cmp_ctx);
	refs_page_put(rp);
	if (ret)
		return ret;
	*out = *ref;
	if (!n.level)
		goto done;
	for (i = 0; !ret && n.level > 1 && i < n.nrows; i++) {
		struct refs_pageref c, nc;

		ret = refs_pageref_parse(n.rows[i].val, REFS_REF_ROW_SIZE,
					 REFS_REF_ROW_SIZE, h->cpp, &c);
		if (!ret)
			ret = empty_keys(h, &c, false, rightmost && i == n.nrows - 1,
					 &nc, fixed);
		if (!ret)
			ret = refs_pageref_put(n.rows[i].val, REFS_REF_ROW_SIZE, &nc);
	}
	if (!ret && !rightmost && n.nrows) {
		ret = refs_pageref_parse(n.rows[n.nrows - 1].val, REFS_REF_ROW_SIZE,
					 REFS_REF_ROW_SIZE, h->cpp, &last);
		refs_wnode_remove_at(&n, n.nrows - 1);
		if (!ret)
			ret = refs_wnode_add_child(&n, NULL, 0, &last, true);
		(*fixed)++;
	}
	if (!ret) {
		refs_wnode_args(&n, &a);
		a.volsig = RB_VOLSIG;
		a.clock = clock;
		a.lcns = ref->lcn;
		ret = refs_wpage_init(&pg, &a);
		if (!ret)
			ret = refs_wnode_emit(&n, &pg);
		if (!ret)
			ret = refs_wpage_seal(&pg);
		if (!ret)
			ret = refs_dev_write(h->dev, ref->lcn[0] * h->v.cluster_size,
					     pg.data, pg.size);
		if (!ret)
			*out = pg.ref;
		refs_wpage_free(&pg);
	}
done:
	refs_wnode_release(&n);
	return ret;
}

/*
 * Three levels deleted down to nothing: inner nodes are freed with their
 * last child, the spine of the last leaf stays under the policy that keeps
 * the root (Q-095) and goes with the policy that collapses it
 */
static void deep_delete(struct kunit *test, unsigned int lay, bool collapse,
			enum order o, bool empty)
{
	static struct wh h;
	u32 n = lay < 3 ? 200 : 300, j;
	u64 *ids = refs_alloc(n * sizeof(*ids));

	KUNIT_ASSERT_NOT_NULL(test, ids);
	wh_open(test, &h, lay, WK_NAME, 0x130, 200);
	h.vbase = lay < 3 ? 3000 : 20000;
	h.sparse = true;
	if (collapse)
		h.pol.empty = REFS_WPOL_EMPTY_COLLAPSE;
	fill(test, &h, ORD_IN, n, 0);
	KUNIT_ASSERT_TRUE(test, h.maxlevel >= 2);
	if (empty) {
		/* the last rows of the inner nodes carry no key (F-BTREE-046) */
		struct refs_pageref nr;
		u32 fixed = 0;

		KUNIT_ASSERT_EQ(test, empty_keys(&h, &h.wt.root, true, true, &nr,
						 &fixed), 0);
		KUNIT_EXPECT_GT(test, fixed, 0);
		h.wt.root = nr;
		h.root0 = nr;
		wh_check(test, &h);
	}
	order_ids(&h, o, n, ids);
	for (j = 0; j < n; j++)
		KUNIT_ASSERT_EQ(test, do_delete(test, &h, ids[j],
						j % 9 == 0 || j > n - 12), 0);
	wh_check(test, &h);
	KUNIT_EXPECT_EQ(test, h.nm, 0);
	if (collapse) {
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 0);
		KUNIT_EXPECT_EQ(test, h.maxlevel, 0);
	} else {
		/* root over a spine of one page per level, the leaf empty */
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, h.maxlevel);
		KUNIT_EXPECT_GE(test, h.maxlevel, 1);
		KUNIT_EXPECT_EQ(test, h.nleaves, 1);
	}
	/* the table takes rows again */
	for (j = 0; j < 20; j++)
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 2 * j + 2, 0, 3000,
						j % 5 == 0), 0);
	refs_free(ids);
	wh_close(&h);
}

static void wedit_deep_delete(struct kunit *test)
{
	static const unsigned int lays[] = { 0, 1, 2, 5 };
	unsigned int i, o;

	for (i = 0; i < ARRAY_SIZE(lays); i++)
		for (o = 0; o < ORD_N; o++) {
			deep_delete(test, lays[i], false, o, false);
			deep_delete(test, lays[i], true, o, false);
			deep_delete(test, lays[i], false, o, true);
			deep_delete(test, lays[i], true, o, true);
		}
}

/* Keyed and named tables take mixed inserts, updates and deletes */
static void wedit_mixed(struct kunit *test)
{
	static const struct {
		enum wk kind;
		u32 schema, namelen;
	} tab[] = {
		{ WK_KEYED, 0xE010, 0 }, { WK_NAME, 0x130, 12 },
		{ WK_NAME, 0x130, 120 }, { WK_OBJ, 0xE030, 0 },
	};
	unsigned int i, t;

	for (i = 0; i < NLAY; i++) {
		for (t = 0; t < ARRAY_SIZE(tab); t++) {
			static struct wh h;
			u32 op, ps = rb_page_size(&stbp[i]);

			wh_open(test, &h, i, tab[t].kind, tab[t].schema,
				tab[t].namelen);
			h.vbase = ps / 220;
			h.vvar = ps / 90;
			h.sparse = true;
			for (op = 0; op < 400; op++) {
				u64 id = 2 * (rnd(&h) % 300 + 1);
				u32 r = rnd(&h) % 10;
				bool found;

				m_find(&h, id, &found);
				if (r < 5 && !found)
					KUNIT_ASSERT_EQ(test, do_insert(test, &h, id,
									0, plen_of(&h, id),
									false), 0);
				else if (r < 8 && found)
					KUNIT_ASSERT_EQ(test, do_update(test, &h, id,
									op & 0xff,
									plen_of(&h, id + op),
									false), 0);
				else if (found)
					KUNIT_ASSERT_EQ(test, do_delete(test, &h, id,
									false), 0);
			}
			wh_check(test, &h);
			wh_close(&h);
		}
	}
}

/* --- T024: dead rows are dropped when a page is rewritten ------------------- */

static void wedit_dead_rows(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		static u8 vals[12][0x1800];
		struct refs_wnode n;
		struct rb_row rows[12] = {};
		struct rb_iroot ir = { 0xE030, 0, 0 };
		struct refs_pageref ref;
		struct refs_tree t;
		struct refs_page *rp = NULL;
		u64 lcns[REFS_REF_LCNS] = {};
		u8 keys[12][16];
		u32 j, ps, slot = 0, cap, live, dead;
		u8 *page, *ih;

		wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
		ps = rb_page_size(h.bp);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &h.v, TID, 0xE030, 0,
						      true, NULL,
						      RB_IROOT_SIZE - 0x28, h.cmp,
						      NULL), 0);
		cap = refs_wnode_cap(&n);
		refs_wnode_release(&n);
		/* live rows to about 40 % of the page, dead rows to 94 % */
		live = (cap / 15) & ~7U;
		dead = (cap / 11) & ~7U;
		KUNIT_ASSERT_TRUE(test, live <= sizeof(vals[0]) - 16);
		KUNIT_ASSERT_TRUE(test, dead <= sizeof(vals[0]) - 16);
		for (j = 0; j < 12; j++) {
			bool isdead = j % 2;
			u64 id = 100 + 2 * j;
			u32 vl = isdead ? dead : live;

			rb_obj_key(keys[j], id);
			if (isdead) {
				memset(vals[j], 0x5a, vl);
			} else {
				vl = mkval(&h, id, 0, live, vals[j]);
				m_put(test, &h, id, 0, live);
			}
			rows[j] = (struct rb_row){ .key = keys[j], .klen = 16,
						   .val = vals[j], .vlen = vl,
						   .flags = isdead ? 4 : 0,
						   .dead = isdead };
		}
		page = refs_zalloc(ps);
		KUNIT_ASSERT_NOT_NULL(test, page);
		KUNIT_ASSERT_EQ(test, st_take(&h, &slot), 0);
		for (j = 0; j < h.cpp; j++)
			lcns[j] = ST_FIRST + (u64)slot * h.cpp + j;
		ir.rows = h.nm;
		rb_page(page, h.bp, lcns, TID, 0, &ir, rows, 12);
		KUNIT_ASSERT_EQ(test, refs_pageref_build(&ref,
							 refs_wr_page_csum_type(),
							 lcns, h.cpp, page, ps), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_write(h.dev, lcns[0] *
						     h.v.cluster_size, page, ps), 0);
		refs_free(page);
		KUNIT_ASSERT_EQ(test, st_drop(&h, st_slot(&h, &h.root0)), 0);
		h.root0 = ref;
		h.wt.root = ref;
		h.wt.pages_below = 0;
		h.wt.tree_rows = h.nm;
		wh_view(&h, &t);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &rp), 0);
		KUNIT_EXPECT_EQ(test, rp->nrows, h.nm);
		/* dead rows count as free space: the gap alone is small */
		ih = rp->data + rp->ihdr;
		KUNIT_EXPECT_LT(test, refs_le32(ih + 0x10) - refs_le32(ih + 4),
				cap / 20);
		refs_page_put(rp);
		/*
		 * a row that fits only when the dead rows go: no split, and the
		 * page has no dead rows afterwards
		 */
		KUNIT_ASSERT_EQ(test, do_insert(test, &h, 99, 0, cap / 100 * 15,
						true), 0);
		KUNIT_EXPECT_EQ(test, h.wt.pages_below, 0);
		KUNIT_EXPECT_EQ(test, h.nleaves, 1);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &rp), 0);
		ih = rp->data + rp->ihdr;
		/* free space as F-BTREE-062 counts it: the gap, no dead bytes */
		KUNIT_EXPECT_EQ(test, refs_le32(ih + 8),
				refs_le32(ih + 0x10) - refs_le32(ih + 4));
		KUNIT_EXPECT_EQ(test, rp->nrows, 7);
		refs_page_put(rp);
		wh_close(&h);
	}
}

/* --- T025, T026: merges on 3.14, none on 3.4 and 3.7 ----------------------- */

static void merge_run(struct kunit *test, unsigned int lay)
{
	static struct wh h;
	bool merges = stbp[lay].minor == 14;
	u32 first, after[5], step, j, leaves0, n = 600;

	wh_open(test, &h, lay, WK_OBJ, 0xE030, 0);
	h.vbase = 300;
	/* in order leaves of about 45 % */
	h.pol.insert_split_pct = 45;
	fill(test, &h, ORD_IN, n, 0);
	h.pol.insert_split_pct = 90;
	leaves0 = h.nleaves;
	first = h.nleaves;
	KUNIT_ASSERT_TRUE(test, leaves0 >= 5);
	/* 10 % of the rows per step, spread over every leaf (EXP-321) */
	for (step = 0; step < 5; step++) {
		u32 k = 0;
		u64 *ids = refs_alloc(h.nm * sizeof(*ids));
		u32 cnt = h.nm;

		KUNIT_ASSERT_NOT_NULL(test, ids);
		for (j = 0; j < cnt; j++)
			ids[j] = h.m[j].id;
		for (j = 0; j < cnt; j++)
			if (j % 9 == step % 9 || (step == 4 && j % 9 == 5))
				KUNIT_ASSERT_EQ(test, do_delete(test, &h, ids[j],
								k++ % 10 == 0), 0);
		refs_free(ids);
		wh_check(test, &h);
		after[step] = h.nleaves;
		if (!step)
			first = h.nleaves;
	}
	if (merges) {
		/*
		 * the first step merged leaves in pairs; two such leaves no
		 * longer fit one page afterwards
		 */
		KUNIT_EXPECT_LE(test, first * 10, leaves0 * 7);
		KUNIT_EXPECT_LE(test, after[4] * 10, leaves0 * 7);
	} else {
		KUNIT_EXPECT_EQ(test, first, leaves0);
		KUNIT_EXPECT_EQ(test, after[4], leaves0);
	}
	wh_close(&h);
}

static void wedit_merge(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++)
		merge_run(test, i);
}

/* Every second row deleted: no merge on 3.4 and 3.7, the leaves stay half full */
static void wedit_every_second(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		bool merges = stbp[i].minor == 14;
		u32 j, leaves0, r0;
		static u64 ids[600];

		wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
		h.vbase = 300;
		h.pol.insert_split_pct = 45;
		fill(test, &h, ORD_IN, 600, 0);
		h.pol.insert_split_pct = 90;
		leaves0 = h.nleaves;
		r0 = h.leafrows[0];
		for (j = 0; j < 600; j++)
			ids[j] = h.m[j].id;
		for (j = 0; j < 600; j += 2)
			KUNIT_ASSERT_EQ(test, do_delete(test, &h, ids[j],
							j % 50 == 0), 0);
		wh_check(test, &h);
		KUNIT_EXPECT_EQ(test, h.nm, 300);
		if (!merges) {
			u32 l;

			KUNIT_EXPECT_EQ(test, h.nleaves, leaves0);
			/* about half of each leaf's rows remain */
			for (l = 0; l + 1 < h.nleaves && l < MAXLEAVES; l++) {
				KUNIT_EXPECT_GE(test, h.leafrows[l] + 2, r0 / 2);
				KUNIT_EXPECT_LE(test, h.leafrows[l], r0 / 2 + 2);
			}
		} else {
			KUNIT_EXPECT_LT(test, h.nleaves, leaves0);
		}
		wh_close(&h);
	}
}

/* --- directory names: separators of the splits (F-WR-050) ------------------ */

/*
 * The separator of two names, made again here without the library: the
 * left name cut one unit after the first difference, that unit raised by
 * one
 */
static u16 want_sep(const struct wh *h, const u8 *l, u16 ll, const u8 *r,
		    u16 rl, u8 *out)
{
	u32 nl = (ll - 4) / 2, nr = (rl - 4) / 2, p = 0;

	while (p < nl && p < nr &&
	       h->upcase[refs_le16(l + 4 + 2 * p)] ==
	       h->upcase[refs_le16(r + 4 + 2 * p)])
		p++;
	memcpy(out, l, 4 + 2 * (p + 2));
	refs_put_le16(out + 4 + 2 * (p + 1),
		      refs_le16(out + 4 + 2 * (p + 1)) + 1);
	return 4 + 2 * (p + 2);
}

/* The inner row for every boundary between leaves holds the cut name */
static void wedit_name_seps(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		struct refs_tree t;
		struct refs_page *rp = NULL;
		u32 j, k, rows = 0;
		u8 l[64], r[64], want[64];
		u16 ll, rl, wl;

		wh_open(test, &h, i, WK_NAME, 0x130, 12);
		h.vbase = 300;
		for (j = 0; j < 4000 && h.wt.pages_below < 7; j++)
			KUNIT_ASSERT_EQ(test, do_insert(test, &h, 100 + 2 * j, 0,
							h.vbase, j % 20 == 0), 0);
		wh_check(test, &h);
		KUNIT_ASSERT_TRUE(test, h.nleaves >= 4);
		KUNIT_ASSERT_EQ(test, h.maxlevel, 1);
		wh_view(&h, &t);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &rp), 0);
		KUNIT_ASSERT_EQ(test, rp->nrows, h.nleaves);
		for (k = 0; k + 1 < h.nleaves; k++) {
			struct refs_row row;

			rows += h.leafrows[k];
			ll = mkkey(&h, h.m[rows - 1].id, l);
			rl = mkkey(&h, h.m[rows].id, r);
			wl = want_sep(&h, l, ll, r, rl, want);
			refs_page_row(rp, k, &row);
			KUNIT_EXPECT_EQ(test, row.key_len, wl);
			KUNIT_EXPECT_MEMEQ(test, row.key, want, wl);
		}
		/* the last row of the root: empty key, flag 0x2 */
		{
			struct refs_row row;

			refs_page_row(rp, rp->nrows - 1, &row);
			KUNIT_EXPECT_EQ(test, row.key_len, 0);
			KUNIT_EXPECT_EQ(test, row.flags, 0x2);
		}
		refs_page_put(rp);
		/*
		 * the first leaf is split by the insert share: its rows are
		 * the share's count (F-WR-050, D)
		 */
		KUNIT_EXPECT_GT(test, h.leafrows[0], 10);
		wh_close(&h);
	}
}

/* --- spec 057 T025: the order of 1.x directory tables ---------------------- */

/*
 * @nid file-ID rows with numbers above 2^32 and @nname names, put in out of
 * order: the tree reads back in the 1.x order. The pages are 3.x ones; the
 * order is the comparator's alone.
 */
static void v1x_order(struct kunit *test, u32 nid, u32 nname)
{
	static struct wh h;
	const u32 n = nid + nname;
	u32 *ids = refs_alloc(n * sizeof(*ids)), i, j, below = 0;
	u8 a[64], b[64];
	int c;

	KUNIT_ASSERT_NOT_NULL(test, ids);
	wh_open(test, &h, 3, WK_V1X, 0x130, 12);
	h.vbase = 16;
	h.sparse = true;
	for (i = 0; i < n; i++)
		ids[i] = i < nid ? i : V1X_NAMES + i - nid;
	for (i = n; i > 1; i--) {
		u32 t = ids[i - 1];

		j = rnd(&h) % i;
		ids[i - 1] = ids[j];
		ids[j] = t;
	}
	for (i = 0; i < n; i++) {
		int ret = do_insert(test, &h, ids[i], 0, h.vbase, false);

		KUNIT_ASSERT_EQ(test, ret, 0);
	}
	wh_check(test, &h);
	KUNIT_EXPECT_EQ(test, h.nm, n);
	/* the model's order is the 1.x one, and not that of the numbers */
	for (i = 1; i < n; i++) {
		u16 al = mkkey(&h, h.m[i - 1].id, a);
		u16 bl = mkkey(&h, h.m[i].id, b);

		KUNIT_ASSERT_EQ(test, h.cmp(h.upcase, a, al, b, bl, &c), 0);
		KUNIT_ASSERT_TRUE(test, c < 0);
		if (i < nid && refs_le64(a + 16) > refs_le64(b + 16))
			below++;
	}
	KUNIT_EXPECT_EQ(test, !!below, !!nid);
	for (i = 0; i < n; i += 3)
		KUNIT_ASSERT_EQ(test, do_delete(test, &h, ids[i], false), 0);
	wh_check(test, &h);
	wh_close(&h);
	refs_free(ids);
}

/* three cases: each has its own time limit on a slow (KASAN) kernel */
static void wedit_v1x_order_ids(struct kunit *test)
{
	v1x_order(test, 10000, 0);
}

static void wedit_v1x_order_names(struct kunit *test)
{
	v1x_order(test, 0, 10000);
}

static void wedit_v1x_order_mixed(struct kunit *test)
{
	v1x_order(test, 5000, 5000);
}

/* --- Q-107 (3): records of the old schema in 0x520 ------------------------ */

#define K520_N		4
#define K520_VLEN	640

static const char * const k520_names[K520_N] = {
	"Change Journal", "Reparse Index", "Security Descriptor Stream",
	"Volume Direct IO File",
};

static u16 k520_key(const char *name, u8 *k)
{
	u16 i, n = strlen(name);

	refs_put_le16(k, 0x30);
	refs_put_le16(k + 2, 1);
	for (i = 0; i < n; i++)
		refs_put_le16(k + 4 + 2 * i, (u8)name[i]);
	return 4 + 2 * n;
}

/* A record value: an embedded root of @schema, the rest a pattern */
static void k520_val(u8 *v, u32 len, u32 schema, u8 seed)
{
	u32 i;

	for (i = 0; i < len; i++)
		v[i] = (u8)(seed + 7 * i);
	refs_put_le32(v + REFS_IROOT_IHDR_OFF, REFS_IROOT_MIN_FIXED + 8);
	refs_put_le16(v + REFS_IROOT_FIXED_SIZE_OFF, REFS_IROOT_MIN_FIXED);
	refs_put_le32(v + REFS_IROOT_SCHEMA_OFF, schema);
}

struct k520_seen {
	const u8 (*want)[K520_VLEN];
	u32 found, same;
};

static int k520_row(void *ctx, const struct refs_row *row)
{
	struct k520_seen *c = ctx;
	struct refs_iroot ir;
	u8 k[64];
	u32 i;

	for (i = 1; i < K520_N; i++) {
		u16 kl = k520_key(k520_names[i], k);

		if (row->key_len != kl || memcmp(row->key, k, kl))
			continue;
		c->found++;
		if (row->val_len == K520_VLEN && !row->flags &&
		    !memcmp(row->val, c->want[i], K520_VLEN) &&
		    !refs_iroot_parse(row->val, row->val_len, &ir) &&
		    ir.schema == 0x180)
			c->same++;
	}
	return 0;
}

/*
 * Server 2025 leaves Reparse Index, Security Descriptor Stream and Volume
 * Direct IO File in 0x520 at 3.4's schema 0x180 and never converts them; a
 * writer copies them unchanged when it rewrites the table (F-WR-125
 * Q-107 (3)): the Change Journal row updated, enough other rows inserted
 * and deleted again that every leaf splits and merges, the three rows
 * keep their bytes
 */
static void wedit_sys520_kept(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wh h;
		static u8 want[K520_N][K520_VLEN];
		struct k520_seen seen = { .want = want };
		struct refs_tree t;
		u8 k[64], *nv;
		u16 kl;
		u32 j, n;

		wh_open(test, &h, i, WK_NAME, 0x130, 12);
		for (j = 0; j < K520_N; j++) {
			k520_val(want[j], K520_VLEN, j ? 0x180 : 0x1E0, j);
			kl = k520_key(k520_names[j], k);
			KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h.wt, k, kl, want[j],
								K520_VLEN, 0), 0);
			st_commit(&h);
		}
		for (n = 0; n < 2000 && h.wt.pages_below < 4; n++) {
			kl = mkkey(&h, 1000 + n, k);
			memset(h.vbuf, n, 300);
			KUNIT_ASSERT_EQ(test, refs_wtree_insert(&h.wt, k, kl, h.vbuf,
								300, 0), 0);
			st_commit(&h);
		}
		KUNIT_EXPECT_GE(test, h.wt.pages_below, 4);
		nv = h.vbuf;
		k520_val(nv, K520_VLEN + 64, 0x1E0, 0x55);
		kl = k520_key(k520_names[0], k);
		KUNIT_ASSERT_EQ(test, refs_wtree_update(&h.wt, k, kl, nv,
							K520_VLEN + 64, 0), 0);
		st_commit(&h);
		for (j = 0; j < n; j += 2) {
			kl = mkkey(&h, 1000 + j, k);
			KUNIT_ASSERT_EQ(test, refs_wtree_delete(&h.wt, k, kl), 0);
			st_commit(&h);
		}
		wh_view(&h, &t);
		KUNIT_ASSERT_FALSE(test, refs_tree_iter(&t, k520_row, &seen, NULL) < 0);
		KUNIT_EXPECT_EQ(test, seen.found, 3u);
		KUNIT_EXPECT_EQ(test, seen.same, 3u);
		wh_close(&h);
	}
}

/* --- a failed store call fails the handle and leaves the old tree ------------ */

static void wedit_fail(struct kunit *test)
{
	unsigned int i;
	u32 k;

	for (i = 0; i < NLAY; i += 2) {
		for (k = 1; k <= 6; k++) {
			static struct wh h;
			struct refs_pageref old;
			struct refs_tree t;
			struct itx c = { &h, 0, 0 };
			u32 j, pages = 0;
			int ret = 0;

			wh_open(test, &h, i, WK_OBJ, 0xE030, 0);
			h.vbase = 60;
			fill(test, &h, ORD_SHUF, 300, 0);
			h.calls = 0;
			h.fail_at = k;
			old = h.wt.root;
			/* a duplicate fails before anything changed: no failure */
			KUNIT_EXPECT_EQ(test, do_insert(test, &h, h.m[3].id, 1, 60,
							false), -EEXIST);
			KUNIT_EXPECT_FALSE(test, h.wt.failed);
			KUNIT_EXPECT_EQ(test, h.calls, 0);
			for (j = 0; j < 100 && !ret; j++) {
				old = h.wt.root;
				ret = do_insert(test, &h, 1000001 + 2 * j, 0,
						plen_of(&h, 1000001 + 2 * j) + 300,
						false);
			}
			KUNIT_ASSERT_EQ(test, ret, -EIO);
			KUNIT_EXPECT_TRUE(test, h.wt.failed);
			KUNIT_EXPECT_EQ(test, do_insert(test, &h, 7, 0, 8, false),
					-EIO);
			KUNIT_EXPECT_EQ(test, do_delete(test, &h, h.m[0].id,
							false), -EIO);
			/* the tree the caller keeps (the old root) is unchanged */
			t = h.t;
			t.root = &old;
			t.pc = &h.pc;
			KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, it_row, &c, NULL),
					0);
			KUNIT_EXPECT_EQ(test, c.i, h.nm);
			KUNIT_EXPECT_EQ(test, c.bad, 0);
			KUNIT_EXPECT_EQ(test, refs_wchk_tree(&t, WCHK_WRITER,
							     &pages, NULL), 0);
			wh_close(&h);
		}
	}
}

/* ---- ReFS 1.x: roots in a row value (spec 057 T024, FR-018, FR-052) ---- */

#define V1X_BLOCKS	256
/* child rows of an inner page: 24-byte keys, the last without; index entries */
#define INNER_ROWS	((0x4000 - 0x58 - 44) / 68 + 1)

/* A page store: the old copy of a page is free after the new one is put */
struct v1xst {
	struct refs_vbr v;
	struct refs_dev *dev;
	struct refs_pctx pc;
	bool *used;
	u32 puts;
};

static int v1xst_free(void *ctx, const struct refs_pageref *ref)
{
	struct v1xst *s = ctx;

	if (ref->lcn[0] >= V1X_BLOCKS || !s->used[ref->lcn[0]])
		return -EINVAL;
	s->used[ref->lcn[0]] = false;
	return 0;
}

static int v1xst_put(void *ctx, const struct refs_wnode *n,
		     const struct refs_pageref *old, struct refs_pageref *out)
{
	struct v1xst *s = ctx;
	u64 lcn[REFS_REF_LCNS] = { 0 };
	struct refs_wpage_args a;
	struct refs_wpage pg;
	int ret;

	while (lcn[0] < V1X_BLOCKS && s->used[lcn[0]])
		lcn[0]++;
	if (lcn[0] == V1X_BLOCKS)
		return -ENOSPC;
	refs_wnode_args(n, &a);
	a.lcns = lcn;
	ret = refs_wpage_init(&pg, &a);
	if (!ret)
		ret = refs_wnode_emit(n, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret)
		ret = refs_dev_write_block(s->dev, &s->v, lcn[0], pg.data);
	*out = pg.ref;
	refs_wpage_free(&pg);
	s->used[lcn[0]] = true;
	s->puts++;
	return ret || !old ? ret : v1xst_free(ctx, old);
}

static const struct refs_wtree_ops v1xst_ops = {
	.put = v1xst_put,
	.free = v1xst_free,
};

/* Extent @i of a stream table, or a record's row of 200 bytes */
static int v1x_add(struct refs_wtree *wt, u32 i)
{
	u8 b[24 + 200] = {};

	refs_put_le64(b, i + 1);
	refs_put_le64(b + 8, 1);
	refs_put_le64(b + 16, 4 * i);
	if (wt->schema == 0x120)
		return refs_wtree_insert(wt, b, 16, b, 32, 0);
	return refs_wtree_insert(wt, b, 24, b + 24, 200, 8);
}

static void v1x_root(struct kunit *test, const struct refs_wtree *wt, u32 level,
		     u64 pages, u64 rows)
{
	const u8 *b = wt->emb;
	const u8 *h = b + refs_le32(b);

	KUNIT_EXPECT_EQ(test, wt->emb_len, wt->schema == 0x120 ? 0x160 : 0x410);
	KUNIT_EXPECT_EQ(test, h[0x0C], level);
	KUNIT_EXPECT_EQ(test, h[0x0D], level ? 3 : 2);
	KUNIT_EXPECT_EQ(test, refs_le64(b + 0x18), pages);
	KUNIT_EXPECT_EQ(test, refs_le64(b + 0x20), level ? rows : 0);
	KUNIT_EXPECT_EQ(test, refs_wtree_check(wt), 0);
}

/*
 * A record and a stream table grow into pages when their value is full, at
 * the row count of the facts, and stay there: a record over its root gets one
 * inner page (F-V1X-045 (c)). What no fact shows, a second leaf of a stream table
 * and a second inner page, is refused before the first page is put, and the
 * handle stays usable
 */
static void wedit_v1x_embedded(struct kunit *test)
{
	static const struct refs_wpolicy pol = { .insert_split_pct = 90,
		.grow_split_pct = 90, .empty = REFS_WPOL_EMPTY_KEEP_ROOT };
	static const u32 schema[2] = { 0x120, 0x110 };
	u8 *img = refs_zalloc(V1X_BLOCKS * 0x4000);
	bool *used = refs_zalloc(V1X_BLOCKS);
	u32 k;

	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_NOT_NULL(test, used);
	for (k = 0; k < 2; k++) {
		const u32 fit = k ? 2 : 3, tsa = k ? 0x80 : 0x60;
		struct refs_wnode n = {};
		struct refs_wtree wt;
		struct refs_tree t = {};
		struct v1xst s = { .used = used };
		u8 val[0x410], key[24] = {};
		u32 len, i, j, puts;
		bool level2 = false;
		int ret = 0;

		memset(used, 0, V1X_BLOCKS);
		rb_v1x_geom(&s.v, 1 + k, V1X_BLOCKS);
		KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, V1X_BLOCKS * 0x4000,
							    &s.dev), 0);
		s.pc.dev = s.dev;
		s.pc.v = &s.v;
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &s.v, 0x701, schema[k],
						      0, true, NULL, tsa,
						      refs_cmp_extent_key, NULL),
				0);
		KUNIT_ASSERT_EQ(test, refs_wnode_emit_emb(&n, val, sizeof(val),
							  &len), 0);
		refs_wnode_release(&n);
		t.pc = &s.pc;
		t.table_id = 0x701;
		t.cmp = refs_cmp_extent_key;
		t.emb = val;
		t.emb_len = len;
		KUNIT_ASSERT_EQ(test, refs_wtree_open(&wt, &t, &pol), 0);
		wt.ops = &v1xst_ops;
		wt.ops_ctx = &s;
		for (i = 0; i < fit; i++) {
			KUNIT_ASSERT_EQ(test, v1x_add(&wt, i), 0);
			v1x_root(test, &wt, 0, 0, i + 1);
		}
		KUNIT_EXPECT_EQ(test, s.puts, 0);
		KUNIT_ASSERT_EQ(test, v1x_add(&wt, i), 0);
		KUNIT_EXPECT_EQ(test, s.puts, 1);
		v1x_root(test, &wt, 1, 1, ++i);
		for (;; i++) {
			puts = s.puts;
			ret = v1x_add(&wt, i);
			if (ret || i > 20000)
				break;
			/* level 2: the new leaf, its neighbour, the inner page */
			if (k && !level2 && wt.emb[refs_le32(wt.emb) + 0x0C] == 2) {
				KUNIT_EXPECT_EQ(test, s.puts, puts + 3);
				KUNIT_EXPECT_GE(test, wt.pages_below, 10);
				v1x_root(test, &wt, 2, wt.pages_below, i + 1);
				level2 = true;
			}
		}
		/* the next leaf, or the leaf the inner page has no room for */
		KUNIT_EXPECT_EQ(test, ret, -EFBIG);
		KUNIT_EXPECT_EQ(test, s.puts, puts);
		KUNIT_EXPECT_FALSE(test, wt.failed);
		if (!k)
			KUNIT_EXPECT_EQ(test, i, (0x4000 - 0x58) / 52);
		else
			KUNIT_EXPECT_EQ(test, wt.pages_below, INNER_ROWS + 1);
		v1x_root(test, &wt, 1 + k, wt.pages_below, i);

		/* it does not go back into the value */
		while (i-- > 0) {
			refs_put_le64(key, i + 1);
			refs_put_le64(key + 8, 1);
			refs_put_le64(key + 16, 4 * i);
			KUNIT_ASSERT_EQ(test, refs_wtree_delete(&wt, key,
								k ? 24 : 16), 0);
		}
		for (j = 0, puts = 0; j < V1X_BLOCKS; j++)
			puts += s.used[j];
		KUNIT_EXPECT_EQ(test, puts, 1 + k);
		v1x_root(test, &wt, 1 + k, 1 + k, 0);
		refs_wtree_close(&wt);

		/* a tree of a level or width the writer does not write */
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &s.v, 0x701, schema[k],
						      1 + k, true, NULL, tsa,
						      refs_cmp_extent_key, NULL),
				0);
		memset(val, 0, sizeof(val));
		refs_put_le64(key, 5);
		for (i = 0; i < 2; i++) {
			struct refs_pageref ref;
			u64 lcn[REFS_REF_LCNS] = { 8 + i };

			KUNIT_ASSERT_EQ(test, refs_pageref_build(&ref, REFS_CSUM_CRC64,
								 lcn, 1, val, 64), 0);
			KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&n, key, i ? 0 : 16,
								   &ref, i), 0);
		}
		n.pages_below = 2;
		KUNIT_ASSERT_EQ(test, refs_wnode_emit_emb(&n, val, sizeof(val),
							  &len), 0);
		refs_wnode_release(&n);
		KUNIT_ASSERT_EQ(test, refs_wtree_open_counted(&wt, &t, &pol, 2, 9),
				0);
		wt.ops = &v1xst_ops;
		wt.ops_ctx = &s;
		KUNIT_EXPECT_EQ(test, v1x_add(&wt, 1), -EFBIG);
		KUNIT_EXPECT_FALSE(test, wt.failed);
		refs_wtree_close(&wt);
		refs_dev_put(s.dev);
	}
	refs_free(used);
	refs_free(img);
}

static struct kunit_case refs_wedit_test_cases[] = {
	KUNIT_CASE(wedit_basic),
	KUNIT_CASE(wedit_split_orders),
	KUNIT_CASE(wedit_split_share),
	KUNIT_CASE(wedit_three_levels),
	KUNIT_CASE(wedit_big_rows),
	KUNIT_CASE(wedit_update),
	KUNIT_CASE(wedit_update_split),
	KUNIT_CASE(wedit_delta_page),
	KUNIT_CASE(wedit_flag4),
	KUNIT_CASE(wedit_delete_all),
	KUNIT_CASE(wedit_shrink),
	KUNIT_CASE(wedit_deep_delete),
	KUNIT_CASE(wedit_mixed),
	KUNIT_CASE(wedit_dead_rows),
	KUNIT_CASE(wedit_merge),
	KUNIT_CASE(wedit_every_second),
	KUNIT_CASE(wedit_name_seps),
	KUNIT_CASE(wedit_v1x_order_ids),
	KUNIT_CASE(wedit_v1x_order_names),
	KUNIT_CASE(wedit_v1x_order_mixed),
	KUNIT_CASE(wedit_sys520_kept),
	KUNIT_CASE(wedit_fail),
	KUNIT_CASE(wedit_v1x_embedded),
	{}
};

static struct kunit_suite refs_wedit_test_suite = {
	.name = "refs_wedit",
	.test_cases = refs_wedit_test_cases,
};

kunit_test_suite(refs_wedit_test_suite);
