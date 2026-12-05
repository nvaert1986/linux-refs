// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wbulk_test.c - KUnit tests for the bulk build and the embedded roots
 * of the B+ tree writer (spec 032 part D, T030 to T033). Pages go to a page
 * store in memory (struct refs_wtree_ops) and are read back by the reader.
 * Keys and values are invented.
 */
#include <kunit/test.h>

#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_ns.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wbulk.h"
#include "../refs_wpolicy.h"
#include "refs_build.h"
#include "refs_wchk.h"

#define TID		0x22
#define NLAY		6
#define ST_FIRST	8

static const struct refs_bparams bp_lay[NLAY] = {
	{ 4, 4096, 8192 }, { 7, 4096, 8192 }, { 14, 4096, 8192 },
	{ 4, 65536, 512 }, { 7, 65536, 512 }, { 14, 65536, 512 },
};

enum wk { WK_OBJ, WK_NAME, WK_KEYED };

struct bh {
	const struct refs_bparams *bp;
	struct refs_vbr v;
	struct refs_dev *dev;
	struct refs_pctx pc;
	u32 next, nslots, cpp, puts;
	u64 clock;
	u16 *upcase;
	/* what a walk saw */
	u32 nleaves, minrows, maxlevel, ninner;
	u32 leafrows[512];
};

static int bh_put(void *ctx, const struct refs_wnode *n,
		  const struct refs_pageref *old, struct refs_pageref *out)
{
	struct bh *h = ctx;
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 j;
	int ret;

	if (h->next >= h->nslots)
		return -ENOSPC;
	for (j = 0; j < h->cpp; j++)
		lcns[j] = ST_FIRST + (u64)h->next * h->cpp + j;
	h->next++;
	h->puts++;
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
		ret = refs_dev_write(h->dev, lcns[0] * h->v.cluster_size, pg.data,
				     pg.size);
	if (!ret)
		*out = pg.ref;
	refs_wpage_free(&pg);
	return ret;
}

static const struct refs_wtree_ops bh_ops = { .put = bh_put };

static void bh_open(struct kunit *test, struct bh *h, unsigned int lay)
{
	const struct refs_bparams *bp = &bp_lay[lay];
	u8 sec[REFS_VBR_SECTOR_SIZE];
	u8 *zero = refs_zalloc(rb_bytes(bp));
	u32 i;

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
	h->cpp = h->v.clusters_per_page;
	h->nslots = (bp->clusters - ST_FIRST) / h->cpp;
	h->upcase = refs_alloc(REFS_UPCASE_ENTRIES * sizeof(*h->upcase));
	KUNIT_ASSERT_NOT_NULL(test, h->upcase);
	for (i = 0; i < REFS_UPCASE_ENTRIES; i++)
		h->upcase[i] = i;
	for (i = 'a'; i <= 'z'; i++)
		h->upcase[i] = i - 0x20;
}

static void bh_close(struct bh *h)
{
	refs_dev_put(h->dev);
	refs_free(h->upcase);
}

/* The rows of a kind: id i gives key and value, always rising with i */
struct bset {
	enum wk kind;
	u32 n, namelen, plen;
	u8 *kbuf, *vbuf;
	struct refs_row *rows;
};

static u16 mkkey(const struct bset *s, u64 id, u8 *k)
{
	u32 i, nl = s->namelen;
	u64 x = id;

	if (s->kind != WK_NAME) {
		rb_obj_key(k, id);
		return 16;
	}
	refs_put_le16(k, 0x30);
	refs_put_le16(k + 2, 1);
	for (i = 0; i < nl; i++) {
		bool dig = i >= nl - 8;
		u16 u = 'q';

		if (dig) {
			u = '0' + x / 10000000UL % 10;
			x = (x % 10000000UL) * 10;
		}
		refs_put_le16(k + 4 + 2 * i, u);
	}
	return 4 + 2 * nl;
}

static void bset_make(struct kunit *test, struct bset *s, enum wk kind, u32 n,
		      u32 namelen, u32 plen)
{
	u32 i, kmax = kind == WK_NAME ? 4 + 2 * namelen : 16;
	u32 vmax = 16 + plen + kmax;

	memset(s, 0, sizeof(*s));
	s->kind = kind;
	s->n = n;
	s->namelen = namelen;
	s->plen = plen;
	s->kbuf = refs_alloc((size_t)n * kmax + 1);
	s->vbuf = refs_alloc((size_t)n * vmax + 1);
	s->rows = refs_zalloc(sizeof(*s->rows) * (n + 1));
	KUNIT_ASSERT_TRUE(test, s->kbuf && s->vbuf && s->rows);
	for (i = 0; i < n; i++) {
		u8 *k = s->kbuf + (size_t)i * kmax, *v = s->vbuf + (size_t)i * vmax;
		u32 vl = 0, j;

		s->rows[i].key = k;
		s->rows[i].key_len = mkkey(s, i + 1, k);
		if (kind == WK_KEYED) {
			memcpy(v, k, s->rows[i].key_len);
			vl = s->rows[i].key_len;
		}
		for (j = 0; j < plen; j++)
			v[vl + j] = (u8)(i * 7 + j);
		s->rows[i].val = v;
		s->rows[i].val_len = vl + plen;
	}
}

static void bset_free(struct bset *s)
{
	refs_free(s->kbuf);
	refs_free(s->vbuf);
	refs_free(s->rows);
}

struct itx {
	const struct bset *s;
	u32 i, bad;
};

static int it_row(void *ctx, const struct refs_row *row)
{
	struct itx *c = ctx;
	const struct refs_row *w;

	if (c->i >= c->s->n) {
		c->bad++;
		return 0;
	}
	w = &c->s->rows[c->i++];
	if (row->key_len != w->key_len || memcmp(row->key, w->key, w->key_len) ||
	    row->val_len != w->val_len || memcmp(row->val, w->val, w->val_len))
		c->bad++;
	return 0;
}

static int hit(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

static void bh_seen(void *ctx, const u64 *lcns, u32 nlcns,
		    const struct refs_page *pg)
{
	struct bh *h = ctx;

	if (pg->level > h->maxlevel)
		h->maxlevel = pg->level;
	if (pg->level) {
		h->ninner++;
		return;
	}
	if (h->nleaves < ARRAY_SIZE(h->leafrows))
		h->leafrows[h->nleaves] = pg->nrows;
	h->nleaves++;
	if (pg->nrows < h->minrows)
		h->minrows = pg->nrows;
}

static refs_key_cmp bset_cmp(const struct bset *s)
{
	return s->kind == WK_NAME ? refs_ns_key_cmp : refs_cmp_obj_key;
}

static u32 bset_schema(const struct bset *s)
{
	return s->kind == WK_NAME ? 0x130 : s->kind == WK_KEYED ? 0xE040 : 0x140;
}

/* Build the table and check everything the reader and the checker see */
static void bulk_run(struct kunit *test, struct bh *h, const struct bset *s,
		     u8 pct, u64 *pages_out)
{
	struct refs_wbulk a = {
		.v = &h->v, .ops = &bh_ops, .ops_ctx = h, .table_id = TID,
		.schema = bset_schema(s), .cmp = bset_cmp(s),
		.cmp_ctx = h->upcase, .upcase = h->upcase, .fill_pct = pct,
	};
	struct refs_pageref root;
	struct refs_tree t = {};
	struct refs_tree_info info;
	struct itx c = { s, 0, 0 };
	struct refs_pctx pcs = h->pc;
	const char *why = NULL;
	u64 pb = 0, tr = 0, rpb, rtr;
	u32 pages = 0, i, found;

	KUNIT_ASSERT_EQ(test, refs_wtree_bulk(&a, s->rows, s->n, &root, &pb,
					      &tr), 0);
	KUNIT_EXPECT_EQ(test, tr, s->n);
	t.pc = &pcs;
	t.root = &root;
	t.table_id = TID;
	t.cmp = a.cmp;
	t.cmp_ctx = h->upcase;
	h->nleaves = 0;
	h->ninner = 0;
	h->maxlevel = 0;
	h->minrows = ~0U;
	pcs.seen = bh_seen;
	pcs.seen_ctx = h;
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, it_row, &c, &info), 0);
	pcs.seen = NULL;
	KUNIT_EXPECT_EQ(test, c.i, s->n);
	KUNIT_EXPECT_EQ(test, c.bad, 0);
	KUNIT_EXPECT_EQ(test, info.rows, s->n);
	KUNIT_EXPECT_EQ(test, refs_wchk_tree(&t, WCHK_WRITER, &pages, &why), 0);
	KUNIT_EXPECT_EQ(test, pages, pb + 1);
	KUNIT_EXPECT_EQ(test, h->puts, pb + 1);
	KUNIT_EXPECT_EQ(test, refs_wtree_recount(&t, &rpb, &rtr), 0);
	KUNIT_EXPECT_EQ(test, rpb, pb);
	KUNIT_EXPECT_EQ(test, rtr, tr);
	/* a single page tree is a root leaf */
	if (!pb)
		KUNIT_EXPECT_EQ(test, h->maxlevel, 0);
	else
		KUNIT_EXPECT_GE(test, h->maxlevel, 1);
	/* every key is found (a sample for the big ones) */
	for (i = 0; i < s->n; i += s->n > 400 ? 7 : 1) {
		found = 0;
		KUNIT_EXPECT_EQ(test, refs_tree_lookup(&t, s->rows[i].key,
						       s->rows[i].key_len, hit,
						       &found, NULL), 0);
		KUNIT_EXPECT_EQ(test, found, 1);
	}
	if (pages_out)
		*pages_out = pb;
}

/* T030, T031: counts, levels, no leaf under two rows, per version and size */
static void bulk_shapes(struct kunit *test)
{
	static const u32 counts[] = { 0, 1, 2, 387, 10000 };
	unsigned int lay, ci, kind;

	for (lay = 0; lay < NLAY; lay++) {
		for (ci = 0; ci < ARRAY_SIZE(counts); ci++) {
			for (kind = WK_OBJ; kind <= WK_KEYED; kind++) {
				struct bh *h = kunit_kzalloc(test, sizeof(*h),
							     GFP_KERNEL);
				struct bset s;
				u64 pages;

				KUNIT_ASSERT_NOT_NULL(test, h);
				bh_open(test, h, lay);
				bset_make(test, &s, kind, counts[ci],
					  kind == WK_NAME ? 40 : 0, 8);
				bulk_run(test, h, &s, 0, &pages);
				if (pages)
					KUNIT_EXPECT_GE(test, h->minrows, 2);
				bset_free(&s);
				bh_close(h);
			}
		}
	}
}

/* Fill: all leaves but the last two hold the rows 90 % of a page allows */
static void bulk_fill(struct kunit *test)
{
	static const u8 pcts[] = { 0, 50, 90, 100 };
	unsigned int lay, pi;

	for (lay = 0; lay < NLAY; lay++) {
		for (pi = 0; pi < ARRAY_SIZE(pcts); pi++) {
			struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
			struct bset s;
			u32 cap, per, i, pct = pcts[pi] ? pcts[pi] : 90;
			u64 pages;

			KUNIT_ASSERT_NOT_NULL(test, h);
			bh_open(test, h, lay);
			bset_make(test, &s, WK_OBJ, 5000, 0, 8);
			bulk_run(test, h, &s, pcts[pi], &pages);
			/* a row is 16 + 16 + 8 bytes, with its slot 44 */
			cap = h->v.page_size - 0x58 - REFS_IHDR_SIZE;
			per = (u32)((u64)cap * pct / 100) / 44;
			KUNIT_ASSERT_TRUE(test, h->nleaves >= 3);
			for (i = 0; i + 2 < h->nleaves && i < ARRAY_SIZE(h->leafrows);
			     i++)
				KUNIT_EXPECT_EQ_MSG(test, h->leafrows[i], per,
						    "leaf %u of %u at %u%%", i,
						    h->nleaves, pct);
			bset_free(&s);
			bh_close(h);
		}
	}
}

/* Two levels of names: the separators are the cut names of F-WR-050 */
static void bulk_names(struct kunit *test)
{
	struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
	struct bset s;
	struct refs_wbulk a;
	struct refs_pageref root;
	struct refs_tree t = {};
	struct refs_page *pg;
	struct refs_row row;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, h);
	bh_open(test, h, 0);
	bset_make(test, &s, WK_NAME, 800, 20, 100);
	a = (struct refs_wbulk) {
		.v = &h->v, .ops = &bh_ops, .ops_ctx = h, .table_id = TID,
		.schema = 0x130, .cmp = refs_ns_key_cmp, .cmp_ctx = h->upcase,
		.upcase = h->upcase,
	};
	KUNIT_ASSERT_EQ(test, refs_wtree_bulk(&a, s.rows, s.n, &root, NULL, NULL),
			0);
	t.pc = &h->pc;
	t.root = &root;
	t.table_id = TID;
	t.cmp = refs_ns_key_cmp;
	t.cmp_ctx = h->upcase;
	KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
	KUNIT_ASSERT_EQ(test, pg->level, 1);
	KUNIT_EXPECT_EQ(test, pg->node_flags & 3, 3);
	KUNIT_ASSERT_TRUE(test, pg->nrows >= 3);
	for (i = 0; i + 1 < pg->nrows; i++) {
		refs_page_row(pg, i, &row);
		/* shorter than a name: cut one unit after the first difference */
		KUNIT_EXPECT_LE(test, row.key_len, 4 + 2 * 20);
		KUNIT_EXPECT_EQ(test, row.flags, 0);
	}
	refs_page_row(pg, pg->nrows - 1, &row);
	KUNIT_EXPECT_EQ(test, row.key_len, 0);
	KUNIT_EXPECT_EQ(test, row.flags, 2);
	refs_page_put(pg);
	bset_free(&s);
	bh_close(h);
}

/* T032: the row counts of the format tables of a new volume (F-WR-068, F-WR-069) */
static void bulk_format_tables(struct kunit *test)
{
	static const struct { u32 id; u32 n4k; u32 n64k; bool not314; } tbl[] = {
		{ 0x7, 387, 27, false }, { 0x8, 387, 27, false },
		{ 0x9, 2, 2, false }, { 0xA, 2, 2, false }, { 0xD, 0, 0, false },
		{ 0x500, 3, 3, false }, { 0x501, 3, 3, false },
		{ 0x530, 2, 2, false }, { 0x540, 0, 0, false },
		{ 0x541, 0, 0, false }, { 0x600, 1, 1, false },
		{ 0x520, 7, 7, true },
	};
	unsigned int lay, t;

	for (lay = 0; lay < NLAY; lay++) {
		for (t = 0; t < ARRAY_SIZE(tbl); t++) {
			struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
			struct bset s;
			bool big = bp_lay[lay].cluster_size == 4096;
			u32 n = big ? tbl[t].n4k : tbl[t].n64k;
			u64 pages;

			KUNIT_ASSERT_NOT_NULL(test, h);
			bh_open(test, h, lay);
			if (tbl[t].id == 0x520 && bp_lay[lay].minor == 14)
				n = 1;
			bset_make(test, &s, WK_OBJ, n, 0, tbl[t].id == 0x7 ||
				  tbl[t].id == 0x8 ? 32 : 8);
			bulk_run(test, h, &s, 0, &pages);
			/* 387 upcase rows at 4 KiB fill more than one leaf; a few rows do not */
			if (n == 387 && big)
				KUNIT_EXPECT_GE(test, pages, 1);
			else if (n <= 7)
				KUNIT_EXPECT_EQ(test, pages, 0);
			bset_free(&s);
			bh_close(h);
		}
	}
}

/* Long names make long separators: three levels at 4 KiB, root over inner nodes */
static void bulk_deep(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < 3; lay++) {
		struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
		struct bset s;
		u64 pages;

		KUNIT_ASSERT_NOT_NULL(test, h);
		bh_open(test, h, lay);
		bset_make(test, &s, WK_NAME, 10000, 120, 0);
		bulk_run(test, h, &s, 0, &pages);
		KUNIT_EXPECT_GE(test, h->maxlevel, 2);
		KUNIT_EXPECT_GE(test, h->ninner, 3);
		bset_free(&s);
		bh_close(h);
	}
}

/* Order and size refusals */
static void bulk_refusals(struct kunit *test)
{
	struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
	struct bset s;
	struct refs_wbulk a;
	struct refs_pageref root;
	struct refs_row tmp;
	u8 *big = kunit_kzalloc(test, 0x5000, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, h);
	KUNIT_ASSERT_NOT_NULL(test, big);
	bh_open(test, h, 2);
	bset_make(test, &s, WK_OBJ, 10, 0, 8);
	a = (struct refs_wbulk) {
		.v = &h->v, .ops = &bh_ops, .ops_ctx = h, .table_id = TID,
		.schema = 0x140, .cmp = refs_cmp_obj_key,
	};
	tmp = s.rows[3];
	s.rows[3] = s.rows[4];
	s.rows[4] = tmp;
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, s.n, &root, NULL, NULL),
			-EINVAL);
	s.rows[3] = s.rows[4];
	s.rows[4] = tmp;
	s.rows[2] = s.rows[3];
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, s.n, &root, NULL, NULL),
			-EEXIST);
	bset_free(&s);
	bset_make(test, &s, WK_OBJ, 10, 0, 8);
	/* a row no page holds */
	s.rows[9].val = big;
	s.rows[9].val_len = 0x5000;
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, s.n, &root, NULL, NULL),
			-E2BIG);
	/* an unknown schema without an area length */
	a.schema = 0x777;
	s.rows[9].val_len = 8;
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, s.n, &root, NULL, NULL),
			-EOPNOTSUPP);
	a.fill_pct = 101;
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, s.n, &root, NULL, NULL),
			-EINVAL);
	a.fill_pct = 0;
	a.schema = 0x140;
	/*
	 * a row count beyond the bound is refused before any array is sized:
	 * U32_MAX rows made n + 2 wrap to 1 and the arrays 4 bytes long
	 */
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, U32_MAX, &root, NULL,
					      NULL), -E2BIG);
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, U32_MAX - 1, &root, NULL,
					      NULL), -E2BIG);
	KUNIT_EXPECT_EQ(test, refs_wtree_bulk(&a, s.rows, REFS_WBULK_MAX_ROWS + 1,
					      &root, NULL, NULL), -E2BIG);
	bset_free(&s);
	bh_close(h);
}

/* --- embedded roots ------------------------------------------------------ */

/* Rows of a small record: a name row in its own form and an attribute row */
static void emb_rows(const struct bh *h, struct refs_row *r, u8 *k0, u8 *k1,
		     u8 *v1)
{
	u32 i;

	/* 8-byte prefix, sub-key (2, 0x8000, 0x39, 5), parent id, 0, name "a" */
	memset(k0, 0, 40);
	refs_put_le32(k0, 0x1a);
	refs_put_le16(k0 + 8, 2);
	refs_put_le16(k0 + 10, 0x8000);
	refs_put_le16(k0 + 12, 0x39);
	refs_put_le16(k0 + 14, 5);
	refs_put_le64(k0 + 16, 0x600);
	refs_put_le16(k0 + 32, 'a');
	r[0].key = k0;
	r[0].key_len = 34;
	r[0].val = k0 + 8;
	r[0].val_len = 26;
	r[0].flags = 0;
	memset(k1, 0, 24);
	refs_put_le32(k1, 0x8c);
	refs_put_le32(k1 + 8, 0x90);
	for (i = 0; i < 4; i++)
		refs_put_le16(k1 + 12 + 2 * i, "$I30"[i]);
	for (i = 0; i < 140; i++)
		v1[i] = (u8)i;
	r[1].key = k1;
	r[1].key_len = 20;
	r[1].val = v1;
	r[1].val_len = 140;
	r[1].flags = 0;
}

/* T033: sizes per version, the key index at the end, read back */
static void emb_sizes(struct kunit *test)
{
	static const struct { u8 minor; u32 schema; u32 want; } cases[] = {
		{ 4, 0x190, 640 }, { 7, 0x1D0, 640 }, { 14, 0x1F0, 0 },
		{ 4, 0x180, 640 }, { 7, 0x1C0, 800 }, { 14, 0x1E0, 0 },
	};
	unsigned int c;

	for (c = 0; c < ARRAY_SIZE(cases); c++) {
		struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
		struct refs_wbulk a = { .table_id = 0 };
		struct refs_row rows[2];
		struct refs_page *pg;
		u8 k0[40], k1[24], v1[140], tsa[128], out[0x400];
		u32 len = 0, i, want, lay = 2;

		KUNIT_ASSERT_NOT_NULL(test, h);
		if (cases[c].minor == 4)
			lay = 0;
		else if (cases[c].minor == 7)
			lay = 1;
		bh_open(test, h, lay);
		emb_rows(h, rows, k0, k1, v1);
		for (i = 0; i < sizeof(tsa); i++)
			tsa[i] = (u8)(0xA0 + i);
		a.v = &h->v;
		a.schema = cases[c].schema;
		a.tsa = tsa;
		KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, rows, 2, out,
							  sizeof(out), &len), 0);
		/* 3.14: used bytes rounded to 8: 0xA8 + 0x28 + 56 + 184 + 8 */
		want = cases[c].want;
		if (!want)
			want = 456;
		KUNIT_EXPECT_EQ(test, len, want);
		pg = refs_zalloc(sizeof(*pg));
		KUNIT_ASSERT_NOT_NULL(test, pg);
		KUNIT_ASSERT_EQ(test, refs_node_embedded(pg, out, len, 0, 0), 0);
		KUNIT_EXPECT_EQ(test, pg->schema, cases[c].schema);
		KUNIT_EXPECT_EQ(test, pg->nrows, 2);
		KUNIT_EXPECT_EQ(test, pg->pages_below, 0);
		KUNIT_EXPECT_EQ(test, pg->tree_rows, 2);
		KUNIT_EXPECT_EQ(test, pg->ihdr, 0xA8);
		KUNIT_EXPECT_EQ(test, pg->node_flags, 2);
		KUNIT_EXPECT_EQ(test, pg->level, 0);
		/* the key index ends at the end of the value (F-WR-095) */
		KUNIT_EXPECT_EQ(test, refs_le32(out + 0xA8 +
						REFS_IHDR_KIDX_END_OFF),
				len - 0xA8);
		KUNIT_EXPECT_EQ(test, pg->kidx + 8, len);
		KUNIT_EXPECT_MEMEQ(test, out + 0x28, tsa, sizeof(tsa));
		for (i = 0; i < 2; i++) {
			struct refs_row r;

			refs_page_row(pg, i, &r);
			KUNIT_EXPECT_EQ(test, r.key_len, rows[i].key_len);
			KUNIT_EXPECT_MEMEQ(test, r.key, rows[i].key, r.key_len);
			KUNIT_EXPECT_EQ(test, r.val_len, rows[i].val_len);
			KUNIT_EXPECT_MEMEQ(test, r.val, rows[i].val, r.val_len);
		}
		refs_page_put(pg);
		bh_close(h);
	}
}

/* Overflow: more rows than the fixed size holds is -E2BIG, never a tree */
static void emb_overflow(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < 3; lay++) {
		struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
		struct refs_wbulk a = {};
		struct bset s;
		u8 *out = kunit_kzalloc(test, 0x3000, GFP_KERNEL);
		u32 len = 0;

		KUNIT_ASSERT_NOT_NULL(test, h);
		KUNIT_ASSERT_NOT_NULL(test, out);
		bh_open(test, h, lay);
		bset_make(test, &s, WK_OBJ, 300, 0, 8);
		a.v = &h->v;
		a.schema = lay == 1 ? 0x1D0 : lay == 0 ? 0x190 : 0x1F0;
		KUNIT_EXPECT_EQ(test, refs_wbulk_embedded(&a, s.rows, 300, out,
							  0x3000, &len), -E2BIG);
		/* a room that is too small */
		KUNIT_EXPECT_EQ(test, refs_wbulk_embedded(&a, s.rows, 2, out, 100,
							  &len), -ENOSPC);
		/* a schema without a record size rule */
		a.schema = 0x130;
		KUNIT_EXPECT_EQ(test, refs_wbulk_embedded(&a, s.rows, 2, out,
							  0x3000, &len), -EINVAL);
		bset_free(&s);
		bh_close(h);
	}
}

/* 3.14: 0x200 stream tables are at least 248 bytes, then fit the rows */
static void emb_stream2(struct kunit *test)
{
	struct bh *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
	struct refs_wbulk a = {};
	struct bset s;
	u8 *out = kunit_kzalloc(test, 0x1000, GFP_KERNEL);
	u32 len = 0;

	KUNIT_ASSERT_NOT_NULL(test, h);
	KUNIT_ASSERT_NOT_NULL(test, out);
	bh_open(test, h, 2);
	bset_make(test, &s, WK_OBJ, 2, 0, 8);
	a.v = &h->v;
	a.schema = 0x200;
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, s.rows, 0, out, 0x1000,
						  &len), 0);
	KUNIT_EXPECT_EQ(test, len, 248);
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, s.rows, 1, out, 0x1000,
						  &len), 0);
	KUNIT_EXPECT_EQ(test, len, 248);
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, s.rows, 2, out, 0x1000,
						  &len), 0);
	KUNIT_EXPECT_EQ(test, len, 264);
	bset_free(&s);
	bset_make(test, &s, WK_OBJ, 8, 0, 8);
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, s.rows, 8, out, 0x1000,
						  &len), 0);
	KUNIT_EXPECT_EQ(test, len % 8, 0);
	KUNIT_EXPECT_GT(test, len, 248);
	bset_free(&s);
	bh_close(h);
}

static struct kunit_case refs_wbulk_test_cases[] = {
	KUNIT_CASE(bulk_shapes),
	KUNIT_CASE(bulk_fill),
	KUNIT_CASE(bulk_format_tables),
	KUNIT_CASE(bulk_names),
	KUNIT_CASE(bulk_deep),
	KUNIT_CASE(bulk_refusals),
	KUNIT_CASE(emb_sizes),
	KUNIT_CASE(emb_overflow),
	KUNIT_CASE(emb_stream2),
	{}
};

static struct kunit_suite refs_wbulk_test_suite = {
	.name = "refs_wbulk",
	.test_cases = refs_wbulk_test_cases,
};

kunit_test_suite(refs_wbulk_test_suite);
