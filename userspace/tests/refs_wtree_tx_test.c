// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtree_tx_test.c - tree edits inside a write transaction (spec 032
 * part E, T007, T008, T036 to T039): refs_wtree_insert() and
 * refs_wtree_delete() on struct refs_wtree_tx_ops, committed through spec
 * 030, on the builder volumes (3.4, 3.7, 3.14 at 4 KiB and 64 KiB). The
 * table is the object 0x500: its root lives in its row of both object
 * table copies (F-OBJ-010), as a directory's does. Cases: the real
 * splitter in a transaction (T036), the root stored in the object table row
 * (T037), a failing allocator and no leaked page (T038), every cut point of
 * the commit of a split and of a merge (T039), index root +0x16 kept through
 * edits, a split and a shrink. Userspace only; the data is invented.
 */
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_util.h"
#include "refs_wdev.h"
#include "refs_wtree.h"
#include "refs_wtx_int.h"
#include "tests/refs_wchk.h"
#include "tests/refs_wfix.h"

#define NLAYOUT	6
#define OBJ	0x500
#define MAXIDS	8192

enum order { ORD_IN, ORD_REV, ORD_SHUF, ORD_N };

struct env {
	struct kunit *test;
	struct wfx *w;
	struct refs_wdev *wd;
	u8 *scratch;
	u64 old_clock;
	u64 *ids;		/* what the table should hold */
	u32 nids;
	u64 *old_ids;
	u32 nold;
	u32 last_pages;
};

static u64 *new_ids(struct kunit *test)
{
	u64 *p = kunit_kzalloc(test, MAXIDS * sizeof(*p), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, p);
	return p;
}

static int collect_row(void *ctx, const struct refs_row *row)
{
	u64 **p = ctx;

	if (row->key_len == 16)
		*(*p)++ = refs_le64(row->key + 8);
	return 0;
}

/* The ids the reader finds in the table, in key order */
static u32 collect(struct wfx *w, u64 *ids)
{
	struct refs_object o;
	struct refs_tree t = {};
	u64 *p = ids;

	KUNIT_ASSERT_EQ(w->test, refs_obj_lookup(w->vol, OBJ, &o), 0);
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o.root;
	t.table_id = OBJ;
	t.cmp = refs_cmp_obj_key;
	KUNIT_ASSERT_EQ(w->test, refs_tree_iter(&t, collect_row, &p, NULL), 0);
	return p - ids;
}

static struct env *env_open(struct kunit *test, int layout, bool wdev)
{
	struct env *e = kunit_kzalloc(test, sizeof(*e), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, e);
	e->test = test;
	e->w = wfx_make(test, layout);
	wfx_mem(e->w);
	if (wdev) {
		KUNIT_ASSERT_EQ(test, refs_wdev_create(e->w->mem, &e->wd), 0);
		e->w->dev = &e->wd->dev;
	}
	wfx_open(e->w);
	e->old_clock = e->w->vol->ck.clock;
	e->ids = new_ids(test);
	e->old_ids = new_ids(test);
	e->nids = collect(e->w, e->ids);
	memcpy(e->old_ids, e->ids, e->nids * sizeof(*e->ids));
	e->nold = e->nids;
	if (wdev) {
		e->scratch = kunit_kzalloc(test, e->w->isz, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, e->scratch);
	}
	return e;
}

static void env_close(struct env *e)
{
	wfx_free(e->w);
	if (e->wd)
		refs_wdev_free(e->wd);
}

/* Rows per leaf of this volume's tree (a key of 16 and a value of 8 bytes) */
static u32 per_leaf(const struct wfx *w)
{
	return (w->vol->vbr.page_size - 0x80) / 44;
}

static u64 rnd_next(u64 *s)
{
	*s ^= *s << 13;
	*s ^= *s >> 7;
	*s ^= *s << 17;
	return *s;
}

/* The ids to insert: from 100 on, in the given order */
static void make_order(u64 *out, u32 n, enum order ord)
{
	u64 seed = 0x2545F4914F6CDD1DULL;
	u32 i;

	for (i = 0; i < n; i++)
		out[i] = 100 + i;
	if (ord == ORD_REV) {
		for (i = 0; i < n / 2; i++) {
			u64 t = out[i];

			out[i] = out[n - 1 - i];
			out[n - 1 - i] = t;
		}
	} else if (ord == ORD_SHUF) {
		for (i = n; i > 1; i--) {
			u32 j = rnd_next(&seed) % i;
			u64 t = out[i - 1];

			out[i - 1] = out[j];
			out[j] = t;
		}
	}
}

static int cmp_u64(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;

	return x < y ? -1 : x > y;
}

/* One transaction that edits the table: opened, edited, root stored */
struct edit {
	struct env *e;
	struct refs_tree t;
	struct refs_object o;
	const struct refs_wpolicy *pol;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
};

static void edit_begin(struct env *e, struct edit *ed)
{
	struct wfx *w = e->w;

	memset(ed, 0, sizeof(*ed));
	ed->e = e;
	KUNIT_ASSERT_EQ(e->test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(e->test, refs_obj_lookup(w->vol, OBJ, &ed->o), 0);
	ed->t.pc = &w->vol->pc;
	ed->t.cmap = &w->vol->cmap;
	ed->t.root = &ed->o.root;
	ed->t.table_id = OBJ;
	ed->t.cmp = refs_cmp_obj_key;
	KUNIT_ASSERT_EQ(e->test, refs_wpolicy_get(w->vol->vbr.minor, &ed->pol), 0);
	KUNIT_ASSERT_EQ(e->test, refs_wtree_open(&ed->wt, &ed->t, ed->pol), 0);
	KUNIT_ASSERT_EQ(e->test, refs_wtree_attach(&ed->wt, &ed->ctx, &w->tx), 0);
}

static int ins(struct edit *ed, u64 id)
{
	u8 key[16], val[8];

	rb_obj_key(key, id);
	rb_put64(val, rb_tree_val(id));
	return refs_wtree_insert(&ed->wt, key, 16, val, 8, 0);
}

static int del(struct edit *ed, u64 id)
{
	u8 key[16];

	rb_obj_key(key, id);
	return refs_wtree_delete(&ed->wt, key, 16);
}

/* The root into the object table row, the roots F-WR-022 wants, the commit */
static int edit_commit(struct edit *ed)
{
	struct wfx *w = ed->e->w;
	int ret = refs_wtree_store_obj(&ed->wt, OBJ);

	if (ret)
		return ret;
	wfx_touch_required(w);
	return refs_wtx_commit(&w->tx, !w->nosync);
}

/* Insert @n new ids in an order and commit; the model follows */
static int run_inserts(struct env *e, u32 n, enum order ord)
{
	struct edit ed;
	u64 *add = new_ids(e->test);
	u32 i;
	int ret = 0;

	make_order(add, n, ord);
	edit_begin(e, &ed);
	for (i = 0; i < n && !ret; i++)
		ret = ins(&ed, add[i]);
	if (!ret)
		ret = edit_commit(&ed);
	if (!ret) {
		memcpy(e->ids + e->nids, add, n * sizeof(*add));
		e->nids += n;
		qsort(e->ids, e->nids, sizeof(*e->ids), cmp_u64);
	}
	return ret;
}

/* Every k-th id of the model out, and commit */
static int run_deletes(struct env *e, u32 keep_every)
{
	struct edit ed;
	u64 *rest = new_ids(e->test);
	u32 i, nrest = 0;
	int ret = 0;

	edit_begin(e, &ed);
	for (i = 0; i < e->nids && !ret; i++) {
		if (e->ids[i] >= 100 && i % keep_every)
			ret = del(&ed, e->ids[i]);
		else
			rest[nrest++] = e->ids[i];
	}
	if (!ret)
		ret = edit_commit(&ed);
	if (!ret) {
		memcpy(e->ids, rest, nrest * sizeof(*rest));
		e->nids = nrest;
	}
	return ret;
}

/* What the reader finds after a reopen: the model's ids, a sound tree */
static void verify(struct env *e, u32 *levels)
{
	struct wfx *w = e->w;
	u64 *got = new_ids(e->test);
	struct refs_object o;
	struct refs_tree t = {};
	struct refs_wtree wt;
	const struct refs_wpolicy *pol;
	const char *why = NULL;
	u32 n, pages = 0;

	wfx_close(w);
	wfx_open(w);
	n = collect(w, got);
	KUNIT_ASSERT_EQ(e->test, n, e->nids);
	KUNIT_EXPECT_MEMEQ(e->test, got, e->ids, n * sizeof(*got));
	KUNIT_ASSERT_EQ(e->test, refs_obj_lookup(w->vol, OBJ, &o), 0);
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o.root;
	t.table_id = OBJ;
	t.cmp = refs_cmp_obj_key;
	KUNIT_EXPECT_EQ_MSG(e->test, refs_wchk_tree(&t, WCHK_WRITER, &pages, &why),
			    0, "checker: %s", why ? why : "?");
	KUNIT_ASSERT_EQ(e->test, refs_wpolicy_get(w->vol->vbr.minor, &pol), 0);
	KUNIT_ASSERT_EQ(e->test, refs_wtree_open(&wt, &t, pol), 0);
	KUNIT_EXPECT_EQ(e->test, refs_wtree_check(&wt), 0);
	KUNIT_EXPECT_EQ(e->test, wt.tree_rows, e->nids);
	KUNIT_EXPECT_EQ(e->test, wt.pages_below + 1, pages);
	e->last_pages = pages;
	wfx_check_trees(w, refs_wckpt_required(w->vol->vbr.minor), OBJ, 0);
	if (levels) {
		struct refs_page *pg;

		KUNIT_ASSERT_EQ(e->test, refs_tree_root(&t, &pg), 0);
		*levels = pg->level + 1;
		refs_page_put(pg);
	}
}

/* T036, T037: the real splitter in a transaction, the root in the object row */
static void wtree_tx_split(struct kunit *test)
{
	int l;
	enum order ord;

	for (l = 0; l < NLAYOUT; l++) {
		for (ord = ORD_IN; ord < ORD_N; ord++) {
			struct env *e = env_open(test, l, false);
			u32 n = per_leaf(e->w) * 13 / 10, levels = 0;

			KUNIT_ASSERT_EQ(test, run_inserts(e, n, ord), 0);
			verify(e, &levels);
			/* the lookup of the object by ID gives the new, two level root */
			KUNIT_EXPECT_EQ(test, levels, 2);
			env_close(e);
		}
	}
}

/* Two transactions: grow, then delete down (3.14 merges), root moves each time */
static void wtree_tx_grow_shrink(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct env *e = env_open(test, l, false);
		u32 n = per_leaf(e->w) * 13 / 10, levels = 0;

		KUNIT_ASSERT_EQ(test, run_inserts(e, n, ORD_SHUF), 0);
		verify(e, &levels);
		/* the next transaction on the reopened volume */
		KUNIT_ASSERT_EQ(test, run_deletes(e, 4), 0);
		verify(e, &levels);
		/* 3.14 merges the two leaves, 3.4 and 3.7 keep them (F-WR-050) */
		if (e->w->vol->vbr.minor == 14)
			KUNIT_EXPECT_EQ_MSG(test, e->last_pages, 2, "layout %d", l);
		else
			KUNIT_EXPECT_GE(test, e->last_pages, 3);
		/* and everything out: a root over one leaf, never an empty page below */
		KUNIT_ASSERT_EQ(test, run_deletes(e, 1000000), 0);
		verify(e, &levels);
		env_close(e);
	}
}

/*
 * Index root +0x16, the level and the root area (from index root +0x28 to
 * the index header, up to 512 bytes into @area) of the table's root page
 * after a reopen
 */
static void root16_of(struct env *e, u16 *r16, u32 *level, u8 *area)
{
	struct wfx *w = e->w;
	struct refs_object o;
	struct refs_tree t = {};
	struct refs_page *pg;

	wfx_close(w);
	wfx_open(w);
	KUNIT_ASSERT_EQ(e->test, refs_obj_lookup(w->vol, OBJ, &o), 0);
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o.root;
	t.table_id = OBJ;
	t.cmp = refs_cmp_obj_key;
	KUNIT_ASSERT_EQ(e->test, refs_tree_root(&t, &pg), 0);
	*r16 = refs_le16(pg->data + REFS_HDR_SIZE + 0x16);
	*level = pg->level;
	memset(area, 0, 512);
	if (pg->ihdr > REFS_HDR_SIZE + 0x28 && pg->ihdr - REFS_HDR_SIZE - 0x28 <= 512)
		memcpy(area, pg->data + REFS_HDR_SIZE + 0x28,
		       pg->ihdr - REFS_HDR_SIZE - 0x28);
	refs_page_put(pg);
}

/*
 * Index root +0x16 (F-BTREE-065, F-WR-037: 1 or 2 on object 0x520's root)
 * is kept as found through a second edit of the root in one transaction
 * (the dirty node is cloned), a root split and a root shrink
 */
static void wtree_tx_root16(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct env *e = env_open(test, l, false);
		struct refs_wpolicy collapse;
		struct refs_wnode *n;
		struct edit ed;
		u32 i, level, many = per_leaf(e->w) * 13 / 10;
		u16 r16;
		u8 area0[512], now[512];

		/* the root area as the builder wrote it, kept by every edit */
		root16_of(e, &r16, &level, area0);

		/* the value as a format writes it, then a second edit */
		edit_begin(e, &ed);
		KUNIT_ASSERT_EQ(test, ins(&ed, 100), 0);
		n = refs_wtx_dirty_node(&e->w->tx, OBJ, &ed.wt.root);
		KUNIT_ASSERT_NOT_NULL(test, n);
		KUNIT_ASSERT_TRUE(test, n->root);
		n->root16 = 2;
		/* and a root area with content (the F-CONT-019 case) */
		KUNIT_ASSERT_TRUE(test, n->tsa_len >= 16 && n->tsa_len <= 512);
		for (i = 0; i < 16; i++)
			n->tsa[i] = 0xA0 + i;
		memcpy(area0, n->tsa, n->tsa_len);
		KUNIT_ASSERT_EQ(test, ins(&ed, 101), 0);
		KUNIT_ASSERT_EQ(test, edit_commit(&ed), 0);
		root16_of(e, &r16, &level, now);
		KUNIT_EXPECT_MEMEQ(test, now, area0, 512);
		KUNIT_EXPECT_EQ_MSG(test, r16, 2, "layout %d: second edit", l);
		KUNIT_EXPECT_EQ(test, level, 0);
		/* the root splits: the new root keeps it */
		edit_begin(e, &ed);
		for (i = 0; i < many; i++)
			KUNIT_ASSERT_EQ(test, ins(&ed, 200 + i), 0);
		KUNIT_ASSERT_EQ(test, edit_commit(&ed), 0);
		root16_of(e, &r16, &level, now);
		KUNIT_EXPECT_MEMEQ(test, now, area0, 512);
		KUNIT_EXPECT_EQ(test, level, 1);
		KUNIT_EXPECT_EQ_MSG(test, r16, 2, "layout %d: split", l);
		/* and shrinks back into one page under the collapsing rule */
		edit_begin(e, &ed);
		collapse = *ed.pol;
		collapse.empty = REFS_WPOL_EMPTY_COLLAPSE;
		ed.wt.pol = &collapse;
		for (i = 0; i < many; i++)
			KUNIT_ASSERT_EQ(test, del(&ed, 200 + i), 0);
		KUNIT_ASSERT_EQ(test, refs_wtree_shrink(&ed.wt), 0);
		KUNIT_ASSERT_EQ(test, edit_commit(&ed), 0);
		root16_of(e, &r16, &level, now);
		KUNIT_EXPECT_MEMEQ(test, now, area0, 512);
		KUNIT_EXPECT_EQ_MSG(test, level, 0, "layout %d: shrink", l);
		KUNIT_EXPECT_EQ_MSG(test, r16, 2, "layout %d: shrink", l);
		env_close(e);
	}
}

/* --- T038: the allocator ---------------------------------------------------- */

struct reach {
	struct edit *ed;
	u32 dirty_reached;
	u64 *old_kept;
	u32 nkept;
	int err;
};

static void walk_reach(struct reach *r, const struct refs_pageref *ref, bool root)
{
	struct wfx *w = r->ed->e->w;
	struct refs_page *pg = NULL;
	unsigned int fl = (root ? REFS_PAGE_ROOT : 0) |
			  refs_tree_page_flags(&r->ed->t);
	u32 i;

	if (r->err)
		return;
	if (refs_wtx_peek(&w->tx, OBJ, ref))
		r->dirty_reached++;
	else
		r->old_kept[r->nkept++] = ref->lcn[0];
	r->err = refs_wtree_tx_ops.load(&r->ed->ctx, &r->ed->t, ref, fl, &pg);
	if (r->err)
		return;
	for (i = 0; pg->level && i < pg->nrows && !r->err; i++) {
		struct refs_row row;
		struct refs_pageref child;

		refs_page_row(pg, i, &row);
		r->err = refs_pageref_parse(row.val, row.val_len, REFS_REF_ROW_SIZE,
					    w->vol->vbr.clusters_per_page, &child);
		if (!r->err)
			walk_reach(r, &child, false);
	}
	refs_page_put(pg);
}

static void seen_lcn(void *ctx, const u64 *lcns, u32 nlcns,
		     const struct refs_page *pg)
{
	struct { u64 *v; u32 n; } *c = ctx;

	c->v[c->n++] = lcns[0];
}

static u32 tree_pages(struct env *e, u64 *out)
{
	struct refs_object o;
	struct refs_tree t = {};
	struct refs_pctx pcs = e->w->vol->pc;
	struct { u64 *v; u32 n; } c = { out, 0 };
	u64 sink[MAXIDS];
	u64 *p = sink;

	KUNIT_ASSERT_EQ(e->test, refs_obj_lookup(e->w->vol, OBJ, &o), 0);
	t.pc = &pcs;
	t.cmap = &e->w->vol->cmap;
	t.root = &o.root;
	t.table_id = OBJ;
	t.cmp = refs_cmp_obj_key;
	pcs.seen = seen_lcn;
	pcs.seen_ctx = &c;
	KUNIT_ASSERT_EQ(e->test, refs_tree_iter(&t, collect_row, &p, NULL), 0);
	return c.n;
}

static u64 v2r(const struct wfx *w, u64 vlcn)
{
	u64 lcn = 0, got = 0;
	u32 ci;

	KUNIT_ASSERT_EQ(w->test, refs_vlcn_map(&w->vol->cmap, vlcn, 1, &lcn, &got,
					       &ci), 0);
	return lcn;
}

/* No dirty page of the table unreachable, every old page gone is freed */
static void leak_check(struct env *e, struct edit *ed, const u64 *old, u32 nold)
{
	struct wfx *w = e->w;
	struct reach r = { .ed = ed };
	u32 i, j, dirty = 0, gone = 0, freed = 0;

	r.old_kept = new_ids(e->test);
	walk_reach(&r, &ed->wt.root, true);
	KUNIT_ASSERT_EQ(e->test, r.err, 0);
	for (i = 0; i < w->tx.ndirty; i++)
		if (w->tx.dirty[i]->node.table_id == OBJ)
			dirty++;
	KUNIT_EXPECT_EQ(e->test, dirty, r.dirty_reached);
	KUNIT_EXPECT_EQ(e->test, r.dirty_reached + r.nkept, ed->wt.pages_below + 1);
	for (i = 0; i < nold; i++) {
		bool kept = false;

		for (j = 0; j < r.nkept; j++)
			kept |= v2r(w, r.old_kept[j]) == old[i];
		if (kept)
			continue;
		gone++;
		for (j = 0; j < w->tx.nfreed; j++)
			if (w->tx.freed[j].lcn == old[i])
				freed++;
	}
	KUNIT_EXPECT_EQ(e->test, freed, gone);
}

/* Taken places: every one is a page of the new tree or of another table */
static void wtree_tx_alloc(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct env *e = env_open(test, l, false);
		struct edit ed;
		u64 *old = new_ids(test);
		u32 nold, n = per_leaf(e->w) * 13 / 10, takes, k, i;
		u8 *orig = kunit_kzalloc(test, e->w->isz, GFP_KERNEL);
		u64 base;
		u64 *add = new_ids(test);

		KUNIT_ASSERT_NOT_NULL(test, orig);
		wfx_read_all(e->w, orig);
		nold = tree_pages(e, old);
		/* a successful run: the takes of the edit, and no leak */
		make_order(add, n, ORD_SHUF);
		edit_begin(e, &ed);
		base = e->w->al.ntake;
		for (i = 0; i < n; i++)
			KUNIT_ASSERT_EQ(test, ins(&ed, add[i]), 0);
		takes = e->w->al.ntake - base;
		KUNIT_EXPECT_GT(test, takes, 0);
		leak_check(e, &ed, old, nold);
		refs_wtx_abort(&e->w->tx);
		/* the allocator refuses at the k-th take: the edit fails, the handle too */
		for (k = 1; k <= takes; k++) {
			u8 *now = kunit_kzalloc(test, e->w->isz, GFP_KERNEL);
			int ret = 0;

			KUNIT_ASSERT_NOT_NULL(test, now);
			edit_begin(e, &ed);
			e->w->al.fail_take = e->w->al.ntake + k;
			for (i = 0; i < n && !ret; i++)
				ret = ins(&ed, add[i]);
			KUNIT_EXPECT_EQ(test, ret, -ENOSPC);
			KUNIT_EXPECT_EQ(test, refs_wtx_state(&e->w->tx), REFS_WTX_FAILED);
			/* more edits are refused, the commit too */
			KUNIT_EXPECT_NE(test, ins(&ed, 100000 + k), 0);
			e->w->al.fail_take = 0;
			KUNIT_EXPECT_NE(test, refs_wtx_commit(&e->w->tx, true), 0);
			refs_wtx_abort(&e->w->tx);
			/* the device was never written: the tree is the old one */
			wfx_read_all(e->w, now);
			KUNIT_EXPECT_EQ(test, memcmp(now, orig, e->w->isz), 0);
		}
		env_close(e);
	}
}

/* --- T039: the cut loop ----------------------------------------------------- */

enum { ST_OLD, ST_NEW, ST_BAD };

static int classify(struct env *e, const u8 *image, u32 rows_old, u32 rows_new)
{
	struct refs_dev *d = NULL;
	struct refs_volume *vol = NULL;
	u32 rows = 0;
	int ret, st = ST_BAD;

	if (refs_memdev_create(image, e->w->isz, &d))
		return ST_BAD;
	ret = refs_volume_open(d, NULL, &vol);
	if (!ret && !wfx_walk(vol, OBJ, &rows)) {
		if (vol->ck.clock == e->old_clock && rows == rows_old)
			st = ST_OLD;
		else if (vol->ck.clock > e->old_clock && rows == rows_new)
			st = ST_NEW;
	}
	if (vol)
		refs_volume_close(vol);
	refs_dev_put(d);
	return st;
}

static u32 ckpt_event(struct env *e)
{
	u32 i = refs_wdev_nevents(e->wd);

	while (i--)
		if (refs_wdev_event(e->wd, i)->kind == REFS_WEV_WRITE)
			return i;
	return 0;
}

/* Every cut of the commit of a split gives the old or the new tree, never a mix */
static void wtree_tx_cuts_split(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct env *e = env_open(test, l, true);
		u32 n = per_leaf(e->w) * 13 / 10, ev, ck, k;
		u32 rows_old = e->nids;

		KUNIT_ASSERT_EQ(test, run_inserts(e, n, ORD_SHUF), 0);
		ev = refs_wdev_nevents(e->wd);
		ck = ckpt_event(e);
		KUNIT_EXPECT_EQ(test, classify(e, e->w->img, rows_old, rows_old + n),
				ST_OLD);
		for (k = 0; k <= ev; k++) {
			memcpy(e->scratch, e->w->img, e->w->isz);
			KUNIT_ASSERT_EQ(test, refs_wdev_replay(e->wd, k, e->scratch,
							       e->w->isz), 0);
			KUNIT_EXPECT_EQ(test, classify(e, e->scratch, rows_old,
						       rows_old + n),
					k > ck ? ST_NEW : ST_OLD);
		}
		env_close(e);
	}
}

/* The same for the commit of deletes (3.14 merges leaves, the others free only) */
static void wtree_tx_cuts_merge(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct env *e = env_open(test, l, true);
		u32 n = per_leaf(e->w) * 13 / 10, first, ev, ck, k;
		u32 rows_old, rows_new;

		KUNIT_ASSERT_EQ(test, run_inserts(e, n, ORD_IN), 0);
		first = refs_wdev_nevents(e->wd);
		/* the base of the next commit is the state after the first one */
		wfx_close(e->w);
		wfx_open(e->w);
		e->old_clock = e->w->vol->ck.clock;
		rows_old = e->nids;
		KUNIT_ASSERT_EQ(test, run_deletes(e, 5), 0);
		rows_new = e->nids;
		KUNIT_EXPECT_LT(test, rows_new, rows_old);
		ev = refs_wdev_nevents(e->wd);
		ck = ckpt_event(e);
		KUNIT_ASSERT_TRUE(test, ev > first);
		for (k = first; k <= ev; k++) {
			memcpy(e->scratch, e->w->img, e->w->isz);
			KUNIT_ASSERT_EQ(test, refs_wdev_replay(e->wd, k, e->scratch,
							       e->w->isz), 0);
			KUNIT_EXPECT_EQ(test, classify(e, e->scratch, rows_old, rows_new),
					k > ck ? ST_NEW : ST_OLD);
		}
		env_close(e);
	}
}

static struct kunit_case refs_wtree_tx_test_cases[] = {
	KUNIT_CASE(wtree_tx_split),
	KUNIT_CASE(wtree_tx_grow_shrink),
	KUNIT_CASE(wtree_tx_root16),
	KUNIT_CASE(wtree_tx_alloc),
	KUNIT_CASE(wtree_tx_cuts_split),
	KUNIT_CASE(wtree_tx_cuts_merge),
	{}
};

static struct kunit_suite refs_wtree_tx_test_suite = {
	.name = "refs_wtree_tx",
	.test_cases = refs_wtree_tx_test_cases,
};

kunit_test_suite(refs_wtree_tx_test_suite);
