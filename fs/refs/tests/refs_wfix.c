// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wfix.c - test-only fixture of the write core tests (spec 030 parts D
 * to F); see refs_wfix.h. Data is invented. The allocator here is the
 * smallest one that follows the interface of refs_walloc.h and the hold rule
 * of spec 031 (a place freed by checkpoint N is reusable once checkpoint
 * N + 1 is durable): first fit over a few free ranges of the builder
 * volumes.
 */
#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "refs_wchk.h"
#include "refs_wfix.h"

static bool is_held(const struct wfx_state *s, u64 lcn)
{
	u32 i;

	for (i = 0; i < s->nheld; i++)
		if (lcn >= s->held[i].lcn && lcn < s->held[i].lcn + s->held[i].n)
			return true;
	return false;
}

/**
 * wfx_free_at() - is a cluster free and reusable now
 * @w: the volume
 * @lcn: real cluster
 *
 * Return: true when the fixture allocator would hand it out.
 */
bool wfx_free_at(const struct wfx *w, u64 lcn)
{
	return lcn < WFX_MAXC && !w->al.cur.used[lcn] &&
	       !is_held(&w->al.cur, lcn);
}

static int fa_take(void *ctx, enum refs_walloc_kind k, u32 n,
		   struct refs_walloc_place *out)
{
	struct wfx_alloc *al = ctx;
	u32 r, c;
	u64 l;

	al->ntake++;
	if (al->fail_take && al->ntake >= al->fail_take)
		return -ENOSPC;
	if (!refs_walloc_kind_valid(k) || !n)
		return -EINVAL;
	for (r = 0; r < al->nar; r++) {
		for (l = al->start[r]; l + n <= al->end[r]; l++) {
			for (c = 0; c < n; c++)
				if (al->cur.used[l + c] ||
				    is_held(&al->cur, l + c))
					break;
			if (c < n)
				continue;
			for (c = 0; c < n; c++) {
				al->cur.used[l + c] = 1;
				al->mine[l + c] = 1;
			}
			out->lcn = l;
			out->vlcn = refs_walloc_kind_real(k) ? l :
				    l + al->vdelta[r];
			out->n = n;
			return 0;
		}
	}
	return -ENOSPC;
}

static int fa_free_at(void *ctx, enum refs_walloc_kind k, u64 lcn, u32 n)
{
	struct wfx_alloc *al = ctx;
	u32 c;

	al->nfree++;
	if (!refs_walloc_kind_valid(k) || !n || lcn + n > WFX_MAXC)
		return -EINVAL;
	for (c = 0; c < n; c++)
		if (!al->cur.used[lcn + c])
			return -EINVAL;
	for (c = 0; c < n; c++)
		al->cur.used[lcn + c] = 0;
	if (al->mine[lcn]) {
		/* a place nothing ever referenced goes back at once */
		for (c = 0; c < n; c++)
			al->mine[lcn + c] = 0;
		return 0;
	}
	if (al->cur.nheld >= WFX_HOLDS)
		return -ENOSPC;
	al->cur.held[al->cur.nheld].lcn = lcn;
	al->cur.held[al->cur.nheld].n = n;
	al->cur.held[al->cur.nheld].seq = al->cur.seq + 1;
	al->cur.nheld++;
	return 0;
}

static bool fa_can_reuse(void *ctx, u64 lcn)
{
	struct wfx_alloc *al = ctx;

	return lcn < WFX_MAXC && !is_held(&al->cur, lcn);
}

static int fa_settle(void *ctx, struct refs_wtx *tx)
{
	struct wfx_alloc *al = ctx;

	al->nsettle++;
	return 0;
}

static void fa_durable(void *ctx, u64 clock)
{
	struct wfx_alloc *al = ctx;
	u32 i = 0;

	al->ndurable++;
	al->durable_clock = clock;
	al->cur.seq++;
	/* checkpoint N + 1 durable frees what checkpoint N freed */
	while (i < al->cur.nheld) {
		if (al->cur.held[i].seq + 1 <= al->cur.seq) {
			memmove(&al->cur.held[i], &al->cur.held[i + 1],
				sizeof(al->cur.held[0]) * (al->cur.nheld - i - 1));
			al->cur.nheld--;
		} else {
			i++;
		}
	}
}

static void fa_abort(void *ctx)
{
	struct wfx_alloc *al = ctx;

	al->naborts++;
	al->cur = al->snap;
	memset(al->mine, 0, sizeof(al->mine));
}

/* The checkpoint is written: abort no longer reaches back past it */
static void fa_checkpointed(void *ctx)
{
	struct wfx_alloc *al = ctx;

	al->nckpted++;
	al->snap = al->cur;
	memset(al->mine, 0, sizeof(al->mine));
}

static void fa_poison(void *ctx)
{
	struct wfx_alloc *al = ctx;

	al->npoison++;
}

static int fa_status(void *ctx)
{
	struct wfx_alloc *al = ctx;

	return al->npoison ? -EIO : 0;
}

const struct refs_walloc_ops wfx_alloc_ops = {
	.take = fa_take,
	.free_at = fa_free_at,
	.can_reuse = fa_can_reuse,
	.settle = fa_settle,
	.durable = fa_durable,
	.abort = fa_abort,
	.checkpointed = fa_checkpointed,
	.poison = fa_poison,
	.status = fa_status,
};

/**
 * wfx_alloc_mark() - a transaction starts: abort goes back to here
 * @al: the allocator
 */
void wfx_alloc_mark(struct wfx_alloc *al)
{
	al->snap = al->cur;
	memset(al->mine, 0, sizeof(al->mine));
}

/* The free ranges of the builder volumes, outside everything it builds */
void wfx_alloc_init(struct wfx *w)
{
	struct wfx_alloc *al = &w->al;
	u32 i;

	memset(al, 0, sizeof(*al));
	memset(al->cur.used, 1, sizeof(al->cur.used));
	if (w->bp.cluster_size == 4096) {
		al->start[0] = RB_CONT4_START;
		al->end[0] = RB_CONT4_START + RB_CONT_CLUSTERS;
		al->vdelta[0] = RB_CONT4_VDELTA;
		al->start[1] = RB_CONT5_START;
		al->end[1] = RB_CONT5_START + RB_CONT5_LEN;
		al->vdelta[1] = RB_CONT5_VDELTA;
		al->nar = 2;
	} else {
		/* container 3 behind the last page the builder wrote */
		u64 l = RB_CONT3_START + RB_CONT3_LEN;

		while (l > RB_CONT3_START) {
			u64 off = (l - 1) * w->bp.cluster_size;
			u32 k;

			for (k = 0; k < w->bp.cluster_size && !w->img[off + k]; k++)
				;
			if (k < w->bp.cluster_size)
				break;
			l--;
		}
		al->start[0] = l;
		al->end[0] = RB_CONT3_START + RB_CONT3_LEN;
		al->vdelta[0] = RB_CONT3_VDELTA;
		al->nar = 1;
	}
	for (i = 0; i < al->nar; i++)
		memset(al->cur.used + al->start[i], 0, al->end[i] - al->start[i]);
	wfx_alloc_mark(al);
}

/**
 * wfx_make() - a builder volume with clean checkpoints and a log position
 * @test: the running case
 * @layout: index into rb_layouts (0 to 5: 3.4, 3.7, 3.14 at 4 KiB and
 *	64 KiB)
 *
 * Return: the fixture; no device yet (wfx_mem()).
 */
struct wfx *wfx_make(struct kunit *test, int layout)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8 };
	struct wfx *w = kunit_kzalloc(test, sizeof(*w), GFP_KERNEL);
	u32 cs, c;

	KUNIT_ASSERT_NOT_NULL(test, w);
	w->test = test;
	w->bp = rb_layouts[layout];
	if (w->bp.cluster_size == 4096)
		w->bp.clusters = RB_BIG_CLUSTERS;
	cs = w->bp.cluster_size;
	w->img = rb_volume_ex(&w->bp, &o);
	KUNIT_ASSERT_NOT_NULL(test, w->img);
	w->isz = rb_bytes(&w->bp);
	/* the builder writes no log position; Windows refuses 0 (F-WR-003) */
	for (c = 0; c < 2; c++) {
		u8 *ck = w->img + (c ? RB_CKPT_LCN1 : RB_CKPT_LCN0) * (u64)cs;

		rb_put64(ck + REFS_CKPT_LOG_LSN_OFF, WFX_LOG_POS);
		rb_ckpt_fix_csum(ck, cs);
	}
	/* 3.4 and 3.7 at 64 KiB: only a volume of mkfs may be written */
	if (cs == 65536 && w->bp.minor != 14)
		w->opts.flags = REFS_WTX_FORMAT;
	wfx_alloc_init(w);
	return w;
}

/**
 * wfx_mem() - the writable memory device over the image
 * @w: the fixture
 */
void wfx_mem(struct wfx *w)
{
	KUNIT_ASSERT_EQ(w->test, refs_memdev_create_rw(w->img, w->isz, &w->mem), 0);
	w->dev = w->mem;
}

/**
 * wfx_open() - open the volume on @w->dev
 * @w: the fixture
 */
void wfx_open(struct wfx *w)
{
	KUNIT_ASSERT_EQ(w->test, refs_volume_open(w->dev, NULL, &w->vol), 0);
}

/**
 * wfx_close() - close the volume
 * @w: the fixture
 */
void wfx_close(struct wfx *w)
{
	if (w->vol)
		refs_volume_close(w->vol);
	w->vol = NULL;
}

/**
 * wfx_free() - release everything
 * @w: the fixture
 */
void wfx_free(struct wfx *w)
{
	refs_wtx_release(&w->tx);
	wfx_close(w);
	refs_dev_put(w->mem);
	refs_free(w->img);
	w->mem = NULL;
	w->img = NULL;
}

/**
 * wfx_begin() - start a transaction on the opened volume
 * @w: the fixture
 *
 * Return: what refs_wtx_begin() returns.
 */
int wfx_begin(struct wfx *w)
{
	refs_wtx_release(&w->tx);
	wfx_alloc_mark(&w->al);
	return refs_wtx_begin(&w->tx, &w->vol->pc, &w->vol->cmap, &w->vol->sb,
			      &wfx_alloc_ops, &w->al, &w->opts);
}

/**
 * wfx_next() - the next transaction on the same handle
 * @w: the fixture
 *
 * Return: what refs_wtx_next() returns.
 */
int wfx_next(struct wfx *w)
{
	wfx_alloc_mark(&w->al);
	return refs_wtx_next(&w->tx);
}

/**
 * wfx_touch_root() - rewrite a global root page unchanged
 * @w: the fixture
 * @idx: the root
 *
 * What the allocator's settle does for the roots of tables 0x20, 0x21 and
 * 0x22 and the container table pair: a new place, the same rows.
 */
void wfx_touch_root(struct wfx *w, unsigned int idx)
{
	struct refs_wtx *tx = &w->tx;
	struct refs_wtx_tbl tbl;
	struct refs_wnode n;
	struct refs_pageref old, new;

	KUNIT_ASSERT_EQ(w->test, refs_wtx_global_tbl(idx, &tbl), 0);
	old = *refs_wtx_root(tx, idx);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_load(tx, &tbl, &old, true, &n), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_put(tx, &n, &old, &new), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_set_root(tx, idx, &new), 0);
}

/**
 * wfx_touch_required() - touch every root F-WR-022 wants that is not set
 * @w: the fixture
 */
void wfx_touch_required(struct wfx *w)
{
	u32 need = refs_wckpt_required(w->vol->vbr.minor), i;

	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++)
		if ((need & REFS_WCKPT_ROOT(i)) &&
		    !(w->tx.changed & REFS_WCKPT_ROOT(i)))
			wfx_touch_root(w, i);
}

void wfx_tbl_of_obj(u64 id, struct refs_wtx_tbl *tbl)
{
	memset(tbl, 0, sizeof(*tbl));
	tbl->table_id = id;
	tbl->schema = rb_obj_schema(id);
	tbl->cmp = refs_cmp_obj_key;
}

/* The path to the first row of an object's tree, as the reader sees it */
void wfx_obj_path(struct wfx *w, u64 id, u64 key_id, struct refs_object *o,
		  struct refs_tree_step *steps, u32 *depth)
{
	struct refs_tree t = {};
	u8 key[16];
	bool found;

	KUNIT_ASSERT_EQ(w->test, refs_obj_lookup(w->vol, id, o), 0);
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o->root;
	t.table_id = id;
	t.cmp = refs_cmp_obj_key;
	rb_obj_key(key, key_id);
	KUNIT_ASSERT_EQ(w->test, refs_tree_path(&t, key, sizeof(key), steps,
						REFS_MAX_DEPTH, depth, &found), 0);
}

/**
 * wfx_add_rows() - rows into the leaf of an object's table, through the
 *	transaction
 * @w: the fixture, a transaction open
 * @obj_id: an object of the builder volume
 * @ids: row IDs (ascending, above the existing ones: the leaf is the last)
 * @n: how many
 *
 * The copy-on-write path, the object table rows of both copies and the
 * root counters, as a tree writer would do them.
 */
void wfx_add_rows(struct wfx *w, u64 obj_id, const u64 *ids, u32 n)
{
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_object o;
	struct refs_wnode leaf;
	struct refs_pageref root;
	u32 depth, i;

	steps = kunit_kzalloc(w->test, REFS_MAX_DEPTH * sizeof(*steps), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(w->test, steps);
	wfx_tbl_of_obj(obj_id, &tbl);
	wfx_obj_path(w, obj_id, 1, &o, steps, &depth);
	KUNIT_ASSERT_EQ(w->test, depth, 1);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &leaf), 0);
	for (i = 0; i < n; i++) {
		u8 key[16], val[8];

		rb_obj_key(key, ids[i]);
		rb_put64(val, rb_tree_val(ids[i]));
		KUNIT_ASSERT_EQ(w->test, refs_wnode_add(&leaf, key, 16, val, 8, 0), 0);
	}
	leaf.tree_rows += n;
	KUNIT_ASSERT_EQ(w->test, refs_wtx_cow(&w->tx, &tbl, steps, depth, &leaf, &root), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_obj_root(&w->tx, obj_id, &root), 0);
}

/* Rows [from, to) of @src added to @dst */
static void copy_rows(struct wfx *w, struct refs_wnode *dst,
		      const struct refs_wnode *src, u32 from, u32 to)
{
	u32 i;

	for (i = from; i < to; i++)
		KUNIT_ASSERT_EQ(w->test,
				refs_wnode_add(dst, src->rows[i].key,
					       src->rows[i].key_len,
					       src->rows[i].val,
					       src->rows[i].val_len,
					       src->rows[i].flags), 0);
}

/**
 * wfx_split() - the test-only splitter (spec 030 T020): a root leaf is cut
 *	in two and a new root put above them
 * @w: the fixture, a transaction open
 * @tbl: the table
 * @root: the reference of its root page (a leaf of at least two rows, old
 *	or provisional)
 * @nroot: set to the provisional reference of the new root
 *
 * The leaf rows are cut in the middle, the two halves are new pages, the
 * old root's place is replaced by an inner root with two rows (the left
 * half's last key as separator, and the empty-key last row) and the
 * counters of the new root. Spec 032's splitter replaces this.
 */
void wfx_split(struct wfx *w, const struct refs_wtx_tbl *tbl,
	       const struct refs_pageref *root, struct refs_pageref *nroot)
{
	struct refs_wnode old, left, right, nr;
	struct refs_pageref lref, rref;
	const struct refs_vbr *v = &w->vol->vbr;
	u32 k;

	KUNIT_ASSERT_EQ(w->test, refs_wtx_load(&w->tx, tbl, root, true, &old), 0);
	KUNIT_ASSERT_TRUE(w->test, old.nrows >= 2 && !old.level);
	k = old.nrows / 2;
	KUNIT_ASSERT_EQ(w->test, refs_wnode_init(&left, v, tbl->table_id, tbl->schema,
						 0, false, NULL, 0, tbl->cmp, NULL), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_init(&right, v, tbl->table_id, tbl->schema,
						 0, false, NULL, 0, tbl->cmp, NULL), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_init(&nr, v, tbl->table_id, tbl->schema,
						 1, true, old.tsa, old.tsa_len,
						 tbl->cmp, NULL), 0);
	copy_rows(w, &left, &old, 0, k);
	copy_rows(w, &right, &old, k, old.nrows);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_put(&w->tx, &left, NULL, &lref), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_put(&w->tx, &right, NULL, &rref), 0);
	nr.vol_value = old.vol_value;
	nr.pages_below = 2;
	nr.tree_rows = old.tree_rows;
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&nr, old.rows[k - 1].key,
						      old.rows[k - 1].key_len,
						      &lref, false), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&nr, NULL, 0, &rref, true), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_put(&w->tx, &nr, root, nroot), 0);
	refs_wnode_release(&old);
}

/**
 * wfx_split_obj() - wfx_split() for an object's table and its table row
 * @w: the fixture, a transaction open
 * @obj_id: an object whose table is one root leaf of at least two rows
 */
void wfx_split_obj(struct wfx *w, u64 obj_id)
{
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_object o;
	struct refs_pageref nroot;
	u32 depth;

	steps = kunit_kzalloc(w->test, REFS_MAX_DEPTH * sizeof(*steps), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(w->test, steps);
	wfx_tbl_of_obj(obj_id, &tbl);
	wfx_obj_path(w, obj_id, 1, &o, steps, &depth);
	KUNIT_ASSERT_EQ(w->test, depth, 1);
	wfx_split(w, &tbl, &o.root, &nroot);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_obj_root(&w->tx, obj_id, &nroot), 0);
}

/**
 * wfx_tx_standard_ret() - one of the standard test transactions, committed
 * @w: the fixture, volume opened, no transaction yet
 * @variant: WFX_TX_ROWS, WFX_TX_SPLIT or WFX_TX_OBJ
 *
 * Begins, changes, touches the roots F-WR-022 wants and commits (with a
 * flush after the checkpoint unless @w->nosync).
 *
 * Return: what refs_wtx_commit() returns.
 */
int wfx_tx_standard_ret(struct wfx *w, int variant)
{
	static const u64 ids[] = { 3, 4, 5 };
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_object o;
	struct refs_wnode leaf;
	struct refs_pageref root;
	u32 depth;

	KUNIT_ASSERT_EQ(w->test, wfx_begin(w), 0);
	switch (variant) {
	case WFX_TX_ROWS:
		wfx_add_rows(w, 0x500, ids, ARRAY_SIZE(ids));
		break;
	case WFX_TX_SPLIT:
		wfx_split_obj(w, 0x500);
		break;
	default:
		/* an object table row only: the object's page rewritten as it is */
		steps = kunit_kzalloc(w->test, REFS_MAX_DEPTH * sizeof(*steps),
				      GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(w->test, steps);
		wfx_tbl_of_obj(0x530, &tbl);
		wfx_obj_path(w, 0x530, 1, &o, steps, &depth);
		KUNIT_ASSERT_EQ(w->test, refs_wtx_load(&w->tx, &tbl, &o.root, true,
						       &leaf), 0);
		KUNIT_ASSERT_EQ(w->test, refs_wtx_cow(&w->tx, &tbl, steps, depth,
						      &leaf, &root), 0);
		KUNIT_ASSERT_EQ(w->test, refs_wtx_obj_root(&w->tx, 0x530, &root), 0);
	}
	wfx_touch_required(w);
	return refs_wtx_commit(&w->tx, !w->nosync);
}

/**
 * wfx_tx_standard() - wfx_tx_standard_ret() that must commit
 * @w: the fixture
 * @variant: as for wfx_tx_standard_ret()
 */
void wfx_tx_standard(struct wfx *w, int variant)
{
	KUNIT_ASSERT_EQ(w->test, wfx_tx_standard_ret(w, variant), 0);
}

static int count_rows(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

/**
 * wfx_obj_rows() - rows in an object's table
 * @w: the fixture, volume opened (after the commit: reopen)
 * @obj_id: the object
 *
 * Return: the number of rows the reader finds.
 */
u32 wfx_obj_rows(struct wfx *w, u64 obj_id)
{
	struct refs_object o;
	struct refs_tree t = {};
	u32 n = 0;

	KUNIT_ASSERT_EQ(w->test, refs_obj_lookup(w->vol, obj_id, &o), 0);
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o.root;
	t.table_id = obj_id;
	t.cmp = refs_cmp_obj_key;
	KUNIT_ASSERT_EQ(w->test, refs_tree_iter(&t, count_rows, &n, NULL), 0);
	return n;
}

struct chk_ctx {
	struct wfx *w;
	u32 trees;
	u64 strict[2];
};

static int chk_obj(void *ctx, const struct refs_object *o)
{
	struct chk_ctx *c = ctx;
	struct refs_tree t = {};
	const char *why = NULL;
	u32 pages = 0, rows = 0;
	int ret;

	t.pc = &c->w->vol->pc;
	t.cmap = &c->w->vol->cmap;
	t.root = &o->root;
	t.table_id = o->id;
	t.cmp = refs_cmp_obj_key;
	ret = refs_tree_iter(&t, count_rows, &rows, NULL);
	/* the structure checks only for the objects the writer rewrote */
	if (!ret && (o->id == c->strict[0] || o->id == c->strict[1]))
		ret = refs_wchk_tree(&t, 0, &pages, &why);
	c->trees++;
	return ret;
}

/**
 * wfx_check_trees() - every global tree and every object's tree is sound
 * @w: the fixture, volume opened
 * @strict_roots: global roots (REFS_WCKPT_ROOT() bits) that also get the
 *	structure checks of F-BTREE-062: the ones the writer rewrote; the
 *	builder's own pages are not exact in every field
 * @obj_a: an object whose tree gets them too, or 0
 * @obj_b: another one, or 0
 *
 * Every tree is walked with every reader check; the object table copies
 * hold the same rows (F-CKPT-043).
 */
void wfx_check_trees(struct wfx *w, u32 strict_roots, u64 obj_a, u64 obj_b)
{
	struct chk_ctx c = { .w = w, .strict = { obj_a, obj_b } };
	struct refs_volume *vol = w->vol;
	u32 rows0 = 0, rows5 = 0, i;

	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		const struct refs_global_root *g = &refs_global_roots[i];
		struct refs_wtx_tbl tbl;
		struct refs_tree t = {};
		const char *why = NULL;
		u32 pages = 0, n = 0;

		refs_wtx_global_tbl(i, &tbl);
		t.pc = &vol->pc;
		t.cmap = g->real ? NULL : &vol->cmap;
		t.root = &vol->ck.roots[i];
		t.table_id = g->table_id;
		t.cmp = tbl.cmp;
		KUNIT_EXPECT_EQ(w->test, refs_tree_iter(&t, count_rows,
							i == 0 ? &rows0 :
							i == 5 ? &rows5 : &n,
							NULL), 0);
		if (strict_roots & REFS_WCKPT_ROOT(i))
			KUNIT_EXPECT_EQ(w->test, refs_wchk_tree(&t, 0, &pages,
								&why), 0);
	}
	KUNIT_EXPECT_EQ(w->test, rows0, rows5);
	KUNIT_EXPECT_EQ(w->test, refs_obj_iter(vol, chk_obj, &c), 0);
	KUNIT_EXPECT_GT(w->test, c.trees, 2);
}

/**
 * wfx_read_all() - the whole device as it is now
 * @w: the fixture
 * @out: @w->isz bytes
 */
void wfx_read_all(struct wfx *w, u8 *out)
{
	KUNIT_ASSERT_EQ(w->test, refs_dev_read(w->mem, 0, out, w->isz), 0);
}

struct walk_ctx {
	struct refs_volume *vol;
	u64 obj;
	u32 rows;
};

static int walk_obj(void *ctx, const struct refs_object *o)
{
	struct walk_ctx *c = ctx;
	struct refs_tree t = {};
	u32 rows = 0;
	int ret;

	t.pc = &c->vol->pc;
	t.cmap = &c->vol->cmap;
	t.root = &o->root;
	t.table_id = o->id;
	t.cmp = refs_cmp_obj_key;
	ret = refs_tree_iter(&t, count_rows, &rows, NULL);
	if (!ret && o->id == c->obj)
		c->rows = rows;
	return ret;
}

/**
 * wfx_walk() - walk everything a volume has, without failing the test
 * @vol: an opened volume
 * @obj: the object whose row count is wanted
 * @rows: set to the rows of @obj's tree
 *
 * Every global tree and every object's tree with all the reader's checks;
 * the two object table copies must hold the same rows (F-CKPT-043).
 *
 * Return: 0, or the reader's first error; -REFS_EFSCORRUPTED when the
 * copies differ.
 */
int wfx_walk(struct refs_volume *vol, u64 obj, u32 *rows)
{
	struct walk_ctx c = { .vol = vol, .obj = obj };
	u32 r0 = 0, r5 = 0, i;
	int ret;

	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		const struct refs_global_root *g = &refs_global_roots[i];
		struct refs_wtx_tbl tbl;
		struct refs_tree t = {};
		u32 n = 0;

		refs_wtx_global_tbl(i, &tbl);
		t.pc = &vol->pc;
		t.cmap = g->real ? NULL : &vol->cmap;
		t.root = &vol->ck.roots[i];
		t.table_id = g->table_id;
		t.cmp = tbl.cmp;
		ret = refs_tree_iter(&t, count_rows, i == 0 ? &r0 : i == 5 ? &r5 : &n,
				     NULL);
		if (ret)
			return ret;
	}
	if (r0 != r5)
		return -REFS_EFSCORRUPTED;
	ret = refs_obj_iter(vol, walk_obj, &c);
	*rows = c.rows;
	return ret;
}
