// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtree_tx.c - the write transaction of spec 030 as the page back end
 * of the tree edits (spec 032 part E, T007, T008, T036): struct
 * refs_wtree_ops implemented on refs_wtx_peek(), refs_wtx_put() and
 * refs_wtx_drop(), so that insert, update, delete and the bulk build run
 * inside a transaction and commit through refs_wtx_commit().
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices, not format facts:
 *  - a page changed earlier in the transaction is read from the dirty set
 *    (T007): the node is built into a page image with the page builder
 *    and checked by the reader's own parser, so the edit code sees exactly
 *    what a reader would see after the commit; the checksum is not
 *    checked for such a page (it is not final before the commit), a page
 *    that is not dirty is read from the device with every reader check;
 *  - put hands the transaction a copy of the node (the edit code keeps its
 *    own); the transaction owns the copy on success and the call frees it
 *    on failure;
 *  - a freed page is a drop (T008): the transaction hands the place to the
 *    allocator at once for a page of an earlier checkpoint (it is held
 *    until the fallback checkpoint stops needing it, spec 031), and gives
 *    back a page of this transaction at once; a failing allocator fails
 *    the handle (refs_wtx_put() and refs_wtx_drop() do), the on-disk tree
 *    stays the old one;
 *  - the new root reference is not stored by the edits: the caller does it
 *    once before the commit, for a tree in an object table row with
 *    refs_wtree_store_obj(), for a global table with
 *    refs_wtree_store_root().
 */
#include "refs_util.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wver.h"

/* A page image of a dirty node, as the page builder lays it out */
static int dirty_page(const struct refs_wtx *tx, const struct refs_wnode *n,
		      const struct refs_pageref *ref, u64 table_id,
		      unsigned int flags, struct refs_page **out)
{
	struct refs_wpage_args a;
	struct refs_wpage wp;
	struct refs_page *pg;
	int ret;

	refs_wnode_args(n, &a);
	a.volsig = tx->pc->volsig;
	a.clock = tx->new_clock - 1;
	a.lcns = ref->lcn;
	ret = refs_wpage_init(&wp, &a);
	if (!ret)
		ret = refs_wnode_emit(n, &wp);
	if (!ret)
		ret = refs_wpage_seal(&wp);
	if (ret) {
		refs_wpage_free(&wp);
		return ret;
	}
	pg = refs_zalloc(sizeof(*pg));
	if (!pg) {
		refs_wpage_free(&wp);
		return -ENOMEM;
	}
	/* the page takes the buffer over */
	pg->data = wp.data;
	pg->size = wp.size;
	wp.data = NULL;
	refs_wpage_free(&wp);
	ret = refs_page_parse(pg, ref->lcn, tx->pc->volsig, table_id, flags);
	if (ret) {
		refs_page_put(pg);
		return ret;
	}
	*out = pg;
	return 0;
}

static int tx_load(void *ctx, const struct refs_tree *t,
		   const struct refs_pageref *ref, unsigned int flags,
		   struct refs_page **pg)
{
	struct refs_wtree_tx *c = ctx;
	const struct refs_wnode *n = refs_wtx_peek(c->tx, c->table_id, ref);

	if (n)
		return dirty_page(c->tx, n, ref, t->table_id, flags, pg);
	return refs_page_read(c->tx->pc, t->cmap, ref, t->table_id, flags, pg);
}

static int tx_put(void *ctx, const struct refs_wnode *n,
		  const struct refs_pageref *old, struct refs_pageref *out)
{
	struct refs_wtree_tx *c = ctx;
	struct refs_wnode copy;
	int ret;

	ret = refs_wnode_clone(&copy, n);
	if (ret)
		return ret;
	ret = refs_wtx_put_own(c->tx, &copy, old, c->own, out);
	if (ret)
		refs_wnode_release(&copy);
	return ret;
}

static int tx_free(void *ctx, const struct refs_pageref *old)
{
	struct refs_wtree_tx *c = ctx;

	return refs_wtx_drop_own(c->tx, c->table_id, old, c->own);
}

/** @refs_wtree_tx_ops: the transaction as the edits' page back end */
const struct refs_wtree_ops refs_wtree_tx_ops = {
	.load = tx_load,
	.put = tx_put,
	.free = tx_free,
};

/*
 * A trial edit (spec 046, 3.1 and 3.2): pages are read as the transaction
 * sees them, but nothing reaches it; a page the edit writes is kept in the
 * trial's own list under a stand-in place, where the next edit of the
 * same trial reads it again, so a refusal the tree writer makes on the way
 * (a record tree past level 3, W-3a; a 0x120 index page that would
 * split, W-3b) is known before the operation changes
 * anything. The stand-in places lie past every LCN a volume has.
 */
#define DRY_LCN0	0x1000000000000ULL	/* 2^48 */

static int dry_load(void *ctx, const struct refs_tree *t,
		    const struct refs_pageref *ref, unsigned int flags,
		    struct refs_page **pg)
{
	struct refs_wtree_dry *d = ctx;
	struct refs_pageref at = *ref;
	u32 i;

	/* a 1.x page names a place of the volume: one of the boot cluster's */
	if (refs_wver_rf1x(refs_wver_key(t->pc->v)))
		at.lcn[0] = 1;
	for (i = 0; i < d->n; i++)
		if (d->ref[i].lcn[0] == ref->lcn[0])
			return dirty_page(d->base.tx, &d->node[i], &at,
					  t->table_id, flags, pg);
	return tx_load(&d->base, t, ref, flags, pg);
}

/* room for one more page of the trial, up to its limit */
static int dry_grow(struct refs_wtree_dry *d)
{
	u32 max = d->max ? d->max : REFS_WTREE_DRY_MAX, cap;
	struct refs_wnode *node;
	struct refs_pageref *ref;

	if (d->n >= max)
		return -EOPNOTSUPP;
	if (d->n < d->cap)
		return 0;
	cap = d->cap ? d->cap * 2 : 8;
	if (cap > max)
		cap = max;
	node = refs_zalloc(sizeof(*node) * cap);
	ref = refs_zalloc(sizeof(*ref) * cap);
	if (!node || !ref) {
		refs_free(node);
		refs_free(ref);
		return -ENOMEM;
	}
	if (d->n) {
		memcpy(node, d->node, sizeof(*node) * d->n);
		memcpy(ref, d->ref, sizeof(*ref) * d->n);
	}
	refs_free(d->node);
	refs_free(d->ref);
	d->node = node;
	d->ref = ref;
	d->cap = cap;
	return 0;
}

static int dry_put(void *ctx, const struct refs_wnode *n,
		   const struct refs_pageref *old, struct refs_pageref *out)
{
	const u32 units = refs_wver_page_units(n->v);
	struct refs_wtree_dry *d = ctx;
	u32 i, k = d->n;
	int ret;

	/* a page of this trial written again keeps its stand-in place */
	for (i = 0; old && i < d->n; i++)
		if (d->ref[i].lcn[0] == old->lcn[0])
			k = i;
	if (k == d->n) {
		ret = dry_grow(d);
		if (ret)
			return ret;
	}
	if (k < d->n)
		refs_wnode_release(&d->node[k]);
	ret = refs_wnode_clone(&d->node[k], n);
	if (ret) {
		if (k < d->n)
			d->ref[k].lcn[0] = 0;
		return ret;
	}
	if (k == d->n) {
		memset(&d->ref[k], 0, sizeof(d->ref[k]));
		for (i = 0; i < units && i < REFS_REF_LCNS; i++)
			d->ref[k].lcn[i] = DRY_LCN0 + (u64)k * units + i;
		d->ref[k].csum_type = refs_wr_page_csum_type();
		d->ref[k].digest_len = 8;
		d->n++;
	}
	*out = d->ref[k];
	return 0;
}

static int dry_free(void *ctx, const struct refs_pageref *old)
{
	return 0;
}

const struct refs_wtree_ops refs_wtree_dry_ops = {
	.load = dry_load,
	.put = dry_put,
	.free = dry_free,
};

/**
 * refs_wtree_attach() - let the edits of a tree run in a transaction
 * @wt: the tree, from refs_wtree_open()
 * @ctx: storage for the link; it must outlive the edits
 * @tx: the open transaction; the tree's reader view must use the same
 *	volume (the same page context) as the transaction
 *
 * A tree whose root is embedded in a row value (2.1) attaches the same way:
 * its pages below go through the transaction with the tree's table ID
 * (F-REC-008), and the caller puts @wt->emb into its row. On 1.x such a tree
 * needs refs_wtree_attach_own(); for one of pages the table's owner is opened
 * here (refs_wtx_own_table()).
 *
 * Return: 0, -EINVAL for a missing argument or an embedded root on 1.x, or
 * the error of refs_wtx_own_table().
 */
int refs_wtree_attach(struct refs_wtree *wt, struct refs_wtree_tx *ctx,
		      struct refs_wtx *tx)
{
	struct refs_wtx_own *own = NULL;
	struct refs_wtx_tbl tbl;
	int ret;

	if (!wt || !wt->t || !ctx || !tx)
		return -EINVAL;
	if (refs_wver_rf1x(refs_wver_key(tx->pc->v))) {
		if (wt->t->emb)
			return -EINVAL;
		tbl.table_id = wt->t->table_id;
		tbl.schema = wt->schema;
		tbl.cmp = wt->t->cmp;
		tbl.cmp_ctx = wt->t->cmp_ctx;
		ret = refs_wtx_own_table(tx, &tbl, &wt->root, &own);
		if (ret)
			return ret;
	}
	return refs_wtree_attach_own(wt, ctx, tx, own);
}

/**
 * refs_wtree_attach_own() - refs_wtree_attach() with the owner named
 * @wt: as for refs_wtree_attach()
 * @ctx: as for refs_wtree_attach()
 * @tx: as for refs_wtree_attach()
 * @own: 1.x: in whose clusters the pages lie: a file's for its record and its
 *	stream tables (refs_wtx_own_file()), the folder's for a folder's
 *	record (refs_wtx_own_table()); NULL on 3.x
 *
 * Return: 0, or -EINVAL for a missing argument.
 */
int refs_wtree_attach_own(struct refs_wtree *wt, struct refs_wtree_tx *ctx,
			  struct refs_wtx *tx, struct refs_wtx_own *own)
{
	if (!wt || !wt->t || !ctx || !tx)
		return -EINVAL;
	ctx->own = own;
	ctx->tx = tx;
	ctx->table_id = wt->t->table_id;
	wt->tx = tx;
	wt->ops = &refs_wtree_tx_ops;
	wt->ops_ctx = ctx;
	return 0;
}

/**
 * refs_wtree_store_obj() - store the tree's new root in its object's row
 * @wt: the tree, attached to a transaction
 * @obj_id: the object whose own table the tree is (a directory, F-OBJ-010)
 *
 * Call once, after the last edit and before the commit: both copies of the
 * object table get the new root reference (refs_wtx_obj_root()). Does
 * nothing when no edit changed the root.
 *
 * Return: 0, -EINVAL for an embedded root (its value goes into its row), or
 * the error of refs_wtx_obj_root().
 */
int refs_wtree_store_obj(struct refs_wtree *wt, u64 obj_id)
{
	if (!wt || !wt->tx || wt->t->emb)
		return -EINVAL;
	if (!wt->root_changed)
		return 0;
	return refs_wtx_obj_root(wt->tx, obj_id, &wt->root);
}

/**
 * refs_wtree_store_root() - store the tree's new root as a global root
 * @wt: the tree, attached to a transaction
 * @idx: the checkpoint's root index (F-CKPT-029 to F-CKPT-041)
 *
 * Call once, after the last edit and before the commit. Does nothing when
 * no edit changed the root.
 *
 * Return: 0, -EINVAL for an embedded root, or the error of
 * refs_wtx_set_root().
 */
int refs_wtree_store_root(struct refs_wtree *wt, unsigned int idx)
{
	if (!wt || !wt->tx || wt->t->emb)
		return -EINVAL;
	if (!wt->root_changed)
		return 0;
	return refs_wtx_set_root(wt->tx, idx, &wt->root);
}

/**
 * refs_wtree_attach_dry() - refs_wtree_attach() for a trial edit
 * @wt: the tree, from refs_wtree_open()
 * @ctx: the trial's pages, owned by the caller, zeroed before the first
 *	attach (@ctx->max may then be set); release with
 *	refs_wtree_dry_release(), which also frees the page list
 * @tx: the transaction whose pages the trial reads
 *
 * The edits read through @tx but put and free nothing there
 * (refs_wtree_dry_ops): @wt->emb gets the value the edit would make, with
 * stand-in references; the edits of one trial see each other's pages.
 *
 * Return: 0, or -EINVAL.
 */
int refs_wtree_attach_dry(struct refs_wtree *wt, struct refs_wtree_dry *ctx,
			  struct refs_wtx *tx)
{
	int ret = refs_wtree_attach_own(wt, &ctx->base, tx, NULL);

	if (!ret) {
		wt->tx = NULL;
		wt->ops = &refs_wtree_dry_ops;
		wt->ops_ctx = ctx;
	}
	return ret;
}

/**
 * refs_wtree_dry_release() - free the pages a trial kept
 * @ctx: the trial
 */
void refs_wtree_dry_release(struct refs_wtree_dry *ctx)
{
	u32 i;

	for (i = 0; i < ctx->n; i++)
		refs_wnode_release(&ctx->node[i]);
	ctx->n = 0;
	refs_free(ctx->node);
	refs_free(ctx->ref);
	ctx->node = NULL;
	ctx->ref = NULL;
	ctx->cap = 0;
}
