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
	ret = refs_wtx_put(c->tx, &copy, old, out);
	if (ret)
		refs_wnode_release(&copy);
	return ret;
}

static int tx_free(void *ctx, const struct refs_pageref *old)
{
	struct refs_wtree_tx *c = ctx;

	return refs_wtx_drop(c->tx, c->table_id, old);
}

/** @refs_wtree_tx_ops: the transaction as the edits' page back end */
const struct refs_wtree_ops refs_wtree_tx_ops = {
	.load = tx_load,
	.put = tx_put,
	.free = tx_free,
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
 * (F-REC-008), and the caller puts @wt->emb into its row.
 *
 * Return: 0, or -EINVAL for a missing argument.
 */
int refs_wtree_attach(struct refs_wtree *wt, struct refs_wtree_tx *ctx,
		      struct refs_wtx *tx)
{
	if (!wt || !wt->t || !ctx || !tx)
		return -EINVAL;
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
