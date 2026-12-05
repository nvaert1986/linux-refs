// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wcommit.c - seal the dirty pages and commit them in the order of
 * F-WR-040 (spec 030 block F): pages, flush, [log control block],
 * checkpoint into the older slot, flush before the next checkpoint (at once
 * for fsync).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. Marks: V = verified fact, D = driver rule, H = inferred.
 *
 * Writer choices, not format facts (the facts leave these open):
 *  - the pages are written as they are sealed, dependencies first (a page
 *    after the pages its rows name); among the pages of one batch the
 *    order carries no meaning (V, F-WR-040), only that all are before the
 *    flush that precedes the checkpoint;
 *  - the commit always flushes before the checkpoint, also when it wrote no
 *    page: the flush also makes the previous checkpoint durable, so a flush
 *    lies between two checkpoint writes (V, F-WR-040 rule 3) without the
 *    handle having to know whether one is pending;
 *  - the allocator's checkpointed() runs right after the checkpoint write
 *    (the allocator's transaction ends there, so the next commit's abort or
 *    frees cannot reach into it); its durable() runs once per checkpoint,
 *    after the first flush that follows its write: at the end of a sync
 *    commit, or in the next commit's flush, or in refs_wtx_flush();
 *  - the allocator clock of the new checkpoint is the base's plus 1
 *    (refs_wckpt.c);
 *  - a failure before the checkpoint write leaves the old checkpoint the
 *    newest, aborts the allocator and fails the handle; a failure of the
 *    checkpoint write or of anything after it fails the handle and poisons
 *    the allocator (no abort: the checkpoint may be on disk), and the
 *    caller reopens and reads the newest valid checkpoint (the slot may be
 *    torn, F-CKPT-002); so does a failed flush while an earlier checkpoint
 *    still waits for one;
 *  - a missing required root or an unresolved provisional reference is a
 *    bug of the caller: the commit fails the handle before writing the
 *    checkpoint;
 *  - nothing tells the page cache: it keys pages by place, checksum and
 *    table, so a page at a reused place with new bytes never matches an
 *    old entry (refs_pcache.h);
 *  - an extent whose data was written and not flushed is named unwritten
 *    (0x40, V, F-WR-040 rule 5).
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wtx_int.h"

/* Extent flag: allocated but not written yet (V, F-WR-040 rule 5) */
#define REFS_WTX_EXT_UNWRITTEN	0x40
#define REF_LEN			REFS_REF_ROW_SIZE

/* Build, checksum and write the page of one entry */
static int seal_page(struct refs_wtx *tx, struct refs_wdirty *e)
{
	const struct refs_vbr *v = tx->pc->v;
	u64 lcns[REFS_REF_LCNS] = {};
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u32 i;
	int ret;

	for (i = 0; i < v->clusters_per_page; i++)
		lcns[i] = e->place.vlcn + i;
	refs_wnode_args(&e->node, &a);
	a.volsig = tx->pc->volsig;
	/* the newest checkpoint already written, F-WR-023 */
	a.clock = tx->new_clock - 1;
	a.lcns = lcns;
	ret = refs_wpage_init(&pg, &a);
	if (!ret)
		ret = refs_wnode_emit(&e->node, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret)
		ret = refs_dev_write_clusters(tx->pc->dev, v, e->place.lcn,
					      pg.data, v->clusters_per_page);
	if (!ret) {
		e->pref = pg.ref;
		tx->page_writes++;
	}
	refs_wpage_free(&pg);
	return ret;
}

static int seal_entry(struct refs_wtx *tx, struct refs_wdirty *e);

/*
 * A reference that names no dirty page must not name a place this
 * transaction gave back (refs_wtx_drop(), a replaced page): the place is
 * free and may be reused, the checkpoint would point into it
 */
static int ref_freed(const struct refs_wtx *tx, bool real,
		     const struct refs_pageref *ref)
{
	u32 cpp = tx->pc->v->clusters_per_page, i;
	u64 lcn, count;
	u32 ci;

	if (real) {
		lcn = ref->lcn[0];
	} else if (refs_vlcn_map(tx->cmap, ref->lcn[0], cpp, &lcn, &count, &ci) ||
		   count != cpp) {
		/* no place to compare: the page cannot be read either */
		return 0;
	}
	for (i = 0; i < tx->nfreed; i++)
		if (lcn < tx->freed[i].lcn + tx->freed[i].n &&
		    tx->freed[i].lcn < lcn + cpp)
			return -EINVAL;
	return 0;
}

/* The rows of a page that name pages of this transaction get their digest */
static int seal_deps(struct refs_wtx *tx, struct refs_wdirty *e)
{
	u32 cpp = tx->pc->v->clusters_per_page, i;
	int ret;

	for (i = 0; e->node.level && i < e->node.nrows; i++) {
		struct refs_wrow *r = &e->node.rows[i];
		struct refs_wdirty *dep;
		struct refs_pageref ref;

		if (r->val_len != REF_LEN ||
		    refs_pageref_parse(r->val, REF_LEN, REF_LEN, cpp, &ref))
			return -EINVAL;
		dep = refs_wtx_find_new(tx, e->real, ref.lcn[0]);
		if (!dep) {
			/* a provisional reference that names no page */
			if (!ref.digest || ref_freed(tx, e->real, &ref))
				return -EINVAL;
			continue;
		}
		ret = seal_entry(tx, dep);
		if (!ret)
			ret = refs_pageref_put(r->val, REF_LEN, &dep->pref);
		if (ret)
			return ret;
	}
	for (i = 0; i < tx->nfix; i++) {
		struct refs_wfix *f = &tx->fix[i];
		struct refs_wdirty *dep;
		struct refs_pageref ref;
		u32 j;

		if (f->e != e)
			continue;
		for (j = 0; j < e->node.nrows; j++)
			if (e->node.rows[j].key_len == f->klen &&
			    !memcmp(e->node.rows[j].key, f->key, f->klen))
				break;
		if (j == e->node.nrows ||
		    e->node.rows[j].val_len < f->voff + REF_LEN ||
		    refs_pageref_parse(e->node.rows[j].val + f->voff, REF_LEN,
				       REF_LEN, cpp, &ref))
			return -EINVAL;
		dep = refs_wtx_find_new(tx, f->target_real, f->target_lcn);
		if (!dep) {
			if (!ref.digest || ref_freed(tx, f->target_real, &ref))
				return -EINVAL;
			continue;
		}
		ret = seal_entry(tx, dep);
		if (!ret)
			ret = refs_pageref_put(e->node.rows[j].val + f->voff,
					       REF_LEN, &dep->pref);
		if (ret)
			return ret;
	}
	return 0;
}

static int seal_entry(struct refs_wtx *tx, struct refs_wdirty *e)
{
	int ret;

	if (e->sealed)
		return 0;
	if (e->visiting)
		return -EIO;
	e->visiting = true;
	ret = seal_deps(tx, e);
	if (!ret)
		ret = seal_page(tx, e);
	e->visiting = false;
	if (!ret)
		e->sealed = true;
	return ret;
}

/*
 * The roots the transaction set that name a page of it get their digest; no
 * root, set or kept from the base, may name a place this transaction gave
 * back (the checkpoint would point into free space)
 */
static int seal_roots(struct refs_wtx *tx)
{
	u32 i;

	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_wdirty *dep;

		if (!(tx->changed & REFS_WCKPT_ROOT(i))) {
			if (ref_freed(tx, refs_global_roots[i].real,
				      &tx->base.roots[i]))
				return -EINVAL;
			continue;
		}
		dep = refs_wtx_find_new(tx, refs_global_roots[i].real,
					tx->roots[i].lcn[0]);
		if (dep)
			tx->roots[i] = dep->pref;
		else if (!tx->roots[i].digest ||
			 ref_freed(tx, refs_global_roots[i].real, &tx->roots[i]))
			return -EINVAL;
	}
	return 0;
}

/*
 * The rows of a dirty leaf of one copy of a redundant pair are in the other
 * copy with the same flags and value (F-CKPT-043); a row found in neither
 * way means one copy was edited and the other was not
 */
static int pair_rows(struct refs_wtx *tx, unsigned int a, unsigned int b)
{
	struct refs_wtx_tbl ta, tb;
	struct refs_tree_step *steps;
	u32 i, j;
	int ret = 0;

	ret = refs_wtx_global_tbl(a, &ta);
	if (!ret)
		ret = refs_wtx_global_tbl(b, &tb);
	if (ret)
		return ret;
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	for (i = 0; !ret && i < tx->ndirty; i++) {
		const struct refs_wnode *n = &tx->dirty[i]->node;
		const struct refs_wtx_tbl *other;
		unsigned int oidx;

		if (n->level || (n->table_id != ta.table_id &&
				 n->table_id != tb.table_id))
			continue;
		other = n->table_id == ta.table_id ? &tb : &ta;
		oidx = n->table_id == ta.table_id ? b : a;
		for (j = 0; !ret && j < n->nrows; j++) {
			const struct refs_wrow *r = &n->rows[j];
			struct refs_wnode leaf;
			u32 depth, pos;
			bool found;

			ret = refs_wtx_path(tx, other, refs_wtx_root(tx, oidx), r->key,
					    r->key_len, steps, REFS_MAX_DEPTH,
					    &depth, &found);
			if (ret || !found) {
				ret = ret ? ret : -EINVAL;
				break;
			}
			ret = refs_wtx_load(tx, other, &steps[depth - 1].ref,
					    depth == 1, &leaf);
			if (ret)
				break;
			pos = steps[depth - 1].pos;
			if (pos >= leaf.nrows || leaf.rows[pos].val_len != r->val_len ||
			    leaf.rows[pos].flags != r->flags ||
			    memcmp(leaf.rows[pos].val, r->val, r->val_len))
				ret = -EINVAL;
			refs_wnode_release(&leaf);
		}
	}
	refs_free(steps);
	return ret;
}

/* The two copies of a pair that change together hold the same rows */
static int check_pairs(struct refs_wtx *tx)
{
	static const unsigned int pairs[2][2] = {
		{ REFS_ROOT_OBJECT, REFS_ROOT_OBJECT2 },
		{ REFS_ROOT_CONTAINER, REFS_ROOT_CONTAINER2 },
	};
	u32 i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(pairs); i++) {
		unsigned int a = pairs[i][0], b = pairs[i][1];
		const struct refs_wnode *na, *nb;

		if (!(tx->changed & REFS_WCKPT_ROOT(a)) ||
		    !(tx->changed & REFS_WCKPT_ROOT(b)))
			continue;
		na = refs_wtx_peek(tx, refs_global_roots[a].table_id, &tx->roots[a]);
		nb = refs_wtx_peek(tx, refs_global_roots[b].table_id, &tx->roots[b]);
		if (na && nb && na->tree_rows != nb->tree_rows)
			return -EINVAL;
		ret = pair_rows(tx, a, b);
		if (ret)
			return ret;
	}
	return 0;
}

/* Flush; the allocator's durable() for the checkpoint that waited for it */
static int flush_now(struct refs_wtx *tx)
{
	int ret = refs_dev_flush(tx->pc->dev);

	if (ret)
		return ret;
	tx->flushes++;
	tx->ckpt_unflushed = false;
	if (tx->pending_clock) {
		u64 clock = tx->pending_clock;

		tx->pending_clock = 0;
		tx->al->durable(tx->al_ctx, clock);
	}
	return 0;
}

/**
 * refs_wtx_flush() - make everything written so far durable
 * @tx: the handle, open or committed
 *
 * The flush after a checkpoint that a commit left unflushed (F-WR-040
 * rule 4); the allocator is told that checkpoint is durable. Call it
 * before the handle is dropped after a commit with @sync false.
 *
 * Return: 0, -EIO on a failed handle, or the device's error (which fails
 * the handle).
 */
int refs_wtx_flush(struct refs_wtx *tx)
{
	int ret;

	if (!tx || !tx->base_buf)
		return -EINVAL;
	if (tx->state == REFS_WTX_FAILED)
		return -EIO;
	ret = flush_now(tx);
	if (!ret)
		return 0;
	/* the checkpoint that waited may or may not be on disk */
	if (tx->pending_clock && tx->al->poison)
		tx->al->poison(tx->al_ctx);
	return refs_wtx_fail(tx, ret);
}

/* The commit's failure path: allocator back, dirty set gone, handle final */
static int commit_fail(struct refs_wtx *tx, int err)
{
	refs_wtx_fail(tx, err);
	tx->al->abort(tx->al_ctx);
	refs_wtx_reset(tx);
	return err;
}

/*
 * A flush failed: the commit's own changes are undone as above, and when an
 * earlier checkpoint still waited for the flush, the volume may hold it or
 * the one before it: the allocator is poisoned
 */
static int commit_flush_fail(struct refs_wtx *tx, int err)
{
	bool doubt = tx->pending_clock != 0;

	commit_fail(tx, err);
	if (doubt && tx->al->poison)
		tx->al->poison(tx->al_ctx);
	return err;
}

/*
 * The failure path once the checkpoint write was tried: the volume may hold
 * the new checkpoint, so the allocator is not rolled back but poisoned
 * (every later change through it fails, the volume is reopened). An
 * allocator without @poison is aborted as before.
 */
static int commit_poison(struct refs_wtx *tx, int err)
{
	refs_wtx_fail(tx, err);
	if (tx->al->poison)
		tx->al->poison(tx->al_ctx);
	else
		tx->al->abort(tx->al_ctx);
	refs_wtx_reset(tx);
	return err;
}

/* The checkpoint of the commit, built for the older slot */
static int build_ckpt(struct refs_wtx *tx, u8 *out)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wckpt_in in = {};

	in.base = tx->base_buf;
	in.base_lcn = tx->base.lcn;
	in.slots[0] = tx->sb.ckpt_lcn[0];
	in.slots[1] = tx->sb.ckpt_lcn[1];
	in.target_lcn = tx->target_lcn;
	in.clock = tx->new_clock;
	in.alloc_clock = refs_le64(tx->base_buf + REFS_WCKPT_ALLOC_CLOCK_OFF) + 1;
	in.changed = tx->changed;
	in.roots = tx->roots;
	in.payload = tx->opts.payload;
	in.log_floor = tx->opts.log_floor;
	return refs_wckpt_build(v, &in, out);
}

/* The handle's base becomes the checkpoint it just wrote */
static int advance(struct refs_wtx *tx, const u8 *out)
{
	struct refs_ckpt *ck = refs_zalloc(sizeof(*ck));
	u64 old_lcn = tx->base.lcn, old_clock = tx->base.clock;
	int ret;

	if (!ck)
		return -ENOMEM;
	ret = refs_ckpt_parse(out, tx->pc->v, tx->target_lcn, ck);
	if (ret) {
		refs_free(ck);
		return ret;
	}
	ck->copy = tx->target_lcn == tx->sb.ckpt_lcn[0] ? 0 : 1;
	ck->other_valid = true;
	ck->other_clock = old_clock;
	tx->base = *ck;
	refs_free(ck);
	memcpy(tx->base_buf, out, tx->pc->v->cluster_size);
	tx->target_lcn = old_lcn;
	tx->new_clock = tx->base.clock + 1;
	return 0;
}

/**
 * refs_wtx_commit() - write the transaction in the order of F-WR-040
 * @tx: an open transaction
 * @sync: flush right after the checkpoint (fsync: F-WR-040 rule 4); false
 *	leaves it for the next commit or refs_wtx_flush()
 *
 * 1. the allocator settles (its changed rows become page rewrites through
 *    this transaction); with nothing changed at all the commit ends here,
 *    successfully (an fsync with nothing dirty; with @sync it still flushes
 *    a checkpoint that is not durable yet); else the roots F-WR-022 lists
 *    are checked, and the two copies of a pair must hold the same rows;
 * 2. every dirty page is sealed (digests into the rows above, bottom up)
 *    and written to its new place;
 * 3. flush; 4. the log control block hook (opts.ctl), called with the
 *    previous checkpoint's log position (F-WR-040 rule 2); 5. the new
 *    checkpoint into the older slot, and the allocator is told it is
 *    written (its transaction ends: a later abort does not undo it); 6. with
 *    @sync, flush, and the allocator is told the checkpoint is durable.
 *
 * On success the handle is COMMITTED and the base is the new checkpoint:
 * refs_wtx_next() starts the next transaction. On any error the handle is
 * failed and the dirty set dropped. Before step 5 the old checkpoint is
 * still the newest and the allocator is aborted (and poisoned as well when
 * the flush of step 3 failed with an earlier checkpoint still unflushed).
 * From step 5 on (the checkpoint write itself failing included) the
 * volume may hold either checkpoint: the allocator is not rolled back but
 * poisoned, every later refs_wtx_begin() with it fails with -EIO and the
 * volume must be opened again (reopen required).
 *
 * Return: 0, -EIO on a handle that is failed, -EINVAL on one that is not
 * open, or the error that failed the handle.
 */
int refs_wtx_commit(struct refs_wtx *tx, bool sync)
{
	u8 *out;
	u32 i;
	int ret;

	if (!tx)
		return -EINVAL;
	if (tx->state != REFS_WTX_OPEN)
		return tx->state == REFS_WTX_FAILED ? -EIO : -EINVAL;
	tx->page_writes = 0;
	ret = tx->al->settle(tx->al_ctx, tx);
	if (ret)
		return commit_fail(tx, ret);
	if (tx->state != REFS_WTX_OPEN)
		return -EIO;
	/* nothing changed (fsync with nothing dirty): no checkpoint, no error */
	if (!tx->changed && !tx->ndirty && !tx->nfix) {
		if (sync && tx->ckpt_unflushed) {
			ret = flush_now(tx);
			if (ret)
				return commit_flush_fail(tx, ret);
		}
		refs_wtx_reset(tx);
		tx->state = REFS_WTX_COMMITTED;
		return 0;
	}
	/* the roots F-WR-022 allows, before a page is written */
	ret = refs_wckpt_check_changed(tx->pc->v->minor, tx->changed, 0);
	if (!ret)
		ret = check_pairs(tx);
	if (ret)
		return commit_fail(tx, ret);
	for (i = 0; i < tx->ndirty; i++) {
		ret = seal_entry(tx, tx->dirty[i]);
		if (ret)
			return commit_fail(tx, ret);
	}
	ret = seal_roots(tx);
	if (ret)
		return commit_fail(tx, ret);
	ret = flush_now(tx);
	if (ret)
		return commit_flush_fail(tx, ret);
	if (tx->opts.ctl) {
		ret = tx->opts.ctl(tx->opts.ctl_ctx, tx->base.log_lsn);
		tx->ctl_calls++;
		if (ret)
			return commit_fail(tx, ret);
	}
	out = refs_zalloc(tx->pc->v->cluster_size);
	if (!out)
		return commit_fail(tx, -ENOMEM);
	ret = build_ckpt(tx, out);
	if (ret) {
		refs_free(out);
		return commit_fail(tx, ret);
	}
	/* from here on the volume may hold the new checkpoint */
	ret = refs_dev_write_clusters(tx->pc->dev, tx->pc->v, tx->target_lcn,
				      out, 1);
	if (ret) {
		refs_free(out);
		return commit_poison(tx, ret);
	}
	tx->ckpt_unflushed = true;
	tx->pending_clock = tx->new_clock;
	if (tx->al->checkpointed)
		tx->al->checkpointed(tx->al_ctx);
	ret = advance(tx, out);
	refs_free(out);
	if (ret)
		return commit_poison(tx, ret);
	if (sync) {
		ret = flush_now(tx);
		if (ret)
			return commit_poison(tx, ret);
	}
	refs_wtx_reset(tx);
	tx->state = REFS_WTX_COMMITTED;
	return 0;
}

/**
 * refs_wtx_data_written() - note that file data was just written
 * @tx: the handle
 *
 * Return: a token for refs_wtx_data_flags(): the number of flushes so far.
 */
u32 refs_wtx_data_written(const struct refs_wtx *tx)
{
	return tx->flushes;
}

/**
 * refs_wtx_data_flags() - how a checkpoint may name data it did not flush
 * @tx: the handle
 * @token: from refs_wtx_data_written() when the data was written
 * @written: the extent flags for data that is on disk (0x50, 0x150, ...)
 *
 * A checkpoint never names an extent as written before its data was
 * flushed; if no flush came since the write, the extent is named
 * unwritten (0x40), which a crash reads as zeros (F-WR-040 rule 5).
 *
 * Return: @written, or 0x40.
 */
u16 refs_wtx_data_flags(const struct refs_wtx *tx, u32 token, u16 written)
{
	return token == tx->flushes ? REFS_WTX_EXT_UNWRITTEN : written;
}
