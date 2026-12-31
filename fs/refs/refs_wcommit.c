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
#include "refs_wver.h"

/* Extent flag: allocated but not written yet (V, F-WR-040 rule 5) */
#define REFS_WTX_EXT_UNWRITTEN	0x40

/* Build, checksum and write the page of one entry */
static int seal_page(struct refs_wtx *tx, struct refs_wdirty *e)
{
	const struct refs_vbr *v = tx->pc->v;
	u64 lcns[REFS_REF_LCNS] = {};
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u32 i;
	int ret;

	for (i = 0; i < refs_wver_page_units(v); i++)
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
		ret = refs_wtx_1x(tx) ?
		      refs_dev_write_block(tx->pc->dev, v, e->place.lcn,
					   pg.data) :
		      refs_dev_write_clusters(tx->pc->dev, v, e->place.lcn,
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
	u32 cpp = refs_wver_page_units(tx->pc->v), i;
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

/* The row of @e with @key, or -1 */
static int row_of(const struct refs_wdirty *e, const u8 *key, u16 klen)
{
	u32 j;

	for (j = 0; j < e->node.nrows; j++)
		if (e->node.rows[j].key_len == klen &&
		    !memcmp(e->node.rows[j].key, key, klen))
			return (int)j;
	return -1;
}

/*
 * A slot whose row a later edit moved to another page of the same table
 * (a leaf split by a create in the same folder, or a merge or collapse
 * that dropped its page, fix_orphan()): the row moved whole, so the
 * reference is still at @voff; the slot follows it to the dirty page of
 * the same table and level that holds the key with that reference (fuzz
 * seed 70006 on 3.7). Done before any page is sealed. A slot whose row is
 * gone or no longer names its target stays: seal_deps() refuses it, and a
 * slot left without a page fails the commit (-EINVAL), never a reference
 * without its digest.
 */
static int fix_follow(struct refs_wtx *tx)
{
	u32 i, d;

	for (i = 0; i < tx->nfix; i++) {
		struct refs_wfix *f = &tx->fix[i];
		const struct refs_wdirty *e = f->e;

		/* a forgotten slot (refs_wtx_unslot()) */
		if (!f->key)
			continue;
		if (e && row_of(e, f->key, f->klen) >= 0)
			continue;
		/* a replay's commit follows thousands of slots */
		refs_cond_resched();
		for (d = 0; d < tx->ndirty; d++) {
			struct refs_wdirty *x = tx->dirty[d];
			struct refs_pageref ref;
			int j;

			if (x == e || x->real != f->real ||
			    x->node.table_id != f->table_id ||
			    x->node.level != f->level)
				continue;
			j = row_of(x, f->key, f->klen);
			if (j < 0)
				continue;
			if (x->node.rows[j].val_len >=
			    f->voff + refs_wtx_ref_len(tx) &&
			    !refs_wtx_ref_get(tx, x->node.rows[j].val + f->voff,
					      &ref) &&
			    ref.lcn[0] == f->target_lcn)
				f->e = x;
			break;
		}
		if (!f->e)
			return -EINVAL;
	}
	return 0;
}

/* So do the leaves with the clusters of a 1.x table, named behind its rows */
static int seal_own(struct refs_wtx *tx, struct refs_w1x_own *own)
{
	u32 i;

	for (i = 0; own && i < own->nleaf; i++) {
		struct refs_w1x_oleaf *l = &own->leaf[i];
		struct refs_wdirty *dep;
		int ret;

		dep = refs_wtx_find_new(tx, true, l->ref.lcn[0]);
		if (!dep) {
			if (!l->ref.digest || ref_freed(tx, true, &l->ref))
				return -EINVAL;
			continue;
		}
		ret = seal_entry(tx, dep);
		if (ret)
			return ret;
		l->ref = dep->pref;
	}
	return 0;
}

/* The rows of a page that name pages of this transaction get their digest */
static int seal_deps(struct refs_wtx *tx, struct refs_wdirty *e)
{
	const u32 rlen = refs_wtx_ref_len(tx);
	u32 i;
	int ret = seal_own(tx, e->node.own);

	if (ret)
		return ret;
	for (i = 0; e->node.level && i < e->node.nrows; i++) {
		struct refs_wrow *r = &e->node.rows[i];
		struct refs_wdirty *dep;
		struct refs_pageref ref;

		if (r->val_len != rlen || refs_wtx_ref_get(tx, r->val, &ref))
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
			ret = refs_wtx_ref_put(tx, r->val, &dep->pref);
		if (ret)
			return ret;
	}
	for (i = 0; i < tx->nfix; i++) {
		struct refs_wfix *f = &tx->fix[i];
		struct refs_wdirty *dep;
		struct refs_pageref ref;
		u32 j;

		if (f->e != e || !f->key)
			continue;
		for (j = 0; j < e->node.nrows; j++)
			if (e->node.rows[j].key_len == f->klen &&
			    !memcmp(e->node.rows[j].key, f->key, f->klen))
				break;
		if (j == e->node.nrows ||
		    e->node.rows[j].val_len < f->voff + rlen ||
		    refs_wtx_ref_get(tx, e->node.rows[j].val + f->voff, &ref))
			return -EINVAL;
		dep = refs_wtx_find_new(tx, f->target_real, f->target_lcn);
		if (!dep) {
			if (!ref.digest || ref_freed(tx, f->target_real, &ref))
				return -EINVAL;
			continue;
		}
		ret = seal_entry(tx, dep);
		if (!ret)
			ret = refs_wtx_ref_put(tx, e->node.rows[j].val + f->voff,
					       &dep->pref);
		if (ret)
			return ret;
	}
	return 0;
}

/* Is @e a page of one of the two container tables */
static bool cont_page(const struct refs_wdirty *e)
{
	u64 id = e->node.table_id;

	return id == refs_global_roots[REFS_ROOT_CONTAINER].table_id ||
	       id == refs_global_roots[REFS_ROOT_CONTAINER2].table_id;
}

static int seal_entry(struct refs_wtx *tx, struct refs_wdirty *e)
{
	int ret;

	if (e->sealed)
		return 0;
	/* sealed() may still change its rows */
	if (tx->cont_late && cont_page(e))
		return -EIO;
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

/* Seal every dirty page, but the container tables' while @cont_late */
static int seal_all(struct refs_wtx *tx)
{
	u32 i;
	int ret;

	for (i = 0; i < tx->ndirty; i++) {
		if (tx->cont_late && cont_page(tx->dirty[i]))
			continue;
		ret = seal_entry(tx, tx->dirty[i]);
		if (ret)
			return ret;
		/* a page built, checksummed and written: one yield each */
		refs_cond_resched();
	}
	return 0;
}

/*
 * The roots the transaction set that name a page of it get their digest; no
 * root, set or kept from the base, may name a place this transaction gave
 * back (the checkpoint would point into free space)
 */
static int seal_roots(struct refs_wtx *tx)
{
	u32 i;

	for (i = 0; i < tx->base.nroots; i++) {
		bool real = refs_wtx_1x(tx) || tx->base.groots[i].real;
		struct refs_wdirty *dep;

		if (!(tx->changed & REFS_WCKPT_ROOT(i))) {
			if (ref_freed(tx, real, &tx->base.roots[i]))
				return -EINVAL;
			continue;
		}
		dep = refs_wtx_find_new(tx, real, tx->roots[i].lcn[0]);
		if (dep)
			tx->roots[i] = dep->pref;
		else if (!tx->roots[i].digest ||
			 ref_freed(tx, real, &tx->roots[i]))
			return -EINVAL;
	}
	return 0;
}

/*
 * Status bits of a container row that may differ between the two copies of
 * the container table: Windows converts them in root 7 alone when it
 * upgrades a volume (F-CONT-015: compare the copies without 0x2000 and
 * 0x4000; seen on 3.4 volumes upgraded to 3.7 and 3.14). Rows the writer
 * changes get the same bytes in both copies (F-WR-078); rows it does not
 * change keep what Windows left.
 */
#define PAIR_CONT_STATUS	0x6000

/* One row of a pair's copy against the other's: same value and flags */
static bool pair_row_same(bool cont, const struct refs_wrow *x,
			  const struct refs_wrow *y)
{
	const u32 off = REFS_CONT_FLAGS_OFF;

	if (x->val_len != y->val_len || x->flags != y->flags)
		return false;
	if (!cont || x->val_len < off + 4)
		return !memcmp(x->val, y->val, x->val_len);
	return !memcmp(x->val, y->val, off) &&
	       !((refs_le32(x->val + off) ^ refs_le32(y->val + off)) &
		 ~(u32)PAIR_CONT_STATUS) &&
	       !memcmp(x->val + off + 4, y->val + off + 4,
		       x->val_len - off - 4);
}

/*
 * The rows of a dirty leaf of one copy of a redundant pair are in the other
 * copy with the same flags and value (F-CKPT-043; the container table's
 * status bits aside, pair_row_same()); a row found in neither way means
 * one copy was edited and the other was not
 */
static int pair_rows(struct refs_wtx *tx, unsigned int a, unsigned int b)
{
	const bool cont = a == REFS_ROOT_CONTAINER;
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

			/* a walk and a copy of the other leaf per row */
			refs_cond_resched();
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
			if (pos >= leaf.nrows ||
			    !pair_row_same(cont, &leaf.rows[pos], r))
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

	/* 1.x has no second copy of a table (F-V1X-010) */
	if (refs_wtx_1x(tx))
		return 0;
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
static int build_ckpt(struct refs_wtx *tx, u8 *out, const u64 *usn,
		      unsigned int flags)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wckpt_in in = {};

	in.base = tx->base_buf;
	in.base_lcn = tx->base.lcn;
	in.slots[0] = tx->sb.ckpt_lcn[0];
	in.slots[1] = tx->sb.ckpt_lcn[1];
	in.target_lcn = tx->target_lcn;
	in.clock = tx->new_clock;
	in.alloc_clock = refs_le64(tx->base_buf + REFS_WCKPT_ALLOC_CLOCK_OFF);
	if (tx->opts.flags & REFS_WTX_REPLAY) {
		/* the discard checkpoint (spec 041 FR-034) */
		in.log_pos = tx->opts.log_pos;
		flags |= REFS_WCKPT_F_REPLAY;
		if (!tx->changed)
			flags |= REFS_WCKPT_F_NO_REQUIRED;
	} else {
		in.alloc_clock++;
		/* a new log's position, once (struct refs_wtx_opts @log_pos) */
		if (tx->opts.log_pos > tx->base.log_lsn)
			in.log_pos = tx->opts.log_pos;
	}
	in.changed = tx->changed;
	in.extra = tx->opts.roots_extra;
	in.roots = tx->roots;
	in.payload = tx->opts.payload;
	in.log_floor = tx->opts.log_floor;
	if (flags & REFS_WCKPT_F_DISMOUNT) {
		in.payload = REFS_WCKPT_PL_CLEAN;
		in.usn = usn;
	}
	in.flags = flags;
	return refs_wckpt_build(v, &in, out);
}

/* The checkpoint into its slot */
static int write_ckpt(struct refs_wtx *tx, const u8 *out)
{
	if (refs_wtx_1x(tx))
		return refs_dev_write_block(tx->pc->dev, tx->pc->v,
					    tx->target_lcn, out);
	return refs_dev_write_clusters(tx->pc->dev, tx->pc->v, tx->target_lcn,
				       out, 1);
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
	memcpy(tx->base_buf, out, refs_wver_ckpt_size(tx->pc->v));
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
	int ret;

	if (!tx)
		return -EINVAL;
	if (tx->state != REFS_WTX_OPEN)
		return tx->state == REFS_WTX_FAILED ? -EIO : -EINVAL;
	/* a caller's checkpoint (refs-upgrade) is flushed at once */
	if (tx->opts.ckpt && !sync)
		return -EINVAL;
	tx->page_writes = 0;
#if defined(REFS_TEST_FAULT) && REFS_TEST_FAULT == 4
	/* spec 039 T012: a leaked cluster, taken and never used */
	if (tx->ndirty) {
		struct refs_walloc_place leak;

		tx->al->take(tx->al_ctx, REFS_WA_DATA, 1, NULL, &leak);
	}
#endif
	ret = tx->al->settle(tx->al_ctx, tx);
	if (ret)
		return commit_fail(tx, ret);
	if (tx->state != REFS_WTX_OPEN)
		return -EIO;
	/* every page has its place: the owners are final (F-V1X-051) */
	ret = refs_wtx_own_store(tx);
	if (ret)
		return commit_fail(tx, ret);
	/*
	 * nothing changed (fsync with nothing dirty): no checkpoint, no
	 * error; a replay writes its discard checkpoint all the same (FR-038)
	 */
	if (!tx->changed && !tx->ndirty && !tx->nfix &&
	    !(tx->opts.flags & REFS_WTX_REPLAY)) {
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
	ret = refs_wckpt_check_changed(refs_wver_key(tx->pc->v),
				       tx->changed & ~tx->opts.roots_extra,
				       (tx->opts.flags & REFS_WTX_REPLAY) &&
				       !tx->changed ?
				       REFS_WCKPT_F_NO_REQUIRED : 0);
	if (!ret)
		ret = check_pairs(tx);
	if (ret)
		return commit_fail(tx, ret);
	ret = fix_follow(tx);
	if (ret)
		return commit_fail(tx, ret);
	/*
	 * with the allocator's sealed() call the container table pages come
	 * last: the rows it fills depend on the bytes of the other pages
	 */
	tx->cont_late = !!tx->al->sealed;
	ret = seal_all(tx);
	tx->cont_late = false;
	if (!ret && tx->al->sealed)
		ret = tx->al->sealed(tx->al_ctx, tx);
	if (!ret)
		ret = seal_all(tx);
	if (ret)
		return commit_fail(tx, ret);
	ret = seal_roots(tx);
	if (ret)
		return commit_fail(tx, ret);
#if defined(REFS_TEST_FAULT) && REFS_TEST_FAULT == 2
	ret = 0;	/* spec 039 T012: the checkpoint without the flush */
#else
	ret = flush_now(tx);
#endif
	if (ret)
		return commit_flush_fail(tx, ret);
	if (tx->opts.ctl) {
		ret = tx->opts.ctl(tx->opts.ctl_ctx, tx->base.log_lsn);
		tx->ctl_calls++;
		if (ret)
			return commit_fail(tx, ret);
	}
	out = refs_zalloc(refs_wver_ckpt_size(tx->pc->v));
	if (!out)
		return commit_fail(tx, -ENOMEM);
	ret = tx->opts.ckpt ? tx->opts.ckpt(tx->opts.ckpt_ctx, tx, out) :
			      build_ckpt(tx, out, NULL, 0);
	if (ret) {
		refs_free(out);
		return commit_fail(tx, ret);
	}
	/* from here on the volume may hold the new checkpoint */
	ret = write_ckpt(tx, out);
	if (ret) {
		refs_free(out);
		return commit_poison(tx, ret);
	}
	tx->ckpt_unflushed = true;
	tx->pending_clock = tx->new_clock;
	if (tx->al->checkpointed)
		tx->al->checkpointed(tx->al_ctx);
	/* a caller's checkpoint may be of another version: no advance */
	ret = tx->opts.ckpt ? 0 : advance(tx, out);
	refs_free(out);
	if (ret)
		return commit_poison(tx, ret);
	refs_wtx_obj_counted(tx);
	if (sync) {
		ret = flush_now(tx);
		if (ret)
			return commit_poison(tx, ret);
	}
	refs_wtx_reset(tx);
	tx->state = REFS_WTX_COMMITTED;
	return 0;
}

/*
 * One checkpoint of the clean dismount sequence: flush (the previous
 * checkpoint and every page and data run become durable first, F-WR-040
 * rules 1 and 3), the control block slot, the checkpoint with no root
 * change and the clean payload into the older slot (F-WR-010)
 */
static int dismount_one(struct refs_wtx *tx, const u64 *usn)
{
	u8 *out;
	int ret;

	ret = flush_now(tx);
	if (ret)
		return commit_flush_fail(tx, ret);
	if (tx->opts.ctl) {
		ret = tx->opts.ctl(tx->opts.ctl_ctx, tx->base.log_lsn);
		tx->ctl_calls++;
		if (ret)
			return commit_fail(tx, ret);
	}
	out = refs_zalloc(refs_wver_ckpt_size(tx->pc->v));
	if (!out)
		return commit_fail(tx, -ENOMEM);
	ret = build_ckpt(tx, out, usn, REFS_WCKPT_F_DISMOUNT);
	if (ret) {
		refs_free(out);
		return commit_fail(tx, ret);
	}
	ret = write_ckpt(tx, out);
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
	return ret ? commit_poison(tx, ret) : 0;
}

/**
 * refs_wtx_dismount() - write the clean dismount sequence
 * @tx: a handle that committed or aborted, or an open one with no change
 * @usn: the four values of the clean payload (First USN, Next USN, W, E;
 *	F-USN-004, F-USN-005), from the change journal (spec 036); NULL for
 *	four zeros (no journal, F-CKPT-048)
 *
 * The clean unmount of spec 037/038 (and a freeze): after the caller's last
 * commit, both checkpoint slots get a checkpoint with the clean payload,
 * the second one clock + 1 over the first, no root changed, and each is
 * flushed at once (F-WR-010; F-WR-040 rules 3 and 4: a flush between two
 * checkpoint writes, at once at dismount). The newest checkpoint then
 * reads as shut down cleanly (F-CKPT-048, F-WR-006); the log position is
 * kept (F-WR-002, F-WR-003). The handle stays usable: refs_wtx_next()
 * starts the next transaction (after a freeze), whose checkpoints carry
 * the payload of the handle's options again (none for the writer, F-WR-007).
 *
 * Errors follow refs_wtx_commit(): before the first checkpoint write the
 * volume is unchanged; from it on the allocator is poisoned and the volume
 * must be opened again (it may read as clean or as not clean, never mixed).
 *
 * Return: 0; -EINVAL without a base or on a handle never begun; -EIO on a
 * failed (poisoned) handle or allocator: a poisoned mount writes no clean
 * checkpoint and stays not clean, as after a crash; -EBUSY when the open
 * transaction holds changes (commit them first); or the error that failed
 * the handle.
 */
int refs_wtx_dismount(struct refs_wtx *tx, const u64 *usn)
{
	u32 i;
	int ret;

	if (!tx || !tx->base_buf || tx->state == REFS_WTX_NONE)
		return -EINVAL;
	if (tx->state == REFS_WTX_FAILED)
		return -EIO;
	if (tx->al->status && tx->al->status(tx->al_ctx))
		return -EIO;
	if (tx->state == REFS_WTX_OPEN &&
	    (tx->changed || tx->ndirty || tx->nfix || tx->nfreed))
		return -EBUSY;
	for (i = 0; i < 2; i++) {
		ret = dismount_one(tx, usn);
		if (ret)
			return ret;
	}
	ret = flush_now(tx);
	if (ret)
		return commit_poison(tx, ret);
	refs_wtx_reset(tx);
	tx->state = REFS_WTX_COMMITTED;
	return 0;
}

/**
 * refs_wtx_poison() - stop writing for the mount after an error
 * @tx: the handle, in any state but REFS_WTX_NONE
 * @err: the (negative) error that caused it; -EIO when 0
 *
 * The poison path of the 2.1 writer (034 FR-036, 037 FR-009, 038 FR-006):
 * an I/O error, a checksum error or an inconsistency found after an
 * operation's first change. The open transaction is dropped (nothing of
 * it was written: the commit writes only at its end), the allocator is
 * rolled back to the last checkpoint and then poisoned, and the handle is
 * failed: every later change, commit or dismount through it, and every
 * refs_wtx_begin() with that allocator, fails with -EIO. Reading continues
 * from the last committed checkpoint; the volume stays not clean (its
 * checkpoints since the mount carry no payload, F-WR-007), as after a
 * crash, and needs no replay (F-WR-002, F-WR-003). A handle already failed
 * keeps its first error; its allocator is poisoned as well.
 *
 * Return: the error the handle failed with.
 */
int refs_wtx_poison(struct refs_wtx *tx, int err)
{
	if (!tx || !tx->al)
		return -EINVAL;
	if (!err)
		err = -EIO;
	if (tx->state == REFS_WTX_OPEN) {
		tx->al->abort(tx->al_ctx);
		refs_wtx_reset(tx);
	}
	refs_wtx_fail(tx, err);
	if (tx->al->poison)
		tx->al->poison(tx->al_ctx);
	return tx->err;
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
