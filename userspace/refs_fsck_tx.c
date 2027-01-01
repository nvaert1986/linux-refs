// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_tx.c - one repair as one commit of the write core (spec 058
 * FR-022): nothing in use is overwritten, the checkpoint comes last.
 * Userspace only.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_ckpt.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_ns.h"
#include "refs_volume.h"
#include "refs_wckpt.h"
#include "refs_wnode.h"
#include "refs_wtx.h"
#include "refs_wver.h"

/* The roots every checkpoint must carry anew (F-WR-022), untouched ones */
static int renew_roots(struct refs_volume *vol, struct refs_wtx *tx)
{
	u8 vkey = refs_wver_key(&vol->vbr);
	const struct refs_ver_rules *vr = refs_ver_rules(vkey);
	u32 need = refs_wckpt_required(vkey);
	int ret = 0;
	u32 i;

	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_pageref old, new;
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;

		if (!(need & REFS_WCKPT_ROOT(i)) || (vr->roots & (1U << i)) ||
		    (tx->changed & REFS_WCKPT_ROOT(i)))
			continue;
		ret = refs_wtx_global_tbl(i, &tbl);
		if (ret)
			break;
		old = *refs_wtx_root(tx, i);
		ret = refs_wtx_load(tx, &tbl, &old, true, &n);
		if (ret)
			break;
		ret = refs_wtx_put(tx, &n, &old, &new);
		if (ret)
			refs_wnode_release(&n);
		else
			ret = refs_wtx_set_root(tx, i, &new);
	}
	return ret;
}

/*
 * The clusters the allocator is wrong about (FR-021, FR-024). Every owner
 * has to be known: with one page that cannot be read (S1), or anything the
 * check does not know, a cluster could look free and not be.
 */
static int map_owners(struct refs_volume *vol, struct refs_strict_report *r)
{
	u32 i;
	int ret;

	r->keep = true;
	ret = refs_strict_run(vol, r);
	if (ret)
		return ret;
	if (!r->exact || !r->data || r->n < r->errors + r->warnings)
		return -EBUSY;
	for (i = 0; i < r->n; i++)
		if (r->f[i].sev == REFS_STRICT_ERR && !strcmp(r->f[i].check, "S1"))
			return -EBUSY;
	return 0;
}

/* Clusters in use that the allocator has as free are never handed out */
static int deny_used(struct refs_alloc *al, const struct refs_strict_report *r)
{
	u32 i;
	int ret = 0;

	for (i = 0; !ret && i < r->nruns; i++)
		if (r->runs[i].cls == REFS_CLS_INUSE)
			ret = refs_hold_insert(&al->deny, r->runs[i].lcn,
					       r->runs[i].len, 0);
	if (!ret)
		refs_alloc_set_deny(al);
	return ret;
}

/**
 * refs_fsck_rewrite() - put a row back as it is, for the commit to write
 * @al: the allocator, in a transaction
 * @tbl: the table
 * @k: the row's index
 * @nc: its count of metadata clusters (+0x16)
 *
 * Return: 0 or an error.
 */
int refs_fsck_rewrite(struct refs_alloc *al, enum refs_atab tbl, u32 k, u16 nc)
{
	struct refs_arow a = al->t[tbl].rows[k];
	int ret;

	a.nc = nc;
	if (a.bm) {
		a.bm = malloc(a.bm_len);
		if (!a.bm)
			return -ENOMEM;
		memcpy(a.bm, al->t[tbl].rows[k].bm, a.bm_len);
	}
	ret = refs_atable_replace(al, tbl, &a);
	if (ret)
		free(a.bm);
	return ret;
}

/*
 * A row that lost bits may count more metadata clusters than it has bits,
 * which no row may (F-WR-016) and the allocator checks: down to its bits,
 * with the table's sum; R9 counts them again with the bits it puts back
 */
static int lower_nc(struct refs_alloc *al)
{
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	struct refs_asum *s = &al->sum[REFS_AT_MEDIUM];
	int ret = al->txn.active ? 0 : refs_alloc_begin(al);
	u32 i;

	for (i = 0; !ret && i < t->n; i++) {
		const struct refs_arow *r = &t->rows[i];
		u64 set, d;

		if (!r->bm || r->fmt != 2)
			continue;
		set = refs_arow_set_bits(r);
		if (r->nc <= set)
			continue;
		d = r->nc - set;
		ret = refs_fsck_rewrite(al, REFS_AT_MEDIUM, i, (u16)set);
		if (!ret && s->have)
			s->meta -= s->meta < d ? s->meta : d;
	}
	return ret;
}

/**
 * refs_fsck_commit() - open the volume, make one change, commit
 * @dev: the device, writable: the one a step gets
 * @o: NULL, or how to open the allocator (refs_aopen_opts.row)
 * @skip: NULL, or bad tables @fn builds again: nothing of them is kept, so
 *	their clusters come as lost ones
 * @fn: makes the change in the transaction
 * @ctx: for @fn
 *
 * @fn gets the volume's namespace open: its upcase table orders the names
 * when the pages are sealed, so it has to live until after the commit; the
 * transaction with the allocator in tx->al_ctx; and the clusters the
 * allocator is wrong about.
 *
 * Return: 0, also when @fn answered REFS_FSCK_NO_CHANGE and nothing was
 * written; -EBUSY when not every owner of clusters is known, or the first
 * error; then nothing was committed.
 */
int refs_fsck_commit(struct refs_dev *dev, const struct refs_aopen_opts *o,
		     const struct refs_strict_skip *skip, refs_fsck_change fn,
		     void *ctx)
{
	return refs_fsck_commit_cls(dev, o, skip, REFS_CLS_NONE, fn, ctx);
}

/**
 * refs_fsck_commit_cls() - refs_fsck_commit() for a class of the allocator
 * @dev: as refs_fsck_commit()
 * @o: the same
 * @skip: the same
 * @cls: what @fn repairs; on 1.x the allocator does it and @fn is not called
 * @fn: the same
 * @ctx: the same
 *
 * Return: as refs_fsck_commit().
 */
int refs_fsck_commit_cls(struct refs_dev *dev, const struct refs_aopen_opts *o,
			 const struct refs_strict_skip *skip,
			 enum refs_strict_cls cls, refs_fsck_change fn,
			 void *ctx)
{
	struct refs_aopen_opts ao = o ? *o : (struct refs_aopen_opts){};
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_wtx *tx = calloc(1, sizeof(*tx));
	struct refs_strict_report map = {};
	struct refs_wtx_opts opts = {};
	struct refs_volume *vol = NULL;
	struct refs_ns *ns = NULL;
	struct refs_walloc_ops ops;
	int ret = -ENOMEM;
	u32 i;

	if (!al || !tx)
		goto out;
	ret = refs_volume_open(dev, NULL, &vol);
	if (ret)
		goto out;
	if (skip) {
		map.skip = *skip;
		ao.skip = skip->id;
		ao.nskip = skip->n;
		for (i = 0; i < skip->n; i++)
			if (skip->id[i] ==
			    refs_global_roots[REFS_ROOT_INTEGRITY].table_id)
				opts.roots_extra =
					REFS_WCKPT_ROOT(REFS_ROOT_INTEGRITY);
	}
	ret = map_owners(vol, &map);
	if (!ret && vol->vbr.v1x) {
		ret = skip ? -EOPNOTSUPP :
		      refs_fsck_commit_v1x(dev, vol, &map, cls,
					   cls ? NULL : fn, ctx);
		goto close;
	}
	if (ret)
		goto close;
	ret = refs_ns_open(vol, &ns);
	if (ret)
		goto close;
	ret = refs_alloc_open(vol, &ao, al);
	if (ret)
		goto close_ns;
	/*
	 * A bad checkpoint slot is no state to fall back to, so there are no
	 * clusters of it to keep (F-WR-021); the pages of the good one are in
	 * use in the bitmap. An older checkpoint that is good but whose
	 * tables cannot be walked still refuses.
	 */
	if (!vol->ck.other_valid)
		al->hold_unknown = false;
	ret = deny_used(al, &map);
	if (ret)
		goto release;
	refs_alloc_walloc_ops(&ops);
	ret = refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb, &ops, al,
			     &opts);
	if (ret)
		goto release;
	ret = lower_nc(al);
	if (!ret)
		ret = fn(ns, tx, &map, ctx);
	if (!ret)
		ret = renew_roots(vol, tx);
	if (!ret)
		ret = refs_wtx_commit(tx, true);
	else
		refs_wtx_abort(tx);
	if (ret == REFS_FSCK_NO_CHANGE)
		ret = 0;
	refs_wtx_release(tx);
release:
	refs_alloc_release(al);
close_ns:
	refs_ns_close(ns);
close:
	refs_volume_close(vol);
out:
	refs_strict_free(&map);
	free(al);
	free(tx);
	return ret;
}
