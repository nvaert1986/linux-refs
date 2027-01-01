// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_v1x.c - one repair as one commit on ReFS 1.1 and 1.2 (spec 058
 * R8, R9, R10, R12): another allocator than 3.x, three bitmap tables
 * (F-WR-092), whose loader takes no damaged table. What is wrong is put
 * right between reading and checking them. Userspace only.
 */
#include <errno.h>
#include <stdlib.h>

#include "refs_ckpt.h"
#include "refs_fsck.h"
#include "refs_ns.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_wckpt.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define BPC	4	/* blocks of 16 KiB in a cluster */

/* @cls: the class to repair; REFS_CLS_NONE: none, only be careful */
struct mend {
	const struct refs_strict_report *map;
	enum refs_strict_cls cls;
};

/* Bit @at of table 0x0C (@blocks) or 0x0D; -EOPNOTSUPP: in no row */
static int put_bit(struct refs_w1x_alloc *a, bool blocks, u64 at, bool set)
{
	struct refs_w1x_atab *t = &a->tab[blocks ? REFS_W1X_0C : REFS_W1X_0D];
	u32 per = blocks ? 1 : BPC, i, k;
	u8 bit;

	for (i = 0; i < t->n; i++) {
		struct refs_w1x_arow *r = &t->rows[i];

		if (at * per < r->start ||
		    at * per >= r->start + (u64)r->bits * per)
			continue;
		k = (u32)(at - r->start / per);
		bit = (u8)(1U << (k % 8));
		if (!(r->bm[k / 8] & bit) != set)
			return 0;
		r->bm[k / 8] ^= bit;
		r->clear += set ? -1 : 1;
		r->dirty = true;
		return 0;
	}
	return -EOPNOTSUPP;
}

/*
 * Clusters in use but marked free are never handed out, whichever class is
 * repaired; those that become free not before the next commit.
 */
static int mend_fix(void *ctx, struct refs_w1x_alloc *a)
{
	const struct mend *m = ctx;
	u32 i;

	for (i = 0; i < m->map->nruns; i++) {
		const struct refs_strict_run *r = &m->map->runs[i];
		bool set = r->cls == REFS_CLS_INUSE;
		u64 k, per = r->blocks ? 1 : BPC;
		int ret = 0;

		for (k = 0; !ret && r->cls == m->cls && k < r->len; k++)
			ret = put_bit(a, r->blocks, r->lcn + k, set);
		if (!ret && (r->cls == m->cls || set) &&
		    r->len * per > U32_MAX)
			ret = -EFBIG;
		if (!ret && (r->cls == m->cls || set))
			ret = refs_w1x_hold(a, r->lcn * per,
					    (u32)(r->len * per));
		if (ret)
			return ret;
	}
	return 0;
}

static bool any_dirty(const struct refs_w1x_alloc *a)
{
	u32 t, i;

	for (t = 0; t < REFS_W1X_TABS; t++)
		for (i = 0; i < a->tab[t].n; i++)
			if (a->tab[t].rows[i].dirty)
				return true;
	return false;
}

/*
 * Commit, then both slots as a clean dismount leaves them (F-V1X-048 (d)).
 * The state of the change journal stays: a repair changes no file.
 */
static int commit(const struct refs_volume *vol, struct refs_wtx *tx)
{
	const struct refs_ver_rules *vr;
	int ret;

	vr = refs_ver_rules(refs_wver_key(&vol->vbr));
	ret = refs_wtx_touch_required(tx, vr ? vr->roots : 0);
	if (!ret)
		ret = refs_wtx_commit(tx, true);
	if (!ret)
		ret = refs_wtx_dismount(tx, vol->ck.have_usn ? vol->ck.usn :
					    NULL);
	return ret;
}

/**
 * refs_fsck_commit_v1x() - refs_fsck_commit() for ReFS 1.x
 * @dev: the device of a step
 * @vol: the volume on it
 * @map: every owner of clusters is known (map_owners())
 * @cls: the class the allocator has: REFS_CLS_INUSE, REFS_CLS_COUNT,
 *	REFS_CLS_LEAK, or REFS_CLS_NONE
 * @fn: NULL, or makes the change in the transaction
 * @ctx: for @fn
 *
 * Return: 0, also when there was nothing to do, or the first error.
 */
int refs_fsck_commit_v1x(struct refs_dev *dev, struct refs_volume *vol,
			 const struct refs_strict_report *map,
			 enum refs_strict_cls cls, refs_fsck_change fn,
			 void *ctx)
{
	struct mend mc = { .map = map, .cls = cls };
	const struct refs_w1x_mend m = {
		.fix = mend_fix, .ctx = &mc, .words = cls == REFS_CLS_COUNT,
	};
	struct refs_w1x_alloc *al = calloc(1, sizeof(*al));
	struct refs_wtx *tx = calloc(1, sizeof(*tx));
	const struct refs_wtx_opts opts = { .payload = REFS_WCKPT_PL_NONE };
	struct refs_ns *ns = NULL;
	int ret = -ENOMEM;

	if (!al || !tx)
		goto out;
	ret = refs_ns_open(vol, &ns);
	if (ret)
		goto out;
	ret = refs_w1x_alloc_load_mend(al, vol, &m);
	if (ret)
		goto close;
	if (!fn && !any_dirty(al))
		goto release;
	ret = refs_w1x_commit_room(al);
	if (ret)
		goto release;
	al->dev = dev;
	ret = refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb,
			     &refs_w1x_walloc_ops, al, &opts);
	if (ret)
		goto release;
	if (fn)
		ret = fn(ns, tx, map, ctx);
	if (!ret)
		ret = commit(vol, tx);
	else
		refs_wtx_abort(tx);
	if (ret == REFS_FSCK_NO_CHANGE)
		ret = 0;
	refs_wtx_release(tx);
release:
	refs_w1x_alloc_release(al);
close:
	refs_ns_close(ns);
out:
	free(al);
	free(tx);
	return ret;
}
