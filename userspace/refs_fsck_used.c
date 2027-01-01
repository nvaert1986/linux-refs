// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_used.c - row counts of tables and usage counters of containers
 * (spec 058 R11), as the checker counted them (refs_strict_report.fix).
 * Only counters with a verified rule: a table's rows (F-BTREE-024), a
 * container's +0x20 and +0x28 on 3.1 to 3.3 (F-WR-130). Userspace only.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc.h"
#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wnode.h"
#include "refs_wobj.h"
#include "refs_wpolicy.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define CONT_VMAX	0x100
#define CONT_ALLOC	0x20	/* F-WR-130 */
#define CONT_META	0x28

/* An open table (large: heap) */
struct table {
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
};

static int no_row(void *ctx, const struct refs_row *row)
{
	(void)ctx;
	(void)row;
	return REFS_ITER_STOP;
}

/**
 * refs_fsck_set_rows() - write the row count in the root of a table
 * @tx: the transaction
 * @id: the object whose table it is, 0 for a global table
 * @root: a global table: the index of its root
 * @rows: the count
 *
 * Return: 0 or an error; after one the transaction is not to be committed.
 */
int refs_fsck_set_rows(struct refs_wtx *tx, u64 id, unsigned int root,
		       u64 rows)
{
	struct refs_pageref ref, out;
	struct refs_wtx_tbl tbl = {};
	struct refs_wnode n;
	struct refs_tree_info ti;
	struct refs_tree t = {};
	int ret;

	if (id) {
		ret = refs_fsck_obj_root(tx, id, &ref);
		if (ret)
			return ret;
		t.pc = tx->pc;
		t.cmap = tx->cmap;
		t.root = &ref;
		t.table_id = id;
		ret = refs_tree_iter(&t, no_row, NULL, &ti);
		if (ret)
			return ret;
		tbl.table_id = id;
		tbl.schema = ti.schema;
	} else {
		ret = refs_wtx_global_tbl(root, &tbl);
		if (ret)
			return ret;
		ref = *refs_wtx_root(tx, root);
	}
	ret = refs_wtx_load(tx, &tbl, &ref, true, &n);
	if (ret)
		return ret;
	n.tree_rows = rows;
	ret = refs_wtx_put(tx, &n, &ref, &out);
	if (ret) {
		refs_wnode_release(&n);
		return ret;
	}
	return id ? refs_wtx_obj_root(tx, id, &out) :
	       refs_wtx_set_root(tx, root, &out);
}

struct value {
	u8 b[CONT_VMAX];
	u32 len;
	u16 flags;
	bool found;
};

static int take_value(void *ctx, const struct refs_wrow *row, bool dirty)
{
	struct value *v = ctx;

	(void)dirty;
	if (row->val_len > sizeof(v->b))
		return -REFS_EFSCORRUPTED;
	memcpy(v->b, row->val, row->val_len);
	v->len = row->val_len;
	v->flags = row->flags;
	v->found = true;
	return REFS_ITER_STOP;
}

static int set_copy(struct refs_wtx *tx, unsigned int idx, u64 id, u32 off,
		    u64 value)
{
	u8 key[REFS_CONT_KEY_LEN] = {};
	const struct refs_wpolicy *pol;
	struct value v = {};
	struct table *c;
	int ret;

	c = calloc(1, sizeof(*c));
	if (!c)
		return -ENOMEM;
	refs_put_le64(key + REFS_CONT_KEY_ID_OFF, id);
	memcpy(key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8);
	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
	if (!ret)
		ret = refs_wtx_global_tbl(idx, &c->tbl);
	if (ret)
		goto out;
	c->root = *refs_wtx_root(tx, idx);
	ret = refs_wtx_lookup_range(tx, &c->tbl, &c->root, c->tbl.cmp, key,
				    sizeof(key), take_value, &v);
	if (ret > 0)
		ret = 0;
	if (!ret && (!v.found || v.len < off + 8))
		ret = -REFS_EFSCORRUPTED;
	if (ret)
		goto out;
	refs_put_le64(v.b + off, value);
	ret = refs_wobj_tree_open(tx, &c->tbl, refs_global_roots[idx].real ?
				  NULL : tx->cmap, &c->root, pol, &c->t,
				  &c->wt, &c->ctx, NULL);
	if (ret)
		goto out;
	ret = refs_wtree_update(&c->wt, key, sizeof(key), v.b, v.len, v.flags);
	if (!ret)
		ret = refs_wtree_store_root(&c->wt, idx);
	refs_wtree_close(&c->wt);
out:
	free(c);
	return ret;
}

/**
 * refs_fsck_set_cont() - write a counter of a container in both copies
 * @tx: the transaction
 * @id: the container
 * @off: the counter's offset in its row, 0x20 or 0x28
 * @value: its value
 *
 * Return: 0 or an error; after one the transaction is not to be committed.
 */
int refs_fsck_set_cont(struct refs_wtx *tx, u64 id, u32 off, u64 value)
{
	int ret = set_copy(tx, REFS_ROOT_CONTAINER, id, off, value);

	return ret ? ret : set_copy(tx, REFS_ROOT_CONTAINER2, id, off, value);
}

/* The commit writes the containers it changes itself from the allocator */
static void tell_alloc(struct refs_alloc *al, const struct refs_strict_fix *f)
{
	u32 i;

	for (i = 0; i < al->ncont; i++) {
		if (al->cont[i].id != f->dir)
			continue;
		if (f->at == CONT_ALLOC)
			al->cont[i].alloc = f->want;
		else
			al->cont[i].meta = f->want;
	}
}

/**
 * refs_fsck_write_conts() - correct the counters of containers, in a commit
 * @tx: the transaction of refs_fsck_commit()
 * @map: what it gave its change
 * @any: set when there was one to correct
 *
 * Return: 0 or an error.
 */
int refs_fsck_write_conts(struct refs_wtx *tx,
			  const struct refs_strict_report *map, bool *any)
{
	int ret = 0;
	u32 i;

	/* before the first page is taken: the allocator checks itself */
	for (i = 0; i < map->nfix; i++)
		if (map->fix[i].cls == REFS_CLS_CONT)
			tell_alloc(tx->al_ctx, &map->fix[i]);
	for (i = 0; !ret && i < map->nfix; i++) {
		const struct refs_strict_fix *f = &map->fix[i];

		if (f->cls != REFS_CLS_CONT)
			continue;
		ret = refs_fsck_set_cont(tx, f->dir, f->at, f->want);
		*any = true;
	}
	return ret;
}

static int write_used(struct refs_ns *ns, struct refs_wtx *tx,
		      const struct refs_strict_report *map, void *ctx)
{
	bool any = false;
	int ret;
	u32 i;

	(void)ns;
	(void)ctx;
	ret = refs_fsck_write_conts(tx, map, &any);
	for (i = 0; !ret && i < map->nfix; i++) {
		const struct refs_strict_fix *f = &map->fix[i];

		if (f->cls != REFS_CLS_ROWS)
			continue;
		ret = refs_fsck_set_rows(tx, f->dir, f->at, f->want);
		any = true;
	}
	return ret ? ret : any ? 0 : REFS_FSCK_NO_CHANGE;
}

/**
 * refs_fsck_fix_used() - R11: row counts and container counters
 * @dev: the device of a step
 * @ctx: not used
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_used(struct refs_dev *dev, void *ctx)
{
	(void)ctx;
	return refs_fsck_commit(dev, NULL, NULL, write_used, NULL);
}
