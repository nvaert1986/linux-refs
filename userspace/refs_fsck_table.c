// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_table.c - bad tables built again, as Windows does at a mount
 * (F-WR-085): those ReFS keeps twice from the rows of the other one (spec
 * 058 R3, R4, R5), the integrity state table empty (R6), the parent-child
 * table from the folders (R7, refs_fsck_parent.c). Userspace only.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "refs_btree.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_wbulk.h"
#include "refs_wnode.h"
#include "refs_wtree.h"
#include "refs_wtx.h"

#define TWINS		3
#define TID_INTEG	0x0F	/* F-CKPT-040 */
#define SCHEMA_INTEG	0xE080
#define TID_PARENT	0x03	/* F-CKPT-033 */

/* The pairs: checkpoint roots first, then object IDs */
static const u64 pair[TWINS][2] = {
	{ REFS_ROOT_OBJECT, REFS_ROOT_OBJECT2 },
	{ 0x500, 0x501 },	/* F-OBJ-018 */
	{ 0x7, 0x8 },		/* F-OBJ-013 */
};

/* The rows of a table, copied */
struct rows {
	struct refs_row *row;
	u32 n;
	u32 cap;
};

/*
 * What is wrong: per pair the copy to build again, or -1; whether the
 * integrity state table is bad; and the parent-child table
 * (refs_fsck_parent_bad())
 */
struct twins {
	int bad[TWINS];
	bool integ;
	int parent;
};

static int row_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

static void rows_free(struct rows *r)
{
	u32 i;

	for (i = 0; i < r->n; i++)
		free((void *)r->row[i].key);
	free(r->row);
}

static int row_keep(void *ctx, const struct refs_row *row)
{
	struct rows *r = ctx;
	u8 *p;

	if (r->n == r->cap) {
		u32 cap = r->cap ? 2 * r->cap : 64;
		void *n = realloc(r->row, cap * sizeof(*r->row));

		if (!n)
			return -ENOMEM;
		r->row = n;
		r->cap = cap;
	}
	p = malloc((size_t)row->key_len + row->val_len + 1);
	if (!p)
		return -ENOMEM;
	memcpy(p, row->key, row->key_len);
	memcpy(p + row->key_len, row->val, row->val_len);
	r->row[r->n] = *row;
	r->row[r->n].key = p;
	r->row[r->n++].val = p + row->key_len;
	return 0;
}

/* Keys that are one little-endian number: the objects' own tables */
static int cmp_num(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		   u16 blen, int *res)
{
	u64 x, y;

	if (alen != blen || (alen != 4 && alen != 8))
		return -REFS_EFSCORRUPTED;
	x = alen == 4 ? refs_le32(a) : refs_le64(a);
	y = alen == 4 ? refs_le32(b) : refs_le64(b);
	*res = x < y ? -1 : x > y;
	return 0;
}

/* Copy @c of pair @i; @o holds the root of an object's table */
static int twin_tree(struct refs_volume *vol, unsigned int i, int c,
		     struct refs_object *o, struct refs_tree *t)
{
	int ret;

	memset(t, 0, sizeof(*t));
	t->pc = &vol->pc;
	t->cmap = &vol->cmap;
	if (!i) {
		t->root = &vol->ck.roots[pair[i][c]];
		t->table_id = vol->ck.groots[pair[i][c]].table_id;
		t->cmp = refs_cmp_obj_key;
		return 0;
	}
	ret = refs_obj_lookup(vol, pair[i][c], o);
	t->root = &o->root;
	t->table_id = pair[i][c];
	t->cmp = cmp_num;
	return ret;
}

/* The same rows in both copies? */
static int same_rows(const struct rows *a, const struct rows *b)
{
	u32 i;

	if (a->n != b->n)
		return 0;
	for (i = 0; i < a->n; i++)
		if (a->row[i].key_len != b->row[i].key_len ||
		    a->row[i].val_len != b->row[i].val_len ||
		    memcmp(a->row[i].key, b->row[i].key,
			   a->row[i].key_len + a->row[i].val_len))
			return 0;
	return 1;
}

/*
 * Which copy of pair @i is bad. Of two readable object tables the first is
 * the right one: Windows uses it and makes the second the same (F-WR-015).
 * For the other pairs no fact says which one is right, so rows that differ
 * are left alone.
 */
static int find_bad(struct refs_volume *vol, unsigned int i, int *bad)
{
	struct rows r[2] = {};
	struct refs_object o;
	struct refs_tree t;
	int c, ret[2];

	*bad = -1;
	for (c = 0; c < 2; c++) {
		ret[c] = twin_tree(vol, i, c, &o, &t);
		if (ret[c] == -ENOENT)
			goto none;	/* no such pair here */
		if (!ret[c])
			ret[c] = refs_tree_iter(&t, i ? row_none : row_keep,
						&r[c], NULL);
		if (ret[c] == -ENOMEM)
			break;
	}
	if (c < 2) {
		rows_free(&r[0]);
		rows_free(&r[1]);
		return -ENOMEM;
	}
	if (ret[0] && ret[1]) {
		rows_free(&r[0]);
		rows_free(&r[1]);
		return -EIO;
	}
	if (ret[0] || ret[1])
		*bad = ret[0] ? 0 : 1;
	else if (!i && !same_rows(&r[0], &r[1]))
		*bad = 1;
none:
	rows_free(&r[0]);
	rows_free(&r[1]);
	return 0;
}

/* Build copy @c of pair @i from the other one */
static int build(struct refs_volume *vol, struct refs_wtx *tx, unsigned int i,
		 int c)
{
	struct refs_wtree_tx wt = { .tx = tx };
	struct refs_wbulk a = {
		.v = &vol->vbr, .ops = &refs_wtree_tx_ops, .ops_ctx = &wt,
	};
	struct refs_wtx_tbl tbl = {};
	struct refs_wnode n = {};
	struct rows r = {};
	struct refs_pageref root;
	struct refs_object o;
	struct refs_tree t;
	int ret;

	ret = twin_tree(vol, i, !c, &o, &t);
	if (!ret)
		ret = refs_tree_iter(&t, row_keep, &r, NULL);
	if (ret)
		goto out;
	tbl.table_id = t.table_id;
	tbl.cmp = t.cmp;
	/* what the root says of the table comes from the good one too */
	ret = refs_wtx_load(tx, &tbl, t.root, true, &n);
	if (ret)
		goto out;
	a.table_id = i ? pair[i][c] : vol->ck.groots[pair[i][c]].table_id;
	wt.table_id = a.table_id;
	a.schema = n.schema;
	a.cmp = t.cmp;
	a.tsa = n.tsa;
	a.tsa_len = n.tsa_len;
	a.vol_value = n.vol_value;
	a.root16 = n.root16;
	ret = refs_wtree_bulk(&a, r.row, r.n, &root, NULL, NULL);
	refs_wnode_release(&n);
	if (!ret)
		ret = i ? refs_wtx_obj_root(tx, pair[i][c], &root) :
			  refs_wtx_set_root(tx, pair[i][c], &root);
out:
	rows_free(&r);
	return ret;
}

static void integ_tree(struct refs_volume *vol, struct refs_tree *t)
{
	memset(t, 0, sizeof(*t));
	t->pc = &vol->pc;
	t->cmap = &vol->cmap;
	t->root = &vol->ck.roots[REFS_ROOT_INTEGRITY];
	t->table_id = TID_INTEG;
}

/*
 * R6: Windows' own answer, a table without rows on 3.7 and 3.14. 3.4
 * refuses a volume with a bad one, and whether it takes an empty one is not
 * known.
 */
static int find_integ(struct refs_volume *vol, bool *bad)
{
	struct refs_tree t;
	int ret;

	integ_tree(vol, &t);
	ret = refs_tree_iter(&t, row_none, NULL, NULL);
	*bad = ret && ret != -ENOMEM;
	if (*bad)
		return vol->vbr.minor < 7 ? -EOPNOTSUPP : 0;
	return ret;
}

static int build_integ(struct refs_volume *vol, struct refs_wtx *tx)
{
	struct refs_wtree_tx wt = { .tx = tx, .table_id = TID_INTEG };
	struct refs_wbulk a = {
		.v = &vol->vbr, .ops = &refs_wtree_tx_ops, .ops_ctx = &wt,
		.table_id = TID_INTEG, .schema = SCHEMA_INTEG,
		.cmp = refs_cmp_u64_pair,
	};
	struct refs_pageref root;
	int ret;

	ret = refs_wtree_bulk(&a, NULL, 0, &root, NULL, NULL);
	return ret ? ret : refs_wtx_set_root(tx, REFS_ROOT_INTEGRITY, &root);
}

static int write_twins(struct refs_ns *ns, struct refs_wtx *tx,
		       const struct refs_strict_report *map, void *ctx)
{
	const struct twins *w = ctx;
	struct refs_volume *vol = ns->vol;
	unsigned int i;
	int ret = 0;

	/* the object table first: the others put their root in both copies */
	for (i = 0; !ret && i < TWINS; i++)
		if (w->bad[i] >= 0)
			ret = build(vol, tx, i, w->bad[i]);
	if (!ret && w->integ)
		ret = build_integ(vol, tx);
	if (!ret && w->parent)
		ret = refs_fsck_parent_build(ns, tx);
	/* the clusters of the old ones have no owner in @map */
	return ret ? ret : refs_fsck_free_lost(tx, map);
}

/**
 * refs_fsck_fix_tables() - R3 to R7: bad tables built again
 * @dev: the device of a step
 * @ctx: NULL for all, or a u32: bit per enum refs_strict_cls it may repair;
 *	so far only REFS_CLS_PARENT is looked at
 *
 * All that are bad in one commit: while one of them cannot be read, not
 * every owner of clusters is known, and only for these it does not matter
 * (nothing of a bad copy is used again). The clusters of the old copies go
 * back, and with them those that were lost before.
 *
 * Return: 0; -EIO when both of a pair are bad; -EOPNOTSUPP for a bad
 * integrity state table on a version where no right answer is known; -EBUSY when something else
 * hides owners; or another error.
 */
int refs_fsck_fix_tables(struct refs_dev *dev, void *ctx)
{
	u32 may = ctx ? *(const u32 *)ctx : ~0U;
	struct refs_strict_skip skip = {};
	struct refs_volume *vol;
	struct twins w;
	unsigned int i;
	int ret;

	ret = refs_volume_open(dev, NULL, &vol);
	if (ret)
		return ret;
	if (vol->vbr.v1x)
		ret = -EOPNOTSUPP;	/* one copy only (F-V1X-010) */
	for (i = 0; !ret && i < TWINS; i++) {
		ret = find_bad(vol, i, &w.bad[i]);
		if (!ret && w.bad[i] >= 0)
			skip.id[skip.n++] = i ? pair[i][w.bad[i]] :
				vol->ck.groots[pair[i][w.bad[i]]].table_id;
	}
	if (!ret)
		ret = find_integ(vol, &w.integ);
	if (!ret && w.integ)
		skip.id[skip.n++] = TID_INTEG;
	if (!ret)
		ret = refs_fsck_parent_bad(vol, &w.parent);
	/* wrong rows may stay when not asked for; a bad table hides owners */
	if (!ret && w.parent && !(may & (1U << REFS_CLS_PARENT))) {
		ret = w.parent == 2 ? -EOPNOTSUPP : 0;
		w.parent = 0;
	}
	if (!ret && w.parent)
		skip.id[skip.n++] = TID_PARENT;
	refs_volume_close(vol);
	if (ret || !skip.n)
		return ret;
	return refs_fsck_commit(dev, NULL, &skip, write_twins, &w);
}
