// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_rec.c - fields of a file's record that can be counted again
 * (spec 058 R12, R13): the two sizes from the data stream, the link count
 * from the names. The checker says which and where (refs_strict_report.fix).
 * Userspace only.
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
#include "refs_wobj.h"
#include "refs_wpolicy.h"
#include "refs_wrec.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define OBJ_VAL_MAX	512
#define REF_ALLOC	0x30	/* F-NS-013 */
#define REF_SIZE	0x38	/* F-NS-014 */
#define REF_MIN		0x48	/* F-NS-017 */

/* A row, copied, and what to change in it */
struct edit {
	u8 vkey;
	enum refs_wrec_field field;
	u64 value;
	u8 *val;
	u32 vlen;
	u16 flags;
	bool found;
	bool ref;		/* the copy in the row of a name */
	refs_fsck_patch fn;	/* or what to change instead of @field */
	void *ctx;
};

/* An open folder table (large: heap) */
struct folder {
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
};

static int take_row(void *ctx, const struct refs_wrow *row, bool dirty)
{
	struct edit *e = ctx;

	(void)dirty;
	e->val = malloc(row->val_len + 1);
	if (!e->val)
		return -ENOMEM;
	memcpy(e->val, row->val, row->val_len);
	e->vlen = row->val_len;
	e->flags = row->flags;
	e->found = true;
	return REFS_ITER_STOP;
}

/**
 * refs_fsck_obj_root() - the root of an object's table in a transaction
 * @tx: the transaction
 * @dir: the object's ID
 * @root: set to it
 *
 * Return: 0 or an error.
 */
int refs_fsck_obj_root(struct refs_wtx *tx, u64 dir, struct refs_pageref *root)
{
	u8 key[REFS_OBJ_KEY_LEN], val[OBJ_VAL_MAX];
	struct refs_row row = { .key = key, .key_len = sizeof(key), .val = val };
	struct refs_object o;
	u16 flags;
	u32 len;
	int ret;

	ret = refs_wobj_get(tx, dir, val, sizeof(val), &len, &flags);
	if (ret)
		return ret;
	refs_wobj_key(key, dir);
	row.val_len = len;
	row.flags = flags;
	ret = refs_obj_parse(&row, tx->pc->v->clusters_per_page, &o);
	if (!ret)
		*root = o.root;
	return ret;
}

/* A copy of a record's size in the row of a name (F-NS-013, F-NS-014) */
static int patch_ref(struct edit *e)
{
	if (e->vlen < REF_MIN)
		return -REFS_EFSCORRUPTED;
	refs_put_le64(e->val + (e->field == REFS_WREC_F_SIZE ? REF_SIZE :
				REF_ALLOC), e->value);
	return 0;
}

static int change(struct refs_ns *ns, struct refs_wtx *tx, u64 dir,
		  const u8 *key, u16 klen, struct edit e)
{
	const struct refs_wpolicy *pol;
	struct folder *f;
	int ret;

	e.vkey = refs_wver_key(tx->pc->v);
	f = calloc(1, sizeof(*f));
	if (!f)
		return -ENOMEM;
	ret = refs_wpolicy_get(e.vkey, &pol);
	if (!ret)
		ret = refs_fsck_obj_root(tx, dir, &f->root);
	if (ret)
		goto out;
	f->tbl = (struct refs_wtx_tbl){
		.table_id = dir, .schema = REFS_SCHEMA_DIRECTORY,
		.cmp = refs_ns_cmp_of(e.vkey, false), .cmp_ctx = ns->upcase,
	};
	ret = refs_wtx_lookup_range(tx, &f->tbl, &f->root, f->tbl.cmp, key,
				    klen, take_row, &e);
	if (ret > 0)
		ret = 0;
	if (!ret && !e.found)
		ret = -ENOENT;
	if (!ret)
		ret = e.fn ? e.fn(e.ctx, e.val, e.vlen) :
		      e.ref ? patch_ref(&e) :
		      refs_wrec_patch_si(e.vkey, e.val, e.vlen, e.field,
					 e.value);
	if (ret)
		goto out;
	ret = refs_wobj_tree_open(tx, &f->tbl, tx->cmap, &f->root, pol, &f->t,
				  &f->wt, &f->ctx, ns->upcase);
	if (ret)
		goto out;
	ret = refs_wtree_update(&f->wt, key, klen, e.val, e.vlen, e.flags);
	if (!ret)
		ret = refs_wtree_store_obj(&f->wt, dir);
	refs_wtree_close(&f->wt);
out:
	free(e.val);
	free(f);
	return ret;
}

/**
 * refs_fsck_set_field() - write one field of a file's record
 * @ns: the open namespace
 * @tx: the transaction
 * @dir: the folder whose table holds the record
 * @key: the key of its row
 * @klen: its length
 * @field: the field
 * @value: its new value
 *
 * Return: 0 or an error; after one the transaction is not to be committed.
 */
int refs_fsck_set_field(struct refs_ns *ns, struct refs_wtx *tx, u64 dir,
			const u8 *key, u16 klen, enum refs_wrec_field field,
			u64 value)
{
	return change(ns, tx, dir, key, klen,
		      (struct edit){ .field = field, .value = value });
}

/**
 * refs_fsck_edit_row() - change bytes in the row of a file or folder
 * @ns: the volume's namespace
 * @tx: the transaction
 * @dir: the folder that holds the row
 * @key: its key
 * @klen: bytes of @key
 * @fn: gets a copy of its value to change, not its length
 * @ctx: for @fn
 *
 * Return: 0, -ENOENT without such a row, or the first error, also @fn's.
 */
int refs_fsck_edit_row(struct refs_ns *ns, struct refs_wtx *tx, u64 dir,
		       const u8 *key, u16 klen, refs_fsck_patch fn, void *ctx)
{
	return change(ns, tx, dir, key, klen,
		      (struct edit){ .fn = fn, .ctx = ctx });
}

/* The names of a file with more than one hold copies of its sizes */
struct names {
	struct refs_ns *ns;
	struct refs_wtx *tx;
	const struct refs_strict_fix *f;
	u64 number;
	u64 dir;	/* the folder being read */
	int err;
};

static int one_name(void *ctx, const struct refs_row *row)
{
	struct names *n = ctx;

	if (row->key_len < 4 || refs_le32(row->key) != 0x00020030 ||
	    row->val_len < REF_MIN || refs_le64(row->val) != n->number ||
	    refs_le64(row->val + 8) != n->f->dir)
		return 0;
	/* the tree being read is the one on the device, not the changed one */
	n->err = change(n->ns, n->tx, n->dir, row->key, row->key_len,
			(struct edit){ .field = n->f->field,
				       .value = n->f->want, .ref = true });
	return n->err;
}

static int one_folder(void *ctx, const struct refs_object *o)
{
	struct names *n = ctx;
	struct refs_volume *vol = n->ns->vol;
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .root = &o->root, .table_id = o->id };
	u32 schema;
	int ret;

	ret = refs_obj_schema(vol, o, &schema);
	if (ret || schema != REFS_SCHEMA_DIRECTORY)
		return ret;
	n->dir = o->id;
	return refs_tree_iter(&t, one_name, n, NULL);
}

static int write_fields(struct refs_ns *ns, struct refs_wtx *tx,
			const struct refs_strict_report *map, void *ctx)
{
	enum refs_strict_cls cls = *(const enum refs_strict_cls *)ctx;
	bool any = false;
	int ret = 0;
	u32 i;

	for (i = 0; !ret && i < map->nfix; i++) {
		const struct refs_strict_fix *f = &map->fix[i];
		struct names n = { .ns = ns, .tx = tx, .f = f };

		if (f->cls != cls)
			continue;
		any = true;
		ret = refs_fsck_set_field(ns, tx, f->dir, f->key, f->klen,
					  f->field, f->want);
		if (ret || cls != REFS_CLS_SIZE || f->key[0] != 0x40)
			continue;
		n.number = refs_le64(f->key + 8);
		ret = refs_obj_iter(ns->vol, one_folder, &n);
	}
	return ret ? ret : any ? 0 : REFS_FSCK_NO_CHANGE;
}

/**
 * refs_fsck_fix_size() - R12: the sizes in a record from its data stream
 * @dev: the device of a step
 * @ctx: not used
 *
 * Windows does the same when it opens the file (F-WR-015).
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_size(struct refs_dev *dev, void *ctx)
{
	enum refs_strict_cls cls = REFS_CLS_SIZE;

	(void)ctx;
	return refs_fsck_commit(dev, NULL, NULL, write_fields, &cls);
}

/**
 * refs_fsck_fix_links() - R13: a link count from the number of names
 * @dev: the device of a step
 * @ctx: not used
 *
 * Refused by refs_fsck_commit() while a folder cannot be read: a name could
 * be missing from the count.
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_links(struct refs_dev *dev, void *ctx)
{
	enum refs_strict_cls cls = REFS_CLS_LINKS;

	(void)ctx;
	return refs_fsck_commit(dev, NULL, NULL, write_fields, &cls);
}
