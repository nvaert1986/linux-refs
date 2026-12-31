// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wobjroot.c - the fields of the object table's root page (spec 033
 * part E, T004, T022): +0x70, +0x78 and +0x88 of the root page of table 0x2
 * and of its copy 0x4 (F-WR-039).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices, not format facts:
 *  - +0x70 is index root +0x20, the row count of the tree (F-BTREE-024);
 *    every root write carries the exact count the tree writer keeps, so the
 *    writer never sets it by itself (T023); the facts call the meaning H, and
 *    the images agree at format (Q-094 (4): 12 and 14 rows);
 *  - +0x78 stays as found by every edit: the table-specific area of the
 *    old root is copied into the new one by the tree writer, and 033 only
 *    patches the last ID into a copy of that area (T006, T024);
 *  - the last ID goes into the same root write as the row change: the hook
 *    patches the root node on its way to the transaction, so there is no
 *    second copy-on-write of the root for it (T022);
 *  - a root whose area is shorter than 0x18 bytes is refused (-EUCLEAN):
 *    the fields would lie outside it.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wobj.h"

/* Area bytes of a root page: from index root +0x28 to the index header */
static int tsa_len_of(const struct refs_page *pg, u32 *len)
{
	u32 l;

	if (!pg->root || pg->ihdr < REFS_HDR_SIZE + REFS_IROOT_MIN_FIXED)
		return -EUCLEAN;
	l = pg->ihdr - REFS_HDR_SIZE - REFS_IROOT_MIN_FIXED;
	if (l < REFS_OBJROOT_TSA_MIN)
		return -EUCLEAN;
	*len = l;
	return 0;
}

struct high_ctx {
	u64 id;
	bool seen;
};

static int high_row(void *ctx, const struct refs_row *row)
{
	struct high_ctx *h = ctx;

	if (row->key_len != REFS_OBJ_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	h->id = refs_le64(row->key + REFS_OBJ_KEY_ID_OFF);
	h->seen = true;
	return 0;
}

/**
 * refs_wobj_highest() - the highest object ID of an object table
 * @pc: device, geometry and volume signature
 * @cmap: container map
 * @root: the root page of the table as the checkpoint names it
 * @table_id: its table ID
 * @id: set to the ID of the rightmost row, 0 for an empty table
 *
 * Return: 0 or the reader's error.
 */
int refs_wobj_highest(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		      const struct refs_pageref *root, u64 table_id, u64 *id)
{
	struct refs_tree t = { .pc = pc, .cmap = cmap, .root = root,
			       .table_id = table_id, .cmp = refs_cmp_obj_key };
	struct high_ctx h = {};
	u8 key[REFS_OBJ_KEY_LEN];
	int ret;

	memset(key, 0xFF, sizeof(key));
	ret = refs_tree_floor(&t, key, sizeof(key), high_row, &h, NULL);
	if (ret && ret != -ENOENT)
		return ret;
	*id = h.seen ? h.id : 0;
	return 0;
}

/**
 * refs_wobjroot_read() - the fields of an object table root page
 * @pc: device, geometry and volume signature
 * @cmap: container map (the object tables are virtually addressed)
 * @root: the root page of table 0x2 or 0x4 as the checkpoint names it
 * @table_id: 0x2 or 0x4
 * @out: the three fields and the highest object ID of the table (the
 *	rightmost row; 0 for an empty table)
 *
 * Return: 0, -EUCLEAN for a root without room for the fields, or the
 * reader's error.
 */
int refs_wobjroot_read(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		       const struct refs_pageref *root, u64 table_id,
		       struct refs_wobjroot *out)
{
	struct refs_page *pg;
	u32 tl;
	int ret;

	ret = refs_page_read(pc, cmap, root, table_id, REFS_PAGE_ROOT, &pg);
	if (ret)
		return ret;
	ret = tsa_len_of(pg, &tl);
	if (!ret) {
		out->rows = refs_le64(pg->data + REFS_OBJROOT_COUNT_OFF);
		out->one = refs_le64(pg->data + REFS_OBJROOT_ONE_OFF);
		out->last_id = refs_le64(pg->data + REFS_OBJROOT_LASTID_OFF);
	}
	refs_page_put(pg);
	return ret ? ret : refs_wobj_highest(pc, cmap, root, table_id,
					     &out->highest);
}

/**
 * refs_wobjroot_get() - the fields as the open transaction has them
 * @tx: the transaction
 * @idx: checkpoint root index, REFS_ROOT_OBJECT or REFS_ROOT_OBJECT2
 * @out: the fields; @out->highest is left 0 when the root was changed in
 *	this transaction (its rows are not on the device yet)
 *
 * Return: 0, -EINVAL for another index, -EUCLEAN, or the reader's error.
 */
int refs_wobjroot_get(struct refs_wtx *tx, unsigned int idx,
		      struct refs_wobjroot *out)
{
	const struct refs_pageref *root;
	const struct refs_wnode *n;
	u64 tid;

	if (!tx || !out || (idx != REFS_ROOT_OBJECT && idx != REFS_ROOT_OBJECT2))
		return -EINVAL;
	tid = refs_global_roots[idx].table_id;
	root = refs_wtx_root(tx, idx);
	n = refs_wtx_peek(tx, tid, root);
	if (!n)
		return refs_wobjroot_read(tx->pc, tx->cmap, root, tid, out);
	if (n->tsa_len < REFS_OBJROOT_TSA_MIN)
		return -EUCLEAN;
	memset(out, 0, sizeof(*out));
	out->rows = n->tree_rows;
	out->one = refs_le64(n->tsa + REFS_OBJROOT_TSA_ONE);
	out->last_id = refs_le64(n->tsa + REFS_OBJROOT_TSA_LASTID);
	return 0;
}

/**
 * refs_wobjroot_fields() - lay the area fields into a table-specific area
 * @tsa: the area of a new root, zeroed by the caller
 * @tsa_len: its length (at least REFS_OBJROOT_TSA_MIN)
 * @one: the value at the start (+0x78 of the page)
 * @last_id: the last object ID given (+0x88 of the page)
 *
 * What mkfs sets in the area of a new object table root (F-WR-039); the
 * values come from the version's format entry (refs_wfmt_set()).
 */
void refs_wobjroot_fields(u8 *tsa, u32 tsa_len, u64 one, u64 last_id)
{
	if (tsa_len < REFS_OBJROOT_TSA_MIN)
		return;
	refs_put_le64(tsa + REFS_OBJROOT_TSA_ONE, one);
	refs_put_le64(tsa + REFS_OBJROOT_TSA_LASTID, last_id);
}

static int hook_load(void *ctx, const struct refs_tree *t,
		     const struct refs_pageref *ref, unsigned int flags,
		     struct refs_page **pg)
{
	struct refs_wobj_hook *h = ctx;

	return h->inner->load(h->inner_ctx, t, ref, flags, pg);
}

static int hook_put(void *ctx, const struct refs_wnode *n,
		    const struct refs_pageref *old, struct refs_pageref *out)
{
	struct refs_wobj_hook *h = ctx;
	struct refs_wnode copy;
	int ret;

	if (!n->root || (!h->set_last && !h->set_one))
		return h->inner->put(h->inner_ctx, n, old, out);
	if (n->tsa_len < REFS_OBJROOT_TSA_MIN)
		return -EUCLEAN;
	ret = refs_wnode_clone(&copy, n);
	if (ret)
		return ret;
	if (h->set_last)
		refs_put_le64(copy.tsa + REFS_OBJROOT_TSA_LASTID, h->last_id);
	if (h->set_one)
		refs_put_le64(copy.tsa + REFS_OBJROOT_TSA_ONE, h->one);
	ret = h->inner->put(h->inner_ctx, &copy, old, out);
	refs_wnode_release(&copy);
	return ret;
}

static int hook_free(void *ctx, const struct refs_pageref *old)
{
	struct refs_wobj_hook *h = ctx;

	return h->inner->free(h->inner_ctx, old);
}

/* The page back end that patches the root's area (see refs_wobj_open()) */
const struct refs_wtree_ops refs_wobj_hook_ops = {
	.load = hook_load,
	.put = hook_put,
	.free = hook_free,
};

/**
 * refs_wobjroot_set_last_id() - give both root pages the last object ID
 * @o: the open pair editor; call it before the first edit of the session
 *	(the root is written with the value at its first edit)
 * @last_id: the new last ID (3.7 and 3.14; at least the current value)
 *
 * The value goes into the same root write as the row change (F-WR-039): the
 * hook patches the root node when the tree writer puts it. A version
 * without the fields (3.4) refuses it: it keeps nothing on disk.
 *
 * Return: 0, -EOPNOTSUPP on 3.4, -EINVAL for a closed editor, an editor
 * that edited already, or a value below the one stored, -EUCLEAN when the
 * two copies of the root page hold different values.
 */
int refs_wobjroot_set_last_id(struct refs_wobj_tx *o, u64 last_id)
{
	struct refs_wobjroot cur, cur5;
	int ret, i;

	if (!o || !o->open || o->c[0].wt.root_changed || o->c[1].wt.root_changed)
		return -EINVAL;
	if (!o->wp->root_fields)
		return -EOPNOTSUPP;
	ret = refs_wobjroot_get(o->tx, REFS_ROOT_OBJECT, &cur);
	if (ret)
		return ret;
	ret = refs_wobjroot_get(o->tx, REFS_ROOT_OBJECT2, &cur5);
	if (ret)
		return ret;
	/* the two copies must agree (F-WR-022): one stale copy is damage */
	if (cur.last_id != cur5.last_id)
		return -EUCLEAN;
	if (last_id < cur.last_id)
		return -EINVAL;
	for (i = 0; i < 2; i++) {
		o->c[i].hook.set_last = true;
		o->c[i].hook.last_id = last_id;
	}
	return 0;
}
