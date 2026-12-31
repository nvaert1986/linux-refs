// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtx_own.c - whose clusters the pages of a write transaction lie in, on
 * ReFS 1.1 and 1.2 (spec 057 FR-017, FR-021, FR-051; F-V1X-051).
 *
 * A 1.x table lists the clusters its pages may lie in behind its own root: in
 * the root page, or for a file in its record. The page header names the
 * folder for the pages of the folder and for those of its files alike, so a
 * page's table ID does not say whose cluster it needs. The transaction keeps
 * the lists of the tables and files it changes here: every place of a page is
 * taken with one, and they reach the roots and records before those are
 * sealed. They go with the transaction, as the allocator's state does.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Our own rules, on top of the facts:
 *  - a page that is new and not a root needs its owner named: guessing the
 *    folder for a file's page would put it into a cluster the folder gives
 *    away later;
 *  - a list that changed and has no root page or record in the transaction to
 *    go to fails the commit.
 */
#include "refs_alloc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_w1x_alloc.h"
#include "refs_wtx_int.h"

/* Bits of the index root of a record (F-V1X-049): no second root behind it */
#define ROOT_FLAGS_OFF	0x08
#define ROOT_ALONE	1
/* Rounds of refs_wtx_own_settle(): far more than 38 leaves can need */
#define SETTLE_ROUNDS	2000

/* The pages of the allocator tables lie in the runs and have no owner */
static bool ownerless(const struct refs_wtx *tx, u64 table_id)
{
	return !refs_wtx_1x(tx) ||
	       table_id == refs_global_roots_v1x[1].table_id ||
	       table_id == refs_global_roots_v1x[2].table_id ||
	       table_id == refs_global_roots_v1x[3].table_id;
}

/**
 * refs_wtx_own_find() - the owner that is open for a table or file
 * @tx: the transaction
 * @table_id: the table ID of its pages
 * @key: NULL for the table itself, else the key of the file's row in it
 * @klen: length of @key
 *
 * Return: the owner, or NULL when it is not open.
 */
struct refs_wtx_own *refs_wtx_own_find(const struct refs_wtx *tx, u64 table_id,
				       const u8 *key, u16 klen)
{
	u32 i;

	for (i = 0; i < tx->nown; i++) {
		struct refs_wtx_own *o = tx->own[i];

		if (o->table_id != table_id || !o->key != !key)
			continue;
		if (!key || (o->klen == klen && !memcmp(o->key, key, klen)))
			return o;
	}
	return NULL;
}

static void own_free(struct refs_wtx_own *o)
{
	refs_w1x_own_release(&o->rows);
	refs_free(o->key);
	refs_free(o);
}

/*
 * Reads the leaves of @o, checks it against the allocator (FR-051) and keeps
 * it; frees it on error
 */
static int own_add(struct refs_wtx *tx, struct refs_wtx_own *o,
		   struct refs_wtx_own **out)
{
	int ret = refs_w1x_own_open(&o->rows, tx->pc, o->table_id, !!o->key);
	void *n = NULL;

	if (!ret && tx->al->own_check)
		ret = tx->al->own_check(tx->al_ctx, &o->rows);
	if (!ret) {
		n = refs_alloc_grow(tx->own, &tx->own_cap, sizeof(*tx->own),
				    tx->nown + 1);
		if (!n)
			ret = -ENOMEM;
	}
	if (ret) {
		own_free(o);
		return ret;
	}
	tx->own = n;
	tx->own[tx->nown++] = o;
	*out = o;
	return 0;
}

/* The owner of a table from the copy its root node has */
static int own_from_node(struct refs_wtx *tx, const struct refs_wnode *n,
			 struct refs_wtx_own **out)
{
	struct refs_wtx_own *o = refs_zalloc(sizeof(*o));
	int ret;

	if (!o)
		return -ENOMEM;
	o->table_id = n->table_id;
	ret = refs_w1x_own_copy(&o->rows, n->own);
	if (ret) {
		refs_free(o);
		return ret;
	}
	return own_add(tx, o, out);
}

/**
 * refs_wtx_own_table() - open the owner of a table for a change
 * @tx: an open transaction
 * @tbl: the table, its root in a page: an object's, or a global one
 * @root: the reference of its root page
 * @out: set to the owner; NULL on 3.x and for an allocator table, which have
 *	none
 *
 * Reads the root page, unless the owner is open already, and checks that the
 * allocator has every cluster it names in use. Nothing is changed.
 *
 * Return: 0; -EROFS when a cluster is marked free (FR-051);
 * -REFS_EFSCORRUPTED for a root without its clusters; or the reader's error.
 */
int refs_wtx_own_table(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		       const struct refs_pageref *root,
		       struct refs_wtx_own **out)
{
	struct refs_wnode n;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN || !tbl || !root || !out)
		return -EINVAL;
	*out = NULL;
	if (ownerless(tx, tbl->table_id))
		return 0;
	*out = refs_wtx_own_find(tx, tbl->table_id, NULL, 0);
	if (*out)
		return 0;
	/* a root put in this transaction brought its owner along */
	if (refs_wtx_peek(tx, tbl->table_id, root))
		return -EINVAL;
	ret = refs_wtx_load(tx, tbl, root, true, &n);
	if (ret)
		return ret;
	ret = n.own ? own_from_node(tx, &n, out) : -REFS_EFSCORRUPTED;
	refs_wnode_release(&n);
	return ret;
}

/* Where the clusters are in the value of a file's record, 0 for none */
static u32 file_off(const u8 *val, u32 vlen, bool *level0)
{
	const struct refs_wpage_form_v1x *f;
	u32 ihdr;

	if (vlen < REFS_IROOT_MIN_FIXED)
		return 0;
	f = refs_wpage_form_v1x(refs_le32(val + REFS_IROOT_SCHEMA_OFF));
	ihdr = refs_le32(val);
	if (!f || f->own != REFS_WPAGE_OWN_FILE || vlen != f->emb_len ||
	    ihdr != f->root_size ||
	    (refs_le32(val + ROOT_FLAGS_OFF) & ROOT_ALONE))
		return 0;
	*level0 = !val[ihdr + REFS_IHDR_LEVEL_OFF];
	return ihdr + f->kidx_end;
}

/**
 * refs_wtx_own_read() - the clusters a file's record lists
 * @o: overwritten; release with refs_w1x_own_release()
 * @val: the file's record: the value of its row in the folder
 * @vlen: its length
 * @nblocks: blocks of the volume
 *
 * Return: 0; -EINVAL for a value that is not a file's record; or
 * refs_w1x_own_decode()'s error.
 */
int refs_wtx_own_read(struct refs_w1x_own *o, const u8 *val, u32 vlen,
		      u64 nblocks)
{
	bool level0 = false;
	u32 off = file_off(val, vlen, &level0);

	if (!off)
		return -EINVAL;
	return refs_w1x_own_decode(o, val + off, vlen - off, nblocks, level0);
}

/**
 * refs_wtx_own_file() - open the owner of a file's pages for a change
 * @tx: an open transaction
 * @table_id: the folder's object ID, which the pages carry
 * @key: the key of the file's row in the folder
 * @klen: its length
 * @val: the file's record: the value of that row
 * @vlen: its length
 * @out: set to the owner; NULL on 3.x
 *
 * For the pages of a file's record and of its stream tables. A folder's
 * record has no clusters of its own: its pages are the folder's
 * (refs_wtx_own_table() with the folder that the row names).
 *
 * Return: as refs_wtx_own_table(); -EINVAL for a value that is not a file's
 * record.
 */
int refs_wtx_own_file(struct refs_wtx *tx, u64 table_id, const u8 *key,
		      u16 klen, const u8 *val, u32 vlen,
		      struct refs_wtx_own **out)
{
	struct refs_wtx_own *o;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN || !key || !klen || !val || !out)
		return -EINVAL;
	*out = NULL;
	if (!refs_wtx_1x(tx))
		return 0;
	*out = refs_wtx_own_find(tx, table_id, key, klen);
	if (*out)
		return 0;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	o->table_id = table_id;
	o->klen = klen;
	o->key = refs_alloc(klen);
	ret = o->key ? refs_wtx_own_read(&o->rows, val, vlen,
					 tx->pc->v->v1x_blocks) : -ENOMEM;
	if (ret) {
		own_free(o);
		return ret;
	}
	memcpy(o->key, key, klen);
	return own_add(tx, o, out);
}

/**
 * refs_wtx_own_forget() - a table or file is gone, or has a new key
 * @tx: the transaction
 * @own: its owner, or NULL; freed
 *
 * Only for one no page in the transaction belongs to: its clusters went back
 * to the allocator (refs_w1x_own_drop()), or nothing of it changed. The next
 * one with the same key starts from its own root or record.
 */
void refs_wtx_own_forget(struct refs_wtx *tx, struct refs_wtx_own *own)
{
	u32 i;

	for (i = 0; own && i < tx->nown; i++) {
		if (tx->own[i] != own)
			continue;
		tx->own[i] = tx->own[--tx->nown];
		own_free(own);
		return;
	}
}

/**
 * refs_wtx_own_page() - whose cluster does a page that is put need
 * @tx: the transaction
 * @node: the page
 * @old: the page it replaces, or NULL
 * @own: the owner the caller names, or NULL; set to the one that counts
 *
 * NULL stands for the table itself. Its root page brings its own list when
 * the table is not open yet.
 *
 * Return: 0; -EINVAL when no owner follows, or one that cannot be right.
 */
int refs_wtx_own_page(struct refs_wtx *tx, const struct refs_wnode *node,
		      const struct refs_pageref *old, struct refs_wtx_own **own)
{
	u32 i;

	if (ownerless(tx, node->table_id))
		return *own ? -EINVAL : 0;
	if (*own) {
		for (i = 0; i < tx->nown && tx->own[i] != *own; i++)
			;
		return i == tx->nown || (*own)->table_id != node->table_id ||
		       (node->root && (*own)->key) ? -EINVAL : 0;
	}
	*own = refs_wtx_own_find(tx, node->table_id, NULL, 0);
	if (node->root) {
		if (*own)
			return 0;
		/* a new table has no page yet, so no cluster */
		if (!node->own || (!old && (node->own->n || node->own->raw)))
			return -EINVAL;
		return own_from_node(tx, node, own);
	}
	return *own && old ? 0 : -EINVAL;
}

/**
 * refs_wtx_own_next() - go through the owners the transaction changed
 * @tx: the transaction
 * @i: 0 at the start; advanced
 *
 * Return: the clusters of the next one, or NULL.
 */
struct refs_w1x_own *refs_wtx_own_next(struct refs_wtx *tx, u32 *i)
{
	while (*i < tx->nown) {
		struct refs_wtx_own *o = tx->own[(*i)++];

		if (o->changed)
			return &o->rows;
	}
	return NULL;
}

/**
 * refs_wtx_own_owed() - clusters the other owners can still ask for
 * @tx: the transaction
 * @own: the one that is not counted, or NULL
 *
 * Return: the sum of refs_w1x_own_owed() of the changed ones.
 */
u64 refs_wtx_own_owed(const struct refs_wtx *tx, const struct refs_wtx_own *own)
{
	u64 n = 0;
	u32 i;

	for (i = 0; i < tx->nown; i++)
		if (tx->own[i] != own && tx->own[i]->changed)
			n += refs_w1x_own_owed(&tx->own[i]->rows, tx->al_ctx);
	return n;
}

/* The page of leaf @i with the rows it has now */
static int leaf_put(struct refs_wtx *tx, struct refs_wtx_own *o, u32 i)
{
	struct refs_wnode n;
	struct refs_pageref ref;
	int ret;

	ret = refs_w1x_own_leaf_node(&o->rows, i, tx->pc->v, o->table_id, &n);
	if (ret)
		return ret;
	/* taking a place marks leaves, but adds none: @i stays */
	ret = refs_wtx_put_own(tx, &n, o->rows.leaf[i].placed ?
			       &o->rows.leaf[i].ref : NULL, o, &ref);
	if (ret) {
		refs_wnode_release(&n);
		return ret;
	}
	o->rows.leaf[i].ref = ref;
	o->rows.leaf[i].placed = true;
	return 0;
}

/* One round over the leaves of @o; @any is set when a page moved or went */
static int leaves_round(struct refs_wtx *tx, struct refs_wtx_own *o, bool *any)
{
	int ret = refs_w1x_own_plan(&o->rows);
	u32 i;

	for (i = 0; i < o->rows.nleaf && !ret; i++) {
		struct refs_w1x_oleaf *l = &o->rows.leaf[i];

		if (refs_w1x_own_leaf_void(&o->rows, i)) {
			if (!l->placed)
				continue;
			ret = refs_wtx_drop_own(tx, o->table_id, &l->ref, o);
			l->placed = false;
		} else if (!l->placed || (l->dirty && !l->moved)) {
			ret = leaf_put(tx, o, i);
			l->moved = true;
		} else {
			continue;
		}
		*any = true;
	}
	return ret;
}

/**
 * refs_wtx_own_settle() - the clusters of the changed tables become final
 * @tx: the transaction, after its last page but the allocator's
 * @a: its allocator
 *
 * Gives back the clusters without a page. The leaves of a second root of
 * level 1 are pages of the table themselves: writing one takes a block and
 * frees another, which changes rows, perhaps in another leaf. So they get
 * their places first, in rounds in which a leaf moves only once, and their
 * final rows afterwards.
 *
 * Return: 0; -EDEADLK when the rounds do not end (a bug); or the error of a
 * step. The transaction is aborted then.
 */
int refs_wtx_own_settle(struct refs_wtx *tx, struct refs_w1x_alloc *a)
{
	u32 i, k, round;
	int ret = 0;

	for (i = 0; i < tx->nown && !ret; i++) {
		struct refs_wtx_own *o = tx->own[i];
		bool any = true;

		if (!o->changed)
			continue;
		for (round = 0; any && !ret; round++) {
			any = false;
			ret = round < SETTLE_ROUNDS ?
			      leaves_round(tx, o, &any) : -EDEADLK;
		}
		if (!ret)
			ret = refs_w1x_own_trim(&o->rows, a);
		if (ret)
			break;
		refs_w1x_own_prune(&o->rows);
		for (k = 0; k < o->rows.nleaf && !ret; k++)
			if (o->rows.leaf[k].dirty)
				ret = leaf_put(tx, o, k);
	}
	return ret;
}

/* The pages of @o's leaves that moved get their digest in the record's row */
static int slot_leaves(struct refs_wtx *tx, const struct refs_wtx_own *o,
		       const struct refs_wdirty *e, u32 off)
{
	int ret = 0;
	u32 i;

	for (i = 0; i < o->rows.nleaf && !ret; i++)
		if (o->rows.leaf[i].dirty)
			ret = refs_wtx_slot(tx, o->table_id, &e->pref, o->key,
					    o->klen,
					    off + refs_w1x_own_ref_off(&o->rows, i),
					    &o->rows.leaf[i].ref, true);
	return ret;
}

/* The clusters of a file into its record, in the dirty page that has it */
static int store_file(struct refs_wtx *tx, const struct refs_wtx_own *o)
{
	u32 i, j;
	int ret;

	for (i = 0; i < tx->ndirty; i++) {
		struct refs_wnode *n = &tx->dirty[i]->node;

		/* the pages of a file carry the ID of the folder too */
		if (n->table_id != o->table_id || n->level ||
		    n->schema != REFS_SCHEMA_DIRECTORY)
			continue;
		for (j = 0; j < n->nrows; j++) {
			struct refs_wrow *r = &n->rows[j];
			bool level0 = false;
			u32 off;

			if (r->key_len != o->klen ||
			    memcmp(r->key, o->key, o->klen))
				continue;
			off = file_off(r->val, r->val_len, &level0);
			ret = off ? refs_w1x_own_encode(&o->rows, r->val + off,
							r->val_len - off,
							level0) : -EINVAL;
			return ret ? ret : slot_leaves(tx, o, tx->dirty[i], off);
		}
	}
	return -EINVAL;
}

static int store_table(struct refs_wtx *tx, const struct refs_wtx_own *o)
{
	u32 i;

	for (i = 0; i < tx->ndirty; i++) {
		struct refs_wnode *n = &tx->dirty[i]->node;
		struct refs_w1x_own c;
		int ret;

		if (n->table_id != o->table_id || !n->root)
			continue;
		if (!n->own || n->own->len != o->rows.len)
			return -EINVAL;
		ret = refs_w1x_own_copy(&c, &o->rows);
		if (ret)
			return ret;
		refs_w1x_own_release(n->own);
		*n->own = c;
		return 0;
	}
	return -EINVAL;
}

/**
 * refs_wtx_own_store() - the changed clusters into their roots and records
 * @tx: the transaction, settled: every page has its place
 *
 * Return: 0; -EINVAL when one has nowhere to go or still holds a cluster it
 * should have given back; or -ENOMEM. The commit fails then.
 */
int refs_wtx_own_store(struct refs_wtx *tx)
{
	u32 i, k;
	int ret = 0;

	for (i = 0; i < tx->nown && !ret; i++) {
		const struct refs_wtx_own *o = tx->own[i];

		if (!o->changed)
			continue;
		for (k = 0; k < o->rows.n; k++)
			if (o->rows.rows[k].gone)
				return -EINVAL;
		ret = o->key ? store_file(tx, o) : store_table(tx, o);
	}
	return ret;
}

/**
 * refs_wtx_own_reset() - forget the owners
 * @tx: the transaction
 */
void refs_wtx_own_reset(struct refs_wtx *tx)
{
	while (tx->nown)
		own_free(tx->own[--tx->nown]);
}
