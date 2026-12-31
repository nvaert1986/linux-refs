// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wupg.c - the tree changes of a refs-upgrade step (spec 043 block E,
 * FR-018, FR-019, FR-021): the schema rows the step adds go into the schema
 * table (root 3) and its copy (root 9), the same rows in the same order in
 * both (F-CKPT-043, F-WR-109), through the tree writer and the write
 * transaction like every other change: copy-on-write to free clusters,
 * checksums sealed at the commit, the allocator's bookkeeping by 031.
 *
 * Shared core: compiled into the userspace library; nothing in the kernel
 * calls it.
 *
 * The other tree changes of a step (F-WR-126 "Other tables", "An active
 * change journal"): row 0x520 of objects 0x500 and 0x501 (the version pair
 * and Server 2025's u64 at +0xB0), the two fields of the object table
 * roots, and the journal ID of a restarted change journal.
 *
 * Choices, not format facts:
 *  - the rows that are there are never rewritten (F-WR-125 Q-110 (1)): a
 *    row whose schema ID the table already holds refuses the step with
 *    -EEXIST before the second copy is touched;
 *  - the key order is the unsigned 32-bit rule of the schema table (key
 *    compare type 2 in the schema table's own row, F-BTREE-044,
 *    F-BTREE-059);
 *  - the row flags are 0, as format writes them (spec 040).
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_util.h"
#include "refs_wns.h"
#include "refs_wobj.h"
#include "refs_wupg.h"
#include "refs_wusn.h"
#include "refs_wver.h"

/* A schema table key: the schema ID as u32 (F-BTREE-068) */
#define WUPG_KEY_LEN	4
/* Row 0x520 of objects 0x500 and 0x501 (F-WR-108): u64 key, 448 bytes */
#define WUPG_VI_KEY	0x520
#define WUPG_VI_KEY_LEN	8
#define WUPG_VI_LEN	448
#define WUPG_VI_VERSION	0x80	/* u8 3, minor, 3, minor */
#define WUPG_VI_TIME	0xA0	/* FILETIME of the upgrading mount (F-WR-126) */
#define WUPG_VI_B0	0xB0	/* u64 2 after Server 2025 (F-WR-126, H) */
/* The "Change Journal" row of object 0x520 (F-USN-001, F-NS-003) */
#define WUPG_SYSDIR	0x520
#define WUPG_KEY_NAME	0x30
#define WUPG_SUB_RECORD	1
#define WUPG_JNL_ID	0x1C	/* the 0xF0 value's journal ID (F-USN-002) */
#define WUPG_VAL_MAX	4096

/**
 * refs_wupg_cmp_u32() - compare schema table keys as unsigned 32-bit numbers
 * @ctx: not used
 * @a: first key
 * @alen: its length (must be 4)
 * @b: second key
 * @blen: its length (must be 4)
 * @res: result
 *
 * Key compare type 2 of the schema table 0xE060 (F-BTREE-044).
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_wupg_cmp_u32(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, int *res)
{
	u32 x, y;

	if (alen != WUPG_KEY_LEN || blen != WUPG_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	x = refs_le32(a);
	y = refs_le32(b);
	*res = x < y ? -1 : x > y;
	return 0;
}

/* Insert the rows into one copy of the schema table */
static int schema_one(struct refs_wtx *tx, unsigned int idx,
		      const struct refs_wupg_row *rows, u32 n)
{
	const struct refs_wpolicy *pol;
	struct refs_wtree_tx ctx;
	struct refs_wtx_tbl tbl;
	struct refs_wtree wt;
	struct refs_tree t;
	u8 key[WUPG_KEY_LEN];
	u32 i;
	int ret;

	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
	if (!ret)
		ret = refs_wtx_global_tbl(idx, &tbl);
	if (ret)
		return ret;
	tbl.cmp = refs_wupg_cmp_u32;
	ret = refs_wobj_tree_open(tx, &tbl, tx->cmap, refs_wtx_root(tx, idx),
				  pol, &t, &wt, &ctx, NULL);
	if (ret)
		return ret;
	for (i = 0; !ret && i < n; i++) {
		refs_put_le32(key, rows[i].id);
		ret = refs_wtree_insert(&wt, key, sizeof(key), rows[i].val,
					rows[i].vlen, 0);
	}
	if (!ret)
		ret = refs_wtree_store_root(&wt, idx);
	refs_wtree_close(&wt);
	return ret;
}

/**
 * refs_wupg_schema_add() - add a step's rows to the schema table and its copy
 * @tx: an open transaction on the source volume whose options allow the
 *	schema roots (REFS_WUPG_ROOTS_EXTRA in @roots_extra)
 * @rows: the rows, each with a schema ID the table does not hold yet
 * @n: their number
 *
 * Root 3 first, then root 9 with the same rows (F-CKPT-043): both copies
 * end with the same rows. The rows already there stay as they are.
 *
 * Return: 0; -EINVAL for a handle that is not open, a missing row or a
 * handle without the schema roots; -EEXIST when a row is there already; or
 * the tree writer's error (which fails the handle where it does).
 */
int refs_wupg_schema_add(struct refs_wtx *tx, const struct refs_wupg_row *rows,
			 u32 n)
{
	u32 i;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN || (n && !rows) ||
	    (tx->opts.roots_extra & REFS_WUPG_ROOTS_EXTRA) !=
	    REFS_WUPG_ROOTS_EXTRA)
		return -EINVAL;
	for (i = 0; i < n; i++)
		if (!rows[i].val || !rows[i].vlen)
			return -EINVAL;
	if (!n)
		return 0;
	ret = schema_one(tx, REFS_ROOT_SCHEMA, rows, n);
	if (!ret)
		ret = schema_one(tx, REFS_ROOT_SCHEMA2, rows, n);
	return ret;
}

/**
 * refs_wupg_cmp_u64() - compare 8-byte keys as unsigned 64-bit numbers
 * @ctx: not used
 * @a: first key
 * @alen: its length (must be 8)
 * @b: second key
 * @blen: its length (must be 8)
 * @res: result
 *
 * The keys of objects 0x500 and 0x501 (0x510, 0x520, 0x540; F-WR-069).
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_wupg_cmp_u64(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, int *res)
{
	u64 x, y;

	if (alen != WUPG_VI_KEY_LEN || blen != WUPG_VI_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	x = refs_le64(a);
	y = refs_le64(b);
	*res = x < y ? -1 : x > y;
	return 0;
}

/* A copy of one row found by its key */
struct wupg_row {
	const u8 *key;
	u16 klen;
	u8 *val;
	u32 len;
	u16 flags;
	bool found;
};

static int row_copy(void *ctx, const struct refs_row *row)
{
	struct wupg_row *w = ctx;

	if (row->key_len != w->klen || memcmp(row->key, w->key, w->klen))
		return 0;
	if (row->val_len > WUPG_VAL_MAX)
		return -REFS_EFSCORRUPTED;
	memcpy(w->val, row->val, row->val_len);
	w->len = row->val_len;
	w->flags = row->flags;
	w->found = true;
	return REFS_ITER_STOP;
}

/* The edit of one object's own table, in one heap block */
struct wupg_obj {
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	u8 val[WUPG_VAL_MAX];
};

static int volinfo_one(struct refs_wtx *tx, u64 obj,
		       const struct refs_pageref *root, u8 from, u8 to, bool b0,
		       u64 time)
{
	const struct refs_wpolicy *pol;
	struct wupg_obj *o;
	struct wupg_row w = {};
	u8 key[WUPG_VI_KEY_LEN];
	int ret;

	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
	if (ret)
		return ret;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	o->tbl.table_id = obj;
	o->tbl.cmp = refs_wupg_cmp_u64;
	ret = refs_wobj_tree_open(tx, &o->tbl, tx->cmap, root, pol, &o->t,
				  &o->wt, &o->ctx, NULL);
	if (ret)
		goto out;
	refs_put_le64(key, WUPG_VI_KEY);
	w.key = key;
	w.klen = sizeof(key);
	w.val = o->val;
	ret = refs_tree_lookup(&o->t, key, sizeof(key), row_copy, &w, NULL);
	if (ret > 0 || ret == -ENOENT)
		ret = 0;
	/* the source's version pair, as format writes it (F-WR-108) */
	if (!ret && (!w.found || w.len != WUPG_VI_LEN ||
		     o->val[WUPG_VI_VERSION] != 3 ||
		     o->val[WUPG_VI_VERSION + 1] != from ||
		     o->val[WUPG_VI_VERSION + 2] != 3 ||
		     o->val[WUPG_VI_VERSION + 3] != from))
		ret = -EOPNOTSUPP;
	if (!ret) {
		o->val[WUPG_VI_VERSION + 1] = to;
		o->val[WUPG_VI_VERSION + 3] = to;
		if (b0)
			refs_put_le64(o->val + WUPG_VI_B0, 2);
		if (time)
			refs_put_le64(o->val + WUPG_VI_TIME, time);
		ret = refs_wtree_update(&o->wt, key, sizeof(key), o->val, w.len,
					w.flags);
	}
	if (!ret)
		ret = refs_wtree_store_obj(&o->wt, obj);
	refs_wtree_close(&o->wt);
out:
	refs_free(o);
	return ret;
}

/**
 * refs_wupg_volinfo() - row 0x520 of objects 0x500 and 0x501 after a step
 * @tx: an open transaction on the source volume
 * @root500: the root of object 0x500's table as the transaction sees it
 * @root501: the same of object 0x501
 * @from: the source's minor version
 * @to: the target's
 * @b0: also +0xB0 = u64 2 (Server 2025, F-WR-126; meaning H)
 * @time: 0, or the FILETIME +0xA0 gets (the upgrade's: F-WR-126 "From 3.1,
 *	3.2 and 3.3 sources", the upgrading mount's time on every target)
 *
 * F-WR-126 "Other tables": the version pair at +0x80 to +0x83 becomes the
 * target's (`03 04 03 04`, `03 07 03 07`, `03 0e 03 0e`; F-WR-108's
 * layout); everything else of the 448 bytes stays but @time. Both copies
 * get the same bytes.
 *
 * Return: 0; -EOPNOTSUPP when the row is missing or not the source's form;
 * -ENOMEM; the reader's and the tree writer's errors.
 */
int refs_wupg_volinfo(struct refs_wtx *tx, const struct refs_pageref *root500,
		      const struct refs_pageref *root501, u8 from, u8 to,
		      bool b0, u64 time)
{
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN || !root500 || !root501)
		return -EINVAL;
	ret = volinfo_one(tx, 0x500, root500, from, to, b0, time);
	if (!ret)
		ret = volinfo_one(tx, 0x501, root501, from, to, b0, time);
	return ret;
}

/**
 * refs_wupg_objroot() - the two fields of the object table roots after a
 *	step from 3.4
 * @tx: an open transaction whose edits changed both object table roots
 *	(call it after the last edit of the object table)
 *
 * F-WR-126 "Other tables": +0x78 and +0x88 of both root pages go from 0 and
 * 0 to 1 and the highest object ID (F-WR-039's fields of 3.7 and 3.14).
 * The highest ID is the base's: a step adds no object.
 *
 * Return: 0; -EINVAL when a root was not changed in the transaction;
 * -EUCLEAN for a root without room for the fields; the reader's errors.
 */
int refs_wupg_objroot(struct refs_wtx *tx)
{
	static const unsigned int idx[2] = { REFS_ROOT_OBJECT,
					     REFS_ROOT_OBJECT2 };
	static const u64 tid[2] = { REFS_TID_OBJECT, REFS_TID_OBJECT2 };
	struct refs_wobjroot w;
	struct refs_wnode *n;
	int ret, i;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return -EINVAL;
	ret = refs_wobjroot_read(tx->pc, tx->cmap,
				 &tx->base.roots[REFS_ROOT_OBJECT],
				 REFS_TID_OBJECT, &w);
	if (ret)
		return ret;
	for (i = 0; i < 2; i++) {
		if (!(tx->changed & REFS_WCKPT_ROOT(idx[i])))
			return -EINVAL;
		n = refs_wtx_dirty_node(tx, tid[i], refs_wtx_root(tx, idx[i]));
		if (!n)
			return -EINVAL;
		if (!n->tsa || n->tsa_len < REFS_OBJROOT_TSA_MIN)
			return -EUCLEAN;
		refs_put_le64(n->tsa + REFS_OBJROOT_TSA_ONE, 1);
		refs_put_le64(n->tsa + REFS_OBJROOT_TSA_LASTID, w.highest);
	}
	return 0;
}

/* The "Change Journal" name row of object 0x520 (F-USN-001, F-NS-003) */
static int jnl_key(u8 *key, u16 *klen)
{
	static const char name[] = "Change Journal";
	u32 i, n = sizeof(name) - 1;

	refs_put_le16(key, WUPG_KEY_NAME);
	refs_put_le16(key + 2, WUPG_SUB_RECORD);
	for (i = 0; i < n; i++)
		refs_put_le16(key + 4 + 2 * i, (u8)name[i]);
	*klen = 4 + 2 * n;
	return 0;
}

/* The 0xF0 row of the record, in either key form (F-USN-002) */
struct jnl_info {
	u8 key[64];
	u16 klen;
	u8 val[64];
	u32 vlen;
	u16 flags;
	int found;
};

static int jnl_info_row(void *ctx, const struct refs_row *row)
{
	struct jnl_info *j = ctx;
	u64 max, jid;
	int ret, k;

	for (k = 0; k < 2; k++) {
		ret = refs_wusn_info_row(row->key, row->key_len, row->val,
					 row->val_len, !k, &max, &jid);
		if (ret < 0)
			return ret;
		if (!ret)
			continue;
		if (j->found || row->key_len > sizeof(j->key) ||
		    row->val_len > sizeof(j->val))
			return -EOPNOTSUPP;
		memcpy(j->key, row->key, row->key_len);
		j->klen = row->key_len;
		memcpy(j->val, row->val, row->val_len);
		j->vlen = row->val_len;
		j->flags = row->flags;
		j->found = 1;
		return 0;
	}
	return 0;
}

/*
 * The record's embedded root names pages below it (a record of level 1 or
 * more): each one this transaction rewrote has a digest known only at the
 * commit, which patches it into the record in object 0x520's row (the
 * slots of spec 030, as the namespace writer's records)
 */
static int jnl_slots(struct refs_wtx *tx, struct wupg_obj *o, const u8 *key,
		     u16 klen, const u8 *rec, u32 len)
{
	u32 ih = REFS_REC_IHDR_OFF, kidx, n, i, depth;
	u32 cpp = tx->pc->v->clusters_per_page;
	struct refs_tree_step *steps;
	bool found;
	int ret;

	if (len < ih + REFS_IHDR_SIZE || refs_le32(rec) != ih)
		return -EIO;
	if (!rec[ih + REFS_IHDR_LEVEL_OFF])
		return 0;
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, &o->tbl, &o->wt.root, key, klen, steps,
			    REFS_MAX_DEPTH, &depth, &found);
	if (!ret && !found)
		ret = -EIO;
	kidx = ih + refs_le32(rec + ih + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(rec + ih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; !ret && i < n; i++) {
		struct refs_pageref ref;
		u32 ro, vo;

		if (kidx + 4 * i + 4 > len) {
			ret = -EIO;
			break;
		}
		ro = ih + refs_le16(rec + kidx + 4 * i);
		if (ro + REFS_ROW_VAL_OFF_OFF + 2 > len) {
			ret = -EIO;
			break;
		}
		vo = ro + refs_le16(rec + ro + REFS_ROW_VAL_OFF_OFF);
		if (vo + REFS_REF_ROW_SIZE > len) {
			ret = -EIO;
			break;
		}
		ret = refs_pageref_parse(rec + vo, REFS_REF_ROW_SIZE,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (ret || !refs_wtx_peek(tx, WUPG_SYSDIR, &ref))
			continue;
		ret = refs_wtx_slot(tx, WUPG_SYSDIR, &steps[depth - 1].ref, key,
				    klen, vo, &ref, false);
	}
	refs_free(steps);
	return ret;
}

/**
 * refs_wupg_journal() - restart the change journal as Server 2025's
 *	upgrade of a 3.4 volume does
 * @tx: an open transaction on the source volume
 * @root: the root of object 0x520's table as the transaction sees it
 * @upcase: the volume's upcase table (the table's name order, F-NS-007)
 * @journal_id: the new journal ID: the FILETIME of the upgrade
 *
 * F-WR-126 "An active change journal" (V): a new journal ID in the 0xF0
 * row of the "Change Journal" record, the other fields of the row, the
 * stream and its extents unchanged (the caller writes First, Next, W and E
 * as 0 into the checkpoints). The record stays in its source form (Windows
 * converts it when it opens it; FR-029). Nothing is done without a
 * journal. @upcase must stay valid until the commit has written the pages
 * (it orders object 0x520's rows).
 *
 * Return: 0, also without a journal; -EOPNOTSUPP for a journal row of
 * another form; -ENOMEM; the reader's and the tree writer's errors.
 */
int refs_wupg_journal(struct refs_wtx *tx, const struct refs_pageref *root,
		      const u16 *upcase, u64 journal_id)
{
	const struct refs_wpolicy *pol;
	struct refs_wtree_tx rctx;
	struct refs_wtree *rwt = NULL;
	struct refs_tree rt = {};
	struct jnl_info *ji = NULL;
	struct wupg_row w = {};
	struct wupg_obj *o;
	u8 key[64];
	u16 klen;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN || !root || !upcase)
		return -EINVAL;
	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
	if (ret)
		return ret;
	o = refs_zalloc(sizeof(*o));
	ji = refs_zalloc(sizeof(*ji));
	rwt = refs_zalloc(sizeof(*rwt));
	if (!o || !ji || !rwt) {
		ret = -ENOMEM;
		goto free;
	}
	o->tbl.table_id = WUPG_SYSDIR;
	o->tbl.schema = REFS_SCHEMA_DIRECTORY;
	o->tbl.cmp = refs_ns_key_cmp;
	o->tbl.cmp_ctx = upcase;
	ret = refs_wobj_tree_open(tx, &o->tbl, tx->cmap, root, pol, &o->t,
				  &o->wt, &o->ctx, upcase);
	if (ret)
		goto free;
	jnl_key(key, &klen);
	w.key = key;
	w.klen = klen;
	w.val = o->val;
	ret = refs_tree_lookup(&o->t, key, klen, row_copy, &w, NULL);
	if (ret > 0 || ret == -ENOENT)
		ret = 0;
	if (ret || !w.found)
		goto close;
	/* the record: an embedded table held by 0x520 (F-NS-006, F-REC-008) */
	rt.pc = tx->pc;
	rt.cmap = tx->cmap;
	rt.table_id = WUPG_SYSDIR;
	rt.emb = o->val;
	rt.emb_len = w.len;
	rt.cmp = refs_wns_rec_key_cmp;
	ret = refs_tree_iter(&rt, jnl_info_row, ji, NULL);
	if (ret > 0)
		ret = 0;
	if (!ret && !ji->found)
		ret = -EOPNOTSUPP;
	if (ret)
		goto close;
	refs_put_le64(ji->val + WUPG_JNL_ID, journal_id);
	ret = refs_wtree_open(rwt, &rt, pol);
	if (!ret)
		ret = refs_wtree_attach(rwt, &rctx, tx);
	if (!ret)
		ret = refs_wtree_update(rwt, ji->key, ji->klen, ji->val,
					ji->vlen, ji->flags);
	if (!ret && !rwt->emb)
		ret = -EIO;
	if (!ret)
		ret = refs_wtree_update(&o->wt, key, klen, rwt->emb,
					rwt->emb_len, w.flags);
	if (!ret)
		ret = jnl_slots(tx, o, key, klen, rwt->emb, rwt->emb_len);
	refs_wtree_close(rwt);
	if (!ret)
		ret = refs_wtree_store_obj(&o->wt, WUPG_SYSDIR);
close:
	refs_wtree_close(&o->wt);
free:
	refs_free(rwt);
	refs_free(ji);
	refs_free(o);
	return ret;
}
