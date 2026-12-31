// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wobj.c - object table rows and the object table pair (spec 033 part
 * C, FR-002, FR-003): building a new row, patching a found row in place, and
 * the same edit on tables 0x2 and 0x4 in one transaction.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices, not format facts:
 *  - an existing row is never rebuilt from decoded fields: a change patches
 *    a copy of the found bytes, so unknown bytes and the value length stay
 *    as found (F-OBJ-012: the length follows the last driver that wrote the
 *    row); only a row that gains a payload grows, by the 8 payload bytes
 *    inserted at the payload offset;
 *  - a new row has every byte no fact covers set to zero (F-OBJ-012 says
 *    they are zero or hold data no field covers; a reader must not use
 *    them); whether Windows accepts zero there is checked by the Windows
 *    check runner (spec 029 C), not here;
 *  - +0x18 of a changed row stays as found (LSN_KEEP, D, F-OBJ-009: a
 *    writer without a log must not lower or raise it); a new row gets the
 *    log position of the base checkpoint (LSN_CKPT, H, F-WR-025), or the
 *    value its caller passes (mkfs passes the position of the checkpoint it
 *    builds); a position above the base checkpoint's is refused;
 *  - the pair is edited tree after tree with the same key and value; the
 *    first tree's refusals (-EEXIST, -ENOENT) come before anything changed,
 *    a refusal of the second one means the copies differ and fails the
 *    transaction (-EUCLEAN), as a half-made change must never commit;
 *  - the object table's roots are opened from the transaction's own view
 *    (a root changed earlier in the transaction is read from the dirty
 *    set); the new roots go back to the transaction at refs_wobj_close();
 *  - the counter at +0x58 of a directory's own record sits at value offset
 *    0x28 + 0x58 (F-REC-009, F-REC-022, F-WR-026) and is written as a
 *    u64; the copy of the record in the parent's table is kept as found
 *    (F-WR-023 names only the times).
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_util.h"
#include "refs_wobj.h"
#include "refs_wtx_int.h"
#include "refs_wver.h"

/* Largest object table value this code handles: 248 plus the grown payload */
#define OBJ_VAL_MAX		256
/* The own record of a directory: key type 0x10, u16 0 (F-NS-002) */
#define DIR_OWN_KEY_LEN		4
#define DIR_OWN_TYPE		0x10
/* Next file number in an object's value on 1.2 (F-V1X-047 (a)) */
#define OBJ_1X_COUNTER_OFF	0x28
/* The offset and length of that number, both 8, where it is (F-V1X-047) */
#define OBJ_1X_PAYLOAD_OFF	0x20
/* Counter of the directory's own record, from the value start */
#define DIR_REC_COUNTER_OFF	(REFS_REC_STDINFO_OFF + 0x58)

/**
 * refs_wobj_key() - the key of an object table row (F-OBJ-002)
 * @key: 16 bytes
 * @id: object ID
 */
void refs_wobj_key(u8 *key, u64 id)
{
	refs_put_le64(key + REFS_OBJ_KEY_HI_OFF, 0);
	refs_put_le64(key + REFS_OBJ_KEY_ID_OFF, id);
}

/**
 * refs_wobj_val_len() - value length of a new row
 * @pol: the version's rules
 * @payload: the row has the 8-byte payload
 *
 * Return: 248 or 240 (88 or 80 on 3.14), F-OBJ-012.
 */
u32 refs_wobj_val_len(const struct refs_wobj_policy *pol, bool payload)
{
	return payload ? pol->val_len_payload : pol->val_len_plain;
}

/**
 * refs_wobj_build() - build the value of a new object table row
 * @pol: the version's rules
 * @r: the fields
 * @val: result
 * @max: room in @val
 * @len: set to the value length
 *
 * +0x00 u32 2, +0x04 0, +0x08 0x18, +0x0C 0x30, +0x10 the payload offset of
 * the version, +0x14 the payload length (0 or 8), +0x18 the LSN, +0x20 the
 * root reference, the payload at the payload offset, every other byte zero
 * (F-OBJ-003 to F-OBJ-012).
 *
 * Return: 0, -E2BIG when @max is too small, -EINVAL for a bad reference.
 */
int refs_wobj_build(const struct refs_wobj_policy *pol,
		    const struct refs_wobjrow *r, u8 *val, u32 max, u32 *len)
{
	u32 l = refs_wobj_val_len(pol, r->has_payload);
	int ret;

	if (l > max)
		return -E2BIG;
	if (pol->payload_off < REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A + REFS_REF_ROW_SIZE ||
	    (r->has_payload && pol->payload_off + REFS_OBJ_PAYLOAD_SIZE > l))
		return -EINVAL;
	memset(val, 0, l);
	refs_put_le32(val + REFS_OBJ_FORMAT_OFF, REFS_OBJ_FORMAT);
	refs_put_le32(val + REFS_OBJ_POS_A_OFF, REFS_OBJ_POS_A);
	refs_put_le32(val + REFS_OBJ_VAL_UNKNOWN, 0x30);
	refs_put_le32(val + REFS_OBJ_PAYLOAD_OFF, pol->payload_off);
	refs_put_le32(val + REFS_OBJ_PAYLOAD_LEN,
		      r->has_payload ? REFS_OBJ_PAYLOAD_SIZE : 0);
	refs_put_le64(val + REFS_OBJ_LSN_OFF, r->lsn);
	ret = refs_pageref_put(val + REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A,
			       REFS_REF_ROW_SIZE, &r->root);
	if (ret)
		return -EINVAL;
	if (r->has_payload)
		refs_put_le64(val + pol->payload_off, r->payload);
	*len = l;
	return 0;
}

/* Check the form of a found row; the root reference must lie inside */
static int row_ok(const u8 *val, u32 len)
{
	if (len < REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A + REFS_REF_ROW_SIZE ||
	    refs_le32(val + REFS_OBJ_FORMAT_OFF) != REFS_OBJ_FORMAT ||
	    refs_le32(val + REFS_OBJ_POS_A_OFF) != REFS_OBJ_POS_A)
		return -REFS_EFSCORRUPTED;
	return 0;
}

/**
 * refs_wobj_fields() - the LSN and the payload of a found row
 * @val: the row value
 * @len: its length
 * @lsn: set to +0x18, or NULL
 * @has_payload: set to whether the row has the 8-byte payload, or NULL
 * @payload: set to the payload (the counter) when there is one, or NULL
 *
 * The offsets come from the row itself (F-OBJ-012).
 *
 * @payload is set to 0 when the row has none. A payload must lie behind the
 * root reference (F-OBJ-007: the offsets are 0xC8 and 0x50).
 *
 * Return: 0 or -REFS_EFSCORRUPTED (a payload length other than 0 or 8, a
 * payload outside the value, or one that starts inside the root reference).
 */
int refs_wobj_fields(const u8 *val, u32 len, u64 *lsn, bool *has_payload,
		     u64 *payload)
{
	u32 off, pl;
	int ret = row_ok(val, len);

	if (ret)
		return ret;
	off = refs_le32(val + REFS_OBJ_PAYLOAD_OFF);
	pl = refs_le32(val + REFS_OBJ_PAYLOAD_LEN);
	if (pl && (pl != REFS_OBJ_PAYLOAD_SIZE || !refs_in_bounds(len, off, pl) ||
		   off < REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A + REFS_REF_ROW_SIZE))
		return -REFS_EFSCORRUPTED;
	if (lsn)
		*lsn = refs_le64(val + REFS_OBJ_LSN_OFF);
	if (has_payload)
		*has_payload = pl != 0;
	if (payload)
		*payload = pl ? refs_le64(val + off) : 0;
	return 0;
}

/**
 * refs_wobj_patch_root() - put a new root reference into a found row
 * @val: the row value, changed in place
 * @len: its length
 * @root: the new reference
 *
 * Nothing else changes (F-OBJ-010).
 *
 * Return: 0, -REFS_EFSCORRUPTED, or -EINVAL for a bad reference.
 */
int refs_wobj_patch_root(u8 *val, u32 len, const struct refs_pageref *root)
{
	int ret = row_ok(val, len);

	if (ret)
		return ret;
	return refs_pageref_put(val + REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A,
				REFS_REF_ROW_SIZE, root) ? -EINVAL : 0;
}

/**
 * refs_wobj_patch_counter() - set the payload of a found row
 * @val: the row value, changed in place
 * @len: its length
 * @counter: the new file number counter
 *
 * Return: 0, -ENODATA when the row has no payload (see
 * refs_wobj_gain_payload()), or -REFS_EFSCORRUPTED.
 */
int refs_wobj_patch_counter(u8 *val, u32 len, u64 counter)
{
	bool has;
	int ret = refs_wobj_fields(val, len, NULL, &has, NULL);

	if (ret)
		return ret;
	if (!has)
		return -ENODATA;
	refs_put_le64(val + refs_le32(val + REFS_OBJ_PAYLOAD_OFF), counter);
	return 0;
}

/**
 * refs_wobj_patch_lsn() - set +0x18 of a found row
 * @val: the row value, changed in place
 * @len: its length
 * @lsn: the value
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_wobj_patch_lsn(u8 *val, u32 len, u64 lsn)
{
	int ret = row_ok(val, len);

	if (ret)
		return ret;
	refs_put_le64(val + REFS_OBJ_LSN_OFF, lsn);
	return 0;
}

/**
 * refs_wobj_gain_payload() - a row without a payload gets one
 * @pol: the version's rules
 * @val: the found row value
 * @len: its length
 * @counter: the counter to store
 * @out: the new value; may not overlap @val
 * @max: room in @out
 * @outlen: set to the new length
 *
 * The 8 bytes are inserted at the row's own payload offset (the policy's
 * when the row's is not usable), so 240 becomes 248 and 80 becomes 88
 * (F-OBJ-012); every other byte stays. A row that has a payload is copied
 * with the counter replaced.
 *
 * Return: 0, -E2BIG, or -REFS_EFSCORRUPTED.
 */
int refs_wobj_gain_payload(const struct refs_wobj_policy *pol, const u8 *val,
			   u32 len, u64 counter, u8 *out, u32 max, u32 *outlen)
{
	u32 off;
	bool has;
	int ret = refs_wobj_fields(val, len, NULL, &has, NULL);

	if (ret)
		return ret;
	if (has) {
		if (len > max)
			return -E2BIG;
		memcpy(out, val, len);
		*outlen = len;
		return refs_wobj_patch_counter(out, len, counter);
	}
	if (len + REFS_OBJ_PAYLOAD_SIZE > max)
		return -E2BIG;
	off = refs_le32(val + REFS_OBJ_PAYLOAD_OFF);
	if (off < REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A + REFS_REF_ROW_SIZE ||
	    off > len)
		off = pol->payload_off;
	if (off > len)
		return -REFS_EFSCORRUPTED;
	memcpy(out, val, off);
	refs_put_le64(out + off, counter);
	memcpy(out + off + REFS_OBJ_PAYLOAD_SIZE, val + off, len - off);
	refs_put_le32(out + REFS_OBJ_PAYLOAD_OFF, off);
	refs_put_le32(out + REFS_OBJ_PAYLOAD_LEN, REFS_OBJ_PAYLOAD_SIZE);
	*outlen = len + REFS_OBJ_PAYLOAD_SIZE;
	return 0;
}

/**
 * refs_wobj_lsn() - the +0x18 of a row after a change
 * @how: REFS_WLSN_KEEP or REFS_WLSN_CKPT
 * @old_val: the found row (KEEP)
 * @old_len: its length
 * @base: the transaction's base checkpoint (CKPT)
 * @lsn: the value
 *
 * The one place that derives the value (spec 033 T019). KEEP returns what
 * the found row has; CKPT the log position of the base checkpoint (H,
 * F-WR-025; the value is never above a later entry's LSN, so no replay
 * skips a transaction because of it).
 *
 * Return: 0, -EINVAL, or -REFS_EFSCORRUPTED.
 */
int refs_wobj_lsn(enum refs_wobj_lsn how, const u8 *old_val, u32 old_len,
		  const struct refs_ckpt *base, u64 *lsn)
{
	if (how == REFS_WLSN_KEEP)
		return old_val ? refs_wobj_fields(old_val, old_len, lsn, NULL,
						  NULL) : -EINVAL;
	if (how != REFS_WLSN_CKPT || !base)
		return -EINVAL;
	*lsn = base->log_lsn;
	return 0;
}

/**
 * refs_wobj_lsn_check() - a value for +0x18 may not be above the base position
 * @base: the base checkpoint
 * @lsn: the value a caller wants to write
 *
 * Return: 0, or -EINVAL for a value above the checkpoint's log position.
 */
int refs_wobj_lsn_check(const struct refs_ckpt *base, u64 lsn)
{
	return lsn > base->log_lsn ? -EINVAL : 0;
}

/**
 * refs_wobj_tree_open() - open a tree from the transaction's view
 * @tx: the transaction
 * @tbl: the table
 * @cmap: container map (NULL for a table addressed with real LCNs)
 * @root: the root as the transaction has it
 * @pol: the tree writer's rules
 * @t: the reader's view, set up here; must outlive @wt
 * @wt: the tree handle, set up here
 * @ctx: the link to the transaction, must outlive the edits
 * @upcase: the volume's upcase table for a directory table, else NULL
 *
 * Like refs_wtree_open() plus refs_wtree_attach(), but a root that was
 * changed in this transaction is taken from the dirty set (it is not on the
 * device), so several edits can follow one another in one transaction.
 *
 * Return: 0, or the reader's error.
 */
int refs_wobj_tree_open(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
			const struct refs_cmap *cmap,
			const struct refs_pageref *root,
			const struct refs_wpolicy *pol, struct refs_tree *t,
			struct refs_wtree *wt, struct refs_wtree_tx *ctx,
			const u16 *upcase)
{
	const struct refs_wnode *n;
	u64 pages, rows;
	int ret;

	memset(t, 0, sizeof(*t));
	t->pc = tx->pc;
	t->cmap = cmap;
	t->root = root;
	t->table_id = tbl->table_id;
	t->cmp = tbl->cmp;
	t->cmp_ctx = tbl->cmp_ctx;
	n = refs_wtx_peek(tx, tbl->table_id, root);
	if (n) {
		/* the root was changed in this transaction: not on the device */
		memset(wt, 0, sizeof(*wt));
		wt->t = t;
		wt->pol = pol;
		wt->schema = n->schema;
		wt->root = *root;
		wt->pages_below = n->pages_below;
		wt->tree_rows = n->tree_rows;
	} else if (refs_wtx_1x(tx) && tbl->table_id == REFS_TID_OBJECT) {
		/* its stored count can be too low; walked once per mount */
		ret = refs_wtx_obj_count(tx, root, &pages, &rows);
		if (!ret)
			ret = refs_wtree_open_counted(wt, t, pol, pages, rows);
		if (ret)
			return ret;
	} else {
		ret = refs_wtree_open(wt, t, pol);
		if (ret)
			return ret;
	}
	wt->upcase = upcase;
	return refs_wtree_attach(wt, ctx, tx);
}

/**
 * refs_wobj_open() - open the object table pair for edits
 * @o: the editor; overwritten
 * @tx: an open transaction on a volume of a version with object rules
 *
 * Opens tables 0x2 and 0x4 from the transaction's view of roots 0 and 5.
 * Close it with refs_wobj_close() (or refs_wobj_cancel()).
 *
 * Return: 0, -EOPNOTSUPP for a version without rules, or the reader's error.
 */
int refs_wobj_open(struct refs_wobj_tx *o, struct refs_wtx *tx)
{
	int i, ret;

	if (!o || !tx || tx->state != REFS_WTX_OPEN)
		return -EINVAL;
	memset(o, 0, sizeof(*o));
	o->tx = tx;
	/* 1.x has one object table (F-V1X-010), its rows none of @o->wp's rules */
	o->copies = refs_wver_rf1x(refs_wver_key(tx->pc->v)) ? 1 : 2;
	ret = o->copies == 1 ? 0 :
	      refs_wobj_policy_get(refs_wver_key(tx->pc->v), &o->wp);
	if (!ret)
		ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &o->pol);
	for (i = 0; !ret && i < o->copies; i++) {
		unsigned int idx = i ? REFS_ROOT_OBJECT2 :
				   refs_wtx_role(tx, REFS_ROOT_OBJECT);

		ret = refs_wtx_tbl(tx, idx, &o->c[i].tbl);
		if (!ret)
			ret = refs_wobj_tree_open(tx, &o->c[i].tbl, tx->cmap,
						  refs_wtx_root(tx, idx), o->pol,
						  &o->c[i].t, &o->c[i].wt,
						  &o->c[i].ctx, NULL);
		if (ret)
			break;
		o->c[i].hook.inner = &refs_wtree_tx_ops;
		o->c[i].hook.inner_ctx = &o->c[i].ctx;
		o->c[i].wt.ops = &refs_wobj_hook_ops;
		o->c[i].wt.ops_ctx = &o->c[i].hook;
	}
	o->open = !ret;
	return ret;
}

/**
 * refs_wobj_apply() - the same edit on both object table copies
 * @o: the open editor
 * @op: insert, update or delete
 * @id: the object ID
 * @val: the row value (insert and update)
 * @vlen: its length
 * @flags: the row flags (insert and update); an update passes the flags it
 *	found
 *
 * The first copy refuses an existing key (insert) or a missing one (update,
 * delete) before anything changes; those refusals (and -EINVAL for a bad
 * argument) leave the transaction as it was. Any other error of the first
 * copy fails the transaction (the tree writer may have changed pages). The
 * second copy must then do the same edit: a refusal of it means the copies
 * differ (-EUCLEAN), any other error leaves the pair diverged; both fail the
 * transaction. After a failed transaction call refs_wobj_cancel().
 *
 * Return: 0, -EEXIST, -ENOENT, -EINVAL, or the tree writer's error.
 */
int refs_wobj_apply(struct refs_wobj_tx *o, enum refs_wobj_op op, u64 id,
		    const u8 *val, u32 vlen, u16 flags)
{
	u8 key[REFS_OBJ_KEY_LEN];
	int i, ret = 0;

	if (!o || !o->open)
		return -EINVAL;
	refs_wobj_key(key, id);
	for (i = 0; i < o->copies; i++) {
		struct refs_wtree *wt = &o->c[i].wt;

		switch (op) {
		case REFS_WOBJ_INSERT:
			ret = refs_wtree_insert(wt, key, sizeof(key), val, vlen,
						flags);
			break;
		case REFS_WOBJ_UPDATE:
			ret = refs_wtree_update(wt, key, sizeof(key), val, vlen,
						flags);
			break;
		case REFS_WOBJ_DELETE:
			ret = refs_wtree_delete(wt, key, sizeof(key));
			break;
		default:
			return -EINVAL;
		}
		if (ret)
			break;
	}
	if (!ret)
		return 0;
	if (i == 1)
		return refs_wtx_fail(o->tx, ret == -EEXIST || ret == -ENOENT ?
					    -EUCLEAN : ret);
	if (ret != -EEXIST && ret != -ENOENT && ret != -EINVAL)
		return refs_wtx_fail(o->tx, ret);
	return ret;
}

/**
 * refs_wobj_cancel() - drop the editor without storing roots
 * @o: the editor
 *
 * Use it after an error that left the transaction to abort.
 */
void refs_wobj_cancel(struct refs_wobj_tx *o)
{
	if (o)
		o->open = false;
}

/**
 * refs_wobj_close() - store the new roots of both copies in the transaction
 * @o: the editor
 *
 * Roots 0 and 5 change together or not at all (F-WR-022, F-WR-023). A
 * pending last-ID value needs a root write: closing without an edit fails.
 *
 * Return: 0, -EINVAL, or the transaction's error.
 */
int refs_wobj_close(struct refs_wobj_tx *o)
{
	int ret;

	if (!o || !o->open)
		return -EINVAL;
	o->open = false;
	if (o->copies == 2 &&
	    o->c[0].wt.root_changed != o->c[1].wt.root_changed)
		return refs_wtx_fail(o->tx, -EUCLEAN);
	if (!o->c[0].wt.root_changed)
		return o->c[0].hook.set_last ? -EINVAL : 0;
	ret = refs_wtree_store_root(&o->c[0].wt,
				    refs_wtx_role(o->tx, REFS_ROOT_OBJECT));
	if (!ret && o->copies == 2)
		ret = refs_wtree_store_root(&o->c[1].wt, REFS_ROOT_OBJECT2);
	return ret ? refs_wtx_fail(o->tx, ret) : 0;
}

/**
 * refs_wobj_get() - a row of the object table as the transaction sees it
 * @tx: the transaction
 * @id: the object ID
 * @val: result
 * @max: room in @val
 * @len: set to the value length
 * @flags: set to the row flags, or NULL
 *
 * Return: 0, -ENOENT, -E2BIG when @max is too small, or the reader's error.
 */
int refs_wobj_get(struct refs_wtx *tx, u64 id, u8 *val, u32 max, u32 *len,
		  u16 *flags)
{
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_wnode leaf;
	u8 key[REFS_OBJ_KEY_LEN];
	u32 depth, pos;
	bool found;
	int ret, idx = refs_wtx_role(tx, REFS_ROOT_OBJECT);

	ret = refs_wtx_tbl(tx, idx, &tbl);
	if (ret)
		return ret;
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	refs_wobj_key(key, id);
	ret = refs_wtx_path(tx, &tbl, refs_wtx_root(tx, idx), key,
			    sizeof(key), steps, REFS_MAX_DEPTH, &depth, &found);
	if (!ret && !found)
		ret = -ENOENT;
	if (ret)
		goto out;
	ret = refs_wtx_load(tx, &tbl, &steps[depth - 1].ref, depth == 1, &leaf);
	if (ret)
		goto out;
	ret = refs_wnode_search(&leaf, key, sizeof(key), &pos, &found);
	if (!ret && !found)
		ret = -ENOENT;
	if (!ret && leaf.rows[pos].val_len > max)
		ret = -E2BIG;
	if (!ret) {
		memcpy(val, leaf.rows[pos].val, leaf.rows[pos].val_len);
		*len = leaf.rows[pos].val_len;
		if (flags)
			*flags = leaf.rows[pos].flags;
	}
	refs_wnode_release(&leaf);
out:
	refs_free(steps);
	return ret;
}

static int vp_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

struct vp_ctx {
	const struct refs_tree *b;
	const struct refs_row *a;
	bool same;
};

static int vp_b(void *ctx, const struct refs_row *row)
{
	struct vp_ctx *c = ctx;

	c->same = row->key_len == c->a->key_len && row->val_len == c->a->val_len &&
		  row->flags == c->a->flags &&
		  !memcmp(row->key, c->a->key, row->key_len) &&
		  !memcmp(row->val, c->a->val, row->val_len);
	return 0;
}

static int vp_a(void *ctx, const struct refs_row *row)
{
	struct vp_ctx *c = ctx;
	int ret;

	c->a = row;
	c->same = false;
	ret = refs_tree_lookup(c->b, row->key, row->key_len, vp_b, c, NULL);
	if (ret == -ENOENT)
		return -EUCLEAN;
	if (ret)
		return ret;
	return c->same ? 0 : -EUCLEAN;
}

/**
 * refs_wobj_verify_pair() - compare the two object table copies row by row
 * @pc: device, geometry and volume signature
 * @cmap: container map
 * @root0: root of table 0x2
 * @root5: root of table 0x4
 *
 * Key, value and row flags of every row must be equal, and the row counts
 * (FR-002, F-WR-022). Pages may differ in shape; rows are compared, not pages.
 * Reads the device: use it after a commit, or on a volume as it is.
 *
 * Return: 0, -EUCLEAN for a difference, or the reader's error.
 */
int refs_wobj_verify_pair(const struct refs_pctx *pc,
			  const struct refs_cmap *cmap,
			  const struct refs_pageref *root0,
			  const struct refs_pageref *root5)
{
	struct refs_tree a = { .pc = pc, .cmap = cmap, .root = root0,
			       .table_id = REFS_TID_OBJECT,
			       .cmp = refs_cmp_obj_key };
	struct refs_tree b = { .pc = pc, .cmap = cmap, .root = root5,
			       .table_id = REFS_TID_OBJECT2,
			       .cmp = refs_cmp_obj_key };
	struct vp_ctx c = { .b = &b };
	struct refs_tree_info ia = {}, ib = {};
	int ret;

	ret = refs_tree_iter(&a, vp_a, &c, &ia);
	if (!ret)
		ret = refs_tree_iter(&b, vp_none, NULL, &ib);
	if (!ret && ia.rows != ib.rows)
		ret = -EUCLEAN;
	return ret;
}

/*
 * A new object's value on 1.x (F-V1X-047 (a)): the reference of its root; on
 * 1.2 the next file number, @r's payload, behind it
 */
static int build_1x(u8 vkey, const struct refs_wobjrow *r, u8 *val, u32 max,
		    u32 *len)
{
	u32 l = refs_wobj_len_1x(vkey);

	if (!l || l > max || !r->has_payload)
		return -EINVAL;
	memset(val, 0, l);
	if (refs_pageref_put_v1x(val, &r->root))
		return -EINVAL;
	if (l > OBJ_1X_COUNTER_OFF) {
		refs_put_le32(val + OBJ_1X_PAYLOAD_OFF, 8);
		refs_put_le32(val + OBJ_1X_PAYLOAD_OFF + 4, 8);
		refs_put_le64(val + OBJ_1X_COUNTER_OFF, r->payload);
	}
	*len = l;
	return 0;
}

/**
 * refs_wobj_add() - add the object table row of a new object to both copies
 * @tx: the transaction
 * @r: the row; its root reference may be provisional only if
 *	refs_wobj_set_root() follows for the ID (the digest is patched at
 *	the commit through the row slot it registers)
 * @last_id: the new last object ID for +0x88 of both roots (3.7, 3.14), or
 *	0 to leave the field as found; it goes into the same root write as
 *	the row
 *
 * 1.x has one table and no such field: only the ID, the root and the payload
 * of @r count there.
 *
 * Return: 0, -EEXIST, -EOPNOTSUPP, -EINVAL (@last_id set but below the new
 * ID), or the editor's errors.
 */
int refs_wobj_add(struct refs_wtx *tx, const struct refs_wobjrow *r, u64 last_id)
{
	u8 vkey = tx ? refs_wver_key(tx->pc->v) : 0;
	u8 val[OBJ_VAL_MAX];
	struct refs_wobj_tx *o;
	u32 len;
	int ret;

	if (!tx || !r || (last_id && last_id < r->id))
		return -EINVAL;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	ret = refs_wobj_open(o, tx);
	if (!ret)
		ret = refs_wver_rf1x(vkey) ?
		      build_1x(vkey, r, val, sizeof(val), &len) :
		      refs_wobj_build(o->wp, r, val, sizeof(val), &len);
	if (!ret && last_id && !refs_wver_rf1x(vkey) && o->wp->root_fields)
		ret = refs_wobjroot_set_last_id(o, last_id);
	if (!ret)
		ret = refs_wobj_apply(o, REFS_WOBJ_INSERT, r->id, val, len, 0);
	if (!ret)
		ret = refs_wobj_close(o);
	else
		refs_wobj_cancel(o);
	refs_free(o);
	return ret;
}

/**
 * refs_wobj_remove() - remove an object's row from both copies
 * @tx: the transaction
 * @id: the object ID
 *
 * +0x88 of the root pages stays as found: an ID is never given again
 * (F-WR-025).
 *
 * Return: 0, -ENOENT, -EBUSY when this transaction already stored a root
 * reference in the row (the slot would outlive the row; remove the row
 * first, or do not store the root), or the editor's errors.
 */
int refs_wobj_remove(struct refs_wtx *tx, u64 id)
{
	struct refs_wobj_tx *o;
	u8 key[REFS_OBJ_KEY_LEN];
	int ret;

	if (!tx)
		return -EINVAL;
	/*
	 * A root reference stored in this row earlier in the transaction
	 * (refs_wobj_set_root(), refs_wtree_store_obj()) is a slot the commit
	 * patches by key: a row that is gone would fail the commit.
	 */
	refs_wobj_key(key, id);
	if (refs_wtx_slotted(tx, REFS_TID_OBJECT, key, sizeof(key)) ||
	    refs_wtx_slotted(tx, REFS_TID_OBJECT2, key, sizeof(key)))
		return -EBUSY;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	ret = refs_wobj_open(o, tx);
	if (!ret)
		ret = refs_wobj_apply(o, REFS_WOBJ_DELETE, id, NULL, 0, 0);
	if (!ret)
		ret = refs_wobj_close(o);
	else
		refs_wobj_cancel(o);
	refs_free(o);
	return ret;
}

/**
 * refs_wobj_unfix() - forget the root reference slots of an object's row
 * @tx: the transaction
 * @id: the object ID
 *
 * For a caller that removes an object whose table this transaction
 * changed (the log replay's 0x0F, spec 041): its root page is dropped
 * first (refs_wtx_drop()), so the slot naming it in the object-table row
 * has nothing to patch; then refs_wobj_remove() may remove the row.
 */
void refs_wobj_unfix(struct refs_wtx *tx, u64 id)
{
	u8 key[REFS_OBJ_KEY_LEN];

	refs_wobj_key(key, id);
	refs_wtx_unslot(tx, REFS_TID_OBJECT, key, sizeof(key));
	refs_wtx_unslot(tx, REFS_TID_OBJECT2, key, sizeof(key));
}

/**
 * refs_wobj_set_root() - the object's own table has a new root (030 T022)
 * @tx: the transaction
 * @id: the object ID
 * @root: the new root reference, provisional or final
 *
 * Replaces the reference at +0x20 of the row in both copies; nothing else
 * of the row changes. The object table's roots change in the same
 * transaction (F-WR-023). Call it with no editor open, and after the last
 * insert, split-causing edit or removal of the object table in the
 * transaction: the registered slot belongs to the leaf page that holds the
 * row, and a removed row cannot be patched at the commit (refs_wobj_remove()
 * refuses it).
 *
 * Return: what refs_wtx_obj_root() returns.
 */
int refs_wobj_set_root(struct refs_wtx *tx, u64 id,
		       const struct refs_pageref *root)
{
	return refs_wtx_obj_root(tx, id, root);
}

/*
 * The directory's own record (key type 0x10) with the counter at +0x58 set:
 * everything the edit needs, held in one heap block (the tree handles are
 * large, a kernel stack must not carry them)
 */
struct dir_rec {
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	const struct refs_wpolicy *pol;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	u8 *val;
	u32 vlen;
	u16 flags;
};

/*
 * Read the directory's own record and build its new value (counter at +0x58
 * of the standard information, F-WR-026). Changes nothing: a record that is
 * missing or too short is found out before the object table is touched.
 */
static int dir_rec_prepare(struct refs_wtx *tx, struct dir_rec *dr,
			   u64 dir_id, u64 counter, const u16 *upcase)
{
	struct refs_tree_step *steps;
	struct refs_wnode leaf;
	u8 key[DIR_OWN_KEY_LEN] = { DIR_OWN_TYPE, 0, 0, 0 };
	u32 depth, pos;
	bool found;
	int ret;

	dr->tbl = (struct refs_wtx_tbl){ .table_id = dir_id,
					 .schema = REFS_SCHEMA_DIRECTORY,
					 .cmp = refs_ns_cmp_of(refs_wver_key(tx->pc->v),
							 false),
					 .cmp_ctx = upcase };
	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &dr->pol);
	if (ret)
		return ret;
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, &dr->tbl, &dr->root, key, sizeof(key), steps,
			    REFS_MAX_DEPTH, &depth, &found);
	if (!ret && !found)
		ret = -ENOENT;
	if (ret)
		goto out;
	ret = refs_wtx_load(tx, &dr->tbl, &steps[depth - 1].ref, depth == 1,
			    &leaf);
	if (ret)
		goto out;
	ret = refs_wnode_search(&leaf, key, sizeof(key), &pos, &found);
	if (!ret && (!found || leaf.rows[pos].val_len < DIR_REC_COUNTER_OFF + 8))
		ret = found ? -REFS_EFSCORRUPTED : -ENOENT;
	if (!ret) {
		dr->vlen = leaf.rows[pos].val_len;
		dr->flags = leaf.rows[pos].flags;
		dr->val = refs_alloc(dr->vlen);
		if (dr->val) {
			memcpy(dr->val, leaf.rows[pos].val, dr->vlen);
			refs_put_le64(dr->val + DIR_REC_COUNTER_OFF, counter);
		} else {
			ret = -ENOMEM;
		}
	}
	refs_wnode_release(&leaf);
out:
	refs_free(steps);
	return ret;
}

/* Store the record prepared by dir_rec_prepare() (a change of the tree) */
static int dir_rec_commit(struct refs_wtx *tx, struct dir_rec *dr, u64 dir_id,
			  const u16 *upcase)
{
	u8 key[DIR_OWN_KEY_LEN] = { DIR_OWN_TYPE, 0, 0, 0 };
	int ret;

	ret = refs_wobj_tree_open(tx, &dr->tbl, tx->cmap, &dr->root, dr->pol,
				  &dr->t, &dr->wt, &dr->ctx, upcase);
	if (!ret)
		ret = refs_wtree_update(&dr->wt, key, sizeof(key), dr->val,
					dr->vlen, dr->flags);
	if (!ret)
		ret = refs_wtree_store_obj(&dr->wt, dir_id);
	return ret;
}

/* Everything refs_wobj_set_counter() needs, off the stack */
struct set_ctr {
	u8 old[OBJ_VAL_MAX];
	u8 val[OBJ_VAL_MAX];
	struct refs_wobj_tx o;
	struct dir_rec dr;
	struct refs_object ob;
	struct refs_row row;
};

/**
 * refs_wobj_set_counter() - store a directory's file number counter
 * @tx: the transaction
 * @dir_id: the directory's object ID
 * @counter: the counter from refs_wids_next_file()
 * @upcase: the volume's upcase table (the directory's key order), needed on
 *	3.4 and 3.7 only
 *
 * The 8-byte payload of the directory's row in both object table copies; a
 * row without a payload gains one (240 to 248, 80 to 88). On 3.4 and 3.7 the
 * same value at +0x58 of the directory's own record, an update through the
 * tree writer in the directory's table (F-WR-026); 3.14 leaves it 0.
 *
 * The row and the own record are read and checked before anything changes,
 * so a missing or short record leaves the transaction untouched. Once the
 * first edit is made, an error of any later step fails the transaction (the
 * object table and the record would disagree): the transaction is dead after
 * such an error and must be aborted.
 *
 * Return: 0; -ENOENT, -REFS_EFSCORRUPTED, -E2BIG or the reader's error with
 * the transaction untouched; otherwise the errors of the editor and the tree
 * writer, with the transaction failed.
 */
int refs_wobj_set_counter(struct refs_wtx *tx, u64 dir_id, u64 counter,
			  const u16 *upcase)
{
	const struct refs_wobj_policy *wp;
	struct set_ctr *c;
	u32 olen, len;
	u16 flags;
	int ret;

	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = refs_wobj_policy_get(refs_wver_key(tx->pc->v), &wp);
	if (!ret)
		ret = refs_wobj_get(tx, dir_id, c->old, sizeof(c->old), &olen,
				    &flags);
	if (!ret)
		ret = refs_wobj_gain_payload(wp, c->old, olen, counter, c->val,
					     sizeof(c->val), &len);
	if (!ret && wp->rec_counter) {
		/* the directory's own tree: its root as the row names it */
		refs_wobj_key(c->old, dir_id);
		c->row.key = c->old;
		c->row.key_len = REFS_OBJ_KEY_LEN;
		c->row.val = c->val;
		c->row.val_len = len;
		c->row.flags = flags;
		ret = refs_obj_parse(&c->row, tx->pc->v->clusters_per_page,
				     &c->ob);
		if (!ret) {
			c->dr.root = c->ob.root;
			ret = dir_rec_prepare(tx, &c->dr, dir_id, counter,
					      upcase);
		}
	}
	if (ret)
		goto out;
	/* from here on an error leaves the two steps out of step */
	ret = refs_wobj_open(&c->o, tx);
	if (ret)
		goto out;
	ret = refs_wobj_apply(&c->o, REFS_WOBJ_UPDATE, dir_id, c->val, len,
			      flags);
	if (!ret)
		ret = refs_wobj_close(&c->o);
	else
		refs_wobj_cancel(&c->o);
	if (!ret && wp->rec_counter)
		ret = dir_rec_commit(tx, &c->dr, dir_id, upcase);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(c->dr.val);
	refs_free(c);
	return ret;
}

/**
 * refs_wobj_counter_1x() - the next file number in an object row of 1.2
 * @tx: the transaction
 * @id: the folder's object ID
 * @counter: the number its next file gets
 *
 * u64 +0x28 of the 48-byte value (F-V1X-047 (a)), kept equal to the one in
 * the folder's own record, which the caller writes. A row of 1.1 is the page
 * reference only: nothing to do. No other byte changes.
 *
 * Return: 0; -ENOENT or -EROFS (a value of another version, FR-004 item 4)
 * with the transaction untouched; otherwise the editor's error with the
 * transaction failed.
 */
int refs_wobj_counter_1x(struct refs_wtx *tx, u64 id, u64 counter)
{
	u8 vkey = refs_wver_key(tx->pc->v), val[OBJ_VAL_MAX];
	struct refs_wobj_tx *o;
	u16 flags;
	u32 len;
	int ret;

	ret = refs_wobj_get(tx, id, val, sizeof(val), &len, &flags);
	if (!ret && len != refs_wobj_len_1x(vkey))
		ret = -EROFS;
	if (ret || len < OBJ_1X_COUNTER_OFF + 8)
		return ret;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	refs_put_le64(val + OBJ_1X_COUNTER_OFF, counter);
	ret = refs_wobj_open(o, tx);
	if (!ret) {
		ret = refs_wobj_apply(o, REFS_WOBJ_UPDATE, id, val, len, flags);
		if (!ret)
			ret = refs_wobj_close(o);
		else
			refs_wobj_cancel(o);
		if (ret)
			ret = refs_wtx_fail(tx, ret);
	}
	refs_free(o);
	return ret;
}
