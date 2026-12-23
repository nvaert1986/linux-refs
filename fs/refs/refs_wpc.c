// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpc.c - the parent-child table (spec 033 part D, FR-004): one row
 * per directory, key and value the same 32 bytes (u64 0, parent ID, u64 0,
 * child ID; F-WR-025), table 0x03 at checkpoint root 4. mkdir adds a row,
 * rmdir removes it; also the row 0x600 to 0x520 of a new volume.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices, not format facts:
 *  - the key order is the order of the four u64 words as numbers
 *    (refs_cmp_pc_key()); the facts give no comparator, the images' rows
 *    come in this order (checked by the tests against refs_tree_iter());
 *  - the row flags are 0;
 *  - refs_pc_verify() is a debugging check: the root directory 0x600 has no
 *    parent and so no row; every other directory (0x520 and every ID above
 *    0x600) must have exactly one row and every row must name a parent and
 *    a child that are directories of the object table.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wobj.h"

/* Table ID of the parent-child table (F-CKPT-033) */
#define REFS_PC_TABLE_ID	0x03
/*
 * Most rows per table refs_pc_verify() takes (our limit, not a format fact):
 * 16M (0x1000000) rows need 128 MiB per table for the ID lists
 */
#define REFS_PC_VERIFY_MAX_ROWS	0x1000000ULL

/**
 * refs_pc_key() - the 32-byte key and value of a parent-child row
 * @key: 32 bytes
 * @parent: parent object ID
 * @child: child object ID
 */
void refs_pc_key(u8 *key, u64 parent, u64 child)
{
	refs_put_le64(key, 0);
	refs_put_le64(key + REFS_PC_PARENT_OFF, parent);
	refs_put_le64(key + 0x10, 0);
	refs_put_le64(key + REFS_PC_CHILD_OFF, child);
}

static int pc_edit(struct refs_wtx *tx, u64 parent, u64 child, bool add)
{
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	const struct refs_wpolicy *pol;
	u8 key[REFS_PC_KEY_LEN];
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return -EINVAL;
	/* spec 056 FR-012: a refused directory gets no child, nor moves */
	if (refs_dmg_blocked(tx->pc, parent) || refs_dmg_blocked(tx->pc, child))
		return -EIO;
	ret = refs_wpolicy_get(tx->pc->v->minor, &pol);
	if (!ret)
		ret = refs_wtx_global_tbl(REFS_ROOT_PARENT_CHILD, &tbl);
	if (ret)
		return ret;
	tbl.cmp = refs_cmp_pc_key;
	refs_pc_key(key, parent, child);
	ret = refs_wobj_tree_open(tx, &tbl, tx->cmap,
				  refs_wtx_root(tx, REFS_ROOT_PARENT_CHILD),
				  pol, &t, &wt, &ctx, NULL);
	if (!ret)
		ret = add ? refs_wtree_insert(&wt, key, sizeof(key), key,
					      sizeof(key), 0) :
			    refs_wtree_delete(&wt, key, sizeof(key));
	if (!ret)
		ret = refs_wtree_store_root(&wt, REFS_ROOT_PARENT_CHILD);
	return ret;
}

/**
 * refs_pc_add() - add the parent-child row of a new directory
 * @tx: the transaction
 * @parent: parent object ID
 * @child: the new directory's object ID
 *
 * Return: 0, -EEXIST when the row is there, or the tree writer's error.
 */
int refs_pc_add(struct refs_wtx *tx, u64 parent, u64 child)
{
	return pc_edit(tx, parent, child, true);
}

/**
 * refs_pc_remove() - remove the parent-child row of a removed directory
 * @tx: the transaction
 * @parent: parent object ID
 * @child: the directory's object ID
 *
 * Return: 0, -ENOENT when there is no such row, or the tree writer's error.
 */
int refs_pc_remove(struct refs_wtx *tx, u64 parent, u64 child)
{
	return pc_edit(tx, parent, child, false);
}

struct pcv {
	u64 *id;
	u32 n, cap;
	u64 *par;
};

static int pcv_row(void *ctx, const struct refs_row *row)
{
	struct pcv *v = ctx;
	struct refs_pc p;
	int ret = refs_pc_parse(row, &p);

	if (ret)
		return ret;
	if (v->n >= v->cap)
		return -E2BIG;
	v->id[v->n] = p.child;
	v->par[v->n++] = p.parent;
	return 0;
}

struct objv {
	u64 *id;
	u32 n, cap;
};

static int obj_cb(void *ctx, const struct refs_row *row)
{
	struct objv *v = ctx;

	if (row->key_len != REFS_OBJ_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	if (v->n >= v->cap)
		return -E2BIG;
	v->id[v->n++] = refs_le64(row->key + REFS_OBJ_KEY_ID_OFF);
	return 0;
}

static int none_cb(void *ctx, const struct refs_row *row)
{
	return 0;
}

static bool has_id(const u64 *a, u32 n, u64 id)
{
	u32 lo = 0, hi = n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (a[mid] == id)
			return true;
		if (a[mid] < id)
			lo = mid + 1;
		else
			hi = mid;
	}
	return false;
}

static void sort_u64(u64 *a, u32 n)
{
	u32 gap = n;
	bool swapped = true;

	/* comb sort: no recursion, no libc */
	while (gap > 1 || swapped) {
		u32 i;

		gap = gap * 10 / 13;
		if (!gap)
			gap = 1;
		swapped = false;
		for (i = 0; i + gap < n; i++) {
			if (a[i] > a[i + gap]) {
				u64 t = a[i];

				a[i] = a[i + gap];
				a[i + gap] = t;
				swapped = true;
			}
		}
	}
}

/**
 * refs_pc_verify() - every directory has its parent-child row and back
 * @pc: device, geometry and volume signature
 * @cmap: container map
 * @obj_root: root of the object table (table 0x2)
 * @pc_root: root of the parent-child table (table 0x03)
 * @missing: set to the directories (0x520 and the IDs above 0x600) without a
 *	row
 * @extra: set to the rows whose parent or child is not an object, or whose
 *	child is no directory of that set, plus the children with two rows
 *
 * Return: 0 (also when something is reported), -E2BIG for more rows than
 * REFS_PC_VERIFY_MAX_ROWS in a table, or the reader's error.
 */
int refs_pc_verify(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		   const struct refs_pageref *obj_root,
		   const struct refs_pageref *pc_root, u32 *missing, u32 *extra)
{
	struct refs_tree to = { .pc = pc, .cmap = cmap, .root = obj_root,
				.table_id = REFS_TID_OBJECT,
				.cmp = refs_cmp_obj_key };
	struct refs_tree tp = { .pc = pc, .cmap = cmap, .root = pc_root,
				.table_id = REFS_PC_TABLE_ID,
				.cmp = refs_cmp_pc_key };
	struct refs_tree_info io = {}, ip = {};
	struct pcv pv = {};
	struct objv ov = {};
	u64 *buf = NULL;
	u64 nbuf;
	u32 i;
	int ret;

	*missing = 0;
	*extra = 0;
	/* the first walks only count the rows */
	ret = refs_tree_iter(&to, none_cb, NULL, &io);
	if (!ret)
		ret = refs_tree_iter(&tp, none_cb, NULL, &ip);
	if (ret)
		return ret;
	/* a sane cap on the rows, so the sum cannot overflow; size checked too */
	if (io.rows > REFS_PC_VERIFY_MAX_ROWS || ip.rows > REFS_PC_VERIFY_MAX_ROWS)
		return -E2BIG;
	nbuf = io.rows + 2 * ip.rows + 1;
	if (nbuf > SIZE_MAX / sizeof(u64))
		return -E2BIG;
	buf = refs_zalloc(nbuf * sizeof(u64));
	if (!buf)
		return -ENOMEM;
	ov.id = buf;
	ov.n = 0;
	ov.cap = io.rows;
	pv.id = buf + io.rows;
	pv.par = buf + io.rows + ip.rows;
	pv.n = 0;
	pv.cap = ip.rows;
	ret = refs_tree_iter(&to, obj_cb, &ov, NULL);
	if (!ret)
		ret = refs_tree_iter(&tp, pcv_row, &pv, NULL);
	if (ret)
		goto out;
	/* objects arrive in order; children and parents must be sorted */
	sort_u64(pv.id, pv.n);
	for (i = 0; i < ov.n; i++) {
		u64 id = ov.id[i];

		if ((id == REFS_WFMT_SYSDIR || id > REFS_WFMT_ROOTDIR) &&
		    !has_id(pv.id, pv.n, id))
			(*missing)++;
	}
	for (i = 1; i < pv.n; i++)
		if (pv.id[i] == pv.id[i - 1])
			(*extra)++;
	for (i = 0; i < pv.n; i++) {
		u64 child = pv.id[i];

		if (!has_id(ov.id, ov.n, child) ||
		    (child != REFS_WFMT_SYSDIR && child <= REFS_WFMT_ROOTDIR))
			(*extra)++;
	}
	for (i = 0; i < pv.n; i++)
		if (!has_id(ov.id, ov.n, pv.par[i]))
			(*extra)++;
out:
	refs_free(buf);
	return ret;
}
