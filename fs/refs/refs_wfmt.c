// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wfmt.c - the objects of a new volume (spec 033 part F, FR-006, Story
 * 1): the object table pair, the parent-child row and the root page fields
 * and counters that mkfs.refs (spec 040) sets up.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices, not format facts:
 *  - a format value that no fact states makes refs_wfmt_set() return
 *    -ENODATA, never a default (the owner's rule of 2026-12-02: refuse early
 *    with a clear message); a test passes the value in struct refs_wfmt_over;
 *    the facts state every value of the three versions today (Q-094 (4));
 *  - +0x70 of the object table roots is index root +0x20, the row count the
 *    page builder writes from the rows it is given; the fact value (the
 *    object count, 12 or 14) must equal the rows built, else -EINVAL: the
 *    builder cannot write another value;
 *  - the table-specific area of the object table roots (512 bytes) is zero
 *    except +0x78 and +0x88 of the page; the parent-child root's area is
 *    zero; the facts state no other byte of them (checked against the images
 *    by the grid test);
 *  - the row flags of the object table rows and of the parent-child row are
 *    0; +0x14 of the index roots keeps the page builder's default;
 *  - in a transaction (refs_wtree_tx_ops) a row whose root is a page of the
 *    same transaction is registered as a slot, so the commit patches the
 *    digest into it; only a table that is one root page is supported there
 *    (a format set is 12 or 14 rows);
 *  - the caller stores the roots: refs_wtx_set_root() for checkpoint roots 0
 *    and 5 (object table copies) and 4 (parent-child).
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wobj.h"
#include "refs_wver.h"

/**
 * refs_wfmt_set() - the format set of a version
 * @pol: the version's object rules
 * @over: format values for tests, or NULL
 * @out: the set
 *
 * The objects of F-WR-068, the file number counters of 0x520 and 0x600
 * (payload of their rows, and +0x58 of their own records on 3.4 and 3.7),
 * the parent-child row 0x600 to 0x520, +0x70, +0x78 and +0x88 of the object
 * table roots and the file numbers of the system files of 0x520 (F-WR-069).
 *
 * Return: 0, or -ENODATA when a value is needed that no fact states and
 * @over does not give.
 */
int refs_wfmt_set(const struct refs_wobj_policy *pol,
		  const struct refs_wfmt_over *over, struct refs_wfmt_set *out)
{
	struct refs_wfmt_val c520 = pol->fmt_ctr_520, c600 = pol->fmt_ctr_600;
	struct refs_wfmt_val o70 = pol->fmt_off70;
	u32 i;

	if (over) {
		if (over->has_520)
			c520 = (struct refs_wfmt_val){ true, over->ctr_520 };
		if (over->has_600)
			c600 = (struct refs_wfmt_val){ true, over->ctr_600 };
		if (over->has_70)
			o70 = (struct refs_wfmt_val){ true, over->off70 };
	}
	if (!c520.known || !c600.known || !o70.known)
		return -ENODATA;
	if (pol->nfmt > REFS_WFMT_MAX_OBJ || pol->nsysfiles > REFS_WFMT_MAX_SYSFILES)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	for (i = 0; i < pol->nfmt; i++) {
		struct refs_wfmt_row *r = &out->obj[i];
		u64 id = pol->fmt_ids[i];
		bool dir = id == REFS_WFMT_SYSDIR || id == REFS_WFMT_ROOTDIR;

		r->id = id;
		r->has_payload = dir;
		r->val_len = refs_wobj_val_len(pol, dir);
		if (dir) {
			r->payload = id == REFS_WFMT_SYSDIR ? c520.val : c600.val;
			r->rec_counter = pol->rec_counter ? r->payload : 0;
		}
	}
	out->nobj = pol->nfmt;
	out->pc.parent = REFS_WFMT_ROOTDIR;
	out->pc.child = REFS_WFMT_SYSDIR;
	for (i = 0; i < pol->nsysfiles; i++)
		out->sysfiles[i] = pol->fmt_sysfiles[i];
	out->nsysfiles = pol->nsysfiles;
	out->root_one = pol->fmt_one;
	out->last_id = pol->fmt_last_id;
	out->off70 = o70.val;
	return 0;
}

static const struct refs_wfmt_root *root_of(const struct refs_wfmt_args *a,
					    u64 id)
{
	u32 i;

	for (i = 0; i < a->nroots; i++)
		if (a->roots[i].id == id)
			return &a->roots[i];
	return NULL;
}

/* A row whose root is a page of this transaction: the digest is patched in */
static int reg_slots(struct refs_wtx *tx, const struct refs_wfmt_args *a,
		     const struct refs_wfmt_set *set, u64 tid,
		     const struct refs_wfmt_tree *tr)
{
	const struct refs_pageref *r;
	u32 i;
	int ret;

	if (tr->pages_below)
		return -EOPNOTSUPP;
	for (i = 0; i < set->nobj; i++) {
		const struct refs_wfmt_root *fr = root_of(a, set->obj[i].id);
		u8 key[REFS_OBJ_KEY_LEN];

		r = &fr->root;
		if (!refs_wtx_peek(tx, set->obj[i].id, r))
			continue;
		refs_wobj_key(key, set->obj[i].id);
		ret = refs_wtx_slot(tx, tid, &tr->root, key, sizeof(key),
				    REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A, r,
				    false);
		if (ret)
			return ret;
	}
	return 0;
}

/**
 * refs_wfmt_objects() - build the object tables of a new volume
 * @a: the volume, where pages go, the roots of the objects' own tables
 * @res: the roots and counters of the three tables built, and the set
 *
 * Builds table 0x2, its copy 0x4 and the parent-child table 0x03 with
 * refs_wtree_bulk(): one call per table, the same rows in both object table
 * copies, +0x78 and +0x88 in the table-specific area (F-WR-039) and +0x70
 * from the rows. The caller (mkfs) then stores @res->obj[0].root at
 * checkpoint root 0, @res->obj[1].root at 5 and @res->pc.root at 4.
 *
 * Return: 0; -ENODATA when a value is needed that no fact states and
 * @a->over does not give; -EOPNOTSUPP for a version without rules;
 * -EINVAL for a missing argument (@a->roots included), when @a->roots does
 * not name every object of the set exactly once or +0x70 differs from the
 * rows; the errors of the bulk build.
 */
int refs_wfmt_objects(const struct refs_wfmt_args *a, struct refs_wfmt_result *res)
{
	const struct refs_wobj_policy *pol;
	struct refs_wbulk wb;
	struct refs_row *rows = NULL;
	struct refs_row pcrow;
	u8 *buf = NULL, *tsa = NULL;
	u8 pckey[REFS_PC_KEY_LEN];
	u32 i, vmax, tsa_len;
	int ret;

	if (!a || !a->v || !a->ops || !a->roots || !res)
		return -EINVAL;
	pol = a->pol;
	if (!pol) {
		ret = refs_wobj_policy_get(refs_wver_key(a->v), &pol);
		if (ret)
			return ret;
	}
	memset(res, 0, sizeof(*res));
	ret = refs_wfmt_set(pol, a->over, &res->set);
	if (ret)
		return ret;
	if (a->nroots != res->set.nobj)
		return -EINVAL;
	for (i = 0; i < res->set.nobj; i++) {
		u32 j, n = 0;

		for (j = 0; j < a->nroots; j++)
			n += a->roots[j].id == res->set.obj[i].id;
		if (n != 1)
			return -EINVAL;
	}
	ret = refs_wbulk_tsa_len(REFS_SCHEMA_OBJECT, &tsa_len);
	if (ret)
		return ret;
	vmax = pol->val_len_payload > pol->val_len_plain ? pol->val_len_payload :
							   pol->val_len_plain;
	rows = refs_zalloc(res->set.nobj * sizeof(*rows));
	buf = refs_zalloc(res->set.nobj * (REFS_OBJ_KEY_LEN + vmax));
	tsa = refs_zalloc(tsa_len);
	if (!rows || !buf || !tsa) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < res->set.nobj; i++) {
		const struct refs_wfmt_row *fr = &res->set.obj[i];
		const struct refs_wfmt_root *froot = root_of(a, fr->id);
		struct refs_wobjrow r = { .id = fr->id,
					  .lsn = froot->has_lsn ? froot->lsn : a->lsn,
					  .root = froot->root,
					  .has_payload = fr->has_payload,
					  .payload = fr->payload };
		u8 *k = buf + i * (REFS_OBJ_KEY_LEN + vmax);
		u32 len;

		refs_wobj_key(k, fr->id);
		ret = refs_wobj_build(pol, &r, k + REFS_OBJ_KEY_LEN, vmax, &len);
		if (ret)
			goto out;
		rows[i].key = k;
		rows[i].key_len = REFS_OBJ_KEY_LEN;
		rows[i].val = k + REFS_OBJ_KEY_LEN;
		rows[i].val_len = len;
	}
	refs_wobjroot_fields(tsa, tsa_len, res->set.root_one, res->set.last_id);
	/* +0x70 is the row count the builder writes: it must be the fact's */
	if (res->set.off70 != res->set.nobj) {
		ret = -EINVAL;
		goto out;
	}
	memset(&wb, 0, sizeof(wb));
	wb.v = a->v;
	wb.ops = a->ops;
	wb.ops_ctx = a->ops_ctx;
	wb.schema = REFS_SCHEMA_OBJECT;
	wb.cmp = refs_cmp_obj_key;
	wb.tsa = tsa;
	wb.tsa_len = tsa_len;
	wb.fill_pct = a->fill_pct;
	for (i = 0; i < 2; i++) {
		wb.table_id = i ? REFS_TID_OBJECT2 : REFS_TID_OBJECT;
		ret = refs_wtree_bulk(&wb, rows, res->set.nobj, &res->obj[i].root,
				      &res->obj[i].pages_below, &res->obj[i].rows);
		if (ret)
			goto out;
		if (a->ops == &refs_wtree_tx_ops) {
			struct refs_wtree_tx *c = a->ops_ctx;

			ret = reg_slots(c->tx, a, &res->set, wb.table_id,
					&res->obj[i]);
			if (ret)
				goto out;
		}
	}
	/* the parent-child table: one row, key equal to value (F-WR-025) */
	refs_pc_key(pckey, res->set.pc.parent, res->set.pc.child);
	pcrow.key = pckey;
	pcrow.key_len = sizeof(pckey);
	pcrow.val = pckey;
	pcrow.val_len = sizeof(pckey);
	pcrow.flags = 0;
	memset(&wb, 0, sizeof(wb));
	wb.v = a->v;
	wb.ops = a->ops;
	wb.ops_ctx = a->ops_ctx;
	wb.table_id = 0x03;
	wb.schema = 0xE040;
	wb.cmp = refs_cmp_pc_key;
	wb.fill_pct = a->fill_pct;
	ret = refs_wtree_bulk(&wb, &pcrow, 1, &res->pc.root, &res->pc.pages_below,
			      &res->pc.rows);
out:
	refs_free(rows);
	refs_free(buf);
	refs_free(tsa);
	return ret;
}
