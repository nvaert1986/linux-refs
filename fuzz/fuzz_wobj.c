// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wobj.c - libFuzzer harness for the object code of the writer (spec
 * 033 T033): the object table pair, its root page fields and the
 * parent-child table of a volume another program wrote are untrusted input.
 * Input: one byte selecting a synthetic 3.x namespace volume (builder
 * layouts), then patches as in fuzz_open (4 bytes offset, 1 byte length, the
 * bytes), through the overlay device: unequal copies, forged +0x88, rows of
 * the wrong length, a payload offset outside the value, a parent-child row
 * whose key differs from its value.
 *
 * The code must end with an error or a correct result, without a crash, a
 * hang or a leak, and on a volume the write gate takes an ID it hands out
 * must be above every ID the object table holds. The row functions run on
 * every row the table delivers, on copies in exact-size buffers so that
 * AddressSanitizer sees any write outside them.
 */
#include "fuzz_common.h"
#include "refs_wgate.h"
#include "refs_wobj.h"
#include "refs_wver.h"
#include "tests/refs_overlay.h"

static struct refs_dev *base[RB_NLAYOUTS];

static int borrow_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static const struct refs_dev_ops borrow_ops = { .read = borrow_read };

struct rowctx {
	const struct refs_wobj_policy *pol;
	u32 cpp;
	u64 max_id;
	u32 rows;
};

/* Every row function on a copy in a buffer of exactly the row's length */
static int obj_row(void *ctx, const struct refs_row *row)
{
	struct rowctx *c = ctx;
	struct refs_object o;
	struct refs_pageref ref;
	u8 *val, *out;
	u64 lsn, payload;
	bool has;
	u32 olen;

	c->rows++;
	if (row->key_len == REFS_OBJ_KEY_LEN) {
		u64 id = refs_le64(row->key + REFS_OBJ_KEY_ID_OFF);

		if (id > c->max_id)
			c->max_id = id;
	}
	if (row->val_len > 1024)
		return 0;
	val = malloc(row->val_len ? row->val_len : 1);
	out = malloc(row->val_len + 16);
	FUZZ_ASSERT(val && out);
	memcpy(val, row->val, row->val_len);
	if (!refs_obj_parse(row, c->cpp, &o))
		ref = o.root;
	else
		memset(&ref, 0, sizeof(ref));
	if (!refs_wobj_fields(val, row->val_len, &lsn, &has, &payload)) {
		refs_wobj_patch_lsn(val, row->val_len, lsn + 1);
		if (has)
			refs_wobj_patch_counter(val, row->val_len, payload + 1);
		if (!refs_wobj_gain_payload(c->pol, val, row->val_len, 5, out,
					    row->val_len + 16, &olen))
			FUZZ_ASSERT(olen <= row->val_len + 16);
	}
	refs_wobj_patch_root(val, row->val_len, &ref);
	free(val);
	free(out);
	return 0;
}

struct pcctx {
	u32 rows, parsed;
};

static int pc_row(void *ctx, const struct refs_row *row)
{
	struct pcctx *c = ctx;
	struct refs_pc pc;

	c->rows++;
	if (!refs_pc_parse(row, &pc)) {
		/* a parsed row has the same key and value */
		FUZZ_ASSERT(row->key_len == REFS_PC_KEY_LEN &&
			    !memcmp(row->key, row->val, REFS_PC_KEY_LEN));
		c->parsed++;
	}
	return 0;
}

static void check(struct refs_volume *vol)
{
	const struct refs_wobj_policy *pol;
	struct refs_tree to = { .pc = &vol->pc, .cmap = &vol->cmap,
				.root = &vol->ck.roots[REFS_ROOT_OBJECT],
				.table_id = REFS_TID_OBJECT, .cmp = refs_cmp_obj_key };
	struct refs_tree tp = { .pc = &vol->pc, .cmap = &vol->cmap,
				.root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
				.table_id = 3, .cmp = refs_cmp_pc_key };
	struct rowctx rc = {};
	struct pcctx pcc = {};
	struct refs_wobjroot f0, f5;
	struct refs_wfmt_set set;
	struct refs_wids ids;
	u32 missing, extra;
	u64 id;
	int ret, ret0, ret5;

	if (refs_wobj_policy_get(refs_wver_key(&vol->vbr), &pol))
		return;
	rc.pol = pol;
	rc.cpp = vol->vbr.clusters_per_page;
	ret = refs_tree_iter(&to, obj_row, &rc, NULL);
	refs_tree_iter(&tp, pc_row, &pcc, NULL);
	ret0 = refs_wobjroot_read(&vol->pc, &vol->cmap,
				  &vol->ck.roots[REFS_ROOT_OBJECT], REFS_TID_OBJECT, &f0);
	ret5 = refs_wobjroot_read(&vol->pc, &vol->cmap,
				  &vol->ck.roots[REFS_ROOT_OBJECT2], REFS_TID_OBJECT2, &f5);
	refs_wobj_verify_pair(&vol->pc, &vol->cmap,
			      &vol->ck.roots[REFS_ROOT_OBJECT],
			      &vol->ck.roots[REFS_ROOT_OBJECT2]);
	refs_pc_verify(&vol->pc, &vol->cmap, &vol->ck.roots[REFS_ROOT_OBJECT],
		       &vol->ck.roots[REFS_ROOT_PARENT_CHILD], &missing, &extra);
	FUZZ_ASSERT(!refs_wfmt_set(pol, NULL, &set));
	if (refs_wids_open(&ids, &vol->pc, &vol->cmap,
			   &vol->ck.roots[REFS_ROOT_OBJECT],
			   &vol->ck.roots[REFS_ROOT_OBJECT2]))
		return;
	/* the open succeeded: both roots were readable and the copies agree */
	FUZZ_ASSERT(!ret0 && !ret5);
	if (pol->id_rule == REFS_WID_STORED)
		FUZZ_ASSERT(f0.last_id == f5.last_id && f0.last_id >= pol->id_floor);
	if (ret)
		return;
	/*
	 * the session that owns the ID source starts only on a volume the
	 * write gate took (refs_wgate_mount_replayed() before
	 * refs_wsess_start(), in the kernel and refs-fuse): its walk parses
	 * every object row, and a key whose high u64 is not 0 (F-OBJ-002)
	 * refuses the volume. Such a row sorts after every real one, so the
	 * rightmost row is not the highest ID (gate 2026-12-13 segment 3).
	 */
	if (refs_wgate_volume(vol, NULL, 0)) {
		refs_wids_abort(&ids);
		return;
	}
	/*
	 * an ID handed out is above every ID of the table, and never reused;
	 * a table whose last ID is already the highest refuses (-ENOSPC, the
	 * only error: gate 2026-12-10 segment 3, a forged +0x88 of all ones)
	 */
	ret = refs_wids_next_dir(&ids, &id);
	if (ret) {
		FUZZ_ASSERT(ret == -ENOSPC && ids.last_id == U64_MAX);
		refs_wids_abort(&ids);
		return;
	}
	FUZZ_ASSERT(id > rc.max_id);
	FUZZ_ASSERT(id > pol->id_floor);
	FUZZ_ASSERT(id > ids.committed);
	refs_wids_abort(&ids);
	FUZZ_ASSERT(ids.last_id == ids.committed);
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_dev borrowed = { &borrow_ops, NULL, 0 }, *ov = NULL;
	struct refs_volume *vol;
	unsigned int sel, i;

	if (size < 1)
		return 0;
	refs_user_set_log_quiet(true);
	sel = data[0] % 6;
	if (!base[sel]) {
		struct refs_bparams bp = rb_layouts[sel];
		struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
					 .ns_dirs = true };

		if (bp.cluster_size == 4096)
			bp.clusters = RB_BIG_CLUSTERS;
		FUZZ_ASSERT(!rb_volume_ex_dev(&bp, &o, &base[sel]));
	}
	borrowed.priv = base[sel];
	borrowed.size = base[sel]->size;
	if (refs_overlay_create(&borrowed, &ov))
		return 0;
	for (i = 1; i + 5 <= size;) {
		u32 len = data[i + 4];
		u64 off = refs_le32(data + i) % ov->size;

		i += 5;
		if (len > size - i)
			len = size - i;
		if (len && off + len <= ov->size)
			refs_overlay_patch(ov, off, data + i, len);
		i += len;
	}
	if (!refs_volume_open(ov, NULL, &vol)) {
		check(vol);
		refs_volume_close(vol);
	}
	refs_dev_put(ov);
	return 0;
}
