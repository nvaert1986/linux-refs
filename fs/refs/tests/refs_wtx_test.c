// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtx_test.c - KUnit tests of the write transaction (spec 030 T016 to
 * T024, T040 on the builder volumes): the refusals of refs_wtx_begin(), the
 * dirty set, the copy-on-write of a path, the test-only split, the roots,
 * the object table row, the freed places and the failure state. Volumes are
 * the builder's, content is invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_shim.h"
#include "../refs_wtx_int.h"
#include "refs_wchk.h"
#include "refs_wfix.h"
#include "refs_wbump.h"

/* The layouts: 3.4, 3.7, 3.14 at 4 KiB and 64 KiB */
#define NLAYOUT	6
/* Volume flag: an upgrade is pending (F-VBR-031) */
#define VBR_UPGRADE	0x80

static struct wfx *mk(struct kunit *test, int layout)
{
	struct wfx *w = wfx_make(test, layout);

	wfx_mem(w);
	wfx_open(w);
	return w;
}

/* Make the image carry @edit in both checkpoints, before the device */
static void patch_ckpts(struct wfx *w, u32 off, u32 val, bool wide)
{
	u32 cs = w->bp.cluster_size, c;

	for (c = 0; c < 2; c++) {
		u8 *ck = w->img + (c ? RB_CKPT_LCN1 : RB_CKPT_LCN0) * (u64)cs;

		if (wide)
			rb_put64(ck + off, val);
		else
			rb_put32(ck + off, val);
		rb_ckpt_fix_csum(ck, cs);
	}
}

static int count_row(void *ctx, const struct refs_row *row)
{
	return 0;
}

static u32 obj_level(struct wfx *w, u64 id, u64 *pages)
{
	struct refs_object o;
	struct refs_tree t = {};
	struct refs_tree_info info = {};
	u8 key[16];
	struct refs_tree_step steps[REFS_MAX_DEPTH];
	u32 depth;
	bool found;

	KUNIT_ASSERT_EQ(w->test, refs_obj_lookup(w->vol, id, &o), 0);
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o.root;
	t.table_id = id;
	t.cmp = refs_cmp_obj_key;
	rb_obj_key(key, 1);
	KUNIT_ASSERT_EQ(w->test, refs_tree_iter(&t, count_row, NULL, &info), 0);
	KUNIT_ASSERT_EQ(w->test, refs_tree_path(&t, key, sizeof(key), steps,
						REFS_MAX_DEPTH, &depth, &found), 0);
	if (pages)
		*pages = info.pages;
	return depth;
}

/* Commits of the three standard transactions on every layout (T040 unit level) */
static void wtx_commit_layouts(struct kunit *test)
{
	int l, v;

	for (l = 0; l < NLAYOUT; l++) {
		for (v = 0; v <= WFX_TX_OBJ; v++) {
			struct wfx *w = mk(test, l);
			u64 pages;
			u64 old_clock = w->vol->ck.clock;

			wfx_tx_standard(w, v);
			KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_COMMITTED);
			KUNIT_EXPECT_EQ(test, w->al.nsettle, 1);
			KUNIT_EXPECT_EQ(test, w->al.ndurable, 1);
			wfx_close(w);
			wfx_open(w);
			KUNIT_EXPECT_EQ(test, w->vol->ck.clock, old_clock + 1);
			KUNIT_EXPECT_EQ(test, wfx_obj_rows(w, 0x500),
					v == WFX_TX_ROWS ? 5 : 2);
			wfx_check_trees(w, refs_wckpt_required(w->bp.minor),
					v == WFX_TX_OBJ ? 0x530 : 0x500, 0);
			if (v == WFX_TX_SPLIT) {
				KUNIT_EXPECT_EQ(test, obj_level(w, 0x500, &pages), 2);
				KUNIT_EXPECT_EQ(test, pages, 3);
			}
			wfx_free(w);
		}
	}
}

/* T017: one case per refusal */
static void wtx_begin_refusals(struct kunit *test)
{
	struct wfx *w;
	int l;

	for (l = 0; l < 3; l++) {
		/* a device not open for writing */
		w = wfx_make(test, l);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(w->img, w->isz, &w->mem), 0);
		w->dev = w->mem;
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EROFS);
		wfx_free(w);

		/* an upgrade is pending (F-WR-012) */
		w = mk(test, l);
		w->vol->vbr.flags |= VBR_UPGRADE;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EOPNOTSUPP);
		wfx_free(w);

		/* a SHA-256 volume (F-WR-072) */
		w = mk(test, l);
		w->vol->vbr.csum_type = 4;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EOPNOTSUPP);
		wfx_free(w);

		/* not shut down cleanly: no payload (F-CKPT-048) */
		w = wfx_make(test, l);
		patch_ckpts(w, REFS_CKPT_PAYLOAD_LEN, 0, false);
		wfx_mem(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -REFS_EFSCORRUPTED);
		wfx_free(w);

		/* log position 0 (F-WR-003) */
		w = wfx_make(test, l);
		patch_ckpts(w, REFS_CKPT_LOG_LSN_OFF, 0, true);
		wfx_mem(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EINVAL);
		wfx_free(w);

		/* a log position outside [control LSN, + 0x100] */
		w = mk(test, l);
		w->opts.log_floor = WFX_LOG_POS + 1;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EINVAL);
		w->opts.log_floor = WFX_LOG_POS - REFS_WCKPT_LOG_SLACK - 1;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EINVAL);
		w->opts.log_floor = WFX_LOG_POS - REFS_WCKPT_LOG_SLACK;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), 0);
		wfx_free(w);

		/* a bad payload choice */
		w = mk(test, l);
		w->opts.payload = 9;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EINVAL);
		wfx_free(w);

		/* a good volume: base is the newest checkpoint, target the other slot */
		w = mk(test, l);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_EXPECT_EQ(test, w->tx.base.clock, RB_CKPT_CLOCK1);
		KUNIT_EXPECT_EQ(test, w->tx.new_clock, RB_CKPT_CLOCK1 + 1);
		KUNIT_EXPECT_EQ(test, w->tx.target_lcn, RB_CKPT_LCN0);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_OPEN);
		wfx_free(w);
	}

	/* every version starts on an existing volume at 64 KiB (F-WR-115) */
	for (l = 3; l < 6; l++) {
		w = mk(test, l);
		w->opts.flags = 0;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), 0);
		wfx_free(w);
		w = mk(test, l);
		KUNIT_EXPECT_EQ(test, wfx_begin(w), 0);
		wfx_free(w);
	}

	/* 3.1 has a checkpoint row (spec 046 FR-009); the gate refuses it */
	w = mk(test, 6);
	KUNIT_EXPECT_EQ(test, wfx_begin(w), 0);
	wfx_free(w);
	/* a bad payload choice: the begin fails */
	w = mk(test, 0);
	w->opts.payload = 9;
	KUNIT_EXPECT_EQ(test, wfx_begin(w), -EINVAL);
	/*
	 * a failed begin leaves a handle that is not open: every call refuses
	 * (no allocator or context to reach through)
	 */
	KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_NONE);
	{
		struct refs_pageref ref = {}, out;
		struct refs_wnode node = {};
		struct refs_wtx_tbl tbl;
		struct refs_tree_step steps[2];
		u32 depth;
		bool found;
		u8 key = 1;

		KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(REFS_ROOT_OBJECT, &tbl),
				0);
		KUNIT_EXPECT_EQ(test, refs_wtx_put(&w->tx, &node, NULL, &out),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtx_drop(&w->tx, tbl.table_id, &ref),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtx_path(&w->tx, &tbl, &ref, &key, 1,
						    steps, 2, &depth, &found),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtx_set_root(&w->tx, REFS_ROOT_OBJECT,
							&ref), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtx_flush(&w->tx), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtx_next(&w->tx), -EINVAL);
		refs_wtx_abort(&w->tx);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_NONE);
	}
	wfx_free(w);

	/* a missing argument */
	KUNIT_EXPECT_EQ(test, refs_wtx_begin(NULL, NULL, NULL, NULL, NULL, NULL,
					     NULL), -EINVAL);
}

/* T018: two puts on one page are one entry, one place, one write */
static void wtx_dirty_set(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		struct refs_object o;
		struct refs_wtx_tbl tbl;
		struct refs_wnode n1, n2;
		struct refs_pageref p1, p2, p3;
		const struct refs_wnode *pk;
		u8 key[16], val[8];

		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o), 0);
		wfx_tbl_of_obj(0x500, &tbl);
		KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &n1), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n1, &o.root, &p1), 0);
		/* the node moved into the transaction */
		KUNIT_EXPECT_NULL(test, n1.rows);
		KUNIT_EXPECT_EQ(test, w->tx.ndirty, 1);
		KUNIT_EXPECT_EQ(test, w->al.ntake, 1);
		KUNIT_EXPECT_EQ(test, w->al.nfree, 1);
		KUNIT_EXPECT_EQ(test, w->tx.nfreed, 1);

		/* the second change sees the first (a clone of the dirty page) */
		KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &n2), 0);
		KUNIT_EXPECT_EQ(test, n2.nrows, 2);
		rb_obj_key(key, 7);
		rb_put64(val, 7);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n2, key, 16, val, 8, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n2, &o.root, &p2), 0);
		KUNIT_EXPECT_EQ(test, w->tx.ndirty, 1);
		KUNIT_EXPECT_EQ(test, w->al.ntake, 1);
		KUNIT_EXPECT_EQ(test, w->al.nfree, 1);
		KUNIT_EXPECT_EQ(test, p1.lcn[0], p2.lcn[0]);
		KUNIT_EXPECT_EQ(test, p1.digest, 0);

		/* the provisional reference names the same entry */
		KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &p1, true, &n1), 0);
		KUNIT_EXPECT_EQ(test, n1.nrows, 3);
		KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n1, &p1, &p3), 0);
		KUNIT_EXPECT_EQ(test, w->tx.ndirty, 1);
		KUNIT_EXPECT_EQ(test, p3.lcn[0], p1.lcn[0]);
		pk = refs_wtx_peek(&w->tx, 0x500, &o.root);
		KUNIT_ASSERT_NOT_NULL(test, pk);
		KUNIT_EXPECT_EQ(test, pk->nrows, 3);
		KUNIT_EXPECT_PTR_EQ(test, pk, refs_wtx_peek(&w->tx, 0x500, &p1));
		/* a real-addressed reference never names a virtual page */
		KUNIT_EXPECT_NULL(test, refs_wtx_peek(&w->tx, 0x22, &p1));
		KUNIT_EXPECT_NULL(test, refs_wtx_peek(&w->tx, 0x22, &o.root));
		KUNIT_EXPECT_NULL(test, refs_wtx_dirty_node(&w->tx, 0x22, &p1));
		KUNIT_EXPECT_NOT_NULL(test, refs_wtx_dirty_node(&w->tx, 0x500, &p1));
		KUNIT_EXPECT_EQ(test, refs_wtx_slot(&w->tx, 0x22, &p1, key, 16, 0,
						    &p1, false), -EINVAL);

		/* a refused argument leaves the handle open and the set alone */
		KUNIT_EXPECT_EQ(test, refs_wtx_put(&w->tx, NULL, &o.root, &p1), -EINVAL);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_OPEN);
		KUNIT_EXPECT_EQ(test, w->tx.ndirty, 1);

		/* nothing reaches the device before the commit */
		{
			u8 *now = refs_zalloc(w->isz);

			KUNIT_ASSERT_NOT_NULL(test, now);
			wfx_read_all(w, now);
			KUNIT_EXPECT_MEMEQ(test, now, w->img, w->isz);
			refs_free(now);
		}
		refs_wtx_abort(&w->tx);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_ABORTED);
		KUNIT_EXPECT_EQ(test, w->tx.ndirty, 0);
		KUNIT_EXPECT_EQ(test, w->al.naborts, 1);
		wfx_free(w);
	}
}

/* The live slots of the handle, and that they are in key order */
static u32 live_slots(struct kunit *test, const struct refs_wtx *tx)
{
	u32 i, n = 0;
	u64 last = 0;

	for (i = 0; i < tx->nfix; i++) {
		u64 id;

		if (!tx->fix[i].key)
			continue;
		id = refs_le64(tx->fix[i].key + 8);
		KUNIT_EXPECT_GT(test, id, last);
		last = id;
		n++;
	}
	return n;
}

/*
 * The slot index: refs_wtx_slotted() and refs_wtx_unslot() by table and
 * key, a row slotted twice forgotten at once, the array compacted in
 * order when half of it is forgotten, and nfix 0 once nothing is left
 */
static void wtx_slot_index(struct kunit *test)
{
	struct wfx *w = mk(test, 0);
	const u32 n = 160;
	struct refs_object o;
	struct refs_wtx_tbl tbl;
	struct refs_wnode nd;
	struct refs_pageref p1;
	u8 key[16], val[0x30] = {};
	u32 i;
	int j;

	KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o), 0);
	wfx_tbl_of_obj(0x500, &tbl);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &nd), 0);
	for (i = 0; i < n; i++) {
		rb_obj_key(key, 0x1000 + i);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&nd, key, 16, val,
						     sizeof(val), 0), 0);
	}
	KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &nd, &o.root, &p1), 0);
	for (i = 0; i < n; i++) {
		rb_obj_key(key, 0x1000 + i);
		KUNIT_ASSERT_EQ(test, refs_wtx_slot(&w->tx, 0x500, &p1, key, 16,
						    0, &p1, false), 0);
	}
	/* the first row twice */
	rb_obj_key(key, 0x1000);
	KUNIT_ASSERT_EQ(test, refs_wtx_slot(&w->tx, 0x500, &p1, key, 16, 0,
					    &p1, false), 0);
	KUNIT_EXPECT_EQ(test, w->tx.nfix, n + 1);
	KUNIT_EXPECT_TRUE(test, refs_wtx_slotted(&w->tx, 0x500, key, 16));
	KUNIT_EXPECT_FALSE(test, refs_wtx_slotted(&w->tx, 0x501, key, 16));
	KUNIT_EXPECT_FALSE(test, refs_wtx_slotted(&w->tx, 0x500, key, 15));
	rb_obj_key(key, 0x1000 + n);
	KUNIT_EXPECT_FALSE(test, refs_wtx_slotted(&w->tx, 0x500, key, 16));
	/* another table or a missing key forgets nothing */
	rb_obj_key(key, 0x1001);
	refs_wtx_unslot(&w->tx, 0x501, key, 16);
	rb_obj_key(key, 0x1000 + n);
	refs_wtx_unslot(&w->tx, 0x500, key, 16);
	KUNIT_EXPECT_EQ(test, w->tx.nfix, n + 1);
	KUNIT_EXPECT_EQ(test, w->tx.nfix_dead, 0);

	/* the first row: both slots */
	rb_obj_key(key, 0x1000);
	refs_wtx_unslot(&w->tx, 0x500, key, 16);
	KUNIT_EXPECT_FALSE(test, refs_wtx_slotted(&w->tx, 0x500, key, 16));
	KUNIT_EXPECT_EQ(test, w->tx.nfix_dead, 2);
	/* every other row from the top: the array is compacted on the way */
	for (j = n - 1; j > 0; j -= 2) {
		rb_obj_key(key, 0x1000 + j);
		refs_wtx_unslot(&w->tx, 0x500, key, 16);
	}
	KUNIT_EXPECT_LT(test, w->tx.nfix, n + 1);
	KUNIT_EXPECT_EQ(test, live_slots(test, &w->tx), n / 2 - 1);
	KUNIT_EXPECT_EQ(test, w->tx.nfix - w->tx.nfix_dead, n / 2 - 1);
	for (i = 1; i < n; i++) {
		rb_obj_key(key, 0x1000 + i);
		KUNIT_EXPECT_EQ(test, refs_wtx_slotted(&w->tx, 0x500, key, 16),
				i % 2 == 0);
	}
	/* the rest: nothing left, nfix 0 */
	for (i = 2; i < n; i += 2) {
		rb_obj_key(key, 0x1000 + i);
		refs_wtx_unslot(&w->tx, 0x500, key, 16);
	}
	KUNIT_EXPECT_EQ(test, w->tx.nfix, 0);
	KUNIT_EXPECT_EQ(test, w->tx.nfix_dead, 0);
	/* and the index works again after that */
	rb_obj_key(key, 0x1003);
	KUNIT_ASSERT_EQ(test, refs_wtx_slot(&w->tx, 0x500, &p1, key, 16, 0,
					    &p1, false), 0);
	KUNIT_EXPECT_TRUE(test, refs_wtx_slotted(&w->tx, 0x500, key, 16));
	KUNIT_EXPECT_EQ(test, live_slots(test, &w->tx), 1);
	refs_wtx_abort(&w->tx);
	KUNIT_EXPECT_EQ(test, w->tx.nfix, 0);
	KUNIT_EXPECT_FALSE(test, refs_wtx_slotted(&w->tx, 0x500, key, 16));
	wfx_free(w);
}

/* The slots not forgotten, in any order */
static u32 fix_live(const struct refs_wtx *tx)
{
	u32 i, n = 0;

	for (i = 0; i < tx->nfix; i++)
		n += !!tx->fix[i].key;
	return n;
}

/*
 * refs_wtx_unslot_page(): the slots of the rows of one dirty page go, by
 * the page and not by the key, so a row with the same key on another page
 * of the same table keeps its slot (the log replay drops the record pages
 * of a deleted file, spec 041); a page that is not dirty forgets nothing
 */
static void wtx_unslot_page(struct kunit *test)
{
	struct wfx *w = mk(test, 0);
	struct refs_object o;
	struct refs_wtx_tbl tbl;
	struct refs_wnode n1, n2;
	struct refs_pageref p1, p2, other;
	u8 key[16], val[0x30] = {};
	u32 i;

	KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o), 0);
	wfx_tbl_of_obj(0x500, &tbl);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &n1), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &n2), 0);
	for (i = 0; i < 4; i++) {
		rb_obj_key(key, 0x2000 + i);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n1, key, 16, val,
						     sizeof(val), 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n2, key, 16, val,
						     sizeof(val), 0), 0);
	}
	KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n1, &o.root, &p1), 0);
	KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n2, NULL, &p2), 0);
	for (i = 0; i < 4; i++) {
		rb_obj_key(key, 0x2000 + i);
		KUNIT_ASSERT_EQ(test, refs_wtx_slot(&w->tx, 0x500, &p1, key, 16,
						    0, &p2, false), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_slot(&w->tx, 0x500, &p2, key, 16,
						    0, &p1, false), 0);
	}
	KUNIT_EXPECT_EQ(test, fix_live(&w->tx), 8);
	/* a page that is not dirty */
	other = p1;
	other.lcn[0] += 0x1000;
	refs_wtx_unslot_page(&w->tx, 0x500, &other);
	KUNIT_EXPECT_EQ(test, fix_live(&w->tx), 8);
	/* the first page: its four go, the second page's stay */
	refs_wtx_unslot_page(&w->tx, 0x500, &p1);
	KUNIT_EXPECT_EQ(test, fix_live(&w->tx), 4);
	for (i = 0; i < 4; i++) {
		rb_obj_key(key, 0x2000 + i);
		KUNIT_EXPECT_TRUE(test, refs_wtx_slotted(&w->tx, 0x500, key, 16));
	}
	/* the second page: nothing left, nfix 0 */
	refs_wtx_unslot_page(&w->tx, 0x500, &p2);
	KUNIT_EXPECT_EQ(test, w->tx.nfix, 0);
	rb_obj_key(key, 0x2000);
	KUNIT_EXPECT_FALSE(test, refs_wtx_slotted(&w->tx, 0x500, key, 16));
	refs_wtx_abort(&w->tx);
	wfx_free(w);
}

/* A page of two rows */
static void mk_leaf(struct wfx *w, struct refs_wnode *n, u64 a, u64 b)
{
	struct refs_wtx_tbl tbl;
	u64 id[2] = { a, b };
	u32 i;

	wfx_tbl_of_obj(0x500, &tbl);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_init(n, &w->vol->vbr, tbl.table_id,
						 tbl.schema, 0, false, NULL, 0,
						 tbl.cmp, NULL), 0);
	for (i = 0; i < 2; i++) {
		u8 key[16], val[8];

		rb_obj_key(key, id[i]);
		rb_put64(val, rb_tree_val(id[i]));
		KUNIT_ASSERT_EQ(w->test, refs_wnode_add(n, key, 16, val, 8, 0), 0);
	}
}

static void sep_of(u8 *key, u64 id)
{
	rb_obj_key(key, id);
}

/*
 * Rebuild the tree of object 0x500 as three levels over ten rows (the ids
 * 2, 4 ... 20): five leaves, two inner nodes, a root; in one transaction.
 */
static void build_deep(struct wfx *w)
{
	struct refs_wtx_tbl tbl;
	struct refs_object o;
	struct refs_wnode old, leaf, a, b, root;
	struct refs_pageref lref[5], aref, bref, rref;
	const struct refs_vbr *v = &w->vol->vbr;
	u8 sep[16];
	u32 i;

	wfx_tbl_of_obj(0x500, &tbl);
	KUNIT_ASSERT_EQ(w->test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(w->test, refs_obj_lookup(w->vol, 0x500, &o), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &old), 0);
	for (i = 0; i < 5; i++) {
		mk_leaf(w, &leaf, 4 * i + 2, 4 * i + 4);
		KUNIT_ASSERT_EQ(w->test, refs_wtx_put(&w->tx, &leaf, NULL, &lref[i]), 0);
	}
	KUNIT_ASSERT_EQ(w->test, refs_wnode_init(&a, v, tbl.table_id, tbl.schema,
						 1, false, NULL, 0, tbl.cmp, NULL), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_init(&b, v, tbl.table_id, tbl.schema,
						 1, false, NULL, 0, tbl.cmp, NULL), 0);
	for (i = 0; i < 2; i++) {
		sep_of(sep, 4 * i + 4);
		KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&a, sep, 16, &lref[i],
							      false), 0);
	}
	/* the last row of a node that is not the rightmost: the parent's separator */
	sep_of(sep, 12);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&a, sep, 16, &lref[2], true), 0);
	sep_of(sep, 16);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&b, sep, 16, &lref[3], false), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&b, NULL, 0, &lref[4], true), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_put(&w->tx, &a, NULL, &aref), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_put(&w->tx, &b, NULL, &bref), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_init(&root, v, tbl.table_id, tbl.schema,
						 2, true, old.tsa, old.tsa_len,
						 tbl.cmp, NULL), 0);
	root.vol_value = old.vol_value;
	root.pages_below = 7;
	root.tree_rows = 10;
	sep_of(sep, 12);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&root, sep, 16, &aref, false), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add_child(&root, NULL, 0, &bref, true), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_put(&w->tx, &root, &o.root, &rref), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_obj_root(&w->tx, 0x500, &rref), 0);
	wfx_touch_required(w);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_commit(&w->tx, true), 0);
	refs_wnode_release(&old);
}

/* One row into the leaf holding id 5 of a tree of any depth, in one transaction */
static void edit_leaf(struct wfx *w, u32 *depth_out)
{
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_object o;
	struct refs_wnode leaf;
	struct refs_wnode *rn;
	struct refs_pageref root;
	u8 key[16], val[8];
	u32 depth;

	steps = kunit_kzalloc(w->test, REFS_MAX_DEPTH * sizeof(*steps), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(w->test, steps);
	wfx_tbl_of_obj(0x500, &tbl);
	KUNIT_ASSERT_EQ(w->test, wfx_begin(w), 0);
	wfx_obj_path(w, 0x500, 5, &o, steps, &depth);
	*depth_out = depth;
	KUNIT_ASSERT_EQ(w->test, refs_wtx_load(&w->tx, &tbl, &steps[depth - 1].ref,
					       depth == 1, &leaf), 0);
	rb_obj_key(key, 5);
	rb_put64(val, rb_tree_val(5));
	KUNIT_ASSERT_EQ(w->test, refs_wnode_add(&leaf, key, 16, val, 8, 0), 0);
	if (depth == 1)
		leaf.tree_rows++;
	KUNIT_ASSERT_EQ(w->test, refs_wtx_cow(&w->tx, &tbl, steps, depth, &leaf,
					      &root), 0);
	if (depth > 1) {
		/* the root's row counter, as the tree writer keeps it (spec 032) */
		rn = refs_wtx_dirty_node(&w->tx, 0x500, &steps[0].ref);
		KUNIT_ASSERT_NOT_NULL(w->test, rn);
		rn->tree_rows++;
	}
	/* one new page per level, and nothing else of the tree */
	KUNIT_EXPECT_EQ(w->test, w->tx.ndirty, depth);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_obj_root(&w->tx, 0x500, &root), 0);
	wfx_touch_required(w);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_commit(&w->tx, true), 0);
}

/* T019: leaf in a one-level tree, two levels, three levels */
static void wtx_cow_levels(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		struct refs_object before, after;
		u32 depth;
		u64 np;

		/* one level: the root leaf is the leaf */
		edit_leaf(w, &depth);
		KUNIT_EXPECT_EQ(test, depth, 1);
		wfx_close(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, wfx_obj_rows(w, 0x500), 3);
		wfx_free(w);

		/* two levels, then one row into a leaf of it */
		w = mk(test, l);
		wfx_tx_standard(w, WFX_TX_SPLIT);
		wfx_close(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, obj_level(w, 0x500, &np), 2);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &before), 0);
		edit_leaf(w, &depth);
		KUNIT_EXPECT_EQ(test, depth, 2);
		wfx_close(w);
		wfx_open(w);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &after), 0);
		KUNIT_EXPECT_EQ(test, wfx_obj_rows(w, 0x500), 3);
		/* the whole path above the leaf is new places */
		KUNIT_EXPECT_NE(test, before.root.lcn[0], after.root.lcn[0]);
		KUNIT_EXPECT_EQ(test, obj_level(w, 0x500, &np), 2);
		KUNIT_EXPECT_EQ(test, np, 3);
		wfx_check_trees(w, refs_wckpt_required(w->bp.minor), 0x500, 0);
		wfx_free(w);

		/* three levels, and one row into a leaf of it */
		w = mk(test, l);
		build_deep(w);
		wfx_close(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, obj_level(w, 0x500, &np), 3);
		KUNIT_EXPECT_EQ(test, np, 8);
		KUNIT_EXPECT_EQ(test, wfx_obj_rows(w, 0x500), 10);
		wfx_check_trees(w, refs_wckpt_required(w->bp.minor), 0x500, 0);
		edit_leaf(w, &depth);
		KUNIT_EXPECT_EQ(test, depth, 3);
		wfx_close(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, wfx_obj_rows(w, 0x500), 11);
		KUNIT_EXPECT_EQ(test, obj_level(w, 0x500, &np), 3);
		KUNIT_EXPECT_EQ(test, np, 8);
		wfx_check_trees(w, refs_wckpt_required(w->bp.minor), 0x500, 0);
		wfx_free(w);
	}
}

/* T020: the test-only splitter: one page becomes a root and two leaves */
static void wtx_split(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		u64 pages;

		wfx_tx_standard(w, WFX_TX_SPLIT);
		wfx_close(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, obj_level(w, 0x500, &pages), 2);
		KUNIT_EXPECT_EQ(test, pages, 3);
		KUNIT_EXPECT_EQ(test, wfx_obj_rows(w, 0x500), 2);
		wfx_check_trees(w, refs_wckpt_required(w->bp.minor), 0x500, 0);
		wfx_free(w);
	}
}

/* T021: the roots a version lets a transaction change */
static void wtx_roots(struct kunit *test)
{
	static const u32 expect[3] = {
		/* 3.4: 0, 1, 2, 4, 5, 6 (shared counts, F-WR-046), 7, 8, 12 */
		0x1 | 0x2 | 0x4 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x1000,
		/* 3.7 and 3.14: 7, 8, 12 with data states (F-WR-100) */
		0x1 | 0x2 | 0x4 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x1000,
		/* 3.14 also 10: released compressed clusters (F-WR-083 (1)) */
		0x1 | 0x2 | 0x4 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x400 |
		0x1000,
	};
	int l;

	for (l = 0; l < 3; l++) {
		struct wfx *w = mk(test, l);
		u32 i, allowed = 0;

		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
			int ret = refs_wtx_set_root(&w->tx, i,
						    &w->tx.base.roots[i]);

			if (!ret)
				allowed |= REFS_WCKPT_ROOT(i);
			else
				KUNIT_EXPECT_EQ(test, ret, -EINVAL);
		}
		KUNIT_EXPECT_EQ(test, allowed, expect[l]);
		KUNIT_EXPECT_EQ(test, w->tx.changed, expect[l]);
		KUNIT_EXPECT_EQ(test, refs_wckpt_required(w->bp.minor),
				l == 0 ? 0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x100 | 0x1000 :
					 0x1 | 0x2 | 0x4 | 0x20);
		/* an index outside the list, a bad reference */
		KUNIT_EXPECT_EQ(test, refs_wtx_set_root(&w->tx, 13,
							&w->tx.base.roots[0]), -EINVAL);
		{
			struct refs_pageref bad = w->tx.base.roots[0];

			bad.csum_type = REFS_CSUM_CRC32C;
			KUNIT_EXPECT_EQ(test, refs_wtx_set_root(&w->tx, 0, &bad),
					-EINVAL);
			bad = w->tx.base.roots[0];
			bad.lcn[1] = 0;
			KUNIT_EXPECT_EQ(test, refs_wtx_set_root(&w->tx, 0, &bad),
					w->bp.cluster_size == 4096 ? -EINVAL : 0);
		}
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_OPEN);
		wfx_free(w);
	}
}

/* The commit refuses a set of roots F-WR-022 does not allow: nothing is written */
static void wtx_commit_checks(struct kunit *test)
{
	int l, k;

	for (l = 0; l < 3; l++) {
		for (k = 0; k < 3; k++) {
			struct wfx *w = mk(test, l);
			u8 *now = refs_zalloc(w->isz);

			KUNIT_ASSERT_NOT_NULL(test, now);
			KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			if (k == 0) {
				/* a page changed and no root set */
				struct refs_wtx_tbl t;
				struct refs_wnode n;
				struct refs_pageref old = *refs_wtx_root(&w->tx, 1);

				KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(1, &t), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &t, &old, true,
								    &n), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n, &old, NULL), 0);
			} else if (k == 1) {
				/* only one of the object table pair */
				wfx_touch_root(w, REFS_ROOT_OBJECT);
				wfx_touch_root(w, REFS_ROOT_ALLOC_MEDIUM);
				wfx_touch_root(w, REFS_ROOT_ALLOC_CONTAINER);
			} else {
				/* every root but one of the allocators */
				wfx_touch_root(w, REFS_ROOT_OBJECT);
				wfx_touch_root(w, REFS_ROOT_OBJECT2);
				wfx_touch_root(w, REFS_ROOT_ALLOC_MEDIUM);
			}
			KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EINVAL);
			KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
			KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EIO);
			/* the checks come before the first page is written */
			wfx_read_all(w, now);
			KUNIT_EXPECT_MEMEQ(test, now, w->img, w->isz);
			refs_free(now);
			KUNIT_EXPECT_EQ(test, refs_memdev_flushes(w->mem), 0);
			wfx_free(w);
		}
	}
}

/* T022: an object's root reference in both copies of the object table */
static void wtx_obj_row(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		struct refs_object before, after, other;
		struct refs_pageref bogus;
		struct refs_ckpt ck0;

		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &before), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x530, &other), 0);
		ck0 = w->vol->ck;
		wfx_tx_standard(w, WFX_TX_ROWS);
		wfx_close(w);
		wfx_open(w);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &after), 0);
		/* the lookup by ID returns the new root; the other rows are the old ones */
		KUNIT_EXPECT_NE(test, after.root.lcn[0], before.root.lcn[0]);
		KUNIT_EXPECT_NE(test, after.root.digest, before.root.digest);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x530, &after), 0);
		KUNIT_EXPECT_EQ(test, after.root.lcn[0], other.root.lcn[0]);
		KUNIT_EXPECT_EQ(test, after.root.digest, other.root.digest);
		/* both copies of the object table are new pages (roots 0 and 5) */
		KUNIT_EXPECT_NE(test, w->vol->ck.roots[REFS_ROOT_OBJECT].lcn[0],
				ck0.roots[REFS_ROOT_OBJECT].lcn[0]);
		KUNIT_EXPECT_NE(test, w->vol->ck.roots[REFS_ROOT_OBJECT2].lcn[0],
				ck0.roots[REFS_ROOT_OBJECT2].lcn[0]);
		KUNIT_EXPECT_NE(test, w->vol->ck.roots[REFS_ROOT_OBJECT].lcn[0],
				w->vol->ck.roots[REFS_ROOT_OBJECT2].lcn[0]);

		/* an object that is not there: refused, the handle stays open */
		bogus = after.root;
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_EXPECT_EQ(test, refs_wtx_obj_root(&w->tx, 0x999, &bogus), -ENOENT);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_OPEN);
		KUNIT_EXPECT_EQ(test, w->tx.ndirty, 0);
		wfx_free(w);
	}
}

/* The real place of a global root in the newest checkpoint on the device */
static u64 real_of_root(struct wfx *w, unsigned int idx)
{
	struct refs_ckpt *ck = kunit_kzalloc(w->test, sizeof(*ck), GFP_KERNEL);
	u64 lcn;

	KUNIT_ASSERT_NOT_NULL(w->test, ck);
	KUNIT_ASSERT_EQ(w->test, refs_ckpt_read(w->dev, &w->vol->vbr, &w->vol->sb,
						ck), 0);
	KUNIT_ASSERT_EQ(w->test, refs_vlcn_to_lcn(&w->vol->cmap,
						  ck->roots[idx].lcn[0], &lcn), 0);
	return lcn;
}

/* T023: old places go to the allocator at once, come back two checkpoints later */
static void wtx_freed_reuse(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		u64 p;
		u32 i;

		/* transaction 1: root 1 gets a new place P */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		wfx_touch_required(w);
		KUNIT_EXPECT_EQ(test, w->tx.nfreed, w->al.nfree);
		KUNIT_EXPECT_GT(test, w->tx.nfreed, 0);
		for (i = 0; i < w->tx.nfreed; i++)
			KUNIT_EXPECT_EQ(test, w->tx.freed[i].n,
					w->vol->vbr.clusters_per_page);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		p = real_of_root(w, REFS_ROOT_ALLOC_MEDIUM);
		KUNIT_EXPECT_TRUE(test, w->al.cur.used[p]);

		/* transaction 2 frees P: held at once, and while checkpoint 1 is the fallback */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_EXPECT_FALSE(test, wfx_free_at(w, p));
		KUNIT_EXPECT_FALSE(test, w->al.cur.used[p]);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		KUNIT_EXPECT_FALSE(test, wfx_free_at(w, p));

		/* transaction 3 takes places, P is not among them */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_EXPECT_FALSE(test, w->al.cur.used[p]);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		/* checkpoint 3 is durable: the hold on P is gone */
		KUNIT_EXPECT_TRUE(test, wfx_free_at(w, p));

		/* transaction 4: the places of checkpoint 1 come back, P with them */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_EXPECT_TRUE(test, w->al.cur.used[p]);
		wfx_free(w);
	}
}

/* T024: a failure is final; abort tells the allocator and writes nothing */
static void wtx_failed_abort(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		u8 *now = refs_zalloc(w->isz);
		struct refs_object o;
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref p;
		u32 ntake;

		KUNIT_ASSERT_NOT_NULL(test, now);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o), 0);
		wfx_tbl_of_obj(0x500, &tbl);
		KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &n), 0);
		/* no space left: the put fails and the handle with it */
		w->al.fail_take = w->al.ntake + 1;
		KUNIT_EXPECT_EQ(test, refs_wtx_put(&w->tx, &n, &o.root, &p), -ENOSPC);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
		/* the node is still the caller's */
		KUNIT_EXPECT_EQ(test, n.nrows, 2);
		ntake = w->al.ntake;
		/* every call after a failure is -EIO and does nothing */
		w->al.fail_take = 0;
		KUNIT_EXPECT_EQ(test, refs_wtx_put(&w->tx, &n, &o.root, &p), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_set_root(&w->tx, 1, &w->tx.base.roots[1]),
				-EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_obj_root(&w->tx, 0x500, &o.root), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_drop(&w->tx, 0x500, &o.root), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_flush(&w->tx), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_next(&w->tx), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root, true, &n), -EIO);
		KUNIT_EXPECT_EQ(test, w->al.ntake, ntake);
		wfx_read_all(w, now);
		KUNIT_EXPECT_MEMEQ(test, now, w->img, w->isz);
		refs_free(now);
		KUNIT_EXPECT_EQ(test, refs_memdev_flushes(w->mem), 0);
		refs_wnode_release(&n);
		/* abort works, tells the allocator once, and the state stays failed */
		refs_wtx_abort(&w->tx);
		KUNIT_EXPECT_EQ(test, w->al.naborts, 1);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
		KUNIT_EXPECT_EQ(test, refs_wtx_next(&w->tx), -EIO);
		wfx_free(w);

		/* an aborted handle is reusable: the allocator is back, a commit works */
		w = mk(test, l);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		wfx_touch_required(w);
		KUNIT_EXPECT_GT(test, w->al.ntake, 0);
		refs_wtx_abort(&w->tx);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_ABORTED);
		KUNIT_EXPECT_EQ(test, w->al.cur.nheld, 0);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EINVAL);
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		wfx_free(w);
	}
}

/* The checkpoint a commit left the newest on the device */
static u64 newest_clock(struct wfx *w)
{
	struct refs_ckpt *ck = kunit_kzalloc(w->test, sizeof(*ck), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(w->test, ck);
	KUNIT_ASSERT_EQ(w->test, refs_ckpt_read(w->dev, &w->vol->vbr, &w->vol->sb,
						ck), 0);
	return ck->clock;
}

/* Nothing changed: the commit succeeds and writes no checkpoint */
static void wtx_noop_commit(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		u8 *now = refs_zalloc(w->isz);
		u32 flushes;

		KUNIT_ASSERT_NOT_NULL(test, now);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, false), 0);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_COMMITTED);
		wfx_read_all(w, now);
		KUNIT_EXPECT_MEMEQ(test, now, w->img, w->isz);
		refs_free(now);
		KUNIT_EXPECT_EQ(test, refs_memdev_flushes(w->mem), 0);
		/* an fsync with nothing dirty flushes what an earlier commit left */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		KUNIT_EXPECT_EQ(test, refs_memdev_flushes(w->mem), 1);
		KUNIT_EXPECT_EQ(test, w->al.ndurable, 0);
		/* the handle goes on: a real commit after it */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		KUNIT_EXPECT_EQ(test, newest_clock(w), RB_CKPT_CLOCK1 + 1);
		/* and an fsync after it with nothing dirty flushes nothing new */
		flushes = refs_memdev_flushes(w->mem);
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		KUNIT_EXPECT_EQ(test, refs_memdev_flushes(w->mem), flushes);
		wfx_free(w);
	}
}

/* The object table is edited and given a new root, then an object row goes in */
static void wtx_obj_under_set_root(struct kunit *test)
{
	static const u64 ids[] = { 3, 4 };
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		struct refs_wtx_tbl tbl;
		struct refs_pageref old, nroot;
		struct refs_object o;
		u32 rows;

		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		/* copy 0 of the object table split to two levels, set as the root */
		KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(REFS_ROOT_OBJECT, &tbl), 0);
		old = *refs_wtx_root(&w->tx, REFS_ROOT_OBJECT);
		wfx_split(w, &tbl, &old, &nroot);
		KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&w->tx, REFS_ROOT_OBJECT,
							&nroot), 0);
		/* now an object's table changes: its row is under pages that are not on disk */
		wfx_add_rows(w, 0x500, ids, ARRAY_SIZE(ids));
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_OPEN);
		wfx_touch_required(w);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		wfx_close(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, wfx_obj_rows(w, 0x500), 4);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o), 0);
		KUNIT_EXPECT_EQ(test, wfx_walk(w->vol, 0x500, &rows), 0);
		KUNIT_EXPECT_EQ(test, rows, 4);
		/* copy 0 is two levels, copy 5 one page, and they hold the same rows */
		KUNIT_EXPECT_EQ(test, w->vol->ck.roots[REFS_ROOT_OBJECT].lcn[0] !=
				      w->vol->ck.roots[REFS_ROOT_OBJECT2].lcn[0], true);
		wfx_check_trees(w, refs_wckpt_required(w->bp.minor), 0x500, 0);
		wfx_free(w);
	}
}

/* A reference to a place this transaction gave back fails the commit */
static void wtx_dropped_refs(struct kunit *test)
{
	int l, k;

	for (l = 0; l < NLAYOUT; l++) {
		for (k = 0; k < 4; k++) {
			struct wfx *w = wfx_make(test, l);
			struct refs_tree_step *steps;
			struct refs_wtx_tbl tbl;
			struct refs_object o;
			struct refs_wnode n;
			struct refs_pageref nr;
			u32 depth;

			steps = kunit_kzalloc(test, REFS_MAX_DEPTH * sizeof(*steps),
					      GFP_KERNEL);
			KUNIT_ASSERT_NOT_NULL(test, steps);
			wfx_mem(w);
			wfx_open(w);
			if (k == 0) {
				/* the object's table has a root over two leaves */
				wfx_tx_standard(w, WFX_TX_SPLIT);
				wfx_close(w);
				wfx_open(w);
			}
			KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			wfx_tbl_of_obj(0x500, &tbl);
			if (k == 0) {
				/* a leaf dropped, the root still names it */
				wfx_obj_path(w, 0x500, 1, &o, steps, &depth);
				KUNIT_ASSERT_EQ(test, depth, 2);
				KUNIT_ASSERT_EQ(test, refs_wtx_drop(&w->tx, 0x500,
								    &steps[1].ref), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &o.root,
								    true, &n), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n, &o.root,
								   &nr), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_obj_root(&w->tx, 0x500, &nr),
						0);
			} else if (k == 1) {
				/* an object row names the page that was dropped */
				KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x530, &o), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_drop(&w->tx, 0x530, &o.root), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_obj_root(&w->tx, 0x530,
									&o.root), 0);
			} else if (k == 3) {
				/*
				 * a root the transaction leaves alone names the
				 * page that was dropped (A5)
				 */
				u32 need = refs_wckpt_required(w->vol->vbr.minor);
				unsigned int i = 0;

				while (i < REFS_CKPT_ROOT_COUNT &&
				       (need & REFS_WCKPT_ROOT(i)))
					i++;
				KUNIT_ASSERT_TRUE(test, i < REFS_CKPT_ROOT_COUNT);
				KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(i, &tbl), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_drop(&w->tx, tbl.table_id,
								    &w->tx.base.roots[i]), 0);
			} else {
				/* a global root names the page that was dropped */
				KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(1, &tbl), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_drop(&w->tx, tbl.table_id,
								    &w->tx.base.roots[1]), 0);
				KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&w->tx, 1,
									&w->tx.base.roots[1]), 0);
			}
			wfx_touch_required(w);
			KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EINVAL);
			KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
			/* no checkpoint was written */
			KUNIT_EXPECT_EQ(test, newest_clock(w),
					k == 0 ? RB_CKPT_CLOCK1 + 1 : RB_CKPT_CLOCK1);
			wfx_free(w);
		}
	}
}

/* Only one copy of the object table edited: the commit refuses */
static void wtx_pair_content(struct kunit *test)
{
	int l, k;

	for (l = 0; l < NLAYOUT; l++) {
		for (k = 0; k < 2; k++) {
			struct wfx *w = mk(test, l);
			struct refs_wtx_tbl tbl;
			struct refs_wnode n;
			struct refs_pageref old, nr;
			unsigned int idx = k ? REFS_ROOT_CONTAINER : REFS_ROOT_OBJECT;
			unsigned int oth = k ? REFS_ROOT_CONTAINER2 : REFS_ROOT_OBJECT2;
			u8 *now = refs_zalloc(w->isz);

			if (k && w->bp.minor != 4) {
				refs_free(now);
				wfx_free(w);
				continue;
			}
			KUNIT_ASSERT_NOT_NULL(test, now);
			KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			/* a value changes in copy one only; the other copy is rewritten as it is */
			KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(idx, &tbl), 0);
			old = *refs_wtx_root(&w->tx, idx);
			KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &old, true, &n), 0);
			KUNIT_ASSERT_TRUE(test, n.nrows > 0);
			n.rows[0].val[n.rows[0].val_len - 1] ^= 0x5a;
			KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n, &old, &nr), 0);
			KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&w->tx, idx, &nr), 0);
			wfx_touch_root(w, oth);
			wfx_touch_required(w);
			KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EINVAL);
			wfx_read_all(w, now);
			KUNIT_EXPECT_MEMEQ(test, now, w->img, w->isz);
			refs_free(now);
			wfx_free(w);
		}
	}
}

/*
 * The container table copies may differ in the status bits 0x2000 and
 * 0x4000 of a row Windows converted in root 7 alone (F-CONT-015, upgraded
 * 3.4 volumes): the commit takes a leaf with such a row; any other bit of
 * the word still differing refuses
 */
static void wtx_pair_status(struct kunit *test)
{
	static const u32 bits[] = { 0x4000, 0x2000, 0x1 };
	int l;
	u32 k;

	for (l = 0; l < NLAYOUT; l++) {
		for (k = 0; k < ARRAY_SIZE(bits); k++) {
			struct wfx *w = mk(test, l);
			struct refs_wtx_tbl tbl;
			struct refs_wnode n;
			struct refs_pageref old, nr;
			u8 *v;

			if (w->bp.minor != 4) {
				wfx_free(w);
				continue;
			}
			KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			KUNIT_ASSERT_EQ(test,
					refs_wtx_global_tbl(REFS_ROOT_CONTAINER, &tbl), 0);
			old = *refs_wtx_root(&w->tx, REFS_ROOT_CONTAINER);
			KUNIT_ASSERT_EQ(test, refs_wtx_load(&w->tx, &tbl, &old, true, &n), 0);
			KUNIT_ASSERT_TRUE(test, n.nrows > 0);
			KUNIT_ASSERT_TRUE(test, n.rows[0].val_len >= REFS_CONT_FLAGS_OFF + 4);
			v = n.rows[0].val + REFS_CONT_FLAGS_OFF;
			refs_put_le32(v, refs_le32(v) ^ bits[k]);
			KUNIT_ASSERT_EQ(test, refs_wtx_put(&w->tx, &n, &old, &nr), 0);
			KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&w->tx, REFS_ROOT_CONTAINER,
								&nr), 0);
			wfx_touch_root(w, REFS_ROOT_CONTAINER2);
			wfx_touch_required(w);
			KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true),
					bits[k] == 0x1 ? -EINVAL : 0);
			wfx_free(w);
		}
	}
}

/* T016: the interface with the bump allocator of the tests, through a commit */
static void wtx_bump_allocator(struct kunit *test)
{
	struct wfx *w = mk(test, 2);
	struct refs_wbump b;
	/* on the heap: the handle grew with spec 041 (log_pos); sparse frame size */
	struct refs_wtx *tx = kunit_kzalloc(test, sizeof(*tx), GFP_KERNEL);
	struct refs_wtx_tbl tbl;
	struct refs_wnode n;
	struct refs_pageref old, nw;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, tx);
	wbump_init(&b, RB_CONT4_START, RB_CONT4_START + 64, RB_CONT4_VDELTA);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &w->vol->pc, &w->vol->cmap,
					     &w->vol->sb, &refs_wbump_ops, &b, NULL), 0);
	/* the roots every step changes, each as a new place from the bump allocator */
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		if (!(refs_wckpt_required(14) & REFS_WCKPT_ROOT(i)))
			continue;
		KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(i, &tbl), 0);
		old = tx->base.roots[i];
		KUNIT_ASSERT_EQ(test, refs_wtx_load(tx, &tbl, &old, true, &n), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_put(tx, &n, &old, &nw), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_set_root(tx, i, &nw), 0);
	}
	KUNIT_EXPECT_EQ(test, b.next, RB_CONT4_START + 4 * 4);
	KUNIT_EXPECT_EQ(test, b.nfree, 4);
	KUNIT_ASSERT_EQ(test, refs_wtx_commit(tx, true), 0);
	KUNIT_EXPECT_EQ(test, b.nsettle, 1);
	KUNIT_EXPECT_EQ(test, b.clock, RB_CKPT_CLOCK1 + 1);
	refs_wtx_release(tx);
	wfx_free(w);
}

/* The control block hook of wtx_new_log(): the checkpoint it runs before */
struct nl_ctl {
	struct wfx *w;
	u32 calls;
	u64 lsn;
	u64 clock;
};

static int nl_ctl_cb(void *ctx, u64 lsn)
{
	struct nl_ctl *c = ctx;

	c->calls++;
	c->lsn = lsn;
	c->clock = newest_clock(c->w);
	return 0;
}

static u64 newest_log_pos(struct wfx *w)
{
	struct refs_ckpt *ck = kunit_kzalloc(w->test, sizeof(*ck), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(w->test, ck);
	KUNIT_ASSERT_EQ(w->test, refs_ckpt_read(w->dev, &w->vol->vbr, &w->vol->sb,
						ck), 0);
	return ck->log_lsn;
}

/*
 * A new log's position without a replay (the test tools' Q-119 images,
 * struct refs_wsess @test_ctl): above the base's or refused at the begin;
 * the hook runs after the pages and before the first checkpoint, which
 * carries the position; later checkpoints and the dismount keep it
 */
static void wtx_new_log(struct kunit *test)
{
	const u64 pos = WFX_LOG_POS + (1ULL << 32);
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct wfx *w = mk(test, l);
		struct nl_ctl c = { .w = w };

		w->opts.log_pos = WFX_LOG_POS;
		KUNIT_EXPECT_EQ(test, wfx_begin(w), -EINVAL);
		w->opts.log_pos = pos;
		w->opts.ctl = nl_ctl_cb;
		w->opts.ctl_ctx = &c;
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		wfx_touch_required(w);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		KUNIT_EXPECT_EQ(test, c.calls, 1);
		KUNIT_EXPECT_EQ(test, c.lsn, WFX_LOG_POS);
		KUNIT_EXPECT_EQ(test, c.clock, RB_CKPT_CLOCK1);
		KUNIT_EXPECT_EQ(test, newest_clock(w), RB_CKPT_CLOCK1 + 1);
		KUNIT_EXPECT_EQ(test, newest_log_pos(w), pos);
		/* the next commit and the dismount keep it */
		KUNIT_ASSERT_EQ(test, wfx_next(w), 0);
		wfx_touch_required(w);
		KUNIT_ASSERT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		KUNIT_EXPECT_EQ(test, newest_log_pos(w), pos);
		KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, NULL), 0);
		KUNIT_EXPECT_EQ(test, newest_clock(w), RB_CKPT_CLOCK1 + 4);
		KUNIT_EXPECT_EQ(test, newest_log_pos(w), pos);
		wfx_free(w);
	}
}

static struct kunit_case refs_wtx_test_cases[] = {
	KUNIT_CASE(wtx_commit_layouts),
	KUNIT_CASE(wtx_begin_refusals),
	KUNIT_CASE(wtx_dirty_set),
	KUNIT_CASE(wtx_cow_levels),
	KUNIT_CASE(wtx_split),
	KUNIT_CASE(wtx_roots),
	KUNIT_CASE(wtx_commit_checks),
	KUNIT_CASE(wtx_obj_row),
	KUNIT_CASE(wtx_freed_reuse),
	KUNIT_CASE(wtx_failed_abort),
	KUNIT_CASE(wtx_noop_commit),
	KUNIT_CASE(wtx_obj_under_set_root),
	KUNIT_CASE(wtx_dropped_refs),
	KUNIT_CASE(wtx_pair_content),
	KUNIT_CASE(wtx_pair_status),
	KUNIT_CASE(wtx_bump_allocator),
	KUNIT_CASE(wtx_slot_index),
	KUNIT_CASE(wtx_unslot_page),
	KUNIT_CASE(wtx_new_log),
	{}
};

static struct kunit_suite refs_wtx_test_suite = {
	.name = "refs_wtx",
	.test_cases = refs_wtx_test_cases,
};

kunit_test_suite(refs_wtx_test_suite);
