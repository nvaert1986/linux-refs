/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wobj_fix.h - helpers of the spec 033 volume tests: a builder volume
 * with a writable device (with the namespace directories on request), a
 * commit that also touches the roots F-WR-022 wants, and row counts. Test
 * code only; the data is invented.
 */
#ifndef REFS_TEST_WOBJ_FIX_H
#define REFS_TEST_WOBJ_FIX_H

#include <kunit/test.h>

#include "../refs_wobj.h"
#include "refs_wfix.h"

/* A fixture volume, with the namespace directories when @ns */
static inline struct wfx *make_vol(struct kunit *test, int layout, bool ns)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = ns,
				 .ns_dirs = ns };
	struct wfx *w = kunit_kzalloc(test, sizeof(*w), GFP_KERNEL);
	u32 cs, c;

	KUNIT_ASSERT_NOT_NULL(test, w);
	w->test = test;
	w->bp = rb_layouts[layout];
	if (w->bp.cluster_size == 4096)
		w->bp.clusters = RB_BIG_CLUSTERS;
	cs = w->bp.cluster_size;
	w->img = rb_volume_ex(&w->bp, &o);
	KUNIT_ASSERT_NOT_NULL(test, w->img);
	w->isz = rb_bytes(&w->bp);
	for (c = 0; c < 2; c++) {
		u8 *ck = w->img + (c ? RB_CKPT_LCN1 : RB_CKPT_LCN0) * (u64)cs;

		rb_put64(ck + REFS_CKPT_LOG_LSN_OFF, WFX_LOG_POS);
		rb_ckpt_fix_csum(ck, cs);
	}
	if (cs == 65536 && w->bp.minor != 14)
		w->opts.flags = REFS_WTX_FORMAT;
	wfx_alloc_init(w);
	if (ns) {
		/* the namespace volume builds into the ranges the fixture frees */
		u32 r;
		u64 l;

		for (r = 0; r < w->al.nar; r++) {
			for (l = w->al.start[r]; l < w->al.end[r]; l++) {
				u64 off = l * cs;
				u32 k;

				for (k = 0; k < cs && !w->img[off + k]; k++)
					;
				if (k < cs)
					w->al.cur.used[l] = 1;
			}
		}
		wfx_alloc_mark(&w->al);
	}
	wfx_mem(w);
	wfx_open(w);
	return w;
}

static inline void reopen(struct wfx *w)
{
	wfx_close(w);
	wfx_open(w);
}

/* Commit the open transaction (the roots F-WR-022 wants too) and reopen */
static inline void finish(struct wfx *w)
{
	wfx_touch_required(w);
	KUNIT_ASSERT_EQ(w->test, refs_wtx_commit(&w->tx, true), 0);
	reopen(w);
}

static inline int count_cb(void *ctx, const struct refs_row *row)
{
	return 0;
}

static inline u32 count_tree(struct wfx *w, unsigned int idx)
{
	const struct refs_global_root *g = &refs_global_roots[idx];
	struct refs_wtx_tbl tbl;
	struct refs_tree_info info = {};
	struct refs_tree t = {};

	refs_wtx_global_tbl(idx, &tbl);
	t.pc = &w->vol->pc;
	t.cmap = g->real ? NULL : &w->vol->cmap;
	t.root = &w->vol->ck.roots[idx];
	t.table_id = g->table_id;
	t.cmp = tbl.cmp;
	KUNIT_ASSERT_EQ(w->test, refs_tree_iter(&t, count_cb, NULL, &info), 0);
	return info.rows;
}

/* The ID source of a volume as the committed checkpoint has it */
static inline int vol_ids(struct refs_volume *vol, struct refs_wids *ids)
{
	return refs_wids_open(ids, &vol->pc, &vol->cmap,
			      &vol->ck.roots[REFS_ROOT_OBJECT],
			      &vol->ck.roots[REFS_ROOT_OBJECT2]);
}

/* The fields of the object table root @idx of a volume */
static inline int vol_fields(struct refs_volume *vol, unsigned int idx,
			     struct refs_wobjroot *f)
{
	return refs_wobjroot_read(&vol->pc, &vol->cmap, &vol->ck.roots[idx],
				  refs_global_roots[idx].table_id, f);
}

/* The three fields of the committed volume's object table root @idx */
static inline int root_fields(struct wfx *w, unsigned int idx,
			      struct refs_wobjroot *f)
{
	return refs_wobjroot_read(&w->vol->pc, &w->vol->cmap,
				  &w->vol->ck.roots[idx],
				  refs_global_roots[idx].table_id, f);
}

/* Level of the root page of a committed global table (0: a leaf) */
static inline u32 root_level(struct wfx *w, unsigned int idx)
{
	struct refs_page *pg;
	u32 level;

	KUNIT_ASSERT_EQ(w->test, refs_page_read(&w->vol->pc, &w->vol->cmap,
						&w->vol->ck.roots[idx],
						refs_global_roots[idx].table_id,
						REFS_PAGE_ROOT, &pg), 0);
	level = pg->level;
	refs_page_put(pg);
	return level;
}

static inline void verify_pair(struct wfx *w)
{
	KUNIT_EXPECT_EQ(w->test,
			refs_wobj_verify_pair(&w->vol->pc, &w->vol->cmap,
					      &w->vol->ck.roots[REFS_ROOT_OBJECT],
					      &w->vol->ck.roots[REFS_ROOT_OBJECT2]),
			0);
}

/*
 * Seed a builder volume the way a Windows volume has it (the builder writes
 * none of the fields): +0x78 = 1, +0x88 = 0x700 on both object table roots,
 * and the root directory's row 0x600, in one transaction that is committed.
 * Returns the root reference the new rows of the tests use.
 */
static inline struct refs_pageref seed_roots(struct wfx *w)
{
	struct refs_wobj_tx *o = kunit_kzalloc(w->test, sizeof(*o), GFP_KERNEL);
	const struct refs_wobj_policy *p;
	struct refs_wobjrow r = { .id = 0x600, .lsn = 0x10, .has_payload = true,
				  .payload = 1 };
	struct refs_object ob;
	u8 val[256];
	u32 len, i;

	KUNIT_ASSERT_NOT_NULL(w->test, o);
	KUNIT_ASSERT_EQ(w->test, refs_wobj_policy_get(w->vol->vbr.minor, &p), 0);
	KUNIT_ASSERT_EQ(w->test, refs_obj_lookup(w->vol, 0x500, &ob), 0);
	r.root = ob.root;
	KUNIT_ASSERT_EQ(w->test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wobj_open(o, &w->tx), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wobj_build(p, &r, val, sizeof(val), &len), 0);
	for (i = 0; i < 2; i++) {
		o->c[i].hook.set_one = true;
		o->c[i].hook.one = p->root_fields ? 1 : 0;
		o->c[i].hook.set_last = true;
		o->c[i].hook.last_id = p->root_fields ? 0x700 : 0;
	}
	KUNIT_ASSERT_EQ(w->test, refs_wobj_apply(o, REFS_WOBJ_INSERT, 0x600, val,
						 len, 0), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wobj_close(o), 0);
	finish(w);
	return ob.root;
}

#endif /* REFS_TEST_WOBJ_FIX_H */
