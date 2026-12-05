// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtree_test.c - KUnit tests for the B+ tree writer's path from the
 * reader, the inner rows and the root counters (spec 032 T006, T013,
 * T014). Trees are built by hand from nodes and the page builder and read
 * back by the reader. Keys and values are invented.
 */
#include <kunit/test.h>

#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_ns.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wsplit.h"
#include "../refs_wpolicy.h"
#include "../refs_wtree.h"
#include "refs_build.h"
#include "refs_overlay.h"
#include "refs_wchk.h"

#define TID	0x22
#define NLAY	6

static const struct refs_bparams b4 = { 14, 4096, 192 };
static const struct refs_bparams b64 = { 14, 65536, 48 };

static int count_row(void *ctx, const struct refs_row *row)
{
	u64 *n = ctx;

	if (n)
		(*n)++;
	return 0;
}

/* T006: a builder tree on a memory volume */
struct tv {
	const struct refs_bparams *bp;
	struct refs_vbr v;
	struct refs_dev *dev;
	struct refs_pctx pc;
	struct refs_pageref root;
	u32 np;
};

static u64 ids[64];

static void tv_make(struct kunit *test, struct tv *tv,
		    const struct refs_bparams *bp, u32 n, u32 per_leaf,
		    u32 per_inner)
{
	u8 *vol = refs_zalloc(rb_bytes(bp));
	u8 sec[REFS_VBR_SECTOR_SIZE], rr[REFS_REF_SIZE_SMALL];
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, vol);
	for (i = 0; i < ARRAY_SIZE(ids); i++)
		ids[i] = 0x700 + 2 * i;
	memset(tv, 0, sizeof(*tv));
	tv->bp = bp;
	KUNIT_ASSERT_EQ(test, rb_tree(vol, bp, 1, 0x02, 0xE030, ids, n, per_leaf,
				      per_inner, 0, rr, &tv->np), 0);
	rb_vbr(sec, bp);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp),
					     false, &tv->v), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(vol, rb_bytes(bp), &tv->dev), 0);
	refs_free(vol);
	tv->pc.dev = tv->dev;
	tv->pc.v = &tv->v;
	tv->pc.volsig = RB_VOLSIG;
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(rr, sizeof(rr), sizeof(rr),
						 rb_cpp(bp), &tv->root), 0);
}

static void tv_tree(struct tv *tv, struct refs_tree *t)
{
	memset(t, 0, sizeof(*t));
	t->pc = &tv->pc;
	t->root = &tv->root;
	t->table_id = 0x02;
	t->cmp = refs_cmp_obj_key;
}

/*
 * The path to key number @j (the row it is, or the first row above it) of a
 * tree of @n rows with @pl rows per leaf and @pi children per inner node
 */
static void check_path(struct kunit *test, struct tv *tv, u32 n, u32 pl,
		       u32 pi, u32 j, bool present)
{
	struct refs_tree t;
	struct refs_tree_step st[REFS_MAX_DEPTH];
	u8 key[16];
	u32 depth = 0, nleaf = (n + pl - 1) / pl, leaf, lpos, levels;
	u32 cpp = rb_cpp(tv->bp), inner, ninner = (nleaf + pi - 1) / pi;
	u64 want = present ? ids[j] : ids[j] + 1;
	bool found = !present;

	/* the keys: present ones are the IDs, absent ones lie just above */
	if (present) {
		leaf = j / pl;
		lpos = j % pl;
	} else if (j + 1 < n) {
		leaf = (j + 1) / pl;
		lpos = (j + 1) % pl;
	} else {
		leaf = nleaf - 1;
		lpos = n - leaf * pl;
	}
	levels = nleaf == 1 ? 1 : ninner == 1 ? 2 : 3;
	inner = leaf / pi;
	tv_tree(tv, &t);
	rb_obj_key(key, want);
	KUNIT_ASSERT_EQ(test, refs_tree_path(&t, key, 16, st, REFS_MAX_DEPTH,
					     &depth, &found), 0);
	KUNIT_EXPECT_EQ(test, depth, levels);
	KUNIT_EXPECT_EQ(test, found, present);
	KUNIT_EXPECT_EQ(test, st[0].level, levels - 1);
	KUNIT_EXPECT_TRUE(test, st[0].ref.lcn[0] == tv->root.lcn[0]);
	KUNIT_EXPECT_EQ(test, st[depth - 1].level, 0);
	KUNIT_EXPECT_EQ(test, st[depth - 1].pos, lpos);
	/* the leaf page: leaves are built first, in order */
	KUNIT_EXPECT_TRUE(test, st[depth - 1].ref.lcn[0] == 1 + (u64)leaf * cpp);
	KUNIT_EXPECT_EQ(test, st[depth - 1].nrows,
			leaf == nleaf - 1 ? n - leaf * pl : pl);
	if (levels == 2) {
		KUNIT_EXPECT_EQ(test, st[0].pos, leaf);
		KUNIT_EXPECT_EQ(test, st[0].nrows, nleaf);
	}
	if (levels == 3) {
		KUNIT_EXPECT_EQ(test, st[0].pos, inner);
		KUNIT_EXPECT_EQ(test, st[0].nrows, ninner);
		KUNIT_EXPECT_EQ(test, st[1].pos, leaf % pi);
		KUNIT_EXPECT_EQ(test, st[1].level, 1);
		KUNIT_EXPECT_TRUE(test, st[1].ref.lcn[0] ==
				  1 + (u64)(nleaf + inner) * cpp);
	}
}

/* T006: the path to every row of trees of one, two and three levels */
static void wtree_path(struct kunit *test)
{
	static const u32 shapes[][3] = {
		{ 5, 8, 8 }, { 20, 6, 8 }, { 60, 4, 4 },
	};
	static const struct refs_bparams *const bps[] = { &b4, &b64 };
	unsigned int b, k;

	for (b = 0; b < ARRAY_SIZE(bps); b++) {
		for (k = 0; k < ARRAY_SIZE(shapes); k++) {
			struct tv tv;
			struct refs_tree t;
			struct refs_tree_step st[REFS_MAX_DEPTH];
			struct refs_tree_info info;
			u32 n = shapes[k][0], j, depth;
			u64 rows = 0;
			u8 key[16];
			bool found;

			tv_make(test, &tv, bps[b], n, shapes[k][1], shapes[k][2]);
			tv_tree(&tv, &t);
			for (j = 0; j < n; j++) {
				check_path(test, &tv, n, shapes[k][1], shapes[k][2],
					   j, true);
				check_path(test, &tv, n, shapes[k][1], shapes[k][2],
					   j, false);
			}
			/* a key below every row: the first leaf, row 0 */
			rb_obj_key(key, 1);
			KUNIT_ASSERT_EQ(test, refs_tree_path(&t, key, 16, st,
							     REFS_MAX_DEPTH, &depth,
							     &found), 0);
			KUNIT_EXPECT_FALSE(test, found);
			KUNIT_EXPECT_EQ(test, st[depth - 1].pos, 0);
			/* too few entries, no comparator, bad arguments */
			if (depth > 1)
				KUNIT_EXPECT_EQ(test, refs_tree_path(&t, key, 16, st,
								     depth - 1, &depth,
								     &found), -ENOSPC);
			t.cmp = NULL;
			KUNIT_EXPECT_EQ(test, refs_tree_path(&t, key, 16, st,
							     REFS_MAX_DEPTH, &depth,
							     &found), -EINVAL);
			t.cmp = refs_cmp_obj_key;
			KUNIT_EXPECT_EQ(test, refs_tree_path(&t, key, 16, NULL,
							     REFS_MAX_DEPTH, &depth,
							     &found), -EINVAL);
			/* the walkers still agree */
			KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, count_row, &rows,
							     &info), 0);
			KUNIT_EXPECT_EQ(test, rows, n);
			KUNIT_EXPECT_EQ(test, info.pages, tv.np);
			refs_dev_put(tv.dev);
		}
	}
}

/* The table and schema the helpers below build for (tests set and reset) */
static u64 cur_tid = TID;
static u32 cur_schema = 0xE030;

/* Rows of ids @from.. of a leaf node, values of 8 bytes */
static void make_leaf(struct kunit *test, struct refs_wnode *n,
		      const struct wvol *w, bool root, u32 from, u32 cnt)
{
	u8 key[16], val[8];
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_wnode_init(n, &w->v, cur_tid, cur_schema, 0,
					      root, NULL, root ? 0x40 : 0,
					      refs_cmp_obj_key, NULL), 0);
	for (i = 0; i < cnt; i++) {
		rb_obj_key(key, 100 + 10 * (from + i));
		refs_put_le64(val, from + i);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(n, key, 16, val, 8, 0), 0);
	}
}

static void make_inner(struct kunit *test, struct refs_wnode *n,
		       const struct wvol *w, bool root, u8 level)
{
	KUNIT_ASSERT_EQ(test, refs_wnode_init(n, &w->v, cur_tid, cur_schema,
					      level, root, NULL, root ? 0x40 : 0,
					      refs_cmp_obj_key, NULL), 0);
}

/* The reader accepts a tree: rows, pages, every page by F-BTREE-062 */
static void expect_tree_ok(struct kunit *test, struct wvol *w,
			   const struct refs_pageref *root, u32 rows, u32 pages)
{
	struct refs_tree t;
	struct refs_tree_info info;
	const char *why = NULL;
	u64 n = 0;
	u32 chk = 0;

	wvol_tree(w, TID, refs_cmp_obj_key, root, &t);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, count_row, &n, &info), 0);
	KUNIT_EXPECT_EQ(test, n, rows);
	KUNIT_EXPECT_EQ(test, info.pages, pages);
	KUNIT_EXPECT_EQ(test, refs_wchk_tree(&t, WCHK_WRITER, &chk, &why), 0);
	KUNIT_EXPECT_EQ(test, chk, pages);
}

static int found_row(void *ctx, const struct refs_row *row)
{
	*(u64 *)ctx = refs_le64(row->val);
	return 0;
}

/*
 * T013: a three-level tree from leaves, inner nodes built with
 * refs_wnode_add_child() and a root: separators are the left leaf's last key,
 * the last row of a node that is not the rightmost carries the key the parent
 * holds for it (F-BTREE-061), the last row of the rightmost nodes is empty
 */
static void wtree_inner_rows(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct refs_wnode leaf[4], a, b, root;
		struct refs_pageref lref[4], aref, bref, rref, bad;
		const char *why = NULL;
		u32 chk = 0;
		struct refs_tree t;
		u8 sep[4][16];
		u64 pb = 6, rows = 20, val = 0;
		u32 j, k;

		wvol_open(test, &rb_layouts[i], &w);
		for (j = 0; j < 4; j++) {
			make_leaf(test, &leaf[j], &w, false, 5 * j, 5);
			memcpy(sep[j], leaf[j].rows[4].key, 16);
			wvol_put(test, &w, &leaf[j], j, NULL, NULL, &lref[j]);
		}
		/* A covers the first two leaves, B the others */
		make_inner(test, &a, &w, false, 1);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&a, sep[0], 16, &lref[0],
							   false), 0);
		/* the last row of a non-rightmost node: the parent's separator */
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&a, sep[1], 16, &lref[1],
							   true), 0);
		make_inner(test, &b, &w, false, 1);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&b, sep[2], 16, &lref[2],
							   false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&b, NULL, 0, &lref[3],
							   true), 0);
		wvol_put(test, &w, &a, 4, NULL, NULL, &aref);
		wvol_put(test, &w, &b, 5, NULL, NULL, &bref);
		make_inner(test, &root, &w, true, 2);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, sep[1], 16, &aref,
							   false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, NULL, 0, &bref,
							   true), 0);
		wvol_put(test, &w, &root, 6, &pb, &rows, &rref);
		expect_tree_ok(test, &w, &rref, 20, 7);

		/* the flags of the pages: 0x3 root inner, 0x1 inner, 0x0 leaf */
		wvol_tree(&w, TID, refs_cmp_obj_key, &rref, &t);
		for (k = 0; k < 20; k++) {
			u8 key[16];

			rb_obj_key(key, 100 + 10 * k);
			KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 16,
							       found_row, &val, NULL), 0);
			KUNIT_EXPECT_EQ(test, val, k);
			/* a key between two rows is not found */
			rb_obj_key(key, 105 + 10 * k);
			KUNIT_EXPECT_EQ(test, refs_tree_lookup(&t, key, 16,
							       found_row, &val, NULL),
					-ENOENT);
		}
		/* the reader enforces the rule: another key in A's last row */
		refs_wnode_release(&a);
		make_inner(test, &a, &w, false, 1);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&a, sep[0], 16, &lref[0],
							   false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&a, sep[0], 16, &lref[1],
							   true), 0);
		wvol_put(test, &w, &a, 7, NULL, NULL, &bad);
		refs_wnode_release(&root);
		make_inner(test, &root, &w, true, 2);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, sep[1], 16, &bad,
							   false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, NULL, 0, &bref,
							   true), 0);
		wvol_put(test, &w, &root, 8, &pb, &rows, &rref);
		wvol_tree(&w, TID, refs_cmp_obj_key, &rref, &t);
		KUNIT_EXPECT_NE(test, refs_tree_iter(&t, count_row, NULL, NULL), 0);
		KUNIT_EXPECT_NE(test, refs_wchk_tree(&t, WCHK_WRITER, &chk, &why), 0);
		/* and a key in the last row of the rightmost node */
		refs_wnode_release(&b);
		make_inner(test, &b, &w, false, 1);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&b, sep[2], 16, &lref[2],
							   false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&b, sep[3], 16, &lref[3],
							   true), 0);
		wvol_put(test, &w, &b, 9, NULL, NULL, &bad);
		refs_wnode_release(&root);
		make_inner(test, &root, &w, true, 2);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, sep[1], 16, &aref,
							   false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, NULL, 0, &bad,
							   true), 0);
		wvol_put(test, &w, &root, 10, &pb, &rows, &rref);
		wvol_tree(&w, TID, refs_cmp_obj_key, &rref, &t);
		KUNIT_EXPECT_NE(test, refs_tree_iter(&t, count_row, NULL, NULL), 0);
		KUNIT_EXPECT_NE(test, refs_wchk_tree(&t, WCHK_WRITER, &chk, &why), 0);
		/* a separator below its child's keys */
		refs_wnode_release(&root);
		make_inner(test, &root, &w, true, 2);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, sep[0], 16, &aref,
							   false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, NULL, 0, &bref,
							   true), 0);
		wvol_put(test, &w, &root, 8, &pb, &rows, &rref);
		wvol_tree(&w, TID, refs_cmp_obj_key, &rref, &t);
		KUNIT_EXPECT_NE(test, refs_wchk_tree(&t, WCHK_WRITER, &chk, &why), 0);

		for (j = 0; j < 4; j++)
			refs_wnode_release(&leaf[j]);
		refs_wnode_release(&a);
		refs_wnode_release(&b);
		refs_wnode_release(&root);
		wvol_close(&w);
	}
}

/* The upcase table of the tests: ASCII and the Latin-1 letters */
static u16 *upcase_map(struct kunit *test)
{
	u16 *m = refs_alloc(REFS_UPCASE_ENTRIES * sizeof(*m));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, m);
	for (i = 0; i < REFS_UPCASE_ENTRIES; i++)
		m[i] = i;
	for (i = 'a'; i <= 'z'; i++)
		m[i] = i - 0x20;
	return m;
}

/* The name key of "f000NN.txt" */
static u16 file_key(u8 *k, u32 n)
{
	static const char tail[] = ".txt";
	u16 units[10];
	u32 i;

	units[0] = 'f';
	units[1] = '0';
	units[2] = '0';
	units[3] = '0' + n / 100 % 10;
	units[4] = '0' + n / 10 % 10;
	units[5] = '0' + n % 10;
	for (i = 0; i < 4; i++)
		units[6 + i] = tail[i];
	refs_put_le16(k, 0x30);
	refs_put_le16(k + 2, 1);
	for (i = 0; i < 10; i++)
		refs_put_le16(k + 4 + 2 * i, units[i]);
	return 4 + 2 * 10;
}

/*
 * T013: a directory table with name rows: the separators come from
 * refs_wsep_key(), the first one is "f0000:" and the second "f0001:"
 * (F-WR-050), and the reader finds every name through them
 */
static void wtree_name_separators(struct kunit *test)
{
	unsigned int i;
	u16 *map = upcase_map(test);

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct refs_wnode leaf[3], root;
		struct refs_pageref lref[3], rref;
		struct refs_tree t;
		u8 key[24], l[24], r[24], sep[2][24], want[24];
		u16 slen[2], wl;
		u64 pb = 3, rows = 30, val;
		u32 j, k;

		wvol_open(test, &rb_layouts[i], &w);
		for (j = 0; j < 3; j++) {
			KUNIT_ASSERT_EQ(test, refs_wnode_init(&leaf[j], &w.v, TID,
							      0x130, 0, false, NULL, 0,
							      refs_ns_key_cmp, map), 0);
			for (k = 0; k < 10; k++) {
				u8 v[8];

				refs_put_le64(v, 10 * j + k);
				file_key(key, 10 * j + k);
				KUNIT_ASSERT_EQ(test, refs_wnode_add(&leaf[j], key, 24,
								     v, 8, 0), 0);
			}
			wvol_put(test, &w, &leaf[j], j, NULL, NULL, &lref[j]);
		}
		for (j = 0; j < 2; j++) {
			file_key(l, 10 * j + 9);
			file_key(r, 10 * j + 10);
			KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_DIR, map,
							    refs_ns_key_cmp, map, l,
							    24, r, 24, sep[j], 24,
							    &slen[j]), 0);
		}
		/* "f0000:" and "f0001:" */
		wl = 4 + 2 * 6;
		KUNIT_ASSERT_EQ(test, slen[0], wl);
		KUNIT_ASSERT_EQ(test, slen[1], wl);
		memcpy(want, sep[0], 4);
		for (k = 0; k < 5; k++)
			refs_put_le16(want + 4 + 2 * k, "f0000"[k]);
		refs_put_le16(want + 4 + 10, ':');
		KUNIT_EXPECT_MEMEQ(test, sep[0], want, wl);
		refs_put_le16(want + 4 + 8, '1');
		KUNIT_EXPECT_MEMEQ(test, sep[1], want, wl);

		KUNIT_ASSERT_EQ(test, refs_wnode_init(&root, &w.v, TID, 0x130, 1,
						      true, NULL, 0x40,
						      refs_ns_key_cmp, map), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, sep[0], slen[0],
							   &lref[0], false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, sep[1], slen[1],
							   &lref[1], false), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, NULL, 0, &lref[2],
							   true), 0);
		wvol_put(test, &w, &root, 3, &pb, &rows, &rref);

		wvol_tree(&w, TID, refs_ns_key_cmp, &rref, &t);
		t.cmp_ctx = map;
		{
			u64 n = 0;
			struct refs_tree_info info;
			u32 pages = 0;
			const char *why = NULL;

			KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, count_row, &n,
							     &info), 0);
			KUNIT_EXPECT_EQ(test, n, 30);
			KUNIT_EXPECT_EQ(test, info.pages, 4);
			KUNIT_EXPECT_EQ(test, refs_wchk_tree(&t, WCHK_WRITER, &pages, &why), 0);
		}
		for (k = 0; k < 30; k++) {
			file_key(key, k);
			val = 999;
			KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 24, found_row,
							       &val, NULL), 0);
			KUNIT_EXPECT_EQ(test, val, k);
		}
		/* a name that is no entry but sits on a separator */
		KUNIT_EXPECT_EQ(test, refs_tree_lookup(&t, sep[0], slen[0],
						       found_row, &val, NULL),
				-ENOENT);
		for (j = 0; j < 3; j++)
			refs_wnode_release(&leaf[j]);
		refs_wnode_release(&root);
		wvol_close(&w);
	}
	refs_free(map);
}

/* Places a root over @nl leaves (one row each is not needed: leaves given) */
static void root_over(struct kunit *test, struct wvol *w, u32 slot, u32 nchild,
		      const struct refs_pageref *child, const u8 (*sep)[16],
		      u64 pages_below, u64 tree_rows, struct refs_pageref *out)
{
	struct refs_wnode root;
	u32 j;

	make_inner(test, &root, w, true, 1);
	for (j = 0; j < nchild; j++)
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, j + 1 < nchild ?
							   sep[j] : NULL,
							   j + 1 < nchild ? 16 : 0,
							   &child[j], j + 1 == nchild), 0);
	wvol_put(test, w, &root, slot, &pages_below, &tree_rows, out);
	refs_wnode_release(&root);
}

/* One more row, between the rows of ids 5 and 6 of make_leaf() */
static void add_extra(struct kunit *test, struct refs_wnode *n)
{
	u8 key[16], val[8] = { 0xEE };

	rb_obj_key(key, 100 + 10 * 5 + 5);
	KUNIT_ASSERT_EQ(test, refs_wnode_add(n, key, 16, val, 8, 0), 0);
}

/* The handle's counters and the root's against the tree, and the reader */
static void expect_counters(struct kunit *test, struct wvol *w,
			    struct refs_wtree *wt, u64 pages_below, u64 rows)
{
	struct refs_tree t;
	u64 pb = 0, tr = 0, n = 0;
	struct refs_tree_info info;

	KUNIT_EXPECT_EQ(test, wt->pages_below, pages_below);
	KUNIT_EXPECT_EQ(test, wt->tree_rows, rows);
	KUNIT_EXPECT_EQ(test, refs_wtree_check(wt), 0);
	wvol_tree(w, TID, refs_cmp_obj_key, &wt->root, &t);
	KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pb, &tr), 0);
	KUNIT_EXPECT_EQ(test, pb, pages_below);
	KUNIT_EXPECT_EQ(test, tr, rows);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, count_row, &n, &info), 0);
	KUNIT_EXPECT_EQ(test, n, rows);
	KUNIT_EXPECT_EQ(test, info.pages, pages_below + 1);
}

/*
 * T014: the counters follow a hand-built insert, split, merge, delete and
 * collapse by deltas, and equal a recount at every step; a wrong counter
 * is found
 */
static void wtree_counters(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct refs_wtree wt;
		struct refs_tree t0, t;
		const struct refs_wpolicy *pol;
		static struct refs_wnode x, l, r;
		struct refs_pageref ref0, ref, kids[2];
		u8 sep[2][16];
		u64 pb, rows, n;
		u32 slot = 0;

		wvol_open(test, &rb_layouts[i], &w);
		KUNIT_ASSERT_EQ(test, refs_wpolicy_get(w.v.minor, &pol), 0);
		/* a root leaf of 10 rows */
		make_leaf(test, &x, &w, true, 0, 10);
		pb = 0;
		rows = 10;
		wvol_put(test, &w, &x, slot++, &pb, &rows, &ref0);
		wvol_tree(&w, TID, refs_cmp_obj_key, &ref0, &t0);
		KUNIT_ASSERT_EQ(test, refs_wtree_open(&wt, &t0, pol), 0);
		KUNIT_EXPECT_EQ(test, wt.pages_below, 0);
		KUNIT_EXPECT_EQ(test, wt.tree_rows, 10);
		KUNIT_EXPECT_TRUE(test, wt.root.lcn[0] == ref0.lcn[0]);
		expect_counters(test, &w, &wt, 0, 10);
		refs_wnode_release(&x);

		/* an insert without a split: a new root leaf, one row more */
		make_leaf(test, &x, &w, true, 0, 11);
		pb = 0;
		rows = 11;
		wvol_put(test, &w, &x, slot++, &pb, &rows, &wt.root);
		KUNIT_ASSERT_EQ(test, refs_wtree_rows(&wt, 1), 0);
		expect_counters(test, &w, &wt, 0, 11);
		refs_wnode_release(&x);

		/* a split: two leaves and a new root over them */
		make_leaf(test, &l, &w, false, 0, 6);
		make_leaf(test, &r, &w, false, 6, 5);
		memcpy(sep[0], l.rows[5].key, 16);
		wvol_put(test, &w, &l, slot++, NULL, NULL, &kids[0]);
		wvol_put(test, &w, &r, slot++, NULL, NULL, &kids[1]);
		root_over(test, &w, slot++, 2, kids, sep, 2, 11, &wt.root);
		KUNIT_ASSERT_EQ(test, refs_wtree_pages(&wt, 2), 0);
		expect_counters(test, &w, &wt, 2, 11);
		refs_wnode_release(&l);
		refs_wnode_release(&r);

		/* an insert into the left leaf */
		make_leaf(test, &l, &w, false, 0, 6);
		add_extra(test, &l);
		memcpy(sep[0], l.rows[6].key, 16);
		wvol_put(test, &w, &l, slot++, NULL, NULL, &kids[0]);
		root_over(test, &w, slot++, 2, kids, sep, 2, 12, &wt.root);
		KUNIT_ASSERT_EQ(test, refs_wtree_rows(&wt, 1), 0);
		expect_counters(test, &w, &wt, 2, 12);
		refs_wnode_release(&l);

		/* a merge: one leaf of 12 rows under a root node (every version
		 * keeps a root over one leaf, Q-095)
		 */
		make_leaf(test, &l, &w, false, 0, 11);
		add_extra(test, &l);
		wvol_put(test, &w, &l, slot++, NULL, NULL, &kids[0]);
		root_over(test, &w, slot++, 1, kids, sep, 1, 12, &wt.root);
		KUNIT_ASSERT_EQ(test, refs_wtree_pages(&wt, -1), 0);
		expect_counters(test, &w, &wt, 1, 12);
		refs_wnode_release(&l);

		/* deletes: 8 rows go */
		make_leaf(test, &l, &w, false, 0, 4);
		wvol_put(test, &w, &l, slot++, NULL, NULL, &kids[0]);
		root_over(test, &w, slot++, 1, kids, sep, 1, 4, &wt.root);
		KUNIT_ASSERT_EQ(test, refs_wtree_rows(&wt, -8), 0);
		expect_counters(test, &w, &wt, 1, 4);
		refs_wnode_release(&l);

		/* a collapse into a root leaf: its child is freed */
		make_leaf(test, &x, &w, true, 0, 4);
		pb = 0;
		rows = 4;
		wvol_put(test, &w, &x, slot++, &pb, &rows, &wt.root);
		KUNIT_ASSERT_EQ(test, refs_wtree_pages(&wt, -1), 0);
		expect_counters(test, &w, &wt, 0, 4);

		/* the counters cannot go below zero, and nothing changes */
		KUNIT_EXPECT_EQ(test, refs_wtree_pages(&wt, -1), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtree_rows(&wt, -5), -EINVAL);
		KUNIT_EXPECT_EQ(test, wt.pages_below, 0);
		KUNIT_EXPECT_EQ(test, wt.tree_rows, 4);

		/* a root over one leaf whose counters are one too high: found,
		 * though the recount is right and the handle agrees with it
		 */
		make_leaf(test, &l, &w, false, 0, 4);
		wvol_put(test, &w, &l, slot++, NULL, NULL, &kids[0]);
		root_over(test, &w, slot++, 1, kids, sep, 2, 4, &ref);
		wt.root = ref;
		wt.pages_below = 1;
		wt.tree_rows = 4;
		KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt), -REFS_EFSCORRUPTED);
		wvol_tree(&w, TID, refs_cmp_obj_key, &wt.root, &t);
		KUNIT_ASSERT_EQ(test, refs_wtree_recount(&t, &pb, &n), 0);
		KUNIT_EXPECT_EQ(test, pb, 1);
		KUNIT_EXPECT_EQ(test, n, 4);
		root_over(test, &w, slot++, 1, kids, sep, 1, 5, &ref);
		wt.root = ref;
		KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt), -REFS_EFSCORRUPTED);
		/* the right root, and the handle one too low against it */
		root_over(test, &w, slot++, 1, kids, sep, 1, 4, &wt.root);
		KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt), 0);
		wt.tree_rows = 3;
		KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt), -REFS_EFSCORRUPTED);
		refs_wnode_release(&l);
		refs_wnode_release(&x);

		/* arguments */
		KUNIT_EXPECT_EQ(test, refs_wtree_open(&wt, NULL, pol), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wtree_open(&wt, &t0, NULL), -EINVAL);
		wvol_close(&w);
	}
}

/*
 * F-BTREE-024: Windows leaves the count of some tables one above their rows
 * (3.4 stream tables, global root 11). The handle counts those tables again
 * when it is opened, so the writer's counts are exact; the root page it
 * reads is not (until the writer's root replaces it). Other tables are
 * trusted as they are.
 */
static void wtree_stale_counts(struct kunit *test)
{
	static const struct {
		u64 tid;
		u32 schema;
		bool recount;
	} cases[] = {
		{ TID, 0x1A0, true }, { TID, 0x200, true }, { 0x0F, 0xE030, true },
		{ TID, 0xE030, false }, { 0x2, 0x130, false },
	};
	unsigned int i, k;

	for (i = 0; i < NLAY; i++) {
		for (k = 0; k < ARRAY_SIZE(cases); k++) {
			static struct wvol w;
			static struct refs_wnode l;
			static struct refs_wtree wt;
			const struct refs_wpolicy *pol;
			struct refs_pageref kid, ref;
			struct refs_tree t;
			u8 sep[1][16] = {};
			u64 n = 0, want_pb, want_rows;
			struct refs_tree_info info;

			/* counted again: the true 1 and 7, else as stored */
			want_pb = 2 - cases[k].recount;
			want_rows = 8 - cases[k].recount;
			cur_tid = cases[k].tid;
			cur_schema = cases[k].schema;
			wvol_open(test, &rb_layouts[i], &w);
			KUNIT_ASSERT_EQ(test, refs_wpolicy_get(w.v.minor, &pol), 0);
			make_leaf(test, &l, &w, false, 0, 7);
			wvol_put(test, &w, &l, 0, NULL, NULL, &kid);
			/* the root over one leaf: 1 page below, 7 rows; stored
			 * one too high
			 */
			root_over(test, &w, 1, 1, &kid, sep, 2, 8, &ref);
			wvol_tree(&w, cur_tid, refs_cmp_obj_key, &ref, &t);
			KUNIT_ASSERT_EQ(test, refs_wtree_open(&wt, &t, pol), 0);
			KUNIT_EXPECT_EQ(test, wt.pages_below, want_pb);
			KUNIT_EXPECT_EQ(test, wt.tree_rows, want_rows);
			if (cases[k].recount) {
				/* the stored counts are wrong until a root is written */
				KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt),
						-REFS_EFSCORRUPTED);
				root_over(test, &w, 2, 1, &kid, sep, wt.pages_below,
					  wt.tree_rows, &wt.root);
				KUNIT_EXPECT_EQ(test, refs_wtree_check(&wt), 0);
				wvol_tree(&w, cur_tid, refs_cmp_obj_key, &wt.root, &t);
				KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, count_row, &n,
								     &info), 0);
				KUNIT_EXPECT_EQ(test, n, 7);
			}
			refs_wnode_release(&l);
			wvol_close(&w);
		}
	}
	cur_tid = TID;
	cur_schema = 0xE030;
}

/*
 * The edits themselves: rows are inserted in a random order into a leaf
 * root that splits as the policy says (refs_wsplit_point(), the
 * separators of refs_wsep_key(), inner rows from refs_wnode_add_child()),
 * the counters follow by deltas only, and every few edits the tree is
 * written and the handle, the root page, a recount and the reader must
 * agree and hold exactly the rows inserted
 */
#define EDIT_MAX_LEAVES	18
#define EDIT_OPS	260

struct editor {
	struct wvol *w;
	struct refs_wtree *wt;
	struct refs_wnode leaf[EDIT_MAX_LEAVES];
	u32 nleaf;
	bool root_leaf;
	u64 ids[EDIT_OPS];
	u32 nids;
};

static int collect(void *ctx, const struct refs_row *row)
{
	struct editor *e = ctx;
	u64 id = refs_le64(row->key + 8);
	u32 i;

	/* the reader gives the rows in key order and refuses any other */
	for (i = 0; i < e->nids; i++)
		if (e->ids[i] == id)
			return refs_le64(row->val) == id ? 0 : -EINVAL;
	return -ENOENT;
}

/* The leaf a key belongs to: the first whose last key is not below it */
static u32 leaf_of(struct editor *e, const u8 *key)
{
	u32 j;
	int c;

	for (j = 0; j + 1 < e->nleaf; j++) {
		struct refs_wnode *l = &e->leaf[j];

		if (!refs_cmp_obj_key(NULL, key, 16, l->rows[l->nrows - 1].key,
				      16, &c) && c <= 0)
			return j;
	}
	return e->nleaf - 1;
}

static void edit_insert(struct kunit *test, struct editor *e, u64 id)
{
	struct refs_wnode *n, lo, hi;
	u8 key[16], val[800];
	u32 j, pos, vlen = 8 + (id % 90) * 8, size, left, i, m = 0;
	bool found;

	rb_obj_key(key, id);
	memset(val, 0xC3, sizeof(val));
	refs_put_le64(val, id);
	j = e->root_leaf ? 0 : leaf_of(e, key);
	n = &e->leaf[j];
	KUNIT_ASSERT_EQ(test, refs_wnode_search(n, key, 16, &pos, &found), 0);
	KUNIT_ASSERT_FALSE(test, found);
	if (refs_wnode_row_fits(n, key, 16, val, vlen)) {
		KUNIT_ASSERT_EQ(test, refs_wnode_add(n, key, 16, val, vlen, 0), 0);
	} else {
		bool was_root = e->root_leaf;

		size = refs_wnode_row_size(n, 16, vlen);
		KUNIT_ASSERT_EQ(test, refs_wsplit_point(n, pos, size,
							e->wt->pol->insert_split_pct,
							&left), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&lo, &e->w->v, TID, 0xE030,
						      0, false, NULL, 0,
						      refs_cmp_obj_key, NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&hi, &e->w->v, TID, 0xE030,
						      0, false, NULL, 0,
						      refs_cmp_obj_key, NULL), 0);
		for (i = 0; i <= n->nrows; i++) {
			struct refs_wnode *dst = m < left ? &lo : &hi;

			if (i == pos) {
				KUNIT_ASSERT_EQ(test, refs_wnode_add(dst, key, 16, val,
								     vlen, 0), 0);
				m++;
				dst = m < left ? &lo : &hi;
			}
			if (i < n->nrows) {
				KUNIT_ASSERT_EQ(test, refs_wnode_add(dst, n->rows[i].key,
								     16, n->rows[i].val,
								     n->rows[i].val_len, 0),
						0);
				m++;
			}
		}
		KUNIT_ASSERT_TRUE(test, e->nleaf + 1 <= EDIT_MAX_LEAVES);
		refs_wnode_release(n);
		memmove(&e->leaf[j + 2], &e->leaf[j + 1],
			sizeof(e->leaf[0]) * (e->nleaf - j - 1));
		e->leaf[j] = lo;
		e->leaf[j + 1] = hi;
		e->nleaf++;
		e->root_leaf = false;
		/* the old root page becomes two leaves and a root over them */
		KUNIT_ASSERT_EQ(test, refs_wtree_pages(e->wt, was_root ? 2 : 1), 0);
	}
	KUNIT_ASSERT_EQ(test, refs_wtree_rows(e->wt, 1), 0);
}

/* Writes the tree the editor holds and checks everything against it */
static void edit_write(struct kunit *test, struct editor *e)
{
	struct refs_pageref lref[EDIT_MAX_LEAVES], rref;
	struct refs_wnode root;
	struct refs_tree t;
	u64 pb = e->wt->pages_below, rows = e->wt->tree_rows;
	struct refs_tree_info info;
	const char *why = NULL;
	u32 j, pages = 0;

	if (e->root_leaf) {
		wvol_put(test, e->w, &e->leaf[0], 0, &pb, &rows, &rref);
	} else {
		for (j = 0; j < e->nleaf; j++)
			wvol_put(test, e->w, &e->leaf[j], j, NULL, NULL, &lref[j]);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&root, &e->w->v, TID, 0xE030,
						      1, true, NULL, 0x40,
						      refs_cmp_obj_key, NULL), 0);
		for (j = 0; j < e->nleaf; j++) {
			struct refs_wnode *l = &e->leaf[j];
			u8 sepk[16];
			u16 slen = 0;

			if (j + 1 < e->nleaf) {
				struct refs_wnode *r = &e->leaf[j + 1];

				KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_LAST, NULL,
								    refs_cmp_obj_key, NULL,
								    l->rows[l->nrows - 1].key,
								    16, r->rows[0].key, 16,
								    sepk, sizeof(sepk), &slen),
						0);
			}
			KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&root, sepk, slen,
								   &lref[j],
								   j + 1 == e->nleaf), 0);
		}
		wvol_put(test, e->w, &root, e->nleaf, &pb, &rows, &rref);
		refs_wnode_release(&root);
	}
	e->wt->root = rref;
	/* the handle, the root page and a recount agree: counts are exact */
	KUNIT_EXPECT_EQ(test, refs_wtree_check(e->wt), 0);
	KUNIT_EXPECT_EQ(test, e->wt->pages_below, e->root_leaf ? 0 : e->nleaf);
	KUNIT_EXPECT_EQ(test, e->wt->tree_rows, e->nids);
	wvol_tree(e->w, TID, refs_cmp_obj_key, &rref, &t);
	KUNIT_EXPECT_EQ(test, refs_wchk_tree(&t, WCHK_WRITER, &pages, &why), 0);
	KUNIT_EXPECT_EQ(test, pages, e->root_leaf ? 1 : e->nleaf + 1);
	/* the reader holds exactly the rows inserted, in key order */
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, collect, e, &info), 0);
	KUNIT_EXPECT_EQ(test, info.rows, e->nids);
	for (j = 0; j < e->nids; j++) {
		u8 key[16];
		u64 val = 0;

		rb_obj_key(key, e->ids[j]);
		KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 16, found_row, &val,
						       NULL), 0);
		KUNIT_EXPECT_EQ(test, val, e->ids[j]);
	}
}

static void wtree_counters_edits(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct editor e;
		static struct refs_wtree wt;
		static struct refs_wnode x;
		const struct refs_wpolicy *pol;
		struct refs_pageref ref;
		struct refs_tree t0;
		u64 pb = 0, rows = 0;
		u32 seed = 777 + i, op, j, splits = 0;

		memset(&e, 0, sizeof(e));
		wvol_open(test, &rb_layouts[i], &w);
		KUNIT_ASSERT_EQ(test, refs_wpolicy_get(w.v.minor, &pol), 0);
		/* an empty root leaf */
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&x, &w.v, TID, 0xE030, 0, true,
						      NULL, 0x40, refs_cmp_obj_key,
						      NULL), 0);
		wvol_put(test, &w, &x, 0, &pb, &rows, &ref);
		wvol_tree(&w, TID, refs_cmp_obj_key, &ref, &t0);
		KUNIT_ASSERT_EQ(test, refs_wtree_open(&wt, &t0, pol), 0);
		KUNIT_EXPECT_EQ(test, wt.tree_rows, 0);
		e.w = &w;
		e.wt = &wt;
		e.leaf[0] = x;
		e.nleaf = 1;
		e.root_leaf = true;
		for (op = 0; op < EDIT_OPS; op++) {
			u64 id;
			bool dup;

			do {
				seed = seed * 1103515245 + 12345;
				id = 1 + (seed >> 8) % 100000;
				for (dup = false, j = 0; j < e.nids; j++)
					dup |= e.ids[j] == id;
			} while (dup);
			edit_insert(test, &e, id);
			e.ids[e.nids++] = id;
			if (e.nleaf > splits + 1)
				splits = e.nleaf - 1;
			if (op % 37 == 36 || op == EDIT_OPS - 1)
				edit_write(test, &e);
		}
		/* the policy's share did split the tree several times */
		KUNIT_EXPECT_GE(test, splits, 3);
		for (j = 0; j < e.nleaf; j++)
			refs_wnode_release(&e.leaf[j]);
		wvol_close(&w);
	}
}

static struct kunit_case refs_wtree_test_cases[] = {
	KUNIT_CASE(wtree_path),
	KUNIT_CASE(wtree_inner_rows),
	KUNIT_CASE(wtree_name_separators),
	KUNIT_CASE(wtree_counters),
	KUNIT_CASE(wtree_stale_counts),
	KUNIT_CASE(wtree_counters_edits),
	{}
};

static struct kunit_suite refs_wtree_test_suite = {
	.name = "refs_wtree",
	.test_cases = refs_wtree_test_cases,
};

kunit_test_suite(refs_wtree_test_suite);
