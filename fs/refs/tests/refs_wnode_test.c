// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wnode_test.c - KUnit tests for the B+ tree writer's in-memory page
 * (spec 032 T002 to T005, T015): geometry, loading pages of the builder
 * volumes with and without dead rows, adding, replacing and removing rows,
 * the fit test against the page builder, and the F-BTREE-062 checker. Every
 * page a node makes is read back by the reader. Keys and values are
 * invented.
 */
#include <kunit/test.h>

#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wbulk.h"
#include "../refs_wnode.h"
#include "refs_build.h"
#include "refs_overlay.h"
#include "refs_wchk.h"

/* The first six layouts are 3.4, 3.7 and 3.14 (the writer refuses 3.1) */
#define NLAY	6
#define TID	0x22

static const struct refs_bparams b4 = { 14, 4096, 192 };
static const struct refs_bparams b64 = { 14, 65536, 48 };

static void key_of(u8 *key, u64 id)
{
	rb_obj_key(key, id);
}

/* T002: page size, space and capacity from the geometry */
static void wnode_geometry(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		struct wvol w;
		struct refs_wnode n;
		u32 ps, space, big = rb_layouts[i].cluster_size == 4096;

		wvol_open(test, &rb_layouts[i], &w);
		KUNIT_ASSERT_EQ(test, refs_wnode_geometry(&w.v, false, 0, &ps,
							  &space), 0);
		KUNIT_EXPECT_EQ(test, ps, big ? 16384 : 65536);
		/* a non-root page: index header at 0x58 (F-BTREE-014) */
		KUNIT_EXPECT_EQ(test, space, ps - 0x58);
		KUNIT_ASSERT_EQ(test, refs_wnode_geometry(&w.v, true, 0x40, &ps,
							  &space), 0);
		/* a root: 0x50 + 0x28 + the table-specific area */
		KUNIT_EXPECT_EQ(test, space, ps - (0x50 + 0x28 + 0x40));

		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0xE030, 0,
						      false, NULL, 0,
						      refs_cmp_obj_key, NULL), 0);
		KUNIT_EXPECT_EQ(test, n.page_size, ps);
		/* the capacity is the space less the index header, 0x28 */
		KUNIT_EXPECT_EQ(test, refs_wnode_cap(&n),
				(big ? 16384U : 65536U) - 0x58 - 0x28);
		KUNIT_EXPECT_EQ(test, refs_wnode_body(&n), refs_wnode_cap(&n));
		KUNIT_EXPECT_EQ(test, refs_wnode_room(&n), refs_wnode_cap(&n));
		refs_wnode_release(&n);

		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0xE030, 0,
						      true, NULL, 0x40,
						      refs_cmp_obj_key, NULL), 0);
		KUNIT_EXPECT_EQ(test, refs_wnode_cap(&n),
				(big ? 16384U : 65536U) - 0xB8 - 0x28);
		refs_wnode_release(&n);

		/* refusals of the geometry */
		KUNIT_EXPECT_EQ(test, refs_wnode_geometry(&w.v, true, 0, NULL, NULL),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wnode_geometry(&w.v, false, 8, NULL,
							  NULL), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wnode_geometry(&w.v, true, 12, NULL,
							  NULL), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wnode_geometry(&w.v, true, 0x1008, NULL,
							  NULL), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wnode_geometry(NULL, false, 0, NULL, NULL),
				-EINVAL);
		w.v.clusters_per_page = 2;
		KUNIT_EXPECT_EQ(test, refs_wnode_geometry(&w.v, false, 0, NULL, NULL),
				-EINVAL);
		/* a 1.x root has no space of its own: wnode_v1x() */
		w.v.clusters_per_page = big ? 4 : 1;
		w.v.v1x = true;
		KUNIT_EXPECT_EQ(test, refs_wnode_geometry(&w.v, true, 0x40, NULL,
							  NULL), -EOPNOTSUPP);
		wvol_close(&w);
	}
}

/*
 * The rows of a node against the rows of the page it was loaded from, and
 * the used bytes against the sizes the page builder gives
 */
static bool same_rows(const struct refs_wnode *n, const struct refs_page *pg)
{
	u32 i, used = 0;

	if (n->nrows != pg->nrows || n->level != pg->level ||
	    n->root != pg->root || n->table_id != pg->table_id)
		return false;
	for (i = 0; i < pg->nrows; i++) {
		struct refs_row row;
		const struct refs_wrow *r = &n->rows[i];

		refs_page_row(pg, i, &row);
		if (r->key_len != row.key_len || r->val_len != row.val_len ||
		    r->flags != row.flags ||
		    memcmp(r->key, row.key, row.key_len) ||
		    memcmp(r->val, row.val, row.val_len) || r->size % 8)
			return false;
		used += r->size + 4;
	}
	return used == n->used;
}

/* What the page seen by the observer made of it, for refs_tree_iter() */
struct seen {
	const struct refs_vbr *v;
	u32 volsig;
	u32 pages;
	u32 bad_load;
	u32 bad_rows;
	u32 bad_emit;
	u32 bad_chk;
	u32 roots;
	u64 leaf_rows;
};

static void page_seen(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct seen *s = ctx;
	struct refs_wpage_args a;
	struct refs_wpage wp;
	struct refs_wnode n;
	struct refs_page back = {};
	const char *why;
	unsigned int flags = pg->root ? REFS_PAGE_ROOT : 0;

	s->pages++;
	if (pg->root)
		s->roots++;
	if (!pg->level)
		s->leaf_rows += pg->nrows;
	if (refs_wnode_load(&n, s->v, pg, 0xE030, refs_cmp_obj_key, NULL)) {
		s->bad_load++;
		return;
	}
	if (!same_rows(&n, pg))
		s->bad_rows++;
	/* the node makes the page again and the reader takes it */
	refs_wnode_args(&n, &a);
	a.volsig = s->volsig;
	a.clock = 5;
	a.lcns = lcns;
	if (refs_wpage_init(&wp, &a) || refs_wnode_emit(&n, &wp) ||
	    refs_wpage_seal(&wp)) {
		s->bad_emit++;
		refs_wpage_free(&wp);
		refs_wnode_release(&n);
		return;
	}
	back.data = wp.data;
	back.size = wp.size;
	if (refs_page_parse(&back, lcns, s->volsig, pg->table_id, flags) ||
	    !same_rows(&n, &back) || back.nrows != pg->nrows ||
	    back.pages_below != pg->pages_below ||
	    back.tree_rows != pg->tree_rows)
		s->bad_emit++;
	/* what the node made is a plain page of the writer's form */
	if (refs_wchk_page(&back, s->v, 0xE030, WCHK_WRITER, refs_cmp_obj_key,
			   NULL, &why))
		s->bad_chk++;
	refs_wpage_free(&wp);
	refs_wnode_release(&n);
}

static u64 ids[64];

static int count_row(void *ctx, const struct refs_row *row)
{
	return 0;
}

static int open_tree(const struct refs_bparams *bp, u8 *vol, struct refs_vbr *v,
		     struct refs_dev **dev, struct refs_pctx *pc)
{
	u8 sec[REFS_VBR_SECTOR_SIZE];
	int ret;

	rb_vbr(sec, bp);
	ret = refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp), false, v);
	if (!ret)
		ret = refs_memdev_create(vol, rb_bytes(bp), dev);
	memset(pc, 0, sizeof(*pc));
	pc->dev = *dev;
	pc->v = v;
	pc->volsig = RB_VOLSIG;
	return ret;
}

/*
 * T003: every page of the builder trees loads to the rows refs_page_row()
 * gives (the rows refs_tree_iter() delivers), and the node writes a page
 * the reader reads again with the same rows, one level, two and three,
 * with and without the keyed last rows Windows writes
 */
static void wnode_load_builder(struct kunit *test)
{
	static const u32 shapes[][3] = {
		{ 5, 8, 8 }, { 20, 6, 8 }, { 60, 4, 4 },
	};
	static const struct refs_bparams *const bps[] = { &b4, &b64 };
	unsigned int b, k, f, i;

	for (i = 0; i < ARRAY_SIZE(ids); i++)
		ids[i] = 0x700 + 2 * i;
	for (b = 0; b < ARRAY_SIZE(bps); b++) {
		for (k = 0; k < ARRAY_SIZE(shapes); k++) {
			for (f = 0; f < 2; f++) {
				const struct refs_bparams *bp = bps[b];
				u8 *vol = refs_zalloc(rb_bytes(bp));
				u8 rr[REFS_REF_SIZE_SMALL];
				struct refs_pageref root;
				struct refs_vbr v;
				struct refs_dev *dev = NULL;
				struct refs_pctx pc;
				struct refs_tree t = {};
				struct refs_tree_info info;
				struct seen s = {};
				u32 np = 0;

				KUNIT_ASSERT_NOT_NULL(test, vol);
				KUNIT_ASSERT_EQ(test, rb_tree(vol, bp, 1, 0x02, 0xE030,
							      ids, shapes[k][0],
							      shapes[k][1],
							      shapes[k][2],
							      f ? RB_FAULT_KEYED : 0,
							      rr, &np), 0);
				KUNIT_ASSERT_EQ(test, open_tree(bp, vol, &v, &dev, &pc),
						0);
				refs_free(vol);
				KUNIT_ASSERT_EQ(test, refs_pageref_parse(rr, sizeof(rr),
									 sizeof(rr),
									 rb_cpp(bp),
									 &root), 0);
				t.pc = &pc;
				t.root = &root;
				t.table_id = 0x02;
				t.cmp = refs_cmp_obj_key;
				pc.seen = page_seen;
				pc.seen_ctx = &s;
				s.v = &v;
				s.volsig = RB_VOLSIG;
				KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, count_row, NULL,
								     &info), 0);
				KUNIT_EXPECT_EQ(test, s.pages, np);
				KUNIT_EXPECT_EQ(test, s.leaf_rows, info.rows);
				KUNIT_EXPECT_EQ(test, info.rows, shapes[k][0]);
				KUNIT_EXPECT_EQ(test, s.roots, 1);
				KUNIT_EXPECT_EQ(test, s.bad_load, 0);
				KUNIT_EXPECT_EQ(test, s.bad_rows, 0);
				KUNIT_EXPECT_EQ(test, s.bad_emit, 0);
				KUNIT_EXPECT_EQ(test, s.bad_chk, 0);
				refs_dev_put(dev);
			}
		}
	}
}

/* Size of a row in the row area, as the test builder lays it out */
static u32 rb_size(u16 klen, u32 vlen)
{
	return (((16 + klen + 7) & ~7U) + vlen + 7) & ~7U;
}

/*
 * T003: dead rows are counted and dropped; the page that a node of such a
 * page makes has no dead rows and the free space F-BTREE-062 gives
 */
static void wnode_dead_rows(struct kunit *test)
{
	static const struct refs_bparams *const bps[] = { &b4, &b64 };
	unsigned int b;

	for (b = 0; b < ARRAY_SIZE(bps); b++) {
		const struct refs_bparams *bp = bps[b];
		u32 ps = rb_page_size(bp);
		u8 *page = refs_zalloc(ps);
		u8 keys[6][16], val[6][40];
		struct rb_row rows[6] = {};
		u64 lcns[4] = { 20, 21, 22, 23 };
		struct refs_page pg = {};
		struct refs_vbr v;
		struct refs_dev *dev = NULL;
		struct refs_pctx pc;
		struct refs_wnode n;
		struct refs_wpage_args a;
		struct refs_wpage wp;
		struct refs_page back = {};
		u32 i, dead_bytes = 0, vlens[6] = { 8, 24, 40, 8, 16, 32 };
		u8 *vol = refs_zalloc(rb_bytes(bp));
		const char *why;

		KUNIT_ASSERT_NOT_NULL(test, page);
		KUNIT_ASSERT_NOT_NULL(test, vol);
		KUNIT_ASSERT_EQ(test, open_tree(bp, vol, &v, &dev, &pc), 0);
		refs_free(vol);
		for (i = rb_cpp(bp); i < 4; i++)
			lcns[i] = 0;
		for (i = 0; i < 6; i++) {
			key_of(keys[i], 100 + i);
			memset(val[i], 0x40 + i, sizeof(val[i]));
			rows[i] = (struct rb_row){ .key = keys[i], .klen = 16,
						   .val = val[i],
						   .vlen = vlens[i],
						   .dead = i == 1 || i == 4,
						   .flags = (i == 1 || i == 4) ? 0x4 : 0 };
			if (rows[i].dead)
				dead_bytes += rb_size(16, vlens[i]);
		}
		rb_page(page, bp, lcns, 0x600, 0, NULL, rows, 6);
		pg.data = page;
		pg.size = ps;
		KUNIT_ASSERT_EQ(test, refs_page_parse(&pg, lcns, RB_VOLSIG, 0x600, 0),
				0);
		KUNIT_ASSERT_EQ(test, pg.nrows, 4);
		KUNIT_ASSERT_EQ(test, refs_wnode_load(&n, &v, &pg, 0x130,
						      refs_cmp_obj_key, NULL), 0);
		KUNIT_EXPECT_EQ(test, n.nrows, 4);
		KUNIT_EXPECT_EQ(test, n.dead_rows, 2);
		KUNIT_EXPECT_EQ(test, n.dead_bytes, dead_bytes);
		KUNIT_EXPECT_TRUE(test, same_rows(&n, &pg));
		/* rows 0, 2, 3 and 5 are the live ones, in key order */
		KUNIT_EXPECT_EQ(test, refs_le64(n.rows[0].key + 8), 100);
		KUNIT_EXPECT_EQ(test, refs_le64(n.rows[1].key + 8), 102);
		KUNIT_EXPECT_EQ(test, refs_le64(n.rows[2].key + 8), 103);
		KUNIT_EXPECT_EQ(test, refs_le64(n.rows[3].key + 8), 105);

		/* written again: no dead rows, free space by the rule */
		refs_wnode_args(&n, &a);
		a.volsig = RB_VOLSIG;
		a.lcns = lcns;
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&wp, &a), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_emit(&n, &wp), 0);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&wp), 0);
		back.data = wp.data;
		back.size = wp.size;
		KUNIT_ASSERT_EQ(test, refs_page_parse(&back, lcns, RB_VOLSIG, 0x600,
						      0), 0);
		KUNIT_EXPECT_EQ(test, refs_wchk_page(&back, &v, 0x130, WCHK_WRITER,
						     refs_cmp_obj_key, NULL, &why),
				0);
		KUNIT_EXPECT_EQ(test, refs_le32(wp.data + back.ihdr + 0x08),
				refs_wnode_room(&n));
		KUNIT_EXPECT_EQ(test, refs_le32(wp.data + back.ihdr + 0x14), 4);
		refs_wpage_free(&wp);

		/* a keyed schema refuses rows that do not start with their key */
		refs_wnode_release(&n);
		KUNIT_EXPECT_EQ(test, refs_wnode_load(&n, &v, &pg, 0xE010,
						      refs_cmp_obj_key, NULL),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_NULL(test, n.rows);
		/* a 1.x page and no page */
		pg.v1x = true;
		KUNIT_EXPECT_EQ(test, refs_wnode_load(&n, &v, &pg, 0x130,
						      refs_cmp_obj_key, NULL),
				-EOPNOTSUPP);
		pg.v1x = false;
		KUNIT_EXPECT_EQ(test, refs_wnode_load(&n, &v, NULL, 0x130,
						      refs_cmp_obj_key, NULL),
				-EINVAL);

		/* rows out of key order in the key index are refused */
		key_of(keys[1], 99);
		rows[1].dead = false;
		rows[1].flags = 0;
		rows[4].dead = false;
		rows[4].flags = 0;
		rb_page(page, bp, lcns, 0x600, 0, NULL, rows, 6);
		KUNIT_ASSERT_EQ(test, refs_page_parse(&pg, lcns, RB_VOLSIG, 0x600, 0),
				0);
		KUNIT_EXPECT_EQ(test, refs_wnode_load(&n, &v, &pg, 0x130,
						      refs_cmp_obj_key, NULL),
				-REFS_EFSCORRUPTED);
		/* a page of another size than the volume's */
		pg.size = ps / 2;
		KUNIT_EXPECT_NE(test, refs_wnode_load(&n, &v, &pg, 0x130,
						      refs_cmp_obj_key, NULL), 0);
		refs_free(page);
		refs_dev_put(dev);
	}
}

static void leaf_node(struct kunit *test, struct refs_wnode *n,
		      const struct wvol *w, bool keyed)
{
	KUNIT_ASSERT_EQ(test, refs_wnode_init(n, &w->v, TID,
					      keyed ? 0xE080 : 0x130, 0, false,
					      NULL, 0, refs_cmp_obj_key, NULL), 0);
}

/* The sum of (size + 4) over the rows of a node, counted by the test */
static u32 sum_used(const struct refs_wnode *n)
{
	u32 i, sum = 0;

	for (i = 0; i < n->nrows; i++)
		sum += n->rows[i].size + 4;
	return sum;
}

/* T004: order, duplicates, row sizes and used bytes, replace and remove */
static void wnode_add_replace_remove(struct kunit *test)
{
	static const u32 order[] = { 5, 1, 9, 3, 7, 0, 8, 2, 6, 4 };
	struct wvol w;
	struct refs_wnode n;
	u8 key[16], val[300];
	u32 i, j;

	wvol_open(test, &rb_layouts[2], &w);
	leaf_node(test, &n, &w, false);
	memset(val, 0xA5, sizeof(val));
	for (i = 0; i < ARRAY_SIZE(order); i++) {
		key_of(key, 1000 + order[i]);
		/* value lengths 0 to 297, not rounded: the row size is */
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, 16, val,
						     order[i] * 33, 0), 0);
		KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
		for (j = 1; j < n.nrows; j++)
			KUNIT_EXPECT_LT(test, refs_le64(n.rows[j - 1].key + 8),
					refs_le64(n.rows[j].key + 8));
	}
	KUNIT_ASSERT_EQ(test, n.nrows, 10);
	for (i = 0; i < n.nrows; i++) {
		/* header, key at 0x10, value at the next multiple of 8, all % 8 */
		KUNIT_EXPECT_EQ(test, n.rows[i].size,
				(((16 + 16) + n.rows[i].val_len + 7) & ~7U));
		KUNIT_EXPECT_EQ(test, n.rows[i].size,
				refs_wnode_row_size(&n, 16, n.rows[i].val_len));
	}
	/* a duplicate key is refused and changes nothing */
	key_of(key, 1003);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 8, 0), -EEXIST);
	KUNIT_EXPECT_EQ(test, n.nrows, 10);
	KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);

	/* replace: bigger, smaller, same; the key stays */
	i = n.used;
	KUNIT_ASSERT_EQ(test, refs_wnode_replace(&n, key, 16, val, 200, 0), 0);
	KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
	KUNIT_EXPECT_EQ(test, n.used, i - (3 * 33 + 32 + 7) / 8 * 8 - 4 + 232 + 4);
	KUNIT_ASSERT_EQ(test, refs_wnode_replace(&n, key, 16, val, 0, 0), 0);
	KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
	KUNIT_ASSERT_EQ(test, refs_wnode_search(&n, key, 16, &j, NULL), 0);
	KUNIT_EXPECT_EQ(test, n.rows[j].val_len, 0);
	KUNIT_EXPECT_EQ(test, n.rows[j].size, 32);
	key_of(key, 4242);
	KUNIT_EXPECT_EQ(test, refs_wnode_replace(&n, key, 16, val, 8, 0), -ENOENT);

	/* remove: by key, by index, and a missing one */
	key_of(key, 1005);
	i = n.used;
	KUNIT_ASSERT_EQ(test, refs_wnode_remove(&n, key, 16), 0);
	KUNIT_EXPECT_EQ(test, n.nrows, 9);
	KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
	KUNIT_EXPECT_LT(test, n.used, i);
	KUNIT_EXPECT_EQ(test, refs_wnode_remove(&n, key, 16), -ENOENT);
	refs_wnode_remove_at(&n, 0);
	refs_wnode_remove_at(&n, 99);	/* out of range: nothing */
	KUNIT_EXPECT_EQ(test, n.nrows, 8);
	KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
	for (i = 0; n.nrows; i++)
		refs_wnode_remove_at(&n, n.nrows - 1);
	KUNIT_EXPECT_EQ(test, n.used, 0);

	/* bad rows */
	key_of(key, 1);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 8,
					     REFS_ROW_FLAG_LAST), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 8,
					     REFS_ROW_FLAG_COMPACT), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, n.page_size,
					     0), -E2BIG);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, NULL, 16, val, 8, 0), -EINVAL);
	/* an embedded root is a multiple of 8 and at least 0x28 bytes */
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 8,
					     REFS_ROW_FLAG_EMBEDDED), -EINVAL);
	refs_wnode_release(&n);

	/* no comparator: no order */
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 0, false,
					      NULL, 0, NULL, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 8, 0), -EINVAL);
	refs_wnode_release(&n);

	/* a keyed leaf: the value starts with the key; its rows are smaller */
	leaf_node(test, &n, &w, true);
	memcpy(val, key, 16);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 0x18, 0), 0);
	KUNIT_EXPECT_EQ(test, n.rows[0].size, 16 + 0x18);
	KUNIT_EXPECT_EQ(test, refs_wnode_row_size(&n, 16, 0x18), 16 + 0x18);
	key_of(key, 2);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 0x18, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 8, 0), -EINVAL);
	refs_wnode_release(&n);

	/* more rows than any page holds are refused, with no leak */
	leaf_node(test, &n, &w, false);
	for (i = 0; i < REFS_WNODE_MAX_ROWS; i++) {
		key_of(key, 5000 + i);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, 16, NULL, 0, 0), 0);
	}
	key_of(key, 1);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, NULL, 0, 0), -ENOSPC);
	refs_wnode_release(&n);
	wvol_close(&w);
}

/* A fake reference to a child page, as the tests of the page builder make */
static void child_ref(struct refs_pageref *ref, u64 lcn)
{
	memset(ref, 0, sizeof(*ref));
	ref->csum_type = REFS_CSUM_CRC64;
	ref->digest_len = 8;
	ref->digest = lcn * 7;
	ref->lcn[0] = lcn;
}

/* T004: an inner node keeps its last row last and out of the order */
static void wnode_inner(struct kunit *test)
{
	static const u32 order[] = { 4, 1, 3, 0, 2 };
	struct wvol w;
	struct refs_wnode n;
	struct refs_pageref ref;
	u8 key[16], newval[REFS_REF_ROW_SIZE];
	u32 i, pos;
	bool found;

	wvol_open(test, &rb_layouts[0], &w);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 1, false,
					      NULL, 0, refs_cmp_obj_key, NULL), 0);
	/* the last row first: it stays last, whatever comes after */
	child_ref(&ref, 99);
	KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&n, NULL, 0, &ref, true), 0);
	for (i = 0; i < ARRAY_SIZE(order); i++) {
		child_ref(&ref, 10 + order[i]);
		key_of(key, 100 + order[i] * 10);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&n, key, 16, &ref,
							   false), 0);
	}
	KUNIT_ASSERT_EQ(test, n.nrows, 6);
	for (i = 0; i < 5; i++) {
		KUNIT_EXPECT_EQ(test, refs_le64(n.rows[i].key + 8), 100 + i * 10);
		KUNIT_EXPECT_EQ(test, n.rows[i].flags, 0);
		KUNIT_EXPECT_EQ(test, n.rows[i].val_len, REFS_REF_ROW_SIZE);
	}
	KUNIT_EXPECT_EQ(test, n.rows[5].flags, REFS_ROW_FLAG_LAST);
	KUNIT_EXPECT_EQ(test, n.rows[5].key_len, 0);
	KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
	/* a second last row, a duplicate separator, a bad value */
	KUNIT_EXPECT_EQ(test, refs_wnode_add_child(&n, NULL, 0, &ref, true),
			-EINVAL);
	key_of(key, 120);
	KUNIT_EXPECT_EQ(test, refs_wnode_add_child(&n, key, 16, &ref, false),
			-EEXIST);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, key, 16, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, NULL, 0,
					     REFS_ROW_FLAG_EMBEDDED), -EINVAL);
	/* searching leaves the last row out: a key above all goes behind them */
	key_of(key, 9999);
	KUNIT_ASSERT_EQ(test, refs_wnode_search(&n, key, 16, &pos, &found), 0);
	KUNIT_EXPECT_EQ(test, pos, 5);
	KUNIT_EXPECT_FALSE(test, found);
	key_of(key, 130);
	KUNIT_ASSERT_EQ(test, refs_wnode_search(&n, key, 16, &pos, &found), 0);
	KUNIT_EXPECT_EQ(test, pos, 3);
	KUNIT_EXPECT_TRUE(test, found);
	/* replace a child reference, then drop a row */
	child_ref(&ref, 77);
	KUNIT_ASSERT_EQ(test, refs_pageref_put(newval, sizeof(newval), &ref), 0);
	KUNIT_ASSERT_TRUE(test, memcmp(newval, n.rows[3].val, sizeof(newval)));
	KUNIT_ASSERT_EQ(test, refs_wnode_replace(&n, key, 16, newval,
						 sizeof(newval), 0), 0);
	KUNIT_EXPECT_MEMEQ(test, n.rows[3].val, newval, sizeof(newval));
	/* only that row changed: its key and flags stay */
	KUNIT_EXPECT_EQ(test, refs_le64(n.rows[3].key + 8), 130);
	KUNIT_EXPECT_EQ(test, n.rows[3].flags, 0);
	refs_wnode_remove_at(&n, 1);
	KUNIT_EXPECT_EQ(test, n.nrows, 5);
	KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
	/* a leaf takes no child */
	refs_wnode_release(&n);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 0, false,
					      NULL, 0, refs_cmp_obj_key, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wnode_add_child(&n, key, 16, &ref, false),
			-EINVAL);
	refs_wnode_release(&n);
	wvol_close(&w);
}

/*
 * T005: the node's fit test and free space agree with the page builder for
 * every row size around the boundary, at 4 KiB and 64 KiB, on a root and
 * a non-root page, with ordinary and key-in-value rows
 */
struct fitctx {
	struct refs_wnode n;
	struct refs_wpage wp;
	bool keyed;
	u32 id;
};

/* Offers one row to both; the node's answer must be the builder's */
static bool try_row(struct kunit *test, struct fitctx *f, u32 vlen)
{
	u8 key[16], val[512];
	struct refs_row row = { .key = key, .key_len = 16, .val = val };
	bool pred;
	int ret;

	key_of(key, 1 + f->id);
	memset(val, 0x11, sizeof(val));
	if (f->keyed)
		memcpy(val, key, 16);
	row.val_len = vlen + (f->keyed ? 16 : 0);
	pred = refs_wnode_fits(&f->n, 16, row.val_len);
	ret = refs_wpage_add_row(&f->wp, &row);
	KUNIT_ASSERT_TRUE(test, ret == 0 || ret == -ENOSPC);
	KUNIT_ASSERT_EQ(test, pred, ret == 0);
	if (ret)
		return false;
	KUNIT_ASSERT_EQ(test, refs_wnode_add(&f->n, key, 16, val, row.val_len,
					     0), 0);
	f->id++;
	return true;
}

static void fits_case(struct kunit *test, struct wvol *w, bool root,
		      bool keyed)
{
	static const u32 sizes[] = { 140, 33, 9, 380, 1, 77 };
	struct fitctx f = { .keyed = keyed };
	struct refs_wpage_args a;
	struct refs_page back = {};
	u64 lcns[REFS_REF_LCNS] = {};
	const char *why;
	u32 j, vlen;

	KUNIT_ASSERT_EQ(test, refs_wnode_init(&f.n, &w->v, TID,
					      keyed ? 0xE080 : 0x130, 0, root,
					      NULL, root ? 0x40 : 0,
					      refs_cmp_obj_key, NULL), 0);
	for (j = 0; j < w->v.clusters_per_page; j++)
		lcns[j] = wvol_lcn(w, 0) + j;
	refs_wnode_args(&f.n, &a);
	a.volsig = w->sb.volsig;
	a.lcns = lcns;
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&f.wp, &a), 0);

	/* fill with mixed sizes until a row is refused */
	while (try_row(test, &f, sizes[f.id % ARRAY_SIZE(sizes)] + f.id % 5))
		;
	/* then every length from 400 down to 0, once each, then empty rows */
	for (vlen = 400; vlen > 0; vlen--)
		try_row(test, &f, vlen);
	while (try_row(test, &f, 0))
		;
	KUNIT_ASSERT_TRUE(test, f.n.nrows > 10);
	/* the free bytes: the builder's room is the node's less one slot */
	KUNIT_EXPECT_EQ(test, refs_wpage_room(&f.wp),
			refs_wnode_room(&f.n) > 4 ? refs_wnode_room(&f.n) - 4 : 0);
	KUNIT_ASSERT_EQ(test, refs_wpage_seal(&f.wp), 0);
	back.data = f.wp.data;
	back.size = f.wp.size;
	KUNIT_ASSERT_EQ(test, refs_page_parse(&back, lcns, w->sb.volsig, TID,
					      root ? REFS_PAGE_ROOT : 0), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(f.wp.data + back.ihdr + 0x08),
			refs_wnode_room(&f.n));
	KUNIT_EXPECT_EQ(test, back.nrows, f.n.nrows);
	KUNIT_EXPECT_EQ(test, refs_wchk_page(&back, &w->v, keyed ? 0xE080 : 0x130,
					     WCHK_WRITER, refs_cmp_obj_key, NULL,
					     &why), 0);
	KUNIT_EXPECT_EQ(test, f.n.used, sum_used(&f.n));
	KUNIT_EXPECT_LE(test, f.n.used, refs_wnode_cap(&f.n));
	refs_wpage_free(&f.wp);
	refs_wnode_release(&f.n);
}

static void wnode_fits(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		struct wvol w;

		wvol_open(test, &rb_layouts[i], &w);
		fits_case(test, &w, false, false);
		fits_case(test, &w, true, false);
		fits_case(test, &w, false, true);
		wvol_close(&w);
	}
}

/* Row offset of key index entry @i of a page in @buf */
static u32 row_off(const struct refs_page *pg, const u8 *buf, u32 i)
{
	return refs_le32(buf + pg->ihdr + refs_le32(buf + pg->ihdr + 0x10) +
			 4 * i) & 0xFFFF;
}

struct mut {
	const char *name;
	bool inner;
	void (*edit)(const struct refs_page *pg, u8 *buf);
};

static void m_rows_end(const struct refs_page *pg, u8 *b)
{
	refs_put_le32(b + pg->ihdr + 4, refs_le32(b + pg->ihdr + 4) + 8);
}

static void m_free(const struct refs_page *pg, u8 *b)
{
	refs_put_le32(b + pg->ihdr + 8, refs_le32(b + pg->ihdr + 8) + 4);
}

static void m_count_up(const struct refs_page *pg, u8 *b)
{
	refs_put_le32(b + pg->ihdr + 0x14, refs_le32(b + pg->ihdr + 0x14) + 1);
}

static void m_count_down(const struct refs_page *pg, u8 *b)
{
	refs_put_le32(b + pg->ihdr + 0x14, refs_le32(b + pg->ihdr + 0x14) - 1);
}

static void m_entry_misaligned(const struct refs_page *pg, u8 *b)
{
	u8 *e = b + pg->ihdr + refs_le32(b + pg->ihdr + 0x10) + 4 * 3;

	refs_put_le32(e, refs_le32(e) + 4);
}

static void m_entry_dup(const struct refs_page *pg, u8 *b)
{
	u8 *e = b + pg->ihdr + refs_le32(b + pg->ihdr + 0x10);

	refs_put_le32(e + 8, refs_le32(e + 4));
}

static void m_entry_swap(const struct refs_page *pg, u8 *b)
{
	u8 *e = b + pg->ihdr + refs_le32(b + pg->ihdr + 0x10);
	u32 x = refs_le32(e + 8);

	refs_put_le32(e + 8, refs_le32(e + 16));
	refs_put_le32(e + 16, x);
}

static void m_row_size(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 3);

	refs_put_le32(r, refs_le32(r) + 8);
}

static void m_row_dead(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 5);

	refs_put_le16(r + REFS_ROW_FLAGS_OFF, 4);
}

static void m_key_out(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 2);

	refs_put_le16(r + REFS_ROW_KEY_LEN_OFF, 0x4000);
}

static void m_kidx_over(const struct refs_page *pg, u8 *b)
{
	refs_put_le32(b + pg->ihdr + 0x20, refs_le32(b + pg->ihdr + 0x10) - 8);
}

static void m_leaf_last(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, pg->nrows - 1);

	refs_put_le16(r + REFS_ROW_FLAGS_OFF, REFS_ROW_FLAG_LAST);
}

static void m_inner_no_last(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, pg->nrows - 1);

	refs_put_le16(r + REFS_ROW_FLAGS_OFF, 0);
}

static void m_inner_two_last(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 0);

	refs_put_le16(r + REFS_ROW_FLAGS_OFF, REFS_ROW_FLAG_LAST);
}

static void m_inner_val_len(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 1);

	refs_put_le32(r + REFS_ROW_VAL_LEN_OFF, 0x20);
}

static void m_high_bits(const struct refs_page *pg, u8 *b)
{
	u8 *e = b + pg->ihdr + refs_le32(b + pg->ihdr + 0x10) + 4 * 2;

	refs_put_le32(e, refs_le32(e) & 0xFFFF);
}

static void m_base_key(const struct refs_page *pg, u8 *b)
{
	refs_put_le64(b + pg->ihdr + 0x18, 0x1234);
}

static void m_delta_flag(const struct refs_page *pg, u8 *b)
{
	b[pg->ihdr + REFS_IHDR_NODE_FLAGS_OFF] |= 0x08;
}

static void m_prop2_flag(const struct refs_page *pg, u8 *b)
{
	b[pg->ihdr + REFS_IHDR_NODE_FLAGS_OFF] |= 0x04;
}

static void m_value_off(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 4);

	refs_put_le16(r + REFS_ROW_VAL_OFF_OFF,
		      refs_le16(r + REFS_ROW_VAL_OFF_OFF) + 8);
}

static void m_key_off(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 4);

	refs_put_le16(r + REFS_ROW_KEY_OFF_OFF, 0x18);
}

static void m_inner_value_off(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 2);

	refs_put_le16(r + REFS_ROW_VAL_OFF_OFF, 0x10);
}

static void m_inner_csum(const struct refs_page *pg, u8 *b)
{
	u8 *r = b + pg->ihdr + row_off(pg, b, 1);

	/* the checksum type byte of the reference (F-CSUM-004) */
	r[refs_le16(r + REFS_ROW_VAL_OFF_OFF) + REFS_REF_CSUM_TYPE_OFF] = 9;
}

/* T015: the checker passes on good pages and fails on seeded corruption */
static void wnode_checker(struct kunit *test)
{
	static const struct mut muts[] = {
		{ "row area end", false, m_rows_end },
		{ "free space", false, m_free },
		{ "row count up", false, m_count_up },
		{ "row count down", false, m_count_down },
		{ "key index entry misaligned", false, m_entry_misaligned },
		{ "key index entry twice", false, m_entry_dup },
		{ "key index out of order", false, m_entry_swap },
		{ "row size", false, m_row_size },
		{ "dead flag on a live row", false, m_row_dead },
		{ "key outside its row", false, m_key_out },
		{ "key index end below its start", false, m_kidx_over },
		{ "0x2 row in a leaf", false, m_leaf_last },
		{ "inner node without a last row", true, m_inner_no_last },
		{ "two 0x2 rows", true, m_inner_two_last },
		{ "reference of 0x20 bytes", true, m_inner_val_len },
		{ "reference with another checksum", true, m_inner_csum },
		{ "row count up (inner)", true, m_count_up },
		{ "free space (inner)", true, m_free },
		{ "key index high bits", false, m_high_bits },
		{ "base key in a plain node", false, m_base_key },
		{ "node flag 0x08", false, m_delta_flag },
		{ "node flag 0x04 on a schema without it", false, m_prop2_flag },
		{ "value offset", false, m_value_off },
		{ "key offset", false, m_key_off },
		{ "key index high bits (inner)", true, m_high_bits },
		{ "node flag 0x04 (inner)", true, m_prop2_flag },
		{ "inner value offset", true, m_inner_value_off },
	};
	unsigned int i, k;

	for (i = 0; i < NLAY; i++) {
		struct wvol w;
		struct refs_wnode leaf, inner;
		struct refs_pageref lref, iref, cref;
		struct refs_page *pgs[2] = {};
		u8 key[16], val[24];
		u32 j;

		wvol_open(test, &rb_layouts[i], &w);
		leaf_node(test, &leaf, &w, false);
		memset(val, 0x33, sizeof(val));
		for (j = 0; j < 12; j++) {
			key_of(key, 10 * j);
			KUNIT_ASSERT_EQ(test, refs_wnode_add(&leaf, key, 16, val,
							     8 + 8 * (j % 3), 0), 0);
		}
		wvol_put(test, &w, &leaf, 0, NULL, NULL, &lref);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&inner, &w.v, TID, 0x130, 1,
						      false, NULL, 0,
						      refs_cmp_obj_key, NULL), 0);
		for (j = 0; j < 6; j++) {
			child_ref(&cref, 50 + j);
			key_of(key, 10 * j);
			KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&inner, j == 5 ?
								   NULL : key,
								   j == 5 ? 0 : 16,
								   &cref, j == 5), 0);
		}
		wvol_put(test, &w, &inner, 1, NULL, NULL, &iref);
		KUNIT_ASSERT_EQ(test, refs_page_read(&w.pc, NULL, &lref, TID, 0,
						     &pgs[0]), 0);
		KUNIT_ASSERT_EQ(test, refs_page_read(&w.pc, NULL, &iref, TID, 0,
						     &pgs[1]), 0);
		for (k = 0; k < 2; k++) {
			const char *why = NULL;

			KUNIT_EXPECT_EQ(test, refs_wchk_page(pgs[k], &w.v, 0x130,
							     WCHK_WRITER,
							     refs_cmp_obj_key,
							     NULL, &why), 0);
		}
		for (k = 0; k < ARRAY_SIZE(muts); k++) {
			const struct refs_page *src = pgs[muts[k].inner];
			struct refs_page cp = *src;
			u8 *buf = refs_alloc(src->size);
			const char *why = NULL;
			bool caught;

			KUNIT_ASSERT_NOT_NULL(test, buf);
			memcpy(buf, src->data, src->size);
			cp.data = buf;
			muts[k].edit(&cp, buf);
			caught = refs_wchk_page(&cp, &w.v, 0x130, WCHK_WRITER,
						refs_cmp_obj_key, NULL, &why) != 0;
			KUNIT_EXPECT_EQ_MSG(test, caught, true, "%s",
					    muts[k].name);
			refs_free(buf);
		}
		refs_page_put(pgs[0]);
		refs_page_put(pgs[1]);
		refs_wnode_release(&leaf);
		refs_wnode_release(&inner);
		wvol_close(&w);
	}
}

/* A name row of a record (F-WR-043, F-BTREE-067): key and value, id first */
static u32 name_row(u8 *key, u8 *val, u64 parent, u32 id, u32 *vlen)
{
	u32 i, klen = 8 + 8 + 8 + 8 + 2 * 6;

	memset(key, 0, klen);
	for (i = 0; i < 8; i++)
		key[i] = (u64)id >> (56 - 8 * i);
	refs_put_le16(key + 8, 2);
	refs_put_le16(key + 10, 0x8000);
	refs_put_le16(key + 12, 0x39);
	refs_put_le16(key + 14, 0x0D);
	refs_put_le64(key + 16, parent);
	for (i = 0; i < 6; i++)
		refs_put_le16(key + 32 + 2 * i, 'a' + (id + i) % 20);
	memcpy(val, key + 8, klen - 8);
	*vlen = klen - 8;
	return klen;
}

static int cmp_bytes(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res)
{
	u16 n = alen < blen ? alen : blen;
	int r = memcmp(a, b, n);

	*res = r ? r : (int)alen - (int)blen;
	return 0;
}

/*
 * F-BTREE-067: on 3.7 and 3.14 the name rows of the record schemas are laid
 * out with the value inside the key (value offset 0x18, size header plus
 * key); on 3.4 and in other tables every row is ordinary. A node recognises
 * the form, sizes it so, writes it so, and loads it back the same.
 */
static void wnode_inkey_rows(struct kunit *test)
{
	static const u32 schemas[] = { 0x1C0, 0x1D0, 0x1E0, 0x1F0, 0x130 };
	unsigned int i, k;

	for (i = 0; i < NLAY; i++) {
		for (k = 0; k < ARRAY_SIZE(schemas); k++) {
			static struct wvol w;
			static struct refs_wnode n, back;
			struct refs_wpage_args a;
			struct refs_wpage wp;
			struct refs_page *rd = NULL;
			struct refs_pageref ref;
			u8 key[64], val[64], odd[64];
			u32 j, vlen, klen, minor, want;
			bool rule;

			wvol_open(test, &rb_layouts[i], &w);
			minor = w.v.minor;
			rule = minor >= 7 && schemas[k] != 0x130;
			KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID,
							      schemas[k], 0, false, NULL,
							      0, cmp_bytes, NULL), 0);
			for (j = 0; j < 9; j++) {
				klen = name_row(key, val, 0x600, j, &vlen);
				want = rule ? (16 + klen + 7) / 8 * 8 :
					      (((16 + klen + 7) / 8 * 8) + vlen + 7) / 8 * 8;
				KUNIT_ASSERT_EQ(test, refs_wnode_row_fits(&n, key, klen,
									  val, vlen),
						true);
				KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, klen, val,
								     vlen, 0), 0);
				KUNIT_EXPECT_EQ(test, n.rows[j].inkey, rule);
				KUNIT_EXPECT_EQ(test, n.rows[j].size, want);
			}
			/* a 0x39 key whose value is not the key part: ordinary */
			klen = name_row(key, val, 0x600, 99, &vlen);
			memcpy(odd, val, vlen);
			odd[3] ^= 1;
			KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, klen, odd, vlen,
							     0), 0);
			j = 0;
			while (n.rows[j].val_len == vlen &&
			       !memcmp(n.rows[j].val, n.rows[j].key + 8, vlen))
				j++;
			KUNIT_EXPECT_FALSE(test, n.rows[j].inkey);
			KUNIT_EXPECT_EQ(test, n.rows[j].size,
					(((16 + klen + 7) / 8 * 8) + vlen + 7) / 8 * 8);

			/* the page: the rows in their form, accepted by the reader */
			wvol_put(test, &w, &n, 0, NULL, NULL, &ref);
			KUNIT_ASSERT_EQ(test, refs_page_read(&w.pc, NULL, &ref, TID,
							     0, &rd), 0);
			KUNIT_EXPECT_EQ(test, refs_wchk_page(rd, &w.v, schemas[k],
							     WCHK_WRITER, cmp_bytes,
							     NULL, NULL), 0);
			for (j = 0; j < rd->nrows; j++) {
				u32 off = refs_le32(rd->data + rd->ihdr +
						    refs_le32(rd->data + rd->ihdr + 0x10) +
						    4 * j) & 0xFFFF;
				const u8 *r = rd->data + rd->ihdr + off;
				bool ik = n.rows[j].inkey;

				KUNIT_EXPECT_EQ(test, refs_le16(r + REFS_ROW_VAL_OFF_OFF),
						ik ? 0x18 : (16 + n.rows[j].key_len + 7) / 8 * 8);
				KUNIT_EXPECT_EQ(test, refs_le32(r), n.rows[j].size);
			}
			/* loaded back: the same rows in the same forms */
			KUNIT_ASSERT_EQ(test, refs_wnode_load(&back, &w.v, rd,
							      schemas[k], cmp_bytes,
							      NULL), 0);
			KUNIT_EXPECT_EQ(test, back.nrows, n.nrows);
			for (j = 0; j < n.nrows; j++) {
				KUNIT_EXPECT_EQ(test, back.rows[j].inkey, n.rows[j].inkey);
				KUNIT_EXPECT_EQ(test, back.rows[j].size, n.rows[j].size);
			}
			KUNIT_EXPECT_EQ(test, back.used, n.used);
			refs_wnode_release(&back);
			refs_page_put(rd);

			/* the page builder's own refusals of the form */
			refs_wnode_args(&n, &a);
			a.volsig = w.sb.volsig;
			a.lcns = (const u64[]){ 50, 51, 52, 53 };
			KUNIT_ASSERT_EQ(test, refs_wpage_init(&wp, &a), 0);
			klen = name_row(key, val, 0x600, 1, &vlen);
			{
				struct refs_row row = { .key = key, .key_len = klen,
							.val = val, .val_len = vlen };

				KUNIT_EXPECT_EQ(test, refs_wpage_add_row_inkey(&wp, &row),
						minor >= 7 ? 0 : -EINVAL);
				row.val = odd;
				row.key = key;
				KUNIT_EXPECT_EQ(test, refs_wpage_add_row_inkey(&wp, &row),
						-EINVAL);
			}
			refs_wpage_free(&wp);
			/* fill a page with name rows: the node's answer is the
			 * builder's, for every row up to the first refusal
			 */
			refs_wnode_release(&n);
			KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID,
							      schemas[k], 0, false, NULL,
							      0, cmp_bytes, NULL), 0);
			refs_wnode_args(&n, &a);
			a.volsig = w.sb.volsig;
			a.lcns = (const u64[]){ 50, 51, 52, 53 };
			KUNIT_ASSERT_EQ(test, refs_wpage_init(&wp, &a), 0);
			for (j = 0; j < 4000; j++) {
				struct refs_row row;
				bool pred;
				int ret;

				klen = name_row(key, val, 0x600, 1000 + j, &vlen);
				row = (struct refs_row){ .key = key, .key_len = klen,
							 .val = val, .val_len = vlen };
				pred = refs_wnode_row_fits(&n, key, klen, val, vlen);
				ret = rule ? refs_wpage_add_row_inkey(&wp, &row) :
					     refs_wpage_add_row(&wp, &row);
				KUNIT_ASSERT_TRUE(test, ret == 0 || ret == -ENOSPC);
				KUNIT_ASSERT_EQ(test, pred, ret == 0);
				if (ret)
					break;
				KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, klen, val,
								     vlen, 0), 0);
			}
			KUNIT_EXPECT_LT(test, j, 4000);
			KUNIT_EXPECT_EQ(test, refs_wpage_room(&wp),
					refs_wnode_room(&n) > 4 ? refs_wnode_room(&n) - 4 : 0);
			refs_wpage_free(&wp);
			refs_wnode_release(&n);
			wvol_close(&w);
		}
	}
}

/* A row bigger than an empty page holds is refused when it is added */
static void wnode_too_big(struct kunit *test)
{
	static struct wvol w;
	static struct refs_wnode n;
	struct refs_wpage_args a;
	struct refs_wpage wp;
	u8 key[16], *val = refs_zalloc(70000);
	u32 cap, vmax;
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, val);
	for (i = 0; i < NLAY; i++) {
		struct refs_row row = { .key = key, .key_len = 16, .val = val };
		u64 lcns[REFS_REF_LCNS] = {};

		wvol_open(test, &rb_layouts[i], &w);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 0,
						      false, NULL, 0,
						      refs_cmp_obj_key, NULL), 0);
		cap = refs_wnode_cap(&n);
		/* the largest value whose row and key index slot fit alone */
		vmax = (cap - 4 - 32) / 8 * 8;
		key_of(key, 1);
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, vmax + 8, 0),
				-E2BIG);
		KUNIT_EXPECT_EQ(test, n.nrows, 0);
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, vmax, 0), 0);
		KUNIT_EXPECT_EQ(test, refs_wnode_room(&n), cap - n.used);
		/* and the page builder takes exactly that row, not a bigger one */
		lcns[0] = wvol_lcn(&w, 0);
		if (w.v.clusters_per_page == 4) {
			lcns[1] = lcns[0] + 1;
			lcns[2] = lcns[0] + 2;
			lcns[3] = lcns[0] + 3;
		}
		refs_wnode_args(&n, &a);
		a.volsig = w.sb.volsig;
		a.lcns = lcns;
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&wp, &a), 0);
		row.val_len = vmax;
		KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&wp, &row), 0);
		refs_wpage_free(&wp);
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&wp, &a), 0);
		row.val_len = vmax + 8;
		KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&wp, &row), -ENOSPC);
		refs_wpage_free(&wp);
		refs_wnode_release(&n);
		wvol_close(&w);
	}
	refs_free(val);
}

/*
 * Index root +0x16 (F-BTREE-065) and the root area (the container table's
 * data block, F-CONT-019): a root node writes them, the loader takes them
 * from the page, a clone and an edited node keep them, the page made again
 * holds them; a new node starts with +0x16 = 0
 */
static void wnode_root16(struct kunit *test)
{
	static struct wvol w;
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		struct refs_wnode n, m, c;
		struct refs_pageref ref;
		struct refs_tree t;
		struct refs_page *pg;
		u8 key[16], val[8] = { 1 }, tsa[64];
		u32 k;

		/* a root area with content (as the container table's, F-CONT-019) */
		for (k = 0; k < sizeof(tsa); k++)
			tsa[k] = 0x40 + k;
		wvol_open(test, &rb_layouts[i], &w);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 0, true,
						      tsa, sizeof(tsa),
						      refs_cmp_obj_key, NULL), 0);
		KUNIT_EXPECT_EQ(test, n.root16, 0);
		for (k = 0; k < 4; k++) {
			key_of(key, 10 + k);
			KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, 16, val, 8, 0), 0);
		}
		n.root16 = 2;
		wvol_put(test, &w, &n, 0, NULL, NULL, &ref);
		wvol_tree(&w, TID, refs_cmp_obj_key, &ref, &t);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(pg->data + REFS_HDR_SIZE + 0x16), 2);
		/* load, edit, clone, make again */
		KUNIT_ASSERT_EQ(test, refs_wnode_load(&m, &w.v, pg, 0x130,
						      refs_cmp_obj_key, NULL), 0);
		refs_page_put(pg);
		KUNIT_EXPECT_EQ(test, m.root16, 2);
		key_of(key, 99);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&m, key, 16, val, 8, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wnode_clone(&c, &m), 0);
		KUNIT_EXPECT_EQ(test, c.root16, 2);
		wvol_put(test, &w, &c, 1, NULL, NULL, &ref);
		wvol_tree(&w, TID, refs_cmp_obj_key, &ref, &t);
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(pg->data + REFS_HDR_SIZE + 0x16), 2);
		KUNIT_EXPECT_EQ(test, refs_le16(pg->data + REFS_HDR_SIZE + 0x14), 2);
		KUNIT_EXPECT_EQ(test, pg->nrows, 5);
		/* the root area came through load, edit and clone */
		KUNIT_EXPECT_MEMEQ(test, pg->data + REFS_HDR_SIZE + 0x28, tsa,
				   sizeof(tsa));
		refs_page_put(pg);
		refs_wnode_release(&c);
		refs_wnode_release(&m);
		refs_wnode_release(&n);
		wvol_close(&w);
	}
}

/* An embedded root loads as a root node with the room of its value (2.1) */
static void wnode_embedded_load(struct kunit *test)
{
	static struct wvol w;
	static struct refs_wnode n, back;
	struct refs_pageref ref;
	struct refs_page *rd = NULL, *emb;
	u8 *buf = refs_alloc(65536);
	u64 pb = 0, rows = 3;
	u8 key[16], val[8] = {};
	u32 len, j;

	KUNIT_ASSERT_NOT_NULL(test, buf);
	wvol_open(test, &rb_layouts[2], &w);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0xE030, 0, true,
					      NULL, 0x40, refs_cmp_obj_key, NULL), 0);
	for (j = 0; j < 3; j++) {
		key_of(key, j);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, 16, val, 8, 0), 0);
	}
	wvol_put(test, &w, &n, 0, &pb, &rows, &ref);
	KUNIT_ASSERT_EQ(test, refs_page_read(&w.pc, NULL, &ref, TID,
					     REFS_PAGE_ROOT, &rd), 0);
	/* as a page it loads */
	KUNIT_ASSERT_EQ(test, refs_wnode_load(&back, &w.v, rd, 0xE030,
					      refs_cmp_obj_key, NULL), 0);
	refs_wnode_release(&back);
	len = rb_embed_root(buf, rd->data);
	emb = refs_zalloc(sizeof(*emb));
	KUNIT_ASSERT_NOT_NULL(test, emb);
	KUNIT_ASSERT_EQ(test, refs_node_embedded(emb, buf, len, TID, 0), 0);
	/* 2.1: it loads, with the value's own room instead of a page's */
	KUNIT_ASSERT_EQ(test, refs_wnode_load(&back, &w.v, emb, 0xE030,
					      refs_cmp_obj_key, NULL), 0);
	KUNIT_EXPECT_EQ(test, back.nrows, 3);
	KUNIT_EXPECT_TRUE(test, back.root);
	KUNIT_EXPECT_EQ(test, back.tsa_len, 0x40);
	KUNIT_EXPECT_EQ(test, back.space, len - emb->ihdr);
	KUNIT_EXPECT_EQ(test, back.tree_rows, 3);
	KUNIT_EXPECT_EQ(test, back.used, n.used);
	refs_wnode_release(&back);
	refs_page_put(emb);
	refs_page_put(rd);
	refs_wnode_release(&n);
	wvol_close(&w);
	refs_free(buf);
}

/* A key order that folds ASCII case, like a case-insensitive directory */
static int cmp_fold(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		    u16 blen, int *res)
{
	u16 i, n = alen < blen ? alen : blen;

	for (i = 0; i < n; i++) {
		u8 x = a[i], y = b[i];

		if (x >= 'A' && x <= 'Z')
			x += 32;
		if (y >= 'A' && y <= 'Z')
			y += 32;
		if (x != y) {
			*res = x < y ? -1 : 1;
			return 0;
		}
	}
	*res = (int)alen - (int)blen;
	return 0;
}

/*
 * The page builder's rules for a row are the node's rules at insert time:
 * the embedded flag (not on 3.4, a multiple of 8, at least 0x28 bytes), the
 * reference of an inner row (volume checksum type, valid bytes), and the
 * in-key form of a name row, which takes no row flags.
 */
static void wnode_row_rules(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct refs_wnode n;
		struct refs_pageref ref;
		u8 key[64], val[64], rv[REFS_REF_ROW_SIZE];
		u32 vlen, klen;
		bool m4;

		wvol_open(test, &rb_layouts[i], &w);
		m4 = w.v.minor == 4;
		memset(val, 0x5A, sizeof(val));
		/* the embedded flag */
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 0, false,
						      NULL, 0, refs_cmp_obj_key, NULL), 0);
		key_of(key, 1);
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 0x28,
						     REFS_ROW_FLAG_EMBEDDED),
				m4 ? -EINVAL : 0);
		key_of(key, 2);
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 0x2C,
						     REFS_ROW_FLAG_EMBEDDED), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 0x20,
						     REFS_ROW_FLAG_EMBEDDED), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wnode_new_size(&n, key, 16, val, 0x30,
							  REFS_ROW_FLAG_EMBEDDED,
							  &vlen), m4 ? -EINVAL : 0);
		/* a replace is checked the same way */
		key_of(key, 3);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, 16, val, 0x30, 0), 0);
		KUNIT_EXPECT_EQ(test, refs_wnode_replace(&n, key, 16, val, 0x2C,
							 REFS_ROW_FLAG_EMBEDDED),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wnode_replace(&n, key, 16, val, 0x30,
							 REFS_ROW_FLAG_EMBEDDED),
				m4 ? -EINVAL : 0);
		refs_wnode_release(&n);

		/* an inner row: a good reference, then bad ones */
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 1, false,
						      NULL, 0, refs_cmp_obj_key, NULL), 0);
		child_ref(&ref, 5);
		key_of(key, 10);
		KUNIT_ASSERT_EQ(test, refs_pageref_put(rv, sizeof(rv), &ref), 0);
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, rv, sizeof(rv), 0),
				0);
		memset(rv, 0, sizeof(rv));
		key_of(key, 11);
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, rv, sizeof(rv), 0),
				-EINVAL);
		KUNIT_ASSERT_EQ(test, refs_pageref_put(rv, sizeof(rv), &ref), 0);
		rv[REFS_REF_CSUM_TYPE_OFF] = 0x77;
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, rv, sizeof(rv), 0),
				-EINVAL);
		key_of(key, 10);
		KUNIT_EXPECT_EQ(test, refs_wnode_replace(&n, key, 16, rv,
							 sizeof(rv), 0), -EINVAL);
		KUNIT_EXPECT_EQ(test, n.nrows, 1);
		refs_wnode_release(&n);

		/* a name row with row flags is not in the in-key form */
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x1C0, 0, false,
						      NULL, 0, cmp_bytes, NULL), 0);
		klen = name_row(key, val, 0x600, 7, &vlen);
		/* 48 and 40 bytes: an embedded root's length */
		klen = 48;
		vlen = 40;
		memset(key + 44, 0x61, 4);
		memcpy(val, key + 8, vlen);
		KUNIT_EXPECT_FALSE(test, refs_wnode_inkey_row(key, klen, val, vlen,
							      REFS_ROW_FLAG_EMBEDDED));
		KUNIT_EXPECT_TRUE(test, refs_wnode_inkey_row(key, klen, val, vlen, 0));
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, klen, val, vlen,
						     REFS_ROW_FLAG_EMBEDDED),
				m4 ? -EINVAL : 0);
		if (!m4) {
			KUNIT_EXPECT_FALSE(test, n.rows[0].inkey);
			KUNIT_EXPECT_EQ(test, n.rows[0].size,
					refs_wnode_row_size(&n, klen, vlen));
		}
		refs_wnode_release(&n);
		/* the shared predicate: record schemas on 3.7 and later only */
		KUNIT_EXPECT_EQ(test, refs_wnode_inkey_schema(w.v.minor, 0x1C0),
				!m4);
		KUNIT_EXPECT_EQ(test, refs_wnode_inkey_schema(w.v.minor, 0x1F0),
				!m4);
		KUNIT_EXPECT_FALSE(test, refs_wnode_inkey_schema(w.v.minor, 0x1A0));
		KUNIT_EXPECT_FALSE(test, refs_wnode_inkey_schema(w.v.minor, 0xE030));
		wvol_close(&w);
	}
}

/*
 * A replace in a case-folding table finds the row by the caller's key but
 * keeps the stored one: the row's form and size follow the stored key, so a
 * name row stays in its in-key form (the page builder reads the stored key)
 */
static void wnode_replace_stored_key(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct refs_wnode n;
		u8 key[64], val[64], upper[64];
		u32 vlen, klen, j;
		bool rule;

		wvol_open(test, &rb_layouts[i], &w);
		rule = w.v.minor >= 7;
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x1C0, 0, false,
						      NULL, 0, cmp_fold, NULL), 0);
		klen = name_row(key, val, 0x600, 7, &vlen);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, klen, val, vlen, 0), 0);
		KUNIT_ASSERT_EQ(test, n.rows[0].inkey, rule);
		/* the caller's key differs in case: no longer the value's bytes */
		memcpy(upper, key, klen);
		for (j = 32; j < klen; j++)
			if (upper[j] >= 'a' && upper[j] <= 'z')
				upper[j] -= 32;
		KUNIT_ASSERT_NE(test, memcmp(upper, key, klen), 0);
		KUNIT_EXPECT_EQ(test, refs_wnode_replace(&n, upper, klen, val, vlen,
							 0), 0);
		KUNIT_EXPECT_MEMEQ(test, n.rows[0].key, key, klen);
		KUNIT_EXPECT_EQ(test, n.rows[0].inkey, rule);
		KUNIT_EXPECT_EQ(test, n.rows[0].size,
				rule ? (16 + klen + 7) / 8 * 8 :
				       refs_wnode_row_size(&n, klen, vlen));
		KUNIT_EXPECT_EQ(test, sum_used(&n), n.used);
		/* a missing key with a bad row is still reported as bad */
		key_of(key, 9);
		KUNIT_EXPECT_EQ(test, refs_wnode_replace(&n, key, 16, val, 8,
							 REFS_ROW_FLAG_LAST),
				-EINVAL);
		refs_wnode_release(&n);
		wvol_close(&w);
	}
}

/* Loads the 1.x bytes @b (a root page, or a value when @emb) */
static int v1x_load(struct refs_wnode *n, const struct refs_vbr *v, u8 *b,
		    u32 len, u32 schema, bool emb)
{
	u64 lcn[REFS_REF_LCNS] = { refs_le64(b) };
	struct refs_page pg = { .data = b, .size = len };
	int ret;

	if (emb)
		ret = refs_node_embedded(&pg, b, len, 0x701, REFS_PAGE_V1X);
	else
		ret = refs_page_parse(&pg, lcn, 0, refs_le64(b + 0x18),
				      REFS_PAGE_V1X | REFS_PAGE_ROOT);
	if (ret)
		return ret == -REFS_EFSCORRUPTED ? -EIO : ret;
	return refs_wnode_load(n, v, &pg, schema, NULL, NULL);
}

/*
 * ReFS 1.x roots (spec 057 T022 (b), (c)): what a node keeps of them, the
 * room up to the fixed key index end, and a root of another form refused
 * before anything is changed. The damage is planted behind the checksum,
 * which refs_page_read() has checked before.
 */
static void wnode_v1x(struct kunit *test)
{
	static const struct {
		u32 schema, tsa, cap;
		bool emb;
	} k[] = {
		{ 0x110, 0x80, 0x258, true }, { 0x120, 0x60, 0xB8, true },
		{ 0x130, 0xC0, 0x3560, false }, { 0xE010, 0x10, 0x3F78, false },
		{ 0xE030, 0xC8, 0x3550, false },
	};
	u64 lcn[REFS_REF_LCNS] = { 0x123 };
	struct refs_vbr v;
	u32 i, ps, sp;

	rb_v1x_geom(&v, 2, 4096);
	KUNIT_EXPECT_EQ(test, refs_wnode_geometry(&v, false, 0, &ps, &sp), 0);
	KUNIT_EXPECT_EQ(test, ps, 0x4000);
	KUNIT_EXPECT_EQ(test, sp, 0x4000 - 0x38);
	for (i = 0; i < ARRAY_SIZE(k); i++) {
		u32 len = k[i].schema == 0x110 ? 0x410 : 0x160;
		u32 root = 0x28 + k[i].tsa, end = root + k[i].cap + 0x20, j;
		struct refs_wnode n = {}, c = {}, m = {};
		struct refs_wpage pg = {};
		struct refs_wpage_args a;
		u8 key[16] = { 4 }, val[64] = { 4 }, *b, *b2;
		u8 *ir;

		KUNIT_EXPECT_EQ(test, refs_wnode_init(&n, &v, 0x701, k[i].schema,
						      0, true, NULL, 0x40, NULL,
						      NULL), -EINVAL);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &v, 0x701, k[i].schema,
						      0, true, NULL, k[i].tsa,
						      refs_cmp_extent_key, NULL), 0);
		KUNIT_EXPECT_EQ(test, refs_wnode_cap(&n), k[i].cap);
		KUNIT_EXPECT_EQ(test, !n.own, k[i].schema == 0x120 ||
				k[i].schema == 0xE010);
		KUNIT_EXPECT_EQ(test, n.root_flags, !n.own);
		/* flag 0x8 stays with the row, 3.x's 0x1 is not one of 1.x */
		KUNIT_EXPECT_EQ(test, refs_wnode_add(&n, key, 16, val, 64, 1),
				-EINVAL);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(&n, key, 16, val, 64, 8), 0);
		n.tree_rows = 1;
		if (n.own) {
			n.own->n = 1;
			n.own->rows[0].start = 0xE4;
			n.own->rows[0].set = 5;
		} else {
			n.root_flags = 3;	/* seen on stream tables */
		}
		b = refs_zalloc(0x4000);
		b2 = refs_zalloc(0x4000);
		KUNIT_ASSERT_TRUE(test, b && b2);
		if (k[i].emb) {
			KUNIT_EXPECT_EQ(test, refs_wnode_emit_emb(&n, b, len - 8,
								  &ps), -ENOSPC);
			KUNIT_ASSERT_EQ(test, refs_wnode_emit_emb(&n, b, 0x4000,
								  &ps), 0);
			KUNIT_ASSERT_EQ(test, ps, len);
		} else {
			KUNIT_EXPECT_EQ(test, refs_wnode_emit_emb(&n, b, 0x4000,
								  &ps), -EINVAL);
			len = 0x4000;
			refs_wnode_args(&n, &a);
			a.lcns = lcn;
			KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
			KUNIT_ASSERT_EQ(test, refs_wnode_emit(&n, &pg), 0);
			KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
			memcpy(b, pg.data, len);
			refs_wpage_free(&pg);
		}
		ir = b2 + (k[i].emb ? 0 : 0x30);

		/* loaded, copied, given to a new root: all of it is kept */
		memcpy(b2, b, len);
		KUNIT_ASSERT_EQ(test, v1x_load(&m, &v, b2, len, k[i].schema,
					       k[i].emb), 0);
		KUNIT_EXPECT_EQ(test, m.root_flags, n.root_flags);
		KUNIT_EXPECT_EQ(test, refs_wnode_cap(&m), k[i].cap);
		KUNIT_EXPECT_EQ(test, m.rows[0].flags, 8);
		KUNIT_ASSERT_EQ(test, refs_wnode_clone(&c, &m), 0);
		KUNIT_EXPECT_EQ(test, c.root_flags, n.root_flags);
		KUNIT_ASSERT_EQ(test, !c.own, !n.own);
		if (c.own) {
			KUNIT_EXPECT_TRUE(test, c.own != m.own);
			KUNIT_EXPECT_EQ(test, c.own->rows[0].start, 0xE4);
			KUNIT_EXPECT_EQ(test, c.own->rows[0].set, 5);
		}
		refs_wnode_release(&c);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&c, &v, 0x701, k[i].schema,
						      1, true, NULL, k[i].tsa,
						      NULL, NULL), 0);
		refs_wnode_keep_root(&c, &m);
		KUNIT_EXPECT_EQ(test, c.root_flags, n.root_flags);
		KUNIT_EXPECT_EQ(test, !c.own, !n.own);
		KUNIT_EXPECT_NULL(test, m.own);
		if (c.own)
			KUNIT_EXPECT_EQ(test, c.own->rows[0].start, 0xE4);
		refs_wnode_release(&c);
		refs_wnode_release(&m);

		/* the key index ends 8 bytes earlier: another form */
		memcpy(b2, b, len);
		for (j = 0; j < 4; j++)
			ir[end - 12 + j] = ir[end - 4 + j];
		refs_put_le32(ir + root + 0x18, k[i].cap + 0x18);
		refs_put_le32(ir + root + 0x10, k[i].cap + 0x14);
		KUNIT_EXPECT_NE(test, v1x_load(&m, &v, b2, len, k[i].schema,
					       k[i].emb), 0);
		KUNIT_EXPECT_NULL(test, m.rows);

		/* a second root said to be there or not, against the kind */
		memcpy(b2, b, len);
		refs_put_le32(ir + 8, refs_le32(ir + 8) ^ 1);
		KUNIT_EXPECT_EQ(test, v1x_load(&m, &v, b2, len, k[i].schema,
					       k[i].emb), -EOPNOTSUPP);
		KUNIT_EXPECT_NULL(test, m.rows);
		/* damage in it */
		if (n.own) {
			memcpy(b2, b, len);
			ir[end + 0x30]++;	/* the clear bits of all rows */
			KUNIT_EXPECT_EQ(test, v1x_load(&m, &v, b2, len,
						       k[i].schema, k[i].emb),
					-REFS_EFSCORRUPTED);
			KUNIT_EXPECT_NULL(test, m.own);
		}
		/* a directory's record: no second root, zeros */
		if (k[i].schema == 0x110) {
			refs_wnode_no_own(&n);
			KUNIT_ASSERT_EQ(test, refs_wnode_emit_emb(&n, b, 0x4000,
								  &ps), 0);
			for (j = end, sp = 0; j < len; j++)
				sp |= b[j];
			KUNIT_EXPECT_EQ(test, sp, 0);
			KUNIT_ASSERT_EQ(test, v1x_load(&m, &v, b, len, 0x110,
						       true), 0);
			KUNIT_EXPECT_NULL(test, m.own);
			refs_wnode_release(&m);
			b[len - 1] = 1;
			KUNIT_EXPECT_EQ(test, v1x_load(&m, &v, b, len, 0x110,
						       true), -EOPNOTSUPP);
		}
		refs_free(b);
		refs_free(b2);
		refs_wnode_release(&n);
	}
}

static struct kunit_case refs_wnode_test_cases[] = {
	KUNIT_CASE(wnode_geometry),
	KUNIT_CASE(wnode_load_builder),
	KUNIT_CASE(wnode_dead_rows),
	KUNIT_CASE(wnode_add_replace_remove),
	KUNIT_CASE(wnode_inner),
	KUNIT_CASE(wnode_fits),
	KUNIT_CASE(wnode_checker),
	KUNIT_CASE(wnode_inkey_rows),
	KUNIT_CASE(wnode_too_big),
	KUNIT_CASE(wnode_root16),
	KUNIT_CASE(wnode_embedded_load),
	KUNIT_CASE(wnode_row_rules),
	KUNIT_CASE(wnode_replace_stored_key),
	KUNIT_CASE(wnode_v1x),
	{}
};

static struct kunit_suite refs_wnode_test_suite = {
	.name = "refs_wnode",
	.test_cases = refs_wnode_test_cases,
};

kunit_test_suite(refs_wnode_test_suite);
