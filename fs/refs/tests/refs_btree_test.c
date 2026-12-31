// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_btree_test.c - KUnit tests for the bounded B+ tree walk, lookup and
 * second-copy handling (F-BTREE-023 to F-BTREE-059, F-CKPT-043; spec 003
 * FR-051 to FR-054, plan "B+ tree cursor" and "Second copies"). Keys and
 * values are invented.
 */
#include <kunit/test.h>

#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_ns.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wver.h"
#include "refs_build.h"
#include "refs_overlay.h"

#define TID	0x02
#define TID2	0x04
#define MAXN	64

static const struct refs_bparams b4 = { 14, 4096, 192 };
static const struct refs_bparams b64 = { 14, 65536, 48 };

/* Tree shapes: rows, rows per leaf, children per inner node */
static const u32 shapes[3][3] = {
	{ 5, 8, 8 },	/* one leaf */
	{ 20, 6, 8 },	/* 4 leaves + root: 2 levels */
	{ 60, 4, 4 },	/* 15 leaves, 4 inner, root: 3 levels */
};

static const u32 shape_pages[3] = { 1, 5, 20 };

static u64 ids[MAXN];

static void make_ids(void)
{
	unsigned int i;

	for (i = 0; i < MAXN; i++)
		ids[i] = 0x700 + 2 * i;	/* odd IDs are absent */
}

/* A volume with one or two trees through an overlay */
struct tv {
	const struct refs_bparams *bp;
	struct refs_dev *ov;
	struct refs_vbr v;
	struct refs_pctx pc;
	struct refs_pageref root[2];
	u32 npages[2];
};

static int tv_open(struct tv *tv, const struct refs_bparams *bp, u8 *vol)
{
	u8 sec[REFS_VBR_SECTOR_SIZE];
	struct refs_dev *dev = NULL;
	int ret;

	tv->bp = bp;
	rb_vbr(sec, bp);
	ret = refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp), false, &tv->v);
	if (!ret)
		ret = refs_memdev_create(vol, rb_bytes(bp), &dev);
	if (!ret)
		ret = refs_overlay_create(dev, &tv->ov);
	memset(&tv->pc, 0, sizeof(tv->pc));
	tv->pc.dev = tv->ov;
	tv->pc.v = &tv->v;
	tv->pc.volsig = RB_VOLSIG;
	tv->pc.cops = NULL;
	tv->pc.cache = NULL;
	return ret;
}

/* Build tree 0 (and tree 1 with @n2 rows when @n2 > 0) and open them */
static int tv_build(struct tv *tv, const struct refs_bparams *bp, u32 n,
		    u32 pl, u32 pi, int fault, u32 n2)
{
	u8 *vol = refs_zalloc(rb_bytes(bp));
	u8 r[2][REFS_REF_SIZE_SMALL];
	u32 cpp = rb_cpp(bp);
	int ret, k;

	if (!vol)
		return -ENOMEM;
	make_ids();
	ret = rb_tree(vol, bp, 1, TID, 0xE030, ids, n, pl, pi, fault, r[0],
		      &tv->npages[0]);
	if (!ret && n2)
		ret = rb_tree(vol, bp, 1 + tv->npages[0] * cpp, TID2, 0xE030,
			      ids, n2, pl, pi, 0, r[1], &tv->npages[1]);
	if (!ret)
		ret = tv_open(tv, bp, vol);
	refs_free(vol);
	for (k = 0; !ret && k < (n2 ? 2 : 1); k++)
		ret = refs_pageref_parse(r[k], sizeof(r[k]), sizeof(r[k]), cpp,
					 &tv->root[k]);
	return ret;
}

/* LCN of leaf @j of tree @k (leaves are built first, in order) */
static u64 leaf_lcn(const struct tv *tv, int k, u32 j)
{
	u32 cpp = rb_cpp(tv->bp);

	return 1 + ((k ? tv->npages[0] : 0) + j) * cpp;
}

static int damage(struct tv *tv, u64 lcn)
{
	return rb_overlay_flip(tv->ov, lcn * tv->bp->cluster_size + 0x200, 1);
}

static void tree_of(struct tv *tv, int k, struct refs_tree *t)
{
	memset(t, 0, sizeof(*t));
	t->pc = &tv->pc;
	t->cmap = NULL;
	t->root = &tv->root[k];
	t->table_id = k ? TID2 : TID;
	t->cmp = refs_cmp_obj_key;
}

/* Collects delivered IDs and checks each value */
struct col {
	u64 id[MAXN * 2];
	u32 n;
	bool bad_val;
	u32 fail_at;	/* return -EINTR at this row (1-based); 0: never */
};

static int collect(void *ctx, const struct refs_row *row)
{
	struct col *c = ctx;
	u64 id;

	if (row->key_len != 16 || row->val_len != 8 || c->n >= MAXN * 2) {
		c->bad_val = true;
		return -EINVAL;
	}
	id = refs_le64(row->key + 8);
	if (refs_le64(row->val) != rb_tree_val(id))
		c->bad_val = true;
	c->id[c->n++] = id;
	if (c->fail_at && c->n == c->fail_at)
		return -EINTR;
	return 0;
}

/* All @n IDs exactly once, in order */
static bool col_is_all(const struct col *c, u32 n)
{
	u32 i;

	if (c->n != n || c->bad_val)
		return false;
	for (i = 0; i < n; i++)
		if (c->id[i] != ids[i])
			return false;
	return true;
}

static int lookup(struct refs_tree *t, u64 id, struct col *c)
{
	u8 key[16];

	rb_obj_key(key, id);
	return refs_tree_lookup(t, key, 16, collect, c, NULL);
}

static void btree_shapes_iter_and_lookup(struct kunit *test)
{
	const struct refs_bparams *bps[2] = { &b4, &b64 };
	unsigned int b, s, i;

	for (b = 0; b < 2; b++) {
		for (s = 0; s < 3; s++) {
			u32 n = shapes[s][0];
			struct refs_tree_info info;
			struct refs_tree t = {};
			struct col c = {};
			struct tv tv = {};

			KUNIT_ASSERT_EQ(test, tv_build(&tv, bps[b], n, shapes[s][1],
						       shapes[s][2], 0, 0), 0);
			KUNIT_EXPECT_EQ(test, tv.npages[0], shape_pages[s]);
			tree_of(&tv, 0, &t);
			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, &info),
					0);
			KUNIT_EXPECT_TRUE(test, col_is_all(&c, n));
			KUNIT_EXPECT_EQ(test, info.pages, shape_pages[s]);
			KUNIT_EXPECT_EQ(test, info.rows, n);
			KUNIT_EXPECT_EQ(test, info.root_level, s);
			KUNIT_EXPECT_EQ(test, info.schema, 0xE030);

			/* every key found with its value; absent keys not */
			for (i = 0; i < n; i++) {
				c.n = 0;
				KUNIT_EXPECT_EQ(test, lookup(&t, ids[i], &c), 0);
				KUNIT_EXPECT_EQ(test, c.n, 1);
				KUNIT_EXPECT_EQ(test, c.id[0], ids[i]);
				KUNIT_EXPECT_EQ(test, lookup(&t, ids[i] + 1, &c),
						-ENOENT);
			}
			KUNIT_EXPECT_EQ(test, lookup(&t, ids[0] - 1, &c), -ENOENT);
			KUNIT_EXPECT_EQ(test, lookup(&t, 0, &c), -ENOENT);
			KUNIT_EXPECT_EQ(test, lookup(&t, U64_MAX, &c), -ENOENT);
			KUNIT_EXPECT_FALSE(test, c.bad_val);
			/* a key of the wrong form */
			KUNIT_EXPECT_EQ(test, refs_tree_lookup(&t, (const u8 *)"short",
							       5, collect, &c,
							       NULL),
					-REFS_EFSCORRUPTED);
			/* a callback that stops early */
			c.n = 0;
			c.fail_at = 3;
			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL),
					-EINTR);
			KUNIT_EXPECT_EQ(test, c.n, 3);
			refs_dev_put(tv.ov);
		}
	}
}

/* Expected results of a walk and of a lookup of ids[0] per fault */
static const struct {
	int fault;
	int iter;
	int look;
} faults[] = {
	{ RB_FAULT_LEAF_FLAG, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
	{ RB_FAULT_LEAF_ORDER, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
	/* a count below the rows: read (F-BTREE-024, Q-111) */
	{ RB_FAULT_ROWS, 0, 0 },
	{ RB_FAULT_PAGES, -REFS_EFSCORRUPTED, 0 },
	{ RB_FAULT_LAST_FLAG, -REFS_EFSCORRUPTED, 0 },
	{ RB_FAULT_EARLY_LAST, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
	{ RB_FAULT_REF_LEN, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
	{ RB_FAULT_DUP_CHILD, -REFS_EFSCORRUPTED, 0 },
	{ RB_FAULT_SEPARATOR, -REFS_EFSCORRUPTED, 0 },
	{ RB_FAULT_SKIP_LEVEL, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
	/* keyed last rows as on Windows volumes are read (Q-004) */
	{ RB_FAULT_KEYED, 0, 0 },
	{ RB_FAULT_LAST_KEY_WRONG, -REFS_EFSCORRUPTED, 0 },
	{ RB_FAULT_LAST_KEY_RIGHTMOST, -REFS_EFSCORRUPTED, 0 },
};

static void btree_faults(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(faults); i++) {
		struct refs_tree t = {};
		struct col c = {};
		struct tv tv = {};

		/* three levels so every fault has a place */
		KUNIT_ASSERT_EQ(test, tv_build(&tv, &b4, 60, 4, 4,
					       faults[i].fault, 0), 0);
		tree_of(&tv, 0, &t);
		KUNIT_EXPECT_EQ_MSG(test, refs_tree_iter(&t, collect, &c, NULL),
				    faults[i].iter, "fault %d", faults[i].fault);
		c.n = 0;
		KUNIT_EXPECT_EQ_MSG(test, lookup(&t, ids[0], &c), faults[i].look,
				    "fault %d", faults[i].fault);
		/*
		 * Without a key order (tables whose comparison is unknown) the
		 * walk still finds structural faults; a duplicated child with
		 * matching counters is found by the visited set alone.
		 */
		if (faults[i].fault == RB_FAULT_DUP_CHILD ||
		    faults[i].fault == RB_FAULT_SKIP_LEVEL ||
		    faults[i].fault == RB_FAULT_PAGES) {
			t.cmp = NULL;
			c.n = 0;
			KUNIT_EXPECT_EQ_MSG(test, refs_tree_iter(&t, collect, &c,
								 NULL),
					    -REFS_EFSCORRUPTED, "fault %d",
					    faults[i].fault);
			t.cmp = refs_cmp_obj_key;
		}
		/* no lookup ever returns a row with another key */
		KUNIT_EXPECT_TRUE(test, c.n == 0 || c.id[0] == ids[0]);
		/* a lookup through the wrong last row (to leaf 3) sees it */
		if (faults[i].fault == RB_FAULT_LAST_KEY_WRONG) {
			c.n = 0;
			KUNIT_EXPECT_EQ(test, lookup(&t, ids[13], &c),
					-REFS_EFSCORRUPTED);
		}
		/* with keyed last rows every key is still found */
		if (faults[i].fault == RB_FAULT_KEYED) {
			u32 j;

			for (j = 0; j < 60; j++) {
				c.n = 0;
				KUNIT_EXPECT_EQ(test, lookup(&t, ids[j], &c), 0);
			}
		}
		/*
		 * The root's first separator is one below the last key of its
		 * subtree (ids[15]): a lookup on the path through that subtree
		 * sees it; ids[15] itself is routed elsewhere and missed, but
		 * never answered with another row.
		 */
		if (faults[i].fault == RB_FAULT_SEPARATOR) {
			c.n = 0;
			KUNIT_EXPECT_EQ(test, lookup(&t, ids[13], &c),
					-REFS_EFSCORRUPTED);
			KUNIT_EXPECT_EQ(test, lookup(&t, ids[15], &c), -ENOENT);
			KUNIT_EXPECT_EQ(test, c.n, 0);
		}
		refs_dev_put(tv.ov);
	}
}

/* A root page built by hand: @level, index root counters, one last row */
static int odd_root(struct tv *tv, u8 level, u64 pages_below, bool inner)
{
	const struct refs_bparams *bp = &b4;
	u8 *vol = refs_zalloc(rb_bytes(bp)), *page = refs_zalloc(rb_page_size(bp));
	u8 ref[REFS_REF_SIZE_SMALL], child[REFS_REF_SIZE_SMALL] = {};
	struct rb_iroot ir = { 0xE030, pages_below, 0 };
	struct rb_row row = { NULL, 0, child, REFS_REF_SIZE_SMALL,
			      REFS_ROW_FLAG_LAST, false };
	u64 lcns[REFS_REF_LCNS] = { 1, 2, 3, 4 };
	int ret = -ENOMEM;

	if (vol && page) {
		rb_page(page, bp, lcns, TID, level, &ir, &row, inner ? 1 : 0);
		rb_put_page(vol, bp, lcns, page);
		rb_page_ref(ref, REFS_REF_SIZE_SMALL, bp, page, lcns);
		ret = tv_open(tv, bp, vol);
		if (!ret)
			ret = refs_pageref_parse(ref, sizeof(ref), sizeof(ref), 4,
						 &tv->root[0]);
	}
	refs_free(vol);
	refs_free(page);
	return ret;
}

static void btree_root_limits(struct kunit *test)
{
	struct refs_tree t = {};
	struct col c = {};
	struct tv tv = {};

	/* deeper than the limit: refused before any child is read */
	KUNIT_ASSERT_EQ(test, odd_root(&tv, REFS_MAX_DEPTH, 1, true), 0);
	tree_of(&tv, 0, &t);
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, lookup(&t, ids[0], &c), -REFS_EFSCORRUPTED);
	refs_dev_put(tv.ov);

	/* a leaf root that claims pages below it */
	KUNIT_ASSERT_EQ(test, odd_root(&tv, 0, 1, false), 0);
	tree_of(&tv, 0, &t);
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL),
			-REFS_EFSCORRUPTED);
	refs_dev_put(tv.ov);

	/* more pages than the volume holds */
	KUNIT_ASSERT_EQ(test, odd_root(&tv, 1, b4.clusters / 4, true), 0);
	tree_of(&tv, 0, &t);
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL),
			-REFS_EFSCORRUPTED);
	refs_dev_put(tv.ov);

	/* an empty leaf root is a valid empty table */
	KUNIT_ASSERT_EQ(test, odd_root(&tv, 0, 0, false), 0);
	tree_of(&tv, 0, &t);
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL), 0);
	KUNIT_EXPECT_EQ(test, lookup(&t, ids[0], &c), -ENOENT);
	refs_dev_put(tv.ov);
}

static void pair_of(struct tv *tv, struct refs_tree_pair *p)
{
	tree_of(tv, 0, &p->t[0]);
	tree_of(tv, 1, &p->t[1]);
	p->first_bad = false;
}

/* Second copies: whole-table switch, restart with skip, sticky flag */
static void btree_pair(struct kunit *test)
{
	struct refs_tree_pair p = {};
	struct col c = {};
	struct tv tv = {};
	u32 j;
	u8 key[16];

	/* undamaged: first copy only */
	KUNIT_ASSERT_EQ(test, tv_build(&tv, &b4, 60, 4, 4, 0, 60), 0);
	pair_of(&tv, &p);
	KUNIT_EXPECT_EQ(test, refs_pair_iter(&p, collect, &c, NULL), 0);
	KUNIT_EXPECT_TRUE(test, col_is_all(&c, 60));
	KUNIT_EXPECT_FALSE(test, p.first_bad);

	/* damage before the first row, and halfway through the walk */
	for (j = 0; j < 15; j += 7) {
		KUNIT_ASSERT_EQ(test, damage(&tv, leaf_lcn(&tv, 0, j)), 0);
		pair_of(&tv, &p);
		c.n = 0;
		KUNIT_EXPECT_EQ(test, refs_pair_iter(&p, collect, &c, NULL), 0);
		KUNIT_EXPECT_TRUE(test, col_is_all(&c, 60));
		KUNIT_EXPECT_TRUE(test, p.first_bad);
	}

	/* a callback error is passed on and does not switch copies */
	pair_of(&tv, &p);
	c.n = 0;
	c.fail_at = 2;
	refs_dev_put(tv.ov);
	KUNIT_ASSERT_EQ(test, tv_build(&tv, &b4, 60, 4, 4, 0, 60), 0);
	pair_of(&tv, &p);
	KUNIT_EXPECT_EQ(test, refs_pair_iter(&p, collect, &c, NULL), -EINTR);
	KUNIT_EXPECT_FALSE(test, p.first_bad);
	c.fail_at = 0;

	/*
	 * Without a comparator a walk that already delivered rows cannot
	 * resume on the second copy: it fails instead of repeating rows
	 */
	KUNIT_ASSERT_EQ(test, damage(&tv, leaf_lcn(&tv, 0, 7)), 0);
	pair_of(&tv, &p);
	p.t[0].cmp = NULL;
	p.t[1].cmp = NULL;
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_pair_iter(&p, collect, &c, NULL),
			-REFS_EFSBADCRC);
	KUNIT_EXPECT_LT(test, c.n, 60);
	refs_dev_put(tv.ov);
	KUNIT_ASSERT_EQ(test, tv_build(&tv, &b4, 60, 4, 4, 0, 60), 0);
	pair_of(&tv, &p);

	/* both copies damaged */
	KUNIT_ASSERT_EQ(test, damage(&tv, leaf_lcn(&tv, 0, 3)), 0);
	KUNIT_ASSERT_EQ(test, damage(&tv, leaf_lcn(&tv, 1, 5)), 0);
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_pair_iter(&p, collect, &c, NULL),
			-REFS_EFSBADCRC);
	refs_dev_put(tv.ov);

	/*
	 * Lookup and the sticky flag: the second copy lacks the last ID, so
	 * finding it shows which copy answered.
	 */
	KUNIT_ASSERT_EQ(test, tv_build(&tv, &b4, 60, 4, 4, 0, 59), 0);
	pair_of(&tv, &p);
	rb_obj_key(key, ids[59]);
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_pair_lookup(&p, key, 16, collect, &c), 0);
	KUNIT_ASSERT_EQ(test, damage(&tv, leaf_lcn(&tv, 0, 3)), 0);
	rb_obj_key(key, ids[13]);	/* in leaf 3 */
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_pair_lookup(&p, key, 16, collect, &c), 0);
	KUNIT_EXPECT_EQ(test, c.id[0], ids[13]);
	KUNIT_EXPECT_TRUE(test, p.first_bad);
	rb_obj_key(key, ids[59]);
	KUNIT_EXPECT_EQ(test, refs_pair_lookup(&p, key, 16, collect, &c),
			-ENOENT);
	refs_dev_put(tv.ov);
}

/*
 * Embedded roots (F-REC-002, F-REC-008, F-BTREE-023, F-BTREE-024): the root
 * page of each shape turned into a row value; its children stay pages of
 * the same table
 */
/* A walk with an emptied collector */
static int iter_fresh(const struct refs_tree *t, struct col *c)
{
	c->n = 0;
	return refs_tree_iter(t, collect, c, NULL);
}

static void btree_embedded(struct kunit *test)
{
	const struct refs_bparams *bps[2] = { &b4, &b64 };
	unsigned int b, s, i;

	for (b = 0; b < 2; b++) {
		u8 *page = kunit_kzalloc(test, rb_page_size(bps[b]), GFP_KERNEL);
		u8 *emb = kunit_kzalloc(test, rb_page_size(bps[b]), GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, page);
		KUNIT_ASSERT_NOT_NULL(test, emb);
		for (s = 0; s < 3; s++) {
			u32 n = shapes[s][0], len, ihdr;
			u64 off;
			struct refs_tree_info info;
			struct refs_tree t = {};
			struct col c = {};
			struct tv tv = {};

			KUNIT_ASSERT_EQ(test, tv_build(&tv, bps[b], n, shapes[s][1],
						       shapes[s][2], 0, 0), 0);
			off = tv.root[0].lcn[0] * bps[b]->cluster_size;
			KUNIT_ASSERT_EQ(test, refs_dev_read(tv.ov, off, page,
							    rb_page_size(bps[b])),
					0);
			len = rb_embed_root(emb, page);
			tree_of(&tv, 0, &t);
			t.root = NULL;
			t.emb = emb;
			t.emb_len = len;

			/* the same rows and pages as through the root page */
			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, &info),
					0);
			KUNIT_EXPECT_TRUE(test, col_is_all(&c, n));
			KUNIT_EXPECT_EQ(test, info.pages, shape_pages[s]);
			KUNIT_EXPECT_EQ(test, info.root_level, s);
			KUNIT_EXPECT_EQ(test, info.root_rows, n);
			for (i = 0; i < n; i++) {
				c.n = 0;
				KUNIT_EXPECT_EQ(test, lookup(&t, ids[i], &c), 0);
				KUNIT_EXPECT_EQ(test, c.n, 1);
				KUNIT_EXPECT_EQ(test, lookup(&t, ids[i] + 1, &c),
						-ENOENT);
			}
			KUNIT_EXPECT_FALSE(test, c.bad_val);

			/*
			 * the row count is no bound (F-BTREE-024, F-WR-125
			 * Q-111): above or below the rows, they are read
			 */
			rb_put64(emb + REFS_IROOT_ROW_COUNT_OFF, n + 1);
			KUNIT_EXPECT_EQ(test, iter_fresh(&t, &c), 0);
			rb_put64(emb + REFS_IROOT_ROW_COUNT_OFF, n + 7);
			KUNIT_EXPECT_EQ(test, iter_fresh(&t, &c), 0);
			rb_put64(emb + REFS_IROOT_ROW_COUNT_OFF, n - 1);
			KUNIT_EXPECT_EQ(test, iter_fresh(&t, &c), 0);
			KUNIT_EXPECT_TRUE(test, col_is_all(&c, n));
			rb_put64(emb + REFS_IROOT_ROW_COUNT_OFF, n);

			/* children of another table; pages below miscounted */
			if (s) {
				t.table_id = TID + 1;
				KUNIT_EXPECT_EQ(test, iter_fresh(&t, &c),
						-REFS_EFSCORRUPTED);
				t.table_id = TID;
				rb_put64(emb + REFS_IROOT_PAGES_BELOW_OFF,
					 shape_pages[s]);
				KUNIT_EXPECT_EQ(test, iter_fresh(&t, &c),
						-REFS_EFSCORRUPTED);
				rb_put64(emb + REFS_IROOT_PAGES_BELOW_OFF,
					 shape_pages[s] - 1);
			}

			/* a value too short for its index header; a bad level */
			ihdr = refs_le32(emb + REFS_IROOT_IHDR_OFF);
			t.emb_len = ihdr + REFS_IHDR_SIZE - 8;
			KUNIT_EXPECT_EQ(test, iter_fresh(&t, &c),
					-REFS_EFSCORRUPTED);
			t.emb_len = len;
			emb[ihdr + REFS_IHDR_LEVEL_OFF] = s ? 0 : 1;
			KUNIT_EXPECT_EQ(test, iter_fresh(&t, &c),
					-REFS_EFSCORRUPTED);
			refs_dev_put(tv.ov);
		}
	}
}

static int floor_id(struct refs_tree *t, u64 id, struct col *c)
{
	u8 key[16];

	c->n = 0;
	rb_obj_key(key, id);
	return refs_tree_floor(t, key, 16, collect, c, NULL);
}

/*
 * The last row at or below a key (F-BTREE-056, F-REC-075): every present
 * key, every gap between keys (also across leaf and inner boundaries),
 * below the first and above the last, on all three shapes
 */
static void btree_floor(struct kunit *test)
{
	const struct refs_bparams *bps[2] = { &b4, &b64 };
	unsigned int b, s, i;

	for (b = 0; b < 2; b++) {
		for (s = 0; s < 3; s++) {
			u32 n = shapes[s][0];
			struct refs_tree t;
			struct col c = {};
			struct tv tv = {};

			KUNIT_ASSERT_EQ(test, tv_build(&tv, bps[b], n, shapes[s][1],
						       shapes[s][2], 0, 0), 0);
			tree_of(&tv, 0, &t);
			for (i = 0; i < n; i++) {
				/* the key itself, and the gap right after it */
				KUNIT_EXPECT_EQ(test, floor_id(&t, ids[i], &c), 0);
				KUNIT_EXPECT_EQ(test, c.n, 1);
				KUNIT_EXPECT_EQ(test, c.id[0], ids[i]);
				KUNIT_EXPECT_EQ(test, floor_id(&t, ids[i] + 1, &c), 0);
				KUNIT_EXPECT_EQ(test, c.id[0], ids[i]);
			}
			KUNIT_EXPECT_EQ(test, floor_id(&t, ids[0] - 1, &c),
					-ENOENT);
			KUNIT_EXPECT_EQ(test, floor_id(&t, 0, &c), -ENOENT);
			KUNIT_EXPECT_EQ(test, floor_id(&t, U64_MAX, &c), 0);
			KUNIT_EXPECT_EQ(test, c.id[0], ids[n - 1]);
			KUNIT_EXPECT_FALSE(test, c.bad_val);
			/* a damaged leaf on the way is an error, not a guess */
			if (s) {
				KUNIT_ASSERT_EQ(test, damage(&tv, leaf_lcn(&tv, 0, 0)),
						0);
				KUNIT_EXPECT_LT(test, floor_id(&t, ids[0], &c), 0);
				KUNIT_EXPECT_NE(test, floor_id(&t, ids[0], &c),
						-ENOENT);
			}
			refs_dev_put(tv.ov);
		}
	}
}

static int next_id(struct refs_tree *t, u64 id, struct col *c)
{
	u8 key[16];

	c->n = 0;
	rb_obj_key(key, id);
	return refs_tree_next(t, key, 16, collect, c, NULL);
}

/* The first row above a key (the mirror of the floor search) */
static void btree_next(struct kunit *test)
{
	const struct refs_bparams *bps[2] = { &b4, &b64 };
	unsigned int b, s, i;

	for (b = 0; b < 2; b++) {
		for (s = 0; s < 3; s++) {
			u32 n = shapes[s][0];
			struct refs_tree t;
			struct col c = {};
			struct tv tv = {};

			KUNIT_ASSERT_EQ(test, tv_build(&tv, bps[b], n, shapes[s][1],
						       shapes[s][2], 0, 0), 0);
			tree_of(&tv, 0, &t);
			for (i = 0; i + 1 < n; i++) {
				/* from a key and from the gap after it */
				KUNIT_EXPECT_EQ(test, next_id(&t, ids[i], &c), 0);
				KUNIT_EXPECT_EQ(test, c.id[0], ids[i + 1]);
				KUNIT_EXPECT_EQ(test, next_id(&t, ids[i] + 1, &c), 0);
				KUNIT_EXPECT_EQ(test, c.id[0], ids[i + 1]);
			}
			KUNIT_EXPECT_EQ(test, next_id(&t, 0, &c), 0);
			KUNIT_EXPECT_EQ(test, c.id[0], ids[0]);
			KUNIT_EXPECT_EQ(test, next_id(&t, ids[n - 1], &c), -ENOENT);
			KUNIT_EXPECT_EQ(test, next_id(&t, U64_MAX, &c), -ENOENT);
			KUNIT_EXPECT_FALSE(test, c.bad_val);
			refs_dev_put(tv.ov);
		}
	}
}

/* Extent keys by start VCN only (F-REC-066, F-REC-075) */
static void btree_extent_key(struct kunit *test)
{
	u8 a[12] = {}, b[12] = {};
	int c;

	rb_put64(a, 5);
	rb_put32(a + 8, 100);
	rb_put64(b, 6);
	rb_put32(b + 8, 1);
	KUNIT_EXPECT_EQ(test, refs_cmp_extent_key(NULL, a, 12, b, 12, &c), 0);
	KUNIT_EXPECT_LT(test, c, 0);
	KUNIT_EXPECT_EQ(test, refs_cmp_extent_key(NULL, b, 12, a, 12, &c), 0);
	KUNIT_EXPECT_GT(test, c, 0);
	/* the count takes no part; an 8-byte search key works */
	rb_put64(b, 5);
	KUNIT_EXPECT_EQ(test, refs_cmp_extent_key(NULL, a, 12, b, 8, &c), 0);
	KUNIT_EXPECT_EQ(test, c, 0);
	rb_put64(b, U64_MAX);
	KUNIT_EXPECT_EQ(test, refs_cmp_extent_key(NULL, a, 12, b, 12, &c), 0);
	KUNIT_EXPECT_LT(test, c, 0);
	KUNIT_EXPECT_EQ(test, refs_cmp_extent_key(NULL, a, 7, b, 12, &c),
			-REFS_EFSCORRUPTED);
}

/*
 * Pages below a record accept any folder's table ID on every 3.x volume
 * whose boot sector flag 0x20 is clear, plain 3.4 included, and on 1.x,
 * and only in an embedded table (F-REC-008 exception, widened by Q-108;
 * F-WR-125, F-V1X-045 (a))
 */
static void btree_any_dir_ids(struct kunit *test)
{
	static const struct {
		u8 minor;
		u32 flags;
		bool v1x, emb, any;
	} c[] = {
		{ 4, 0x06, false, true, true },		/* plain 3.4 */
		{ 4, 0x0A, false, true, true },		/* 3.1 upgraded to 3.4 */
		{ 1, 0x0A, false, true, true },		/* plain 3.1 */
		{ 7, 0x06, false, true, true },		/* 3.4 upgraded to 3.7 */
		{ 14, 0x06, false, true, true },	/* 3.4 upgraded to 3.14 */
		{ 14, 0x0A, false, true, true },	/* 3.1 upgraded to 3.14 */
		{ 7, 0x26, false, true, false },	/* native 3.7 */
		{ 14, 0x66, false, true, false },	/* native 3.14 */
		{ 14, 0x26, false, true, false },	/* 3.7 upgraded to 3.14 */
		{ 4, 0x06, false, false, false },	/* a table of its own */
		/* ReFS 1.x: a move never rewrites them (F-V1X-045 (a)) */
		{ 1, 0x00, true, true, true },
		{ 2, 0x0A, true, true, true },
		{ 2, 0x0A, true, false, false },	/* a table of its own */
	};
	static const u8 emb[8];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		struct refs_vbr v = { .major = c[i].v1x ? 1 : 3,
				      .minor = c[i].minor, .flags = c[i].flags,
				      .v1x = c[i].v1x };
		struct refs_pctx pc = { .v = &v };
		struct refs_tree t = { .pc = &pc, .emb = c[i].emb ? emb : NULL };

		KUNIT_EXPECT_EQ_MSG(test,
				    !!(refs_tree_page_flags(&t) & REFS_PAGE_ANY_DIR),
				    c[i].any, "case %u", i);
	}
}

/* spec 056 FR-012: the page context's bad() hook */
struct bad_rec {
	int ret;		/* what the hook answers */
	u32 calls;
	u64 table_id;
	u64 lcn;
	int err;
};

static int bad_hook(void *ctx, u64 table_id, const struct refs_pageref *ref,
		    int err)
{
	struct bad_rec *b = ctx;

	b->calls++;
	b->table_id = table_id;
	b->lcn = ref->lcn[0];
	b->err = err;
	return b->ret ? b->ret : 0;
}

static void btree_bad_hook(struct kunit *test)
{
	struct refs_tree t = {};
	struct bad_rec b = {};
	struct col c = {};
	struct tv tv = {};
	u32 j;

	/* 60 rows, 4 per leaf: leaf 3 holds ids[12] to ids[15] */
	KUNIT_ASSERT_EQ(test, tv_build(&tv, &b4, 60, 4, 4, 0, 0), 0);
	KUNIT_ASSERT_EQ(test, damage(&tv, leaf_lcn(&tv, 0, 3)), 0);
	tree_of(&tv, 0, &t);

	/* no hook: the walk fails as before */
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL),
			-REFS_EFSBADCRC);

	/* a hook that skips: every other row, no page-count fault */
	tv.pc.bad = bad_hook;
	tv.pc.bad_ctx = &b;
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL), 0);
	KUNIT_EXPECT_EQ(test, c.n, 56u);
	KUNIT_EXPECT_EQ(test, b.calls, 1u);
	KUNIT_EXPECT_EQ(test, b.table_id, (u64)TID);
	KUNIT_EXPECT_EQ(test, b.lcn, leaf_lcn(&tv, 0, 3));
	KUNIT_EXPECT_EQ(test, b.err, -REFS_EFSBADCRC);
	for (j = 0; j < c.n; j++)
		KUNIT_EXPECT_TRUE(test, c.id[j] != ids[12] &&
				  c.id[j] != ids[13] && c.id[j] != ids[14] &&
				  c.id[j] != ids[15]);

	/* a hook that refuses: its error */
	b.ret = -EIO;
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL), -EIO);

	/* a lookup never skips */
	b.ret = 0;
	b.calls = 0;
	c.n = 0;
	KUNIT_EXPECT_EQ(test, lookup(&t, ids[13], &c), -REFS_EFSBADCRC);
	KUNIT_EXPECT_EQ(test, b.calls, 0u);
	KUNIT_EXPECT_EQ(test, c.n, 0u);

	/* an unreadable root: nothing delivered, no error */
	KUNIT_ASSERT_EQ(test, damage(&tv, tv.root[0].lcn[0]), 0);
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, collect, &c, NULL), 0);
	KUNIT_EXPECT_EQ(test, c.n, 0u);
	KUNIT_EXPECT_EQ(test, b.lcn, tv.root[0].lcn[0]);
	refs_dev_put(tv.ov);
}

/*
 * Names in the order of a directory (upcased, then by raw units), three to
 * a leaf. nc_seps: the separator behind each leaf where it is not the
 * leaf's last name. Leaves 1 and 2 end in one that equals the next leaf's
 * first name without case but sorts before it (F-BTREE-061); names that
 * are equal without case also lie on both sides of a leaf's and of an
 * inner node's border (F-V1X-057, F-NS-024).
 */
static const char *const nc_names[] = {
	"a1", "a2", "a3",	"n01", "n02", "n03",	"n04", "n05", "n06",
	"n07", "n08", "n09",	"o1", "o2", "Pa",	"pA", "pa", "Q1",
	"q1", "r1", "r2",	"s1", "s2", "s3",	"t1" };
static const char *const nc_seps[] = {
	NULL, "N04", "N07", NULL, NULL, NULL, NULL, "S4", NULL };

#define NC_KEY	12

static u16 nc_key(u8 *k, const char *name)
{
	u16 n;

	rb_put16(k, 0x30);
	rb_put16(k + 2, 1);
	for (n = 0; name[n]; n++)
		rb_put16(k + 4 + 2 * n, name[n]);
	return 4 + 2 * n;
}

/* The rows a search delivered, by their index in nc_names */
struct nc_got {
	u32 n;
	u32 first;
	bool gap;
	u32 stop_at;
};

static int nc_row(void *ctx, const struct refs_row *row)
{
	struct nc_got *g = ctx;
	u32 i = (u32)refs_le64(row->val);

	if (!g->n)
		g->first = i;
	else if (i != g->first + g->n)
		g->gap = true;
	g->n++;
	return g->stop_at && g->n == g->stop_at ? REFS_ITER_STOP : 0;
}

/* Both searches for one name against a look at every name */
static void nc_check(struct kunit *test, const struct refs_tree *t,
		     refs_key_cmp nocase, const char *name)
{
	struct nc_got g = {}, x = {};
	u32 i, n = 0, first = 0, exact = 0;
	u8 key[NC_KEY], k[NC_KEY];
	u16 kl, l;
	int c;

	kl = nc_key(key, name);
	for (i = 0; i < ARRAY_SIZE(nc_names); i++) {
		l = nc_key(k, nc_names[i]);
		KUNIT_ASSERT_EQ(test, nocase(t->cmp_ctx, k, l, key, kl, &c), 0);
		if (!c && !n++)
			first = i;
		if (l == kl && !memcmp(k, key, l))
			exact = i + 1;
	}
	KUNIT_EXPECT_EQ_MSG(test, refs_tree_lookup_range(t, nocase, key, kl,
							 nc_row, &g, NULL),
			    n ? 0 : -ENOENT, "%s", name);
	KUNIT_EXPECT_EQ_MSG(test, g.n, n, "%s", name);
	KUNIT_EXPECT_EQ_MSG(test, g.first, first, "%s", name);
	KUNIT_EXPECT_FALSE(test, g.gap);
	KUNIT_EXPECT_EQ_MSG(test, refs_tree_lookup(t, key, kl, nc_row, &x, NULL),
			    exact ? 0 : -ENOENT, "%s", name);
	KUNIT_EXPECT_EQ_MSG(test, x.n ? x.first + 1 : 0, exact, "%s", name);
}

/* Pages read for one name by the search ignoring case */
static u64 nc_pages(const struct refs_tree *t, refs_key_cmp nocase,
		    const char *name)
{
	struct refs_tree_info ti = {};
	struct nc_got g = {};
	u8 key[NC_KEY];
	u16 kl = nc_key(key, name);

	refs_tree_lookup_range(t, nocase, key, kl, nc_row, &g, &ti);
	return ti.pages;
}

static void nc_tree(struct kunit *test, const struct refs_bparams *bp,
		    const u16 *map, refs_key_cmp cmp, refs_key_cmp nocase,
		    u32 per_inner)
{
	static const char *const missing[] = {
		"a", "A0", "n", "N03x", "n04X", "N07_", "n10", "Oz", "P", "PAA",
		"q", "S4", "s4", "T0", "T2", "zz" };
	const u32 n = ARRAY_SIZE(nc_names), levels = per_inner < 9 ? 3 : 2;
	u8 *vol = kunit_kzalloc(test, rb_bytes(bp), GFP_KERNEL);
	u8 (*k)[NC_KEY] = kunit_kzalloc(test, 2 * n * NC_KEY, GFP_KERNEL);
	u8 (*val)[8] = kunit_kzalloc(test, n * 8, GFP_KERNEL);
	struct rb_row *rows = kunit_kzalloc(test, n * sizeof(*rows), GFP_KERNEL);
	struct rb_row *seps = kunit_kzalloc(test, 9 * sizeof(*seps), GFP_KERNEL);
	struct rb_tree_args a = { .bp = bp, .first_lcn = 1, .table_id = TID,
				  .schema = REFS_SCHEMA_DIRECTORY,
				  .per_leaf = 3, .per_inner = per_inner,
				  .keyed_last = true };
	u8 ref[REFS_REF_SIZE_SMALL], key[NC_KEY];
	struct refs_tree_info ti = {};
	struct nc_got g = {}, one = { .stop_at = 1 };
	struct refs_tree t;
	struct tv tv = {};
	char nm[4];
	u32 i, j;
	u16 kl;

	KUNIT_ASSERT_TRUE(test, vol && k && val && rows && seps);
	for (i = 0; i < n; i++) {
		rb_put64(val[i], i);
		rows[i] = (struct rb_row){ k[i], nc_key(k[i], nc_names[i]),
					   val[i], 8, 0, false };
	}
	for (i = 0; i < 9; i++)
		if (nc_seps[i])
			seps[i] = (struct rb_row){ k[n + i],
						   nc_key(k[n + i], nc_seps[i]),
						   NULL, 0, 0, false };
	a.seps = seps;
	KUNIT_ASSERT_EQ(test, rb_tree_rows(vol, &a, rows, n, ref, &tv.npages[0]),
			0);
	KUNIT_ASSERT_EQ(test, tv_open(&tv, bp, vol), 0);
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(ref, sizeof(ref), sizeof(ref),
						 rb_cpp(bp), &tv.root[0]), 0);
	tree_of(&tv, 0, &t);
	t.cmp = cmp;
	t.cmp_ctx = map;

	/* the tree is sound: a full walk in the exact order has every row */
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, nc_row, &g, &ti), 0);
	KUNIT_ASSERT_EQ(test, g.n, n);
	KUNIT_ASSERT_EQ(test, ti.root_level + 1, levels);

	for (i = 0; i < n; i++) {
		size_t len = strlen(nc_names[i]);

		nc_check(test, &t, nocase, nc_names[i]);
		/* every other way to write its (at most two) letters */
		memcpy(nm, nc_names[i], len + 1);
		for (j = 0; j < 4; j++) {
			nm[0] ^= 0x20;
			if (j == 2 && nm[1] >= 'A')
				nm[1] ^= 0x20;
			nc_check(test, &t, nocase, nm);
		}
	}
	for (i = 0; i < ARRAY_SIZE(missing); i++)
		nc_check(test, &t, nocase, missing[i]);

	/* one page per level, unless equal names may follow the leaf's end */
	KUNIT_EXPECT_EQ(test, nc_pages(&t, nocase, "N02"), levels);
	KUNIT_EXPECT_EQ(test, nc_pages(&t, nocase, "N03x"), levels);
	KUNIT_EXPECT_EQ(test, nc_pages(&t, nocase, "N05"), levels);
	KUNIT_EXPECT_EQ(test, nc_pages(&t, nocase, "T1"), levels);
	KUNIT_EXPECT_EQ(test, nc_pages(&t, nocase, "zz"), levels);
	KUNIT_EXPECT_EQ(test, nc_pages(&t, nocase, "N04"), levels + 1);
	/* leaf 3 has its own inner node in the tree of three levels */
	KUNIT_EXPECT_EQ(test, nc_pages(&t, nocase, "N07"),
			levels == 3 ? 5 : 3);

	/* the caller stops at the first; no order to search by, no search */
	kl = nc_key(key, "PA");
	KUNIT_EXPECT_EQ(test, refs_tree_lookup_range(&t, nocase, key, kl, nc_row,
						     &one, NULL), 0);
	KUNIT_EXPECT_EQ(test, one.n, 1);
	KUNIT_EXPECT_EQ(test, refs_tree_lookup_range(&t, NULL, key, kl, nc_row,
						     &one, NULL), -EINVAL);
	refs_dev_put(tv.ov);
}

/* Separators and names that differ only in case (F-BTREE-061, F-V1X-057) */
static void btree_nocase_range(struct kunit *test)
{
	u16 *map = kunit_kzalloc(test, 2 * REFS_UPCASE_ENTRIES, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, map);
	rb_upcase_map(map);
	/* the order of 3.x and of 1.x directories */
	nc_tree(test, &b4, map, refs_ns_cmp_of(14, false),
		refs_ns_cmp_of(14, true), 3);
	nc_tree(test, &b4, map, refs_ns_cmp_of(14, false),
		refs_ns_cmp_of(14, true), 16);
	nc_tree(test, &b4, map, refs_ns_cmp_of(REFS_WVER_12, false),
		refs_ns_cmp_of(REFS_WVER_12, true), 3);
	nc_tree(test, &b64, map, refs_ns_cmp_of(4, false),
		refs_ns_cmp_of(4, true), 3);
}

static struct kunit_case refs_btree_test_cases[] = {
	KUNIT_CASE(btree_shapes_iter_and_lookup),
	KUNIT_CASE(btree_faults),
	KUNIT_CASE(btree_root_limits),
	KUNIT_CASE(btree_pair),
	KUNIT_CASE(btree_embedded),
	KUNIT_CASE(btree_floor),
	KUNIT_CASE(btree_next),
	KUNIT_CASE(btree_nocase_range),
	KUNIT_CASE(btree_extent_key),
	KUNIT_CASE(btree_any_dir_ids),
	KUNIT_CASE(btree_bad_hook),
	{}
};

static struct kunit_suite refs_btree_test_suite = {
	.name = "refs_btree",
	.test_cases = refs_btree_test_cases,
};

kunit_test_suite(refs_btree_test_suite);
