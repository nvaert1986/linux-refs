// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_page_test.c - KUnit tests for B+ tree page reading and checks
 * (F-BTREE-001 to F-BTREE-045, F-CSUM-012, F-CSUM-014, F-CONT-011; spec
 * 003 FR-042, FR-050, FR-051). Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_ckpt.h"
#include "../refs_cont.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "refs_build.h"
#include "refs_overlay.h"

#define TID	0x777
#define H_ROOT	(REFS_HDR_SIZE + RB_IROOT_SIZE)
#define H_NODE	(REFS_HDR_SIZE + 8)

static const struct refs_bparams l314 = { 14, 4096, 128 };
static const u64 plcns[4] = { 0x40, 0x41, 0x42, 0x43 };

static const char *const keys[] = { "key-0001", "key-0002", "key-0003" };
static const char *const vals[] = { "value one", "value two!", "v3" };

/* Three live rows and one dead row between them */
static void fill_rows(struct rb_row *rows)
{
	unsigned int i, j = 0;

	memset(rows, 0, 4 * sizeof(*rows));
	for (i = 0; i < 4; i++) {
		if (i == 1) {
			rows[i].key = "key-dead";
			rows[i].klen = 8;
			rows[i].val = "old";
			rows[i].vlen = 3;
			rows[i].dead = true;
			continue;
		}
		rows[i].key = keys[j];
		rows[i].klen = 8;
		rows[i].val = vals[j];
		rows[i].vlen = strlen(vals[j]);
		j++;
	}
}

/* Build a page of @bp in a test allocation */
static struct refs_page *build(struct kunit *test,
			       const struct refs_bparams *bp, bool root)
{
	struct rb_iroot ir = { 0xE030, 0, 3 };
	struct refs_page *pg = kunit_kzalloc(test, sizeof(*pg), GFP_KERNEL);
	struct rb_row rows[4];

	if (!pg)
		return NULL;
	pg->size = rb_page_size(bp);
	pg->data = kunit_kzalloc(test, pg->size, GFP_KERNEL);
	if (!pg->data)
		return NULL;
	fill_rows(rows);
	rb_page(pg->data, bp, plcns, TID, 0, root ? &ir : NULL, rows, 4);
	return pg;
}

static int parse(struct refs_page *pg, bool root)
{
	return refs_page_parse(pg, plcns, RB_VOLSIG, TID,
			       root ? REFS_PAGE_ROOT : 0);
}

static void page_valid(struct kunit *test)
{
	struct refs_row row;
	unsigned int i, j;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		u64 lcns[4] = { 0x40, 0, 0, 0 };
		struct refs_page *pg = build(test, bp, true);

		KUNIT_ASSERT_NOT_NULL(test, pg);
		if (rb_cpp(bp) == 4)
			memcpy(lcns, plcns, sizeof(lcns));
		KUNIT_ASSERT_EQ(test, refs_page_parse(pg, lcns, RB_VOLSIG, TID,
						      REFS_PAGE_ROOT), 0);
		KUNIT_EXPECT_TRUE(test, pg->root);
		KUNIT_EXPECT_EQ(test, pg->schema, 0xE030);
		KUNIT_EXPECT_EQ(test, pg->tree_rows, 3);
		KUNIT_EXPECT_EQ(test, pg->level, 0);
		/* the dead row is not named by the key index (F-BTREE-045) */
		KUNIT_ASSERT_EQ(test, pg->nrows, 3);
		for (j = 0; j < 3; j++) {
			refs_page_row(pg, j, &row);
			KUNIT_EXPECT_EQ(test, row.key_len, 8);
			KUNIT_EXPECT_MEMEQ(test, row.key, keys[j], 8);
			KUNIT_EXPECT_EQ(test, row.val_len, strlen(vals[j]));
			KUNIT_EXPECT_MEMEQ(test, row.val, vals[j], row.val_len);
		}
	}
}

static void page_nonroot_and_root_flag(struct kunit *test)
{
	struct refs_page *pg = build(test, &l314, false);

	KUNIT_ASSERT_NOT_NULL(test, pg);
	KUNIT_EXPECT_EQ(test, parse(pg, false), 0);
	KUNIT_EXPECT_FALSE(test, pg->root);
	KUNIT_EXPECT_EQ(test, pg->ihdr, H_NODE);
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);
	pg = build(test, &l314, true);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	KUNIT_EXPECT_EQ(test, parse(pg, false), -REFS_EFSCORRUPTED);
}

/* Header checks (F-BTREE-001 to F-BTREE-008) */
static void page_header_refusals(struct kunit *test)
{
	struct refs_page *pg;
	unsigned int i;
	static const u32 offs[] = {
		REFS_HDR_SIG_OFF, REFS_HDR_VERSION_OFF, REFS_HDR_VOLSIG_OFF,
		REFS_HDR_SELF_LCN_OFF, REFS_HDR_SELF_LCN_OFF + 24,
		REFS_HDR_TABLE_HI_OFF, REFS_HDR_TABLE_LO_OFF,
	};

	for (i = 0; i < ARRAY_SIZE(offs); i++) {
		pg = build(test, &l314, true);
		KUNIT_ASSERT_NOT_NULL(test, pg);
		pg->data[offs[i]] ^= 0x01;
		KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);
	}
	/* an unused self LCN slot must match the zero slot of the reference */
	pg = build(test, &rb_layouts[3], true);	/* 64 KiB: one LCN */
	KUNIT_ASSERT_NOT_NULL(test, pg);
	rb_put64(pg->data + REFS_HDR_SELF_LCN_OFF + 8, 1);
	{
		u64 one[4] = { 0x40, 0, 0, 0 };

		KUNIT_EXPECT_EQ(test, refs_page_parse(pg, one, RB_VOLSIG, TID,
						      REFS_PAGE_ROOT), -REFS_EFSCORRUPTED);
	}
}

/*
 * Pages below a record on an upgraded 3.4 volume: with REFS_PAGE_ANY_DIR
 * any directory's table ID is accepted, nothing else (F-REC-008
 * exception, F-WR-125; F-OBJ-022, F-OBJ-023)
 */
static void page_any_dir_table_id(struct kunit *test)
{
	static const struct { u64 hi, lo; int any, strict; } c[] = {
		{ 0, TID, 0, -REFS_EFSCORRUPTED },
		{ 0, 0x600, 0, -REFS_EFSCORRUPTED },
		{ 0, 0x701, 0, -REFS_EFSCORRUPTED },
		{ 0, 0x704, 0, 0 },
		{ 0, 0x700, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
		{ 0, 0x520, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
		{ 0, 0, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
		{ 1, TID, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
	};
	struct refs_page *pg;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		pg = build(test, &l314, true);
		KUNIT_ASSERT_NOT_NULL(test, pg);
		rb_put64(pg->data + REFS_HDR_TABLE_HI_OFF, c[i].hi);
		rb_put64(pg->data + REFS_HDR_TABLE_LO_OFF, c[i].lo);
		/* the tree's own ID: 0x704, the folder now holding the record */
		KUNIT_EXPECT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, 0x704,
						      REFS_PAGE_ROOT |
						      REFS_PAGE_ANY_DIR),
				c[i].any);
		KUNIT_EXPECT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, 0x704,
						      REFS_PAGE_ROOT),
				c[i].strict);
	}
}

/* Index root and index header offset (F-BTREE-014, F-BTREE-016, -017) */
static void page_index_root_refusals(struct kunit *test)
{
	struct refs_page *pg;

	pg = build(test, &l314, true);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	rb_put16(pg->data + REFS_HDR_SIZE + REFS_IROOT_FIXED_SIZE_OFF, 0x20);
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);

	pg = build(test, &l314, true);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	rb_put16(pg->data + REFS_HDR_SIZE + REFS_IROOT_FIXED_SIZE_OFF, 0x70);
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);

	pg = build(test, &l314, false);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	rb_put32(pg->data + REFS_PAGE_IHDR_PTR_OFF, 0x10);
	KUNIT_EXPECT_EQ(test, parse(pg, false), -REFS_EFSCORRUPTED);

	pg = build(test, &l314, false);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	rb_put32(pg->data + REFS_PAGE_IHDR_PTR_OFF, pg->size - 0x60);
	KUNIT_EXPECT_EQ(test, parse(pg, false), -REFS_EFSCORRUPTED);
}

/* Set a u32 of the index header of a fresh root page and parse it */
static int ihdr_edit(struct kunit *test, u32 off, u32 val)
{
	struct refs_page *pg = build(test, &l314, true);

	if (!pg)
		return -ENOMEM;
	rb_put32(pg->data + H_ROOT + off, val);
	return parse(pg, true);
}

/* Index header bounds (F-BTREE-026, F-BTREE-037) */
static void page_ihdr_refusals(struct kunit *test)
{
	struct refs_page *pg = build(test, &l314, true);
	u32 re, ks, ke, n;

	KUNIT_ASSERT_NOT_NULL(test, pg);
	re = refs_le32(pg->data + H_ROOT + REFS_IHDR_ROWS_END_OFF);
	ks = refs_le32(pg->data + H_ROOT + REFS_IHDR_KIDX_START_OFF);
	ke = refs_le32(pg->data + H_ROOT + REFS_IHDR_KIDX_END_OFF);
	n = refs_le32(pg->data + H_ROOT + REFS_IHDR_ROW_COUNT_OFF);

	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_ROWS_START_OFF, 0x20),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_ROWS_START_OFF, 0x2C),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_ROWS_END_OFF, ks + 8),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_KIDX_START_OFF, re - 8),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_KIDX_END_OFF,
					pg->size - H_ROOT + 4),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_KIDX_END_OFF, ke - 1),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_ROW_COUNT_OFF, n + 1),
			-REFS_EFSCORRUPTED);
	/* fewer rows than entries is fine: only the counted ones are live */
	KUNIT_EXPECT_EQ(test, ihdr_edit(test, REFS_IHDR_ROW_COUNT_OFF, n - 1), 0);
}

/* Level and node flags (F-BTREE-029, F-BTREE-030) */
static void page_level_refusals(struct kunit *test)
{
	struct refs_page *pg;

	pg = build(test, &l314, true);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	pg->data[H_ROOT + REFS_IHDR_LEVEL_OFF] = 1;
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);

	pg = build(test, &l314, true);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	pg->data[H_ROOT + REFS_IHDR_NODE_FLAGS_OFF] |= REFS_NODE_INNER;
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);
	pg->data[H_ROOT + REFS_IHDR_LEVEL_OFF] = 248;
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);
	pg->data[H_ROOT + REFS_IHDR_LEVEL_OFF] = 1;
	KUNIT_EXPECT_EQ(test, parse(pg, true), 0);
	/* an inner node without rows (a fuzz finding, 2026-11-23) */
	rb_put32(pg->data + H_ROOT + REFS_IHDR_ROW_COUNT_OFF, 0);
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);

	/* 0x04 and 0x08 occur and are not interpreted (F-BTREE-060) */
	pg = build(test, &l314, true);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	pg->data[H_ROOT + REFS_IHDR_NODE_FLAGS_OFF] |= 0x0C;
	KUNIT_EXPECT_EQ(test, parse(pg, true), 0);
	pg->data[H_ROOT + REFS_IHDR_NODE_FLAGS_OFF] |= 0x10;
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);
}

/* First live row: offset of its header in the page */
static u32 row0(void)
{
	return H_ROOT + REFS_IHDR_SIZE;
}

static int row_edit(struct kunit *test, u32 off, u32 val, int width)
{
	struct refs_page *pg = build(test, &l314, true);

	if (!pg)
		return -ENOMEM;
	if (width == 2)
		rb_put16(pg->data + row0() + off, val);
	else
		rb_put32(pg->data + row0() + off, val);
	return parse(pg, true);
}

/* Rows (F-BTREE-038, F-BTREE-039, F-BTREE-045, F-BTREE-049) */
static void page_row_refusals(struct kunit *test)
{
	struct refs_page *pg = build(test, &l314, true);
	u32 ks;

	KUNIT_ASSERT_NOT_NULL(test, pg);
	KUNIT_EXPECT_EQ(test, row_edit(test, REFS_ROW_SIZE_OFF, 8, 4),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, row_edit(test, REFS_ROW_SIZE_OFF, 0x2000, 4),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, row_edit(test, REFS_ROW_KEY_OFF_OFF, 0x40, 2),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, row_edit(test, REFS_ROW_KEY_OFF_OFF, 0x08, 2),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, row_edit(test, REFS_ROW_VAL_LEN_OFF, 0x100, 4),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, row_edit(test, REFS_ROW_VAL_OFF_OFF, 0x04, 2),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, row_edit(test, REFS_ROW_FLAGS_OFF, 0x40, 2),
			-EOPNOTSUPP);

	/* a key index entry before the row area or past its end */
	ks = refs_le32(pg->data + H_ROOT + REFS_IHDR_KIDX_START_OFF);
	rb_put32(pg->data + H_ROOT + ks, 0xFFFF0010);
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);
	rb_put32(pg->data + H_ROOT + ks, 0xFFFF0000 |
		 refs_le32(pg->data + H_ROOT + REFS_IHDR_ROWS_END_OFF));
	KUNIT_EXPECT_EQ(test, parse(pg, true), -REFS_EFSCORRUPTED);
}

/* Open @dev up to the checkpoint; fills @pc */
static void open_meta(struct kunit *test, struct refs_dev *dev,
		      struct refs_vbr *v, struct refs_supb *sb,
		      struct refs_ckpt *ck, struct refs_pctx *pc)
{
	u8 sec[REFS_VBR_SECTOR_SIZE];

	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, sec, sizeof(sec)), 0);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), dev->size, false,
					     v), 0);
	KUNIT_ASSERT_EQ(test, refs_supb_read(dev, v, sb), 0);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(dev, v, sb, ck), 0);
	pc->dev = dev;
	pc->v = v;
	pc->volsig = sb->volsig;
	pc->cops = NULL;
	pc->cache = NULL;
}

/* Reading from a device: checksum, type, LCNs, translation (FR-042) */
static void page_read(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_dev *dev = NULL, *ov = NULL;
		struct refs_pageref ref;
		struct refs_page *pg = NULL;
		struct refs_cmap m;
		struct refs_vbr v;
		struct refs_supb sb;
		struct refs_ckpt ck;
		struct refs_pctx pc = {};
		u64 vl[4] = {}, rl[4] = {};
		u8 *page, refb[REFS_REF_SIZE_SMALL];
		u32 j, cpp = rb_cpp(bp);

		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_overlay_create(dev, &ov), 0);
		open_meta(test, ov, &v, &sb, &ck, &pc);

		/* root 7: real LCNs */
		ref = ck.roots[REFS_ROOT_CONTAINER];
		KUNIT_ASSERT_EQ(test, refs_page_read(&pc, NULL, &ref,
						     REFS_TID_CONTAINER, REFS_PAGE_ROOT,
						     &pg), 0);
		KUNIT_EXPECT_EQ(test, pg->nrows, RB_NCONTS);
		refs_page_put(pg);
		/* wrong table, wrong checksum type, LCN outside the volume */
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, NULL, &ref, 0x0C, REFS_PAGE_ROOT,
						     &pg), -REFS_EFSCORRUPTED);
		ref.csum_type = REFS_CSUM_CRC32C;
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, NULL, &ref, 0x0B, REFS_PAGE_ROOT,
						     &pg), -REFS_EFSCORRUPTED);
		ref = ck.roots[REFS_ROOT_CONTAINER];
		ref.lcn[0] = bp->clusters;
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, NULL, &ref, 0x0B, REFS_PAGE_ROOT,
						     &pg), -REFS_EFSCORRUPTED);

		/*
		 * A virtually addressed page in container 3: self LCNs are
		 * virtual (F-BTREE-007), the clusters are found by
		 * translation (F-CONT-011).
		 */
		KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &v), 0);
		KUNIT_ASSERT_EQ(test, refs_cmap_load(&m, &pc,
						     &ck.roots[REFS_ROOT_CONTAINER],
						     0x0B), 0);
		for (j = 0; j < cpp; j++) {
			vl[j] = 3 * 2 * RB_CONT_CLUSTERS + 4 + j;
			rl[j] = RB_CONT3_START + 4 + j;
		}
		page = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, page);
		{
			struct rb_iroot ir = { 0xE030, 0, 0 };

			rb_page(page, bp, vl, 0x600, 0, &ir, NULL, 0);
		}
		KUNIT_ASSERT_EQ(test, refs_overlay_patch(ov, rl[0] * bp->cluster_size,
							 page, rb_page_size(bp)), 0);
		rb_page_ref(refb, REFS_REF_SIZE_SMALL, bp, page, vl);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(refb, sizeof(refb),
							 sizeof(refb), cpp, &ref), 0);
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, &m, &ref, 0x600, REFS_PAGE_ROOT,
						     &pg), 0);
		refs_page_put(pg);
		/* read without translation: wrong clusters */
		KUNIT_EXPECT_NE(test, refs_page_read(&pc, NULL, &ref, 0x600, REFS_PAGE_ROOT,
						     &pg), 0);
		/* a changed byte: bad checksum */
		KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, rl[0] * bp->cluster_size +
						      0x100, 1), 0);
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, &m, &ref, 0x600, REFS_PAGE_ROOT,
						     &pg), -REFS_EFSBADCRC);
		refs_cmap_free(&m);
		refs_dev_put(ov);
	}
}

/*
 * A test cache of a few pages (spec 012 T005): the kernel and userspace
 * suites both use it, so the hook is tested the same way in both
 */
#define TC_SLOTS	4
struct tcache {
	struct refs_pcache_key k[TC_SLOTS];
	u8 *data[TC_SLOTS];
	u32 n;
	u32 hits;
	u32 puts;
	int refs;	/* references not released */
};

static void *tc_create(u64 bytes)
{
	return NULL;
}

static void tc_destroy(void *c)
{
}

static bool tc_same(const struct refs_pcache_key *a,
		    const struct refs_pcache_key *b)
{
	return !memcmp(a->lcn, b->lcn, sizeof(a->lcn)) &&
	       a->digest == b->digest && a->table_id == b->table_id &&
	       a->size == b->size && a->csum_type == b->csum_type;
}

static const void *tc_get(void *cache, const struct refs_pcache_key *k,
			  void **ref)
{
	struct tcache *c = cache;
	u32 i;

	for (i = 0; i < c->n; i++)
		if (tc_same(&c->k[i], k)) {
			c->hits++;
			c->refs++;
			*ref = c;
			return c->data[i];
		}
	return NULL;
}

static int tc_put(void *cache, const struct refs_pcache_key *k, void *buf,
		  void **ref)
{
	struct tcache *c = cache;

	c->puts++;
	if (c->n == TC_SLOTS)
		return -ENOSPC;
	c->data[c->n] = buf;		/* taken over */
	c->k[c->n++] = *k;
	c->refs++;
	*ref = c;
	return 0;
}

static void tc_release(void *cache, void *ref)
{
	struct tcache *c = cache;

	c->refs--;
}

static const struct refs_pcache_ops tc_ops = {
	tc_create, tc_destroy, tc_get, tc_put, tc_release
};

/*
 * The verified-page cache hook (spec 012 T005): a hit skips the read and
 * the checksum, not the parse; a reference to the same location with
 * another checksum is read and verified again (and fails), never served
 * the cached page
 */
static void page_cache(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_dev *dev = NULL, *ov = NULL;
		struct tcache *c = kunit_kzalloc(test, sizeof(*c), GFP_KERNEL);
		struct refs_pageref ref;
		struct refs_page *pg = NULL;
		struct refs_vbr v;
		struct refs_supb sb;
		struct refs_ckpt ck;
		struct refs_pctx pc = {};
		u32 j;

		KUNIT_ASSERT_NOT_NULL(test, c);
		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_overlay_create(dev, &ov), 0);
		open_meta(test, ov, &v, &sb, &ck, &pc);
		pc.cops = &tc_ops;
		pc.cache = c;

		ref = ck.roots[REFS_ROOT_CONTAINER];
		for (j = 0; j < 2; j++) {
			KUNIT_ASSERT_EQ(test, refs_page_read(&pc, NULL, &ref,
							     REFS_TID_CONTAINER,
							     REFS_PAGE_ROOT, &pg), 0);
			KUNIT_EXPECT_EQ(test, pg->nrows, RB_NCONTS);
			refs_page_put(pg);
		}
		KUNIT_EXPECT_EQ(test, c->puts, 1);
		KUNIT_EXPECT_EQ(test, c->hits, 1);
		/* the same location, another checksum: read, fails, not kept */
		ref.digest ^= 1;
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, NULL, &ref,
						     REFS_TID_CONTAINER,
						     REFS_PAGE_ROOT, &pg),
				-REFS_EFSBADCRC);
		KUNIT_EXPECT_EQ(test, c->hits, 1);
		KUNIT_EXPECT_EQ(test, c->puts, 1);
		/* another table: a miss, and the parse refuses the page */
		ref.digest ^= 1;
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, NULL, &ref, 0x0C,
						     REFS_PAGE_ROOT, &pg),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, c->hits, 1);
		/* the disk changes under a cached page: the verified copy */
		KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, ref.lcn[0] *
						      bp->cluster_size + 0x100,
						      1), 0);
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, NULL, &ref,
						     REFS_TID_CONTAINER,
						     REFS_PAGE_ROOT, &pg), 0);
		refs_page_put(pg);
		KUNIT_EXPECT_EQ(test, c->hits, 2);
		/* without the cache it is read and fails */
		pc.cache = NULL;
		KUNIT_EXPECT_EQ(test, refs_page_read(&pc, NULL, &ref,
						     REFS_TID_CONTAINER,
						     REFS_PAGE_ROOT, &pg),
				-REFS_EFSBADCRC);
		/* every reference was released with its page (T008) */
		KUNIT_EXPECT_EQ(test, c->refs, 0);
		for (j = 0; j < c->n; j++)
			refs_free(c->data[j]);
		refs_dev_put(ov);
	}
}

/* A compact (extent) row: LCN, flags, length, start VCN, count (F-REC-063) */
static void crow(u8 *r, u64 lcn, u16 flags, u16 len, u64 vcn, u32 count)
{
	memset(r, 0, len);
	rb_put64(r, lcn);
	rb_put16(r + REFS_ROW_FLAGS_OFF, flags);
	rb_put16(r + REFS_CROW_LEN_OFF, len);
	rb_put64(r + REFS_CROW_KEY_OFF, vcn);
	rb_put32(r + REFS_CROW_KEY_OFF + 8, count);
}

/* Compact rows (F-BTREE-049, F-BTREE-054): only in leaves that allow them */
static void page_compact_rows(struct kunit *test)
{
	struct refs_page *pg = kunit_kzalloc(test, sizeof(*pg), GFP_KERNEL);
	struct rb_iroot ir = { 0x200, 0, 3 };
	static u8 cr[3][0x20];
	struct rb_row rows[3] = {};
	struct refs_row row;
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, pg);
	pg->size = rb_page_size(&l314);
	pg->data = kunit_kzalloc(test, pg->size, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, pg->data);
	crow(cr[0], 0x1000, 0x50, 0x18, 0, 4);
	crow(cr[1], 0x2000, 0xD0, 0x1C, 4, 1);	/* one CRC-32C digest */
	crow(cr[2], 0, 0x60, 0x18, 8, 1);	/* 3.14 hole marker */
	for (i = 0; i < 3; i++) {
		rows[i].val = cr[i];
		rows[i].vlen = refs_le16(cr[i] + REFS_CROW_LEN_OFF);
		rows[i].flags = refs_le16(cr[i] + REFS_ROW_FLAGS_OFF);
	}

	/* a root leaf of a stream table */
	rb_page(pg->data, &l314, plcns, TID, 0, &ir, rows, 3);
	KUNIT_ASSERT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, TID,
					      REFS_PAGE_ROOT | REFS_PAGE_COMPACT),
			0);
	KUNIT_ASSERT_EQ(test, pg->nrows, 3);
	refs_page_row(pg, 1, &row);
	KUNIT_EXPECT_EQ(test, row.flags, 0xD0);
	KUNIT_EXPECT_EQ(test, row.key_len, REFS_CROW_KEY_LEN);
	KUNIT_EXPECT_EQ(test, refs_le64(row.key), 4);
	KUNIT_EXPECT_EQ(test, refs_le32(row.key + 8), 1);
	KUNIT_EXPECT_EQ(test, row.val_len, 0x1C);
	KUNIT_EXPECT_EQ(test, refs_le64(row.val), 0x2000);

	/* not allowed: other trees, inner nodes */
	KUNIT_EXPECT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, TID,
					      REFS_PAGE_ROOT), -EOPNOTSUPP);
	rb_page(pg->data, &l314, plcns, TID, 1, &ir, rows, 3);
	KUNIT_EXPECT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, TID,
					      REFS_PAGE_ROOT | REFS_PAGE_COMPACT),
			-EOPNOTSUPP);

	/* length too short, past the row area, flag bits the driver rejects */
	crow(cr[0], 0x1000, 0x50, 0x10, 0, 4);
	rows[0].vlen = 0x18;
	rb_page(pg->data, &l314, plcns, TID, 0, &ir, rows, 3);
	KUNIT_EXPECT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, TID,
					      REFS_PAGE_ROOT | REFS_PAGE_COMPACT),
			-REFS_EFSCORRUPTED);
	crow(cr[0], 0x1000, 0x50, 0x18, 0, 4);
	crow(cr[2], 0, 0x60, 0x18, 8, 1);
	rows[2].vlen = 0x18;
	rb_page(pg->data, &l314, plcns, TID, 0, &ir, rows, 3);
	/* the last row claims more bytes than the row area holds */
	{
		struct refs_row last;
		u8 *r;

		KUNIT_ASSERT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, TID,
						      REFS_PAGE_ROOT |
						      REFS_PAGE_COMPACT), 0);
		refs_page_row(pg, 2, &last);
		r = (u8 *)last.val;
		rb_put16(r + REFS_CROW_LEN_OFF, 0x1000);
		KUNIT_EXPECT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, TID,
						      REFS_PAGE_ROOT |
						      REFS_PAGE_COMPACT),
				-REFS_EFSCORRUPTED);
		rb_put16(r + REFS_CROW_LEN_OFF, 0x18);
		rb_put16(r + REFS_ROW_FLAGS_OFF, 0x41);
		KUNIT_EXPECT_EQ(test, refs_page_parse(pg, plcns, RB_VOLSIG, TID,
						      REFS_PAGE_ROOT |
						      REFS_PAGE_COMPACT),
				-REFS_EFSCORRUPTED);
	}
}

static struct kunit_case refs_page_test_cases[] = {
	KUNIT_CASE(page_valid),
	KUNIT_CASE(page_nonroot_and_root_flag),
	KUNIT_CASE(page_header_refusals),
	KUNIT_CASE(page_any_dir_table_id),
	KUNIT_CASE(page_index_root_refusals),
	KUNIT_CASE(page_ihdr_refusals),
	KUNIT_CASE(page_level_refusals),
	KUNIT_CASE(page_row_refusals),
	KUNIT_CASE(page_read),
	KUNIT_CASE(page_cache),
	KUNIT_CASE(page_compact_rows),
	{}
};

static struct kunit_suite refs_page_test_suite = {
	.name = "refs_page",
	.test_cases = refs_page_test_cases,
};

kunit_test_suite(refs_page_test_suite);
