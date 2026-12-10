// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_cont_test.c - KUnit tests for the container table and LCN
 * translation (F-CONT-001 to F-CONT-012, F-CKPT-036, F-CKPT-037,
 * F-CKPT-043; spec 003 FR-060, FR-061). Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_cont.h"
#include "../refs_util.h"
#include "refs_build.h"
#include "refs_overlay.h"

#define N	RB_CONT_CLUSTERS	/* clusters per container */

static const struct refs_bparams l314 = { 14, 4096, 128 };

struct vol {
	struct refs_dev *ov;
	struct refs_vbr v;
	struct refs_supb sb;
	struct refs_ckpt ck;
	struct refs_pctx pc;
};

static int open_vol(const struct refs_bparams *bp, struct vol *vo)
{
	struct refs_dev *dev = NULL;
	u8 sec[REFS_VBR_SECTOR_SIZE];
	int ret;

	ret = rb_volume_dev(bp, &dev);
	if (!ret)
		ret = refs_overlay_create(dev, &vo->ov);
	if (!ret)
		ret = refs_dev_read(vo->ov, 0, sec, sizeof(sec));
	if (!ret)
		ret = refs_vbr_parse(sec, sizeof(sec), vo->ov->size, false,
				     &vo->v);
	if (!ret)
		ret = refs_supb_read(vo->ov, &vo->v, &vo->sb);
	if (!ret)
		ret = refs_ckpt_read(vo->ov, &vo->v, &vo->sb, &vo->ck);
	memset(&vo->pc, 0, sizeof(vo->pc));
	vo->pc.dev = vo->ov;
	vo->pc.v = &vo->v;
	vo->pc.volsig = vo->sb.volsig;
	vo->pc.cops = NULL;
	vo->pc.cache = NULL;
	return ret;
}

static void cont_load_and_translate(struct kunit *test)
{
	static const u64 good[][2] = {
		{ 2 * 2 * N, RB_CONT2_START },
		{ 2 * 2 * N + 7, RB_CONT2_START + 7 },
		{ 3 * 2 * N, RB_CONT3_START },
		{ 3 * 2 * N + 15, RB_CONT3_START + 15 },
	};
	static const u64 bad[] = {
		0,			/* container 0 does not exist */
		2 * 2 * N + 8,		/* beyond the range of container 2 */
		3 * 2 * N - 1,		/* last address of container 2's space */
		3 * 2 * N + RB_CONT3_LEN,	/* beyond the range of container 3 */
		4 * 2 * N,		/* container 4 does not exist */
		U64_MAX,
	};
	unsigned int i, j;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_cmap m;
		struct vol vo;
		int copy = -1;
		u64 lcn;

		KUNIT_ASSERT_EQ(test, open_vol(&rb_layouts[i], &vo), 0);
		KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &vo.v), 0);
		KUNIT_ASSERT_EQ(test, refs_cmap_load_pair(&m, &vo.pc, &vo.ck,
							  &copy), 0);
		KUNIT_EXPECT_EQ(test, copy, 0);
		KUNIT_ASSERT_EQ(test, m.count, RB_NCONTS);
		KUNIT_EXPECT_EQ(test, m.e[0].id, 2);
		KUNIT_EXPECT_EQ(test, m.e[1].start, RB_CONT3_START);
		for (j = 0; j < ARRAY_SIZE(good); j++) {
			KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&m, good[j][0], &lcn),
					0);
			KUNIT_EXPECT_EQ(test, lcn, good[j][1]);
		}
		for (j = 0; j < ARRAY_SIZE(bad); j++)
			KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&m, bad[j], &lcn),
					-REFS_EFSCORRUPTED);
		refs_cmap_free(&m);
		refs_dev_put(vo.ov);
	}
}

/* A container row as the page code would return it */
struct crow {
	u8 key[REFS_CONT_KEY_LEN];
	u8 val[0xE0];
	struct refs_row row;
};

static struct refs_row *crow(struct crow *c, const struct refs_bparams *bp,
			     u64 id, u64 start, u64 len, u32 nranges)
{
	rb_cont_row(c->key, c->val, bp, id, start, len, nranges);
	c->row.key = c->key;
	c->row.key_len = REFS_CONT_KEY_LEN;
	c->row.val = c->val;
	c->row.val_len = rb_cont_vlen(bp);
	c->row.flags = 0;
	return &c->row;
}

static void cont_row_refusals(struct kunit *test)
{
	const struct refs_bparams *bp = &l314;
	struct refs_cmap m;
	struct refs_vbr v;
	struct crow c;
	u8 sec[REFS_VBR_SECTOR_SIZE];
	u64 id;

	rb_vbr(sec, bp);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp),
					     false, &v), 0);
	KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &v), 0);
	/*
	 * a 128-cluster volume holds at most 128 / 64 + 1 plain containers,
	 * the table twice that (compaction adds rows)
	 */
	KUNIT_EXPECT_EQ(test, m.max, 6);

	/* range count other than 1 (FR-061) */
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, 16, 8, 0)),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, 16, 8, 2)),
			-EOPNOTSUPP);
	/* there are no containers 0 and 1 (F-CONT-002) */
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 1, 16, 8, 1)),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 0, 16, 8, 1)),
			-REFS_EFSCORRUPTED);
	/* key length, fixed key half, short value, IDs differ */
	crow(&c, bp, 2, 16, 8, 1);
	c.row.key_len = 8;
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, &c.row), -REFS_EFSCORRUPTED);
	crow(&c, bp, 2, 16, 8, 1);
	c.key[12] = 2;
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, &c.row), -REFS_EFSCORRUPTED);
	crow(&c, bp, 2, 16, 8, 1);
	c.row.val_len = REFS_CONT_FIXED_SIZE + 8;
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, &c.row), -REFS_EFSCORRUPTED);
	crow(&c, bp, 2, 16, 8, 1);
	rb_put64(c.val + REFS_CONT_ID_OFF, 3);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, &c.row), -REFS_EFSCORRUPTED);
	/* empty range, longer than a container, past the volume, overflow */
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, 16, 0, 1)),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, 16, N + 1, 1)),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, 124, 8, 1)),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, U64_MAX - 2,
							 8, 1)),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, m.count, 0);

	/* order: strictly ascending IDs */
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 3, 16, 8, 1)), 0);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 3, 16, 8, 1)),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, 16, 8, 1)),
			-REFS_EFSCORRUPTED);
	/* room: six rows fit, a seventh does not */
	for (id = 4; id < 9; id++)
		KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, id, 16,
								 8, 1)), 0);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 9, 16, 8, 1)),
			-REFS_EFSCORRUPTED);
	refs_cmap_free(&m);
}

/*
 * Containers marked compressed (0x2) or compacted (0x8) at value +0x14 are
 * refused when translating (F-FEAT-027, spec 005 FR-060); other bits seen
 * on our images (F-FEAT-028) are not
 */
static void cont_compressed_refused(struct kunit *test)
{
	static const u32 flags[4] = { 0x2040, REFS_CONT_FLAG_COMPRESSED,
				      REFS_CONT_FLAG_COMPACTED, 0x4201 };
	const struct refs_bparams *bp = &l314;
	struct refs_cmap m;
	struct refs_vbr v;
	struct crow c;
	u8 sec[REFS_VBR_SECTOR_SIZE];
	u64 lcn;
	unsigned int i, j;

	rb_vbr(sec, bp);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp),
					     false, &v), 0);
	for (i = 0; i < 4; i++) {
		KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &v), 0);
		crow(&c, bp, 2, 16, 8, 1);
		rb_put32(c.val + REFS_CONT_FLAGS_OFF, flags[i]);
		KUNIT_ASSERT_EQ(test, refs_cmap_add_row(&m, &c.row), 0);
		KUNIT_ASSERT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 3, 24,
								 8, 1)), 0);
		KUNIT_EXPECT_EQ(test, m.e[0].flags, flags[i]);
		KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&m, 2 * 2 * N + 1, &lcn),
				i == 1 || i == 2 ? -EOPNOTSUPP : 0);
		/*
		 * past the (compacted) range: a flagged container is still
		 * "not supported", never "damaged" (F-FEAT-032, EXP-055)
		 */
		KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&m, 2 * 2 * N + 9, &lcn),
				i == 1 || i == 2 ? -EOPNOTSUPP : -EUCLEAN);
		/* the other container translates as before */
		KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&m, 3 * 2 * N + 1, &lcn),
				0);
		KUNIT_EXPECT_EQ(test, lcn, 25);
		refs_cmap_free(&m);
	}

	/*
	 * a compacted row may have 1 to 4 ranges (F-CONT-013, two on
	 * EXP-097): accepted at open and refused per file, not the volume;
	 * a plain row with two ranges stays refused, 0 or 5 is damage
	 */
	for (i = 0; i <= 5; i++) {
		KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &v), 0);
		crow(&c, bp, 2, 16, 8, i);
		rb_put32(c.val + REFS_CONT_FLAGS_OFF, REFS_CONT_FLAG_COMPRESSED |
						      REFS_CONT_FLAG_COMPACTED);
		/* every range valid (1.1 checks each one, add_compacted()) */
		for (j = 1; j <= i && j <= 4; j++) {
			u8 *rp = c.val + rb_cont_vlen(bp) -
				 j * REFS_CONT_RANGE_SIZE;

			rb_put64(rp, 3 * 2 * N + 8 * j);
			rb_put64(rp + 8, 8);
		}
		KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, &c.row),
				i >= 1 && i <= 4 ? 0 : -REFS_EFSCORRUPTED);
		if (i >= 1 && i <= 4)
			KUNIT_EXPECT_EQ(test,
					refs_vlcn_to_lcn(&m, 2 * 2 * N + 1, &lcn),
					-EOPNOTSUPP);
		refs_cmap_free(&m);
	}
	KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &v), 0);
	KUNIT_EXPECT_EQ(test, refs_cmap_add_row(&m, crow(&c, bp, 2, 16, 8, 2)),
			-EOPNOTSUPP);
	refs_cmap_free(&m);
}

struct root_ctx {
	const struct refs_bparams *bp;
	unsigned int idx;
	const u8 *ref;
};

static void set_root(u8 *buf, void *ctx)
{
	struct root_ctx *rc = ctx;

	rb_ckpt_set_root(buf, rc->bp, rc->idx, rc->ref);
}

/* Replace the root 7 page of both checkpoints by one built from @ir */
static int replace_cont_page(struct vol *vo, const struct refs_bparams *bp,
			     const struct rb_iroot *ir, u8 level)
{
	u8 keys[REFS_CONT_KEY_LEN], vals[0xE0], ref[REFS_REF_SIZE_SMALL];
	struct rb_row row = { keys, REFS_CONT_KEY_LEN, vals, 0, 0, false };
	struct root_ctx rc = { bp, REFS_ROOT_CONTAINER, ref };
	u64 lcns[REFS_REF_LCNS];
	u8 *page = refs_zalloc(rb_page_size(bp));
	u32 cs = bp->cluster_size;
	int ret;

	if (!page)
		return -ENOMEM;
	rb_cont_row(keys, vals, bp, 2, RB_CONT2_START, 8, 1);
	row.vlen = rb_cont_vlen(bp);
	rb_slot_lcns(bp, RB_SLOT_CONT, lcns);
	rb_page(page, bp, lcns, REFS_TID_CONTAINER, level, ir, &row, 1);
	rb_page_ref(ref, REFS_REF_SIZE_SMALL, bp, page, lcns);
	ret = refs_overlay_patch(vo->ov, lcns[0] * cs, page, rb_page_size(bp));
	refs_free(page);
	if (!ret)
		ret = rb_overlay_edit(vo->ov, RB_CKPT_LCN0 * cs, cs, set_root, &rc,
				      RB_FIX_NONE);
	if (!ret)
		ret = rb_overlay_edit(vo->ov, RB_CKPT_LCN1 * cs, cs, set_root, &rc,
				      RB_FIX_NONE);
	if (!ret)
		ret = refs_ckpt_read(vo->ov, &vo->v, &vo->sb, &vo->ck);
	return ret;
}

static void cont_load_refusals(struct kunit *test)
{
	const struct refs_bparams *bp = &l314;
	struct rb_iroot ir_schema = { 0xE030, 0, 1 };
	struct rb_iroot ir_count = { REFS_SCHEMA_CONTAINER, 0, 0 };	/* < rows */
	struct rb_iroot ir_deep = { REFS_SCHEMA_CONTAINER, 1, 1 };
	struct rb_iroot ir_ok = { REFS_SCHEMA_CONTAINER, 0, 1 };
	struct refs_cmap m;
	struct vol vo;
	int copy;

	KUNIT_ASSERT_EQ(test, open_vol(bp, &vo), 0);
	KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &vo.v), 0);

	KUNIT_ASSERT_EQ(test, replace_cont_page(&vo, bp, &ir_ok, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_cmap_load(&m, &vo.pc,
					     &vo.ck.roots[REFS_ROOT_CONTAINER],
					     REFS_TID_CONTAINER), 0);
	KUNIT_EXPECT_EQ(test, m.count, 1);
	m.count = 0;

	KUNIT_ASSERT_EQ(test, replace_cont_page(&vo, bp, &ir_schema, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_cmap_load(&m, &vo.pc,
					     &vo.ck.roots[REFS_ROOT_CONTAINER],
					     REFS_TID_CONTAINER),
			-REFS_EFSCORRUPTED);
	/* a count below the rows is read too (F-BTREE-024, Q-111) */
	KUNIT_ASSERT_EQ(test, replace_cont_page(&vo, bp, &ir_count, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_cmap_load(&m, &vo.pc,
					     &vo.ck.roots[REFS_ROOT_CONTAINER],
					     REFS_TID_CONTAINER), 0);
	KUNIT_EXPECT_EQ(test, m.count, 1);
	m.count = 0;
	/* a leaf root that claims pages below it (the cursor refuses it) */
	KUNIT_ASSERT_EQ(test, replace_cont_page(&vo, bp, &ir_deep, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_cmap_load(&m, &vo.pc,
					     &vo.ck.roots[REFS_ROOT_CONTAINER],
					     REFS_TID_CONTAINER),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, m.count, 0);

	/* the pair falls back to root 8, which is intact */
	KUNIT_EXPECT_EQ(test, refs_cmap_load_pair(&m, &vo.pc, &vo.ck, &copy), 0);
	KUNIT_EXPECT_EQ(test, copy, 1);
	KUNIT_EXPECT_EQ(test, m.count, RB_NCONTS);
	refs_cmap_free(&m);
	refs_dev_put(vo.ov);
}

/* Damage to root 7 uses root 8; damage to both fails (F-CKPT-043) */
static void cont_pair_fallback(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		u32 cs = bp->cluster_size;
		u64 l7[REFS_REF_LCNS], l8[REFS_REF_LCNS];
		struct refs_cmap m;
		struct vol vo;
		int copy = -1;

		rb_slot_lcns(bp, RB_SLOT_CONT, l7);
		rb_slot_lcns(bp, RB_SLOT_CONT2, l8);
		KUNIT_ASSERT_EQ(test, open_vol(bp, &vo), 0);
		KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &vo.v), 0);
		KUNIT_ASSERT_EQ(test, rb_overlay_flip(vo.ov, l7[0] * cs + 0x200, 1),
				0);
		KUNIT_EXPECT_EQ(test, refs_cmap_load_pair(&m, &vo.pc, &vo.ck,
							  &copy), 0);
		KUNIT_EXPECT_EQ(test, copy, 1);
		KUNIT_EXPECT_EQ(test, m.count, RB_NCONTS);
		m.count = 0;
		KUNIT_ASSERT_EQ(test, rb_overlay_flip(vo.ov, l8[0] * cs + 0x200, 1),
				0);
		KUNIT_EXPECT_EQ(test, refs_cmap_load_pair(&m, &vo.pc, &vo.ck,
							  &copy), -REFS_EFSBADCRC);
		KUNIT_EXPECT_EQ(test, m.count, 0);
		refs_cmap_free(&m);
		refs_dev_put(vo.ov);
	}
}

static struct kunit_case refs_cont_test_cases[] = {
	KUNIT_CASE(cont_load_and_translate),
	KUNIT_CASE(cont_row_refusals),
	KUNIT_CASE(cont_load_refusals),
	KUNIT_CASE(cont_pair_fallback),
	KUNIT_CASE(cont_compressed_refused),
	{}
};

static struct kunit_suite refs_cont_test_suite = {
	.name = "refs_cont",
	.test_cases = refs_cont_test_cases,
};

kunit_test_suite(refs_cont_test_suite);
