// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_volume_test.c - KUnit tests for opening a volume (spec 003 Story 1,
 * FR-010 to FR-070, FR-092 on synthetic volumes). Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_obj.h"
#include "../refs_util.h"
#include "refs_build.h"
#include "refs_overlay.h"

struct ids {
	u64 id[RB_MAX_OBJ + 1];
	u32 n;
};

static int collect(void *ctx, const struct refs_object *o)
{
	struct ids *c = ctx;

	if (c->n > RB_MAX_OBJ)
		return -EINVAL;
	c->id[c->n++] = o->id;
	return 0;
}

static bool default_objects(struct refs_volume *vol)
{
	struct ids c = {};
	u32 i;

	if (refs_obj_iter(vol, collect, &c) || c.n != 3)
		return false;
	for (i = 0; i < 3; i++)
		if (c.id[i] != rb_obj_ids[i])
			return false;
	return true;
}

static void volume_open_layouts(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;

		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_EXPECT_EQ(test, vol->vbr.minor, bp->minor);
		KUNIT_EXPECT_EQ(test, vol->vbr.cluster_size, bp->cluster_size);
		KUNIT_EXPECT_EQ(test, vol->sb.copy, 0);
		KUNIT_EXPECT_EQ(test, vol->ck.copy, 1);
		KUNIT_EXPECT_EQ(test, vol->cont_copy, 0);
		KUNIT_EXPECT_EQ(test, vol->cmap.count, RB_NCONTS);
		KUNIT_EXPECT_FALSE(test, vol->objtab.first_bad);
		KUNIT_EXPECT_TRUE(test, default_objects(vol));
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/*
 * Signs of compression (F-FEAT-029, spec 005 FR-061): found and logged,
 * the volume still opens
 */
static void volume_compression_signs(struct kunit *test)
{
	unsigned int i, sig;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		for (sig = 0; sig < 4; sig++) {
			struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8,
						 .csigns = sig };
			struct refs_volume *vol = NULL;
			struct refs_dev *dev = NULL;

			KUNIT_ASSERT_EQ(test, rb_volume_ex_dev(&rb_layouts[i], &o,
							       &dev), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
			KUNIT_EXPECT_EQ(test, vol->compress_signs, sig);
			refs_volume_close(vol);
			refs_dev_put(dev);
		}
	}
}

/* Real LCN of the first page of the object table copy @c (builder order) */
static u64 objtab_lcn(const struct refs_bparams *bp, int c)
{
	return RB_CONT3_START + (3 + c) * rb_cpp(bp);
}

/* Damage that a second copy covers (FR-092): warnings, same results */
static void volume_damage_fallbacks(struct kunit *test)
{
	unsigned int i, d;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		u32 cs = bp->cluster_size;
		u64 l7[REFS_REF_LCNS];
		u64 where[4];

		rb_slot_lcns(bp, RB_SLOT_CONT, l7);
		where[0] = REFS_SUPB_LCN * cs + 0x60;
		where[1] = RB_CKPT_LCN1 * cs + 0x7C;
		where[2] = l7[0] * cs + 0x200;
		where[3] = objtab_lcn(bp, 0) * cs + 0x200;
		for (d = 0; d < 4; d++) {
			struct refs_volume *vol = NULL;
			struct refs_dev *dev = NULL, *ov = NULL;

			KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
			KUNIT_ASSERT_EQ(test, refs_overlay_create(dev, &ov), 0);
			KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, where[d], 1), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(ov, NULL, &vol), 0);
			KUNIT_EXPECT_EQ(test, vol->sb.copy, d == 0 ? 1 : 0);
			KUNIT_EXPECT_EQ(test, vol->ck.copy, d == 1 ? 0 : 1);
			KUNIT_EXPECT_EQ(test, vol->cont_copy, d == 2 ? 1 : 0);
			KUNIT_EXPECT_EQ(test, vol->objtab.first_bad, d == 3);
			KUNIT_EXPECT_TRUE(test, default_objects(vol));
			refs_volume_close(vol);
			refs_dev_put(ov);
		}
	}
}

static void volume_both_copies_bad(struct kunit *test)
{
	const struct refs_bparams *bp = &rb_layouts[2];
	u32 cs = bp->cluster_size;
	struct refs_volume *vol = NULL;
	struct refs_dev *dev = NULL, *ov = NULL;
	u64 l7[REFS_REF_LCNS], l8[REFS_REF_LCNS];

	rb_slot_lcns(bp, RB_SLOT_CONT, l7);
	rb_slot_lcns(bp, RB_SLOT_CONT2, l8);
	KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_overlay_create(dev, &ov), 0);
	KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, objtab_lcn(bp, 0) * cs + 9, 1),
			0);
	KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, objtab_lcn(bp, 1) * cs + 9, 1),
			0);
	KUNIT_EXPECT_EQ(test, refs_volume_open(ov, NULL, &vol), -REFS_EFSBADCRC);
	KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, l7[0] * cs + 9, 1), 0);
	KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, l8[0] * cs + 9, 1), 0);
	KUNIT_EXPECT_EQ(test, refs_volume_open(ov, NULL, &vol), -REFS_EFSBADCRC);
	refs_dev_put(ov);
}

/* A device that counts its reads, over a memory device */
struct counting {
	struct refs_dev *base;
	u32 reads;
	u64 last_off;
	size_t last_len;
};

static int cnt_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct counting *c = dev->priv;

	c->reads++;
	c->last_off = off;
	c->last_len = len;
	return refs_dev_read(c->base, off, buf, len);
}

static const struct refs_dev_ops cnt_ops = { .read = cnt_read };

/* Not ReFS, or not supported: nothing is read after the VBR (FR-010) */
static void volume_not_refs(struct kunit *test)
{
	struct counting c = {};
	struct refs_dev cdev = { &cnt_ops, &c, 0, false };
	struct refs_volume *vol = NULL;
	/* 1 MiB each: refs_zalloc() (kvzalloc in the kernel), not kmalloc */
	u8 *zeros = refs_zalloc(1 << 20);
	u8 *vbr = refs_zalloc(1 << 20);

	if (!zeros || !vbr) {
		refs_free(zeros);
		refs_free(vbr);
		KUNIT_ASSERT_TRUE(test, false);
	}
	KUNIT_ASSERT_EQ(test, refs_memdev_create(zeros, 1 << 20, &c.base), 0);
	cdev.size = c.base->size;
	KUNIT_EXPECT_EQ(test, refs_volume_open(&cdev, NULL, &vol), -EINVAL);
	KUNIT_EXPECT_EQ(test, c.reads, 1);
	KUNIT_EXPECT_EQ(test, c.last_off, 0);
	KUNIT_EXPECT_EQ(test, c.last_len, REFS_VBR_SECTOR_SIZE);
	refs_dev_put(c.base);

	/* a ReFS VBR with an unsupported version */
	rb_vbr(vbr, &rb_layouts[0]);
	vbr[REFS_VBR_MINOR_OFF] = 15;
	rb_vbr_fix_csum(vbr);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(vbr, 1 << 20, &c.base), 0);
	c.reads = 0;
	KUNIT_EXPECT_EQ(test, refs_volume_open(&cdev, NULL, &vol), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, c.reads, 1);
	refs_dev_put(c.base);

	refs_free(zeros);
	refs_free(vbr);

	/* devices too small, missing arguments */
	cdev.size = 511;
	KUNIT_EXPECT_EQ(test, refs_volume_open(&cdev, NULL, &vol), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_volume_open(NULL, NULL, &vol), -EINVAL);
	refs_volume_close(NULL);
}

static struct kunit_case refs_volume_test_cases[] = {
	KUNIT_CASE(volume_open_layouts),
	KUNIT_CASE(volume_damage_fallbacks),
	KUNIT_CASE(volume_both_copies_bad),
	KUNIT_CASE(volume_not_refs),
	KUNIT_CASE(volume_compression_signs),
	{}
};

static struct kunit_suite refs_volume_test_suite = {
	.name = "refs_volume",
	.test_cases = refs_volume_test_cases,
};

kunit_test_suite(refs_volume_test_suite);
