// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_ckpt_test.c - KUnit tests of the ReFS 1.x checkpoint builder
 * (spec 057 T027: FR-024 to FR-027). The volumes are the test builder's
 * (invented content); its checkpoints are made by code of its own, so that
 * a block rebuilt from the other slot with its own clock and roots must come
 * out byte for byte. The same on Windows-made volumes is in
 * userspace/tests/refs_wckpt_lab_test.c.
 */
#include <kunit/test.h>

#include "../refs_crc.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_ref.h"
#include "../refs_util.h"
#include "../refs_volume.h"
#include "../refs_wckpt.h"
#include "../refs_wver.h"
#include "refs_build.h"

#define BS	REFS_V1X_BLOCK_SIZE
#define SELF	0x80
#define ROOT0	0x98
#define PL	0x128

struct cv {
	struct refs_dev *dev;
	struct refs_volume *vol;
	u8 *b[2];			/* the slots as found */
	struct refs_ckpt ck[2];
	u8 *out;
	struct refs_wckpt_in in;	/* slot 1 (newer) is the base */
};

static u8 vkey(const struct cv *c)
{
	return refs_wver_key(&c->vol->vbr);
}

static void cv_open(struct kunit *test, struct cv *c, u8 minor, int fault)
{
	u64 bytes;
	u8 *img = rb_v1x_volume(minor, fault, &bytes);
	int i;

	KUNIT_ASSERT_NOT_NULL(test, img);
	memset(c, 0, sizeof(*c));
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &c->dev), 0);
	refs_free(img);
	KUNIT_ASSERT_EQ(test, refs_volume_open(c->dev, NULL, &c->vol), 0);
	c->out = kunit_kzalloc(test, BS, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, c->out);
	for (i = 0; i < 2; i++) {
		c->b[i] = kunit_kzalloc(test, BS, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, c->b[i]);
		c->in.slots[i] = c->vol->sb.ckpt_lcn[i];
		KUNIT_ASSERT_EQ(test, refs_read_v1x_block(c->dev, &c->vol->vbr,
							  c->in.slots[i],
							  c->b[i]), 0);
		KUNIT_ASSERT_EQ(test, refs_ckpt_parse(c->b[i], &c->vol->vbr,
						      c->in.slots[i],
						      &c->ck[i]), 0);
	}
	c->in.base = c->b[1];
	c->in.base_lcn = c->in.slots[1];
	c->in.target_lcn = c->in.slots[0];
	c->in.clock = c->ck[1].clock + 1;
	c->in.roots = c->ck[1].roots;
	c->in.payload = REFS_WCKPT_PL_NONE;
}

static void cv_close(struct cv *c)
{
	refs_volume_close(c->vol);
	refs_dev_put(c->dev);
}

static int build(struct cv *c)
{
	return refs_wckpt_build(&c->vol->vbr, &c->in, c->out);
}

/*
 * The chosen checkpoint for the other slot (F-V1X-032): the same bytes but for
 * the block number and the self checksum, clean or not
 */
static void w1x_ckpt_copy(struct kunit *test)
{
	static struct cv c;
	struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
	u32 i, k;

	KUNIT_ASSERT_NOT_NULL(test, ck);
	for (i = 0; i < 8; i++) {
		const struct refs_vbr *v;

		cv_open(test, &c, 1 + i % 2, i & 2 ? RB_V1X_UNCLEAN : RB_V1X_OK);
		v = &c.vol->vbr;
		k = i >> 2;
		KUNIT_ASSERT_EQ(test, refs_w1x_ckpt_copy(v, c.b[k], c.in.slots[k],
							 c.in.slots[1 - k], c.out), 0);
		KUNIT_ASSERT_EQ(test, refs_ckpt_parse(c.out, v, c.in.slots[1 - k],
						      ck), 0);
		KUNIT_EXPECT_EQ(test, ck->clock, c.ck[k].clock);
		KUNIT_EXPECT_EQ(test, ck->unclean, c.ck[k].unclean);
		KUNIT_EXPECT_MEMEQ(test, c.out + 8, c.b[k] + 8, SELF - 8);
		KUNIT_EXPECT_MEMEQ(test, c.out + SELF + REFS_V1X_REF_SIZE,
				   c.b[k] + SELF + REFS_V1X_REF_SIZE,
				   BS - SELF - REFS_V1X_REF_SIZE);
		/* its own slot, a damaged base, a form not known */
		KUNIT_EXPECT_EQ(test, refs_w1x_ckpt_copy(v, c.b[k], c.in.slots[k],
							 c.in.slots[k], c.out),
				-EINVAL);
		c.b[k][0x3000] ^= 1;
		KUNIT_EXPECT_EQ(test, refs_w1x_ckpt_copy(v, c.b[k], c.in.slots[k],
							 c.in.slots[1 - k], c.out),
				-REFS_EFSBADCRC);
		cv_close(&c);
	}
}

/* The self checksum of a block changed by a test (F-V1X-006) */
static void reseal(u8 *b)
{
	memset(b + SELF, 0, REFS_V1X_REF_SIZE);
	refs_put_le64(b + SELF + REFS_V1X_REF_DIGEST_OFF,
		      refs_crc64_nvme(b, BS));
	refs_put_le64(b + SELF, refs_le64(b));
	b[SELF + REFS_V1X_REF_CSUM_TYPE_OFF] = REFS_CSUM_CRC64;
	b[SELF + REFS_V1X_REF_DIGEST_POS_OFF] = 8;
	refs_put_le32(b + SELF + REFS_V1X_REF_DIGEST_LEN_OFF, 8);
}

/*
 * The newer block rebuilt from the older one with its own clock and roots,
 * as the second checkpoint of a clean dismount and as a commit
 */
static void w1x_ckpt_rebuild(struct kunit *test)
{
	static struct cv c;
	u8 minor;

	for (minor = 1; minor <= 2; minor++) {
		cv_open(test, &c, minor, RB_V1X_OK);
		KUNIT_ASSERT_EQ(test, c.ck[1].clock, c.ck[0].clock + 1);
		c.in.base = c.b[0];
		c.in.base_lcn = c.in.slots[0];
		c.in.target_lcn = c.in.slots[1];
		c.in.clock = c.ck[1].clock;
		c.in.payload = REFS_WCKPT_PL_CLEAN;
		c.in.flags = REFS_WCKPT_F_DISMOUNT;
		KUNIT_ASSERT_EQ(test, build(&c), 0);
		KUNIT_EXPECT_MEMEQ(test, c.out, c.b[1], BS);
		cv_close(&c);

		cv_open(test, &c, minor, RB_V1X_UNCLEAN);
		c.in.base = c.b[0];
		c.in.base_lcn = c.in.slots[0];
		c.in.target_lcn = c.in.slots[1];
		c.in.clock = c.ck[1].clock;
		c.in.changed = REFS_WCKPT_ROOT(0) | REFS_WCKPT_ROOT(1) |
			       REFS_WCKPT_ROOT(2) | REFS_WCKPT_ROOT(3);
		c.in.roots = c.ck[1].roots;
		KUNIT_ASSERT_EQ(test, build(&c), 0);
		KUNIT_EXPECT_MEMEQ(test, c.out, c.b[1], BS);
		cv_close(&c);
	}
}

/* A commit: only the clock, own block, roots, payload and checksum change */
static void w1x_ckpt_commit(struct kunit *test)
{
	static struct cv c;
	struct refs_pageref roots[REFS_CKPT_ROOT_COUNT];
	u32 allowed, i;
	u8 *want = kunit_kzalloc(test, BS, GFP_KERNEL);
	u8 minor;

	KUNIT_ASSERT_NOT_NULL(test, want);
	for (minor = 1; minor <= 2; minor++) {
		struct refs_ckpt ck;

		cv_open(test, &c, minor, RB_V1X_OK);
		/* a value at +0x50 stays (FR-026) */
		refs_put_le64(c.b[1] + 0x50, 0x1122334455667788ULL);
		reseal(c.b[1]);
		memset(roots, 0, sizeof(roots));
		allowed = minor == 2 ? 0x2f : 0x0f;
		memcpy(want, c.b[1], BS);
		for (i = 0; i < 6; i++) {
			roots[i] = c.ck[1].roots[i];
			if (!(allowed & (1U << i)))
				continue;
			roots[i].lcn[0] = 0x300 + 4 * i;
			roots[i].digest = 0x0123456789abcdefULL + i;
			refs_put_le64(want + ROOT0 + 0x18 * i, 0x300 + 4 * i);
			refs_put_le64(want + ROOT0 + 0x18 * i + 0x10,
				      0x0123456789abcdefULL + i);
		}
		refs_put_le64(want, c.in.target_lcn);
		refs_put_le64(want + 0x08, c.ck[1].clock + 1);
		refs_put_le64(want + 0x40, c.ck[1].clock + 1);
		refs_put_le64(want + 0x48, 0);		/* offset, length */
		reseal(want);
		c.in.roots = roots;
		c.in.changed = allowed;
		KUNIT_ASSERT_EQ(test, build(&c), 0);
		KUNIT_EXPECT_MEMEQ(test, c.out, want, BS);
		KUNIT_ASSERT_EQ(test, refs_ckpt_parse(c.out, &c.vol->vbr,
						      c.in.target_lcn, &ck), 0);
		KUNIT_EXPECT_TRUE(test, ck.unclean);
		KUNIT_EXPECT_EQ(test, ck.minor, minor);
		/* what is not named is the base's */
		c.in.changed = REFS_WCKPT_ROOT(2);
		KUNIT_ASSERT_EQ(test, build(&c), 0);
		KUNIT_EXPECT_MEMEQ(test, c.out + ROOT0, c.b[1] + ROOT0, 0x30);
		KUNIT_EXPECT_MEMEQ(test, c.out + ROOT0 + 0x48,
				   c.b[1] + ROOT0 + 0x48, 0x48);
		cv_close(&c);
	}
}

/* The clean dismount: 32 zeros, or the journal's four values (FR-027) */
static void w1x_ckpt_payload(struct kunit *test)
{
	static const u64 usn[4] = { 0x1000, 0x2000, 0x3000, 0x4000 };
	static struct cv c;
	u8 zero[0x20] = {};
	u8 *first = kunit_kzalloc(test, BS, GFP_KERNEL);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, first);
	cv_open(test, &c, 2, RB_V1X_UNCLEAN);
	c.in.payload = REFS_WCKPT_PL_CLEAN;
	c.in.flags = REFS_WCKPT_F_DISMOUNT;
	KUNIT_ASSERT_EQ(test, build(&c), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(c.out + 0x48), PL);
	KUNIT_EXPECT_EQ(test, refs_le32(c.out + 0x4c), 0x20);
	KUNIT_EXPECT_MEMEQ(test, c.out + PL, zero, 0x20);
	c.in.usn = usn;
	KUNIT_ASSERT_EQ(test, build(&c), 0);
	for (i = 0; i < 4; i++)
		KUNIT_EXPECT_EQ(test, refs_le64(c.out + PL + 8 * i), usn[i]);
	/* the second of the pair: one clock higher in the other slot */
	memcpy(first, c.out, BS);
	c.in.base = first;
	c.in.base_lcn = c.in.slots[0];
	c.in.target_lcn = c.in.slots[1];
	c.in.clock++;
	KUNIT_ASSERT_EQ(test, build(&c), 0);
	refs_put_le64(first, c.in.slots[1]);
	refs_put_le64(first + 0x08, c.in.clock);
	refs_put_le64(first + 0x40, c.in.clock);
	reseal(first);
	KUNIT_EXPECT_MEMEQ(test, c.out, first, BS);
	/* the next commit marks the volume again and leaves nothing behind */
	memcpy(first, c.out, BS);
	c.in.base_lcn = c.in.slots[1];
	c.in.target_lcn = c.in.slots[0];
	c.in.clock++;
	c.in.payload = REFS_WCKPT_PL_NONE;
	c.in.flags = 0;
	c.in.usn = NULL;
	KUNIT_ASSERT_EQ(test, build(&c), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(c.out + 0x48), 0ULL);
	KUNIT_EXPECT_MEMEQ(test, c.out + PL, zero, 0x20);
	cv_close(&c);
}

/* Equal clocks (a newer Windows leaves them): the first slot is the base */
static void w1x_ckpt_equal(struct kunit *test)
{
	static struct cv c;
	struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
	struct refs_dev *rw = NULL;
	u64 bytes;
	u8 *img;

	KUNIT_ASSERT_NOT_NULL(test, ck);
	cv_open(test, &c, 2, RB_V1X_OK);
	refs_put_le64(c.b[0] + 0x40, c.ck[1].clock);
	refs_put_le64(c.b[0] + 0x08, c.ck[1].clock);
	reseal(c.b[0]);
	img = rb_v1x_volume(2, RB_V1X_OK, &bytes);
	KUNIT_ASSERT_NOT_NULL(test, img);
	memcpy(img + c.in.slots[0] * BS, c.b[0], BS);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &rw), 0);
	refs_free(img);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read_which(rw, &c.vol->vbr, &c.vol->sb,
						   false, ck), 0);
	KUNIT_EXPECT_EQ(test, ck->lcn, c.in.slots[0]);
	c.in.base = c.b[0];
	c.in.base_lcn = c.in.slots[0];
	c.in.target_lcn = c.in.slots[1];
	c.in.clock = ck->clock + 1;
	KUNIT_ASSERT_EQ(test, build(&c), 0);
	KUNIT_ASSERT_EQ(test, refs_ckpt_parse(c.out, &c.vol->vbr,
					      c.in.slots[1], ck), 0);
	KUNIT_EXPECT_EQ(test, ck->clock, c.ck[1].clock + 1);
	refs_dev_put(rw);
	cv_close(&c);
}

/* The roots a commit may change (FR-025): never 4, 5 on 1.2 only */
static void w1x_ckpt_roots(struct kunit *test)
{
	static struct cv c;
	struct refs_pageref roots[REFS_CKPT_ROOT_COUNT];
	u8 minor;
	u32 i;

	for (minor = 1; minor <= 2; minor++) {
		cv_open(test, &c, minor, RB_V1X_OK);
		KUNIT_EXPECT_EQ(test, refs_wckpt_required(vkey(&c)), 0);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
			bool ok = i < 4 || (i == 5 && minor == 2);

			KUNIT_EXPECT_EQ(test, refs_wckpt_root_allowed(vkey(&c),
								      i), ok);
			c.in.changed = REFS_WCKPT_ROOT(i);
			KUNIT_EXPECT_EQ(test, build(&c), ok ? 0 : -EINVAL);
		}
		/* references of another form */
		c.in.changed = REFS_WCKPT_ROOT(0);
		c.in.roots = roots;
		memcpy(roots, c.ck[1].roots, sizeof(roots));
		roots[0].lcn[0] = 0;
		KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
		roots[0].lcn[0] = c.vol->vbr.v1x_blocks;
		KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
		roots[0].lcn[0] = c.vol->vbr.v1x_blocks - 1;
		KUNIT_EXPECT_EQ(test, build(&c), 0);
		roots[0].lcn[1] = 5;
		KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
		roots[0] = c.ck[1].roots[0];
		roots[0].csum_type = REFS_CSUM_CRC32C;
		roots[0].digest_len = 4;
		KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
		c.in.roots = NULL;
		KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
		cv_close(&c);
	}
}

/* Inputs and bases the builder does not take */
static void w1x_ckpt_refusals(struct kunit *test)
{
	static const struct { u16 off; u32 v; } base[] = {
		{ 0x30, 1 },			/* format version */
		{ 0x36, 1 },			/* 1.1 on a 1.2 volume */
		{ 0x5c, 0xc8 },			/* the root list */
		{ 0x48, 0x200 },		/* the payload's place */
		{ 0x4c, 0x10 },			/* its length */
		{ 0x48, 0 },			/* one-sided */
		{ 0x4c, 0 },
	};
	static struct cv c;
	struct refs_wckpt_in keep;
	u8 *b = kunit_kzalloc(test, BS, GFP_KERNEL);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, b);
	cv_open(test, &c, 2, RB_V1X_OK);
	keep = c.in;
	KUNIT_ASSERT_EQ(test, build(&c), 0);
	c.in.clock = c.ck[1].clock;		/* not newest + 1 */
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in.clock = c.ck[1].clock + 2;
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in = keep;
	c.in.target_lcn = c.in.base_lcn;	/* the base's own slot */
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in.target_lcn = 0x300;		/* no slot */
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in = keep;
	c.in.payload = REFS_WCKPT_PL_KEEP;	/* a commit marks unclean */
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in.payload = REFS_WCKPT_PL_CLEAN;	/* clean only at the dismount */
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in.flags = REFS_WCKPT_F_DISMOUNT;
	c.in.changed = REFS_WCKPT_ROOT(0);
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in = keep;
	c.in.flags = REFS_WCKPT_F_REPLAY;	/* 1.x has no log */
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in = keep;
	c.in.log_pos = 1;
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in = keep;
	c.in.extra = REFS_WCKPT_ROOT(4);
	c.in.changed = REFS_WCKPT_ROOT(4);
	KUNIT_EXPECT_EQ(test, build(&c), -EINVAL);
	c.in = keep;
	for (i = 0; i < ARRAY_SIZE(base); i++) {
		memcpy(b, c.b[1], BS);
		if (base[i].off < 0x38)
			refs_put_le16(b + base[i].off, base[i].v);
		else
			refs_put_le32(b + base[i].off, base[i].v);
		reseal(b);
		c.in.base = b;
		KUNIT_EXPECT_EQ_MSG(test, build(&c) != 0, true, "base %u",
				    i);
	}
	memcpy(b, c.b[1], BS);			/* a damaged base */
	b[0x3000] ^= 1;
	KUNIT_EXPECT_NE(test, build(&c), 0);
	cv_close(&c);
}

static struct kunit_case refs_w1x_ckpt_test_cases[] = {
	KUNIT_CASE(w1x_ckpt_rebuild),
	KUNIT_CASE(w1x_ckpt_copy),
	KUNIT_CASE(w1x_ckpt_commit),
	KUNIT_CASE(w1x_ckpt_payload),
	KUNIT_CASE(w1x_ckpt_equal),
	KUNIT_CASE(w1x_ckpt_roots),
	KUNIT_CASE(w1x_ckpt_refusals),
	{}
};

static struct kunit_suite refs_w1x_ckpt_test_suite = {
	.name = "refs_w1x_ckpt",
	.test_cases = refs_w1x_ckpt_test_cases,
};

kunit_test_suite(refs_w1x_ckpt_test_suite);
