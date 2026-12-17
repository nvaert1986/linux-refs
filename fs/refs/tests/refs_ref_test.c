// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ref_test.c - KUnit tests for page references and checksum checks
 * (F-CSUM-001 to F-CSUM-014, spec 003 FR-040). Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_crc.h"
#include "../refs_le.h"
#include "../refs_ref.h"
#include "../refs_util.h"
#include "refs_build.h"

static const u64 lcns4[4] = { 0x100, 0x101, 0x102, 0x103 };

static void ref_parse_types(struct kunit *test)
{
	struct refs_pageref r;
	u8 buf[REFS_REF_SIZE_LARGE];

	/* CRC-32C in a 0x68-byte reference (3.4/3.7 superblock layout) */
	rb_pageref(buf, REFS_REF_SIZE_LARGE, lcns4, 1, REFS_CSUM_CRC32C,
		   0x89abcdef);
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(buf, sizeof(buf),
						 REFS_REF_SIZE_LARGE, 1, &r), 0);
	KUNIT_EXPECT_EQ(test, r.lcn[0], 0x100);
	KUNIT_EXPECT_EQ(test, r.lcn[1], 0);
	KUNIT_EXPECT_EQ(test, r.csum_type, REFS_CSUM_CRC32C);
	KUNIT_EXPECT_EQ(test, r.digest_len, 4);
	KUNIT_EXPECT_EQ(test, r.digest, 0x89abcdef);

	/* CRC-64 in a 0x30-byte reference naming four clusters */
	rb_pageref(buf, REFS_REF_SIZE_SMALL, lcns4, 4, REFS_CSUM_CRC64,
		   0x0123456789abcdefULL);
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(buf, REFS_REF_SIZE_SMALL,
						 REFS_REF_SIZE_SMALL, 4, &r), 0);
	KUNIT_EXPECT_EQ(test, r.lcn[3], 0x103);
	KUNIT_EXPECT_EQ(test, r.digest_len, 8);
	KUNIT_EXPECT_TRUE(test, r.digest == 0x0123456789abcdefULL);
}

static void ref_parse_refusals(struct kunit *test)
{
	struct refs_pageref r;
	u8 buf[REFS_REF_SIZE_LARGE];

	/* F-CSUM-004: types 0 and 4 are driver-only, refused */
	rb_pageref(buf, REFS_REF_SIZE_SMALL, lcns4, 1, REFS_CSUM_CRC64, 0);
	buf[REFS_REF_CSUM_TYPE_OFF] = 0;
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x30, 1, &r),
			-EOPNOTSUPP);
	buf[REFS_REF_CSUM_TYPE_OFF] = 4;
	rb_put32(buf + REFS_REF_DIGEST_LEN_OFF, 32);
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x68, 1, &r),
			-EOPNOTSUPP);

	/* digest length must match the type (F-CSUM-006) */
	rb_pageref(buf, REFS_REF_SIZE_SMALL, lcns4, 1, REFS_CSUM_CRC32C, 0);
	rb_put32(buf + REFS_REF_DIGEST_LEN_OFF, 8);
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x30, 1, &r),
			-EOPNOTSUPP);

	/* digest offset 8 only (F-CSUM-005) */
	rb_pageref(buf, REFS_REF_SIZE_SMALL, lcns4, 1, REFS_CSUM_CRC64, 0);
	buf[REFS_REF_DIGEST_POS_OFF] = 0x10;
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x30, 1, &r),
			-EOPNOTSUPP);

	/* too short for the digest, or longer than the space available */
	rb_pageref(buf, REFS_REF_SIZE_SMALL, lcns4, 1, REFS_CSUM_CRC64, 0);
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x2c, 1, &r),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, 0x2f, 0x30, 1, &r),
			-REFS_EFSCORRUPTED);

	/* an LCN after the page's cluster count must be zero (F-CSUM-002) */
	rb_pageref(buf, REFS_REF_SIZE_SMALL, lcns4, 2, REFS_CSUM_CRC64, 0);
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x30, 1, &r),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x30, 2, &r),
			0);

	/*
	 * cluster count out of range; 0 selects the 0x18-byte 1.x form (spec
	 * 016), which a 3.x reference does not match (its +0x0B is not 8)
	 */
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x30, 0, &r),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(buf, sizeof(buf), 0x30, 5, &r),
			-REFS_EFSCORRUPTED);
}

/* Referenced checksum over a whole page (F-CSUM-014), both types. */
static void ref_verify_page(struct kunit *test)
{
	struct refs_pageref r = { .csum_type = REFS_CSUM_CRC64, .digest_len = 8 };
	u8 *page = kunit_kzalloc(test, REFS_PAGE_SIZE_4K, GFP_KERNEL);
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, page);
	for (i = 0; i < REFS_PAGE_SIZE_4K; i++)
		page[i] = i * 7;
	r.digest = refs_crc64_nvme(page, REFS_PAGE_SIZE_4K);
	KUNIT_EXPECT_EQ(test, refs_pageref_verify(&r, page, REFS_PAGE_SIZE_4K), 0);
	page[REFS_PAGE_SIZE_4K - 1] ^= 1;
	KUNIT_EXPECT_EQ(test, refs_pageref_verify(&r, page, REFS_PAGE_SIZE_4K),
			-REFS_EFSBADCRC);

	r.csum_type = REFS_CSUM_CRC32C;
	r.digest_len = 4;
	r.digest = refs_crc32c(page, 4096);
	KUNIT_EXPECT_EQ(test, refs_pageref_verify(&r, page, 4096), 0);
	page[0] ^= 1;
	KUNIT_EXPECT_EQ(test, refs_pageref_verify(&r, page, 4096),
			-REFS_EFSBADCRC);
}

/* Self checksum with the reference zeroed (F-CSUM-013), both types. */
static void ref_self_csum(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		u32 cs = bp->cluster_size, rs = rb_ref_size(bp);
		u8 *clus = kunit_kzalloc(test, cs, GFP_KERNEL);
		struct refs_pageref r;

		KUNIT_ASSERT_NOT_NULL(test, clus);
		rb_supb(clus, bp, REFS_SUPB_LCN);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(clus + 0xD0, cs - 0xD0,
							 rs, 1, &r), 0);
		KUNIT_EXPECT_EQ(test, r.csum_type, rb_self_csum_type(bp));
		KUNIT_EXPECT_EQ(test, refs_self_csum_verify(clus, cs, 0xD0, rs,
							    &r), 0);
		/* the digest is not over the block as stored */
		KUNIT_EXPECT_EQ(test, refs_pageref_verify(&r, clus, cs),
				-REFS_EFSBADCRC);
		/* reference outside the block */
		KUNIT_EXPECT_EQ(test, refs_self_csum_verify(clus, cs, cs - 8, rs,
							    &r),
				-REFS_EFSCORRUPTED);
		clus[cs - 1] ^= 0x80;
		KUNIT_EXPECT_EQ(test, refs_self_csum_verify(clus, cs, 0xD0, rs,
							    &r),
				-REFS_EFSBADCRC);
	}
}

/* Spec 030 T006: build and put, the inverse of parse and verify */
static void ref_build_put_roundtrip(struct kunit *test)
{
	static const struct {
		u8 type;
		u32 ref_size;
		unsigned int n;
	} cases[] = {
		{ REFS_CSUM_CRC64, REFS_REF_SIZE_SMALL, 4 },
		{ REFS_CSUM_CRC64, REFS_REF_SIZE_LARGE, 1 },
		{ REFS_CSUM_CRC32C, REFS_REF_SIZE_LARGE, 1 },
		{ REFS_CSUM_CRC32C, REFS_REF_SIZE_SMALL, 2 },
	};
	u8 *page = kunit_kzalloc(test, REFS_PAGE_SIZE_4K, GFP_KERNEL);
	unsigned int i, j;

	KUNIT_ASSERT_NOT_NULL(test, page);
	for (i = 0; i < REFS_PAGE_SIZE_4K; i++)
		page[i] = (u8)(i * 13 + 5);

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		u8 buf[REFS_REF_SIZE_LARGE], want[REFS_REF_SIZE_LARGE];
		struct refs_pageref built, parsed;
		u64 digest;
		u8 dlen;

		KUNIT_ASSERT_EQ(test, refs_pageref_build(&built, cases[i].type,
							 lcns4, cases[i].n, page,
							 REFS_PAGE_SIZE_4K), 0);
		if (cases[i].type == REFS_CSUM_CRC32C) {
			digest = refs_crc32c(page, REFS_PAGE_SIZE_4K);
			dlen = 4;
		} else {
			digest = refs_crc64_nvme(page, REFS_PAGE_SIZE_4K);
			dlen = 8;
		}
		KUNIT_EXPECT_TRUE(test, built.digest == digest);
		KUNIT_EXPECT_EQ(test, built.digest_len, dlen);
		for (j = 0; j < REFS_REF_LCNS; j++) {
			u64 want_lcn = 0;

			if (j < cases[i].n)
				want_lcn = lcns4[j];

			KUNIT_EXPECT_EQ(test, built.lcn[j], want_lcn);
		}

		/* the on-disk form: the digest area after the digest is zero */
		memset(buf, 0xff, sizeof(buf));
		KUNIT_ASSERT_EQ(test, refs_pageref_put(buf, cases[i].ref_size,
						       &built), 0);
		rb_pageref(want, cases[i].ref_size, lcns4, cases[i].n,
			   cases[i].type, digest);
		KUNIT_EXPECT_MEMEQ(test, buf, want, cases[i].ref_size);
		/* nothing past the reference is touched */
		for (j = cases[i].ref_size; j < sizeof(buf); j++)
			KUNIT_EXPECT_EQ(test, buf[j], 0xff);

		/* and the readers take it back */
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(buf, sizeof(buf),
							 cases[i].ref_size,
							 cases[i].n, &parsed), 0);
		KUNIT_EXPECT_EQ(test, parsed.csum_type, cases[i].type);
		KUNIT_EXPECT_EQ(test, parsed.digest_len, built.digest_len);
		KUNIT_EXPECT_TRUE(test, parsed.digest == built.digest);
		for (j = 0; j < REFS_REF_LCNS; j++)
			KUNIT_EXPECT_EQ(test, parsed.lcn[j], built.lcn[j]);
		KUNIT_EXPECT_EQ(test, refs_pageref_verify(&parsed, page,
							  REFS_PAGE_SIZE_4K), 0);
		page[REFS_PAGE_SIZE_4K / 2] ^= 0x10;
		KUNIT_EXPECT_EQ(test, refs_pageref_verify(&parsed, page,
							  REFS_PAGE_SIZE_4K),
				-REFS_EFSBADCRC);
		page[REFS_PAGE_SIZE_4K / 2] ^= 0x10;
	}
}

static void ref_build_put_refusals(struct kunit *test)
{
	struct refs_pageref r;
	u8 page[64] = { 1 }, buf[REFS_REF_SIZE_LARGE];

	/* SHA-256 and the driver-only types are not written (F-CSUM-004) */
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, 4, lcns4, 1, page,
						 sizeof(page)), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, 0, lcns4, 1, page,
						 sizeof(page)), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, 3, lcns4, 1, page,
						 sizeof(page)), -EOPNOTSUPP);
	/* cluster counts of 1 to 4 only, a page that has bytes */
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, REFS_CSUM_CRC64, lcns4, 0,
						 page, sizeof(page)), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, REFS_CSUM_CRC64, lcns4, 5,
						 page, sizeof(page)), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, REFS_CSUM_CRC64, lcns4, 1,
						 page, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, REFS_CSUM_CRC64, NULL, 1,
						 page, sizeof(page)), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_pageref_build(&r, REFS_CSUM_CRC64, lcns4, 1,
						 NULL, sizeof(page)), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_pageref_build(NULL, REFS_CSUM_CRC64, lcns4, 1,
						 page, sizeof(page)), -EINVAL);

	KUNIT_ASSERT_EQ(test, refs_pageref_build(&r, REFS_CSUM_CRC64, lcns4, 1,
						 page, sizeof(page)), 0);
	/* the digest must fit: 0x28 + 8 bytes */
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x2c, &r), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x30, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_pageref_put(NULL, 0x30, &r), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x30, NULL), -EINVAL);
	/* type and digest length must agree (F-CSUM-006) */
	r.digest_len = 4;
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x30, &r), -EINVAL);
	r.csum_type = REFS_CSUM_CRC32C;
	/* a CRC-32C digest must fit in 32 bits, never silently cut */
	r.digest = 0x100000000ULL;
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x2c, &r), -EINVAL);
	r.digest = 0x12345678;
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x2c, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x2b, &r), -EINVAL);
	r.csum_type = 4;
	r.digest_len = 32;
	KUNIT_EXPECT_EQ(test, refs_pageref_put(buf, 0x68, &r), -EOPNOTSUPP);
}

/* The self reference of a block as the block's own fields name it */
static void block_self_ref(const u8 *clus, bool ckpt, u32 *off, u32 *len)
{
	*off = refs_le32(clus + (ckpt ? REFS_CKPT_SELF_REF_OFF :
					REFS_SUPB_SELF_REF_OFF));
	*len = refs_le32(clus + (ckpt ? REFS_CKPT_REF_SIZE_OFF :
					REFS_SUPB_SELF_REF_LEN));
}

/*
 * Spec 030 T007: seal is the inverse of verify, at 4 KiB (CRC-32C) and at
 * 64 KiB (CRC-64). Sealing a block the builder has already sealed gives the
 * same bytes; sealing after a change gives a block that verifies.
 */
static void ref_self_csum_seal(struct kunit *test)
{
	unsigned int i, k;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		u32 cs = bp->cluster_size;
		int type = refs_wr_self_csum_type(cs);

		KUNIT_ASSERT_EQ(test, type, rb_self_csum_type(bp));
		for (k = 0; k < 2; k++) {
			bool ckpt = k;
			u8 *clus, *orig;
			struct refs_pageref r;
			u32 off, len;
			u64 lcn = ckpt ? RB_CKPT_LCN1 : REFS_SUPB_LCN;

			if (ckpt && bp->minor == 1)
				continue;
			clus = kunit_kzalloc(test, cs, GFP_KERNEL);
			orig = kunit_kzalloc(test, cs, GFP_KERNEL);
			KUNIT_ASSERT_NOT_NULL(test, clus);
			KUNIT_ASSERT_NOT_NULL(test, orig);
			if (ckpt)
				rb_ckpt(clus, bp, lcn, RB_CKPT_CLOCK1);
			else
				rb_supb(clus, bp, lcn);
			memcpy(orig, clus, cs);
			block_self_ref(clus, ckpt, &off, &len);

			/* the same bytes as the builder's own seal */
			KUNIT_ASSERT_EQ(test, refs_self_csum_seal(clus, cs, off, len,
								  lcn, type), 0);
			KUNIT_EXPECT_MEMEQ(test, clus, orig, cs);

			/* a changed block: seal, then it verifies */
			clus[cs - 1] ^= 0x5a;
			KUNIT_EXPECT_EQ(test, refs_pageref_parse(clus + off, cs - off,
								 len, 1, &r), 0);
			KUNIT_EXPECT_EQ(test, refs_self_csum_verify(clus, cs, off, len,
								    &r),
					-REFS_EFSBADCRC);
			KUNIT_ASSERT_EQ(test, refs_self_csum_seal(clus, cs, off, len,
								  lcn, type), 0);
			KUNIT_ASSERT_EQ(test, refs_pageref_parse(clus + off, cs - off,
								 len, 1, &r), 0);
			KUNIT_EXPECT_EQ(test, r.csum_type, type);
			KUNIT_EXPECT_EQ(test, r.lcn[0], lcn);
			KUNIT_EXPECT_EQ(test, refs_self_csum_verify(clus, cs, off, len,
								    &r), 0);
			/* only the reference and the changed byte differ */
			KUNIT_EXPECT_MEMEQ(test, clus, orig, off);
			KUNIT_EXPECT_MEMEQ(test, clus + off + len, orig + off + len,
					   cs - off - len - 1);

			/* one flipped byte, anywhere, fails the verify */
			clus[off / 2] ^= 1;
			KUNIT_EXPECT_EQ(test, refs_self_csum_verify(clus, cs, off, len,
								    &r),
					-REFS_EFSBADCRC);
			clus[off / 2] ^= 1;
			clus[off + len + 1] ^= 0x80;
			KUNIT_EXPECT_EQ(test, refs_self_csum_verify(clus, cs, off, len,
								    &r),
					-REFS_EFSBADCRC);
		}
	}
}

static void ref_self_csum_seal_refusals(struct kunit *test)
{
	u8 *clus = kunit_kzalloc(test, 4096, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, clus);
	KUNIT_EXPECT_EQ(test, refs_self_csum_seal(NULL, 4096, 0xD0, 0x68, 1,
						  REFS_CSUM_CRC32C), -EINVAL);
	/* the reference must lie inside the block */
	KUNIT_EXPECT_EQ(test, refs_self_csum_seal(clus, 4096, 4096 - 8, 0x68, 1,
						  REFS_CSUM_CRC32C),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_self_csum_seal(clus, 4096, U32_MAX, 0x30, 1,
						  REFS_CSUM_CRC64),
			-REFS_EFSCORRUPTED);
	/* the digest must fit: 0x2c holds CRC-32C only */
	KUNIT_EXPECT_EQ(test, refs_self_csum_seal(clus, 4096, 0xD0, 0x2c, 1,
						  REFS_CSUM_CRC64), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_self_csum_seal(clus, 4096, 0xD0, 0x2c, 1,
						  REFS_CSUM_CRC32C), 0);
	/* SHA-256 volumes are refused (F-WR-072) */
	KUNIT_EXPECT_EQ(test, refs_self_csum_seal(clus, 4096, 0xD0, 0x68, 1, 4),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_self_csum_seal(clus, 4096, 0xD0, 0x68, 1, 0),
			-EOPNOTSUPP);
}

/* Spec 030 T008: the checksum policy and the checkpoint reference size */
static void wr_policy(struct kunit *test)
{
	struct refs_vbr v = { .csum_type = REFS_CSUM_CRC64 };
	unsigned int minor;

	/* B+ tree pages: always CRC-64 (F-CSUM-012, F-CSUM-014) */
	KUNIT_EXPECT_EQ(test, refs_wr_page_csum_type(), REFS_CSUM_CRC64);
	/* self checksum by cluster size, not by version (F-CSUM-011) */
	KUNIT_EXPECT_EQ(test, refs_wr_self_csum_type(4096), REFS_CSUM_CRC32C);
	KUNIT_EXPECT_EQ(test, refs_wr_self_csum_type(65536), REFS_CSUM_CRC64);
	KUNIT_EXPECT_EQ(test, refs_wr_self_csum_type(512), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wr_self_csum_type(8192), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wr_self_csum_type(0), -EINVAL);

	/* only CRC-32C and CRC-64 are written; SHA-256 is refused */
	KUNIT_EXPECT_EQ(test, refs_wr_csum_check(REFS_CSUM_CRC32C), 0);
	KUNIT_EXPECT_EQ(test, refs_wr_csum_check(REFS_CSUM_CRC64), 0);
	KUNIT_EXPECT_EQ(test, refs_wr_csum_check(4), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wr_csum_check(0), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wr_csum_check(3), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wr_csum_check(255), -EOPNOTSUPP);

	/* the volume's metadata checksum (VBR +0x2A, F-VBR-012) */
	KUNIT_EXPECT_EQ(test, refs_wr_vbr_csum_check(&v), 0);
	v.csum_type = 4;
	KUNIT_EXPECT_EQ(test, refs_wr_vbr_csum_check(&v), -EOPNOTSUPP);
	v.csum_type = REFS_CSUM_CRC32C;
	KUNIT_EXPECT_EQ(test, refs_wr_vbr_csum_check(&v), -EOPNOTSUPP);
	v.csum_type = 0;
	KUNIT_EXPECT_EQ(test, refs_wr_vbr_csum_check(&v), -EOPNOTSUPP);

	/* F-CSUM-008: 0x68, 0x68, 0x30 with CRC-64 metadata (digest 8) */
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(4, 8), 0x68);
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(7, 8), 0x68);
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(14, 8), 0x30);
	/* any other digest length: 4 (D rule), 32 (SHA-256: 0x48 on 3.14) */
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(14, 4), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(14, 32), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(4, 4), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(7, 32), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(14, 0), -EOPNOTSUPP);
	/* 3.1 to 3.3: 0x68 (F-V31-002, F-V32-004; spec 046 FR-009) */
	for (minor = 1; minor <= 3; minor++)
		KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(minor, 8), 0x68);
	/* any other minor version, each of the 256 values but those */
	for (minor = 0; minor < 256; minor++) {
		if ((minor >= 1 && minor <= 4) || minor == 7 || minor == 14)
			continue;
		KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(minor, 8), -EOPNOTSUPP);
	}
}

static struct kunit_case refs_ref_test_cases[] = {
	KUNIT_CASE(ref_parse_types),
	KUNIT_CASE(ref_parse_refusals),
	KUNIT_CASE(ref_verify_page),
	KUNIT_CASE(ref_self_csum),
	KUNIT_CASE(ref_build_put_roundtrip),
	KUNIT_CASE(ref_build_put_refusals),
	KUNIT_CASE(ref_self_csum_seal),
	KUNIT_CASE(ref_self_csum_seal_refusals),
	KUNIT_CASE(wr_policy),
	{}
};

static struct kunit_suite refs_ref_test_suite = {
	.name = "refs_ref",
	.test_cases = refs_ref_test_cases,
};

kunit_test_suite(refs_ref_test_suite);
