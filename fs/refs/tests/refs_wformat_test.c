// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wformat_test.c - what format writes outside the trees (spec 040 T051
 * to T056): the VBR and its copy, the three superblocks, the zeroed ranges,
 * the mount record and the 3.14 attestation block, each read back with the
 * reader's own parsers. Invented data; small volumes (the container size
 * check of the VBR parser is lifted for the case, as the other builders do).
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_ref.h"
#include "../refs_supb.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_wformat.h"

static const u8 minors[] = { 4, 7, 14 };
static const u32 csizes[] = { 4096, 65536 };
static const u32 sectors[] = { 512, 4096 };

static const struct refs_wformat_ids ids = {
	.serial = 0x1122334455667788ULL,
	.vbr_guid = { 0xA0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
	.sb_guid = { 0x10, 0, 0, 0, 0x22, 0, 0, 0, 0x04, 0, 0, 0, 0x80, 0, 0, 0 },
};

/* F-WR-107: the constant at +0x50 of the attestation block */
static const u8 attest_val[16] = {
	0x37, 0x9c, 0x8d, 0x2b, 0xd8, 0x5b, 0x50, 0x4b,
	0x9a, 0xd6, 0x12, 0x91, 0x63, 0xca, 0x53, 0xcd,
};

/* a small volume of 8 MiB: the same bytes at both cluster sizes */
static void geom_for(struct refs_wformat_geom *g, u8 minor, u32 cs, u32 sec,
		     u64 tail)
{
	g->minor = minor;
	g->cluster_size = cs;
	g->sector_size = sec;
	g->clusters = cs == 4096 ? 0x800 : 0x80;	/* 8 MiB */
	g->target_bytes = g->clusters * cs + tail;
	g->ckpt[0] = cs == 4096 ? 0x100 : 0x30;
	g->ckpt[1] = cs == 4096 ? 0x400 : 0x60;
}

static void prefill(struct kunit *test, struct refs_dev **dev, u8 **raw,
		    const struct refs_wformat_geom *g)
{
	*raw = kunit_kzalloc(test, g->target_bytes, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, *raw);
	memset(*raw, 0xAA, g->target_bytes);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(*raw, g->target_bytes, dev), 0);
}

/* the memory device holds its own copy: read the result back into @raw */
static void snap(struct kunit *test, struct refs_dev *dev, u8 *raw, u64 n)
{
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, raw, n), 0);
}

static void geometry_rules(struct kunit *test)
{
	struct refs_wformat_geom g;

	geom_for(&g, 7, 4096, 512, 0);
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), 0);
	g.minor = 8;
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EOPNOTSUPP);
	geom_for(&g, 7, 4096, 1024, 0);
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EOPNOTSUPP);
	geom_for(&g, 7, 8192, 512, 0);
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EOPNOTSUPP);
	geom_for(&g, 7, 4096, 512, 0);
	g.clusters = 0x10;
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	geom_for(&g, 7, 4096, 512, 0);
	g.target_bytes--;
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	geom_for(&g, 7, 4096, 512, 0);
	g.ckpt[1] = g.clusters - 2;			/* beyond clusters - 3 */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[1] = g.clusters - 3;			/* on a backup superblock */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[1] = g.clusters - 6;			/* its page runs into it */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[1] = g.clusters - 7;
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), 0);
	g.ckpt[0] = 0x1E;				/* below 0x1F */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[0] = 0x1F;				/* 0x1F to 0x22: fits */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), 0);
	g.ckpt[0] = 0x20;				/* covers the mount record */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[0] = g.clusters - 10;			/* overlaps the other slot */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[0] = g.clusters - 11;			/* right before it */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), 0);
	g.ckpt[0] = g.ckpt[1];				/* the same slot twice */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	geom_for(&g, 14, 65536, 512, 0);
	g.ckpt[0] = 0x23;				/* 64 KiB: one cluster */
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[0] = 0x22;
	g.ckpt[1] = 0x24;
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), 0);
	g.ckpt[1] = g.clusters - 3;
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), -EINVAL);
	g.ckpt[1] = g.clusters - 4;
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(&g), 0);
	KUNIT_EXPECT_EQ(test, refs_wformat_geom_check(NULL), -EOPNOTSUPP);
}

static void vbr_one(struct kunit *test, u8 minor, u32 cs, u32 sec)
{
	struct refs_wformat_geom g;
	struct refs_vbr v;
	struct refs_dev *dev;
	const struct refs_wformat_ver *ver = refs_wformat_ver_get(minor);
	u8 *raw;
	u64 i, last;

	geom_for(&g, minor, cs, sec, 3 * sec);
	prefill(test, &dev, &raw, &g);
	KUNIT_ASSERT_EQ(test, refs_wformat_vbr_write(dev, &g, &ids), 0);
	snap(test, dev, raw, g.target_bytes);
	KUNIT_ASSERT_EQ(test,
			refs_vbr_parse(raw, sec, g.target_bytes, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.minor, minor);
	KUNIT_EXPECT_EQ(test, v.major, 3);
	KUNIT_EXPECT_EQ(test, v.cluster_size, cs);
	KUNIT_EXPECT_EQ(test, v.sector_size, sec);
	KUNIT_EXPECT_EQ(test, v.clusters, g.clusters);
	KUNIT_EXPECT_EQ(test, v.serial, ids.serial);
	KUNIT_EXPECT_EQ(test, v.flags, ver->vbr_flags);
	KUNIT_EXPECT_EQ(test, v.container_size, 0x4000000ULL);
	/* F-VBR-012: used only with flag 0x40, else CRC-64 */
	KUNIT_EXPECT_EQ(test, v.csum_type, REFS_CSUM_CRC64);
	KUNIT_EXPECT_EQ(test, refs_le16(raw + 0x2A), ver->vbr_csum_type);
	KUNIT_EXPECT_EQ(test, refs_le16(raw + 0x14), 0x200);
	if (ver->vbr_guid)
		KUNIT_EXPECT_TRUE(test, !memcmp(raw + 0x48, ids.vbr_guid, 16));
	else
		KUNIT_EXPECT_EQ(test, refs_le64(raw + 0x48), 0);
	/* the sectors per cluster of 512- and 4096-byte sectors */
	KUNIT_EXPECT_EQ(test, refs_le32(raw + 0x24), cs / sec);
	/* the rest of sector 0 is zero */
	for (i = 0x200; i < sec; i++)
		if (raw[i])
			break;
	KUNIT_EXPECT_EQ(test, i, sec);
	/* the copy in the volume's last sector, not the target's */
	last = g.clusters * g.cluster_size - sec;
	KUNIT_EXPECT_TRUE(test, !memcmp(raw + last, raw, sec));
	/* the target's tail is untouched */
	KUNIT_EXPECT_EQ(test, raw[g.target_bytes - 1], 0xAA);
	/* a flipped byte fails the checksum */
	raw[0x30] ^= 1;
	KUNIT_EXPECT_NE(test,
			refs_vbr_parse(raw, sec, g.target_bytes, false, &v), 0);
	refs_dev_put(dev);
}

static void vbr_round_trip(struct kunit *test)
{
	u32 m, c, s;

	refs_vbr_any_container_size = true;
	for (m = 0; m < 3; m++)
		for (c = 0; c < 2; c++)
			for (s = 0; s < 2; s++)
				vbr_one(test, minors[m], csizes[c], sectors[s]);
	refs_vbr_any_container_size = false;
}

static void vbr_needs_a_writable_device(struct kunit *test)
{
	struct refs_wformat_geom g;
	struct refs_dev *dev;
	u8 raw[8192] = {};

	geom_for(&g, 7, 4096, 512, 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(raw, sizeof(raw), &dev), 0);
	KUNIT_EXPECT_NE(test, refs_wformat_vbr_write(dev, &g, &ids), 0);
	KUNIT_EXPECT_EQ(test, refs_wformat_vbr_write(NULL, &g, &ids), -EINVAL);
	refs_dev_put(dev);
}

static void supb_one(struct kunit *test, u8 minor, u32 cs)
{
	struct refs_wformat_geom g;
	struct refs_vbr v;
	struct refs_supb sb;
	struct refs_dev *dev;
	const struct refs_wformat_ver *ver = refs_wformat_ver_get(minor);
	u8 *raw, *a, *b, *cc;
	u64 lcn[3];
	u32 i;

	geom_for(&g, minor, cs, 512, 512);
	prefill(test, &dev, &raw, &g);
	KUNIT_ASSERT_EQ(test, refs_wformat_vbr_write(dev, &g, &ids), 0);
	KUNIT_ASSERT_EQ(test, refs_wformat_supb_write(dev, &g, &ids), 0);
	snap(test, dev, raw, g.target_bytes);
	KUNIT_ASSERT_EQ(test,
			refs_vbr_parse(raw, 512, g.target_bytes, false, &v), 0);
	lcn[0] = 0x1E;
	lcn[1] = g.clusters - 2;
	lcn[2] = g.clusters - 3;
	for (i = 0; i < 3; i++) {
		const u8 *p = raw + lcn[i] * cs;

		KUNIT_ASSERT_EQ(test, refs_supb_parse(p, &v, lcn[i], &sb), 0);
		KUNIT_EXPECT_EQ(test, sb.lcn, lcn[i]);
		KUNIT_EXPECT_EQ(test, sb.ckpt_lcn[0], g.ckpt[0]);
		KUNIT_EXPECT_EQ(test, sb.ckpt_lcn[1], g.ckpt[1]);
		KUNIT_EXPECT_TRUE(test, !memcmp(sb.guid, ids.sb_guid, 16));
		/* F-BTREE-004, F-SUPB-007: the XOR of the GUID's words */
		KUNIT_EXPECT_EQ(test, sb.volsig, 0x10 ^ 0x22 ^ 0x04 ^ 0x80);
		KUNIT_EXPECT_EQ(test, sb.volsig,
				refs_wformat_page_value(ids.sb_guid));
		KUNIT_EXPECT_EQ(test, refs_le32(p + 0x7C), ver->supb_ref_len);
		KUNIT_EXPECT_EQ(test, refs_le64(p + 0x68), 1);
		/* the rest of the cluster is zero (F-SUPB-016) */
		KUNIT_EXPECT_EQ(test, refs_le64(p + 0x100), 0);
		KUNIT_EXPECT_EQ(test, p[cs - 1], 0);
	}
	/* the copies differ only in the self LCN and the checksum */
	a = raw + lcn[0] * cs;
	b = raw + lcn[1] * cs;
	cc = raw + lcn[2] * cs;
	for (i = 0; i < cs; i++) {
		bool selfarea = (i >= 0x20 && i < 0x28) ||
				(i >= 0xD0 && i < 0xD0 + ver->supb_ref_len);

		if (!selfarea) {
			KUNIT_EXPECT_EQ(test, a[i], b[i]);
			KUNIT_EXPECT_EQ(test, a[i], cc[i]);
		}
	}
	/* the checksum type follows the cluster size (F-CSUM-011) */
	KUNIT_EXPECT_EQ(test, a[0xD0 + 0x22], cs == 4096 ? 1 : 2);
	/* a flipped byte fails */
	a[0x90] ^= 1;
	KUNIT_EXPECT_NE(test, refs_supb_parse(a, &v, lcn[0], &sb), 0);
	/* nothing past the backups was touched */
	KUNIT_EXPECT_EQ(test, raw[g.target_bytes - 1], 0xAA);
	refs_dev_put(dev);
}

static void supb_copies(struct kunit *test)
{
	u32 m, c;

	refs_vbr_any_container_size = true;
	for (m = 0; m < 3; m++)
		for (c = 0; c < 2; c++)
			supb_one(test, minors[m], csizes[c]);
	refs_vbr_any_container_size = false;
}

/* every byte of cluster @k is @want */
static bool cluster_is(const u8 *raw, u32 cs, u64 k, u8 want)
{
	u32 i;

	for (i = 0; i < cs; i++)
		if (raw[k * cs + i] != want)
			return false;
	return true;
}

static void zero_one(struct kunit *test, u8 minor, u32 cs, bool tail)
{
	struct refs_wformat_geom g;
	struct refs_dev *dev;
	u8 *raw;
	u64 i, k, last;

	geom_for(&g, minor, cs, 512, tail ? 700 * 512 : 0);
	prefill(test, &dev, &raw, &g);
	KUNIT_ASSERT_EQ(test, refs_wformat_zero(dev, &g), 0);
	snap(test, dev, raw, g.target_bytes);
	/* cluster 0 is the VBR's: not touched here */
	KUNIT_EXPECT_EQ(test, raw[0], 0xAA);
	for (k = 1; k <= 0x1D; k++)
		KUNIT_EXPECT_TRUE(test, cluster_is(raw, cs, k,
						   k == 3 && minor == 14 ? 0xAA : 0));
	/* the clusters after it are not zeroed (F-WR-071) */
	KUNIT_EXPECT_EQ(test, raw[0x1E * cs], 0xAA);
	KUNIT_EXPECT_EQ(test, raw[0x23 * cs + 5], 0xAA);
	/* the target's last sector is zero */
	last = g.target_bytes - 512;
	for (i = 0; i < 512; i++)
		KUNIT_EXPECT_EQ(test, raw[last + i], 0);
	/* the sector before it is not (with a tail) */
	if (tail)
		KUNIT_EXPECT_EQ(test, raw[last - 1], 0xAA);
	refs_dev_put(dev);
}

static void zeroing(struct kunit *test)
{
	u32 m, c, tail;

	for (m = 0; m < 3; m++)
		for (c = 0; c < 2; c++)
			for (tail = 0; tail < 2; tail++)
				zero_one(test, minors[m], csizes[c], tail);
}

static void mount_record(struct kunit *test)
{
	u32 m;

	for (m = 0; m < 3; m++) {
		struct refs_wformat_geom g;
		struct refs_dev *dev;
		u8 *raw, *r;
		u32 i;

		geom_for(&g, minors[m], 4096, 512, 0);
		prefill(test, &dev, &raw, &g);
		KUNIT_ASSERT_EQ(test, refs_wformat_mount_write(dev, &g, 0x01DB123456789ABCULL), 0);
		snap(test, dev, raw, g.target_bytes);
		r = raw + 0x23 * 4096;
		if (minors[m] == 4) {
			/*
			 * F-WR-008: 3, 4, 3, 4 and u16 0x180 at +0x80, the format
			 * time at +0x90, the mount time (+0xA0) zero
			 */
			KUNIT_EXPECT_EQ(test, r[0x80], 3);
			KUNIT_EXPECT_EQ(test, r[0x81], 4);
			KUNIT_EXPECT_EQ(test, r[0x82], 3);
			KUNIT_EXPECT_EQ(test, r[0x83], 4);
			KUNIT_EXPECT_EQ(test, refs_le16(r + 0x84), 0x180);
			KUNIT_EXPECT_EQ(test, refs_le64(r + 0x90), 0x01DB123456789ABCULL);
			KUNIT_EXPECT_EQ(test, refs_le64(r + 0xA0), 0);
			for (i = 0; i < 4096; i++)
				if ((i < 0x80 || i >= 0xA8) && r[i])
					break;
			KUNIT_EXPECT_EQ(test, i, 4096);
		} else {
			for (i = 0; i < 4096; i++)
				if (r[i])
					break;
			KUNIT_EXPECT_EQ(test, i, 4096);
		}
		/* 64 KiB: F-WR-008 states no layout, a zero cluster (A7) */
		{
			struct refs_wformat_geom g64;
			u8 *z = kunit_kzalloc(test, 65536, GFP_KERNEL);

			KUNIT_ASSERT_NOT_NULL(test, z);
			geom_for(&g64, minors[m], 65536, 512, 0);
			memset(z, 0xAA, 65536);
			KUNIT_ASSERT_EQ(test, refs_wformat_mount_build(&g64, 1, z), 0);
			for (i = 0; i < 65536 && !z[i]; i++)
				;
			KUNIT_EXPECT_EQ(test, i, 65536);
		}
		/* its neighbours are not touched */
		KUNIT_EXPECT_EQ(test, raw[0x22 * 4096], 0xAA);
		KUNIT_EXPECT_EQ(test, raw[0x24 * 4096], 0xAA);
		refs_dev_put(dev);
	}
}

static void attestation_block(struct kunit *test)
{
	u32 c, s;

	for (c = 0; c < 2; c++)
		for (s = 0; s < 2; s++) {
			struct refs_wformat_geom g;
			struct refs_pageref ref;
			struct refs_dev *dev;
			u8 *raw, *b;
			u32 cs = csizes[c];
			int ret;

			geom_for(&g, 14, cs, sectors[s], 0);
			prefill(test, &dev, &raw, &g);
			ret = refs_wformat_attest_write(dev, &g, &ids);
			KUNIT_ASSERT_EQ(test, ret, 0);
			snap(test, dev, raw, g.target_bytes);
			b = raw + 3 * cs;
			KUNIT_EXPECT_TRUE(test, !memcmp(b, "ATST", 4));
			KUNIT_EXPECT_EQ(test, refs_le32(b + 0x0C),
					refs_wformat_page_value(ids.sb_guid));
			KUNIT_EXPECT_EQ(test, refs_le64(b + 0x20), 3);
			KUNIT_EXPECT_TRUE(test, !memcmp(b + 0x50, attest_val, 16));
			KUNIT_EXPECT_EQ(test, refs_le32(b + 0x04), 2);
			KUNIT_EXPECT_EQ(test, refs_le32(b + 0x60), cs);
			KUNIT_EXPECT_EQ(test, refs_le32(b + 0x64), 0x70);
			KUNIT_EXPECT_EQ(test, refs_le32(b + 0x68), 0x48);
			KUNIT_EXPECT_EQ(test, refs_le32(b + 0xB8), 0);
			KUNIT_EXPECT_EQ(test, refs_le64(b + 0xC0), 2);
			KUNIT_EXPECT_EQ(test, refs_le64(b + 0xC8), 0);
			/*
			 * the 0x48-byte self reference at +0x70: LCN 3, CRC32C at
			 * 4 KiB and CRC-64 at 64 KiB over the whole cluster, digest
			 * at +0x98 (F-WR-107)
			 */
			KUNIT_ASSERT_EQ(test, refs_pageref_parse(b + 0x70, 0x48, 0x48, 1, &ref), 0);
			KUNIT_EXPECT_EQ(test, ref.lcn[0], 3);
			KUNIT_EXPECT_EQ(test, ref.csum_type,
					cs == 4096 ? REFS_CSUM_CRC32C : REFS_CSUM_CRC64);
			KUNIT_EXPECT_EQ(test, b[0x93], 8);
			/*
			 * every other byte is zero (F-WR-107): +0x08, +0x10 to
			 * +0x1F, +0x28 to +0x4F, +0x6C, the three u64 after the
			 * self LCN and the blob's u16, the rest of the reference
			 * behind the digest, +0xB8, +0xC8, +0xD0 and all after
			 * +0xD8
			 */
			{
				static const u32 zr[][2] = {
					{ 0x08, 0x0C }, { 0x10, 0x20 }, { 0x28, 0x50 },
					{ 0x6C, 0x70 }, { 0x78, 0x92 },
				};
				u32 z, k, dl = cs == 4096 ? 4 : 8;

				for (z = 0; z < ARRAY_SIZE(zr); z++)
					for (k = zr[z][0]; k < zr[z][1]; k++)
						KUNIT_EXPECT_EQ(test, b[k], 0);
				for (k = 0x98 + dl; k < 0xC0; k++)
					KUNIT_EXPECT_EQ(test, b[k], 0);
				for (k = 0xC8; k < cs; k++)
					if (b[k])
						break;
				KUNIT_EXPECT_EQ(test, k, cs);
			}
			KUNIT_EXPECT_EQ(test, refs_self_csum_verify(b, cs, 0x70, 0x48,
								    &ref), 0);
			/* a flipped byte fails, also in the last byte of the cluster */
			b[cs - 1] ^= 1;
			KUNIT_EXPECT_NE(test, refs_self_csum_verify(b, cs, 0x70, 0x48,
								    &ref), 0);
			b[cs - 1] ^= 1;
			b[0x55] ^= 1;
			KUNIT_EXPECT_NE(test, refs_self_csum_verify(b, cs, 0x70, 0x48,
								    &ref), 0);
			refs_dev_put(dev);
		}
	/* 3.4 and 3.7 have none */
	{
		struct refs_wformat_geom g;
		u8 clus[4096];

		geom_for(&g, 7, 4096, 512, 0);
		KUNIT_EXPECT_EQ(test, refs_wformat_attest_build(&g, &ids, clus),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, refs_wformat_attest_build(&g, &ids, NULL),
				-EINVAL);
	}
}

static struct kunit_case refs_wformat_test_cases[] = {
	KUNIT_CASE(geometry_rules),
	KUNIT_CASE(vbr_round_trip),
	KUNIT_CASE(vbr_needs_a_writable_device),
	KUNIT_CASE(supb_copies),
	KUNIT_CASE(zeroing),
	KUNIT_CASE(mount_record),
	KUNIT_CASE(attestation_block),
	{}
};

static struct kunit_suite refs_wformat_test_suite = {
	.name = "refs_wformat",
	.test_cases = refs_wformat_test_cases,
};

kunit_test_suite(refs_wformat_test_suite);
