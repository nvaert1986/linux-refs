// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_vbr_test.c - KUnit tests for the VBR checks and geometry
 * (F-VBR-001 to F-VBR-025, spec 003 FR-010 to FR-013). Test data is
 * invented.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "refs_build.h"

static const struct refs_bparams l314 = { 14, 4096, 128 };
static const struct refs_bparams l34 = { 4, 4096, 128 };

static int parse(const u8 *s, const struct refs_bparams *bp, bool force,
		 struct refs_vbr *v)
{
	return refs_vbr_parse(s, REFS_VBR_SECTOR_SIZE, rb_bytes(bp), force, v);
}

static void vbr_valid_layouts(struct kunit *test)
{
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		bool k4 = bp->cluster_size == 4096;

		rb_vbr(s, bp);
		KUNIT_ASSERT_EQ(test, parse(s, bp, false, &v), 0);
		KUNIT_EXPECT_EQ(test, v.minor, bp->minor);
		KUNIT_EXPECT_EQ(test, v.cluster_size, bp->cluster_size);
		KUNIT_EXPECT_EQ(test, v.clusters, bp->clusters);
		KUNIT_EXPECT_TRUE(test, v.exact_clusters);
		KUNIT_EXPECT_EQ(test, v.page_size, k4 ? 0x4000 : 0x10000);
		KUNIT_EXPECT_EQ(test, v.clusters_per_page, k4 ? 4 : 1);
		/* the builder uses small containers; lab values in itest */
		KUNIT_EXPECT_EQ(test, v.clusters_per_container,
				RB_CONT_CLUSTERS);
		KUNIT_EXPECT_TRUE(test, v.serial == 0x1122334455667788ULL);
	}
}

/* Not ReFS: name, signature, length, checksum (FR-010) */
static void vbr_not_refs(struct kunit *test)
{
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;

	rb_vbr(s, &l314);
	s[REFS_VBR_FSNAME_OFF] = 'X';
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EINVAL);

	rb_vbr(s, &l314);
	s[REFS_VBR_SIG_OFF + 3] = 'X';
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EINVAL);

	rb_vbr(s, &l314);
	rb_put16(s + REFS_VBR_LEN_OFF, REFS_VBR_MIN_LEN - 1);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EINVAL);
	rb_put16(s + REFS_VBR_LEN_OFF, REFS_VBR_SECTOR_SIZE + 8);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EINVAL);

	/* the minimum length is accepted when the checksum covers it */
	rb_vbr(s, &l314);
	rb_put16(s + REFS_VBR_LEN_OFF, REFS_VBR_MIN_LEN);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);

	rb_vbr(s, &l314);
	s[REFS_VBR_SERIAL_OFF] ^= 1;	/* covered by the checksum */
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EINVAL);

	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, 511, rb_bytes(&l314), false,
					     &v), -EINVAL);
}

/* Geometry outside the verified values (FR-011) */
/*
 * Only the 64 MiB containers Windows writes (F-VBR-016; review findings 3
 * and 10); other sizes only for synthetic volumes (the builder's switch)
 */
static void vbr_container_size(struct kunit *test)
{
	static const u64 bad[] = { 4096, 0x8000000, 0x4000000 + 4096 };
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;
	unsigned int i;
	bool saved;

	rb_vbr(s, &l314);		/* sets the switch: small containers */
	saved = refs_vbr_any_container_size;
	refs_vbr_any_container_size = false;
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EOPNOTSUPP);
	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		rb_put64(s + REFS_VBR_CONT_SIZE_OFF, bad[i]);
		rb_vbr_fix_csum(s);
		KUNIT_EXPECT_EQ_MSG(test, parse(s, &l314, false, &v),
				    -EOPNOTSUPP, "size 0x%llx",
				    (unsigned long long)bad[i]);
	}
	rb_put64(s + REFS_VBR_CONT_SIZE_OFF, REFS_CONT_SIZE_31);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.container_size, REFS_CONT_SIZE_31);
	refs_vbr_any_container_size = true;
	rb_put64(s + REFS_VBR_CONT_SIZE_OFF, 4096);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);
	refs_vbr_any_container_size = saved;
}

static void vbr_geometry(struct kunit *test)
{
	static const u32 spcs[] = { 1, 4, 16, 32, 64, 256, 512 };
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;
	unsigned int i;

	/*
	 * 4096-byte sectors: 1 or 16 per cluster on every version 3.1 to 3.14
	 * (F-VBR-008, F-VBR-035, F-VBR-036, spec 024)
	 */
	rb_vbr(s, &l314);
	rb_put32(s + REFS_VBR_SECTOR_SIZE_OFF, 4096);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EOPNOTSUPP);
	rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, 1);
	rb_put64(s + REFS_VBR_SECTORS_OFF,
		 refs_le64(s + REFS_VBR_SECTORS_OFF) / 8);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.sector_size, 4096);
	KUNIT_EXPECT_EQ(test, v.cluster_size, 4096);
	KUNIT_EXPECT_EQ(test, v.clusters, l314.clusters);
	rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, 8);	/* 32 KiB: never */
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EOPNOTSUPP);
	rb_vbr(s, &l34);				/* 3.4: seen */
	rb_put32(s + REFS_VBR_SECTOR_SIZE_OFF, 4096);
	rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, 1);
	rb_put64(s + REFS_VBR_SECTORS_OFF,
		 refs_le64(s + REFS_VBR_SECTORS_OFF) / 8);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l34, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.cluster_size, 4096);
	for (i = 5; i <= 13; i++) {			/* F-VBR-036: seen */
		s[REFS_VBR_MINOR_OFF] = (u8)i;
		rb_vbr_fix_csum(s);
		KUNIT_EXPECT_EQ(test, parse(s, &l34, false, &v), 0);
		KUNIT_EXPECT_EQ(test, v.minor, i);
	}

	for (i = 0; i < ARRAY_SIZE(spcs); i++) {
		rb_vbr(s, &l314);
		rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, spcs[i]);
		rb_vbr_fix_csum(s);
		KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EOPNOTSUPP);
	}
}

/* Versions (FR-012, F-VBR-021) */
static void vbr_versions(struct kunit *test)
{
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;

	rb_vbr(s, &l314);
	s[REFS_VBR_MINOR_OFF] = 15;
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, true, &v), 0);
	KUNIT_EXPECT_EQ(test, v.minor, 15);

	/* 3.1 accepted (spec 011 FR-001); 3.2 and 3.3 too (spec 022) */
	s[REFS_VBR_MINOR_OFF] = 1;
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.minor, 1);
	s[REFS_VBR_MINOR_OFF] = 2;
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.minor, 2);
	s[REFS_VBR_MINOR_OFF] = 3;
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.minor, 3);
	s[REFS_VBR_MINOR_OFF] = 0;
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EOPNOTSUPP);

	s[REFS_VBR_MAJOR_OFF] = 2;
	s[REFS_VBR_MINOR_OFF] = 14;
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, true, &v), -EOPNOTSUPP);

	/*
	 * flag 0x04 clear (and 0x08 set, flags 0x0A) on every version, as
	 * on volumes upgraded from 3.1: accepted (F-VBR-029, F-VBR-033)
	 */
	rb_vbr(s, &l34);
	rb_put32(s + REFS_VBR_FLAGS_OFF, 0x0A);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l34, false, &v), 0);
	rb_vbr(s, &l314);
	rb_put32(s + REFS_VBR_FLAGS_OFF, 0x02);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);
}

/* Container size and volume length (FR-010, FR-013) */
static void vbr_sizes(struct kunit *test)
{
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;
	u64 bytes = rb_bytes(&l314);

	rb_vbr(s, &l314);
	rb_put64(s + REFS_VBR_CONT_SIZE_OFF, 0);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -EOPNOTSUPP);
	rb_put64(s + REFS_VBR_CONT_SIZE_OFF, RB_CONT_CLUSTERS * 4096 + 512);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -REFS_EFSCORRUPTED);

	rb_vbr(s, &l314);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), bytes - 1, false, &v),
			-REFS_EFSCORRUPTED);
	rb_put64(s + REFS_VBR_SECTORS_OFF, 0);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -REFS_EFSCORRUPTED);
	rb_put64(s + REFS_VBR_SECTORS_OFF, U64_MAX / 256);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), U64_MAX, false, &v),
			-REFS_EFSCORRUPTED);

	/* too small to hold the superblock at LCN 30 (found by fuzz_vbr) */
	rb_vbr(s, &l314);
	rb_put64(s + REFS_VBR_SECTORS_OFF, 2);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -REFS_EFSCORRUPTED);
	rb_put64(s + REFS_VBR_SECTORS_OFF, REFS_SUPB_LCN * 8);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), -REFS_EFSCORRUPTED);
	rb_put64(s + REFS_VBR_SECTORS_OFF, (REFS_SUPB_LCN + 1) * 8);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, parse(s, &l314, false, &v), 0);

	/* a volume that is not a whole number of clusters */
	rb_vbr(s, &l314);
	rb_put64(s + REFS_VBR_SECTORS_OFF, bytes / 512 - 1);
	rb_vbr_fix_csum(s);
	KUNIT_ASSERT_EQ(test, parse(s, &l314, false, &v), 0);
	KUNIT_EXPECT_FALSE(test, v.exact_clusters);
	KUNIT_EXPECT_EQ(test, v.clusters, l314.clusters - 1);
}

static void vbr_read_cluster_bounds(struct kunit *test)
{
	u8 *vol = rb_volume(&l314);
	struct refs_dev *dev = NULL;
	struct refs_vbr v;
	u8 *buf = kunit_kzalloc(test, 4096, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, vol);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_EQ(test, rb_vbr_of(vol, &l314, &v), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(vol, rb_bytes(&l314), &dev), 0);
	refs_free(vol);
	KUNIT_EXPECT_EQ(test, refs_read_cluster(dev, &v, l314.clusters - 1, buf),
			0);
	KUNIT_EXPECT_EQ(test, refs_read_cluster(dev, &v, l314.clusters, buf),
			-REFS_EFSCORRUPTED);
	refs_dev_put(dev);
}

/*
 * The container size field of 3.1 is 0 and means 64 MiB (F-V31-004); a 0 on
 * 3.4 to 3.14 stays refused (spec 011 FR-002, clarification 1); 3.1 on
 * 4096-byte sectors is read (FR-008, Q-015)
 */
static void vbr_cont_size_31(struct kunit *test)
{
	static const u8 minors[] = { 3, 4, 7, 14 };
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;
	unsigned int i;

	/* 3.1, and 3.2 with the 3.1 forms (F-V32-003, spec 022) */
	for (i = 1; i <= 2; i++) {
		rb_vbr(s, &l34);
		s[REFS_VBR_MINOR_OFF] = i;
		rb_put64(s + REFS_VBR_CONT_SIZE_OFF, 0);
		rb_vbr_fix_csum(s);
		KUNIT_ASSERT_EQ(test, parse(s, &l34, false, &v), 0);
		KUNIT_EXPECT_EQ(test, v.container_size, 0x4000000ULL);
		KUNIT_EXPECT_TRUE(test, v.cont_size_default);
		KUNIT_EXPECT_EQ(test, v.clusters_per_container,
				0x4000000ULL / 4096);
	}

	/* a nonzero field on 3.1 is used as it is */
	rb_vbr(s, &l34);
	s[REFS_VBR_MINOR_OFF] = 1;
	rb_vbr_fix_csum(s);
	KUNIT_ASSERT_EQ(test, parse(s, &l34, false, &v), 0);
	KUNIT_EXPECT_EQ(test, v.container_size, (u64)RB_CONT_CLUSTERS * 4096);
	KUNIT_EXPECT_FALSE(test, v.cont_size_default);

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		rb_vbr(s, &l34);
		s[REFS_VBR_MINOR_OFF] = minors[i];
		rb_put64(s + REFS_VBR_CONT_SIZE_OFF, 0);
		rb_vbr_fix_csum(s);
		KUNIT_EXPECT_EQ(test, parse(s, &l34, false, &v), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, parse(s, &l34, true, &v), -EOPNOTSUPP);
	}

	/*
	 * 3.1 on 4096-byte sectors (Q-015, F-V31-015): one sector per 4 KiB
	 * cluster, 16 per 64 KiB cluster; others refused
	 */
	for (i = 0; i < 2; i++) {
		const struct refs_bparams *bp = i ? &rb_layouts[7] :
						    &rb_layouts[6];
		u32 spc = i ? 16 : 1;

		rb_vbr(s, bp);
		rb_put32(s + REFS_VBR_SECTOR_SIZE_OFF, 4096);
		rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, spc);
		rb_put64(s + REFS_VBR_SECTORS_OFF,
			 refs_le64(s + REFS_VBR_SECTORS_OFF) / 8);
		rb_vbr_fix_csum(s);
		KUNIT_ASSERT_EQ(test, parse(s, bp, false, &v), 0);
		KUNIT_EXPECT_EQ(test, v.sector_size, 4096);
		KUNIT_EXPECT_EQ(test, v.cluster_size, bp->cluster_size);
		KUNIT_EXPECT_EQ(test, v.clusters, bp->clusters);
		rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, 2 * spc);
		rb_vbr_fix_csum(s);
		KUNIT_EXPECT_EQ(test, parse(s, bp, false, &v), -EOPNOTSUPP);
	}
}

#define V1X_MIB		1048576ULL
#define V1X_PART	(2016 * V1X_MIB)	/* as the lab partitions */

/* A 1.x VBR as Server 2012 R2 writes it (F-V1X-002): 1,984 MiB, 64 KiB */
static void v1x_vbr(u8 *s, u8 minor, u32 spc, u64 bytes, u32 flags)
{
	memset(s, 0, REFS_VBR_SECTOR_SIZE);
	memcpy(s + REFS_VBR_FSNAME_OFF, REFS_VBR_FSNAME, REFS_VBR_FSNAME_LEN);
	memcpy(s + REFS_VBR_SIG_OFF, REFS_VBR_SIG, REFS_SIG_LEN);
	rb_put16(s + REFS_VBR_LEN_OFF, REFS_VBR_SECTOR_SIZE);
	rb_put64(s + REFS_VBR_SECTORS_OFF, bytes / 512);
	rb_put32(s + REFS_VBR_SECTOR_SIZE_OFF, 512);
	rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, spc);
	s[REFS_VBR_MAJOR_OFF] = 1;
	s[REFS_VBR_MINOR_OFF] = minor;
	rb_put32(s + REFS_VBR_FLAGS_OFF, flags);
	rb_put64(s + REFS_VBR_SERIAL_OFF, 0x1122334455667788ULL);
	rb_vbr_fix_csum(s);
}

/* The same on 4096-byte sectors: only the sector fields differ (F-WR-092) */
static void v1x_vbr_4kn(u8 *s, u8 minor, u32 spc, u64 bytes, u32 flags)
{
	v1x_vbr(s, minor, spc, bytes, flags);
	rb_put64(s + REFS_VBR_SECTORS_OFF, bytes / 4096);
	rb_put32(s + REFS_VBR_SECTOR_SIZE_OFF, 4096);
	rb_vbr_fix_csum(s);
}

/* ReFS 1.1 and 1.2 (spec 016 T001; F-V1X-002, F-V1X-003, F-V1X-025,
 * F-V1X-029, F-V1X-030, F-V1X-040)
 */
static void vbr_v1x(struct kunit *test)
{
	const u64 vol = 1984 * V1X_MIB;
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;
	int f;

	/* 1.2: flags 0x0A, container size 0, 16 KiB blocks */
	v1x_vbr(s, 2, 128, vol, 0x0A);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, false, &v),
			0);
	KUNIT_EXPECT_TRUE(test, v.v1x);
	KUNIT_EXPECT_EQ(test, v.major, 1);
	KUNIT_EXPECT_EQ(test, v.minor, 2);
	KUNIT_EXPECT_EQ(test, v.cluster_size, 65536);
	KUNIT_EXPECT_EQ(test, v.page_size, 16384);
	KUNIT_EXPECT_EQ(test, v.clusters_per_page, 0);
	KUNIT_EXPECT_EQ(test, v.clusters_per_container, 0);
	KUNIT_EXPECT_EQ(test, v.clusters, vol / 65536);
	KUNIT_EXPECT_EQ(test, v.v1x_blocks, vol / 16384);
	/* the flags of 1.1 and of 1.1 written by newer Windows (F-V1X-040) */
	for (f = 0; f < 2; f++) {
		v1x_vbr(s, 2, 128, vol, f ? 0x06 : 0x00);
		KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART,
						     false, &v), 0);
	}
	/* 1.1: read as 1.2 (Q-017 answered, F-V1X-027; T014 lifted the hold) */
	v1x_vbr(s, 1, 128, vol, 0x00);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, false, &v),
			0);
	KUNIT_EXPECT_TRUE(test, v.v1x);
	KUNIT_EXPECT_EQ(test, v.minor, 1);
	/* 1.0 and 1.3 refused, also forced */
	v1x_vbr(s, 0, 128, vol, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, true, &v),
			-EOPNOTSUPP);
	v1x_vbr(s, 3, 128, vol, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, true, &v),
			-EOPNOTSUPP);
	/* 4 KiB clusters: never formatted (F-V1X-003), refused */
	v1x_vbr(s, 2, 8, vol, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, false, &v),
			-EOPNOTSUPP);
	/* longer than the partition rounded down to 64 MiB (F-V1X-029) */
	v1x_vbr(s, 2, 128, vol, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), vol + 63 * V1X_MIB,
					     false, &v), 0);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), vol - 1, false, &v),
			-REFS_EFSCORRUPTED);
	/* fewer than 4,096 blocks: no block count (F-V1X-030) */
	v1x_vbr(s, 2, 128, 32 * V1X_MIB, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, false, &v),
			-REFS_EFSCORRUPTED);
	v1x_vbr(s, 2, 128, 0, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, false, &v),
			-REFS_EFSCORRUPTED);
}

/*
 * ReFS 1.1 and 1.2 on 4096-byte sectors (spec 057 FR-003; F-WR-092
 * "4096-byte sectors", V): 16 sectors per 64 KiB cluster and the volume
 * length in 4096-byte sectors, the rest as on 512-byte sectors
 */
static void vbr_v1x_4kn(struct kunit *test)
{
	static const u32 bad_spc[] = { 0, 1, 2, 4, 8, 15, 17, 32, 64, 128,
				       256, 512 };
	const u64 vol = 1984 * V1X_MIB;
	u8 s[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v, w;
	u8 minor;
	u32 i;

	for (minor = 1; minor <= 2; minor++) {
		u32 flags = minor == 1 ? 0x00 : 0x0A;

		v1x_vbr(s, minor, 128, vol, flags);
		KUNIT_ASSERT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART,
						     false, &w), 0);
		v1x_vbr_4kn(s, minor, 16, vol, flags);
		KUNIT_ASSERT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART,
						     false, &v), 0);
		KUNIT_EXPECT_TRUE(test, v.v1x);
		KUNIT_EXPECT_EQ(test, v.minor, minor);
		KUNIT_EXPECT_EQ(test, v.sector_size, 4096);
		KUNIT_EXPECT_EQ(test, v.sectors, vol / 4096);
		KUNIT_EXPECT_EQ(test, v.cluster_size, 65536);
		KUNIT_EXPECT_EQ(test, v.page_size, 16384);
		KUNIT_EXPECT_EQ(test, v.clusters, w.clusters);
		KUNIT_EXPECT_EQ(test, v.v1x_blocks, w.v1x_blocks);
		KUNIT_EXPECT_TRUE(test, v.exact_clusters);
		/* no other cluster size (F-V1X-003) */
		for (i = 0; i < ARRAY_SIZE(bad_spc); i++) {
			v1x_vbr_4kn(s, minor, bad_spc[i], vol, flags);
			KUNIT_EXPECT_EQ(test,
					refs_vbr_parse(s, sizeof(s), V1X_PART,
						       false, &v), -EOPNOTSUPP);
		}
		/* 16 sectors per cluster of 512 bytes: 8 KiB clusters */
		v1x_vbr(s, minor, 16, vol, flags);
		KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART,
						     false, &v), -EOPNOTSUPP);
	}
	/* the length rules count bytes, whatever the sector size */
	v1x_vbr_4kn(s, 2, 16, vol, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), vol - 1, false, &v),
			-REFS_EFSCORRUPTED);
	v1x_vbr_4kn(s, 2, 16, 32 * V1X_MIB, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, false, &v),
			-REFS_EFSCORRUPTED);
	v1x_vbr_4kn(s, 2, 16, vol, 0x0A);
	rb_put64(s + REFS_VBR_SECTORS_OFF, U64_MAX / 4096 + 1);
	rb_vbr_fix_csum(s);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, false, &v),
			-REFS_EFSCORRUPTED);
	/* 1.0 and 1.3 stay refused */
	v1x_vbr_4kn(s, 0, 16, vol, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, true, &v),
			-EOPNOTSUPP);
	v1x_vbr_4kn(s, 3, 16, vol, 0x0A);
	KUNIT_EXPECT_EQ(test, refs_vbr_parse(s, sizeof(s), V1X_PART, true, &v),
			-EOPNOTSUPP);
}

static struct kunit_case refs_vbr_test_cases[] = {
	KUNIT_CASE(vbr_valid_layouts),
	KUNIT_CASE(vbr_not_refs),
	KUNIT_CASE(vbr_geometry),
	KUNIT_CASE(vbr_container_size),
	KUNIT_CASE(vbr_versions),
	KUNIT_CASE(vbr_sizes),
	KUNIT_CASE(vbr_cont_size_31),
	KUNIT_CASE(vbr_read_cluster_bounds),
	KUNIT_CASE(vbr_v1x),
	KUNIT_CASE(vbr_v1x_4kn),
	{}
};

static struct kunit_suite refs_vbr_test_suite = {
	.name = "refs_vbr",
	.test_cases = refs_vbr_test_cases,
};

kunit_test_suite(refs_vbr_test_suite);
