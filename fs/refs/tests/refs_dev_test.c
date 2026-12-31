// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_dev_test.c - KUnit tests for the device layer and little-endian
 * helpers of the shared core. Runs as real KUnit in the kernel and through
 * userspace/kunit_runner.c in userspace. Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_shim.h"
#include "../refs_vbr.h"

static const u8 sample[16] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
};

static void refs_le_loads(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, refs_le16(sample), 0x0201);
	KUNIT_EXPECT_EQ(test, refs_le32(sample), 0x04030201);
	KUNIT_EXPECT_EQ(test, refs_le64(sample), 0x0807060504030201ULL);
	/* odd alignment and high bits */
	KUNIT_EXPECT_EQ(test, refs_le16(sample + 9), 0xd2e1);
	KUNIT_EXPECT_EQ(test, refs_le32(sample + 9), 0xb4c3d2e1U);
	KUNIT_EXPECT_TRUE(test, refs_le64(sample + 8) == 0x8796a5b4c3d2e1f0ULL);
}

static void memdev_read_in_range(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4];

	KUNIT_ASSERT_EQ(test, refs_memdev_create(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_EQ(test, dev->size, sizeof(sample));
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 4, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, sample + 4, sizeof(buf));
	refs_dev_put(dev);
}

static void memdev_read_at_end(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4];

	KUNIT_ASSERT_EQ(test, refs_memdev_create(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 12, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, sample + 12, sizeof(buf));
	refs_dev_put(dev);
}

static void memdev_read_past_end(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4];

	KUNIT_ASSERT_EQ(test, refs_memdev_create(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 13, buf, sizeof(buf)), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 16, buf, 1), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 1000, buf, 1), -ERANGE);
	refs_dev_put(dev);
}

static void memdev_read_overflow(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4];

	KUNIT_ASSERT_EQ(test, refs_memdev_create(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, U64_MAX - 1, buf, sizeof(buf)),
			-ERANGE);
	refs_dev_put(dev);
}

static void memdev_bad_arguments(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4];

	KUNIT_ASSERT_EQ(test, refs_memdev_create(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, buf, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, NULL, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_read(NULL, 0, buf, 1), -EINVAL);
	refs_dev_put(dev);
	refs_dev_put(NULL);
	KUNIT_EXPECT_EQ(test, refs_memdev_create(sample, 0, &dev), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_memdev_create(NULL, 4, &dev), -EINVAL);
}

static int failing_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return -EIO;
}

static const struct refs_dev_ops failing_ops = {
	.read = failing_read,
};

static void backend_error_propagates(struct kunit *test)
{
	struct refs_dev dev = { .ops = &failing_ops, .size = 64 };
	u8 buf[8];

	KUNIT_EXPECT_EQ(test, refs_dev_read(&dev, 0, buf, sizeof(buf)), -EIO);
	/* the range check runs before the back end */
	KUNIT_EXPECT_EQ(test, refs_dev_read(&dev, 60, buf, sizeof(buf)), -ERANGE);
}

/* Spec 030 T001: the write path of the device layer */
static void memdev_read_only_refuses_write(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4] = { 1, 2, 3, 4 }, back[4];

	KUNIT_ASSERT_EQ(test, refs_memdev_create(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_FALSE(test, dev->writable);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 0, buf, sizeof(buf)), -EROFS);
	/* the refusal comes before the range check */
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 100, buf, sizeof(buf)), -EROFS);
	/* nothing changed */
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, back, sizeof(back)), 0);
	KUNIT_EXPECT_MEMEQ(test, back, sample, sizeof(back));
	KUNIT_EXPECT_EQ(test, refs_dev_flush(dev), -EOPNOTSUPP);
	refs_dev_put(dev);

	/* a writable flag without a back end write is no way around it */
	{
		struct refs_dev d = { .ops = &failing_ops, .size = 64,
				      .writable = true };

		KUNIT_EXPECT_EQ(test, refs_dev_write(&d, 0, buf, sizeof(buf)),
				-EOPNOTSUPP);
	}
}

static void memdev_write_reads_back(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4] = { 0xaa, 0xbb, 0xcc, 0xdd }, back[16];

	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_TRUE(test, dev->writable);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 6, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, back, sizeof(back)), 0);
	KUNIT_EXPECT_MEMEQ(test, back, sample, 6);
	KUNIT_EXPECT_MEMEQ(test, back + 6, buf, sizeof(buf));
	KUNIT_EXPECT_MEMEQ(test, back + 10, sample + 10, 6);
	/* the first and the last byte of the device */
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 0, buf, 1), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 15, buf + 3, 1), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, back, sizeof(back)), 0);
	KUNIT_EXPECT_EQ(test, back[0], 0xaa);
	KUNIT_EXPECT_EQ(test, back[15], 0xdd);
	refs_dev_put(dev);
}

static void memdev_write_range(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4] = { 1, 2, 3, 4 }, back[16];

	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 13, buf, sizeof(buf)), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 16, buf, 1), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 1000, buf, 1), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, U64_MAX - 1, buf, sizeof(buf)),
			-ERANGE);
	/* a refused write changes nothing */
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, back, sizeof(back)), 0);
	KUNIT_EXPECT_MEMEQ(test, back, sample, sizeof(back));
	refs_dev_put(dev);
}

static void memdev_write_bad_arguments(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 buf[4] = { 1, 2, 3, 4 };

	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(sample, sizeof(sample), &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 0, buf, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 0, NULL, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_write(NULL, 0, buf, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_flush(NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_memdev_create_rw(sample, 0, &dev), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_memdev_create_rw(NULL, 4, &dev), -EINVAL);
	refs_dev_put(dev);
}

static int failing_write(struct refs_dev *dev, u64 off, const void *buf,
			 size_t len)
{
	return -ENOSPC;
}

static const struct refs_dev_ops failing_write_ops = {
	.read = failing_read,
	.write = failing_write,
};

static void write_error_propagates(struct kunit *test)
{
	struct refs_dev dev = { .ops = &failing_write_ops, .size = 64,
				.writable = true };
	u8 buf[8] = {};

	KUNIT_EXPECT_EQ(test, refs_dev_write(&dev, 0, buf, sizeof(buf)), -ENOSPC);
	/* the range check runs before the back end */
	KUNIT_EXPECT_EQ(test, refs_dev_write(&dev, 60, buf, sizeof(buf)), -ERANGE);
	/* a back end without flush: an error, never success */
	KUNIT_EXPECT_EQ(test, refs_dev_flush(&dev), -EOPNOTSUPP);
}

static bool all_zero(const u8 *p, size_t len)
{
	while (len--)
		if (*p++)
			return false;
	return true;
}

/* Spec 030 T002: whole clusters at a real LCN */
static void write_clusters(struct kunit *test)
{
	struct refs_vbr v = { .cluster_size = 4096, .clusters = 8 };
	struct refs_dev *dev = NULL;
	u8 *img = kunit_kzalloc(test, 8 * 4096, GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 2 * 4096, GFP_KERNEL);
	u8 *back = kunit_kzalloc(test, 8 * 4096, GFP_KERNEL);
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_NOT_NULL(test, back);
	for (i = 0; i < 2 * 4096; i++)
		buf[i] = (u8)(i * 3 + 1);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, 8 * 4096, &dev), 0);

	/* two clusters at LCN 3 (bytes 0x3000 to 0x4fff), read back */
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 3, buf, 2), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, back, 8 * 4096), 0);
	KUNIT_EXPECT_MEMEQ(test, back + 3 * 4096, buf, 2 * 4096);
	KUNIT_EXPECT_TRUE(test, all_zero(back, 3 * 4096));
	KUNIT_EXPECT_TRUE(test, all_zero(back + 5 * 4096, 3 * 4096));

	/* the last cluster is allowed, one past it is not */
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 7, buf, 1), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 8, buf, 1), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 7, buf, 2), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 0, buf, 9), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, U64_MAX, buf, 2),
			-ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 1000, buf, 1),
			-ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 0, buf, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, NULL, 0, buf, 1),
			-EINVAL);
	refs_dev_put(dev);

	/* the volume claims more clusters than the device holds */
	v.clusters = 16;
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, 8 * 4096, &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 8, buf, 1), -ERANGE);
	refs_dev_put(dev);

	/* 64 KiB clusters multiply in too: LCN 1 starts at byte 0x10000 */
	{
		u8 *big = kunit_kzalloc(test, 2 * 65536, GFP_KERNEL);
		u8 *src = kunit_kzalloc(test, 65536, GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, big);
		KUNIT_ASSERT_NOT_NULL(test, src);
		memset(src, 0x5a, 65536);
		v.cluster_size = 65536;
		v.clusters = 2;
		KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(big, 2 * 65536, &dev), 0);
		KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 1, src, 1), 0);
		KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0x10000, big, 65536), 0);
		KUNIT_EXPECT_MEMEQ(test, big, src, 65536);
		KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, big, 65536), 0);
		KUNIT_EXPECT_TRUE(test, all_zero(big, 65536));
		KUNIT_EXPECT_EQ(test, refs_dev_write_clusters(dev, &v, 2, src, 1),
				-ERANGE);
		refs_dev_put(dev);
	}
}

/*
 * Spec 057 T020: one 16 KiB metadata block of ReFS 1.1 and 1.2 at its block
 * number (F-V1X-004), inside the block count of the volume
 */
static void write_v1x_block(struct kunit *test)
{
	enum { BLK = 16384, NB = 4 };
	struct refs_vbr v = { .cluster_size = 65536, .page_size = BLK,
			      .clusters = 2, .v1x = true, .v1x_blocks = NB };
	struct refs_vbr v3 = v;
	struct refs_dev *dev = NULL, *ro = NULL;
	u8 *img = kunit_kzalloc(test, 2 * NB * BLK, GFP_KERNEL);
	u8 *back = kunit_kzalloc(test, 2 * NB * BLK, GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, BLK, GFP_KERNEL);
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_NOT_NULL(test, back);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	for (i = 0; i < BLK; i++)
		buf[i] = (u8)(i * 5 + 3);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, 2 * NB * BLK, &dev), 0);

	/* the third block of cluster 0: its three neighbours stay */
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v, 2, buf), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, back, 2 * NB * BLK), 0);
	KUNIT_EXPECT_TRUE(test, all_zero(back, 2 * BLK));
	KUNIT_EXPECT_MEMEQ(test, back + 2 * BLK, buf, BLK);
	KUNIT_EXPECT_TRUE(test, all_zero(back + 3 * BLK, 5 * BLK));

	/* the last block, then one past it: the device holds more */
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v, NB - 1, buf), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v, NB, buf), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v, U64_MAX, buf), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v, U64_MAX / BLK + 1, buf),
			-ERANGE);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, back, 2 * NB * BLK), 0);
	KUNIT_EXPECT_TRUE(test, all_zero(back + NB * BLK, NB * BLK));

	/* never on a volume that is not 1.x, nor without a geometry */
	v3.v1x = false;
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v3, 0, buf), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, NULL, 0, buf), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v, 0, NULL), -EINVAL);
	refs_dev_put(dev);

	/* the volume claims more blocks than the device holds */
	v.v1x_blocks = 4 * NB;
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, 2 * NB * BLK, &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(dev, &v, 2 * NB, buf), -ERANGE);
	refs_dev_put(dev);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, 2 * NB * BLK, &ro), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write_block(ro, &v, 0, buf), -EROFS);
	refs_dev_put(ro);
}

/* Spec 030 T003: the flush counter of the writable memory device */
static void memdev_flush_counts(struct kunit *test)
{
	struct refs_dev *dev = NULL, *ro = NULL;

	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(sample, sizeof(sample), &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(sample, sizeof(sample), &ro), 0);
	KUNIT_EXPECT_EQ(test, refs_memdev_flushes(dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_flush(dev), 0);
	KUNIT_EXPECT_EQ(test, refs_memdev_flushes(dev), 1);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 0, sample, 1), 0);
	KUNIT_EXPECT_EQ(test, refs_memdev_flushes(dev), 1);	/* a write does not flush */
	KUNIT_EXPECT_EQ(test, refs_dev_flush(dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_flush(dev), 0);
	KUNIT_EXPECT_EQ(test, refs_memdev_flushes(dev), 3);
	/* a read-only device and no device have no counter */
	KUNIT_EXPECT_EQ(test, refs_memdev_flushes(ro), 0);
	KUNIT_EXPECT_EQ(test, refs_memdev_flushes(NULL), 0);
	refs_dev_put(ro);
	refs_dev_put(dev);
}

static struct kunit_case refs_dev_test_cases[] = {
	KUNIT_CASE(refs_le_loads),
	KUNIT_CASE(memdev_read_in_range),
	KUNIT_CASE(memdev_read_at_end),
	KUNIT_CASE(memdev_read_past_end),
	KUNIT_CASE(memdev_read_overflow),
	KUNIT_CASE(memdev_bad_arguments),
	KUNIT_CASE(backend_error_propagates),
	KUNIT_CASE(memdev_read_only_refuses_write),
	KUNIT_CASE(memdev_write_reads_back),
	KUNIT_CASE(memdev_write_range),
	KUNIT_CASE(memdev_write_bad_arguments),
	KUNIT_CASE(write_error_propagates),
	KUNIT_CASE(write_clusters),
	KUNIT_CASE(write_v1x_block),
	KUNIT_CASE(memdev_flush_counts),
	{}
};

static struct kunit_suite refs_dev_test_suite = {
	.name = "refs_dev",
	.test_cases = refs_dev_test_cases,
};

kunit_test_suite(refs_dev_test_suite);
