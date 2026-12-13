// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_rovl_test.c - KUnit tests of the replay's overlay device (spec 041
 * T013, FR-030, FR-022): writes stay in the overlay and the base is never
 * written, reads merge overlay and base, the byte limit refuses a write
 * without changing anything, flushes are counted, the blocks are handed
 * out in offset order. Invented bytes on a memory device.
 */
#include <kunit/test.h>

#include "../refs_replay.h"
#include "../refs_util.h"

#define BASE_LEN	(16 * 4096)

struct seen {
	u64 off[8];
	u32 n;
};

static int seen_cb(void *ctx, u64 off, const u8 *data)
{
	struct seen *s = ctx;

	if (s->n < ARRAY_SIZE(s->off))
		s->off[s->n] = off;
	s->n++;
	return 0;
}

static void rovl_merge(struct kunit *test)
{
	u8 *img = kunit_kzalloc(test, BASE_LEN, GFP_KERNEL);
	u8 *copy = kunit_kzalloc(test, BASE_LEN, GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 3 * 4096, GFP_KERNEL);
	u8 data[100];
	struct refs_dev *base, *ov;
	struct seen s = {};
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_NOT_NULL(test, copy);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	for (i = 0; i < BASE_LEN; i++)
		img[i] = (u8)(i / 4096 + 1);
	memcpy(copy, img, BASE_LEN);
	memset(data, 0xEE, sizeof(data));
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, BASE_LEN, &base), 0);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(base, false, 8 * 4096, &ov), 0);
	KUNIT_EXPECT_TRUE(test, ov->writable);
	/* a write inside block 1 and one across blocks 3 and 4 */
	KUNIT_ASSERT_EQ(test, refs_dev_write(ov, 4096 + 1000, data, 100), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_write(ov, 5 * 4096 - 50, data, 100), 0);
	KUNIT_EXPECT_EQ(test, refs_rovl_bytes(ov), 3 * 4096ULL);
	/* reads across overlay and base */
	KUNIT_ASSERT_EQ(test, refs_dev_read(ov, 0, buf, 3 * 4096), 0);
	KUNIT_EXPECT_EQ(test, buf[999], 1);
	KUNIT_EXPECT_EQ(test, buf[4096 + 999], 2);
	KUNIT_EXPECT_EQ(test, buf[4096 + 1000], 0xEE);
	KUNIT_EXPECT_EQ(test, buf[4096 + 1099], 0xEE);
	KUNIT_EXPECT_EQ(test, buf[4096 + 1100], 2);
	KUNIT_EXPECT_EQ(test, buf[2 * 4096], 3);
	KUNIT_ASSERT_EQ(test, refs_dev_read(ov, 5 * 4096 - 60, buf, 120), 0);
	KUNIT_EXPECT_EQ(test, buf[9], 5);
	KUNIT_EXPECT_EQ(test, buf[10], 0xEE);
	KUNIT_EXPECT_EQ(test, buf[109], 0xEE);
	KUNIT_EXPECT_EQ(test, buf[110], 6);
	/* the base never changed */
	KUNIT_ASSERT_EQ(test, refs_dev_read(base, 0, buf, 3 * 4096), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, copy, 3 * 4096);
	/* the blocks in offset order */
	KUNIT_EXPECT_EQ(test, refs_rovl_each(ov, seen_cb, &s), 0);
	KUNIT_EXPECT_EQ(test, s.n, 3U);
	KUNIT_EXPECT_EQ(test, s.off[0], 4096ULL);
	KUNIT_EXPECT_EQ(test, s.off[1], 4 * 4096ULL);
	KUNIT_EXPECT_EQ(test, s.off[2], 5 * 4096ULL);
	KUNIT_EXPECT_EQ(test, refs_dev_flush(ov), 0);
	KUNIT_EXPECT_EQ(test, refs_rovl_flushes(ov), 1U);
	/* frozen: no more writes */
	refs_rovl_freeze(ov);
	KUNIT_EXPECT_EQ(test, refs_dev_write(ov, 0, data, 10), -EROFS);
	refs_dev_put(ov);
	refs_dev_put(base);
	/* a device that is not an overlay */
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, BASE_LEN, &base), 0);
	KUNIT_EXPECT_EQ(test, refs_rovl_bytes(base), 0ULL);
	KUNIT_EXPECT_EQ(test, refs_rovl_each(base, seen_cb, &s), -EINVAL);
	refs_dev_put(base);
}

/* FR-022: the bound refuses a write that would pass it, and changes nothing */
static void rovl_limit(struct kunit *test)
{
	u8 *img = kunit_kzalloc(test, BASE_LEN, GFP_KERNEL);
	u8 *data = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 4096, GFP_KERNEL);
	struct refs_dev *base, *ov;

	KUNIT_ASSERT_NOT_NULL(test, img);
	KUNIT_ASSERT_NOT_NULL(test, data);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	memset(data, 0x77, 4096);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, BASE_LEN, &base), 0);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(base, true, 2 * 4096, &ov), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write(ov, 0, data, 4096), 0);
	/* two more blocks: one would pass the bound, so neither is taken */
	KUNIT_EXPECT_EQ(test, refs_dev_write(ov, 8 * 4096 - 10, data, 20),
			-EFBIG);
	KUNIT_EXPECT_EQ(test, refs_rovl_bytes(ov), 4096ULL);
	KUNIT_ASSERT_EQ(test, refs_dev_read(ov, 8 * 4096 - 10, buf, 20), 0);
	KUNIT_EXPECT_EQ(test, buf[0], 0);
	/* rewriting a held block needs no room */
	KUNIT_EXPECT_EQ(test, refs_dev_write(ov, 100, data, 200), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write(ov, 3 * 4096, data, 4096), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_write(ov, 5 * 4096, data, 1), -EFBIG);
	KUNIT_EXPECT_EQ(test, refs_rovl_create(NULL, false, 4096, &ov), -EINVAL);
	/* the overlay releases the base it owns */
	refs_dev_put(ov);
}

static struct kunit_case refs_rovl_test_cases[] = {
	KUNIT_CASE(rovl_merge),
	KUNIT_CASE(rovl_limit),
	{}
};

static struct kunit_suite refs_rovl_test_suite = {
	.name = "refs_rovl",
	.test_cases = refs_rovl_test_cases,
};

kunit_test_suite(refs_rovl_test_suite);
