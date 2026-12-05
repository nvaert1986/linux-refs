// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_rand_test.c - random values and time of mkfs.refs (spec 040
 * T046 to T049): the seeded generator, a failing source, the page value as
 * the XOR of the superblock GUID's words, the format time. Userspace only.
 */
#include <errno.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_mkfs.h"

static ssize_t failing(void *buf, size_t len)
{
	return -1;
}

static ssize_t short_read(void *buf, size_t len)
{
	memset(buf, 7, len);
	return len - 1;
}

static void seeded_run_repeats(struct kunit *test)
{
	struct refs_mkfs_opts o = { .have_seed = true, .seed = 42 };
	struct refs_mkfs_rng r1, r2, r3;
	struct refs_mkfs_ids a, b, c;

	refs_mkfs_rng_init(&r1, &o);
	refs_mkfs_rng_init(&r2, &o);
	o.seed = 43;
	refs_mkfs_rng_init(&r3, &o);
	KUNIT_ASSERT_EQ(test, refs_mkfs_ids_draw(&r1, &a), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_ids_draw(&r2, &b), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_ids_draw(&r3, &c), 0);
	KUNIT_EXPECT_TRUE(test, !memcmp(&a, &b, sizeof(a)));
	/* every drawn value differs with another seed */
	KUNIT_EXPECT_NE(test, a.f.serial, c.f.serial);
	KUNIT_EXPECT_TRUE(test, memcmp(a.f.vbr_guid, c.f.vbr_guid, 16));
	KUNIT_EXPECT_TRUE(test, memcmp(a.f.sb_guid, c.f.sb_guid, 16));
	KUNIT_EXPECT_TRUE(test, memcmp(a.log_guid, c.log_guid, 16));
	/* the draws of one run differ from each other */
	KUNIT_EXPECT_TRUE(test, memcmp(a.f.sb_guid, a.log_guid, 16));
	KUNIT_EXPECT_TRUE(test, memcmp(a.f.vbr_guid, a.f.sb_guid, 16));
}

static void page_value_is_the_xor(struct kunit *test)
{
	const u8 guid[16] = { 0x01, 0, 0, 0, 0x02, 0, 0, 0, 0x04, 0, 0, 0,
			      0x08, 0, 0, 0 };
	u8 g2[16];
	struct refs_mkfs_opts o = { .have_seed = true, .seed = 7 };
	struct refs_mkfs_rng r;
	struct refs_mkfs_ids ids;

	KUNIT_EXPECT_EQ(test, refs_wformat_page_value(guid), 0x0F);
	memcpy(g2, guid, 16);
	g2[0] = 0x11;
	KUNIT_EXPECT_EQ(test, refs_wformat_page_value(g2), 0x1F);
	refs_mkfs_rng_init(&r, &o);
	KUNIT_ASSERT_EQ(test, refs_mkfs_ids_draw(&r, &ids), 0);
	KUNIT_EXPECT_EQ(test, ids.page_value, refs_le32(ids.f.sb_guid) ^
			refs_le32(ids.f.sb_guid + 4) ^ refs_le32(ids.f.sb_guid + 8) ^
			refs_le32(ids.f.sb_guid + 12));
	KUNIT_EXPECT_NE(test, ids.page_value, 0);
}

static void getrandom_works_and_fails_hard(struct kunit *test)
{
	struct refs_mkfs_opts o = {};
	struct refs_mkfs_rng r;
	struct refs_mkfs_ids a, b;
	u8 buf[600];

	refs_mkfs_rng_init(&r, &o);
	KUNIT_EXPECT_FALSE(test, r.seeded);
	KUNIT_ASSERT_EQ(test, refs_mkfs_ids_draw(&r, &a), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_ids_draw(&r, &b), 0);
	KUNIT_EXPECT_TRUE(test, memcmp(a.f.sb_guid, b.f.sb_guid, 16));
	/* more than 256 bytes at once */
	KUNIT_EXPECT_EQ(test, refs_mkfs_rng_fill(&r, buf, sizeof(buf)), 0);
	/* a failed or short read is an error, never a fallback */
	r.src = failing;
	KUNIT_EXPECT_EQ(test, refs_mkfs_ids_draw(&r, &a), -EIO);
	r.src = short_read;
	KUNIT_EXPECT_EQ(test, refs_mkfs_rng_fill(&r, buf, 16), -EIO);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ids_draw(&r, &a), -EIO);
}

static void format_time(struct kunit *test)
{
	struct refs_mkfs_opts o = { .have_time = true,
				    .filetime = 0x01DB000000000000ULL };
	u64 now;

	KUNIT_EXPECT_EQ(test, refs_mkfs_filetime(&o), 0x01DB000000000000ULL);
	o.have_time = false;
	now = refs_mkfs_filetime(&o);
	/* after 2020 (FILETIME 132223104000000000) */
	KUNIT_EXPECT_GT(test, now, 132223104000000000ULL);
}

static struct kunit_case refs_mkfs_rand_test_cases[] = {
	KUNIT_CASE(seeded_run_repeats),
	KUNIT_CASE(page_value_is_the_xor),
	KUNIT_CASE(getrandom_works_and_fails_hard),
	KUNIT_CASE(format_time),
	{}
};

static struct kunit_suite refs_mkfs_rand_test_suite = {
	.name = "refs_mkfs_rand",
	.test_cases = refs_mkfs_rand_test_cases,
};

kunit_test_suite(refs_mkfs_rand_test_suite);
