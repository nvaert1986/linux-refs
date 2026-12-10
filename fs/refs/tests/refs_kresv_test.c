// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_kresv_test.c - KUnit tests of the kernel writer's reservation
 * counters (spec 038 T018, FR-013): the clusters a write needs with the
 * dirty bytes counted, statfs's free clusters less the reservations, and
 * the counter never going below zero.
 */
#include <kunit/test.h>

#include "../refs_kwr.h"

static void kresv_need(struct kunit *test)
{
	/* 4 KiB clusters, 16 clusters per 64 KiB metadata page */
	KUNIT_EXPECT_EQ(test, refs_kresv_need(0, 0, 4096, 16), 64ULL * 16);
	KUNIT_EXPECT_EQ(test, refs_kresv_need(0, 1, 4096, 16), 1 + 64ULL * 16);
	KUNIT_EXPECT_EQ(test, refs_kresv_need(4096, 1, 4096, 16),
			2 + 64ULL * 16);
	KUNIT_EXPECT_EQ(test, refs_kresv_need(4095, 1, 4096, 16),
			1 + 64ULL * 16);
	/* 64 KiB clusters, one per page: bytes are summed, then rounded */
	KUNIT_EXPECT_EQ(test, refs_kresv_need(16 * 4096, 4096, 65536, 1),
			2 + 64ULL);
	KUNIT_EXPECT_EQ(test, refs_kresv_need(15 * 4096, 4096, 65536, 1),
			1 + 64ULL);
}

static void kresv_free(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, refs_kresv_free(100, 0, 4096), 100ULL);
	KUNIT_EXPECT_EQ(test, refs_kresv_free(100, 1, 4096), 99ULL);
	KUNIT_EXPECT_EQ(test, refs_kresv_free(100, 8192, 4096), 98ULL);
	KUNIT_EXPECT_EQ(test, refs_kresv_free(1, 1 << 20, 4096), 0ULL);
	KUNIT_EXPECT_EQ(test, refs_kresv_free(0, 0, 65536), 0ULL);
}

static void kresv_count(struct kunit *test)
{
	atomic64_t v;

	atomic64_set(&v, 0);
	atomic64_add(4096, &v);
	atomic64_add(16384, &v);
	refs_kresv_put(&v, 4096);
	KUNIT_EXPECT_EQ(test, atomic64_read(&v), 16384LL);
	refs_kresv_put(&v, 16384);
	KUNIT_EXPECT_EQ(test, atomic64_read(&v), 0LL);
	/* a folio dirtied before the writer started: never below zero */
	refs_kresv_put(&v, 4096);
	KUNIT_EXPECT_EQ(test, atomic64_read(&v), 0LL);
	atomic64_add(100, &v);
	refs_kresv_put(&v, 4096);
	KUNIT_EXPECT_EQ(test, atomic64_read(&v), 0LL);
}

static struct kunit_case refs_kresv_test_cases[] = {
	KUNIT_CASE(kresv_need),
	KUNIT_CASE(kresv_free),
	KUNIT_CASE(kresv_count),
	{}
};

static struct kunit_suite refs_kresv_test_suite = {
	.name = "refs_kresv",
	.test_cases = refs_kresv_test_cases,
};

kunit_test_suite(refs_kresv_test_suite);
