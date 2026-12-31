// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_walloc_test.c - KUnit tests for the allocator interface (spec 031
 * T001): the kinds, and the bump allocator of the write core tests behind
 * the six calls.
 */
#include <kunit/test.h>

#include "../refs_walloc.h"
#include "refs_wbump.h"

static void walloc_kinds(struct kunit *test)
{
	int k;

	for (k = 0; k < REFS_WA_KINDS; k++)
		KUNIT_EXPECT_TRUE(test, refs_walloc_kind_valid(k));
	KUNIT_EXPECT_FALSE(test, refs_walloc_kind_valid(REFS_WA_KINDS));
	KUNIT_EXPECT_FALSE(test, refs_walloc_kind_valid((enum refs_walloc_kind)-1));
	/* only the container table pages and table 0x22 are real-addressed */
	KUNIT_EXPECT_TRUE(test, refs_walloc_kind_real(REFS_WA_PAGE_CONT));
	KUNIT_EXPECT_FALSE(test, refs_walloc_kind_real(REFS_WA_PAGE));
	KUNIT_EXPECT_FALSE(test, refs_walloc_kind_real(REFS_WA_PAGE_ALLOC));
	KUNIT_EXPECT_FALSE(test, refs_walloc_kind_real(REFS_WA_DATA));
}

/* The interface test: increasing places, virtual start per kind, no reuse */
static void walloc_bump(struct kunit *test)
{
	const struct refs_walloc_ops *op = &refs_wbump_ops;
	struct refs_walloc_place p = {}, q = {};
	struct refs_wbump b;

	wbump_init(&b, 0x100, 0x110, 0x10000);
	KUNIT_ASSERT_EQ(test, op->take(&b, REFS_WA_PAGE, 4, NULL, &p), 0);
	KUNIT_EXPECT_EQ(test, p.lcn, 0x100);
	KUNIT_EXPECT_EQ(test, p.vlcn, 0x10100);
	KUNIT_EXPECT_EQ(test, p.n, 4);
	KUNIT_ASSERT_EQ(test, op->take(&b, REFS_WA_PAGE_CONT, 4, NULL, &q), 0);
	KUNIT_EXPECT_EQ(test, q.lcn, 0x104);
	KUNIT_EXPECT_EQ(test, q.vlcn, 0x104);
	KUNIT_ASSERT_EQ(test, op->take(&b, REFS_WA_PAGE_ALLOC, 4, NULL, &q), 0);
	KUNIT_EXPECT_EQ(test, q.lcn, 0x108);
	KUNIT_EXPECT_EQ(test, q.vlcn, 0x10108);
	/* a freed place is not handed out again */
	KUNIT_EXPECT_EQ(test, op->free_at(&b, REFS_WA_PAGE, 0x100, 4, NULL), 0);
	KUNIT_EXPECT_FALSE(test, op->can_reuse(&b, 0x100));
	KUNIT_EXPECT_TRUE(test, op->can_reuse(&b, 0x10C));
	KUNIT_EXPECT_EQ(test, b.nfree, 1);
	KUNIT_EXPECT_EQ(test, b.nfreed, 4);
	/* past the end: refused, nothing taken */
	KUNIT_EXPECT_EQ(test, op->take(&b, REFS_WA_DATA, 5, NULL, &q), -ENOSPC);
	KUNIT_EXPECT_EQ(test, b.next, 0x10C);
	KUNIT_ASSERT_EQ(test, op->take(&b, REFS_WA_DATA, 4, NULL, &q), 0);
	KUNIT_EXPECT_EQ(test, op->take(&b, REFS_WA_DATA, 1, NULL, &q), -ENOSPC);
	/* bad arguments */
	KUNIT_EXPECT_EQ(test, op->take(&b, REFS_WA_KINDS, 1, NULL, &q), -EINVAL);
	KUNIT_EXPECT_EQ(test, op->take(&b, REFS_WA_PAGE, 0, NULL, &q), -EINVAL);
	KUNIT_EXPECT_EQ(test, op->free_at(&b, REFS_WA_PAGE, 0x110, 1, NULL), -EINVAL);
}

static void walloc_lifecycle(struct kunit *test)
{
	const struct refs_walloc_ops *op = &refs_wbump_ops;
	struct refs_walloc_place p;
	struct refs_wbump b;

	wbump_init(&b, 0x40, 0x80, 0);
	KUNIT_ASSERT_EQ(test, op->take(&b, REFS_WA_PAGE, 4, NULL, &p), 0);
	KUNIT_EXPECT_EQ(test, op->settle(&b, NULL), 0);
	op->durable(&b, 7);
	KUNIT_EXPECT_EQ(test, b.clock, 7);
	KUNIT_EXPECT_EQ(test, b.nsettle, 1);
	/* abort puts back what the open transaction took */
	KUNIT_ASSERT_EQ(test, op->take(&b, REFS_WA_PAGE, 4, NULL, &p), 0);
	KUNIT_EXPECT_EQ(test, b.next, 0x48);
	op->abort(&b);
	KUNIT_EXPECT_EQ(test, b.next, 0x44);
	KUNIT_EXPECT_EQ(test, b.naborts, 1);
}

static struct kunit_case refs_walloc_test_cases[] = {
	KUNIT_CASE(walloc_kinds),
	KUNIT_CASE(walloc_bump),
	KUNIT_CASE(walloc_lifecycle),
	{}
};

static struct kunit_suite refs_walloc_test_suite = {
	.name = "refs_walloc",
	.test_cases = refs_walloc_test_cases,
};

kunit_test_suite(refs_walloc_test_suite);
