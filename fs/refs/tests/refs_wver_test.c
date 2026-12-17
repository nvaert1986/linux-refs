// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wver_test.c - KUnit tests of the writer's version profile (spec 046
 * T001, T037): the record form of every minor version 0 to 20, the known
 * versions, the readiness switches (on for 3.1 to 3.4, 3.7 and 3.14), the
 * test switch of the test builds
 * and the allocator layout of 3.1 to 3.3.
 */
#include <kunit/test.h>

#include "../refs_wver.h"

static void wver_recform(struct kunit *test)
{
	unsigned int m;

	for (m = 0; m <= 20; m++) {
		enum refs_recform want = REFS_RF_NONE;

		if (m == 1 || m == 2)
			want = REFS_RF_31;
		else if (m == 3 || m == 4)
			want = REFS_RF_34;
		else if (m == 7)
			want = REFS_RF_37;
		else if (m == 14)
			want = REFS_RF_314;
		KUNIT_EXPECT_EQ(test, refs_wver_recform(m), want);
		KUNIT_EXPECT_EQ(test, refs_wver_known(m), want != REFS_RF_NONE);
		KUNIT_EXPECT_EQ(test, refs_wver_rf34(m), m >= 1 && m <= 4);
		KUNIT_EXPECT_EQ(test, refs_wver_rf31(m), m == 1 || m == 2);
		KUNIT_EXPECT_EQ(test, refs_wver_rf_built(m),
				want != REFS_RF_NONE);
		KUNIT_EXPECT_EQ(test, refs_wver_old_layout(m), m >= 1 && m <= 3);
	}
}

static void wver_ready(struct kunit *test)
{
	const char *gaps = "x";
	bool saved = refs_wver_test_old;
	unsigned int m;

	refs_wver_test_old = false;
	for (m = 0; m <= 20; m++) {
		bool on = (m >= 1 && m <= 4) || m == 7 || m == 14;

		KUNIT_EXPECT_EQ(test, refs_wver_ready(m, &gaps), on);
		if (on || !refs_wver_known(m))
			KUNIT_EXPECT_NULL(test, gaps);
		else
			KUNIT_EXPECT_NOT_NULL(test, gaps);
	}
	/*
	 * 3.3: on since Windows 10 1709 accepted the round trips (F-WR-097);
	 * 3.1 and 3.2 on since 2026-12-15 (owner decision; the uncovered
	 * shapes refused per operation)
	 */
	for (m = 1; m <= 3; m++) {
		KUNIT_EXPECT_TRUE(test, refs_wver_ready(m, &gaps));
		KUNIT_EXPECT_NULL(test, gaps);
	}

	/* the test builds' switch: every known version, no unknown one */
	refs_wver_test_old = true;
	for (m = 0; m <= 20; m++)
		KUNIT_EXPECT_EQ(test, refs_wver_ready(m, &gaps),
				refs_wver_known(m));
	refs_wver_test_old = saved;
}

static struct kunit_case refs_wver_test_cases[] = {
	KUNIT_CASE(wver_recform),
	KUNIT_CASE(wver_ready),
	{}
};

static struct kunit_suite refs_wver_test_suite = {
	.name = "refs_wver",
	.test_cases = refs_wver_test_cases,
};

kunit_test_suite(refs_wver_test_suite);
