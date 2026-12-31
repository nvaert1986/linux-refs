// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wver_test.c - KUnit tests of the writer's version profile (spec 046
 * T001, T037): the record form of every minor version 0 to 20, the known
 * versions, the readiness switches (on for 3.1 to 3.4, 3.7 and 3.14), the
 * test switch of the test builds
 * and the allocator layout of 3.1 to 3.3; the version key and the rows of
 * 1.1 and 1.2 (spec 057 T001).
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

/* Spec 057 T001: the key of every version, 3.x keeps its minor version */
static void wver_key(struct kunit *test)
{
	struct refs_vbr v = { .major = 3 };
	unsigned int m;

	for (m = 0; m < 0x80; m++) {
		v.minor = m;
		KUNIT_EXPECT_EQ(test, refs_wver_key(&v), m);
	}
	/* a minor version never reads as a 1.x key */
	for (; m <= 0xFF; m++) {
		v.minor = m;
		KUNIT_EXPECT_EQ(test, refs_wver_key(&v), 0);
	}
	v.major = 1;
	v.v1x = true;
	v.minor = 1;
	KUNIT_EXPECT_EQ(test, refs_wver_key(&v), 0x81);
	v.minor = 2;
	KUNIT_EXPECT_EQ(test, refs_wver_key(&v), 0x82);
	/* no other 1.x version has a row */
	for (m = 0; m <= 0xFF; m++) {
		v.minor = m;
		if (m != 1 && m != 2)
			KUNIT_EXPECT_EQ(test, refs_wver_recform(refs_wver_key(&v)),
					REFS_RF_NONE);
	}
	/* a major version and a form that disagree: no key */
	v.minor = 2;
	v.v1x = false;
	KUNIT_EXPECT_EQ(test, refs_wver_key(&v), 0);
	v.major = 3;
	v.v1x = true;
	KUNIT_EXPECT_EQ(test, refs_wver_key(&v), 0);
	v.major = 2;
	v.v1x = false;
	KUNIT_EXPECT_EQ(test, refs_wver_key(&v), 0);
}

/* Spec 057 T001, T002: the rows of 1.1 and 1.2 (T099, T100: ready) */
static void wver_v1x(struct kunit *test)
{
	static const u8 keys[] = { 0x81, 0x82 };
	bool saved = refs_wver_test_old;
	const char *gaps;
	unsigned int m;
	u32 i;

	refs_wver_test_old = false;
	for (i = 0; i < ARRAY_SIZE(keys); i++) {
		gaps = "x";
		KUNIT_EXPECT_EQ(test, refs_wver_recform(keys[i]), REFS_RF_1X);
		KUNIT_EXPECT_TRUE(test, refs_wver_rf1x(keys[i]));
		KUNIT_EXPECT_TRUE(test, refs_wver_rf34(keys[i]));
		KUNIT_EXPECT_FALSE(test, refs_wver_rf31(keys[i]));
		KUNIT_EXPECT_FALSE(test, refs_wver_old_layout(keys[i]));
		/* no records and no tables of the parts yet */
		KUNIT_EXPECT_FALSE(test, refs_wver_rf_built(keys[i]));
		KUNIT_EXPECT_FALSE(test, refs_wver_known(keys[i]));
		KUNIT_EXPECT_TRUE(test, refs_wver_ready(keys[i], &gaps));
		KUNIT_EXPECT_NULL(test, gaps);
		for (m = 0; m <= 14; m++)
			KUNIT_EXPECT_FALSE(test, refs_wver_3x_from(keys[i], m));
	}
	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(keys); i++)
		KUNIT_EXPECT_TRUE(test, refs_wver_ready(keys[i], &gaps));
	KUNIT_EXPECT_FALSE(test, refs_wver_ready(0x80, &gaps));
	KUNIT_EXPECT_FALSE(test, refs_wver_ready(0x83, &gaps));
	refs_wver_test_old = saved;
	/* 3.x: what the comparison with the minor version says */
	for (m = 0; m <= 20; m++) {
		KUNIT_EXPECT_FALSE(test, refs_wver_rf1x(m));
		KUNIT_EXPECT_EQ(test, refs_wver_3x_from(m, 4), m >= 4);
		KUNIT_EXPECT_EQ(test, refs_wver_3x_from(m, 7), m >= 7);
	}
}

static struct kunit_case refs_wver_test_cases[] = {
	KUNIT_CASE(wver_recform),
	KUNIT_CASE(wver_ready),
	KUNIT_CASE(wver_key),
	KUNIT_CASE(wver_v1x),
	{}
};

static struct kunit_suite refs_wver_test_suite = {
	.name = "refs_wver",
	.test_cases = refs_wver_test_cases,
};

kunit_test_suite(refs_wver_test_suite);
