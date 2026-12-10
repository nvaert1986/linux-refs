// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wname_test.c - KUnit tests of the namespace writer's names (spec 034
 * T006 to T008): UTF-8 to UTF-16 with surrogate pairs and its refusals,
 * the names Win32 cannot open (owner rule of 2026-12-06), and name
 * equality with and without case-sensitivity. Names are invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wname.h"
#include "refs_build.h"

static int u8name(const char *s, u8 *out, u16 *n)
{
	return refs_wname_from_utf8((const u8 *)s, strlen(s), out, n);
}

/* T006 */
static void wname_utf8(struct kunit *test)
{
	u8 *out = kunit_kzalloc(test, 2 * 300, GFP_KERNEL);
	char *s = kunit_kzalloc(test, 300, GFP_KERNEL);
	u16 n;

	KUNIT_ASSERT_TRUE(test, out && s);
	KUNIT_ASSERT_EQ(test, u8name("a.txt", out, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 5);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 2), '.');
	memset(s, 'x', 255);
	s[255] = 0;
	KUNIT_EXPECT_EQ(test, u8name(s, out, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 255);
	s[255] = 'x';
	s[256] = 0;
	KUNIT_EXPECT_EQ(test, u8name(s, out, &n), -ENAMETOOLONG);
	/* cafe-U+65E5 U+672C-U+00DF.txt (invented) */
	KUNIT_ASSERT_EQ(test, u8name("cafe-\xE6\x97\xA5\xE6\x9C\xAC-\xC3\x9F.txt",
				     out, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 13);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 2 * 5), 0x65E5);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 2 * 8), 0x00DF);
	/* U+1F600 as a surrogate pair */
	KUNIT_ASSERT_EQ(test, u8name("\xF0\x9F\x98\x80", out, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 2);
	KUNIT_EXPECT_EQ(test, refs_le16(out), 0xD83D);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 2), 0xDE00);
	/* broken UTF-8: cut, overlong, a surrogate, above U+10FFFF, empty */
	KUNIT_EXPECT_EQ(test, u8name("a\xE6\x97", out, &n), -EINVAL);
	KUNIT_EXPECT_EQ(test, u8name("\xC0\xAF", out, &n), -EINVAL);
	KUNIT_EXPECT_EQ(test, u8name("\xED\xA0\x80", out, &n), -EINVAL);
	KUNIT_EXPECT_EQ(test, u8name("\xF4\x90\x80\x80", out, &n), -EINVAL);
	KUNIT_EXPECT_EQ(test, u8name("\xFF", out, &n), -EINVAL);
	KUNIT_EXPECT_EQ(test, u8name("", out, &n), -EINVAL);
	/* 254 units and a surrogate pair do not fit */
	memset(s, 'y', 254);
	memcpy(s + 254, "\xF0\x9F\x98\x80", 5);
	KUNIT_EXPECT_EQ(test, u8name(s, out, &n), -ENAMETOOLONG);
}

static int check8(const char *s)
{
	u8 b[2 * 300];
	u16 n;
	int ret = u8name(s, b, &n);

	return ret ? ret : refs_wname_check(b, n);
}

/* T007 */
static void wname_rules(struct kunit *test)
{
	static const char *const refused[] = {
		"a.", "a ", "con", "CON", "Con.txt", "prn", "aux.c", "NUL",
		"com1", "COM9.log", "lpt1", "LPT9", "a\\b", "a/b", "a:b", "a*",
		"a?", "a\"b", "<a", "a>", "a|b", "a\x01", "a\x1F", "aux.tar.gz",
	};
	static const char *const ok[] = {
		"CONX", "COM10", "a.CON", "LPT0", "com", "con-1", ".a", "a b",
		"x.y.z", "\xC3\x9F", "nul_", "COM1x",
	};
	u32 i;

	for (i = 0; i < ARRAY_SIZE(refused); i++)
		KUNIT_EXPECT_EQ_MSG(test, check8(refused[i]), -EINVAL, "%s",
				    refused[i]);
	for (i = 0; i < ARRAY_SIZE(ok); i++)
		KUNIT_EXPECT_EQ_MSG(test, check8(ok[i]), 0, "%s", ok[i]);
}

/* T008: case pairs, case-sensitive directories, non-ASCII */
static void wname_equal(struct kunit *test)
{
	u16 *map = kunit_kzalloc(test, REFS_UPCASE_ENTRIES * sizeof(u16),
				 GFP_KERNEL);
	u8 a[64], b[64];
	u16 na, nb;

	KUNIT_ASSERT_NOT_NULL(test, map);
	rb_upcase_map(map);
	KUNIT_ASSERT_EQ(test, u8name("Report.TXT", a, &na), 0);
	KUNIT_ASSERT_EQ(test, u8name("report.txt", b, &nb), 0);
	KUNIT_EXPECT_TRUE(test, refs_wname_equal(map, a, na, b, nb, false));
	KUNIT_EXPECT_FALSE(test, refs_wname_equal(map, a, na, b, nb, true));
	KUNIT_ASSERT_EQ(test, u8name("report.tx", b, &nb), 0);
	KUNIT_EXPECT_FALSE(test, refs_wname_equal(map, a, na, b, nb, false));
	/* Latin-1 and fullwidth letters by the upcase table */
	KUNIT_ASSERT_EQ(test, u8name("\xC3\xA9t\xC3\xA9", a, &na), 0);
	KUNIT_ASSERT_EQ(test, u8name("\xC3\x89T\xC3\x89", b, &nb), 0);
	KUNIT_EXPECT_EQ(test, refs_wname_equal(map, a, na, b, nb, false),
			map[0xE9] == 0xC9);
	KUNIT_ASSERT_EQ(test, u8name("\xEF\xBD\x81", a, &na), 0);
	KUNIT_ASSERT_EQ(test, u8name("\xEF\xBC\xA1", b, &nb), 0);
	KUNIT_EXPECT_EQ(test, refs_wname_equal(map, a, na, b, nb, false),
			map[0xFF41] == 0xFF21);
	/* surrogate pairs compare unit by unit */
	KUNIT_ASSERT_EQ(test, u8name("\xF0\x9F\x98\x80", a, &na), 0);
	KUNIT_ASSERT_EQ(test, u8name("\xF0\x9F\x98\x81", b, &nb), 0);
	KUNIT_EXPECT_FALSE(test, refs_wname_equal(map, a, na, b, nb, false));
	KUNIT_EXPECT_TRUE(test, refs_wname_equal(map, a, na, a, na, true));
}

static struct kunit_case refs_wname_test_cases[] = {
	KUNIT_CASE(wname_utf8),
	KUNIT_CASE(wname_rules),
	KUNIT_CASE(wname_equal),
	{}
};

static struct kunit_suite refs_wname_test_suite = {
	.name = "refs_wname",
	.test_cases = refs_wname_test_cases,
};

kunit_test_suite(refs_wname_test_suite);
