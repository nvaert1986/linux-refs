// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpend_test.c - KUnit tests of the pending deletes (spec 034 T016,
 * FR-018, FR-027): add, lookup through the upcase rules, EBUSY for a new
 * name, drop at the last close. Invented names only.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wpend.h"
#include "refs_build.h"

static u16 asc(const char *s, u8 *out)
{
	u16 n = 0;

	for (; *s; s++, n++)
		refs_put_le16(out + 2 * n, (u8)*s);
	return n;
}

static void wpend_table(struct kunit *test)
{
	u16 *map = kunit_kzalloc(test, REFS_UPCASE_ENTRIES * sizeof(u16),
				 GFP_KERNEL);
	struct refs_wpend p;
	u8 a[64], b[64], got[512];
	u16 na, nb, gu;
	u64 dir;

	KUNIT_ASSERT_NOT_NULL(test, map);
	rb_upcase_map(map);
	refs_wpend_init(&p);
	na = asc("notes.txt", a);
	KUNIT_ASSERT_EQ(test, refs_wpend_add(&p, 0x701, a, na, 0x701, 3), 0);
	/* one pending name per file */
	KUNIT_EXPECT_EQ(test, refs_wpend_add(&p, 0x701, a, na, 0x701, 3),
			-EEXIST);
	KUNIT_EXPECT_EQ(test, refs_wpend_add(&p, 0x701, a, 0, 0x701, 4),
			-EINVAL);
	/* hidden in its directory, in any case; not elsewhere */
	nb = asc("NOTES.TXT", b);
	KUNIT_EXPECT_TRUE(test, refs_wpend_lookup(&p, map, false, 0x701, b, nb));
	KUNIT_EXPECT_FALSE(test, refs_wpend_lookup(&p, map, true, 0x701, b, nb));
	KUNIT_EXPECT_FALSE(test, refs_wpend_lookup(&p, map, false, 0x702, b,
						   nb));
	KUNIT_EXPECT_EQ(test, refs_wpend_check_new(&p, map, false, 0x701, b, nb),
			-EBUSY);
	nb = asc("notes.txt2", b);
	KUNIT_EXPECT_EQ(test, refs_wpend_check_new(&p, map, false, 0x701, b, nb),
			0);
	/* a second file pending in another directory */
	nb = asc("draft", b);
	KUNIT_ASSERT_EQ(test, refs_wpend_add(&p, 0x702, b, nb, 0x702, 9), 0);
	KUNIT_EXPECT_EQ(test, p.count, 2u);
	/* the last close takes the entry out and gives the name back */
	KUNIT_EXPECT_EQ(test, refs_wpend_drop(&p, 0x701, 4, NULL, NULL, NULL),
			-ENOENT);
	KUNIT_ASSERT_EQ(test, refs_wpend_drop(&p, 0x701, 3, &dir, got, &gu), 0);
	KUNIT_EXPECT_EQ(test, dir, 0x701ull);
	KUNIT_EXPECT_EQ(test, gu, na);
	KUNIT_EXPECT_EQ(test, memcmp(got, a, 2 * na), 0);
	KUNIT_EXPECT_EQ(test, refs_wpend_check_new(&p, map, false, 0x701, a, na),
			0);
	KUNIT_EXPECT_EQ(test, p.count, 1u);
	refs_wpend_free(&p);
	KUNIT_EXPECT_EQ(test, p.count, 0u);
	KUNIT_EXPECT_FALSE(test, refs_wpend_lookup(&p, map, false, 0x702, b,
						   nb));
}

/*
 * The open periods of F-USN-010: handles through known and unknown names,
 * several hidden names of one file, a held name renamed, the period kept
 * for the delete of the last name after the last close
 */
static void wpend_periods(struct kunit *test)
{
	u16 *map = kunit_kzalloc(test, REFS_UPCASE_ENTRIES * sizeof(u16),
				 GFP_KERNEL);
	struct refs_whandle h1, h2, h3;
	struct refs_wpend_file *f;
	struct refs_wpend p;
	u8 a[64], b[64], c[64];
	u16 na, nb, nc;

	KUNIT_ASSERT_NOT_NULL(test, map);
	rb_upcase_map(map);
	refs_wpend_init(&p);
	na = asc("one", a);
	nb = asc("ONE", b);
	nc = asc("two", c);
	KUNIT_ASSERT_EQ(test, refs_wpend_hopen(&p, map, 0x701, 3, 0x701, a, na,
					       &h1), 0);
	/* the same name in another case: the same entry */
	KUNIT_ASSERT_EQ(test, refs_wpend_hopen(&p, map, 0x701, 3, 0x701, b, nb,
					       &h2), 0);
	KUNIT_EXPECT_EQ(test, refs_wpend_hopen(&p, map, 0x701, 3, 0x701, a, 0,
					       &h3), -EINVAL);
	KUNIT_EXPECT_PTR_EQ(test, h3.f, (struct refs_wpend_file *)NULL);
	KUNIT_ASSERT_EQ(test, refs_wpend_hopen(&p, map, 0x701, 3, 0, NULL, 0,
					       &h3), 0);
	f = refs_wpend_file_find(&p, 0x701, 3);
	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_EXPECT_PTR_EQ(test, h1.f, f);
	KUNIT_EXPECT_PTR_EQ(test, h1.h, h2.h);
	KUNIT_EXPECT_PTR_EQ(test, h3.h, (struct refs_wpend_hold *)NULL);
	KUNIT_EXPECT_EQ(test, f->handles, 3u);
	KUNIT_EXPECT_EQ(test, f->unknown, 1u);
	KUNIT_EXPECT_EQ(test, h1.h->count, 2u);
	KUNIT_EXPECT_PTR_EQ(test, refs_wpend_hold_find(f, map, 0x701, b, nb),
			    h1.h);
	KUNIT_EXPECT_PTR_EQ(test, refs_wpend_hold_find(f, map, 0x702, a, na),
			    (struct refs_wpend_hold *)NULL);
	/* the name renamed while held: the handles follow it */
	refs_wpend_hrename(&p, map, 0x701, a, na, 0x702, c, nc);
	KUNIT_EXPECT_PTR_EQ(test, refs_wpend_hold_find(f, map, 0x702, c, nc),
			    h1.h);
	/* two hidden names of one file */
	KUNIT_EXPECT_EQ(test, refs_wpend_add_name(&p, 0x702, c, nc, 0x701, 3),
			0);
	KUNIT_EXPECT_EQ(test, refs_wpend_add_name(&p, 0x701, a, na, 0x701, 3),
			0);
	KUNIT_EXPECT_EQ(test, p.count, 2u);
	KUNIT_EXPECT_EQ(test, refs_wpend_drop_name(&p, map, 0x701, b, nb), 0);
	KUNIT_EXPECT_EQ(test, refs_wpend_drop_name(&p, map, 0x701, b, nb),
			-ENOENT);
	KUNIT_EXPECT_TRUE(test, refs_wpend_lookup(&p, map, false, 0x702, c,
						  nc));
	/* closes: the name goes with its last handle, the file with its */
	refs_wpend_hput(&p, &h3);
	KUNIT_EXPECT_EQ(test, f->unknown, 0u);
	refs_wpend_hput(&p, &h1);
	KUNIT_EXPECT_PTR_EQ(test, h1.f, (struct refs_wpend_file *)NULL);
	KUNIT_EXPECT_EQ(test, h2.h->count, 1u);
	f->final = true;
	refs_wpend_hput(&p, &h2);
	KUNIT_EXPECT_PTR_EQ(test, refs_wpend_file_find(&p, 0x701, 3), f);
	KUNIT_EXPECT_EQ(test, f->handles, 0u);
	KUNIT_EXPECT_PTR_EQ(test, f->holds, (struct refs_wpend_hold *)NULL);
	/* a new open: a new period */
	KUNIT_ASSERT_EQ(test, refs_wpend_hopen(&p, map, 0x701, 3, 0x702, c, nc,
					       &h1), 0);
	KUNIT_EXPECT_FALSE(test, f->final);
	refs_wpend_hput(&p, &h1);
	KUNIT_EXPECT_EQ(test, p.nfiles, 0u);
	/* the delete after the last close frees it */
	KUNIT_ASSERT_EQ(test, refs_wpend_hopen(&p, map, 0x701, 4, 0x701, a, na,
					       &h1), 0);
	h1.f->final = true;
	f = h1.f;
	refs_wpend_hput(&p, &h1);
	KUNIT_EXPECT_EQ(test, p.nfiles, 1u);
	refs_wpend_fdone(&p, f);
	KUNIT_EXPECT_EQ(test, p.nfiles, 0u);
	KUNIT_ASSERT_EQ(test, refs_wpend_hopen(&p, map, 0x701, 5, 0x701, a, na,
					       &h1), 0);
	refs_wpend_free(&p);
	KUNIT_EXPECT_EQ(test, p.nfiles, 0u);
	KUNIT_EXPECT_EQ(test, p.count, 0u);
}

static struct kunit_case refs_wpend_test_cases[] = {
	KUNIT_CASE(wpend_table),
	KUNIT_CASE(wpend_periods),
	{}
};

static struct kunit_suite refs_wpend_test_suite = {
	.name = "refs_wpend",
	.test_cases = refs_wpend_test_cases,
};

kunit_test_suite(refs_wpend_test_suite);
