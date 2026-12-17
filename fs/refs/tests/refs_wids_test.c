// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wids_test.c - KUnit tests for the object rules, the ID source and the
 * file numbers (spec 033 part A and B, T001, T008 to T012). No volume: the
 * values a root page would hold are passed in. IDs and counters are invented.
 */
#include <kunit/test.h>

#include "../refs_wobj.h"

static const u8 minors[] = { 4, 7, 14 };

static const struct refs_wobj_policy *pol_of(struct kunit *test, u8 minor)
{
	const struct refs_wobj_policy *p;

	KUNIT_ASSERT_EQ(test, refs_wobj_policy_get(minor, &p), 0);
	return p;
}

/* T001: every entry of the table, any other version is refused */
static void wids_policy(struct kunit *test)
{
	const struct refs_wobj_policy *p;
	u8 bad[] = { 0, 5, 6, 8, 10, 13, 15, 255 };
	unsigned int i;

	/* 3.1, 3.2 and 3.3 take 3.4's rules (spec 046, F-WR-087, F-WR-089) */
	for (i = 1; i <= 3; i++) {
		const struct refs_wobj_policy *p3 = pol_of(test, i);
		struct refs_wobj_policy x = *p3;

		x.minor = 4;
		KUNIT_EXPECT_EQ(test, memcmp(&x, pol_of(test, 4), sizeof(x)), 0);
	}
	p = pol_of(test, 4);
	KUNIT_EXPECT_EQ(test, p->id_rule, REFS_WID_FROM_TABLE);
	KUNIT_EXPECT_EQ(test, p->ctr_rule, REFS_WCTR_NEXT);
	KUNIT_EXPECT_EQ(test, p->val_len_payload, 248U);
	KUNIT_EXPECT_EQ(test, p->val_len_plain, 240U);
	KUNIT_EXPECT_EQ(test, p->payload_off, 0xC8U);
	KUNIT_EXPECT_TRUE(test, p->rec_counter);
	KUNIT_EXPECT_FALSE(test, p->root_fields);
	KUNIT_EXPECT_EQ(test, p->nfmt, 12U);
	KUNIT_EXPECT_EQ(test, p->nsysfiles, 3U);
	p = pol_of(test, 7);
	KUNIT_EXPECT_EQ(test, p->id_rule, REFS_WID_STORED);
	KUNIT_EXPECT_EQ(test, p->ctr_rule, REFS_WCTR_LAST);
	KUNIT_EXPECT_EQ(test, p->val_len_payload, 248U);
	KUNIT_EXPECT_EQ(test, p->val_len_plain, 240U);
	KUNIT_EXPECT_EQ(test, p->payload_off, 0xC8U);
	KUNIT_EXPECT_TRUE(test, p->rec_counter);
	KUNIT_EXPECT_TRUE(test, p->root_fields);
	KUNIT_EXPECT_EQ(test, p->nfmt, 12U);
	p = pol_of(test, 14);
	KUNIT_EXPECT_EQ(test, p->id_rule, REFS_WID_STORED);
	KUNIT_EXPECT_EQ(test, p->ctr_rule, REFS_WCTR_LAST);
	KUNIT_EXPECT_EQ(test, p->val_len_payload, 88U);
	KUNIT_EXPECT_EQ(test, p->val_len_plain, 80U);
	KUNIT_EXPECT_EQ(test, p->payload_off, 0x50U);
	KUNIT_EXPECT_FALSE(test, p->rec_counter);
	KUNIT_EXPECT_TRUE(test, p->root_fields);
	KUNIT_EXPECT_EQ(test, p->nfmt, 14U);
	KUNIT_EXPECT_EQ(test, p->nsysfiles, 0U);
	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		p = pol_of(test, minors[i]);
		KUNIT_EXPECT_EQ(test, p->id_floor, 0x700ULL);
		KUNIT_EXPECT_TRUE(test, p->fmt_ctr_600.known);
		KUNIT_EXPECT_EQ(test, p->fmt_ctr_600.val, 1ULL);
	}
	for (i = 0; i < sizeof(bad); i++)
		KUNIT_EXPECT_EQ(test, refs_wobj_policy_get(bad[i], &p), -EOPNOTSUPP);
}

/* T008: 3.7 and 3.14 read the last ID of both roots and refuse bad values */
static void wids_stored(struct kunit *test)
{
	static const u8 stored_minors[] = { 7, 14 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(stored_minors); i++) {
		const struct refs_wobj_policy *p = pol_of(test, stored_minors[i]);
		struct refs_wids ids;
		u64 id;

		/* equal copies */
		KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0x700, 0x700, 0), 0);
		KUNIT_EXPECT_TRUE(test, ids.from_disk);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
		KUNIT_EXPECT_EQ(test, id, 0x701ULL);
		KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0x70A, 0x70A, 0x706), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
		KUNIT_EXPECT_EQ(test, id, 0x70BULL);
		/* the stored value may equal the highest existing ID */
		KUNIT_EXPECT_EQ(test, refs_wids_init(&ids, p, 0x70A, 0x70A, 0x70A), 0);
		/* unequal copies */
		KUNIT_EXPECT_EQ(test, refs_wids_init(&ids, p, 0x701, 0x702, 0),
				-EUCLEAN);
		/* forged low values: below the floor, at 0x6FF, zero */
		KUNIT_EXPECT_EQ(test, refs_wids_init(&ids, p, 0x6FF, 0x6FF, 0),
				-EUCLEAN);
		KUNIT_EXPECT_EQ(test, refs_wids_init(&ids, p, 0, 0, 0), -EUCLEAN);
		/* below the highest existing ID */
		KUNIT_EXPECT_EQ(test, refs_wids_init(&ids, p, 0x704, 0x704, 0x705),
				-EUCLEAN);
	}
}

/* T009: 3.4 derives the last ID from the table: max(0x700, highest) */
static void wids_from_table(struct kunit *test)
{
	const struct refs_wobj_policy *p = pol_of(test, 4);
	struct refs_wids ids;
	u64 id;

	/* a fresh volume: nothing of 0x700 and above */
	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0, 0, 0), 0);
	KUNIT_EXPECT_FALSE(test, ids.from_disk);
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
	KUNIT_EXPECT_EQ(test, id, 0x701ULL);
	/* highest 0x704 gives 0x705 */
	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0, 0, 0x704), 0);
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
	KUNIT_EXPECT_EQ(test, id, 0x705ULL);
	/* the stored values are not used on 3.4 */
	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0x9999, 0x1, 0), 0);
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
	KUNIT_EXPECT_EQ(test, id, 0x701ULL);
	/* IDs below 0x700 never count: a highest below the floor gives 0x701 */
	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0, 0, 0x600), 0);
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
	KUNIT_EXPECT_EQ(test, id, 0x701ULL);
}

/* T010: IDs in order, abort gives the same ID again, commit makes it final */
static void wids_next_dir(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct refs_wobj_policy *p = pol_of(test, minors[i]);
		struct refs_wids ids;
		u64 a, b, c, d;

		KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0x700, 0x700, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &a), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &b), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &c), 0);
		KUNIT_EXPECT_EQ(test, a, 0x701ULL);
		KUNIT_EXPECT_EQ(test, b, 0x702ULL);
		KUNIT_EXPECT_EQ(test, c, 0x703ULL);
		/* the transaction failed: the same IDs again */
		refs_wids_abort(&ids);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &d), 0);
		KUNIT_EXPECT_EQ(test, d, 0x701ULL);
		/* commit makes it final: abort goes back to it, no further */
		refs_wids_commit(&ids);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &d), 0);
		KUNIT_EXPECT_EQ(test, d, 0x702ULL);
		refs_wids_abort(&ids);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &d), 0);
		KUNIT_EXPECT_EQ(test, d, 0x702ULL);
	}
}

/* T010: a forged last ID of 2^64 - 1 is refused */
static void wids_overflow(struct kunit *test)
{
	const struct refs_wobj_policy *p = pol_of(test, 7);
	struct refs_wids ids;
	u64 id = 5;

	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, U64_MAX - 1, U64_MAX - 1, 0), 0);
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
	KUNIT_EXPECT_EQ(test, id, U64_MAX);
	id = 5;
	KUNIT_EXPECT_EQ(test, refs_wids_next_dir(&ids, &id), -ENOSPC);
	KUNIT_EXPECT_EQ(test, id, 5ULL);
	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, U64_MAX, U64_MAX, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_wids_next_dir(&ids, &id), -ENOSPC);
	p = pol_of(test, 4);
	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0, 0, U64_MAX), 0);
	KUNIT_EXPECT_EQ(test, refs_wids_next_dir(&ids, &id), -ENOSPC);
}

/* T011: never reuse; 3.4 reuses only through a new handle (H) */
static void wids_never_reuse_3_7_3_14(struct kunit *test)
{
	static const u8 stored_minors[] = { 7, 14 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(stored_minors); i++) {
		const struct refs_wobj_policy *p = pol_of(test, stored_minors[i]);
		struct refs_wids ids;
		u64 id, last;

		KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0x700, 0x700, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
		refs_wids_commit(&ids);
		last = ids.last_id;
		/*
		 * The newest directory is deleted (model only: the stored value
		 * stays, the highest existing ID falls to 0x701); a new handle
		 * (a remount) still hands out one above the stored value.
		 */
		KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, last, last, 0x701), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
		KUNIT_EXPECT_EQ(test, id, last + 1);
	}
}

static void wids_reuse_3_4_h_only_after_remount(struct kunit *test)
{
	const struct refs_wobj_policy *p = pol_of(test, 4);
	struct refs_wids ids;
	u64 id, newest;

	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0, 0, 0x706), 0);
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &newest), 0);
	refs_wids_commit(&ids);
	KUNIT_EXPECT_EQ(test, newest, 0x707ULL);
	/* the same handle: the deleted newest ID is not given again */
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
	KUNIT_EXPECT_EQ(test, id, 0x708ULL);
	/* a new handle after the row is gone: reuse (F-FOR-005) */
	KUNIT_ASSERT_EQ(test, refs_wids_init(&ids, p, 0, 0, 0x706), 0);
	KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
	KUNIT_EXPECT_EQ(test, id, newest);
}

/* T012: file numbers per version, no gaps, no reuse over delete and rename */
static void wids_files(struct kunit *test)
{
	static const u64 first[] = { 1, 2, 2 };
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct refs_wobj_policy *p = pol_of(test, minors[i]);
		u64 counter = 1, number = 0, prev = 0;

		for (k = 0; k < 5; k++) {
			u64 out = 0;

			KUNIT_ASSERT_EQ(test, refs_wids_next_file(p, counter, &number,
								  &out), 0);
			if (!k)
				KUNIT_EXPECT_EQ(test, number, first[i]);
			else
				KUNIT_EXPECT_EQ(test, number, prev + 1);
			KUNIT_EXPECT_EQ(test, out, counter + 1);
			counter = out;
			prev = number;
			/*
			 * a delete or a rename takes no number and does not
			 * change the counter: the next call continues
			 */
		}
		KUNIT_EXPECT_EQ(test, number, first[i] + 4);
	}
}

static void wids_files_edges(struct kunit *test)
{
	u64 number = 7, out = 7;
	const struct refs_wobj_policy *p;
	unsigned int i;

	/* a counter of 0 is refused on every version and gives nothing out */
	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		p = pol_of(test, minors[i]);
		KUNIT_EXPECT_EQ(test, refs_wids_next_file(p, 0, &number, &out),
				-EUCLEAN);
		KUNIT_EXPECT_EQ(test, number, 7ULL);
		KUNIT_EXPECT_EQ(test, out, 7ULL);
	}
	p = pol_of(test, 4);
	KUNIT_EXPECT_EQ(test, refs_wids_next_file(p, U64_MAX, &number, &out),
			-ENOSPC);
	/* the largest counter hands out its number */
	p = pol_of(test, 7);
	KUNIT_EXPECT_EQ(test, refs_wids_next_file(p, U64_MAX - 1, &number, &out), 0);
	KUNIT_EXPECT_EQ(test, number, U64_MAX);
	KUNIT_EXPECT_EQ(test, refs_wids_next_file(p, U64_MAX, &number, &out),
			-ENOSPC);
	/* the counter of a directory right after format (Q-094 (4)) */
	KUNIT_EXPECT_EQ(test, refs_wids_next_file(p, 1, &number, &out), 0);
	KUNIT_EXPECT_EQ(test, number, 2ULL);
}

/*
 * F-WR-125 (Q-109): the counter's number is the key of a 0x20 row (a
 * moved-out file's form-1 row): the new file goes above every key, and
 * the counter stored follows the version's rule for that number
 */
static void wids_files_above(struct kunit *test)
{
	const struct refs_wobj_policy *p;
	u64 number = 0, out = 0;
	unsigned int i;

	/* 3.4: counter 12 = n1's form-1 row 12, rows up to 13 */
	p = pol_of(test, 4);
	KUNIT_ASSERT_EQ(test, refs_wids_next_file(p, 12, &number, &out), 0);
	KUNIT_EXPECT_EQ(test, number, 12ULL);
	KUNIT_ASSERT_EQ(test, refs_wids_above(p, 13, &number, &out), 0);
	KUNIT_EXPECT_EQ(test, number, 14ULL);
	KUNIT_EXPECT_EQ(test, out, 15ULL);
	/* the next create follows from the stored counter, above the keys */
	KUNIT_ASSERT_EQ(test, refs_wids_next_file(p, out, &number, &out), 0);
	KUNIT_EXPECT_EQ(test, number, 15ULL);
	/* 3.7, 3.14 (and 3.4 upgraded): the counter is the last number */
	for (i = 1; i < ARRAY_SIZE(minors); i++) {
		p = pol_of(test, minors[i]);
		KUNIT_ASSERT_EQ(test, refs_wids_above(p, 13, &number, &out), 0);
		KUNIT_EXPECT_EQ(test, number, 14ULL);
		KUNIT_EXPECT_EQ(test, out, 14ULL);
		KUNIT_ASSERT_EQ(test, refs_wids_next_file(p, out, &number,
							  &out), 0);
		KUNIT_EXPECT_EQ(test, number, 15ULL);
	}
	/* no number above the largest key */
	number = 7;
	KUNIT_EXPECT_EQ(test, refs_wids_above(p, U64_MAX, &number, &out),
			-ENOSPC);
	KUNIT_EXPECT_EQ(test, number, 7ULL);
	KUNIT_ASSERT_EQ(test, refs_wids_above(p, U64_MAX - 1, &number, &out),
			0);
	KUNIT_EXPECT_EQ(test, number, U64_MAX);
	p = pol_of(test, 4);
	KUNIT_EXPECT_EQ(test, refs_wids_above(p, U64_MAX - 1, &number, &out),
			-ENOSPC);
}

static struct kunit_case refs_wids_test_cases[] = {
	KUNIT_CASE(wids_policy),
	KUNIT_CASE(wids_stored),
	KUNIT_CASE(wids_from_table),
	KUNIT_CASE(wids_next_dir),
	KUNIT_CASE(wids_overflow),
	KUNIT_CASE(wids_never_reuse_3_7_3_14),
	KUNIT_CASE(wids_reuse_3_4_h_only_after_remount),
	KUNIT_CASE(wids_files),
	KUNIT_CASE(wids_files_edges),
	KUNIT_CASE(wids_files_above),
	{}
};

static struct kunit_suite refs_wids_test_suite = {
	.name = "refs_wids",
	.test_cases = refs_wids_test_cases,
};

kunit_test_suite(refs_wids_test_suite);
