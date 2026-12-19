// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wrc_test.c - KUnit tests of the root 6 writer (spec 055 T002,
 * T003, T009): the classes of the 14-bit rule, the row checks per
 * version, decrements that keep flags, header and tail, the refusal of
 * flagged clusters before any change. Rows built by hand.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wext.h"
#include "../refs_wrc.h"

static void r6_row(u8 *val, u64 start)
{
	memset(val, 0, REFS_WRC_VAL_LEN);
	refs_put_le64(val, start);
	refs_put_le64(val + 8, REFS_WRC_RANGE);
	refs_put_le32(val + REFS_WRC_HDR_OFF, 1);
	refs_put_le32(val + REFS_WRC_ONE_OFF, 1);
}

static void r6_set(u8 *val, u32 idx, u16 e)
{
	u32 sum = refs_le32(val + REFS_WRC_SUM_OFF);
	u16 old = refs_le16(val + REFS_WRC_ENT_OFF + 2 * idx);

	sum -= old & REFS_WRC_COUNT;
	sum += e & REFS_WRC_COUNT;
	refs_put_le16(val + REFS_WRC_ENT_OFF + 2 * idx, e);
	refs_put_le32(val + REFS_WRC_SUM_OFF, sum);
}

static void wrc_classes(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, refs_wrc_class(0), REFS_WRC_PLAIN);
	KUNIT_EXPECT_EQ(test, refs_wrc_class(1), REFS_WRC_SHARED);
	KUNIT_EXPECT_EQ(test, refs_wrc_class(0x3FFF), REFS_WRC_SHARED);
	KUNIT_EXPECT_EQ(test, refs_wrc_class(0x8000), REFS_WRC_FLAGGED);
	KUNIT_EXPECT_EQ(test, refs_wrc_class(0x8002), REFS_WRC_FLAGGED);
	KUNIT_EXPECT_EQ(test, refs_wrc_class(0x4000), REFS_WRC_FLAGGED);
}

static void wrc_rows(struct kunit *test)
{
	static u8 val[REFS_WRC_VAL_LEN];
	u8 key[REFS_WRC_KEY_LEN];

	r6_row(val, 0x4000);
	memcpy(key, val, sizeof(key));
	r6_set(val, 3, 2);
	r6_set(val, 4, 1);
	KUNIT_EXPECT_TRUE(test, refs_wrc_row_ok(4, key, 16, val, 2080));
	KUNIT_EXPECT_TRUE(test, refs_wrc_row_ok(7, key, 16, val, 2080));
	KUNIT_EXPECT_TRUE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(14, key, 16, val, 2072));
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(10, key, 16, val, 2080));
	/* the sum of the low 14 bits */
	refs_put_le32(val + REFS_WRC_SUM_OFF, 4);
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	refs_put_le32(val + REFS_WRC_SUM_OFF, 3);
	/* +0x10: bit 0 required, the upper bits not read (Q-103 (7)) */
	refs_put_le32(val + REFS_WRC_HDR_OFF, 0xC0000001);
	KUNIT_EXPECT_TRUE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	refs_put_le32(val + REFS_WRC_HDR_OFF, 0xC0000000);
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	refs_put_le32(val + REFS_WRC_HDR_OFF, 1);
	/* the key copy */
	key[0] ^= 1;
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	key[0] ^= 1;
	/* flags: 3.14 only, the sum without them, never both */
	r6_set(val, 5, 0x8005);
	KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_WRC_SUM_OFF), 8);
	KUNIT_EXPECT_TRUE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(7, key, 16, val, 2080));
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(4, key, 16, val, 2080));
	r6_set(val, 6, 0x4000);
	KUNIT_EXPECT_TRUE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	r6_set(val, 6, 0x4001);
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
	r6_set(val, 6, 0xC000);
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(14, key, 16, val, 2080));
}

static void wrc_dec(struct kunit *test)
{
	static u8 val[REFS_WRC_VAL_LEN], before[REFS_WRC_VAL_LEN];

	r6_row(val, 0);
	r6_set(val, 1, 2);
	r6_set(val, 2, 0x8001);
	refs_put_le32(val + REFS_WRC_HDR_OFF, 0xA2398001);
	refs_put_le32(val + REFS_WRC_VAL_LEN - 4, 0xFFFF1234);
	memcpy(before, val, sizeof(val));
	KUNIT_EXPECT_EQ(test, refs_wrc_row_dec(val, 1, false), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(val + REFS_WRC_ENT_OFF + 2), 1);
	KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_WRC_SUM_OFF), 2);
	/* header and tail as found (FR-002) */
	KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_WRC_HDR_OFF), 0xA2398001);
	KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_WRC_VAL_LEN - 4),
			0xFFFF1234);
	KUNIT_EXPECT_EQ(test, refs_wrc_row_dec(val, 1, false), 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_row_dec(val, 1, false), -REFS_EFSCORRUPTED);
	/* a flagged entry is not lowered (O-1 not taken) */
	KUNIT_EXPECT_EQ(test, refs_wrc_row_dec(val, 2, false), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_le16(val + REFS_WRC_ENT_OFF + 4), 0x8001);
	KUNIT_EXPECT_EQ(test, refs_wrc_row_dec(val, 0x400, false), -EINVAL);
	KUNIT_EXPECT_EQ(test, memcmp(val + REFS_WRC_ENT_OFF + 4,
				     before + REFS_WRC_ENT_OFF + 4,
				     2 * (REFS_WRC_RANGE - 2)), 0);
}

/*
 * A deduplicated 3.14 volume (F-CKPT-055): 0x27B2 and 0x2792 only; the
 * marks no longer count, the count of a flagged entry drops, its flag
 * stays
 */
static void wrc_marks_void(struct kunit *test)
{
	static u8 val[REFS_WRC_VAL_LEN];
	struct refs_wrc rc = { .minor = 14, .marks_void = true };

	KUNIT_EXPECT_TRUE(test, refs_wrc_marks_void(14, 0x27B2));
	KUNIT_EXPECT_TRUE(test, refs_wrc_marks_void(14, 0x2792));
	KUNIT_EXPECT_FALSE(test, refs_wrc_marks_void(14, 0x2682));
	KUNIT_EXPECT_FALSE(test, refs_wrc_marks_void(14, 0x07B2));
	KUNIT_EXPECT_FALSE(test, refs_wrc_marks_void(7, 0x27B2));
	KUNIT_EXPECT_EQ(test, refs_wrc_cls_of(&rc, 0x8000), REFS_WRC_PLAIN);
	KUNIT_EXPECT_EQ(test, refs_wrc_cls_of(&rc, 0x4000), REFS_WRC_PLAIN);
	KUNIT_EXPECT_EQ(test, refs_wrc_cls_of(&rc, 0x8002), REFS_WRC_SHARED);
	KUNIT_EXPECT_EQ(test, refs_wrc_cls_of(NULL, 0x8002), REFS_WRC_FLAGGED);
	rc.marks_void = false;
	KUNIT_EXPECT_EQ(test, refs_wrc_cls_of(&rc, 0x8000), REFS_WRC_FLAGGED);
	r6_row(val, 0);
	r6_set(val, 2, 0x8001);
	KUNIT_EXPECT_EQ(test, refs_wrc_row_dec(val, 2, true), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(val + REFS_WRC_ENT_OFF + 4), 0x8000);
	KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_WRC_SUM_OFF), 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_row_dec(val, 2, true),
			-REFS_EFSCORRUPTED);
}

/* A map of two runs and two held rows: classes, refusals, decrements */
static void wrc_held(struct kunit *test)
{
	static u8 v0[REFS_WRC_VAL_LEN], v1[REFS_WRC_VAL_LEN];
	struct refs_wrc_row rows[2] = {
		{ .start = 0x400, .val = v0 }, { .start = 0x800, .val = v1 },
	};
	struct refs_wrc rc = { .minor = 14, .n = 2, .cap = 2, .r = rows };
	struct refs_wext r[2] = {
		{ .vcn = 0, .vlcn = 0x3F0, .n = 32, .flags = REFS_WEXT_WRITTEN },
		{ .vcn = 32, .vlcn = 0x7F8, .n = 16,
		  .flags = REFS_WEXT_UNWRITTEN },
	};
	struct refs_wext_map m = { .r = r, .n = 2, .cap = 2 };

	r6_row(v0, 0x400);
	r6_row(v1, 0x800);
	r6_set(v0, 5, 1);		/* VCN 21 */
	r6_set(v1, 2, 0x8000);		/* VCN 42: flagged, count 0 */
	KUNIT_EXPECT_EQ(test, refs_wrc_entry(&rc, 0x3F0), 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_entry(&rc, 0x405), 1);
	KUNIT_EXPECT_EQ(test, refs_wrc_entry(&rc, 0x802), 0x8000);
	KUNIT_EXPECT_EQ(test, refs_wrc_entry(NULL, 0x405), 0);
	/* VCN 0 to 32: the shared cluster is allowed, the flagged not */
	KUNIT_EXPECT_EQ(test, refs_wrc_check(&rc, &m, 0, 32), 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_check(&rc, &m, 40, 41), 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_check(&rc, &m, 40, 48), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wrc_check(&rc, &m, 0, U64_MAX),
			-EOPNOTSUPP);
	/* a shared cluster in an unwritten run: not stated */
	r6_set(v1, 2, 0);
	r6_set(v1, 3, 1);
	KUNIT_EXPECT_EQ(test, refs_wrc_check(&rc, &m, 32, 48), -EOPNOTSUPP);
	r6_set(v1, 3, 0);
	KUNIT_EXPECT_EQ(test, refs_wrc_check(&rc, &m, 32, 48), 0);
	KUNIT_EXPECT_FALSE(test, refs_wrc_dirty(&rc));
	KUNIT_EXPECT_EQ(test, refs_wrc_dec(&rc, 0x405), 0);
	KUNIT_EXPECT_TRUE(test, refs_wrc_dirty(&rc));
	KUNIT_EXPECT_TRUE(test, rows[0].dirty);
	KUNIT_EXPECT_FALSE(test, rows[1].dirty);
	KUNIT_EXPECT_EQ(test, refs_wrc_dec(&rc, 0x405), -REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_wrc_dec(&rc, 0x100), -REFS_EFSCORRUPTED);
}

/*
 * 3.1 to 3.3 keep release 2.3's rule (no 2.4 rules there): a range that
 * names clusters is refused while root 6 holds any row; rows of another
 * form are not changed there either
 */
static void wrc_old_versions(struct kunit *test)
{
	static u8 key[REFS_WRC_KEY_LEN], val[REFS_WRC_VAL_LEN];
	struct refs_wext r[2] = {
		{ .vcn = 0, .vlcn = 0x3F0, .n = 32, .flags = REFS_WEXT_WRITTEN },
		{ .vcn = 32, .vlcn = 0, .n = 16, .flags = REFS_WEXT_NODATA },
	};
	struct refs_wext_map m = { .r = r, .n = 2, .cap = 2 };
	unsigned int minor;

	for (minor = 1; minor <= 3; minor++) {
		KUNIT_EXPECT_TRUE(test, refs_wrc_old_rule(minor, &m, 0, 1));
		KUNIT_EXPECT_TRUE(test,
				  refs_wrc_old_rule(minor, &m, 0, U64_MAX));
		/* the range names no cluster: a hole, then past the end */
		KUNIT_EXPECT_FALSE(test, refs_wrc_old_rule(minor, &m, 32, 48));
		KUNIT_EXPECT_FALSE(test,
				   refs_wrc_old_rule(minor, &m, 48, U64_MAX));
	}
	/* 3.4, 3.7, 3.14: spec 055's rules (refs_wrc_load() rows) */
	KUNIT_EXPECT_FALSE(test, refs_wrc_old_rule(4, &m, 0, U64_MAX));
	KUNIT_EXPECT_FALSE(test, refs_wrc_old_rule(7, &m, 0, U64_MAX));
	KUNIT_EXPECT_FALSE(test, refs_wrc_old_rule(14, &m, 0, U64_MAX));
	KUNIT_EXPECT_FALSE(test, refs_wrc_old_rule(3, NULL, 0, U64_MAX));
	r6_row(val, 0x400);
	memcpy(key, val, REFS_WRC_KEY_LEN);
	KUNIT_EXPECT_TRUE(test, refs_wrc_row_ok(4, key, REFS_WRC_KEY_LEN, val,
						REFS_WRC_VAL_LEN));
	KUNIT_EXPECT_FALSE(test, refs_wrc_row_ok(3, key, REFS_WRC_KEY_LEN,
						 val, REFS_WRC_VAL_LEN));
}

static struct kunit_case refs_wrc_test_cases[] = {
	KUNIT_CASE(wrc_classes),
	KUNIT_CASE(wrc_rows),
	KUNIT_CASE(wrc_dec),
	KUNIT_CASE(wrc_marks_void),
	KUNIT_CASE(wrc_held),
	KUNIT_CASE(wrc_old_versions),
	{}
};

static struct kunit_suite refs_wrc_test_suite = {
	.name = "refs_wrc",
	.test_cases = refs_wrc_test_cases,
};

kunit_test_suite(refs_wrc_test_suite);
