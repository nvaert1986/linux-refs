// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wea_test.c - KUnit tests of the EA list writer (spec 050 T001,
 * T004 to T007) and the 2.4 feature table (spec 055 T001): names, order,
 * flags, the limits, the 0xD0 and 0xE0 data against the reader's builder
 * and parser, the row split. Invented names and values only.
 */
#include <kunit/test.h>

#include "../refs_ea.h"
#include "../refs_le.h"
#include "../refs_page.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_wea.h"
#include "../refs_wpolicy_feat.h"
#include "refs_build.h"

static void wea_policy(struct kunit *test)
{
	const struct refs_wpolicy_feat *p;

	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(4, &p), 0);
	KUNIT_EXPECT_FALSE(test, p->ea_write);
	KUNIT_EXPECT_FALSE(test, p->ea_wsl);
	KUNIT_EXPECT_FALSE(test, p->rc_flags);
	KUNIT_EXPECT_FALSE(test, p->rc_alloc_skip);
	/* specs 051 and 054 (F-WR-026, F-WR-084, F-WR-134 R-1 (b'), R-6) */
	KUNIT_EXPECT_FALSE(test, p->efs_write);
	KUNIT_EXPECT_TRUE(test, p->rp_file_move);
	KUNIT_EXPECT_TRUE(test, p->rp_delete);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(7, &p), 0);
	KUNIT_EXPECT_FALSE(test, p->ea_write);
	KUNIT_EXPECT_FALSE(test, p->rc_flags);
	KUNIT_EXPECT_FALSE(test, p->efs_write);
	KUNIT_EXPECT_TRUE(test, p->rp_file_move);
	KUNIT_EXPECT_TRUE(test, p->rp_delete);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_feat_get(14, &p), 0);
	KUNIT_EXPECT_TRUE(test, p->ea_write);
	KUNIT_EXPECT_TRUE(test, p->ea_wsl);
	KUNIT_EXPECT_TRUE(test, p->rc_flags);
	KUNIT_EXPECT_FALSE(test, p->rc_flag_dec);	/* O-1 not taken */
	KUNIT_EXPECT_TRUE(test, p->rc_alloc_skip);	/* O-2 */
	KUNIT_EXPECT_TRUE(test, p->efs_write);
	KUNIT_EXPECT_TRUE(test, p->rp_file_move);
	KUNIT_EXPECT_TRUE(test, p->rp_delete);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_feat_get(10, &p), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_feat_get(5, &p), -EOPNOTSUPP);
}

static void wea_names(struct kunit *test)
{
	static u8 in[300], out[REFS_WEA_NAME_MAX];
	const char *mixed = "user.Mixed Case$1._-";
	u32 i;

	KUNIT_EXPECT_EQ(test, refs_wea_name((const u8 *)mixed, strlen(mixed),
					    out), 0);
	KUNIT_EXPECT_EQ(test, memcmp(out, "USER.MIXED CASE$1._-",
				     strlen(mixed)), 0);
	memset(in, 'q', sizeof(in));
	KUNIT_EXPECT_EQ(test, refs_wea_name(in, 1, out), 0);
	KUNIT_EXPECT_EQ(test, out[0], 'Q');
	KUNIT_EXPECT_EQ(test, refs_wea_name(in, 240, out), 0);
	KUNIT_EXPECT_EQ(test, refs_wea_name(in, 254, out), 0);
	KUNIT_EXPECT_EQ(test, out[253], 'Q');
	KUNIT_EXPECT_EQ(test, refs_wea_name(in, 255, out), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_wea_name(in, 0, out), -EINVAL);
	/* gap E-1: only printable ASCII */
	for (i = 0; i < 256; i++) {
		in[3] = (u8)i;
		KUNIT_EXPECT_EQ(test, refs_wea_name(in, 6, out),
				i >= 0x20 && i <= 0x7E ? 0 : -EINVAL);
	}
}

static const u8 *nm(const char *s)
{
	return (const u8 *)s;
}

static bool order_is(const struct refs_wea_list *l, const char *const *want,
		     u32 n)
{
	u32 i;

	if (l->n != n)
		return false;
	for (i = 0; i < n; i++)
		if (l->e[i].nlen != strlen(want[i]) ||
		    memcmp(l->e[i].buf, want[i], l->e[i].nlen))
			return false;
	return true;
}

static void wea_order(struct kunit *test)
{
	static const char *const o1[] = { "ZETA", "ALPHA", "MID" };
	static const char *const o2[] = { "ZETA", "MID", "ALPHA" };
	static const char *const o3[] = { "MID", "ALPHA" };
	struct refs_wea_list l = {};
	const u8 v1[] = { 1 }, v2[] = { 2, 2, 2 };

	/* F-WR-080's sequence */
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("ZETA"), 4, v1, 1, 0), 0);
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("ALPHA"), 5, v1, 1, 0), 0);
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("MID"), 3, v1, 1, 0), 0);
	KUNIT_EXPECT_TRUE(test, order_is(&l, o1, 3));
	/* a change of the same length moves too, then one of another */
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("MID"), 3, v2, 1, 0), 0);
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("ALPHA"), 5, v2, 3, 0), 0);
	KUNIT_EXPECT_TRUE(test, order_is(&l, o2, 3));
	KUNIT_EXPECT_EQ(test, l.e[2].vlen, 3);
	/* case-insensitive hit */
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("zeta"), 4, NULL, 0, 0), 0);
	KUNIT_EXPECT_TRUE(test, order_is(&l, o3, 2));
	/* the flags of the interface */
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("MID"), 3, v1, 1,
					     REFS_WEA_CREATE), -EEXIST);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("NEW"), 3, v1, 1,
					     REFS_WEA_REPLACE), -ENODATA);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("NEW"), 3, NULL, 0, 0),
			-ENODATA);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("MID"), 3, NULL, 0,
					     REFS_WEA_CREATE), -EINVAL);
	KUNIT_EXPECT_TRUE(test, order_is(&l, o3, 2));
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("MID"), 3, v1, 1,
					     REFS_WEA_REPLACE), 0);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("MID"), 3, NULL, 0, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("ALPHA"), 5, NULL, 0, 0), 0);
	KUNIT_EXPECT_EQ(test, l.n, 0);
	refs_wea_free(&l);
}

static void wea_flags_limits(struct kunit *test)
{
	static u8 list[512], info[RB_EA_INFO_LEN], big[65536];
	const u8 one[] = { 'x' };
	const struct rb_ea in[] = {
		{ "PLAIN", 0, one, 1 },
		{ "NEEDED", REFS_EA_FLAG_NEED, one, 1 },
	};
	struct refs_wea_list l = {};
	struct refs_ea_set set;
	u32 len = rb_ea_list(in, 2, list, info);

	KUNIT_ASSERT_EQ(test, refs_ea_parse(info, sizeof(info), list, len,
					    &set), 0);
	KUNIT_ASSERT_EQ(test, refs_wea_load(&l, &set), 0);
	refs_ea_free(&set);
	/* a changed EA keeps its flag, a new one gets 0 (FR-011) */
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("NEEDED"), 6, one, 1, 0),
			0);
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("FRESH"), 5, one, 1, 0), 0);
	KUNIT_EXPECT_EQ(test, l.e[1].flags, REFS_EA_FLAG_NEED);
	KUNIT_EXPECT_EQ(test, l.e[2].flags, 0);
	refs_wea_free(&l);

	/* 0xFFFB packed is stored, 0xFFFC refused with the list kept */
	KUNIT_ASSERT_EQ(test, refs_wea_apply(&l, nm("A"), 1, big,
					     0xFFFB - 6, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_wea_packed(&l), 0xFFFB);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("A"), 1, big, 0xFFFB - 5,
					     0), -E2BIG);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("B"), 1, big, 1, 0),
			-E2BIG);
	KUNIT_EXPECT_EQ(test, l.n, 1);
	KUNIT_EXPECT_EQ(test, l.e[0].vlen, 0xFFFB - 6);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("A"), 1, big, 65536, 0),
			-E2BIG);
	KUNIT_EXPECT_EQ(test, refs_wea_apply(&l, nm("A"), 1, NULL, 1, 0),
			-EINVAL);
	refs_wea_free(&l);
}

/* Our data equal the builder's, byte for byte, and parse back */
static void wea_encode(struct kunit *test)
{
	static u8 list[1024], info[RB_EA_INFO_LEN], out[1024];
	const u8 v3[] = { 1, 2, 3 }, v4[] = { 0xE8, 0x03, 0, 0 };
	const struct rb_ea in[] = {
		{ "$LXUID", 0, v4, 4 },
		{ "USER.TRIPLE", REFS_EA_FLAG_NEED, v3, 3 },
		{ "E", 0, v3, 1 },	/* 8 + 1 + 1 + 1: padded to 12 */
	};
	struct refs_wea_list l = {};
	struct refs_ea_set set;
	u8 oinfo[REFS_WEA_INFO_LEN];
	u32 len = rb_ea_list(in, 3, list, info), olen = 0;

	KUNIT_ASSERT_EQ(test, refs_ea_parse(info, sizeof(info), list, len,
					    &set), 0);
	KUNIT_ASSERT_EQ(test, refs_wea_load(&l, &set), 0);
	refs_ea_free(&set);
	KUNIT_ASSERT_EQ(test, refs_wea_encode(&l, oinfo, out, sizeof(out),
					      &olen), 0);
	KUNIT_EXPECT_EQ(test, olen, len - 12);
	KUNIT_EXPECT_EQ(test, memcmp(out, list + 12, olen), 0);
	KUNIT_EXPECT_EQ(test, memcmp(oinfo, info + 12, REFS_WEA_INFO_LEN), 0);
	/* the last entry carries its own padded length (F-FEAT-056) */
	KUNIT_EXPECT_EQ(test, refs_le32(out + olen - 12), 12);
	KUNIT_EXPECT_EQ(test, refs_le16(oinfo + 2), 1);
	KUNIT_EXPECT_EQ(test, refs_wea_encode(&l, oinfo, out, olen - 1, &olen),
			-ENOSPC);
	refs_wea_free(&l);
	KUNIT_EXPECT_EQ(test, refs_wea_encode(&l, oinfo, out, sizeof(out),
					      &olen), -EINVAL);
}

/*
 * WSL's EAs of a device node (F-FEAT-058, F-WR-134 R-8): the four names
 * in WSL's order, flag 0, little-endian values, packed size 0x40; the
 * encoded list equals the test builder's list of the same four
 */
static void wea_lx_dev(struct kunit *test)
{
	static u8 list[512], info[RB_EA_INFO_LEN], out[512];
	const u8 uid[] = { 0xE8, 0x03, 0, 0 }, gid[] = { 0xE9, 0x03, 0, 0 };
	const u8 mode[] = { 0xA4, 0x21, 0, 0 };	/* 0020644 */
	const u8 dev[] = { 1, 0, 0, 0, 3, 0, 0, 0 };
	const struct rb_ea in[] = {
		{ "$LXUID", 0, uid, 4 },
		{ "$LXGID", 0, gid, 4 },
		{ "$LXMOD", 0, mode, 4 },
		{ "$LXDEV", 0, dev, 8 },
	};
	struct refs_wea_list l = {};
	u8 oinfo[REFS_WEA_INFO_LEN];
	u32 len = rb_ea_list(in, 4, list, info), olen = 0;

	KUNIT_ASSERT_EQ(test, refs_wea_lx_dev(&l, 1000, 1001, 0020644, 1, 3),
			0);
	KUNIT_EXPECT_EQ(test, l.n, 4);
	KUNIT_EXPECT_EQ(test, refs_wea_packed(&l), 0x40);
	KUNIT_ASSERT_EQ(test, refs_wea_encode(&l, oinfo, out, sizeof(out),
					      &olen), 0);
	KUNIT_EXPECT_EQ(test, olen, len - 12);
	KUNIT_EXPECT_EQ(test, memcmp(out, list + 12, olen), 0);
	KUNIT_EXPECT_EQ(test, memcmp(oinfo, info + 12, REFS_WEA_INFO_LEN), 0);
	/* a list that is not empty is refused and kept */
	KUNIT_EXPECT_EQ(test, refs_wea_lx_dev(&l, 0, 0, 0060600, 8, 1),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, l.n, 4);
	refs_wea_free(&l);
}

/* The row split of F-FEAT-054 and F-WR-080 at 16 KiB pages */
static void wea_rows(struct kunit *test)
{
	static const struct {
		u32 list;
		u32 rows;
	} cases[] = {
		{ 20, 1 }, { 4068, 1 }, { 4069, 2 }, { 5252, 2 },
		{ 16020, 4 }, { 32020, 8 }, { 60020, 15 }, { 65020, 16 },
		{ 65420, 17 },
	};
	struct refs_vbr v = { .minor = 14, .page_size = 16384,
			      .cluster_size = 4096 };
	struct refs_row rows[40];
	static u8 list[65536], buf[80000];
	u8 info[REFS_WEA_INFO_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	u32 i, k, n, nr, off;

	for (i = 0; i < 65536; i++)
		list[i] = (u8)(i * 7);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		u32 blen = refs_wea_rows_buf(&v, cases[i].list, 0, &nr);

		KUNIT_ASSERT_TRUE(test, blen <= sizeof(buf));
		KUNIT_ASSERT_EQ(test, refs_wea_rows(&v, info, list,
						    cases[i].list, 0, rows, 40,
						    &n, buf, blen), 0);
		KUNIT_EXPECT_EQ(test, n, nr);
		KUNIT_EXPECT_EQ(test, n, cases[i].rows + 1);
		/* the 0xD0 row: header and the eight bytes */
		KUNIT_EXPECT_EQ(test, rows[0].key_len, 16);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[0].key), 20);
		KUNIT_EXPECT_EQ(test, refs_le16(rows[0].key + 12), 0xD0);
		KUNIT_EXPECT_EQ(test, rows[0].val_len, 20);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 4), 8);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 8), 12);
		KUNIT_EXPECT_EQ(test, memcmp(rows[0].val + 12, info, 8), 0);
		for (k = 1, off = 0; k < n; k++) {
			const struct refs_row *r = &rows[k];

			KUNIT_EXPECT_EQ(test, refs_le32(r->key),
					cases[i].list + 12);
			KUNIT_EXPECT_EQ(test, refs_le32(r->key + 4), off);
			KUNIT_EXPECT_EQ(test, refs_le16(r->key + 8), 1);
			KUNIT_EXPECT_EQ(test, refs_le16(r->key + 10), 0x8000);
			KUNIT_EXPECT_EQ(test, refs_le16(r->key + 12), 0xE0);
			KUNIT_EXPECT_EQ(test, refs_le16(r->key + 14), 0);
			KUNIT_EXPECT_LE(test, r->val_len, 4080);
			if (k + 1 < n)
				KUNIT_EXPECT_EQ(test, r->val_len, 4080);
			off += r->val_len;
		}
		KUNIT_EXPECT_EQ(test, off, cases[i].list + 12);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[1].val + 4), cases[i].list);
		KUNIT_EXPECT_EQ(test, refs_wea_rows(&v, info, list,
						    cases[i].list, 0, rows,
						    n - 1, &n, buf, blen),
				-ENOSPC);
	}
	/* F-FEAT-054: the tail counts in the value and its keys, not the header */
	KUNIT_ASSERT_EQ(test, refs_wea_rows(&v, info, list, 4068, 4, rows, 40,
					    &n, buf, refs_wea_rows_buf(&v, 4068,
								       4, &nr)),
			0);
	KUNIT_EXPECT_EQ(test, n, 3);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].key), 4084);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].val + 4), 4068);
	KUNIT_EXPECT_EQ(test, rows[2].val_len, 4);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[2].val), 0);
	KUNIT_EXPECT_EQ(test, refs_wea_rows(&v, info, list, 4068, 9, rows, 40,
					    &n, buf, sizeof(buf)), -EINVAL);
}

/* F-FEAT-054 padding by default; Q-117 E-4 rule of reference rows */
static void wea_pad_ref(struct kunit *test)
{
	u8 row[84] = {};

	KUNIT_EXPECT_EQ(test, refs_wea_pad, 8);
	KUNIT_EXPECT_EQ(test, refs_wea_tail(772, refs_wea_pad), 4);
	KUNIT_EXPECT_EQ(test, refs_wea_tail(776, refs_wea_pad), 0);
	KUNIT_EXPECT_EQ(test, refs_wea_tail(772, 1), 0);
	/* no EAs before: a first EA needs +0x4A (refused), none stays none */
	KUNIT_EXPECT_EQ(test, refs_wea_ref_ok(row, sizeof(row), 57),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wea_ref_ok(row, sizeof(row), 0), 0);
	/* EAs before (size 0x39, +0x4A 7): a change keeps some, allowed */
	row[0x48] = 0x39;
	row[0x4A] = 7;
	KUNIT_EXPECT_EQ(test, refs_wea_ref_ok(row, sizeof(row), 5227), 0);
	KUNIT_EXPECT_EQ(test, refs_wea_ref_ok(row, sizeof(row), 0),
			-EOPNOTSUPP);
	/* the 72-byte old form has no EA bytes */
	KUNIT_EXPECT_EQ(test, refs_wea_ref_ok(row, 72, 5227), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wea_ref_ok(row, sizeof(row), 0x10000),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wea_ref_ok(NULL, 84, 1), -EOPNOTSUPP);
}

static struct kunit_case refs_wea_test_cases[] = {
	KUNIT_CASE(wea_policy),
	KUNIT_CASE(wea_names),
	KUNIT_CASE(wea_order),
	KUNIT_CASE(wea_flags_limits),
	KUNIT_CASE(wea_encode),
	KUNIT_CASE(wea_lx_dev),
	KUNIT_CASE(wea_rows),
	KUNIT_CASE(wea_pad_ref),
	{}
};

static struct kunit_suite refs_wea_test_suite = {
	.name = "refs_wea",
	.test_cases = refs_wea_test_cases,
};

kunit_test_suite(refs_wea_test_suite);
