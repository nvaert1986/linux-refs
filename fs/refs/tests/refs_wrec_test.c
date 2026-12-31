// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wrec_test.c - KUnit tests of the namespace writer's records (spec
 * 034 T009, T010, T013): sizes and byte maps of new file and directory
 * records per version, inheritance, the name and `$I30` rows, and the
 * standard information patches; the directory rows of T011, read back by
 * the reader's parser. Invented values only.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_page.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_wdirrow.h"
#include "../refs_ns.h"
#include "../refs_wrec.h"
#include "../refs_wver.h"

#define T_TIME		0x01D9A1B2C3D4E5F6ULL
#define T_HOLDER	0x705
#define T_PARENT	0x701
#define SI(o)		(REFS_WREC_SI0 + (o))

static void vbr(struct refs_vbr *v, u8 minor)
{
	memset(v, 0, sizeof(*v));
	v->major = 3;
	v->minor = minor;
	/* a native volume's flags word; 0x06 on 3.7/3.14 is an upgrade */
	v->flags = minor == 4 ? 0x6 : minor == 7 ? 0x26 : 0x66;
	v->cluster_size = 4096;
	v->csum_type = REFS_CSUM_TYPE_DEFAULT;
	v->page_size = 16384;
	v->clusters_per_page = 4;
}

static void new_in(struct refs_wrec_new *in, u32 pattr)
{
	static const u8 nm[8] = { 'd', 0, 'i', 0, 'r', 0, '1', 0 };

	memset(in, 0, sizeof(*in));
	in->holder = T_HOLDER;
	in->parent = T_PARENT;
	in->time = T_TIME;
	in->parent_attr = pattr;
	in->sd_hash = 0x1234ABCD;
	in->sd_index = 7;
	in->number = 5;
	in->name = nm;
	in->name_units = 4;
}

/* The index root, the header and the key index of a new record (F-WR-095) */
static void check_frame(struct kunit *test, const u8 *r, u32 len, u32 schema,
			u32 rows)
{
	u32 ih = REFS_REC_IHDR_OFF, ks, i;

	KUNIT_EXPECT_EQ(test, refs_le32(r), 0xA8u);
	KUNIT_EXPECT_EQ(test, refs_le16(r + 4), 0x28);
	KUNIT_EXPECT_EQ(test, refs_le16(r + 6), 1);
	KUNIT_EXPECT_EQ(test, refs_le32(r + 8), 1u);
	KUNIT_EXPECT_EQ(test, refs_le32(r + 0x0C), schema);
	KUNIT_EXPECT_EQ(test, refs_le32(r + 0x10), schema);
	KUNIT_EXPECT_EQ(test, refs_le16(r + 0x14), 2);
	KUNIT_EXPECT_EQ(test, refs_le16(r + 0x16), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(r + 0x20), rows);
	KUNIT_EXPECT_EQ(test, refs_le32(r + ih), 0x28u);
	KUNIT_EXPECT_EQ(test, r[ih + REFS_IHDR_LEVEL_OFF], 0);
	KUNIT_EXPECT_EQ(test, r[ih + REFS_IHDR_NODE_FLAGS_OFF], 0x02);
	KUNIT_EXPECT_EQ(test, refs_le32(r + ih + REFS_IHDR_ROW_COUNT_OFF), rows);
	ks = refs_le32(r + ih + REFS_IHDR_KIDX_START_OFF);
	/* the key index ends at the end of the value, high halves 0xFFFF */
	KUNIT_EXPECT_EQ(test, ih + ks + 4 * rows, len);
	for (i = 0; i < rows; i++)
		KUNIT_EXPECT_EQ(test, refs_le16(r + ih + ks + 4 * i + 2),
				0xFFFF);
	/* the first row starts at +0xD0 */
	KUNIT_EXPECT_EQ(test, refs_le16(r + ih + ks), 0x28);
}

/* T009: 640, 800 and 312 bytes; the standard information of FR-013 */
static void wrec_new_file(struct kunit *test)
{
	static const struct { u8 minor; u32 len, schema, rows, flags; } c[] = {
		{ 4, 640, 0x180, 1, 0 },
		{ 7, 800, 0x1C0, 2, 0 },
		{ 14, 312, 0x1E0, 1, REFS_WREC_FLAG_RESIDENT },
	};
	struct refs_wrec_new in;
	struct refs_vbr v;
	u8 *r = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	u32 i, len, k;

	KUNIT_ASSERT_NOT_NULL(test, r);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		vbr(&v, c[i].minor);
		new_in(&in, 0);
		KUNIT_ASSERT_EQ(test, refs_wrec_new_file(&v, &in, r,
							 REFS_WREC_MAX, &len),
				0);
		KUNIT_EXPECT_EQ(test, len, c[i].len);
		check_frame(test, r, len, c[i].schema, c[i].rows);
		for (k = 0; k < 4; k++)
			KUNIT_EXPECT_EQ(test, refs_le64(r + SI(8 * k)), T_TIME);
		KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_ATTR)), 0x20u);
		KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_FLAGS)),
				c[i].flags);
		KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_SEC)),
				0x1234ABCDu);
		KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_SEC + 4)), 7u);
		KUNIT_EXPECT_EQ(test, refs_le64(r + SI(REFS_WREC_SI_NUMBER)), 5ull);
		KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_LINKS)), 1u);
		/* sizes, USN, original ID and the rest 0 */
		for (k = REFS_WREC_SI_SIZE; k < REFS_WREC_SI_NUMBER; k++)
			KUNIT_EXPECT_EQ(test, r[SI(k)], 0);
		for (k = REFS_WREC_SI_ORIG; k < REFS_WREC_SI_LINKS; k++)
			KUNIT_EXPECT_EQ(test, r[SI(k)], 0);
		for (k = REFS_WREC_SI_LINKS + 4; k < REFS_WREC_SI_LEN; k++)
			KUNIT_EXPECT_EQ(test, r[SI(k)], 0);
	}
	/* another version, a 1.x volume */
	vbr(&v, 5);
	KUNIT_EXPECT_EQ(test, refs_wrec_new_file(&v, &in, r, REFS_WREC_MAX,
						 &len), -EOPNOTSUPP);
	vbr(&v, 7);
	v.v1x = true;
	KUNIT_EXPECT_EQ(test, refs_wrec_new_file(&v, &in, r, REFS_WREC_MAX,
						 &len), -EOPNOTSUPP);
}

/* FR-016: 0x2000 and 0x8000 inherited, never hidden, system, read-only */
static void wrec_inherit(struct kunit *test)
{
	struct refs_wrec_new in;
	struct refs_vbr v;
	u8 *r = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	u32 len;

	KUNIT_ASSERT_NOT_NULL(test, r);
	KUNIT_EXPECT_EQ(test, refs_wrec_inherit(0x2007, false), 0x2020u);
	KUNIT_EXPECT_EQ(test, refs_wrec_inherit(0x8000 | 0x2000 | 0x10, true),
			0xA000u);
	KUNIT_EXPECT_EQ(test, refs_wrec_inherit(0x10000000, true), 0u);
	/* an integrity file on 3.14: the resident value's +0x3A type 1 */
	vbr(&v, 14);
	new_in(&in, 0x8000);
	KUNIT_ASSERT_EQ(test, refs_wrec_new_file(&v, &in, r, REFS_WREC_MAX,
						 &len), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_ATTR)), 0x8020u);
	KUNIT_EXPECT_EQ(test, refs_le16(r + 0xD0 + refs_le16(r + 0xD0 + 0x0A) +
					 0x3A), 1);
	/* 3.14 directories take the case-sensitive bit of the parent */
	new_in(&in, 0);
	in.parent_flags = REFS_WREC_FLAG_CASE | 0x8;
	KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&v, &in, r, REFS_WREC_MAX,
						&len), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_FLAGS)),
			(u32)REFS_WREC_FLAG_CASE);
	/* 3.7 has no case-sensitive directories (F-NS-024) */
	vbr(&v, 7);
	KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&v, &in, r, REFS_WREC_MAX,
						&len), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_FLAGS)), 0u);
}

/* T010: 640 bytes on 3.4 and 3.7, fit to size on 3.14 */
static void wrec_new_dir(struct kunit *test)
{
	struct refs_wrec_new in;
	struct refs_vbr v;
	u8 *r = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	u32 len, ih = REFS_REC_IHDR_OFF, ks, n39;
	const u8 *row;

	KUNIT_ASSERT_NOT_NULL(test, r);
	new_in(&in, 0);
	vbr(&v, 4);
	KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&v, &in, r, REFS_WREC_MAX,
						&len), 0);
	KUNIT_EXPECT_EQ(test, len, 640u);
	/* the 0x38 row first: its stored length in the key prefix (F-WR-043) */
	ks = refs_le32(r + ih + REFS_IHDR_KIDX_START_OFF);
	row = r + ih + refs_le16(r + ih + ks);
	KUNIT_EXPECT_EQ(test, refs_le16(row + 0x10 + 8), 0x38);
	KUNIT_EXPECT_EQ(test, refs_le32(row + 0x10),
			refs_wrec_n38_len(in.name_units));
	vbr(&v, 7);
	KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&v, &in, r, REFS_WREC_MAX,
						&len), 0);
	KUNIT_EXPECT_EQ(test, len, 640u);
	check_frame(test, r, len, 0x1D0, 2);
	/* 0x10000000 at mkdir on 3.4 and 3.7 (F-WR-043 corrected) */
	KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_ATTR)),
			0x10000000u);
	KUNIT_EXPECT_EQ(test, refs_le64(r + SI(REFS_WREC_SI_NUMBER)), 1ull);
	KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_LINKS)), 1u);
	/* the first row in key order is the 0x39 row */
	ks = refs_le32(r + ih + REFS_IHDR_KIDX_START_OFF);
	row = r + ih + refs_le16(r + ih + ks);
	n39 = 24 + 8;
	KUNIT_EXPECT_EQ(test, refs_le16(row + 4), 0x10);	/* key offset */
	KUNIT_EXPECT_EQ(test, refs_le16(row + 6), 8 + n39);	/* key length */
	KUNIT_EXPECT_EQ(test, refs_le16(row + 0x10 + 8 + 4), 0x39);
	KUNIT_EXPECT_EQ(test, refs_le64(row + 0x10 + 8 + 8), (u64)T_PARENT);
	vbr(&v, 14);
	in.parent_attr = 0x8000;
	KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&v, &in, r, REFS_WREC_MAX,
						&len), 0);
	KUNIT_EXPECT_EQ(test, len % 8, 0u);
	check_frame(test, r, len, 0x1F0, 2);
	KUNIT_EXPECT_EQ(test, refs_le64(r + SI(REFS_WREC_SI_NUMBER)), 0ull);
	KUNIT_EXPECT_EQ(test, refs_le32(r + SI(REFS_WREC_SI_ATTR)), 0x8000u);
}

/* The 0x38 row of FR-015 and the `$I30` row of F-WR-043 */
static void wrec_rows(struct kunit *test)
{
	/* the stored lengths F-WR-043 lists: 1, 5, 6 and 20 units */
	KUNIT_EXPECT_EQ(test, refs_wrec_n38_len(1), 100u);
	KUNIT_EXPECT_EQ(test, refs_wrec_n38_len(5), 108u);
	KUNIT_EXPECT_EQ(test, refs_wrec_n38_len(6), 108u);
	KUNIT_EXPECT_EQ(test, refs_wrec_n38_len(20), 140u);
	static const u8 nm[4] = { 'a', 0, 'b', 0 };
	const struct refs_wrec_n38 n38 = { .time = T_TIME,
					   .attr = 0x10000000, .val_len = 100 };
	const struct refs_wrec_n38 up = { .time = T_TIME, .attr = 0x10000000,
					  .val_len = 100, .word3 = 0xC };
	static const u8 upkey[8] = { 1, 0, 0, 0x80, 0x38, 0, 0, 0 };
	struct refs_row row;
	u8 *b = kunit_kzalloc(test, REFS_WREC_ROWBUF, GFP_KERNEL);
	const u8 *d;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_EQ(test, refs_wrec_name_row(4, T_PARENT, nm, 2, &n38, &row,
						 b, REFS_WREC_ROWBUF), 0);
	KUNIT_EXPECT_EQ(test, row.key_len, 14);
	KUNIT_EXPECT_EQ(test, refs_le32(row.key), 100u);
	KUNIT_EXPECT_EQ(test, row.key[8], 0x38);
	KUNIT_EXPECT_EQ(test, row.val_len, 100u);
	d = row.val;
	KUNIT_EXPECT_EQ(test, refs_le32(d), 0u);
	KUNIT_EXPECT_EQ(test, refs_le32(d + 4), 0x52u + 4);
	KUNIT_EXPECT_EQ(test, refs_le32(d + 8), 0x1000Cu);
	d += 12;
	KUNIT_EXPECT_EQ(test, refs_le64(d), 0ull);
	KUNIT_EXPECT_EQ(test, refs_le64(d + 8), (u64)T_PARENT);
	for (i = 0; i < 4; i++)
		KUNIT_EXPECT_EQ(test, refs_le64(d + 0x10 + 8 * i), T_TIME);
	KUNIT_EXPECT_EQ(test, refs_le32(d + 0x40), 0x10000000u);
	KUNIT_EXPECT_EQ(test, refs_le16(d + 0x48), 2);
	KUNIT_EXPECT_EQ(test, refs_le32(d + 0x4A), 0u);
	KUNIT_EXPECT_EQ(test, refs_le16(d + 0x4E), 0x30);
	KUNIT_EXPECT_EQ(test, refs_le16(d + 0x50), 2);
	KUNIT_EXPECT_EQ(test, memcmp(d + 0x52, nm, 4), 0);
	for (i = 0x56; i < 100 - 12; i++)
		KUNIT_EXPECT_EQ(test, d[i], 0);
	/* upgraded 3.4 (F-WR-125 Q-107 (1)): key 0x80000001/0x38, times 0 */
	KUNIT_ASSERT_EQ(test, refs_wrec_name_row(14, T_PARENT, nm, 2, &up, &row,
						 b, REFS_WREC_ROWBUF), 0);
	KUNIT_EXPECT_EQ(test, row.key_len, 16);
	KUNIT_EXPECT_EQ(test, memcmp(row.key + 8, upkey, 8), 0);
	KUNIT_EXPECT_EQ(test, row.val_len, 100u);
	d = row.val;
	KUNIT_EXPECT_EQ(test, refs_le32(d), 0u);
	KUNIT_EXPECT_EQ(test, refs_le32(d + 4), 0x52u + 4);
	KUNIT_EXPECT_EQ(test, refs_le32(d + 8), 0xCu);
	d += 12;
	KUNIT_EXPECT_EQ(test, refs_le64(d + 8), (u64)T_PARENT);
	KUNIT_EXPECT_EQ(test, refs_le16(d + 0x48), 2);
	KUNIT_EXPECT_EQ(test, memcmp(d + 0x52, nm, 4), 0);
	for (i = 0; i < 100 - 12; i++)
		if (i < 8 || (i >= 0x10 && i < 0x48) || (i >= 0x4A && i < 0x52) ||
		    i >= 0x56)
			KUNIT_EXPECT_EQ(test, d[i], 0);
	/* a length that does not hold the name; no 0x38 data on 3.4 */
	KUNIT_EXPECT_EQ(test, refs_wrec_name_row(4, T_PARENT, nm, 2, NULL, &row,
						 b, REFS_WREC_ROWBUF), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrec_name_row(7, T_PARENT, nm, 0, NULL, &row,
						 b, REFS_WREC_ROWBUF), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wrec_name_row(7, T_PARENT, nm, 2, NULL, &row,
						 b, 64), -ENOSPC);
	/* 0x39: value = key part */
	KUNIT_ASSERT_EQ(test, refs_wrec_name_row(14, T_PARENT, nm, 2, NULL, &row,
						 b, REFS_WREC_ROWBUF), 0);
	KUNIT_EXPECT_EQ(test, row.val_len, 28u);
	KUNIT_EXPECT_EQ(test, memcmp(row.key + 8, row.val, 28), 0);
	/* `$I30`: 148 bytes on 3.4, 140 on 3.7 and 3.14 */
	KUNIT_ASSERT_EQ(test, refs_wrec_i30_row(4, &row, b, REFS_WREC_ROWBUF),
			0);
	KUNIT_EXPECT_EQ(test, row.val_len, 148u);
	KUNIT_EXPECT_EQ(test, row.key_len, 20);
	KUNIT_EXPECT_EQ(test, refs_le32(row.val + 4), 128u);
	KUNIT_EXPECT_EQ(test, refs_le32(row.val + 12), 0x30u);
	KUNIT_ASSERT_EQ(test, refs_wrec_i30_row(7, &row, b, REFS_WREC_ROWBUF),
			0);
	KUNIT_EXPECT_EQ(test, row.val_len, 140u);
	KUNIT_EXPECT_EQ(test, row.key_len, 24);
	KUNIT_EXPECT_EQ(test, refs_wrec_i30_row(5, &row, b, REFS_WREC_ROWBUF),
			-EINVAL);
}

/* T013: a patch changes the field's bytes and nothing else */
static void wrec_patch(struct kunit *test)
{
	struct refs_wrec_new in;
	struct refs_vbr v;
	u8 *r = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	u8 *o = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	u32 len, f, i, changed;
	u64 val;

	KUNIT_ASSERT_TRUE(test, r && o);
	vbr(&v, 7);
	new_in(&in, 0);
	KUNIT_ASSERT_EQ(test, refs_wrec_new_file(&v, &in, r, REFS_WREC_MAX,
						 &len), 0);
	for (f = 0; f < REFS_WREC_F_COUNT; f++) {
		if (f == REFS_WREC_F_HOME) {	/* 1.x alone has it */
			KUNIT_EXPECT_EQ(test, refs_wrec_patch_si(7, r, len, f, 1),
					-EOPNOTSUPP);
			continue;
		}
		memcpy(o, r, len);
		KUNIT_ASSERT_EQ(test, refs_wrec_patch_si(7, r, len, f,
							 0xA1B2C3D4 + f), 0);
		KUNIT_ASSERT_EQ(test, refs_wrec_get_si(7, r, len, f, &val), 0);
		KUNIT_EXPECT_EQ(test, val, 0xA1B2C3D4ull + f);
		for (i = 0, changed = 0; i < len; i++)
			changed += r[i] != o[i];
		KUNIT_EXPECT_LE(test, changed, 8u);
		KUNIT_EXPECT_GE(test, changed, 1u);
	}
	KUNIT_EXPECT_EQ(test, refs_wrec_patch_si(7, r, len, REFS_WREC_F_ATTR,
						 0x100000000ULL), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_wrec_patch_si(7, r, len, REFS_WREC_F_COUNT, 0),
			-EINVAL);
	r[0] = 0xA0;
	KUNIT_EXPECT_EQ(test, refs_wrec_patch_si(7, r, len, REFS_WREC_F_SIZE, 1),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_wrec_get_si(7, r, 0x40, REFS_WREC_F_SIZE, &val),
			-REFS_EFSCORRUPTED);
}

/*
 * 057 T041: where each field is, 3.x (F-REC-010 to F-REC-025) and 1.x
 * (F-V1X-018, F-V1X-036, F-V1X-037, F-V1X-046, F-V1X-053). A field written
 * to another version's place damages what is there, so the places are
 * written out here once more.
 */
static void wrec_places(struct kunit *test)
{
	static const struct {
		u8 f, old, new, w_old, w_new;	/* no width: not there */
	} c[] = {
		{ REFS_WREC_F_CTIME, 0x00, 0x00, 8, 8 },
		{ REFS_WREC_F_WTIME, 0x08, 0x08, 8, 8 },
		{ REFS_WREC_F_CHTIME, 0x10, 0x10, 8, 8 },
		{ REFS_WREC_F_ATIME, 0x18, 0x18, 8, 8 },
		{ REFS_WREC_F_ATTR, 0x20, 0x20, 4, 4 },
		{ REFS_WREC_F_FLAGS, 0x24, 0x24, 4, 4 },
		{ REFS_WREC_F_HOME, 0x28, 0, 8, 0 },
		{ REFS_WREC_F_NUMBER, 0x30, 0x58, 8, 8 },
		{ REFS_WREC_F_SEC, 0x38, 0x28, 8, 8 },
		{ REFS_WREC_F_SIZE, 0x40, 0x30, 8, 8 },
		{ REFS_WREC_F_ALLOC, 0x48, 0x38, 8, 8 },
		{ REFS_WREC_F_USN, 0x50, 0x40, 8, 8 },
		{ REFS_WREC_F_JOURNAL, 0x58, 0x48, 8, 8 },
		{ REFS_WREC_F_EA, 0x60, 0x50, 4, 4 },
		{ REFS_WREC_F_REPARSE, 0x64, 0x54, 4, 4 },
		{ REFS_WREC_F_COUNTER, 0x68, 0x58, 8, 8 },
		{ REFS_WREC_F_ORIG_NUMBER, 0, 0x60, 0, 8 },
		{ REFS_WREC_F_ORIG_DIR, 0, 0x68, 0, 8 },
		{ REFS_WREC_F_LINKS, 0x70, 0x70, 2, 4 },
		{ REFS_WREC_F_STREAM_ID, 0, 0x74, 0, 4 },
	};
	static const u8 keys[] = { 1, 2, 4, 7, 14, REFS_WVER_11, REFS_WVER_12 };
	u8 *r = kunit_kzalloc(test, 0x100, GFP_KERNEL);
	u8 *o = kunit_kzalloc(test, 0x100, GFP_KERNEL);
	u32 i, k, b;
	u64 val;

	KUNIT_ASSERT_TRUE(test, r && o);
	KUNIT_EXPECT_EQ(test, (int)ARRAY_SIZE(c), (int)REFS_WREC_F_COUNT);
	for (i = 0; i < ARRAY_SIZE(c) * ARRAY_SIZE(keys); i++) {
		const u32 f = c[i / ARRAY_SIZE(keys)].f;
		const u8 key = keys[i % ARRAY_SIZE(keys)];
		const bool old = refs_wver_rf1x(key);
		const u32 off = old ? c[i / ARRAY_SIZE(keys)].old :
				      c[i / ARRAY_SIZE(keys)].new;
		const u32 w = old ? c[i / ARRAY_SIZE(keys)].w_old :
				    c[i / ARRAY_SIZE(keys)].w_new;

		for (k = 0; k < 0x100; k++)
			o[k] = (u8)(k * 7 + 1);
		refs_put_le32(o, REFS_REC_IHDR_OFF);
		refs_put_le16(o + 4, REFS_WREC_SI0);
		memcpy(r, o, 0x100);
		if (!w) {
			KUNIT_EXPECT_EQ(test, refs_wrec_patch_si(key, r, 0x100, f,
								 1), -EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, refs_wrec_get_si(key, r, 0x100, f,
							       &val), -EOPNOTSUPP);
			refs_wrec_poke_si(key, r, f, 1);
			KUNIT_EXPECT_EQ(test, refs_wrec_peek_si(key, r, f), 0ULL);
			KUNIT_EXPECT_EQ(test, memcmp(r, o, 0x100), 0);
			continue;
		}
		if (w < 8)
			KUNIT_EXPECT_EQ(test, refs_wrec_patch_si(key, r, 0x100, f,
								 1ULL << (8 * w)),
					-ERANGE);
		KUNIT_ASSERT_EQ(test, refs_wrec_get_si(key, r, 0x100, f, &val), 0);
		for (k = 0, b = 0; k < w; k++)
			b += (u8)(val >> (8 * k)) != o[REFS_WREC_SI0 + off + k];
		KUNIT_EXPECT_EQ(test, b, 0U);
		/* every byte of the field and no other one changes */
		KUNIT_ASSERT_EQ(test, refs_wrec_patch_si(key, r, 0x100, f,
							 val ^ (w == 8 ? ~0ULL :
							 (1ULL << (8 * w)) - 1)),
				0);
		for (k = 0, b = 0; k < 0x100; k++)
			b += (r[k] != o[k]) != (k >= REFS_WREC_SI0 + off &&
						k < REFS_WREC_SI0 + off + w);
		KUNIT_EXPECT_EQ_MSG(test, b, 0U, "field %u of version key %u", f,
				    key);
	}
}

/* T011: each row read back by the reader (F-NS-003 to F-NS-017) */
static void wdir_rows(struct kunit *test)
{
	static const u8 nm[6] = { 'a', 0, '.', 0, 'b', 0 };
	struct refs_wdir_ref r = { .number = 0, .dir = 0x709,
				   .times = { 1, 2, 3, 4 },
				   .attr = REFS_WREC_ATTR_DIR_FORM };
	u8 k[REFS_WDIR_NAME_KEY_MAX], v[REFS_WDIR_NAMED_MAX];
	struct refs_entry e;
	struct refs_row row;
	u16 kl;
	u32 vl;

	refs_wdir_own_key(k);
	KUNIT_EXPECT_EQ(test, refs_le32(k), 0x10u);
	refs_wdir_id_key(9, k);
	KUNIT_EXPECT_EQ(test, refs_le16(k), 0x20);
	KUNIT_EXPECT_EQ(test, refs_le16(k + 2), 0x8000);
	KUNIT_EXPECT_EQ(test, refs_le32(k + 4), 0u);
	KUNIT_EXPECT_EQ(test, refs_le64(k + 8), 9ull);
	KUNIT_EXPECT_EQ(test, refs_le64(k + 16), 0ull);
	KUNIT_ASSERT_EQ(test, refs_wdir_id_named(nm, 3, v, &vl), 0);
	KUNIT_EXPECT_EQ(test, vl, 24u);
	KUNIT_EXPECT_EQ(test, refs_le64(v), 0ull);
	KUNIT_EXPECT_EQ(test, refs_le16(v + 8), 0x0C);
	KUNIT_EXPECT_EQ(test, refs_le16(v + 10), 6);
	KUNIT_EXPECT_EQ(test, memcmp(v + 12, nm, 6), 0);
	KUNIT_EXPECT_EQ(test, v[18] | v[19] | v[20] | v[21] | v[22] | v[23], 0);
	KUNIT_EXPECT_EQ(test, refs_wdir_id_named(nm, 0, v, &vl), -EINVAL);
	refs_wdir_id_fwd(REFS_WDIR_FWD_MOVED, 4, 0x70A, v);
	KUNIT_EXPECT_EQ(test, refs_le64(v), 1ull);
	KUNIT_EXPECT_EQ(test, refs_le64(v + 8), 4ull);
	KUNIT_EXPECT_EQ(test, refs_le64(v + 16), 0x70Aull);
	refs_wdir_rec40_key(18, 0x734, k);
	KUNIT_EXPECT_EQ(test, refs_le16(k), 0x40);
	KUNIT_EXPECT_EQ(test, refs_le64(k + 16), 0x734ull);
	/* a reference to a directory, read back */
	KUNIT_ASSERT_EQ(test, refs_wdir_name_key(REFS_WDIR_SUB_REF, nm, 3, k,
						 &kl), 0);
	KUNIT_EXPECT_EQ(test, kl, 10);
	KUNIT_ASSERT_EQ(test, refs_wdir_ref_val(72, &r, v), 0);
	row = (struct refs_row){ .key = k, .key_len = kl, .val = v,
				 .val_len = 72 };
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x701, &e), 0);
	KUNIT_EXPECT_TRUE(test, e.is_dir);
	KUNIT_EXPECT_EQ(test, e.dir_id, 0x709ull);
	KUNIT_EXPECT_EQ(test, e.subtype, 2);
	KUNIT_EXPECT_EQ(test, e.name_len, 3);
	/* a reference to a 0x40 record, 84 bytes */
	r.number = 7;
	r.attr = 0x20;
	KUNIT_ASSERT_EQ(test, refs_wdir_ref_val(84, &r, v), 0);
	row.val_len = 84;
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x701, &e), 0);
	KUNIT_EXPECT_FALSE(test, e.is_dir);
	KUNIT_EXPECT_EQ(test, e.file_number, 7ull);
	KUNIT_EXPECT_EQ(test, refs_wdir_ref_val(80, &r, v), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wdir_name_key(3, nm, 3, k, &kl), -EINVAL);
}

static struct kunit_case refs_wrec_test_cases[] = {
	KUNIT_CASE(wrec_new_file),
	KUNIT_CASE(wrec_inherit),
	KUNIT_CASE(wrec_new_dir),
	KUNIT_CASE(wrec_rows),
	KUNIT_CASE(wrec_patch),
	KUNIT_CASE(wrec_places),
	KUNIT_CASE(wdir_rows),
	{}
};

static struct kunit_suite refs_wrec_test_suite = {
	.name = "refs_wrec",
	.test_cases = refs_wrec_test_cases,
};

kunit_test_suite(refs_wrec_test_suite);
