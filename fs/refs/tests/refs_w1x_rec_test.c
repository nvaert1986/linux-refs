// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_rec_test.c - KUnit tests of the new records of ReFS 1.1 and 1.2
 * (spec 057 T050; FR-011b, FR-029, FR-030). The records of Windows' own
 * empty files are compared in userspace/tests/refs_w1x_steps_test.c.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_record.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_w1x_rec.h"
#include "../refs_wrec.h"

/*
 * The empty file record of F-V1X-046, 1.2, lines of zeros left out; the four
 * times, the attributes, the folder, the number, the security hash and the
 * journal's two words (0 without a journal) are those of the test
 */
static const struct {
	u16 off;
	u8 b[16];
} tpl[] = {
	{ 0x000, { 0xa8, 0, 0, 0, 0x28, 0, 1, 0, 0, 0, 0, 0, 0x10, 1, 0, 0 } },
	{ 0x010, { 0x10, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },
	{ 0x020, { 0, 0, 0, 0, 0, 0, 0, 0,
		   0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01 } },
	{ 0x030, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01,
		   0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01 } },
	{ 0x040, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01,
		   0x20, 0, 0, 0, 0, 0, 0, 0 } },
	{ 0x050, { 0x02, 0x07, 0, 0, 0, 0, 0, 0, 0x34, 0x12, 0, 0, 0, 0, 0, 0 } },
	{ 0x060, { 0x20, 0xb6, 0x66, 0xf6, 1, 0, 0, 0 } },
	{ 0x090, { 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 } },
	{ 0x0a0, { 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0xa0, 1, 0, 0 } },
	{ 0x0b0, { 0xd4, 0, 0, 0, 0, 2, 0, 0, 0x74, 2, 0, 0, 1, 0, 0, 0 } },
	{ 0x0c0, { 0x78, 2, 0, 0, 0, 0, 0, 0, 0x80, 1, 0, 0, 0x10, 0, 0x0e, 0 } },
	{ 0x0d0, { 8, 0, 0x20, 0, 0x60, 1, 0, 0, 0x60, 1, 0, 0, 0, 0, 0, 0 } },
	{ 0x0e0, { 0x80, 0, 0, 0, 0, 0, 0, 0, 0x88, 0, 0, 0, 0x28, 0, 1, 0 } },
	{ 0x0f0, { 1, 0, 0, 0, 0x20, 1, 0, 0, 0x20, 1, 0, 0, 2, 0, 0, 0 } },
	{ 0x110, { 1 } },
	{ 0x170, { 0x20, 0, 0, 0, 0x20, 0, 0, 0, 0xb8, 0, 0, 0, 0, 2, 0, 0 } },
	{ 0x180, { 0xd8, 0, 0, 0, 0, 0, 0, 0, 0xd8 } },
	{ 0x310, { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0 } },
	{ 0x320, { 0x38, 0, 0, 0, 0x28, 0, 0x20, 0xe0, 1, 0, 0, 0, 6, 0, 0, 0 } },
	{ 0x330, { 6 } },
	{ 0x350, { 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0x20, 0, 0, 0 } },
	{ 0x360, { 0x98, 0, 0, 0, 0, 2, 0, 0, 0xb8 } },
	{ 0x370, { 0xb8 } },
};

static struct refs_vbr *geom(struct kunit *test, u8 minor)
{
	struct refs_vbr *v = kunit_kzalloc(test, sizeof(*v), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, v);
	v->v1x = true;
	v->major = 1;
	v->minor = minor;
	v->sector_size = 512;
	v->cluster_size = 65536;
	v->page_size = REFS_V1X_BLOCK_SIZE;
	v->v1x_blocks = 0x4000;
	v->csum_type = REFS_CSUM_TYPE_DEFAULT;
	return v;
}

static const struct refs_wrec_new new_file = {
	.holder = 0x702, .time = 0x01DD815544332211ULL, .number = 0x1234,
	.sd_hash = 0xF666B620, .sd_index = 1,
};

/* Byte by byte, both versions; 1.1 differs in the security reference */
static void w1x_rec_file(struct kunit *test)
{
	u8 *want = kunit_kzalloc(test, REFS_W1X_REC_LEN, GFP_KERNEL);
	u8 *got = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	struct refs_wrec_new in = new_file;
	struct refs_record rec;
	u32 i, len, minor;

	KUNIT_ASSERT_TRUE(test, want && got);
	for (i = 0; i < ARRAY_SIZE(tpl); i++)
		memcpy(want + tpl[i].off, tpl[i].b, 16);
	for (minor = 1; minor <= 2; minor++) {
		if (minor == 1) {
			in.sd_hash = 0x63858262;
			memcpy(want + 0x60, "\x62\x82\x85\x63", 4);
		} else {
			in.sd_hash = 0xF666B620;
			memcpy(want + 0x60, "\x20\xb6\x66\xf6", 4);
		}
		memset(got, 0xEE, REFS_WREC_MAX);
		len = 0;
		KUNIT_ASSERT_EQ(test, refs_w1x_rec_file(geom(test, minor), &in,
							got, REFS_WREC_MAX, &len),
				0);
		KUNIT_ASSERT_EQ(test, len, REFS_W1X_REC_LEN);
		for (i = 0; i < len && got[i] == want[i]; i++)
			;
		KUNIT_EXPECT_EQ(test, i, len);
		KUNIT_EXPECT_EQ(test, got[len], 0xEE);
		/* and as the reader sees it */
		KUNIT_ASSERT_EQ(test, refs_record_parse_ex(got, len, REFS_REC_FILE,
							   true, &rec), 0);
		KUNIT_EXPECT_EQ(test, rec.attributes, 0x20);
		KUNIT_EXPECT_EQ(test, rec.size, 0);
	}
}

/* What comes from the folder, and what is refused */
static void w1x_rec_file_args(struct kunit *test)
{
	u8 *a = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	u8 *b = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	struct refs_vbr *v = geom(test, 2);
	struct refs_wrec_new in = new_file;
	u32 len, at;

	KUNIT_ASSERT_TRUE(test, a && b);
	KUNIT_ASSERT_EQ(test, refs_w1x_rec_file(v, &in, a, REFS_WREC_MAX, &len), 0);
	/* 0x2000 is inherited, hidden, system, read-only and sparse are not */
	in.parent_attr = 0x10002217;
	KUNIT_ASSERT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len), 0);
	refs_put_le32(a + 0x48, 0x2020);
	KUNIT_EXPECT_TRUE(test, !memcmp(a, b, len));
	/* the second descriptor with that hash (F-V1X-054 (c)) */
	in.sd_index = 2;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len), 0);
	refs_put_le32(a + 0x64, 2);
	KUNIT_EXPECT_TRUE(test, !memcmp(a, b, len));
	refs_put_le32(a + 0x64, 1);
	/* no reference without a row */
	in.sd_index = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	in.sd_index = 1;
	in.sd_hash = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	in = new_file;
	/* number 0 is a folder's, and a file lies in a folder */
	in.number = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	in = new_file;
	in.holder = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	/* with checksums: the attribute and a word in both roots (F-V1X-052) */
	in = new_file;
	in.parent_attr = 0x10008000;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len), 0);
	refs_put_le32(a + 0x48, 0x8020);
	KUNIT_EXPECT_EQ(test, refs_le32(a + 0x14), 2);
	refs_put_le32(a + 0x14, 0x20002);
	for (at = 0x20; refs_le32(a + at) != 0x88 || refs_le32(a + at + 4) != 0x10028;)
		at += 4;
	KUNIT_EXPECT_EQ(test, refs_le32(a + at + 0x14), 2);
	refs_put_le32(a + at + 0x14, 0x20002);
	KUNIT_EXPECT_TRUE(test, !memcmp(a, b, len));
	in = new_file;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_W1X_REC_LEN - 1,
						&len), -ENOSPC);
	/* the records of 3.x are another builder's */
	v->v1x = false;
	v->major = 3;
	v->minor = 4;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_file(v, &in, b, REFS_WREC_MAX, &len),
			-EOPNOTSUPP);
}

/*
 * The record of the empty folder "E" of F-V1X-050, 1.2, lines of zeros left
 * out; the times and the bytes Windows leaves undefined are those of the test
 */
static const struct {
	u16 off;
	u8 b[16];
} dtpl[] = {
	{ 0x000, { 0xa8, 0, 0, 0, 0x28, 0, 1, 0, 1, 0, 0, 0, 0x10, 1, 0, 0 } },
	{ 0x010, { 0x10, 1, 0, 0, 2 } },
	{ 0x020, { 0, 0, 0, 0, 0, 0, 0, 0,
		   0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01 } },
	{ 0x030, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01,
		   0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01 } },
	{ 0x040, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0xdd, 0x01, 0, 0, 0, 0x10 } },
	{ 0x050, { 0x03, 0x07 } },
	{ 0x060, { 0x87, 0x39, 0xef, 0x75, 1 } },
	{ 0x090, { 1, 0, 0, 0, 0, 0, 0, 0, 1 } },
	{ 0x0a0, { 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0x68, 1, 0, 0 } },
	{ 0x0b0, { 0x08, 1, 0, 0, 0, 2, 0, 0, 0x70, 2, 0, 0, 2, 0, 0, 0 } },
	{ 0x0c0, { 0x78, 2, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0x10, 0, 0x14, 0 } },
	{ 0x0d0, { 0, 0, 0x28, 0, 0x94, 0, 0, 0, 0x94 } },
	{ 0x0e0, { 0x90, 0, 0, 0, 0x24, 0, 0x49, 0, 0x33, 0, 0x30 } },
	{ 0x0f0, { 0, 0, 0, 0, 0x80, 0, 0, 0, 0x0c, 0, 0, 0, 0x30 } },
	{ 0x100, { 0x40, 2, 1, 0, 0x16, 0, 0, 0, 0x10, 0, 0, 0, 0x70 } },
	{ 0x110, { 0x70 } },
	{ 0x180, { 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0, 0, 0, 0x10, 0, 0x0e, 0 } },
	{ 0x190, { 0, 0, 0x20, 0, 0x64, 0, 0, 0, 0x64 } },
	{ 0x1a0, { 0x38, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x54 } },
	{ 0x1b0, { 0x0c, 0, 1, 0, 0x01, 0x07 } },
	{ 0x1c0, { 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44,
		   0x55, 0x81, 0xdd, 0x01, 0x11, 0x22, 0x33, 0x44 } },
	{ 0x1d0, { 0x55, 0x81, 0xdd, 0x01, 0x11, 0x22, 0x33, 0x44,
		   0x55, 0x81, 0xdd, 0x01, 0x11, 0x22, 0x33, 0x44 } },
	{ 0x1e0, { 0x55, 0x81, 0xdd, 0x01 } },
	{ 0x1f0, { 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 1 } },
	{ 0x200, { 0, 0, 0x30, 0, 2, 0, 'E' } },
	{ 0x310, { 0, 0, 0, 0, 0, 0, 0, 0, 0xe0, 0, 0, 0, 0x20 } },
};

static const struct refs_wrec_new new_dir = {
	.holder = 0x703, .parent = 0x701, .time = 0x01DD815544332211ULL,
	.sd_hash = 0x75EF3987, .sd_index = 1, .name = (const u8 *)"E", .name_units = 1,
};

/* Byte by byte, both versions; 1.1 differs in the security reference */
static void w1x_rec_dir(struct kunit *test)
{
	u8 *want = kunit_kzalloc(test, REFS_W1X_REC_LEN, GFP_KERNEL);
	u8 *got = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	struct refs_wrec_new in = new_dir;
	struct refs_record rec;
	u32 i, len, minor;

	KUNIT_ASSERT_TRUE(test, want && got);
	for (i = 0; i < ARRAY_SIZE(dtpl); i++)
		memcpy(want + dtpl[i].off, dtpl[i].b, 16);
	for (minor = 1; minor <= 2; minor++) {
		if (minor == 1) {
			in.sd_hash = 0xE30E0590;
			memcpy(want + 0x60, "\x90\x05\x0e\xe3", 4);
		} else {
			in.sd_hash = 0x75EF3987;
			memcpy(want + 0x60, "\x87\x39\xef\x75", 4);
		}
		memset(got, 0xEE, REFS_WREC_MAX);
		len = 0;
		KUNIT_ASSERT_EQ(test, refs_w1x_rec_dir(geom(test, minor), &in, got,
						       REFS_WREC_MAX, &len), 0);
		KUNIT_ASSERT_EQ(test, len, REFS_W1X_REC_LEN);
		for (i = 0; i < len && got[i] == want[i]; i++)
			;
		KUNIT_EXPECT_EQ(test, i, len);
		KUNIT_EXPECT_EQ(test, got[len], 0xEE);
		KUNIT_ASSERT_EQ(test, refs_record_parse_ex(got, len, REFS_REC_DIR,
							   true, &rec), 0);
	}
}

/* The length of the 0x38 value for every name, and what is refused */
static void w1x_rec_dir_args(struct kunit *test)
{
	u8 *b = kunit_kzalloc(test, REFS_WREC_MAX, GFP_KERNEL);
	u8 *name = kunit_kzalloc(test, 512, GFP_KERNEL);
	struct refs_vbr *v = geom(test, 2);
	struct refs_wrec_new in = new_dir;
	u32 len, i, want;

	KUNIT_ASSERT_TRUE(test, b && name);
	for (i = 0; i < 255; i++)
		refs_put_le16(name + 2 * i, (u16)('a' + i % 26));
	in.name = name;
	for (i = 1; i <= 255; i++) {
		in.name_units = (u16)i;
		if (i > 135) {
			/* the rows do not fit: they go into a page */
			KUNIT_EXPECT_EQ(test, refs_w1x_rec_dir(v, &in, b,
							       REFS_WREC_MAX, &len),
					-E2BIG);
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX,
						       &len), 0);
		want = (0x5A + 2 * i + 7) / 8 * 8 + 4;
		KUNIT_EXPECT_EQ(test, refs_le32(b + 0x194), want);
		KUNIT_EXPECT_EQ(test, refs_le32(b + 0x198), want);
		KUNIT_EXPECT_EQ(test, refs_le32(b + 0x1AC), 0x52 + 2 * i);
		KUNIT_EXPECT_TRUE(test, !memcmp(b + 0x206, name, 2 * i));
	}
	in = new_dir;
	/* 0x2000 is inherited; the plain directory bit comes later */
	in.parent_attr = 0x10002017;
	KUNIT_ASSERT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX, &len), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(b + 0x48), 0x10002000U);
	KUNIT_EXPECT_EQ(test, refs_le32(b + 0x1A8 + 0x4C), 0x10002000U);
	/* below a folder with integrity: the attribute, no word in its root */
	in.parent_attr = 0x10008010;
	KUNIT_ASSERT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX, &len), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(b + 0x14), 2);
	KUNIT_EXPECT_EQ(test, refs_le32(b + 0x48), 0x10008000U);
	KUNIT_EXPECT_EQ(test, refs_le32(b + 0x1A8 + 0x4C), 0x10008000U);
	in = new_dir;
	in.parent = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	in = new_dir;
	in.holder = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	in = new_dir;
	in.sd_index = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	in = new_dir;
	in.name_units = 0;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX, &len),
			-EINVAL);
	in = new_dir;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_W1X_REC_LEN - 1,
					       &len), -ENOSPC);
	v->v1x = false;
	v->major = 3;
	v->minor = 4;
	KUNIT_EXPECT_EQ(test, refs_w1x_rec_dir(v, &in, b, REFS_WREC_MAX, &len),
			-EOPNOTSUPP);
}

static struct kunit_case refs_w1x_rec_test_cases[] = {
	KUNIT_CASE(w1x_rec_file),
	KUNIT_CASE(w1x_rec_file_args),
	KUNIT_CASE(w1x_rec_dir),
	KUNIT_CASE(w1x_rec_dir_args),
	{}
};

static struct kunit_suite refs_w1x_rec_test_suite = {
	.name = "refs_w1x_rec",
	.test_cases = refs_w1x_rec_test_cases,
};

kunit_test_suite(refs_w1x_rec_test_suite);
