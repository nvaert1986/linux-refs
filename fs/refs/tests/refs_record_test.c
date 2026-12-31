// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_record_test.c - KUnit tests for file and directory records
 * (F-REC-002 to F-REC-026, F-NS-021, F-NS-022; spec 004 FR-020 to
 * FR-022). Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_record.h"
#include "../refs_util.h"
#include "refs_build.h"

/* Invented metadata, including times before 1970 and FILETIME 1 */
static const struct refs_record src = {
	.t = { 1, 116444736000000000ULL - 1, 0x01D9000000000000ULL,
	       0x7FFFFFFFFFFFFFFFULL },
	.attributes_raw = 0x21,		/* read-only, archive */
	.flags_raw = 0x8,
	.size = 0x123456789ULL,
	.alloc_size = 0x123460000ULL,
	.reparse_tag = 0xA000000C,
	.file_number = 0x42,
	.link_count = 3,
};

static void record_layouts(struct kunit *test)
{
	struct refs_record r;
	u8 val[RB_REC_LEN];
	unsigned int i, d;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		for (d = 0; d < 2; d++) {
			const struct refs_bparams *bp = &rb_layouts[i];

			rb_record(val, bp, d, &src);
			KUNIT_ASSERT_EQ(test,
					refs_record_parse(val, sizeof(val),
							  REFS_REC_ANY, &r), 0);
			KUNIT_EXPECT_EQ(test, r.is_dir, (bool)d);
			KUNIT_EXPECT_EQ(test, r.schema, rb_rec_schema(bp, d));
			KUNIT_EXPECT_TRUE(test, r.t.creation == src.t.creation);
			KUNIT_EXPECT_TRUE(test, r.t.write == src.t.write);
			KUNIT_EXPECT_TRUE(test, r.t.change == src.t.change);
			KUNIT_EXPECT_TRUE(test, r.t.access == src.t.access);
			KUNIT_EXPECT_EQ(test, r.attributes_raw, 0x21);
			KUNIT_EXPECT_EQ(test, r.attributes, d ? 0x31 : 0x21);
			KUNIT_EXPECT_EQ(test, r.flags_raw, 0x8);
			KUNIT_EXPECT_TRUE(test, r.size == src.size);
			KUNIT_EXPECT_TRUE(test, r.alloc_size == src.alloc_size);
			KUNIT_EXPECT_EQ(test, r.reparse_tag, 0xA000000C);
			KUNIT_EXPECT_EQ(test, r.link_count, 3);
			/* directories: the field is not a file number (F-REC-022) */
			KUNIT_EXPECT_EQ(test, r.file_number, d ? 0 : 0x42);
		}
	}
}

/* F-NS-022: no stored attributes on a file reads as NORMAL */
static void record_attribute_rules(struct kunit *test)
{
	struct refs_record s = src, r;
	u8 val[RB_REC_LEN];

	s.attributes_raw = 0;
	rb_record(val, &rb_layouts[2], false, &s);
	KUNIT_ASSERT_EQ(test, refs_record_parse(val, sizeof(val), REFS_REC_FILE,
						&r), 0);
	KUNIT_EXPECT_EQ(test, r.attributes, REFS_ATTR_NORMAL);
	KUNIT_EXPECT_EQ(test, r.attributes_raw, 0);
	rb_record(val, &rb_layouts[2], true, &s);
	KUNIT_ASSERT_EQ(test, refs_record_parse(val, sizeof(val), REFS_REC_DIR,
						&r), 0);
	KUNIT_EXPECT_EQ(test, r.attributes, REFS_ATTR_DIRECTORY);
	/* the internal directory bit in a 3.4 directory record (F-NS-022) */
	s.attributes_raw = REFS_ATTR_REF_DIRECTORY | 0x2;
	rb_record(val, &rb_layouts[0], true, &s);
	KUNIT_ASSERT_EQ(test, refs_record_parse(val, sizeof(val), REFS_REC_DIR,
						&r), 0);
	KUNIT_EXPECT_EQ(test, r.attributes, REFS_ATTR_DIRECTORY | 0x2);
	KUNIT_EXPECT_EQ(test, r.attributes_raw, REFS_ATTR_REF_DIRECTORY | 0x2);
}

static void record_refusals(struct kunit *test)
{
	const struct refs_bparams *bp = &rb_layouts[1];
	struct refs_record r;
	u8 val[RB_REC_LEN + 8];

	rb_record(val, bp, false, &src);
	/* the kind must match (F-REC-003, F-REC-004) */
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_DIR,
						&r), -REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_FILE,
						&r), 0);
	/* too short for the index root, for the index header */
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, 0x20, REFS_REC_ANY, &r),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN - 1,
						REFS_REC_ANY, &r),
			-REFS_EFSCORRUPTED);
	/* a schema that is no record schema (a directory table, 0x130) */
	rb_put32(val + REFS_IROOT_SCHEMA_OFF, REFS_SCHEMA_DIRECTORY);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_ANY,
						&r), -EOPNOTSUPP);
	/* the 3.14 file schema is accepted in any layout (F-REC-007) */
	rb_put32(val + REFS_IROOT_SCHEMA_OFF, REFS_SCHEMA_FILE_314);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_ANY,
						&r), 0);
	/* fixed size and index header position (F-BTREE-017, F-REC-009) */
	rb_record(val, bp, false, &src);
	rb_put16(val + REFS_IROOT_FIXED_SIZE_OFF, 0x20);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_ANY,
						&r), -REFS_EFSCORRUPTED);
	rb_put16(val + REFS_IROOT_FIXED_SIZE_OFF, 0x30);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_ANY,
						&r), -EOPNOTSUPP);
	rb_record(val, bp, false, &src);
	rb_put32(val + REFS_IROOT_IHDR_OFF, 0xB0);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, sizeof(val), REFS_REC_ANY,
						&r), -EOPNOTSUPP);
	rb_put32(val + REFS_IROOT_IHDR_OFF, 0x10000);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, sizeof(val), REFS_REC_ANY,
						&r), -REFS_EFSCORRUPTED);
	/* sizes below 2^63 (F-REC-091) */
	rb_record(val, bp, false, &src);
	rb_put64(val + REFS_REC_STDINFO_OFF + REFS_SI_SIZE_OFF, 1ULL << 63);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_ANY,
						&r), -REFS_EFSCORRUPTED);
	rb_record(val, bp, false, &src);
	rb_put64(val + REFS_REC_STDINFO_OFF + REFS_SI_ALLOC_OFF, U64_MAX);
	KUNIT_EXPECT_EQ(test, refs_record_parse(val, RB_REC_LEN, REFS_REC_ANY,
						&r), -REFS_EFSCORRUPTED);
}

/*
 * The original file ID (F-REC-023): +0x60 and +0x68 of a file record, read
 * on every 3.x version (set only in files moved on 3.4, but a reader takes
 * it whatever the version), never in a directory record or a 1.x record
 */
static void record_original_id(struct kunit *test)
{
	struct refs_record s = src, r;
	u8 val[RB_REC_LEN], v1x[RB_V1X_REC_LEN] = {};
	u8 *si = val + REFS_REC_STDINFO_OFF;
	unsigned int i;
	u32 len;

	s.orig_number = 2;
	s.orig_dir = 0x701;
	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];

		rb_record(val, bp, false, &s);
		KUNIT_EXPECT_EQ(test, refs_le64(si + REFS_SI_ORIG_FILENO_OFF), 2);
		KUNIT_EXPECT_EQ(test, refs_le64(si + REFS_SI_ORIG_DIR_OFF), 0x701);
		KUNIT_ASSERT_EQ(test, refs_record_parse(val, sizeof(val),
							REFS_REC_FILE, &r), 0);
		KUNIT_EXPECT_EQ(test, r.orig_number, 2);
		KUNIT_EXPECT_EQ(test, r.orig_dir, 0x701);
		KUNIT_EXPECT_EQ(test, r.file_number, 0x42);
		/* a file never moved */
		rb_record(val, bp, false, &src);
		KUNIT_ASSERT_EQ(test, refs_record_parse(val, sizeof(val),
							REFS_REC_FILE, &r), 0);
		KUNIT_EXPECT_EQ(test, r.orig_number, 0);
		KUNIT_EXPECT_EQ(test, r.orig_dir, 0);
		/* a directory record: the bytes are not an original ID */
		rb_record(val, bp, true, &src);
		rb_put64(si + REFS_SI_ORIG_FILENO_OFF, 2);
		rb_put64(si + REFS_SI_ORIG_DIR_OFF, 0x701);
		KUNIT_ASSERT_EQ(test, refs_record_parse(val, sizeof(val),
							REFS_REC_DIR, &r), 0);
		KUNIT_EXPECT_EQ(test, r.orig_number, 0);
		KUNIT_EXPECT_EQ(test, r.orig_dir, 0);
	}
	/* ReFS 1.x: +0x60 to +0x6F hold other fields (F-V1X-018, F-V1X-036) */
	len = rb_v1x_record(v1x, 0x42);
	rb_put64(v1x + REFS_REC_STDINFO_OFF + REFS_SI_ORIG_FILENO_OFF, 2);
	rb_put64(v1x + REFS_REC_STDINFO_OFF + REFS_SI_ORIG_DIR_OFF, 0x701);
	KUNIT_ASSERT_EQ(test, refs_record_parse_ex(v1x, len, REFS_REC_FILE, true,
						   &r), 0);
	KUNIT_EXPECT_EQ(test, r.file_number, 0x42);
	KUNIT_EXPECT_EQ(test, r.orig_number, 0);
	KUNIT_EXPECT_EQ(test, r.orig_dir, 0);
}

static struct kunit_case refs_record_test_cases[] = {
	KUNIT_CASE(record_layouts),
	KUNIT_CASE(record_attribute_rules),
	KUNIT_CASE(record_refusals),
	KUNIT_CASE(record_original_id),
	{}
};

static struct kunit_suite refs_record_test_suite = {
	.name = "refs_record",
	.test_cases = refs_record_test_cases,
};

kunit_test_suite(refs_record_test_suite);
