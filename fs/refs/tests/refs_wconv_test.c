// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wconv_test.c - KUnit tests of the old-form record conversion (spec
 * 045 T007), on invented records built in memory: a 3.4 file with one
 * data extent (sparse summary), a 3.4 directory, a 3.4 file with a named
 * stream, 3.7 records on 3.14, the refusals of F-WR-129 "Not covered" and
 * the tree writer's last check (refs_wconv_old_row()). The lab test
 * (userspace/tests/refs_wconv_lab_test.c) compares with Windows' own
 * converted records.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_page.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_wbulk.h"
#include "../refs_wconv.h"
#include "../refs_wrec.h"

#define T_TIME		0x01D9A1B2C3D4E5F6ULL
#define T_HOLDER	0x705
#define T_PARENT	0x701
#define T_LCN		0x1234
#define T_ALLOC		0x3000
#define T_SIZE		0x2345
#define T_BYTES		0x1000

static void vbr(struct refs_vbr *v, u8 minor)
{
	memset(v, 0, sizeof(*v));
	v->major = 3;
	v->minor = minor;
	v->flags = 0x6;		/* 3.4, or 3.4 upgraded by Windows */
	v->sector_size = 512;
	v->cluster_size = 4096;
	v->csum_type = REFS_CSUM_TYPE_DEFAULT;
	v->page_size = 16384;
	v->clusters_per_page = 4;
}

static void si_of(u8 *si, u32 attr)
{
	struct refs_wrec_si s = { .times = { T_TIME, T_TIME + 1, T_TIME + 2,
					     T_TIME + 3 },
				  .attr = attr, .sd_hash = 0x1234ABCD,
				  .sd_index = 7, .size = T_SIZE,
				  .alloc = T_BYTES, .number = 5, .links = 1 };

	refs_wrec_si_put(si, &s);
}

/*
 * A 3.4 stream table (schema 0x1A0, 3.4 summary form, F-REC-057 to
 * F-REC-062) with one written extent row (F-REC-063 to F-REC-067)
 */
static u32 table34(struct kunit *test, const struct refs_vbr *v, u32 flags,
		   u8 *out)
{
	struct refs_wbulk w = { .v = v, .schema = 0x1A0, .tsa_len = 96 };
	u8 sum[96] = {}, ext[24] = {};
	struct refs_row r = { .key = ext + 0x0C, .key_len = 12, .val = ext,
			      .val_len = 24, .flags = 0x50 };
	u32 len;

	refs_put_le32(sum, flags);
	refs_put_le64(sum + 0x0C, T_ALLOC);
	refs_put_le64(sum + 0x14, T_SIZE);
	refs_put_le64(sum + 0x1C, T_SIZE);
	refs_put_le64(sum + 0x24, T_BYTES);
	w.tsa = sum;
	refs_put_le64(ext, T_LCN);
	refs_put_le16(ext + 8, 0x50);
	refs_put_le16(ext + 10, 24);
	refs_put_le64(ext + 0x0C, 0);
	refs_put_le32(ext + 0x14, 1);
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&w, &r, 1, out, 1024, &len),
			0);
	KUNIT_ASSERT_EQ(test, len, 376u);
	return len;
}

/* A 3.4 file record: the data row and, with @stream, a named stream "s" */
static u32 file34(struct kunit *test, const struct refs_vbr *v, u32 attr,
		  u32 sflags, bool stream, u8 *out)
{
	u8 si[REFS_WREC_SI_LEN], tbl[1024], k0[16] = {}, k1[32] = {};
	u8 sv[64] = {};
	struct refs_row rows[2];
	u32 tl, len;

	si_of(si, attr);
	tl = table34(test, v, sflags, tbl);
	refs_put_le32(k0, tl);
	k0[8] = 0x80;
	rows[0] = (struct refs_row){ .key = k0, .key_len = 14, .val = tbl,
				     .val_len = tl };
	/* a resident named stream "s" of 4 bytes (F-STRM-003, F-STRM-018) */
	refs_put_le32(k1, sizeof(sv));
	k1[8] = 0xB0;
	k1[12] = 's';
	refs_put_le32(sv + 4, 0x34);
	refs_put_le16(sv + 8, 0x0C);
	refs_put_le32(sv + 0x0C, 0x30);
	refs_put_le64(sv + 0x18, 4);
	refs_put_le64(sv + 0x20, 4);
	refs_put_le64(sv + 0x28, 4);
	memcpy(sv + 0x3C, "abcd", 4);
	rows[1] = (struct refs_row){ .key = k1, .key_len = 14, .val = sv,
				     .val_len = sizeof(sv) };
	/*
	 * with the stream the rows do not fit 3.4's 640 bytes (Windows
	 * spills such a record, F-STRM-010): built fit to size, an invented
	 * one-level record of the 3.4 form
	 */
	if (stream) {
		struct refs_vbr fit = *v;

		fit.minor = 14;
		KUNIT_ASSERT_EQ(test, refs_wrec_build(&fit, T_HOLDER, 0x180, 0,
						      si, rows, 2, out, 4096,
						      &len), 0);
		return len;
	}
	KUNIT_ASSERT_EQ(test, refs_wrec_build(v, T_HOLDER, 0x180, 0, si, rows,
					      1, out, 4096, &len), 0);
	return len;
}

static void row_at(struct kunit *test, const u8 *rec, u32 len, u32 i,
		   u32 nrows, struct refs_row *r)
{
	struct refs_page pg = {};

	KUNIT_ASSERT_EQ(test, refs_node_embedded(&pg, rec, len, 0, 0), 0);
	KUNIT_ASSERT_EQ(test, pg.nrows, nrows);
	refs_page_row(&pg, i, r);
}

static void conv_file(struct kunit *test, u8 minor)
{
	struct refs_vbr v34, vt;
	u8 *old = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *out = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
	struct refs_page tp = {};
	struct refs_row r;
	const char *why;
	u32 olen, len, n, tl;
	u16 flags = 0;
	const u8 *t;

	KUNIT_ASSERT_TRUE(test, old && out);
	vbr(&v34, 4);
	vbr(&vt, minor);
	olen = file34(test, &v34, 0x220, 0x80000001, false, old);
	KUNIT_EXPECT_EQ(test, olen, 640u);
	KUNIT_ASSERT_EQ(test, refs_wconv_record(&vt, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	/* the holding row's flags 0x1; the length by the target's rule */
	KUNIT_EXPECT_EQ(test, flags, 0x1);
	if (minor == 7)
		KUNIT_EXPECT_EQ(test, len, 800u);
	else
		KUNIT_EXPECT_EQ(test, len % 8, 0u);
	/* the root: schema words, pages below 0, row count + 1 */
	n = minor == 7 ? 0x1C0 : 0x1E0;
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x0C), n);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x10), n);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x18), 0ULL);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x20),
			refs_le64(old + 0x20) + 1);
	KUNIT_EXPECT_EQ(test, memcmp(out + 0x06, old + 0x06, 6), 0);
	/* the standard information byte for byte */
	KUNIT_EXPECT_EQ(test, memcmp(out + REFS_WREC_SI0, old + REFS_WREC_SI0,
				     REFS_WREC_SI_LEN), 0);
	/* the element row */
	row_at(test, out, len, 0, 2, &r);
	KUNIT_EXPECT_EQ(test, r.key_len, 40);
	KUNIT_EXPECT_EQ(test, r.flags, 0);
	KUNIT_EXPECT_EQ(test, refs_le32(r.key), 40u);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 8), 2);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 10), 0x8000);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 12), 0x80);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 14), 0x0E);
	KUNIT_EXPECT_EQ(test, refs_le64(r.key + 16), 8ULL);
	KUNIT_EXPECT_EQ(test, refs_le64(r.key + 24), 8ULL);
	KUNIT_EXPECT_EQ(test, refs_le64(r.key + 32), 1ULL);
	KUNIT_EXPECT_EQ(test, r.val_len, 40u);
	KUNIT_EXPECT_EQ(test, refs_le64(r.val), 0x1001ULL);
	KUNIT_EXPECT_EQ(test, refs_le64(r.val + 8), 1ULL);
	/* the table row and its stream table */
	row_at(test, out, len, 1, 2, &r);
	KUNIT_EXPECT_EQ(test, r.flags, 0x1);
	KUNIT_EXPECT_EQ(test, refs_le64(r.key + 16), 0x1000ULL);
	KUNIT_EXPECT_EQ(test, refs_le64(r.key + 32), 0ULL);
	t = r.val;
	tl = r.val_len;
	KUNIT_EXPECT_EQ(test, refs_le32(r.key), tl);
	KUNIT_EXPECT_EQ(test, tl, 376u);	/* 3.7: fixed; 3.14: the old */
	KUNIT_EXPECT_EQ(test, refs_le32(t + 0x0C), minor == 7 ? 0x1A0u : 0x200u);
	KUNIT_EXPECT_EQ(test, refs_le32(t + 0x10), minor == 7 ? 0x1A0u : 0x200u);
	/* the 3.7 summary of a sparse file: +0x20 the bytes allocated */
	KUNIT_EXPECT_EQ(test, refs_le32(t + 0x28), 0u);
	KUNIT_EXPECT_EQ(test, refs_le32(t + 0x2C), 0x28u);
	KUNIT_EXPECT_EQ(test, refs_le64(t + 0x30), (u64)T_ALLOC);
	KUNIT_EXPECT_EQ(test, refs_le64(t + 0x38), (u64)T_SIZE);
	KUNIT_EXPECT_EQ(test, refs_le64(t + 0x40), (u64)T_SIZE);
	KUNIT_EXPECT_EQ(test, refs_le64(t + 0x48), (u64)T_BYTES);
	KUNIT_EXPECT_EQ(test, refs_le32(t + 0x50), 0x80000001u);
	/* the extent row as it was, plain key index */
	KUNIT_ASSERT_EQ(test, refs_node_embedded(&tp, t, tl, 0,
						 REFS_PAGE_COMPACT), 0);
	KUNIT_EXPECT_EQ(test, tp.nrows, 1u);
	KUNIT_EXPECT_EQ(test, tp.node_flags & 0x8, 0);
	refs_page_row(&tp, 0, &r);
	KUNIT_EXPECT_EQ(test, refs_le64(r.val), (u64)T_LCN);
	KUNIT_EXPECT_EQ(test, r.flags, 0x50);
}

static void wconv_file_314(struct kunit *test)
{
	conv_file(test, 14);
}

static void wconv_file_37(struct kunit *test)
{
	conv_file(test, 7);
}

/* Not sparse: +0x20 is the allocated size (F-WR-129) */
static void wconv_not_sparse(struct kunit *test)
{
	struct refs_vbr v34, v14;
	u8 *old = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *out = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
	struct refs_row r;
	const char *why;
	u32 olen, len;
	u16 flags = 0;

	KUNIT_ASSERT_TRUE(test, old && out);
	vbr(&v34, 4);
	vbr(&v14, 14);
	olen = file34(test, &v34, 0x20, 0x1, false, old);
	KUNIT_ASSERT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	row_at(test, out, len, 1, 2, &r);
	KUNIT_EXPECT_EQ(test, refs_le64(r.val + 0x48), (u64)T_ALLOC);
	KUNIT_EXPECT_EQ(test, refs_le32(r.val + 0x50), 0x1u);
}

/* A named stream: the composite key, the value kept */
static void wconv_stream(struct kunit *test)
{
	struct refs_vbr v34, v14;
	u8 *old = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *out = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
	struct refs_row r, o;
	const char *why;
	u32 olen, len;
	u16 flags = 0;

	KUNIT_ASSERT_TRUE(test, old && out);
	vbr(&v34, 4);
	vbr(&v14, 14);
	olen = file34(test, &v34, 0x20, 0x1, true, old);
	KUNIT_ASSERT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	row_at(test, old, olen, 1, 2, &o);
	row_at(test, out, len, 2, 3, &r);
	KUNIT_EXPECT_EQ(test, r.key_len, 18);
	KUNIT_EXPECT_EQ(test, memcmp(r.key, o.key, 8), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 8), 2);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 10), 0x8000);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 12), 0xB0);
	KUNIT_EXPECT_EQ(test, refs_le16(r.key + 14), 0x05);
	KUNIT_EXPECT_EQ(test, r.key[16], 's');
	KUNIT_EXPECT_EQ(test, r.val_len, o.val_len);
	KUNIT_EXPECT_EQ(test, memcmp(r.val, o.val, o.val_len), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x20),
			refs_le64(old + 0x20) + 1);
}

/* A 3.4 directory: 0x38 and $I30 in the composite form, values kept */
static void wconv_dir(struct kunit *test)
{
	static const u8 nm[8] = { 'd', 0, 'i', 0, 'r', 0, '1', 0 };
	struct refs_wrec_new in = { .holder = T_HOLDER, .parent = T_PARENT,
				    .time = T_TIME, .sd_hash = 0x1234ABCD,
				    .sd_index = 7, .name = nm,
				    .name_units = 4 };
	struct refs_vbr v34, v7;
	u8 *old = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *out = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
	struct refs_row r, o;
	const char *why;
	u32 olen, len;
	u16 flags = 0;

	KUNIT_ASSERT_TRUE(test, old && out);
	vbr(&v34, 4);
	vbr(&v7, 7);
	KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&v34, &in, old, 4096, &olen),
			0);
	KUNIT_ASSERT_EQ(test, refs_wconv_record(&v7, NULL, NULL, old, olen,
						true, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	KUNIT_EXPECT_EQ(test, len, 640u);
	KUNIT_EXPECT_EQ(test, flags, 0x1);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x0C), 0x1D0u);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x20), refs_le64(old + 0x20));
	row_at(test, old, olen, 0, 2, &o);
	row_at(test, out, len, 0, 2, &r);
	KUNIT_EXPECT_EQ(test, r.key_len, 16);
	KUNIT_EXPECT_EQ(test, memcmp(r.key, o.key, 8), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(r.key + 8), 0x0000003880000001ULL);
	KUNIT_EXPECT_EQ(test, r.val_len, o.val_len);
	KUNIT_EXPECT_EQ(test, memcmp(r.val, o.val, o.val_len), 0);
	row_at(test, old, olen, 1, 2, &o);
	row_at(test, out, len, 1, 2, &r);
	KUNIT_EXPECT_EQ(test, refs_le64(r.key + 8), 0x0005009080000002ULL);
	KUNIT_EXPECT_EQ(test, memcmp(r.key + 16, o.key + 12, 8), 0);
	KUNIT_EXPECT_EQ(test, r.val_len, o.val_len);
	KUNIT_EXPECT_EQ(test, memcmp(r.val, o.val, o.val_len), 0);
}

/* 3.7 on 3.14: the schema words only, length and row flags kept */
static void wconv_from37(struct kunit *test)
{
	struct refs_wrec_new in = { .holder = T_HOLDER, .time = T_TIME,
				    .sd_hash = 1, .number = 3 };
	struct refs_vbr v7, v14;
	u8 *old = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *out = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
	const char *why;
	u32 olen, len;
	u16 flags = 0x1;

	KUNIT_ASSERT_TRUE(test, old && out);
	vbr(&v7, 7);
	vbr(&v14, 14);
	v14.flags = 0x26;	/* a 3.7 volume upgraded to 3.14 */
	KUNIT_ASSERT_EQ(test, refs_wrec_new_file(&v7, &in, old, 4096, &olen),
			0);
	KUNIT_ASSERT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	KUNIT_EXPECT_EQ(test, len, olen);
	KUNIT_EXPECT_EQ(test, flags, 0x1);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x0C), 0x1E0u);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x10), 0x1E0u);
	refs_put_le32(out + 0x0C, 0x1C0);
	refs_put_le32(out + 0x10, 0x1C0);
	KUNIT_EXPECT_EQ(test, memcmp(out, old, olen), 0);
}

/*
 * F-WR-129 "Not covered" from 3.7 as from 3.4: the features of the
 * standard information, rows the 3.7 to 3.14 pair does not hold, a record
 * whose rows lie below it without a reader, and every conversion at
 * 64 KiB clusters or 4 KiB sectors
 */
static void wconv_refused37(struct kunit *test)
{
	static const u32 attrs[] = { 0x400, 0x4000, 0x8000, 0x40000 };
	struct refs_wrec_new in = { .holder = T_HOLDER, .time = T_TIME,
				    .sd_hash = 1, .number = 3 };
	struct refs_vbr v7, v14;
	u8 *old = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *out = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
	struct refs_page pg = {};
	struct refs_row r;
	const char *why;
	u32 olen, len, i, ih;
	u16 flags = 0x1;

	KUNIT_ASSERT_TRUE(test, old && out);
	vbr(&v7, 7);
	vbr(&v14, 14);
	v14.flags = 0x26;	/* a 3.7 volume upgraded to 3.14 */
	for (i = 0; i < ARRAY_SIZE(attrs); i++) {
		KUNIT_ASSERT_EQ(test, refs_wrec_new_file(&v7, &in, old, 4096,
							 &olen), 0);
		refs_put_le32(old + REFS_WREC_SI0 + REFS_WREC_SI_ATTR,
			      0x20 | attrs[i]);
		why = NULL;
		KUNIT_EXPECT_EQ(test,
				refs_wconv_record(&v14, NULL, NULL, old, olen,
						  false, T_HOLDER, out,
						  REFS_WCONV_MAX, &len, &flags,
						  &why), -EOPNOTSUPP);
		KUNIT_EXPECT_NOT_NULL(test, why);
	}
	KUNIT_ASSERT_EQ(test, refs_wrec_new_file(&v7, &in, old, 4096, &olen),
			0);
	/* the data table's summary flags: EFS (F-REC-057 0x40000000) */
	KUNIT_ASSERT_EQ(test, refs_node_embedded(&pg, old, olen, 0, 0), 0);
	for (i = 0; i < pg.nrows; i++) {
		refs_page_row(&pg, i, &r);
		if (r.flags == REFS_ROW_FLAG_EMBEDDED)
			break;
	}
	KUNIT_ASSERT_TRUE(test, i < pg.nrows);
	ih = (u32)(r.val - old);
	refs_put_le32(old + ih + REFS_IROOT_MIN_FIXED + 0x28, 0x40000001);
	why = NULL;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	KUNIT_EXPECT_TRUE(test, why && !strcmp(why, "EFS encryption"));
	/* a multi-level 0x1A0 table (its level byte, F-BTREE-028) */
	refs_put_le32(old + ih + REFS_IROOT_MIN_FIXED + 0x28, 0x1);
	refs_put_le64(old + ih + REFS_IROOT_PAGES_BELOW_OFF, 1);
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	KUNIT_EXPECT_TRUE(test, why && !strcmp(why, "a multi-level stream table"));
	refs_put_le64(old + ih + REFS_IROOT_PAGES_BELOW_OFF, 0);
	/* rows below the record and no reader */
	refs_put_le64(old + REFS_IROOT_PAGES_BELOW_OFF, 1);
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	refs_put_le64(old + REFS_IROOT_PAGES_BELOW_OFF, 0);
	/* a file record on a directory row: the rows of a file */
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						true, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	/*
	 * the record as it is converts, also at 64 KiB clusters (F-WR-129,
	 * 2026-12-11), on 4Kn at 4 KiB clusters (F-WR-129 "4Kn", 2026-12-13)
	 * and on 4Kn at 64 KiB clusters (F-WR-129 "4Kn at 64 KiB clusters",
	 * 2026-12-14)
	 */
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	v14.cluster_size = 65536;
	v14.page_size = 65536;
	v14.clusters_per_page = 1;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	v14.sector_size = 4096;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	/* other cluster sizes stay refused */
	v14.cluster_size = 16384;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	vbr(&v14, 14);
	v14.flags = 0x26;
	v14.sector_size = 4096;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	/* other sector sizes stay refused */
	v14.sector_size = 1024;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	/*
	 * the fifth path (F-WR-126 G-10): the same 3.7 record on a 3.14 volume
	 * of 3.4 origin (flags 0x06) is one Server 2022 converted; Q-120
	 * states every such file and folder record converted by the 3.7 to
	 * 3.14 rule, so the verdict and the bytes are those of a 3.7 source
	 * (flags 0x26), for a file, a user folder and the root folder
	 */
	{
		static const u8 nm[8] = { 'r', 0, 'o', 0, 'o', 0, 't', 0 };
		struct refs_wrec_new din = { .holder = REFS_PAGE_ROOT_DIR_ID,
					     .parent = REFS_PAGE_ROOT_DIR_ID,
					     .time = T_TIME, .sd_hash = 1,
					     .name = nm, .name_units = 4 };
		static const u64 holders[] = { T_HOLDER, REFS_PAGE_ROOT_DIR_ID };
		u8 *o2 = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
		u8 *d37 = kunit_kzalloc(test, 4096, GFP_KERNEL);
		struct refs_vbr v14x;
		u32 dlen, dout;

		KUNIT_ASSERT_NOT_NULL(test, o2);
		KUNIT_ASSERT_NOT_NULL(test, d37);
		vbr(&v14, 14);
		vbr(&v14x, 14);
		v14x.flags = 0x26;
		KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&v7, &din, d37, 4096,
							&dlen), 0);
		KUNIT_ASSERT_EQ(test, refs_le32(d37 + 0x0C), 0x1D0u);
		for (i = 0; i < 2 * ARRAY_SIZE(holders); i++) {
			bool dir = i >= ARRAY_SIZE(holders);
			const u8 *src = dir ? d37 : old;
			u32 slen = dir ? dlen : olen;
			u64 h = holders[i % ARRAY_SIZE(holders)];
			const char *why2 = NULL;
			u16 f2 = flags;
			int r1, r2;

			why = NULL;
			r1 = refs_wconv_record(&v14, NULL, NULL, src, slen, dir,
					       h, out, REFS_WCONV_MAX, &len,
					       &flags, &why);
			r2 = refs_wconv_record(&v14x, NULL, NULL, src, slen,
					       dir, h, o2, REFS_WCONV_MAX,
					       &dout, &f2, &why2);
			KUNIT_EXPECT_EQ(test, r1, r2);
			KUNIT_EXPECT_TRUE(test, !why || !strstr(why, "G-10"));
			KUNIT_EXPECT_TRUE(test, (!why && !why2) ||
					  (why && why2 && !strcmp(why, why2)));
			if (!r1 && !r2) {
				KUNIT_EXPECT_EQ(test, dout, len);
				KUNIT_EXPECT_MEMEQ(test, o2, out, len);
			}
		}
		/* the file record converts there (it did on 0x26 above) */
		why = NULL;
		KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old,
							olen, false, T_HOLDER,
							out, REFS_WCONV_MAX,
							&len, &flags, &why), 0);
	}
}

/* F-WR-129 "Not covered": refused before anything is built */
static void wconv_refused(struct kunit *test)
{
	static const u32 attrs[] = { 0x400, 0x4000, 0x8000, 0x40000 };
	struct refs_vbr v34, v14, v7;
	u8 *old = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *out = kunit_kzalloc(test, REFS_WCONV_MAX, GFP_KERNEL);
	const char *why;
	u32 olen, len, i;
	u16 flags = 0;

	KUNIT_ASSERT_TRUE(test, old && out);
	vbr(&v34, 4);
	vbr(&v14, 14);
	for (i = 0; i < ARRAY_SIZE(attrs); i++) {
		olen = file34(test, &v34, 0x20 | attrs[i], 0x1, false, old);
		why = NULL;
		KUNIT_EXPECT_EQ(test,
				refs_wconv_record(&v14, NULL, NULL, old, olen,
						  false, T_HOLDER, out,
						  REFS_WCONV_MAX, &len, &flags,
						  &why), -EOPNOTSUPP);
		KUNIT_EXPECT_NOT_NULL(test, why);
	}
	/* an encrypted data attribute (F-REC-057 0x40000000) */
	olen = file34(test, &v34, 0x20, 0x40000001, false, old);
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	/* a reparse tag in the standard information */
	olen = file34(test, &v34, 0x20, 0x1, false, old);
	refs_put_le32(old + REFS_WREC_SI0 + REFS_WREC_SI_REPARSE, 0xA000000C);
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	/* rows in a page below and no reader: refused */
	olen = file34(test, &v34, 0x20, 0x1, false, old);
	refs_put_le64(old + REFS_IROOT_PAGES_BELOW_OFF, 1);
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	/*
	 * 64 KiB clusters: 3.4 to 3.14 and to 3.7 convert (F-WR-129, the
	 * 3.4 to 3.7 pair c3437 of 2026-12-13), 64 KiB on 4Kn is not covered;
	 * 4 KiB clusters on 4Kn convert to 3.7 and 3.14 (F-WR-129 "4Kn")
	 */
	olen = file34(test, &v34, 0x20, 0x1, false, old);
	v14.cluster_size = 65536;
	v14.page_size = 65536;
	v14.clusters_per_page = 1;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	v14.sector_size = 4096;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	/* other cluster sizes stay refused */
	v14.cluster_size = 16384;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
	vbr(&v14, 14);
	v14.sector_size = 4096;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	vbr(&v7, 7);
	v7.sector_size = 4096;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v7, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	vbr(&v14, 14);
	vbr(&v7, 7);
	v7.cluster_size = 65536;
	v7.page_size = 65536;
	v7.clusters_per_page = 1;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v7, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	KUNIT_EXPECT_EQ(test, len, 800u);
	KUNIT_EXPECT_EQ(test, flags, 0x1);
	/* 4Kn at 64 KiB clusters (F-WR-129, 2026-12-14: 3.4 to 3.7 too) */
	v7.sector_size = 4096;
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v7, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), 0);
	KUNIT_EXPECT_EQ(test, len, 800u);
	/* the volume's own form needs nothing; another version's is refused */
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v34, NULL, NULL, old, olen,
						false, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wconv_record(&v14, NULL, NULL, old, olen,
						true, T_HOLDER, out,
						REFS_WCONV_MAX, &len, &flags,
						&why), -EOPNOTSUPP);
}

static void wconv_kind(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x1E0, false), REFS_WCONV_NONE);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x180, false), REFS_WCONV_FROM34);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x190, true), REFS_WCONV_FROM34);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x110, false), REFS_WCONV_FROM34);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x170, true), REFS_WCONV_FROM34);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x1C0, false), REFS_WCONV_FROM37);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x1D0, true), REFS_WCONV_FROM37);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(7, 0x1C0, false), REFS_WCONV_NONE);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(7, 0x180, false), REFS_WCONV_FROM34);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(4, 0x180, false), REFS_WCONV_NONE);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(4, 0x110, false), REFS_WCONV_OTHER);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(14, 0x190, false), REFS_WCONV_OTHER);
	KUNIT_EXPECT_EQ(test, refs_wconv_kind(7, 0x1E0, false), REFS_WCONV_OTHER);
}

/* The tree writer's last check (FR-006) */
static void wconv_old_row(struct kunit *test)
{
	u8 key[8] = { 0x30, 0, 1, 0, 'a', 0 }, val[0xC0] = {};

	refs_put_le32(val, 0xA8);
	refs_put_le32(val + 0x0C, 0x180);
	KUNIT_EXPECT_TRUE(test, refs_wconv_old_row(14, key, 6, val, sizeof(val)));
	KUNIT_EXPECT_TRUE(test, refs_wconv_old_row(7, key, 6, val, sizeof(val)));
	KUNIT_EXPECT_FALSE(test, refs_wconv_old_row(4, key, 6, val, sizeof(val)));
	refs_put_le32(val + 0x0C, 0x1E0);
	KUNIT_EXPECT_FALSE(test, refs_wconv_old_row(14, key, 6, val, sizeof(val)));
	/* a directory's own row */
	key[0] = 0x10;
	refs_put_le32(val + 0x0C, 0x190);
	KUNIT_EXPECT_TRUE(test, refs_wconv_old_row(14, key, 2, val, sizeof(val)));
	/* a reference row (sub-type 2) holds no record */
	key[0] = 0x30;
	key[2] = 2;
	KUNIT_EXPECT_FALSE(test, refs_wconv_old_row(14, key, 6, val, sizeof(val)));
	/* not a record root (no index header at 0xA8) */
	key[2] = 1;
	refs_put_le32(val, 0x30);
	KUNIT_EXPECT_FALSE(test, refs_wconv_old_row(14, key, 6, val, sizeof(val)));
}

static struct kunit_case refs_wconv_test_cases[] = {
	KUNIT_CASE(wconv_kind),
	KUNIT_CASE(wconv_file_314),
	KUNIT_CASE(wconv_file_37),
	KUNIT_CASE(wconv_not_sparse),
	KUNIT_CASE(wconv_stream),
	KUNIT_CASE(wconv_dir),
	KUNIT_CASE(wconv_from37),
	KUNIT_CASE(wconv_refused37),
	KUNIT_CASE(wconv_refused),
	KUNIT_CASE(wconv_old_row),
	{}
};

static struct kunit_suite refs_wconv_test_suite = {
	.name = "refs_wconv",
	.test_cases = refs_wconv_test_cases,
};

kunit_test_suite(refs_wconv_test_suite);
