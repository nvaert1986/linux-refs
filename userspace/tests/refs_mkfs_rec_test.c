// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_rec_test.c - the rows of the root directory (object 0x600) and
 * the system directory (object 0x520) of a fresh volume (spec 040 part G,
 * F-WR-037, F-WR-043, F-WR-069, F-WR-072, F-WR-095, F-WR-106, F-WR-110):
 * every value is parsed back with the reader (refs_node_embedded()) and its
 * sizes, flags, standard information, index root +0x16, attribute rows and
 * the key order are checked against the values of the facts, typed here
 * again. Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_mkfs_rec.h"
#include "refs_ns.h"
#include "refs_page.h"
#include "refs_upcase.h"
#include "refs_util.h"
#include "tests/refs_build.h"

#define FT		0x01DD80D5E8D983F4ULL
#define NLAY		6

static const struct refs_bparams lay[NLAY] = {
	{ 4, 4096, 8192 }, { 7, 4096, 8192 }, { 14, 4096, 8192 },
	{ 4, 65536, 512 }, { 7, 65536, 512 }, { 14, 65536, 512 },
};

static void open_vbr(struct kunit *test, unsigned int l, struct refs_vbr *v)
{
	u8 sec[REFS_VBR_SECTOR_SIZE];

	rb_vbr(sec, &lay[l]);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), rb_bytes(&lay[l]),
					     false, v), 0);
}

static struct refs_page *emb(struct kunit *test, const u8 *val, u32 len)
{
	struct refs_page *pg = refs_zalloc(sizeof(*pg));

	KUNIT_ASSERT_NOT_NULL(test, pg);
	KUNIT_ASSERT_EQ(test, refs_node_embedded(pg, val, len, 0, 0), 0);
	return pg;
}

static u16 *upcase_table(void)
{
	u16 *u = refs_alloc(REFS_UPCASE_ENTRIES * sizeof(*u));
	u32 i;

	for (i = 0; u && i < REFS_UPCASE_ENTRIES; i++)
		u[i] = i >= 'a' && i <= 'z' ? i - 0x20 : i;
	return u;
}

/*
 * The standard information of a record (F-REC-009 to F-REC-026, F-WR-110):
 * reference (@hash, 1), or (0, 0) for none; index root +0x14 = 2 and +0x16
 * = @r16
 */
static void check_std(struct kunit *test, const u8 *val, u32 attr, u32 hash,
		      u64 number, u16 r16)
{
	const u8 *s = val + 0x28;
	int i;

	for (i = 0; i < 4; i++)
		KUNIT_EXPECT_EQ(test, refs_le64(s + 8 * i), FT);
	KUNIT_EXPECT_EQ(test, refs_le32(s + 0x20), attr);
	KUNIT_EXPECT_EQ(test, refs_le32(s + 0x24), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(s + 0x28), hash);
	KUNIT_EXPECT_EQ(test, refs_le32(s + 0x2C), hash ? 1 : 0);
	KUNIT_EXPECT_EQ(test, refs_le64(s + 0x30), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(s + 0x38), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(s + 0x58), number);
	KUNIT_EXPECT_EQ(test, refs_le32(s + 0x70), 1);
	KUNIT_EXPECT_EQ(test, refs_le64(s + 0x78), 0);
	for (i = 0x40; i < 0x80; i++)
		if (s[i] && i != 0x58 && i != 0x59 && i != 0x70)
			break;
	KUNIT_EXPECT_EQ(test, i, 0x80);
	/* index root: +0x14 = 2, +0x16 (F-BTREE-065, F-WR-037) */
	KUNIT_EXPECT_EQ(test, refs_le16(val + 0x14), 2);
	KUNIT_EXPECT_EQ(test, refs_le16(val + 0x16), r16);
}

static bool key_is(const struct refs_row *r, const u8 *k, u32 n)
{
	return r->key_len == n && !memcmp(r->key, k, n);
}

/* Logical key of an attribute row: after the 8-byte prefix, which is checked */
static const u8 *attr_lk(struct kunit *test, const struct refs_row *r,
			 u32 *lk_len)
{
	KUNIT_ASSERT_TRUE(test, r->key_len >= 8);
	KUNIT_EXPECT_EQ(test, refs_le32(r->key), r->val_len);
	KUNIT_EXPECT_EQ(test, refs_le32(r->key + 4), 0);
	*lk_len = r->key_len - 8;
	return r->key + 8;
}

static const u8 i30_start[] = {
	0x30, 0x00, 0x00, 0x00, 0x40, 0x02, 0x01, 0x00, 0x16, 0x00, 0x00, 0x00,
	0x10, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00,
};

/* A directory's own record: two attribute rows, the name and `$I30` */
static void check_dir_record(struct kunit *test, const struct refs_vbr *v,
			     u64 obj, const struct refs_row *own, bool integrity)
{
	struct refs_page *pg;
	struct refs_row r;
	u32 minor = v->minor, schema = minor == 4 ? 0x190 : minor == 7 ? 0x1D0 : 0x1F0;
	u32 lk_len, i;
	const u8 *lk;
	/* F-WR-110: `.` and `File System Metadata`, both with parent 0x600 */
	const char *name = obj == 0x600 ? "." : "File System Metadata";
	u32 n = strlen(name);

	KUNIT_EXPECT_EQ(test, own->val_len, obj == 0x600 ?
			refs_mkfs_rootdir_size(minor) : refs_mkfs_sysdir_size(minor));
	pg = emb(test, own->val, own->val_len);
	KUNIT_EXPECT_EQ(test, pg->schema, schema);
	KUNIT_EXPECT_EQ(test, pg->nrows, 2);
	KUNIT_EXPECT_EQ(test, pg->tree_rows, 2);
	KUNIT_EXPECT_EQ(test, pg->pages_below, 0);
	KUNIT_EXPECT_EQ(test, pg->level, 0);
	KUNIT_EXPECT_EQ(test, pg->node_flags, 2);
	KUNIT_EXPECT_EQ(test, pg->ihdr, 0xA8);
	check_std(test, own->val, obj == 0x600 ? refs_mkfs_rootdir_attr(integrity) : 0,
		  obj == 0x600 ? 0xC1C574AC : 0x20902505,
		  minor == 14 ? 0 : obj == 0x600 ? 1 : 0x500, 0);
	/* row 0: the name attribute, row 1: `$I30` (F-WR-043) */
	refs_page_row(pg, 0, &r);
	lk = attr_lk(test, &r, &lk_len);
	KUNIT_EXPECT_EQ(test, r.flags, 0);
	if (minor == 4) {
		static const u8 want[6] = { 0x38, 0, 0, 0, 0, 0 };

		const u8 *d = r.val + 12;

		KUNIT_EXPECT_EQ(test, lk_len, 6);
		KUNIT_EXPECT_EQ(test, memcmp(lk, want, 6), 0);
		/* 100 bytes for `.`, 140 for `File System Metadata` */
		KUNIT_EXPECT_EQ(test, r.val_len, obj == 0x600 ? 100 : 140);
		KUNIT_EXPECT_EQ(test, refs_le32(r.val), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(r.val + 4), 0x52 + 2 * n);
		KUNIT_EXPECT_EQ(test, refs_le32(r.val + 8), 0x1000C);
		KUNIT_EXPECT_EQ(test, refs_le64(d), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(d + 8), 0x600);
		/* F-WR-110: u16 name length, +0x4E u16 0x30, +0x50 u16 2 */
		KUNIT_EXPECT_EQ(test, refs_le16(d + 0x48), n);
		KUNIT_EXPECT_EQ(test, refs_le32(d + 0x4A), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(d + 0x4E), 0x30);
		KUNIT_EXPECT_EQ(test, refs_le16(d + 0x50), 2);
		for (i = 0; i < n; i++)
			KUNIT_EXPECT_EQ(test, refs_le16(d + 0x52 + 2 * i), (u8)name[i]);
		/* the leftover bytes are free: zeros */
		for (i = 0x10; i < 0x48; i++)
			KUNIT_EXPECT_EQ(test, d[i], 0);
		for (i = 0x52 + 2 * n; i + 12 < r.val_len; i++)
			KUNIT_EXPECT_EQ(test, d[i], 0);
	} else {
		/* the value is the key without its first 8 bytes (F-BTREE-067) */
		KUNIT_EXPECT_EQ(test, r.val_len, lk_len);
		KUNIT_EXPECT_EQ(test, memcmp(lk, r.val, lk_len), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(lk), 2);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 2), 0x8000);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 4), 0x39);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 6), 0x0D);
		KUNIT_EXPECT_EQ(test, refs_le64(lk + 8), 0x600);
		KUNIT_EXPECT_EQ(test, refs_le64(lk + 16), 0);
		/* 26 and 64 bytes */
		KUNIT_EXPECT_EQ(test, lk_len, obj == 0x600 ? 26 : 64);
		for (i = 0; i < n; i++)
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 24 + 2 * i), (u8)name[i]);
	}
	refs_page_row(pg, 1, &r);
	lk = attr_lk(test, &r, &lk_len);
	KUNIT_EXPECT_EQ(test, r.flags, 0);
	/* 148 bytes on 3.4, 140 on 3.7 and 3.14 (F-WR-043) */
	KUNIT_EXPECT_EQ(test, r.val_len, minor == 4 ? 148 : 140);
	KUNIT_EXPECT_EQ(test, refs_le32(r.val), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(r.val + 4), 128);
	KUNIT_EXPECT_EQ(test, refs_le32(r.val + 8), 0x0C);
	KUNIT_EXPECT_EQ(test, memcmp(r.val + 12, i30_start, sizeof(i30_start)), 0);
	for (i = 12 + sizeof(i30_start); i < r.val_len; i++)
		KUNIT_EXPECT_EQ(test, r.val[i], 0);
	if (minor == 4) {
		KUNIT_EXPECT_EQ(test, lk_len, 12);
		KUNIT_EXPECT_EQ(test, refs_le16(lk), 0x90);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 2), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 4), '$');
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 6), 'I');
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 8), '3');
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 10), '0');
	} else {
		KUNIT_EXPECT_EQ(test, lk_len, 16);
		KUNIT_EXPECT_EQ(test, refs_le16(lk), 2);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 2), 0x8000);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 4), 0x90);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 6), 5);
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 8), '$');
		KUNIT_EXPECT_EQ(test, refs_le16(lk + 14), '0');
	}
	refs_page_put(pg);
}

/* The record of a system file and its attribute rows (F-WR-037) */
static void check_sysfile(struct kunit *test, const struct refs_vbr *v,
			  const struct refs_row *nm, const char *name,
			  u64 own_number, u32 nrows)
{
	struct refs_page *pg;
	struct refs_row r;
	u32 minor = v->minor;
	u32 lk_len;
	const u8 *lk;
	bool sds = !strcmp(name, "Security Descriptor Stream");
	u16 r16 = v->cluster_size == 4096 ? 1 : 2;

	KUNIT_EXPECT_EQ(test, nm->val_len, minor == 4 ? 640 : 800);
	KUNIT_EXPECT_EQ(test, nm->flags, minor == 4 ? 0 : 1);
	pg = emb(test, nm->val, nm->val_len);
	KUNIT_EXPECT_EQ(test, pg->schema, minor == 4 ? 0x180 : 0x1C0);
	KUNIT_EXPECT_EQ(test, pg->nrows, nrows);
	KUNIT_EXPECT_EQ(test, pg->node_flags, 2);
	/*
	 * F-WR-037: reference (0x20902505, 1), none on `Security Descriptor
	 * Stream`; +0x16 1 / 2 on it, and on the others on 3.7
	 */
	check_std(test, nm->val, 0x20, sds ? 0 : 0x20902505, own_number,
		  sds || minor == 7 ? r16 : 0);
	if (sds) {
		struct refs_row d;
		struct refs_page *st;

		if (minor == 4) {
			refs_page_row(pg, 0, &d);
			lk = attr_lk(test, &d, &lk_len);
			KUNIT_EXPECT_EQ(test, lk_len, 6);
			KUNIT_EXPECT_EQ(test, refs_le16(lk), 0x80);
			KUNIT_EXPECT_EQ(test, d.flags, 0);
		} else {
			/* the stream set header row, then the data row */
			refs_page_row(pg, 0, &r);
			lk = attr_lk(test, &r, &lk_len);
			KUNIT_EXPECT_EQ(test, lk_len, 32);
			KUNIT_EXPECT_EQ(test, refs_le64(lk + 8), 8);
			KUNIT_EXPECT_EQ(test, refs_le64(lk + 16), 8);
			KUNIT_EXPECT_EQ(test, refs_le64(lk + 24), 1);
			KUNIT_EXPECT_EQ(test, r.val_len, 40);
			KUNIT_EXPECT_EQ(test, refs_le64(r.val), 0x1001);
			KUNIT_EXPECT_EQ(test, refs_le64(r.val + 8), 1);
			KUNIT_EXPECT_EQ(test, r.flags, 0);
			refs_page_row(pg, 1, &d);
			lk = attr_lk(test, &d, &lk_len);
			KUNIT_EXPECT_EQ(test, lk_len, 32);
			KUNIT_EXPECT_EQ(test, refs_le64(lk + 8), 0x1000);
			KUNIT_EXPECT_EQ(test, refs_le64(lk + 16), 8);
			KUNIT_EXPECT_EQ(test, refs_le64(lk + 24), 0);
			KUNIT_EXPECT_EQ(test, d.flags, 1);
		}
		/* the empty data stream table: 376 bytes, no rows, flags 0x06 */
		KUNIT_EXPECT_EQ(test, d.val_len, 376);
		st = emb(test, d.val, d.val_len);
		KUNIT_EXPECT_EQ(test, st->schema, 0x1A0);
		KUNIT_EXPECT_EQ(test, st->nrows, 0);
		KUNIT_EXPECT_EQ(test, st->node_flags, 6);
		KUNIT_EXPECT_EQ(test, st->ihdr, 0x88);
		KUNIT_EXPECT_EQ(test, refs_le32(d.val + st->ihdr + 8), 200);
		KUNIT_EXPECT_EQ(test, refs_le16(d.val + 0x14), 2);
		KUNIT_EXPECT_EQ(test, refs_le16(d.val + 0x16), r16);
		KUNIT_EXPECT_EQ(test, refs_le16(d.val + 0x95), 6);
		if (minor == 4) {
			KUNIT_EXPECT_EQ(test, refs_le32(d.val + 0x28), 1);
		} else {
			KUNIT_EXPECT_EQ(test, refs_le32(d.val + 0x28 + 4), 0x28);
			KUNIT_EXPECT_EQ(test, refs_le32(d.val + 0x28 + 0x28), 1);
		}
		refs_page_put(st);
	} else if (!strcmp(name, "Reparse Index")) {
		refs_page_row(pg, 0, &r);
		lk = attr_lk(test, &r, &lk_len);
		KUNIT_EXPECT_EQ(test, r.flags, 0);
		KUNIT_EXPECT_EQ(test, r.val_len, minor == 4 ? 68 : 60);
		KUNIT_EXPECT_EQ(test, refs_le32(r.val), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(r.val + 4), 0x30);
		KUNIT_EXPECT_EQ(test, refs_le16(r.val + 8), 0x0C);
		KUNIT_EXPECT_EQ(test, refs_le32(r.val + 0x0C), 0);
		if (minor == 4) {
			KUNIT_EXPECT_EQ(test, lk_len, 8);
			KUNIT_EXPECT_EQ(test, refs_le16(lk), 0xB0);
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 2), 0);
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 4), '$');
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 6), 'R');
		} else {
			KUNIT_EXPECT_EQ(test, lk_len, 12);
			KUNIT_EXPECT_EQ(test, refs_le16(lk), 2);
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 2), 0x8000);
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 4), 0xB0);
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 6), 5);
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 8), '$');
			KUNIT_EXPECT_EQ(test, refs_le16(lk + 10), 'R');
		}
	}
	refs_page_put(pg);
}

static void check_id_row(struct kunit *test, const struct refs_row *r,
			 u64 number, const char *name)
{
	u8 key[24] = { 0x20, 0, 0, 0x80 };
	u32 nb = 2 * strlen(name), i;

	refs_put_le64(key + 8, number);
	KUNIT_EXPECT_TRUE(test, key_is(r, key, sizeof(key)));
	KUNIT_EXPECT_EQ(test, r->flags, 0);
	KUNIT_EXPECT_EQ(test, r->val_len, (12 + nb + 7) & ~7U);
	KUNIT_EXPECT_EQ(test, refs_le64(r->val), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(r->val + 8), 0x0C);
	KUNIT_EXPECT_EQ(test, refs_le16(r->val + 10), nb);
	for (i = 0; i < nb / 2; i++)
		KUNIT_EXPECT_EQ(test, refs_le16(r->val + 12 + 2 * i), (u8)name[i]);
	for (i = 12 + nb; i < r->val_len; i++)
		KUNIT_EXPECT_EQ(test, r->val[i], 0);
}

static void check_name_row(struct kunit *test, const struct refs_row *r,
			   const char *name)
{
	u32 n = strlen(name), i;

	KUNIT_EXPECT_EQ(test, r->key_len, 4 + 2 * n);
	KUNIT_EXPECT_EQ(test, refs_le16(r->key), 0x30);
	KUNIT_EXPECT_EQ(test, refs_le16(r->key + 2), 1);
	for (i = 0; i < n; i++)
		KUNIT_EXPECT_EQ(test, refs_le16(r->key + 4 + 2 * i), (u8)name[i]);
}

static void rows_all_layouts(struct kunit *test)
{
	static const char * const names[3] = {
		"Reparse Index", "Security Descriptor Stream", "Volume Direct IO File" };
	static const u64 ids[3] = { 0x100, 0x200, 0x400 };
	static const char * const idnames[3] = {
		"Volume Direct IO File", "Security Descriptor Stream", "Reparse Index" };
	static const u64 own[3] = { 0x100, 0x200, 0x400 };
	u16 *up = upcase_table();
	unsigned int l, o, integ;

	KUNIT_ASSERT_NOT_NULL(test, up);
	for (l = 0; l < NLAY; l++) {
		struct refs_vbr v;

		open_vbr(test, l, &v);
		for (integ = 0; integ < 2; integ++) {
			for (o = 0; o < 2; o++) {
				struct refs_mkfs_rec_in in = { .v = &v, .filetime = FT,
							       .integrity = integ };
				struct refs_mkfs_recrows rr;
				u64 obj = o ? 0x520 : 0x600;
				u32 want = o && v.minor != 14 ? 7 : 1, i;
				u8 k10[4] = { 0x10 };

				KUNIT_ASSERT_EQ(test, refs_mkfs_rec_rows(&in, obj, &rr), 0);
				KUNIT_ASSERT_EQ(test, rr.n, want);
				KUNIT_EXPECT_TRUE(test, key_is(&rr.rows[0], k10, 4));
				/* the table root's +0x16 (F-WR-037) */
				KUNIT_EXPECT_EQ(test, refs_mkfs_rec_table16(&v, obj, false),
						o && v.minor != 14 ?
						(v.cluster_size == 4096 ? 1 : 2) : 0);
				KUNIT_EXPECT_EQ(test, rr.rows[0].flags, v.minor == 4 ? 0 : 1);
				check_dir_record(test, &v, obj, &rr.rows[0], integ);
				/* the rows are in the key order of the table */
				for (i = 1; i < rr.n; i++) {
					const struct refs_row *p = &rr.rows[i - 1];
					const struct refs_row *q = &rr.rows[i];
					int res = 0, ret;

					ret = refs_ns_key_cmp(up, p->key, p->key_len, q->key,
							      q->key_len, &res);
					KUNIT_EXPECT_EQ(test, ret, 0);
					KUNIT_EXPECT_LT(test, res, 0);
				}
				for (i = 0; want == 7 && i < 3; i++) {
					check_id_row(test, &rr.rows[1 + i], ids[i],
						     idnames[i]);
					check_name_row(test, &rr.rows[4 + i], names[i]);
				}
				if (want == 7) {
					/* the file numbers of the ID rows and the records */
					check_sysfile(test, &v, &rr.rows[4], names[0], own[2], 1);
					check_sysfile(test, &v, &rr.rows[5], names[1], own[1],
						      v.minor == 4 ? 1 : 2);
					check_sysfile(test, &v, &rr.rows[6], names[2], own[0], 0);
				}
				refs_mkfs_rec_free(&rr);
				KUNIT_EXPECT_EQ(test, rr.n, 0);
				KUNIT_EXPECT_NULL(test, rr.mem);
			}
		}
	}
	refs_free(up);
}

static void bad_arguments(struct kunit *test)
{
	struct refs_vbr v;
	struct refs_mkfs_rec_in in = { .v = &v, .filetime = FT };
	struct refs_mkfs_recrows rr;

	open_vbr(test, 0, &v);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rec_rows(&in, 0x601, &rr), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rec_rows(NULL, 0x600, &rr), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rec_rows(&in, 0x600, NULL), -EINVAL);
	in.v = NULL;
	KUNIT_EXPECT_EQ(test, refs_mkfs_rec_rows(&in, 0x600, &rr), -EINVAL);
	v.minor = 8;
	in.v = &v;
	KUNIT_EXPECT_EQ(test, refs_mkfs_rec_rows(&in, 0x600, &rr), -EINVAL);
	refs_mkfs_rec_free(NULL);
}

static struct kunit_case refs_mkfs_rec_test_cases[] = {
	KUNIT_CASE(rows_all_layouts),
	KUNIT_CASE(bad_arguments),
	{}
};

static struct kunit_suite refs_mkfs_rec_test_suite = {
	.name = "refs_mkfs_rec",
	.test_cases = refs_mkfs_rec_test_cases,
};

kunit_test_suite(refs_mkfs_rec_test_suite);
