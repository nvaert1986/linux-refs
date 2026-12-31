// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_v1x_test.c - KUnit tests for the ReFS 1.x metadata layer (spec 016
 * T002, T003; docs/format/v1x-differences.md F-V1X-004 to F-V1X-011,
 * F-V1X-028, F-V1X-030 to F-V1X-035): hand-made 16 KiB pages, page
 * references, superblocks and checkpoints, and every refusal. Test data
 * is invented.
 */
#include <kunit/test.h>

#include "../refs_ckpt.h"
#include "../refs_crc.h"
#include "../refs_le.h"
#include "../refs_obj.h"
#include "../refs_page.h"
#include "../refs_ns.h"
#include "../refs_stream.h"
#include "../refs_supb.h"
#include "../refs_util.h"
#include "../refs_volume.h"
#include "refs_build.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define TID		0x701
#define BLK		0x123
#define NBLOCKS		8192		/* a 128 MiB volume */

/* The geometry refs_vbr_parse() gives a 1.2 volume of NBLOCKS blocks */
static void geom(struct refs_vbr *v, u8 minor)
{
	memset(v, 0, sizeof(*v));
	v->v1x = true;
	v->major = 1;
	v->minor = minor;
	v->sector_size = 512;
	v->cluster_size = 65536;
	v->sectors = (u64)NBLOCKS * BS / 512;
	v->clusters = (u64)NBLOCKS * BS / 65536;
	v->exact_clusters = true;
	v->page_size = BS;
	v->v1x_blocks = NBLOCKS;
}

/* A 1.x page reference to @block with the CRC-64 of @page (F-V1X-006) */
static void put_ref(u8 *p, u64 block, const u8 *page, u32 len)
{
	memset(p, 0, REFS_V1X_REF_SIZE);
	rb_put64(p, block);
	p[REFS_V1X_REF_CSUM_TYPE_OFF] = REFS_CSUM_CRC64;
	p[REFS_V1X_REF_DIGEST_POS_OFF] = 8;
	rb_put32(p + REFS_V1X_REF_DIGEST_LEN_OFF, 8);
	if (page)
		rb_put64(p + REFS_V1X_REF_DIGEST_OFF, refs_crc64_nvme(page, len));
}

/* The self checksum of a superblock or checkpoint (F-V1X-006) */
static void seal(u8 *b, u32 ref_off, u64 block)
{
	u64 c;

	memset(b + ref_off, 0, REFS_V1X_REF_SIZE);
	c = refs_crc64_nvme(b, BS);
	put_ref(b + ref_off, block, NULL, 0);
	rb_put64(b + ref_off + REFS_V1X_REF_DIGEST_OFF, c);
}

/*
 * A tree page as F-V1X-005 and F-V1X-011 describe it: the 0x30-byte header,
 * at +0x30 an index root (root pages: fixed 0x28, selector, schema twice)
 * or the pointer 8, a 0x20-byte index header, @n rows of an 8-byte key
 * and a 16-byte value (row flags @rflags), the key index. Returns the
 * offset of the index header.
 */
static u32 make_page(u8 *pg, u64 block, u64 table, bool root, u32 schema,
		     u16 sel, u32 n, u16 rflags)
{
	u32 ih, pos, i;

	memset(pg, 0, BS);
	rb_put64(pg, block);
	rb_put64(pg + 0x08, 77);			/* a clock */
	rb_put64(pg + REFS_V1X_HDR_TABLE_OFF, table);
	pg[0x20] = 1;
	if (root) {
		u8 *ir = pg + REFS_V1X_HDR_SIZE;

		rb_put32(ir, 0x38);	/* a 16-byte table area, as F-V1X-011 */
		rb_put16(ir + 4, 0x28);
		rb_put16(ir + REFS_V1X_IROOT_SEL_OFF, sel);
		rb_put32(ir + REFS_IROOT_SCHEMA_OFF, schema);
		rb_put32(ir + REFS_V1X_IROOT_SCHEMA2_OFF, schema);
		rb_put64(ir + REFS_IROOT_ROW_COUNT_OFF, n);
		ih = REFS_V1X_HDR_SIZE + 0x38;
	} else {
		rb_put32(pg + REFS_V1X_HDR_SIZE, 8);
		ih = REFS_V1X_HDR_SIZE + 8;
	}
	pos = REFS_V1X_IHDR_SIZE;
	for (i = 0; i < n; i++) {
		u8 *r = pg + ih + pos;

		rb_put32(r, 0x28);
		rb_put16(r + 4, 0x10);
		rb_put16(r + 6, 8);
		rb_put16(r + 8, rflags);
		rb_put16(r + 10, 0x18);
		rb_put32(r + 12, 16);
		rb_put64(r + 0x10, 0x1000 + i);		/* the key */
		memset(r + 0x18, 0xA0 + i, 16);		/* the value */
		rb_put32(pg + ih + 0x400 + 4 * i, pos);
		pos += 0x28;
	}
	rb_put32(pg + ih, REFS_V1X_IHDR_SIZE);
	rb_put32(pg + ih + 4, pos);
	rb_put32(pg + ih + 8, BS - ih - 0x400 - 4 * n);
	pg[ih + REFS_IHDR_NODE_FLAGS_OFF] = root ? REFS_NODE_ROOT : 0;
	rb_put32(pg + ih + REFS_IHDR_KIDX_START_OFF, 0x400);
	rb_put32(pg + ih + REFS_IHDR_ROW_COUNT_OFF, n);
	rb_put32(pg + ih + REFS_V1X_IHDR_KIDX_END_OFF, 0x400 + 4 * n);
	return ih;
}

static int parse(struct kunit *test, u8 *data, u64 block, u64 table,
		 bool root)
{
	struct refs_page *pg = kunit_kzalloc(test, sizeof(*pg), GFP_KERNEL);
	u64 lcns[4] = { block };

	KUNIT_ASSERT_NOT_NULL(test, pg);
	pg->data = data;
	pg->size = BS;
	return refs_page_parse(pg, lcns, 0, table,
			       REFS_PAGE_V1X | (root ? REFS_PAGE_ROOT : 0));
}

/* Pages (T002; F-V1X-005, F-V1X-011, F-V1X-034) */
static void v1x_pages(struct kunit *test)
{
	u8 *d = kunit_kzalloc(test, BS, GFP_KERNEL);
	struct refs_page pg = {};
	struct refs_row row;
	u64 lcns[4] = { BLK };
	u32 ih;

	KUNIT_ASSERT_NOT_NULL(test, d);
	/* a root page of a directory table and a page below it */
	make_page(d, BLK, TID, true, 0x130, 1, 3, 0x8);
	pg.data = d;
	pg.size = BS;
	KUNIT_ASSERT_EQ(test, refs_page_parse(&pg, lcns, 0, TID,
					      REFS_PAGE_V1X | REFS_PAGE_ROOT),
			0);
	KUNIT_EXPECT_EQ(test, pg.schema, 0x130);
	KUNIT_EXPECT_EQ(test, pg.nrows, 3);
	refs_page_row(&pg, 2, &row);
	KUNIT_EXPECT_EQ(test, row.key_len, 8);
	KUNIT_EXPECT_EQ(test, refs_le64(row.key), 0x1002ULL);
	KUNIT_EXPECT_EQ(test, row.val_len, 16);
	KUNIT_EXPECT_EQ(test, row.val[15], 0xA2);
	KUNIT_EXPECT_EQ(test, row.flags, 0x8);
	make_page(d, BLK, TID, false, 0, 0, 2, 0);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false), 0);
	/* the selectors of F-V1X-034 */
	make_page(d, BLK, 2, true, 0xE030, 0, 1, 0);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, 2, true), 0);
	make_page(d, BLK, 0xE, true, 0xE010, 0xE010, 1, 0);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, 0xE, true), 0);
	/* not checked by the driver, so not here (F-V1X-030) */
	make_page(d, BLK, TID, false, 0, 0, 2, 0);
	d[0x2F] = 3;				/* failed writes */
	rb_put64(d + 0x08, 0);			/* the clock */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false), 0);

	/* refusals: header */
	make_page(d, BLK, TID, false, 0, 0, 2, 0);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK + 1, TID, false),
			-REFS_EFSCORRUPTED);		/* own block */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID + 1, false),
			-REFS_EFSCORRUPTED);		/* table ID */
	rb_put64(d + REFS_V1X_HDR_TABLE_HI_OFF, 1);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
	make_page(d, BLK, TID, false, 0, 0, 2, 0);
	rb_put32(d + REFS_V1X_HDR_SIZE, 0x10);	/* not 8 below the root */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
	rb_put32(d + REFS_V1X_HDR_SIZE, BS);	/* outside */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
	make_page(d, BLK, TID, false, 0, 0, 2, 0);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, true),
			-REFS_EFSCORRUPTED);		/* root flag */
	/* index root */
	make_page(d, BLK, TID, true, 0x130, 0, 1, 0);	/* selector */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, true), -EOPNOTSUPP);
	make_page(d, BLK, TID, true, 0xE050, 0, 1, 0);	/* no selector known */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, true), -EOPNOTSUPP);
	make_page(d, BLK, TID, true, 0x130, 1, 1, 0);
	rb_put32(d + REFS_V1X_HDR_SIZE + REFS_V1X_IROOT_SCHEMA2_OFF, 0x120);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, true),
			-REFS_EFSCORRUPTED);
	/* index header */
	ih = make_page(d, BLK, TID, false, 0, 0, 2, 0);
	rb_put32(d + ih, 0x18);			/* row area before 0x20 */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
	ih = make_page(d, BLK, TID, false, 0, 0, 2, 0);
	rb_put32(d + ih + REFS_V1X_IHDR_KIDX_END_OFF, 0x404);	/* < 2 rows */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
	ih = make_page(d, BLK, TID, false, 0, 0, 2, 0);
	rb_put32(d + ih + 0x400, 0x10020);	/* full u32 offsets (F-V1X-034) */
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
	make_page(d, BLK, TID, false, 0, 0, 2, REFS_ROW_FLAG_COMPACT);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);		/* no compact rows */
	/*
	 * A key index offset whose sum with the index header wraps in 32
	 * bits to 8, where a bare row header (size 0x10, nothing else; the
	 * unchecked clock field and zeros) lies outside the row area: refused
	 */
	ih = make_page(d, BLK, TID, false, 0, 0, 2, 0);
	rb_put32(d + 0x08, REFS_ROW_HDR_SIZE);
	rb_put32(d + ih + 0x400, (u32)(8 - ih));
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
	/* a key index offset at or past the end of the row area */
	ih = make_page(d, BLK, TID, false, 0, 0, 2, 0);
	rb_put32(d + ih + 0x400, 0x20 + 2 * 0x28);
	KUNIT_EXPECT_EQ(test, parse(test, d, BLK, TID, false),
			-REFS_EFSCORRUPTED);
}

/*
 * Pages below a record keep the ID of the folder the file was in when they
 * were written (F-V1X-045 (a)): with REFS_PAGE_ANY_DIR any folder's ID is
 * accepted, nothing else, and the rest of the page is checked as before
 */
static void v1x_old_folder_ids(struct kunit *test)
{
	static const struct { u64 hi, lo; int any, strict; } c[] = {
		{ 0, 0x704, 0, 0 },		/* the folder it is in */
		{ 0, 0x600, 0, -REFS_EFSCORRUPTED },
		{ 0, 0x701, 0, -REFS_EFSCORRUPTED },
		{ 0, 0x12345, 0, -REFS_EFSCORRUPTED },
		{ 0, 0x700, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
		{ 0, 0x601, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
		{ 0, 0x520, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
		{ 0, 0, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
		{ 1, 0x701, -REFS_EFSCORRUPTED, -REFS_EFSCORRUPTED },
	};
	u8 *d = kunit_kzalloc(test, BS, GFP_KERNEL);
	const unsigned int fl = REFS_PAGE_V1X | REFS_PAGE_ANY_DIR;
	struct refs_page pg = { .data = d, .size = BS };
	u64 lcns[4] = { BLK };
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, d);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		make_page(d, BLK, c[i].lo, false, 0, 0, 2, 0);
		rb_put64(d + REFS_V1X_HDR_TABLE_HI_OFF, c[i].hi);
		KUNIT_EXPECT_EQ_MSG(test, refs_page_parse(&pg, lcns, 0, 0x704, fl),
				    c[i].any, "case %u", i);
		KUNIT_EXPECT_EQ_MSG(test, refs_page_parse(&pg, lcns, 0, 0x704,
							  REFS_PAGE_V1X),
				    c[i].strict, "case %u", i);
	}
	make_page(d, BLK, 0x701, false, 0, 0, 2, 0);
	lcns[0] = BLK + 1;
	KUNIT_EXPECT_EQ(test, refs_page_parse(&pg, lcns, 0, 0x704, fl),
			-REFS_EFSCORRUPTED);
	lcns[0] = BLK;
	rb_put32(d + REFS_V1X_HDR_SIZE, 0x10);
	KUNIT_EXPECT_EQ(test, refs_page_parse(&pg, lcns, 0, 0x704, fl),
			-REFS_EFSCORRUPTED);
}

/* Page references (T002; F-V1X-006, F-V1X-030) */
static void v1x_refs(struct kunit *test)
{
	u8 *d = kunit_kzalloc(test, BS, GFP_KERNEL);
	u8 r[REFS_V1X_REF_SIZE];
	struct refs_pageref ref;

	KUNIT_ASSERT_NOT_NULL(test, d);
	make_page(d, BLK, TID, false, 0, 0, 2, 0);
	put_ref(r, BLK, d, BS);
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(r, sizeof(r), sizeof(r), 0,
						 &ref), 0);
	KUNIT_EXPECT_EQ(test, ref.lcn[0], (u64)BLK);
	KUNIT_EXPECT_EQ(test, ref.lcn[1], 0ULL);
	KUNIT_EXPECT_EQ(test, ref.csum_type, REFS_CSUM_CRC64);
	KUNIT_EXPECT_EQ(test, refs_pageref_verify(&ref, d, BS), 0);
	d[0x3000] ^= 1;
	KUNIT_EXPECT_EQ(test, refs_pageref_verify(&ref, d, BS),
			-REFS_EFSBADCRC);
	/* the u16 at +0x08 is not used (F-V1X-030) */
	r[8] = 1;
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(r, sizeof(r), sizeof(r), 0,
						 &ref), 0);
	r[8] = 0;
	r[REFS_V1X_REF_DIGEST_POS_OFF] = 4;
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(r, sizeof(r), sizeof(r), 0,
						 &ref), -EOPNOTSUPP);
	r[REFS_V1X_REF_DIGEST_POS_OFF] = 8;
	r[REFS_V1X_REF_CSUM_TYPE_OFF] = 3;
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(r, sizeof(r), sizeof(r), 0,
						 &ref), -EOPNOTSUPP);
	r[REFS_V1X_REF_CSUM_TYPE_OFF] = REFS_CSUM_CRC64;
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(r, sizeof(r), 0x10, 0, &ref),
			-REFS_EFSCORRUPTED);		/* digest outside */
	KUNIT_EXPECT_EQ(test, refs_pageref_parse(r, 0x10, sizeof(r), 0, &ref),
			-REFS_EFSCORRUPTED);		/* not all there */
}

/* A superblock at @block listing checkpoints @c0 and @c1 (F-V1X-007) */
static void make_supb(u8 *b, u64 block, u64 c0, u64 c1)
{
	memset(b, 0, BS);
	rb_put64(b, block);
	b[0x20] = 1;
	memset(b + REFS_V1X_SUPB_GUID_OFF, 0x5A, 16);
	rb_put64(b + 0x48, 1);
	rb_put32(b + REFS_V1X_SUPB_CKPT_LIST_OFF, 0xA0);
	rb_put32(b + REFS_V1X_SUPB_CKPT_COUNT_OFF, 2);
	rb_put32(b + REFS_V1X_SUPB_SELF_REF_OFF, 0xB0);
	rb_put32(b + REFS_V1X_SUPB_SELF_REF_LEN, REFS_V1X_REF_SIZE);
	rb_put64(b + 0xA0, c0);
	rb_put64(b + 0xA8, c1);
	seal(b, 0xB0, block);
}

/* Superblock (T003; F-V1X-007, F-V1X-031) */
static void v1x_supb(struct kunit *test)
{
	u8 *b = kunit_kzalloc(test, BS, GFP_KERNEL);
	struct refs_vbr v;
	struct refs_supb sb;

	KUNIT_ASSERT_NOT_NULL(test, b);
	geom(&v, 2);
	make_supb(b, 0x1E, 0x515, 0x3BA);
	KUNIT_ASSERT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb), 0);
	KUNIT_EXPECT_EQ(test, sb.ckpt_lcn[0], 0x515ULL);
	KUNIT_EXPECT_EQ(test, sb.ckpt_lcn[1], 0x3BAULL);
	KUNIT_EXPECT_EQ(test, sb.key, 1ULL);
	KUNIT_EXPECT_EQ(test, sb.guid[15], 0x5A);
	/* checkpoints from 0x1F to N - 3 (F-V1X-031) */
	make_supb(b, 0x1E, 0x1F, NBLOCKS - 3);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb), 0);

	/* refusals */
	make_supb(b, 0x1E, 0x515, 0x3BA);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, NBLOCKS - 2, &sb),
			-REFS_EFSCORRUPTED);		/* own block */
	b[0x100] ^= 1;
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb),
			-REFS_EFSBADCRC);
	make_supb(b, 0x1E, 0x1E, 0x3BA);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb),
			-REFS_EFSCORRUPTED);
	make_supb(b, 0x1E, 0x515, NBLOCKS - 2);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb),
			-REFS_EFSCORRUPTED);
	make_supb(b, 0x1E, 0x515, 0x3BA);
	b[0x20] = 0;
	seal(b, 0xB0, 0x1E);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb),
			-REFS_EFSCORRUPTED);
	make_supb(b, 0x1E, 0x515, 0x3BA);
	rb_put32(b + REFS_V1X_SUPB_CKPT_COUNT_OFF, 3);
	seal(b, 0xB0, 0x1E);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb),
			-REFS_EFSCORRUPTED);
	make_supb(b, 0x1E, 0x515, 0x3BA);
	rb_put32(b + REFS_V1X_SUPB_CKPT_LIST_OFF, 0x98);
	seal(b, 0xB0, 0x1E);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb),
			-REFS_EFSCORRUPTED);
	make_supb(b, 0x1E, 0x515, 0x3BA);
	rb_put32(b + REFS_V1X_SUPB_SELF_REF_LEN, 0x30);
	KUNIT_EXPECT_EQ(test, refs_supb_parse(b, &v, 0x1E, &sb),
			-REFS_EFSCORRUPTED);
}

/* The change journal state after two wraps (F-V1X-048 (c)) */
static const u64 ck_usn[4] = { 0x4029000, 0x6028600, 0x6000000, 0x2000000 };

/*
 * A checkpoint at @block (F-V1X-009): version 1.@minor, @nroots roots from
 * +0x98, 0x18 apart (block numbers 0x100 + i), the payload unless
 * @unclean, the self reference at +0x80
 */
static void make_ckpt(u8 *b, u64 block, u16 minor, u32 nroots, bool unclean)
{
	u32 i;

	memset(b, 0, BS);
	rb_put64(b, block);
	rb_put16(b + REFS_V1X_CKPT_MAJOR_OFF, 1);
	rb_put16(b + REFS_V1X_CKPT_MINOR_OFF, minor);
	rb_put32(b + REFS_V1X_CKPT_SELF_REF_OFF, 0x80);
	rb_put32(b + REFS_V1X_CKPT_REF_SIZE_OFF, REFS_V1X_REF_SIZE);
	rb_put64(b + REFS_V1X_CKPT_CLOCK_OFF, 10200);
	rb_put64(b + 0x08, 10200);
	if (!unclean) {
		rb_put32(b + REFS_V1X_CKPT_PAYLOAD_OFF, 0x200);
		rb_put32(b + REFS_V1X_CKPT_PAYLOAD_LEN, 0x20);
		for (i = 0; i < ARRAY_SIZE(ck_usn); i++)
			rb_put64(b + 0x200 + 8 * i, ck_usn[i]);
	}
	rb_put32(b + REFS_V1X_CKPT_ROOT_COUNT_OFF, nroots);
	for (i = 0; i < nroots; i++) {
		u32 off = 0x98 + 0x18 * i;

		rb_put32(b + REFS_V1X_CKPT_ROOT_LIST_OFF + 4 * i, off);
		put_ref(b + off, 0x100 + i, NULL, 0);
	}
	seal(b, 0x80, block);
}

/* Checkpoint (T003; F-V1X-009, F-V1X-010, F-V1X-028, F-V1X-032, F-V1X-040) */
static void v1x_ckpt(struct kunit *test)
{
	u8 *b = kunit_kzalloc(test, BS, GFP_KERNEL);
	struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
	struct refs_vbr v;

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_NOT_NULL(test, ck);
	geom(&v, 2);
	make_ckpt(b, 0x515, 2, 6, false);
	KUNIT_ASSERT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), 0);
	KUNIT_EXPECT_EQ(test, ck->clock, 10200ULL);
	KUNIT_EXPECT_EQ(test, ck->nroots, 6);
	KUNIT_EXPECT_PTR_EQ(test, ck->groots, &refs_global_roots_v1x[0]);
	KUNIT_EXPECT_EQ(test, ck->roots[REFS_V1X_ROOT_OBJ].lcn[0], 0x100ULL);
	KUNIT_EXPECT_EQ(test, ck->roots[REFS_V1X_ROOT_PARENT].lcn[0], 0x105ULL);
	KUNIT_EXPECT_FALSE(test, ck->unclean);
	KUNIT_EXPECT_TRUE(test, ck->have_usn);
	KUNIT_EXPECT_TRUE(test, !memcmp(ck->usn, ck_usn, sizeof(ck_usn)));
	KUNIT_EXPECT_EQ(test, refs_global_roots_v1x[0].table_id, 2ULL);
	KUNIT_EXPECT_EQ(test, refs_global_roots_v1x[4].schema, 0xE060);
	/* no payload: not shut down cleanly, still read (F-V1X-028) */
	make_ckpt(b, 0x515, 2, 6, true);
	KUNIT_ASSERT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), 0);
	KUNIT_EXPECT_TRUE(test, ck->unclean);
	KUNIT_EXPECT_FALSE(test, ck->have_usn);
	/* a 1.1 checkpoint on 1.2 and a 1.2 one on 1.1 (F-V1X-040) */
	make_ckpt(b, 0x515, 1, 6, false);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), 0);
	geom(&v, 1);
	make_ckpt(b, 0x515, 2, 6, false);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), 0);
	/* more than six roots: the first six (F-V1X-032) */
	make_ckpt(b, 0x515, 2, 8, false);
	KUNIT_ASSERT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), 0);
	KUNIT_EXPECT_EQ(test, ck->nroots, 6);
	/* the header clock is not checked (F-V1X-032) */
	make_ckpt(b, 0x515, 2, 6, false);
	rb_put64(b + 0x08, 1);
	seal(b, 0x80, 0x515);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), 0);

	/* refusals */
	make_ckpt(b, 0x515, 2, 6, false);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x516, ck),
			-REFS_EFSCORRUPTED);		/* own block */
	b[0x2000] ^= 1;
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck),
			-REFS_EFSBADCRC);
	make_ckpt(b, 0x515, 2, 5, false);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck),
			-REFS_EFSCORRUPTED);		/* five roots */
	make_ckpt(b, 0x515, 3, 6, false);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), -EOPNOTSUPP);
	make_ckpt(b, 0x515, 2, 6, false);
	rb_put16(b + REFS_V1X_CKPT_FMT_OFF, 2);	/* +0x30 above 1 */
	seal(b, 0x80, 0x515);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck), -EOPNOTSUPP);
	make_ckpt(b, 0x515, 2, 6, false);
	rb_put32(b + REFS_V1X_CKPT_ROOT_LIST_OFF, 0x9C);	/* not aligned */
	seal(b, 0x80, 0x515);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck),
			-REFS_EFSCORRUPTED);
	make_ckpt(b, 0x515, 2, 6, false);
	rb_put32(b + REFS_V1X_CKPT_ROOT_LIST_OFF, 0x70);	/* in the list */
	seal(b, 0x80, 0x515);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck),
			-REFS_EFSCORRUPTED);
	make_ckpt(b, 0x515, 2, 6, false);
	rb_put32(b + REFS_V1X_CKPT_PAYLOAD_OFF, BS - 0x10);	/* outside */
	seal(b, 0x80, 0x515);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck),
			-REFS_EFSCORRUPTED);
	make_ckpt(b, 0x515, 2, 6, false);
	rb_put32(b + REFS_V1X_CKPT_ROOT_COUNT_OFF, BS / 4 + 1);
	seal(b, 0x80, 0x515);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(b, &v, 0x515, ck),
			-REFS_EFSCORRUPTED);
}

/* Object table values (T004; F-V1X-013, F-V1X-025 (c), F-V1X-035) */
static void v1x_objects(struct kunit *test)
{
	u8 key[16] = { 0 }, val[48];
	struct refs_row row = { key, 16, val, 48, 0 };
	struct refs_object o;

	rb_put64(key + 8, 0x701);
	memset(val, 0xEE, sizeof(val));		/* 1.2: a payload follows */
	put_ref(val, 0x2C0, NULL, 0);
	KUNIT_ASSERT_EQ(test, refs_obj_parse(&row, 0, &o), 0);
	KUNIT_EXPECT_EQ(test, o.id, 0x701ULL);
	KUNIT_EXPECT_EQ(test, o.root.lcn[0], 0x2C0ULL);
	row.val_len = 24;			/* 1.1 */
	KUNIT_EXPECT_EQ(test, refs_obj_parse(&row, 0, &o), 0);
	row.val_len = 23;
	KUNIT_EXPECT_EQ(test, refs_obj_parse(&row, 0, &o), -REFS_EFSCORRUPTED);
	row.val_len = 24;
	key[0] = 1;				/* high u64 not 0 */
	KUNIT_EXPECT_EQ(test, refs_obj_parse(&row, 0, &o), -REFS_EFSCORRUPTED);
}

/* A builder volume (T007) opened: device, volume and namespace */
struct bvol {
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
};

static int bvol_open_ss(u8 minor, int fault, bool ss4k, struct bvol *b)
{
	u64 bytes;
	u8 *img = rb_v1x_volume(minor, fault, &bytes);
	int ret;

	memset(b, 0, sizeof(*b));
	if (!img)
		return -ENOMEM;
	if (ss4k)
		rb_v1x_to_4kn(img, bytes);
	ret = refs_memdev_create(img, bytes, &b->dev);
	refs_free(img);
	if (!ret)
		ret = refs_volume_open(b->dev, NULL, &b->vol);
	if (!ret)
		ret = refs_ns_open(b->vol, &b->ns);
	return ret;
}

static int bvol_open(u8 minor, int fault, struct bvol *b)
{
	return bvol_open_ss(minor, fault, false, b);
}

static void bvol_close(struct bvol *b)
{
	refs_ns_close(b->ns);
	refs_volume_close(b->vol);
	refs_dev_put(b->dev);
}

static int count_entry(void *ctx, const struct refs_entry *e)
{
	(*(u32 *)ctx)++;
	return e->rec_err;
}

/* A path in UTF-16 for refs_ns_resolve() */
static u16 u16path(u8 *out, const char *p)
{
	u16 i;

	for (i = 0; p[i]; i++) {
		out[2 * i] = p[i];
		out[2 * i + 1] = 0;
	}
	return i;
}

/* The whole data of @path against the builder's blocks @map (0: zeros) */
static int read_check(struct kunit *test, struct bvol *b, const char *path,
		      u64 size, const u64 *map, u32 nmap)
{
	u8 *pth = kunit_kzalloc(test, 512, GFP_KERNEL);
	u8 *nb = kunit_kzalloc(test, 2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, BS, GFP_KERNEL);
	struct refs_entry e;
	struct refs_stream *s;
	u64 off, bad = 0;
	u32 done, i;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, pth);
	KUNIT_ASSERT_NOT_NULL(test, nb);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	ret = refs_ns_resolve(b->ns, pth, u16path(pth, path), &e, nb);
	if (ret)
		return ret;
	ret = refs_stream_open(b->ns, &e, REFS_S_DATA, NULL, 0, &s);
	if (ret)
		return ret;
	for (off = 0; off < size; off += BS) {
		u64 blk = off / BS;

		ret = refs_stream_read(s, off, buf, BS, &done);
		if (ret)
			break;
		KUNIT_EXPECT_EQ(test, (u64)done,
				size - off < BS ? size - off : (u64)BS);
		for (i = 0; i < done; i++)
			if (buf[i] != (blk < nmap && map[blk] ?
				       rb_v1x_data_byte(map[blk], i) : 0))
				bad++;
	}
	refs_stream_close(s);
	KUNIT_EXPECT_EQ(test, bad, 0ULL);
	return ret;
}

/* Builder volumes of 1.1 and 1.2 through the core (T007) */
static void check_volumes(struct kunit *test, bool ss4k)
{
	static const u64 alpha[4] = { 0x200, 0x201, 0x202, 0x203 };
	static const u64 beta[12] = { 0x210, 0x211, 0x212, 0x213, 0, 0, 0, 0,
				      0x220, 0x221, 0x222, 0x223 };
	static const u64 integ[4] = { 0x230, 0x231, 0x232, 0x233 };
	static const u64 note[1] = { 0x240 };
	struct bvol *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	u8 minor;

	KUNIT_ASSERT_NOT_NULL(test, b);
	for (minor = 1; minor <= 2; minor++) {
		u32 n = 0;

		KUNIT_ASSERT_EQ(test, bvol_open_ss(minor, RB_V1X_OK, ss4k, b),
				0);
		KUNIT_EXPECT_TRUE(test, b->vol->vbr.v1x);
		KUNIT_EXPECT_EQ(test, b->vol->vbr.sector_size,
				ss4k ? 4096 : 512);
		KUNIT_EXPECT_EQ(test, b->vol->vbr.minor, minor);
		KUNIT_EXPECT_EQ(test, b->vol->ck.clock, 3ULL);
		KUNIT_EXPECT_FALSE(test, b->vol->ck.unclean);
		KUNIT_EXPECT_EQ(test, refs_ns_list(b->ns, REFS_NS_ROOT,
						   REFS_NS_INFO, count_entry,
						   &n), 0);
		KUNIT_EXPECT_EQ(test, n, 5);
		KUNIT_EXPECT_EQ(test, read_check(test, b, "alpha.txt", 50000,
						 alpha, 4), 0);
		KUNIT_EXPECT_EQ(test, read_check(test, b, "BETA.BIN", 12 * BS,
						 beta, 12), 0);
		KUNIT_EXPECT_EQ(test, read_check(test, b, "integrity.bin",
						 4 * BS, integ, 4), 0);
		KUNIT_EXPECT_EQ(test, read_check(test, b, "docs/note.txt", 5000,
						 note, 1), 0);
		KUNIT_EXPECT_EQ(test, read_check(test, b, "streams.txt", 0,
						 NULL, 0), 0);
		bvol_close(b);
	}
}

static void v1x_volumes(struct kunit *test)
{
	check_volumes(test, false);
}

/* The same volumes on 4096-byte sectors (spec 057 FR-003, F-WR-092) */
static void v1x_volumes_4kn(struct kunit *test)
{
	check_volumes(test, true);
}

/*
 * A named stream made longer and not written has a valid data length below its
 * size: the bytes after it read as zeros, whatever the value holds
 * (F-REC-086); one above the size stays refused
 */
static void v1x_stream_tail(struct kunit *test)
{
	static const u64 vdl[] = { 40, 39, 25, 0, 41 };
	static const u8 info[] = { 'i', 0, 'n', 0, 'f', 0, 'o', 0 };
	struct bvol *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	u8 *pth = kunit_kzalloc(test, 512, GFP_KERNEL);
	u8 *nb = kunit_kzalloc(test, 2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	struct refs_recval rv;
	struct refs_entry e;
	u32 i, k, at = 0;

	KUNIT_ASSERT_TRUE(test, b && pth && nb);
	KUNIT_ASSERT_EQ(test, bvol_open(2, RB_V1X_OK, b), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_resolve(b->ns, pth, u16path(pth, "streams.txt"),
					      &e, nb), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_record(b->ns, &e, &rv), 0);
	/* the 40 bytes 0x49; the valid data length is 0x14 before them */
	for (i = 0; i < rv.len && at < 40; i++)
		at = rv.val[i] == 0x49 ? at + 1 : 0;
	KUNIT_ASSERT_EQ(test, at, 40);
	at = i - 40 - 0x14;
	KUNIT_ASSERT_EQ(test, refs_le64(rv.val + at), 40ULL);
	for (i = 0; i < ARRAY_SIZE(vdl); i++) {
		struct refs_stream *s;
		u8 buf[48];
		u32 done, bad = 0;
		int ret;

		refs_put_le64(rv.val + at, vdl[i]);
		ret = refs_stream_open_rec(b->vol, &rv, REFS_S_NAMED, info, 4, &s);
		KUNIT_ASSERT_EQ(test, ret, vdl[i] > 40 ? -EOPNOTSUPP : 0);
		if (ret)
			continue;
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, buf, sizeof(buf), &done), 0);
		KUNIT_EXPECT_EQ(test, done, 40);
		for (k = 0; k < done; k++)
			bad += buf[k] != (k < vdl[i] ? 0x49 : 0);
		KUNIT_EXPECT_EQ(test, bad, 0);
		/* a read that starts in the tail */
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 39, buf, 1, &done), 0);
		KUNIT_EXPECT_EQ(test, buf[0], vdl[i] == 40 ? 0x49 : 0);
		refs_stream_close(s);
	}
	refs_recval_free(&rv);
	bvol_close(b);
}

/* Damage and the unclean mark on builder volumes (T007, T008) */
static void v1x_volume_faults(struct kunit *test)
{
	static const u64 alpha[4] = { 0x200, 0x201, 0x202, 0x203 };
	static const u64 integ[4] = { 0x230, 0x231, 0x232, 0x233 };
	struct bvol *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	u32 n = 0;

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_EQ(test, bvol_open(2, RB_V1X_BAD_SUPB0, b), 0);
	KUNIT_EXPECT_NE(test, b->vol->sb.copy, 0);
	bvol_close(b);
	KUNIT_ASSERT_EQ(test, bvol_open(2, RB_V1X_BAD_CKPT_NEW, b), 0);
	KUNIT_EXPECT_EQ(test, b->vol->ck.clock, 2ULL);
	bvol_close(b);
	KUNIT_EXPECT_NE(test, bvol_open(2, RB_V1X_BAD_OBJTAB, b), 0);
	bvol_close(b);
	KUNIT_ASSERT_EQ(test, bvol_open(2, RB_V1X_BAD_DATA_CSUM, b), 0);
	KUNIT_EXPECT_EQ(test, read_check(test, b, "integrity.bin", 4 * BS,
					 integ, 4), -EIO);
	KUNIT_EXPECT_EQ(test, read_check(test, b, "alpha.txt", 50000, alpha,
					 4), 0);
	bvol_close(b);
	KUNIT_ASSERT_EQ(test, bvol_open(2, RB_V1X_BAD_DIRPAGE, b), 0);
	KUNIT_EXPECT_NE(test, refs_ns_list(b->ns, 0x701, REFS_NS_INFO,
					   count_entry, &n), 0);
	KUNIT_EXPECT_EQ(test, read_check(test, b, "alpha.txt", 50000, alpha,
					 4), 0);
	bvol_close(b);
	KUNIT_ASSERT_EQ(test, bvol_open(1, RB_V1X_UNCLEAN, b), 0);
	KUNIT_EXPECT_TRUE(test, b->vol->ck.unclean);
	bvol_close(b);
}

/*
 * A file whose extents are in a page written while it was in another
 * folder (F-V1X-045 (a)): read like any other
 */
static void v1x_old_folder_page(struct kunit *test)
{
	struct bvol *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	u64 map[20];
	u8 minor;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, b);
	for (i = 0; i < ARRAY_SIZE(map); i++)
		map[i] = 0x250 + i / 4 * 8 + i % 4;
	for (minor = 1; minor <= 2; minor++) {
		KUNIT_ASSERT_EQ(test, bvol_open(minor, RB_V1X_OK, b), 0);
		KUNIT_EXPECT_EQ(test, read_check(test, b, "docs/deep/many.bin",
						 20 * BS, map, 20), 0);
		bvol_close(b);
		KUNIT_ASSERT_EQ(test, bvol_open(minor, RB_V1X_OLD_FOLDER, b),
				0);
		KUNIT_EXPECT_EQ(test, read_check(test, b, "docs/deep/many.bin",
						 20 * BS, map, 20), 0);
		bvol_close(b);
	}
}

struct idlist {
	struct refs_file_id id[8];
	u64 dir[8];		/* where the record is */
	u32 n;
};

static int add_id(void *ctx, const struct refs_entry *e)
{
	struct idlist *l = ctx;

	if (e->is_dir)
		return 0;
	if (e->rec_err || l->n == ARRAY_SIZE(l->id))
		return -EINVAL;
	l->dir[l->n] = e->dir_id;
	refs_entry_id(e, &l->id[l->n++]);
	return 0;
}

/*
 * F-V1X-046, F-V1X-053: a file moved between folders keeps the ID of its
 * first folder and its number there, and a file of the folder it is in now
 * can have the same number. Docs (0x701) of the builder's volume holds
 * note.txt, its own file 1, left.txt, file 1 of 0x704, and moved.txt, file
 * 5 of the root: three identities, one location, and each file is found by
 * its own identity even when the name to try first is the other file's.
 */
static void v1x_moved_ids(struct kunit *test)
{
	static const struct {
		const char *name;
		u64 dir;
		u64 number;
	} want[] = {
		{ "note.txt", 0x701, 1 }, { "left.txt", 0x704, 1 },
		{ "moved.txt", 0x600, 5 },
	};
	struct bvol *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	struct idlist *l = kunit_kzalloc(test, sizeof(*l), GFP_KERNEL);
	u8 *nb = kunit_kzalloc(test, 2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	u8 minor, nm[64], other[64];
	struct refs_file_id id;
	struct refs_entry e;
	u32 i, j;

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_NOT_NULL(test, l);
	KUNIT_ASSERT_NOT_NULL(test, nb);
	for (minor = 1; minor <= 2; minor++) {
		KUNIT_ASSERT_EQ(test, bvol_open(minor, RB_V1X_RARE, b), 0);
		l->n = 0;
		KUNIT_ASSERT_EQ(test, refs_ns_list(b->ns, 0x701, REFS_NS_INFO,
						   add_id, l), 0);
		KUNIT_EXPECT_EQ(test, l->n, (u32)ARRAY_SIZE(want));
		for (i = 0; i < l->n; i++) {
			KUNIT_EXPECT_EQ(test, l->dir[i], 0x701ULL);
			for (j = 0; j < i; j++)
				KUNIT_EXPECT_FALSE(test,
						   l->id[i].dir == l->id[j].dir &&
						   l->id[i].number == l->id[j].number &&
						   l->id[i].moved == l->id[j].moved);
		}
		for (i = 0; i < ARRAY_SIZE(want); i++) {
			u16 len = u16path(nm, want[i].name);
			u16 olen = u16path(other, want[!i].name);

			KUNIT_ASSERT_EQ(test, refs_ns_lookup(b->ns, 0x701, nm,
							     len, &e, nb), 0);
			/* the location stays the location */
			KUNIT_EXPECT_EQ(test, e.dir_id, 0x701ULL);
			refs_entry_id(&e, &id);
			KUNIT_EXPECT_EQ(test, id.dir, want[i].dir);
			KUNIT_EXPECT_EQ(test, id.number, want[i].number);
			KUNIT_EXPECT_FALSE(test, id.moved);
			id.dir = want[i].dir;
			id.number = want[i].number;
			id.moved = false;
			KUNIT_EXPECT_EQ(test, refs_ns_find_id(b->ns, 0x701, &id,
							      other, olen, &e,
							      nb), 0);
			KUNIT_EXPECT_EQ(test, e.name_len, len);
			KUNIT_EXPECT_TRUE(test, e.name && e.name_len == len &&
					  !memcmp(e.name, nm, 2 * len));
		}
		bvol_close(b);
	}
}

/*
 * The identity of one 1.x row by what its record names as first folder:
 * the system folder, the root and every other folder's ID are taken; 0 and
 * an object that is no folder (F-OBJ-019 to F-OBJ-023) are not, and the
 * location stands in, marked as no ID of Windows so that it never equals
 * another file's.
 */
static void v1x_first_folder(struct kunit *test)
{
	static const struct {
		u64 first;
		bool taken;
	} t[] = {
		{ 0x704, true }, { 0x701, true }, { 0x600, true },
		{ 0x520, true }, { ~0ULL, true }, { 0, false }, { 1, false },
		{ 0x500, false }, { 0x530, false }, { 0x541, false },
		{ 0x700, false },
	};
	u8 *val = kunit_kzalloc(test, RB_V1X_REC_LEN, GFP_KERNEL);
	u8 key[6] = { 0x30, 0, 1, 0, 'f', 0 };
	struct refs_row row = { .key = key, .key_len = 6, .val = val };
	struct refs_file_id id;
	struct refs_entry e;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, val);
	row.val_len = rb_v1x_record(val, 7);
	for (i = 0; i < ARRAY_SIZE(t); i++) {
		rb_put64(val + REFS_REC_STDINFO_OFF + 0x28, t[i].first);
		KUNIT_ASSERT_EQ(test, refs_ns_row_entry_ex(&row, 0x702, true,
							   &e), 0);
		KUNIT_ASSERT_EQ(test, e.rec_err, 0);
		KUNIT_EXPECT_EQ(test, e.dir_id, 0x702ULL);
		KUNIT_EXPECT_EQ(test, e.file_number, 7ULL);
		refs_entry_id(&e, &id);
		KUNIT_EXPECT_EQ(test, id.dir,
				t[i].taken ? t[i].first : 0x702ULL);
		KUNIT_EXPECT_EQ(test, id.number, 7ULL);
		KUNIT_EXPECT_EQ(test, id.moved, !t[i].taken);
	}
}

static struct kunit_case refs_v1x_test_cases[] = {
	KUNIT_CASE(v1x_pages),
	KUNIT_CASE(v1x_old_folder_ids),
	KUNIT_CASE(v1x_refs),
	KUNIT_CASE(v1x_supb),
	KUNIT_CASE(v1x_ckpt),
	KUNIT_CASE(v1x_objects),
	KUNIT_CASE(v1x_volumes),
	KUNIT_CASE(v1x_volumes_4kn),
	KUNIT_CASE(v1x_stream_tail),
	KUNIT_CASE(v1x_volume_faults),
	KUNIT_CASE(v1x_old_folder_page),
	KUNIT_CASE(v1x_moved_ids),
	KUNIT_CASE(v1x_first_folder),
	{}
};

static struct kunit_suite refs_v1x_test_suite = {
	.name = "refs_v1x",
	.test_cases = refs_v1x_test_cases,
};

kunit_test_suite(refs_v1x_test_suite);
