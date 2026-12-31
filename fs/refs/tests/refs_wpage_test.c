// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpage_test.c - KUnit tests for the B+ tree page builder (spec 030
 * block C, T010 to T014): every page the builder makes is read back with
 * the readers of the driver, refs_page_parse() and refs_page_read(), which
 * are the oracle for the layout. The byte compare against Windows pages
 * (T015) is in userspace/tests/refs_lab_test.c. Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_ckpt.h"
#include "../refs_cont.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wpage.h"
#include "refs_build.h"
#include "refs_overlay.h"

/* The first six layouts are 3.4, 3.7 and 3.14 (the builder refuses 3.1) */
#define NLAY	6
#define TID	0x600
#define U8(s)	((const u8 *)(s))

struct tvol {
	struct refs_dev *ov;
	struct refs_vbr v;
	struct refs_supb sb;
	struct refs_ckpt ck;
	struct refs_pctx pc;
};

static void tvol_open(struct kunit *test, const struct refs_bparams *bp,
		      struct tvol *t)
{
	struct refs_dev *dev = NULL;
	u8 sec[REFS_VBR_SECTOR_SIZE];

	memset(t, 0, sizeof(*t));
	KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_overlay_create(dev, &t->ov), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(t->ov, 0, sec, sizeof(sec)), 0);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), t->ov->size, false,
					     &t->v), 0);
	KUNIT_ASSERT_EQ(test, refs_supb_read(t->ov, &t->v, &t->sb), 0);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(t->ov, &t->v, &t->sb, &t->ck), 0);
	t->pc.dev = t->ov;
	t->pc.v = &t->v;
	t->pc.volsig = t->sb.volsig;
}

static void tvol_close(struct tvol *t)
{
	refs_dev_put(t->ov);
}

/* Arguments for a page of the volume in @t */
static void args_for(struct refs_wpage_args *a, const struct tvol *t,
		     u64 table, u32 schema, u8 level, bool root,
		     const u64 *lcns)
{
	memset(a, 0, sizeof(*a));
	a->v = &t->v;
	a->volsig = t->sb.volsig;
	a->table_id = table;
	a->schema = schema;
	a->clock = 0x1234;
	a->level = level;
	a->root = root;
	a->lcns = lcns;
}

/* The page's own LCNs: @cpp consecutive ones, the other slots zero */
static void set_lcns(u64 *l, u32 cpp, u64 base)
{
	u32 j;

	memset(l, 0, 4 * sizeof(*l));
	for (j = 0; j < cpp; j++)
		l[j] = base + j;
}

static int cmp_bytes(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res)
{
	u16 n = alen < blen ? alen : blen;
	int r = memcmp(a, b, n);

	*res = r ? r : (int)alen - (int)blen;
	return 0;
}

/* A page reference (0x30 bytes) as the value of an inner row */
static void inner_val(u8 *out, u64 lcn)
{
	struct refs_pageref ref = { .csum_type = REFS_CSUM_CRC64,
				    .digest_len = 8, .digest = lcn * 7 };

	ref.lcn[0] = lcn;
	refs_pageref_put(out, REFS_REF_ROW_SIZE, &ref);
}

/* T010: sizes and cluster counts from the geometry, refusals */
static void wpage_geometry(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_wpage_args a;
		struct refs_wpage pg;
		struct tvol t;
		u64 lcns[4] = { 1, 2, 3, 4 };
		int ret;

		tvol_open(test, bp, &t);
		args_for(&a, &t, TID, 0xE030, 0, true, lcns);
		a.tsa_len = 8;
		if (bp->minor == 1) {
			/*
			 * 3.1 writes 3.4's pages for every table: the system
			 * tables (spec 048, F-V31-002) and since spec 046 the
			 * directory tables and record leaves (F-WR-087)
			 */
			args_for(&a, &t, TID, 0x130, 0, true, lcns);
			a.tsa_len = 8;
			KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), 0);
			refs_wpage_free(&pg);
			args_for(&a, &t, TID, 0xE030, 0, true, lcns);
			a.tsa_len = 8;
		}
		ret = refs_wpage_init(&pg, &a);
		KUNIT_ASSERT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, pg.size, bp->cluster_size == 4096 ?
				16384 : 65536);
		KUNIT_EXPECT_EQ(test, pg.nclusters, bp->cluster_size == 4096 ? 4 : 1);
		KUNIT_EXPECT_EQ(test, pg.size, t.v.page_size);
		refs_wpage_free(&pg);
		KUNIT_EXPECT_NULL(test, pg.data);

		/* a SHA-256 volume and a made-up geometry are refused */
		t.v.csum_type = 4;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EOPNOTSUPP);
		t.v.csum_type = REFS_CSUM_CRC64;
		t.v.clusters_per_page = 2;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		t.v.clusters_per_page = bp->cluster_size == 4096 ? 4 : 1;
		/* arguments */
		a.lcns = NULL;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		/* a failed init leaves a page that is safe to free */
		KUNIT_EXPECT_NULL(test, pg.data);
		refs_wpage_free(&pg);
		a.lcns = lcns;
		a.level = REFS_WPAGE_MAX_LEVEL + 1;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		a.level = 0;
		a.tsa_len = 12;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		/* a root needs room for the index header behind the fixed part */
		a.tsa_len = 0;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		a.root = false;
		a.pages_below = 1;	/* counters belong to a root */
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		tvol_close(&t);
	}
}

static const u8 tsa_bytes[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
				  13, 14, 15, 16 };

/* T011: header, index root and node flags, read back by refs_page_parse() */
static void wpage_header(struct kunit *test)
{
	static const struct {
		u8 level;
		bool root;
		u8 flags;
	} kinds[] = {
		{ 0, true, 0x2 }, { 1, true, 0x3 }, { 1, false, 0x1 },
		{ 0, false, 0x0 },
	};
	unsigned int i, k;

	for (i = 0; i < NLAY; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct tvol t;

		tvol_open(test, bp, &t);
		for (k = 0; k < ARRAY_SIZE(kinds); k++) {
			struct refs_wpage_args a;
			struct refs_wpage pg;
			struct refs_page p = {};
			u64 lcns[4] = { 0x1100, 0x1101, 0x1102, 0x1103 };
			u64 want[4] = {};
			u8 val[REFS_REF_ROW_SIZE];
			struct refs_row row = { .key = U8("k"), .key_len = 1,
						.val = val,
						.val_len = sizeof(val) };
			u32 j;

			args_for(&a, &t, TID, 0xE030, kinds[k].level,
				 kinds[k].root, lcns);
			if (kinds[k].root) {
				a.pages_below = 5;
				a.tree_rows = 77;
				a.tsa = tsa_bytes;
				a.tsa_len = sizeof(tsa_bytes);
			}
			KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
			inner_val(val, 9);
			if (kinds[k].level)
				row.flags = REFS_ROW_FLAG_LAST;
			else
				row.val_len = 3;
			KUNIT_ASSERT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
			KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);

			p.data = pg.data;
			p.size = pg.size;
			for (j = 0; j < pg.nclusters; j++)
				want[j] = lcns[j];
			KUNIT_ASSERT_EQ(test, refs_page_parse(&p, want, t.sb.volsig,
							      TID,
							      kinds[k].root ?
							      REFS_PAGE_ROOT : 0), 0);
			KUNIT_EXPECT_EQ(test, p.node_flags, kinds[k].flags);
			KUNIT_EXPECT_EQ(test, p.level, kinds[k].level);
			KUNIT_EXPECT_EQ(test, p.root, kinds[k].root);
			KUNIT_EXPECT_EQ(test, p.nrows, 1);
			if (kinds[k].root) {
				u8 *ir = pg.data + REFS_HDR_SIZE;

				KUNIT_EXPECT_EQ(test, p.schema, 0xE030);
				KUNIT_EXPECT_EQ(test, p.pages_below, 5);
				KUNIT_EXPECT_EQ(test, p.tree_rows, 77);
				KUNIT_EXPECT_EQ(test, p.ihdr,
						REFS_HDR_SIZE + 0x28 +
						sizeof(tsa_bytes));
				KUNIT_EXPECT_MEMEQ(test, ir + 0x28, tsa_bytes,
						   sizeof(tsa_bytes));
				/* F-BTREE-018, F-BTREE-019, F-BTREE-021, F-BTREE-022 */
				KUNIT_EXPECT_EQ(test, refs_le16(ir + 0x06), 0);
				KUNIT_EXPECT_EQ(test, refs_le16(ir + 0x08), 1);
				KUNIT_EXPECT_EQ(test, refs_le32(ir + 0x10), 0xE030);
				KUNIT_EXPECT_EQ(test, refs_le16(ir + 0x14), 2);
			} else {
				KUNIT_EXPECT_EQ(test, p.ihdr, REFS_HDR_SIZE + 8);
			}
			/* header: volume value, clock, pass count, reserved */
			KUNIT_EXPECT_EQ(test, refs_le32(pg.data + 0x0C), t.sb.volsig);
			KUNIT_EXPECT_EQ(test, refs_le64(pg.data + 0x10), 0x1234);
			KUNIT_EXPECT_EQ(test, refs_le64(pg.data + 0x18), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(pg.data + 0x08), 0);
			/* base key 0, plain node */
			KUNIT_EXPECT_EQ(test, refs_le64(pg.data + p.ihdr + 0x18), 0);
			refs_wpage_free(&pg);
		}
		tvol_close(&t);
	}
}

/* F-WR-077: node flag 0x04 on all three versions for the listed schemas */
static void wpage_schema_flags(struct kunit *test)
{
	static const u32 with[] = { 0x120, 0x1A0, 0x200, 0xE010, 0xE080, 0xE0B0 };
	static const u32 without[] = { 0x130, 0x180, 0x1E0, 0xE030, 0xE060, 0xE0C0 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(with); i++)
		KUNIT_EXPECT_EQ(test, refs_wpage_schema_flags(with[i]), 0x04);
	for (i = 0; i < ARRAY_SIZE(without); i++)
		KUNIT_EXPECT_EQ(test, refs_wpage_schema_flags(without[i]), 0);

	for (i = 0; i < NLAY; i++) {
		struct refs_wpage_args a;
		struct refs_wpage pg;
		struct refs_page p = {};
		struct tvol t;
		u64 lcns[4];

		tvol_open(test, &rb_layouts[i], &t);
		set_lcns(lcns, rb_cpp(&rb_layouts[i]), 0x50);
		args_for(&a, &t, 0x20, 0xE010, 0, true, lcns);
		a.tsa_len = 0x40;
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
		p.data = pg.data;
		p.size = pg.size;
		KUNIT_ASSERT_EQ(test, refs_page_parse(&p, lcns, t.sb.volsig, 0x20,
						      REFS_PAGE_ROOT), 0);
		/* root leaf 0x2 plus 0x04 on every version, never 0x08 */
		KUNIT_EXPECT_EQ(test, p.node_flags, 0x6);
		refs_wpage_free(&pg);
		tvol_close(&t);
	}
}

/* Selector 1 for schemas below 0xE000 (F-BTREE-018) */
static void wpage_selector(struct kunit *test)
{
	struct refs_wpage_args a;
	struct refs_wpage pg;
	struct tvol t;
	u64 lcns[4] = { 0x50, 0x51, 0x52, 0x53 };

	tvol_open(test, &rb_layouts[2], &t);
	args_for(&a, &t, 0x600, 0x130, 0, true, lcns);
	a.tsa_len = 8;
	a.vol_value = 3;
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(pg.data + REFS_HDR_SIZE + 6), 1);
	KUNIT_EXPECT_EQ(test, refs_le16(pg.data + REFS_HDR_SIZE + 0x14), 3);
	refs_wpage_free(&pg);

	/* the allocators carry their own schema ID as the selector */
	args_for(&a, &t, 0x20, 0xE010, 0, true, lcns);
	a.tsa_len = 8;
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(pg.data + REFS_HDR_SIZE + 6), 0xE010);
	refs_wpage_free(&pg);
	args_for(&a, &t, 0x0B, 0xE0C0, 0, true, lcns);
	a.tsa_len = 8;
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(pg.data + REFS_HDR_SIZE + 6), 0);
	refs_wpage_free(&pg);
	tvol_close(&t);
}

/* Leaf rows of the tables that hold the key at the start of the value */
static void wpage_keyed_rows(struct kunit *test)
{
	static const u32 keyed[] = { 0xE010, 0xE040, 0xE080, 0xE0B0, 0xE0C0 };
	static const u32 plain[] = { 0xE030, 0xE060, 0xE100, 0x130, 0x1E0 };
	unsigned int i;
	struct refs_wpage_args a;
	struct refs_wpage pg;
	struct refs_page p = {};
	struct refs_row row, back;
	struct tvol t;
	u64 lcns[4];
	u8 val[24], ref[REFS_REF_ROW_SIZE];

	for (i = 0; i < ARRAY_SIZE(keyed); i++)
		KUNIT_EXPECT_TRUE(test, refs_wpage_schema_keyed(keyed[i]));
	for (i = 0; i < ARRAY_SIZE(plain); i++)
		KUNIT_EXPECT_FALSE(test, refs_wpage_schema_keyed(plain[i]));
	KUNIT_EXPECT_EQ(test, refs_wpage_keyed_row_size(24), 0x28);
	KUNIT_EXPECT_EQ(test, refs_wpage_keyed_row_size(16), 0x20);

	tvol_open(test, &rb_layouts[2], &t);
	set_lcns(lcns, 4, 0x70);
	args_for(&a, &t, 0x20, 0xE010, 0, false, lcns);
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	memset(val, 0x33, sizeof(val));
	memset(&row, 0, sizeof(row));
	row.key = val;
	row.key_len = 16;
	row.val = val;
	row.val_len = sizeof(val);
	KUNIT_ASSERT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
	/* a value that does not start with the key is refused */
	row.key = U8("0123456789abcdef");
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.val_len = 8;
	row.key = val;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(pg.data + pg.ihdr + 4), 0x28 + 0x28);
	p.data = pg.data;
	p.size = pg.size;
	KUNIT_ASSERT_EQ(test, refs_page_parse(&p, lcns, t.sb.volsig, 0x20, 0), 0);
	refs_page_row(&p, 0, &back);
	KUNIT_EXPECT_EQ(test, back.key_len, 16);
	KUNIT_EXPECT_EQ(test, back.val_len, sizeof(val));
	KUNIT_EXPECT_PTR_EQ(test, back.key, back.val);
	KUNIT_EXPECT_MEMEQ(test, back.val, val, sizeof(val));
	refs_wpage_free(&pg);

	/* an inner node of the same table holds page references as usual */
	args_for(&a, &t, 0x20, 0xE010, 1, false, lcns);
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	inner_val(ref, 7);
	row.key = val;
	row.key_len = 16;
	row.val = ref;
	row.val_len = sizeof(ref);
	row.flags = REFS_ROW_FLAG_LAST;
	KUNIT_ASSERT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
	KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(pg.data + pg.ihdr + 4),
			0x28 + refs_wpage_row_size(16, sizeof(ref)));
	refs_wpage_free(&pg);
	tvol_close(&t);
}

static void key_of(u8 *key, u32 n)
{
	memset(key, 0, 8);
	key[0] = 'k';
	key[1] = '0' + (n / 100) % 10;
	key[2] = '0' + (n / 10) % 10;
	key[3] = '0' + n % 10;
}

/* T012: rows read back, order, flags, sizes, the boundary */
static void wpage_rows(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		struct refs_wpage_args a;
		struct refs_wpage pg;
		struct refs_page p = {};
		struct refs_row row, back;
		struct tvol t;
		u64 lcns[4];
		u8 key[8], val[40];
		u32 n = 0, room, j;

		tvol_open(test, &rb_layouts[i], &t);
		set_lcns(lcns, rb_cpp(&rb_layouts[i]), 0x60);
		args_for(&a, &t, TID, 0xE030, 0, false, lcns);
		a.cmp = cmp_bytes;
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		KUNIT_EXPECT_EQ(test, refs_wpage_row_size(8, 40), 0x10 + 0x08 + 0x28);
		KUNIT_EXPECT_EQ(test, refs_wpage_row_size(1, 1), 0x20);
		KUNIT_EXPECT_EQ(test, refs_wpage_row_size(0, 0), 0x10);

		memset(val, 0x5a, sizeof(val));
		memset(&row, 0, sizeof(row));
		row.key = key;
		row.key_len = 8;
		row.val = val;
		row.val_len = sizeof(val);
		/* fill the page, leaving between 0x1c and 0x5f bytes of room */
		while (refs_wpage_room(&pg) >= 0x60) {
			key_of(key, n);
			KUNIT_ASSERT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
			n++;
		}
		KUNIT_EXPECT_GT(test, n, 100);
		KUNIT_EXPECT_EQ(test, pg.nrows, n);

		/* the exact boundary: room() is what still fits */
		room = refs_wpage_room(&pg);
		KUNIT_ASSERT_TRUE(test, room >= 0x1c && room < 0x60);
		room &= ~7U;
		key_of(key, n);
		/* one row size more than fits */
		row.val_len = room + 8 - 0x18;
		KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -ENOSPC);
		/* an empty key sorts first: out of order */
		row.key_len = 0;
		row.val_len = room - 0x10;
		KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
		row.key_len = 8;
		row.val_len = room - 0x18;
		KUNIT_EXPECT_EQ(test, refs_wpage_row_size(8, row.val_len), room);
		KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
		n++;
		key_of(key, n);
		row.val_len = 0;
		/* nothing fits any more, whatever the key */
		key_of(key, 3);
		KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -ENOSPC);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
		KUNIT_EXPECT_EQ(test, refs_wpage_room(&pg), 0);

		p.data = pg.data;
		p.size = pg.size;
		KUNIT_ASSERT_EQ(test, refs_page_parse(&p, lcns, t.sb.volsig, TID, 0),
				0);
		KUNIT_ASSERT_EQ(test, p.nrows, n);
		for (j = 0; j < n; j++) {
			refs_page_row(&p, j, &back);
			key_of(key, j);
			KUNIT_EXPECT_EQ(test, back.key_len, 8);
			KUNIT_EXPECT_MEMEQ(test, back.key, key, 8);
			KUNIT_EXPECT_EQ(test, back.flags, 0);
			if (j < n - 1) {
				KUNIT_EXPECT_EQ(test, back.val_len, sizeof(val));
				KUNIT_EXPECT_MEMEQ(test, back.val, val, sizeof(val));
			}
			/* sizes and offsets are multiples of 8 (F-BTREE-039) */
			KUNIT_EXPECT_EQ(test, (back.val - p.data) % 8, 0);
			KUNIT_EXPECT_EQ(test, (back.key - p.data) % 8, 0);
		}
		/* free space zero, rows tile the row area (F-BTREE-062) */
		{
			u8 *h = p.data + p.ihdr;
			u32 re = refs_le32(h + 4), ks = refs_le32(h + 0x10), z;

			KUNIT_EXPECT_EQ(test, refs_le32(h + 8), ks - re);
			KUNIT_EXPECT_EQ(test, refs_le32(h + 0x20), p.size - p.ihdr);
			for (z = re; z < ks; z++)
				KUNIT_EXPECT_EQ(test, h[z], 0);
		}
		refs_wpage_free(&pg);
		tvol_close(&t);
	}
}

/*
 * Two rows that fill the page to the byte (free space 0): sealed, read back
 * by the parser, nothing more fits
 */
static void boundary_full(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		struct refs_wpage_args a;
		struct refs_wpage pg;
		struct refs_page p = {};
		struct refs_row row = { .key_len = 8 };
		struct tvol t;
		u64 lcns[4];
		u8 *big, k1[8], k2[8];
		u32 room, h;

		memset(k1, 'a', sizeof(k1));
		memset(k2, 'b', sizeof(k2));
		tvol_open(test, &rb_layouts[i], &t);
		set_lcns(lcns, rb_cpp(&rb_layouts[i]), 0x60);
		args_for(&a, &t, TID, 0xE030, 0, false, lcns);
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		big = kunit_kzalloc(test, pg.size, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, big);
		memset(big, 0x77, pg.size);
		row.val = big;
		row.val_len = 0x10;
		row.key = k1;
		KUNIT_ASSERT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
		/* with two rows the room is a multiple of 8: it fills exactly */
		room = refs_wpage_room(&pg);
		KUNIT_ASSERT_EQ(test, room % 8, 0);
		row.key = k2;
		row.val_len = room - 0x18;
		KUNIT_ASSERT_EQ(test, refs_wpage_row_size(8, row.val_len), room);
		KUNIT_ASSERT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
		KUNIT_EXPECT_EQ(test, refs_wpage_room(&pg), 0);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);

		h = pg.ihdr;
		KUNIT_EXPECT_EQ(test, refs_le32(pg.data + h + 0x08), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(pg.data + h + 0x04),
				refs_le32(pg.data + h + 0x10));
		KUNIT_EXPECT_EQ(test, refs_le32(pg.data + h + 0x20),
				pg.size - h);
		p.data = pg.data;
		p.size = pg.size;
		KUNIT_ASSERT_EQ(test, refs_page_parse(&p, lcns, t.sb.volsig, TID, 0),
				0);
		KUNIT_EXPECT_EQ(test, p.nrows, 2);
		refs_wpage_free(&pg);
		tvol_close(&t);
	}
}

/* Rows around the boundary: every size from the room down is accepted */
static void wpage_boundary_sizes(struct kunit *test)
{
	struct refs_wpage_args a;
	struct tvol t;
	u64 lcns[4] = { 0x60, 0x61, 0x62, 0x63 };
	u32 s;

	tvol_open(test, &rb_layouts[0], &t);
	args_for(&a, &t, TID, 0xE030, 0, false, lcns);
	for (s = 0; s < 3; s++) {
		struct refs_wpage pg;
		struct refs_row row = { .key = U8("abcdefgh"), .key_len = 8 };
		u8 *big;
		u32 room;

		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		room = refs_wpage_room(&pg);
		KUNIT_EXPECT_EQ(test, room, pg.size - pg.ihdr - 0x28 - 4);
		big = kunit_kzalloc(test, pg.size, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, big);
		row.val = big;
		/* rows of room - 8 and room bytes fit, room + 8 does not */
		row.val_len = (room & ~7U) - 8 + 8 * s - 0x18;
		if (s < 2)
			KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
		else
			KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row),
					-ENOSPC);
		refs_wpage_free(&pg);
	}
	tvol_close(&t);
	boundary_full(test);
}

/* The embedded flag never occurs on 3.4 (F-BTREE-047) */
static void embedded_34(struct kunit *test)
{
	struct refs_wpage_args a;
	struct refs_wpage pg;
	struct refs_row row = { .key = U8("a"), .key_len = 1, .val = U8("v"),
				.val_len = 1,
				.flags = REFS_ROW_FLAG_EMBEDDED };
	struct tvol t;
	u64 lcns[4] = { 0x60, 0x61, 0x62, 0x63 };

	tvol_open(test, &rb_layouts[0], &t);
	args_for(&a, &t, TID, 0xE030, 0, false, lcns);
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	refs_wpage_free(&pg);
	tvol_close(&t);
}

/* Row and page rules: flags, inner nodes, sealed pages */
static void wpage_row_rules(struct kunit *test)
{
	struct refs_wpage_args a;
	struct refs_wpage pg;
	struct refs_row row = { .key = U8("a"), .key_len = 1, .val = U8("v"), .val_len = 1 };
	u8 val[REFS_REF_ROW_SIZE], bad[REFS_REF_ROW_SIZE], emb[0x30];
	struct tvol t;
	u64 lcns[4] = { 0x60, 0x61, 0x62, 0x63 };

	tvol_open(test, &rb_layouts[2], &t);
	inner_val(val, 5);

	/* leaf: only the embedded flag, no compact or dead rows */
	args_for(&a, &t, TID, 0xE030, 0, false, lcns);
	a.cmp = cmp_bytes;
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	row.flags = REFS_ROW_FLAG_LAST;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.flags = 0x0004;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.flags = REFS_ROW_FLAG_COMPACT;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EOPNOTSUPP);
	/* an embedded root: a multiple of 8, at least 0x28 (F-BTREE-062) */
	row.flags = REFS_ROW_FLAG_EMBEDDED;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	memset(emb, 0, sizeof(emb));
	row.val = emb;
	row.val_len = 0x20;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.val_len = 0x2c;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.val_len = 0x28;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
	row.key = U8("a");
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EEXIST);
	row.key = NULL;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(NULL, &row), -EINVAL);
	KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
	/* sealed: no row, no second seal */
	row.key = U8("b");
	row.flags = 0;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wpage_seal(&pg), -EINVAL);
	refs_wpage_free(&pg);

	embedded_34(test);

	/* inner node: page reference values, one last row, at the end */
	args_for(&a, &t, TID, 0xE030, 1, false, lcns);
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	row.flags = 0;
	row.key = U8("a");
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.val = val;
	row.val_len = sizeof(val);
	row.flags = REFS_ROW_FLAG_EMBEDDED;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.flags = 0;
	/* the reference needs digest offset 8 and the volume's checksum type */
	memcpy(bad, val, sizeof(bad));
	bad[REFS_REF_CSUM_TYPE_OFF] = REFS_CSUM_CRC32C;
	bad[REFS_REF_DIGEST_LEN_OFF] = 4;
	row.val = bad;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	memcpy(bad, val, sizeof(bad));
	bad[REFS_REF_DIGEST_POS_OFF] = 0x10;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	row.val = val;
	/* no rows, or no last row: not a node */
	KUNIT_EXPECT_EQ(test, refs_wpage_seal(&pg), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
	KUNIT_EXPECT_EQ(test, refs_wpage_seal(&pg), -EINVAL);
	row.key = U8("");
	row.key_len = 0;
	row.flags = REFS_ROW_FLAG_LAST;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
	row.key = U8("z");
	row.key_len = 1;
	row.flags = 0;
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wpage_seal(&pg), 0);
	refs_wpage_free(&pg);

	/* a key order error is the callback's answer */
	args_for(&a, &t, TID, 0xE030, 0, false, lcns);
	a.cmp = cmp_bytes;
	KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
	row.val = U8("v");
	row.val_len = 1;
	row.key = U8("b");
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
	row.key = U8("a");
	KUNIT_EXPECT_EQ(test, refs_wpage_add_row(&pg, &row), -EINVAL);
	refs_wpage_free(&pg);
	tvol_close(&t);
}

/*
 * T013: a sealed page is accepted by refs_page_read() through a memory
 * device (virtually addressed table in container 3), its reference is
 * CRC-64 of the whole page, and one flipped byte anywhere is rejected
 */
static void wpage_read_virtual(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_wpage_args a;
		struct refs_wpage pg;
		struct refs_page *rd = NULL;
		struct refs_pageref chk;
		struct refs_cmap m;
		struct refs_row row, back;
		struct tvol t;
		u64 vl[4] = {}, rl[4] = {};
		u8 key[8], val[REFS_REF_ROW_SIZE];
		u32 j, cpp = rb_cpp(bp);
		/* header, self LCN, table ID, index root, index header (+0x04 row
		 * end, +0x0c level), row header, key, value, free space
		 */
		u32 flips[] = { 0x08, 0x25, 0x48, 0x60, 0xbc, 0xc4, 0xe4, 0xf0,
				0x110, 0x1b0, 0x2c8, 0x400, 0xf00 };

		tvol_open(test, bp, &t);
		KUNIT_ASSERT_EQ(test, refs_cmap_init(&m, &t.v), 0);
		KUNIT_ASSERT_EQ(test, refs_cmap_load(&m, &t.pc,
						     &t.ck.roots[REFS_ROOT_CONTAINER],
						     0x0B), 0);
		for (j = 0; j < cpp; j++) {
			vl[j] = 3 * 2 * RB_CONT_CLUSTERS + 4 + j;
			rl[j] = RB_CONT3_START + 4 + j;
		}
		args_for(&a, &t, TID, 0xE030, 1, true, vl);
		a.pages_below = 2;
		a.tree_rows = 3;
		a.tsa_len = 0x40;
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		memset(&row, 0, sizeof(row));
		row.key = key;
		row.key_len = 8;
		row.val = val;
		row.val_len = sizeof(val);
		for (j = 0; j < 3; j++) {
			key_of(key, j);
			inner_val(val, 100 + j);
			row.flags = j == 2 ? REFS_ROW_FLAG_LAST : 0;
			KUNIT_ASSERT_EQ(test, refs_wpage_add_row(&pg, &row), 0);
		}
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);

		/* the reference: CRC-64, the page's own LCNs, whole page */
		KUNIT_EXPECT_EQ(test, pg.ref.csum_type, REFS_CSUM_CRC64);
		KUNIT_EXPECT_EQ(test, pg.ref.digest_len, 8);
		for (j = 0; j < 4; j++)
			KUNIT_EXPECT_EQ(test, pg.ref.lcn[j], j < cpp ? vl[j] : 0);
		KUNIT_EXPECT_EQ(test, refs_pageref_verify(&pg.ref, pg.data, pg.size),
				0);
		KUNIT_ASSERT_EQ(test, refs_pageref_build(&chk, REFS_CSUM_CRC64, vl,
							 cpp, pg.data, pg.size), 0);
		KUNIT_EXPECT_TRUE(test, chk.digest == pg.ref.digest);

		KUNIT_ASSERT_EQ(test, refs_overlay_patch(t.ov, rl[0] * bp->cluster_size,
							 pg.data, pg.size), 0);
		KUNIT_ASSERT_EQ(test, refs_page_read(&t.pc, &m, &pg.ref, TID,
						     REFS_PAGE_ROOT, &rd), 0);
		KUNIT_EXPECT_EQ(test, rd->nrows, 3);
		KUNIT_EXPECT_EQ(test, rd->level, 1);
		KUNIT_EXPECT_EQ(test, rd->node_flags,
				3 | refs_wpage_schema_flags(0xE030));
		for (j = 0; j < 3; j++) {
			struct refs_pageref pr;

			refs_page_row(rd, j, &back);
			KUNIT_ASSERT_EQ(test, back.val_len, REFS_REF_ROW_SIZE);
			KUNIT_ASSERT_EQ(test, refs_pageref_parse(back.val,
								 back.val_len,
								 REFS_REF_ROW_SIZE, 1,
								 &pr), 0);
			KUNIT_EXPECT_EQ(test, pr.lcn[0], 100 + j);
			KUNIT_EXPECT_EQ(test, back.flags,
					j == 2 ? REFS_ROW_FLAG_LAST : 0);
		}
		refs_page_put(rd);
		rd = NULL;

		/* free space is zero where the page was not written to */
		{
			u8 *h = pg.data + pg.ihdr;
			u32 re = refs_le32(h + 4), ks = refs_le32(h + 0x10), z;

			for (z = re; z < ks; z++)
				KUNIT_ASSERT_EQ(test, h[z], 0);
		}
		/* one flipped byte anywhere in the page is caught */
		for (j = 0; j < ARRAY_SIZE(flips); j++) {
			KUNIT_ASSERT_EQ(test, rb_overlay_flip(t.ov, rl[0] *
							      bp->cluster_size +
							      flips[j], 1), 0);
			KUNIT_EXPECT_EQ(test, refs_page_read(&t.pc, &m, &pg.ref,
							     TID, REFS_PAGE_ROOT,
							     &rd), -REFS_EFSBADCRC);
			/* flip it back */
			KUNIT_ASSERT_EQ(test, rb_overlay_flip(t.ov, rl[0] *
							      bp->cluster_size +
							      flips[j], 1), 0);
			KUNIT_EXPECT_EQ(test, refs_page_read(&t.pc, &m, &pg.ref,
							     TID, REFS_PAGE_ROOT,
							     &rd), 0);
			refs_page_put(rd);
			rd = NULL;
		}
		/* the last byte of the page (key index) too */
		KUNIT_ASSERT_EQ(test, rb_overlay_flip(t.ov, rl[0] * bp->cluster_size +
						      pg.size - 1, 1), 0);
		KUNIT_EXPECT_EQ(test, refs_page_read(&t.pc, &m, &pg.ref, TID,
						     REFS_PAGE_ROOT, &rd),
				-REFS_EFSBADCRC);
		refs_cmap_free(&m);
		refs_wpage_free(&pg);
		tvol_close(&t);
	}
}

/*
 * T014: real-addressed tables (container table, table 0x22) hold real
 * LCNs in header and reference, are read without translation; no other
 * table is real-addressed
 */
static void wpage_real_addressed(struct kunit *test)
{
	static const u64 real_tables[] = { REFS_TID_CONTAINER,
					   REFS_TID_CONTAINER2, 0x22 };
	static const u64 virt_tables[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
					   0x0E, 0x0F, 0x20, 0x21, 0x500, 0x600,
					   0x72D };
	unsigned int i, k;

	for (k = 0; k < ARRAY_SIZE(real_tables); k++)
		KUNIT_EXPECT_TRUE(test, refs_wpage_table_real(real_tables[k]));
	for (k = 0; k < ARRAY_SIZE(virt_tables); k++)
		KUNIT_EXPECT_FALSE(test, refs_wpage_table_real(virt_tables[k]));

	for (i = 0; i < NLAY; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct tvol t;
		u32 cpp = rb_cpp(bp);

		tvol_open(test, bp, &t);
		for (k = 0; k < ARRAY_SIZE(real_tables) + 1; k++) {
			struct refs_wpage_args a;
			struct refs_wpage pg, bad;
			struct refs_page *rd = NULL;
			u64 tid = k < ARRAY_SIZE(real_tables) ? real_tables[k] : TID;
			bool real = k < ARRAY_SIZE(real_tables);
			u64 lcns[4] = {};
			u32 j;
			u8 *h;

			for (j = 0; j < cpp; j++)
				lcns[j] = 100 + 4 * k + j;
			args_for(&a, &t, tid, real ? 0xE0C0 : 0xE030, 0, true, lcns);
			a.tsa_len = 0x40;
			KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
			KUNIT_EXPECT_EQ(test, pg.real_addr, real);
			KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
			h = pg.data;
			for (j = 0; j < cpp; j++)
				KUNIT_EXPECT_EQ(test, refs_le64(h + 0x20 + 8 * j),
						lcns[j]);
			KUNIT_ASSERT_EQ(test, refs_overlay_patch(t.ov, lcns[0] *
								 bp->cluster_size,
								 pg.data, pg.size), 0);
			if (real) {
				/* read as a real-addressed page: no map */
				KUNIT_ASSERT_EQ(test, refs_page_read(&t.pc, NULL,
								     &pg.ref, tid,
								     REFS_PAGE_ROOT,
								     &rd), 0);
				refs_page_put(rd);
				/* a real LCN outside the volume is refused */
				lcns[0] = bp->clusters;
				KUNIT_EXPECT_EQ(test, refs_wpage_init(&bad, &a),
						-EINVAL);
			}
			refs_wpage_free(&pg);
		}
		tvol_close(&t);
	}
}

/* A row of @t whose key is @k and whose value is @vlen bytes from @v */
static int v1x_row(struct refs_wpage *pg, const u8 *k, u16 klen, const u8 *v,
		   u32 vlen, u16 flags)
{
	struct refs_row row = { .key = k, .key_len = klen, .val = v,
				.val_len = vlen, .flags = flags };

	return refs_wpage_add_row(pg, &row);
}

/*
 * ReFS 1.x (spec 057 T022 (b), (c)): the root of every table kind with the
 * words of F-V1X-049 and the key index end of F-V1X-051, the page header of
 * F-V1X-005, u32 key index entries, and what is refused
 */
static void wpage_v1x_roots(struct kunit *test)
{
	static const struct {
		u32 schema, root, word4, end, size;
		int own;	/* 0 none, 1 always, 2 either */
	} k[] = {
		{ 0x110, 0xA8, 0x10028, 0x320, 0x410, 2 },
		{ 0x120, 0x88, 0x10028, 0x160, 0x160, 0 },
		{ 0x130, 0xE8, 0x10028, 0x3698, 0x4000, 1 },
		{ 0x140, 0xE8, 0x10028, 0x3698, 0x4000, 1 },
		{ 0x150, 0xE8, 0x10028, 0x3698, 0x4000, 1 },
		{ 0xE010, 0x38, 0xE0100028, 0x4000, 0x4000, 0 },
		{ 0xE030, 0xF0, 0x28, 0x3690, 0x4000, 1 },
		{ 0xE040, 0xF0, 0x28, 0x3690, 0x4000, 1 },
		{ 0xE060, 0xF0, 0x28, 0x3690, 0x4000, 1 },
	};
	u64 lcn[REFS_REF_LCNS] = { 0x123 };
	struct refs_w1x_own own = {};
	struct refs_vbr v;
	u8 key[16] = { 1 }, val[64] = { 1 };
	u32 i, w;

	for (i = 0; i < 2 * ARRAY_SIZE(k); i++) {
		const u32 n = i / 2;
		bool with = i % 2;
		struct refs_wpage_args a = { .v = &v, .table_id = 0x701,
					     .schema = k[n].schema, .root = true,
					     .lcns = lcn, .clock = 7,
					     .tree_rows = 1, .vol_value = 2,
					     .tsa_len = k[n].root - 0x28 };
		u32 head = k[n].size == 0x4000 ? 0 : 0x30;
		u32 end = head + k[n].end, rest = k[n].size - k[n].end;
		struct refs_wpage pg;
		const u8 *d, *h;

		rb_v1x_geom(&v, 1 + with, 4096);
		a.root_flags = !with;
		if (with) {
			KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&own, rest ? rest :
								0xF0), 0);
			a.own = &own;
		}
		if ((with && !k[n].own) || (!with && k[n].own == 1)) {
			KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
			refs_w1x_own_release(&own);
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		KUNIT_ASSERT_EQ(test, v1x_row(&pg, key, 16, val, 64, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
		KUNIT_ASSERT_EQ(test, pg.size, head + k[n].size);
		d = pg.data;
		KUNIT_EXPECT_EQ(test, refs_le64(d), 0x123);
		KUNIT_EXPECT_EQ(test, refs_le64(d + 8), 7);
		KUNIT_EXPECT_EQ(test, refs_le64(d + 0x10), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(d + 0x18), 0x701);
		KUNIT_EXPECT_EQ(test, refs_le64(d + 0x20), 1);
		KUNIT_EXPECT_EQ(test, refs_le64(d + 0x28), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(d + 0x30), k[n].root);
		KUNIT_EXPECT_EQ(test, refs_le32(d + 0x34), k[n].word4);
		KUNIT_EXPECT_EQ(test, refs_le32(d + 0x38), !with);
		KUNIT_EXPECT_EQ(test, refs_le32(d + 0x3C), k[n].schema);
		KUNIT_EXPECT_EQ(test, refs_le32(d + 0x40), k[n].schema);
		KUNIT_EXPECT_EQ(test, refs_le32(d + 0x44), 2);
		KUNIT_EXPECT_EQ(test, refs_le64(d + 0x48), 0);
		/* a root in a row value leaves its count at 0 (F-V1X-045) */
		KUNIT_EXPECT_EQ(test, refs_le64(d + 0x50), head ? 0 : 1);
		h = d + 0x30 + k[n].root;
		w = (u32)(end - (h - d));
		KUNIT_EXPECT_EQ(test, refs_le32(h), 0x20);
		KUNIT_EXPECT_EQ(test, h[0x0D], 2);
		KUNIT_EXPECT_EQ(test, refs_le32(h + 0x10), w - 4);
		KUNIT_EXPECT_EQ(test, refs_le32(h + 0x18), w);
		KUNIT_EXPECT_EQ(test, refs_le32(h + 0x1C), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(h + w - 4), 0x20);
		if (rest)
			KUNIT_EXPECT_EQ(test, refs_le32(d + end),
					with ? 0x38 : 0);
		refs_wpage_free(&pg);
		/* another area length, delta keys, an unknown kind */
		a.tsa_len += 8;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		a.tsa_len -= 8;
		a.delta_keys = true;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
		a.delta_keys = false;
		a.schema = 0x170;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EOPNOTSUPP);
		refs_w1x_own_release(&own);
	}
}

/* Pages below a 1.x root, their rows and the 0x18-byte reference */
static void wpage_v1x_rows(struct kunit *test)
{
	u64 lcn[REFS_REF_LCNS] = { 0x123 };
	struct refs_pageref ref;
	struct refs_vbr v;
	u8 key[16] = { 1 }, val[64] = { 1 }, raw[REFS_V1X_REF_SIZE];

	rb_v1x_geom(&v, 1, 4096);
	/* an inner page below a root: 0x18-byte references, flags 0x1, 0x2 */
	{
		struct refs_wpage_args a = { .v = &v, .table_id = 0x701,
					     .level = 1, .schema = 0x130,
					     .lcns = lcn };
		struct refs_wpage pg;

		KUNIT_ASSERT_EQ(test, refs_pageref_build(&ref, REFS_CSUM_CRC64,
							 lcn, 1, val, 64), 0);
		KUNIT_ASSERT_EQ(test, refs_pageref_put_v1x(raw, &ref), 0);
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		KUNIT_EXPECT_EQ(test, v1x_row(&pg, key, 16, val, 0x30, 0), -EINVAL);
		KUNIT_EXPECT_EQ(test, v1x_row(&pg, key, 16, raw, 0x18, 8), -EINVAL);
		KUNIT_EXPECT_EQ(test, v1x_row(&pg, key, 16, raw, 0x18, 0), 0);
		KUNIT_EXPECT_EQ(test, v1x_row(&pg, NULL, 0, raw, 0x18, 2), 0);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(pg.data + 0x30), 8);
		KUNIT_EXPECT_EQ(test, pg.data[0x38 + 0x0D], 1);
		KUNIT_EXPECT_EQ(test, refs_le32(pg.data + 0x38 + 0x18), 0x3FC8);
		KUNIT_EXPECT_EQ(test, refs_le32(pg.data + 0x3FFC), 0x58);
		refs_wpage_free(&pg);

		/* a leaf: 0x8 is kept, 3.x's 0x1 and compact rows are not */
		a.level = 0;
		KUNIT_ASSERT_EQ(test, refs_wpage_init(&pg, &a), 0);
		KUNIT_EXPECT_EQ(test, v1x_row(&pg, key, 16, val, 64, 8), 0);
		key[0]++;
		KUNIT_EXPECT_EQ(test, v1x_row(&pg, key, 16, val, 64, 1), -EINVAL);
		KUNIT_EXPECT_EQ(test, v1x_row(&pg, key, 16, val, 64, 0x40),
				-EOPNOTSUPP);
		KUNIT_ASSERT_EQ(test, refs_wpage_seal(&pg), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(pg.data + 0x38 + 0x20 + 8), 8);
		refs_wpage_free(&pg);
		/* a block past the end */
		lcn[0] = 4096;
		KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
	}

	/* the reference: one block, CRC-64 */
	KUNIT_EXPECT_EQ(test, refs_le64(raw), 0x123);
	KUNIT_EXPECT_EQ(test, refs_le64(raw + 8), 0x808020000ULL);
	ref.lcn[1] = 1;
	KUNIT_EXPECT_EQ(test, refs_pageref_put_v1x(raw, &ref), -EINVAL);
	ref.lcn[1] = 0;
	ref.csum_type = REFS_CSUM_CRC32C;
	KUNIT_EXPECT_EQ(test, refs_pageref_put_v1x(raw, &ref), -EINVAL);
}

/* 3.x takes neither of the two arguments of 1.x roots */
static void wpage_v1x_args(struct kunit *test)
{
	const u64 lcn[REFS_REF_LCNS] = { 0 };
	struct refs_wpage_args a = { .table_id = 0x701, .schema = 0x130,
				     .root = true, .lcns = lcn, .tsa_len = 0x40 };
	struct refs_w1x_own own;
	struct refs_wpage pg;
	struct tvol t;

	tvol_open(test, &rb_layouts[0], &t);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&own, 0x968), 0);
	a.v = &t.v;
	a.root_flags = 1;
	KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
	a.root_flags = 0;
	a.own = &own;
	KUNIT_EXPECT_EQ(test, refs_wpage_init(&pg, &a), -EINVAL);
	refs_w1x_own_release(&own);
	tvol_close(&t);
}

static struct kunit_case refs_wpage_test_cases[] = {
	KUNIT_CASE(wpage_geometry),
	KUNIT_CASE(wpage_header),
	KUNIT_CASE(wpage_schema_flags),
	KUNIT_CASE(wpage_selector),
	KUNIT_CASE(wpage_keyed_rows),
	KUNIT_CASE(wpage_rows),
	KUNIT_CASE(wpage_boundary_sizes),
	KUNIT_CASE(wpage_row_rules),
	KUNIT_CASE(wpage_read_virtual),
	KUNIT_CASE(wpage_real_addressed),
	KUNIT_CASE(wpage_v1x_roots),
	KUNIT_CASE(wpage_v1x_rows),
	KUNIT_CASE(wpage_v1x_args),
	{}
};

static struct kunit_suite refs_wpage_test_suite = {
	.name = "refs_wpage",
	.test_cases = refs_wpage_test_cases,
};

kunit_test_suite(refs_wpage_test_suite);
