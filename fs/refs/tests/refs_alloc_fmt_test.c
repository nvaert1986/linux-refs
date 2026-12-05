// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_fmt_test.c - KUnit tests for format mode (spec 031 T038 to
 * T043): the layouts of the 2 GiB grid volumes of F-WR-066 at 4 KiB and
 * 64 KiB, the refusals of the layout check, the rows of the three tables
 * as F-WR-068 and F-WR-034 describe them, the summary area of F-WR-096,
 * the allocated set after the pages of F-WR-068 are taken, the metadata
 * count of Q-097 (2), and the page estimate against the bulk build of spec
 * 032. The layouts are typed from the facts; the images are not read here
 * (the grid comparison is refs_alloc_fmt_grid_test.c). Test data is
 * invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_btree.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "../refs_wbulk.h"
#include "refs_alloc_fix.h"
#include "refs_build.h"

#define NCONT	31

static const unsigned int minors[3] = { 4, 7, 14 };

struct fl {
	struct refs_alloc_layout l;
	u64 cid[NCONT];
	u8 cls[NCONT];
};

/* The 2 GiB (1,984 MiB) volume of @minor, F-WR-066 and F-WR-017 */
static void fl_make(struct fl *f, unsigned int minor, u32 cs)
{
	struct refs_alloc_layout *l = &f->l;
	u64 s = cs == 4096 ? 1 : 16;
	u32 i;

	memset(f, 0, sizeof(*f));
	l->minor = minor;
	l->cluster_size = cs;
	l->cont_clusters = 0x4000 / s;
	l->clusters = NCONT * l->cont_clusters;
	l->part_clusters = 2130640896ULL / cs;
	l->ckpt[0] = cs == 4096 ? 0x13F8 : 0x161;
	l->ckpt[1] = cs == 4096 ? 0xEE34 : 0xF00;
	l->r22 = 0x4000 / s;
	l->ncont = NCONT;
	if (minor == 4) {
		l->log_start = 0x10000 / s;
		l->log_end = 0x30000 / s;
		l->ctl[0] = cs == 4096 ? 0x30 : 0x27;
		l->ctl[1] = cs == 4096 ? 0x31 : 0x28;
		l->r20[0] = 0x30000 / s;
		l->r20[1] = 0x34000 / s;
	} else {
		l->log_start = 0x10000 / s;
		l->log_end = 0x20000 / s;
		l->ctl[0] = 0x8000 / s;
		l->ctl[1] = 0x8000 / s + 1;
		l->r20[0] = 0x20000 / s;
		l->r20[1] = 0x24000 / s;
		l->area24_live = minor == 7;
	}
	l->nr20 = 2;
	for (i = 0; i < NCONT; i++) {
		f->cid[i] = i + 2;
		f->cls[i] = REFS_ACLS_DATA;
	}
	f->cls[0] = REFS_ACLS_META;
	f->cls[3] = REFS_ACLS_META;
	f->cls[1] = REFS_ACLS_OWN22;
	f->cls[NCONT - 1] = REFS_ACLS_TAIL;
	if (minor == 4) {
		for (i = 4; i < 12; i++)
			f->cls[i] = REFS_ACLS_LOG;
		f->cls[12] = REFS_ACLS_OWN20;
		f->cls[13] = REFS_ACLS_OWN20;
		f->cls[2] = REFS_ACLS_RESERVED;
		f->cls[14] = REFS_ACLS_RESERVED;
	} else {
		for (i = 4; i < 8; i++)
			f->cls[i] = REFS_ACLS_LOG;
		f->cls[8] = REFS_ACLS_OWN20;
		f->cls[9] = REFS_ACLS_OWN20;
		f->cls[2] = REFS_ACLS_META;
		for (i = 10; i < (minor == 7 ? 11 : 15); i++)
			f->cls[i] = REFS_ACLS_RESERVED;
	}
	l->cid = f->cid;
	l->cls = f->cls;
}

/* T038: the layouts of the grid are accepted, the broken ones refused */
static void fmt_layout_check(struct kunit *test)
{
	struct fl *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	enum refs_aq why;
	u32 m, c;

	KUNIT_ASSERT_NOT_NULL(test, f);
	for (m = 0; m < 3; m++)
		for (c = 0; c < 2; c++) {
			fl_make(f, minors[m], c ? 65536 : 4096);
			KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), 0);
		}
	fl_make(f, 7, 4096);
	f->l.minor = 5;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EOPNOTSUPP);
	fl_make(f, 7, 4096);
	f->l.cluster_size = 8192;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, why, REFS_AQ_FORMAT_CS);
	/* fewer containers than Windows formats (3.4: 18, 3.7: 13, 3.14: 17) */
	fl_make(f, 7, 4096);
	f->l.clusters = 12 * f->l.cont_clusters;
	f->l.ncont = 12;
	f->l.part_clusters = f->l.clusters;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* not whole containers, partition smaller than the volume */
	fl_make(f, 7, 4096);
	f->l.clusters += 1;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->l.part_clusters = f->l.clusters - 1;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* the log overlaps a range of table 0x20 */
	fl_make(f, 7, 4096);
	f->l.log_end = f->l.r20[0] + f->l.cont_clusters;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* table 0x22's range inside the log */
	fl_make(f, 7, 4096);
	f->l.r22 = f->l.log_start;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* a checkpoint inside table 0x20's range, outside the volume, across
	 * a container border, below 0x1F
	 */
	fl_make(f, 7, 4096);
	f->l.ckpt[0] = f->l.r20[0] + 8;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->l.ckpt[1] = f->l.clusters - 2;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->l.ckpt[1] = 0x8000 - 2;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->l.ckpt[0] = 0x10;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* the two checkpoints overlap */
	fl_make(f, 7, 4096);
	f->l.ckpt[1] = f->l.ckpt[0] + 2;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* a control block inside the log */
	fl_make(f, 7, 4096);
	f->l.ctl[0] = f->l.log_start + 8;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* no range for table 0x20, too many, not in key order */
	fl_make(f, 7, 4096);
	f->l.nr20 = 0;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->l.r20[1] = f->l.r20[0] - f->l.cont_clusters;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* classes that contradict the ranges */
	fl_make(f, 7, 4096);
	f->cls[1] = REFS_ACLS_META;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->cls[0] = REFS_ACLS_DATA;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->cls[NCONT - 1] = REFS_ACLS_META;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->cls[5] = REFS_ACLS_DATA;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->cls[20] = REFS_ACLS_UNKNOWN;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	fl_make(f, 7, 4096);
	f->cid[3] = 0;
	KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&f->l, &why), -EINVAL);
	/* a failed format releases what it made */
	{
		struct refs_alloc *al = fx_new(test);

		fl_make(f, 7, 4096);
		f->l.nr20 = 0;
		KUNIT_EXPECT_EQ(test, refs_alloc_format(&f->l, al), -EINVAL);
		KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].n, 0);
	}
}

struct erow {
	u64 start, len;
	u16 free, flags;
};

static void rows_check(struct kunit *test, const struct refs_alloc *al,
		       const struct erow *e, u32 n)
{
	u32 i;

	KUNIT_ASSERT_EQ(test, al->t[REFS_AT_MEDIUM].n, n);
	for (i = 0; i < n; i++) {
		const struct refs_arow *r = &al->t[REFS_AT_MEDIUM].rows[i];

		KUNIT_EXPECT_EQ(test, r->start, e[i].start);
		KUNIT_EXPECT_EQ(test, r->len, e[i].len);
		KUNIT_EXPECT_EQ(test, r->free, e[i].free);
		KUNIT_EXPECT_EQ(test, r->flags, e[i].flags);
	}
}

/*
 * T039: the rows of table 0x21 right after format, 4 KiB: the layout of
 * F-WR-068 and F-WR-034 per version. The bits of the fixed set are in: the
 * free counts are the row length less them.
 */
static void fmt_rows(struct kunit *test)
{
	static const struct erow r34[] = {
		{ 0x0, 0x4000, 0x4000 - 56, 1 },
		{ 0x8000, 0x4000, 0x4000, 5 },
		{ 0xC000, 0x4000, 0x4000 - 4, 1 },
		{ 0x38000, 0x4000, 0x4000, 5 },
		{ 0x3C000, 0x3C000 - 0x4000 + 0x4000 - 0x0, 0xFFFF, 2 },
		{ 0x78000, 0x4000, 0x4000 - 4, 1 },
	};
	static const struct erow r37[] = {
		{ 0x0, 0x4000, 0x4000 - 52, 1 },
		{ 0x4000, 0x4000, 0, 2 },
		{ 0x8000, 0x4000, 0x4000 - 4, 1 },
		{ 0xC000, 0x4000, 0x4000 - 4, 1 },
		{ 0x10000, 0x10000, 0, 2 },
		{ 0x20000, 0x4000, 0, 2 },
		{ 0x24000, 0x4000, 0, 2 },
		{ 0x28000, 0x4000, 0x4000, 5 },
		{ 0x2C000, 0x4C000, 0xFFFF, 2 },
		{ 0x78000, 0x4000, 0x4000 - 4, 1 },
	};
	struct fl *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct refs_alloc *al = fx_new(test);
	struct refs_acheck rep = {};
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	/* 3.4: no row for the log and the ranges of tables 0x20 and 0x22 */
	fl_make(f, 4, 4096);
	KUNIT_ASSERT_EQ(test, refs_alloc_format(&f->l, al), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(al, &rep), 0);
	/* the data run: 0x3C000 to 0x78000 */
	{
		struct erow e[ARRAY_SIZE(r34)];

		memcpy(e, r34, sizeof(e));
		e[4].len = 0x78000 - 0x3C000;
		/* the checkpoint at 0xEE34 is in the third row, the control
		 * blocks 0x30 to 0x33 in the first
		 */
		rows_check(test, al, e, ARRAY_SIZE(e));
	}
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[4].nc, 1);
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_CONTAINER].n, 2);
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_SMALL].n, 2);
	KUNIT_EXPECT_TRUE(test, al->t[REFS_AT_MEDIUM].rows[1].pinned);
	refs_alloc_release(al);
	/* 3.7 */
	fl_make(f, 7, 4096);
	KUNIT_ASSERT_EQ(test, refs_alloc_format(&f->l, al), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(al, &rep), 0);
	rows_check(test, al, r37, ARRAY_SIZE(r37));
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[1].nc, 0xFFFF);
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[8].nc, 0);
	/* the 12 clusters at 0x24 are live container table pages */
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_SMALL].rows[0].free, 0);
	KUNIT_EXPECT_TRUE(test, al->fixed.dual);
	refs_alloc_release(al);
	/* 3.14: five reserved containers, 0x28000 plain, four with the bit 0x400 */
	fl_make(f, 14, 4096);
	KUNIT_ASSERT_EQ(test, refs_alloc_format(&f->l, al), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(al, &rep), 0);
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].n, 14);
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[7].flags, 5);
	for (i = 8; i < 12; i++) {
		KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[i].flags, 9);
		KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[i].start,
				0x28000 + (u64)(i - 7) * 0x4000);
	}
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_SMALL].rows[0].free, 12);
	KUNIT_EXPECT_FALSE(test, al->fixed.dual);
	KUNIT_EXPECT_EQ(test, al->cont[11].flags, 0x2440);
	KUNIT_EXPECT_EQ(test, al->cont[10].flags, 0x2040);
	refs_alloc_release(al);
}

static u64 count_bits(const struct refs_alloc *al)
{
	u64 n = 0;
	u32 t, i;

	for (t = 0; t < REFS_AT_COUNT; t++)
		for (i = 0; i < al->t[t].n; i++)
			if (al->t[t].rows[i].bm)
				n += refs_arow_set_bits(&al->t[t].rows[i]);
	return n;
}

/* The pages of a Windows format of this version (F-WR-068), first fit */
static void take_pages(struct kunit *test, struct refs_alloc *al,
		       unsigned int minor, u32 cs)
{
	u32 cpp = cs == 4096 ? 4 : 1;
	u32 np = minor == 4 ? 42 : 40, na = minor == 14 ? 6 : 4;
	u32 nc = minor == 7 ? 0 : 3, i;
	struct refs_walloc_place pl;

	/* 64 KiB: the same page counts, the sizes follow from @cpp */
	for (i = 0; i < np; i++)
		KUNIT_ASSERT_EQ(test, refs_alloc_take(al, REFS_WA_PAGE, cpp, &pl), 0);
	for (i = 0; i < na; i++)
		KUNIT_ASSERT_EQ(test, refs_alloc_take(al, REFS_WA_PAGE_ALLOC, cpp,
						      &pl), 0);
	for (i = 0; i < nc; i++)
		KUNIT_ASSERT_EQ(test, refs_alloc_take(al, REFS_WA_PAGE_CONT, cpp,
						      &pl), 0);
}

/*
 * T039, T041: the allocated set after the pages of F-WR-068 are taken: 260
 * clusters on 3.4 and 3.14, 240 on 3.7 (the 12 clusters at 0x24 marked in
 * two tables count once), and the metadata count of Q-097 (2): the
 * containers of the log, 0x20 and 0x22 plus 0xAC (3.4) or 0xE0.
 */
static void fmt_set_and_meta(struct kunit *test)
{
	static const u64 want_alloc[3] = { 260, 240, 260 };
	static const u64 want_meta[3] = { 0x2C0AC, 0x1C0E0, 0x1C0E0 };
	struct fl *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct refs_alloc *al = fx_new(test);
	struct refs_acheck rep = {};
	u32 m;

	KUNIT_ASSERT_NOT_NULL(test, f);
	for (m = 0; m < 3; m++) {
		u64 free0;

		fl_make(f, minors[m], 4096);
		KUNIT_ASSERT_EQ(test, refs_alloc_format(&f->l, al), 0);
		free0 = al->sum[REFS_AT_MEDIUM].free;
		take_pages(test, al, minors[m], 4096);
		refs_alloc_commit(al);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(al, &rep), 0);
		KUNIT_EXPECT_EQ(test, count_bits(al) -
				(al->fixed.dual ? 12 : 0), want_alloc[m]);
		KUNIT_EXPECT_EQ(test, al->sum[REFS_AT_MEDIUM].meta, want_meta[m]);
		/* the free count moved by the pages of table 0x21 only */
		KUNIT_EXPECT_EQ(test, free0 - al->sum[REFS_AT_MEDIUM].free,
				(u64)(minors[m] == 4 ? 42 : 40) * 4);
		refs_alloc_release(al);
	}
}

/* T040: the summary area of table 0x21 at format (F-WR-096) */
static void fmt_area(struct kunit *test)
{
	struct fl *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct refs_alloc *al = fx_new(test);
	u32 m, c;

	KUNIT_ASSERT_NOT_NULL(test, f);
	for (m = 0; m < 3; m++)
		for (c = 0; c < 2; c++) {
			u32 cs = c ? 65536 : 4096;
			u64 base = c ? 0x1000 : 0x10000;
			struct refs_aemit em;
			const u8 *a;

			fl_make(f, minors[m], cs);
			KUNIT_ASSERT_EQ(test, refs_alloc_format(&f->l, al), 0);
			KUNIT_ASSERT_EQ(test, refs_alloc_emit(al, REFS_AT_MEDIUM, &em), 0);
			a = em.area;
			KUNIT_EXPECT_EQ(test, em.area_len, REFS_AAREA_FMT_LEN);
			KUNIT_EXPECT_EQ(test, refs_le64(a), 2);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 8), f->l.clusters);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x10),
					al->sum[REFS_AT_MEDIUM].free);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x18), 0);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x28), base);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x30),
					minors[m] == 14 ? (c ? 0x100 : 0x1000) :
							  (c ? 0x50 : 0x500));
			/* two zones, then zeros */
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x38), 0);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x40), 2 * f->l.cont_clusters);
			KUNIT_EXPECT_EQ(test, refs_le16(a + 0x48), 0x011);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x4A), 2 * f->l.cont_clusters);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x52),
					f->l.clusters - 2 * f->l.cont_clusters);
			KUNIT_EXPECT_EQ(test, refs_le16(a + 0x5A), 0x111);
			KUNIT_EXPECT_EQ(test, refs_le64(a + 0x5C), 0);
			refs_alloc_emit_release(&em);
			/* the total reserved right after format (F-WR-096) */
			{
				u64 res, k = c ? 8 : 0x20;
				u64 rsv = minors[m] == 4 ? 2 : minors[m] == 7 ? 1 : 5;
				u64 r6 = minors[m] == 14 ? (c ? 0x100 : 0x1000) :
							   (c ? 0x50 : 0x500);

				KUNIT_EXPECT_EQ(test, refs_alloc_reserve(al, &res), 0);
				KUNIT_EXPECT_EQ(test, res,
						base + r6 + rsv * f->l.cont_clusters + k);
			}
			refs_alloc_release(al);
		}
}

/* The area and the rows of table 0x20 and 0x22 (F-WR-018) */
static void fmt_small_tables(struct kunit *test)
{
	struct fl *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct refs_alloc *al = fx_new(test);
	u32 m;

	KUNIT_ASSERT_NOT_NULL(test, f);
	for (m = 0; m < 3; m++) {
		struct refs_aemit em;

		fl_make(f, minors[m], 4096);
		KUNIT_ASSERT_EQ(test, refs_alloc_format(&f->l, al), 0);
		take_pages(test, al, minors[m], 4096);
		refs_alloc_commit(al);
		/* table 0x20: two rows of 0x4000, +0x08 0x8000, free by its rows */
		KUNIT_ASSERT_EQ(test, refs_alloc_emit(al, REFS_AT_CONTAINER, &em), 0);
		KUNIT_EXPECT_EQ(test, em.n, 2);
		KUNIT_EXPECT_EQ(test, refs_le64(em.area + 8), 0x8000);
		KUNIT_EXPECT_EQ(test, refs_le64(em.area + 0x10),
				0x8000 - (minors[m] == 14 ? 24 : 16));
		KUNIT_EXPECT_EQ(test, refs_le64(em.area), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(em.area + 0x18), 0);
		refs_alloc_emit_release(&em);
		/* table 0x22: +0x08 0x400C, +0x10 0x4000 (3.7: the area is live) */
		KUNIT_ASSERT_EQ(test, refs_alloc_emit(al, REFS_AT_SMALL, &em), 0);
		KUNIT_EXPECT_EQ(test, em.n, 2);
		KUNIT_EXPECT_EQ(test, refs_le64(em.area + 8), 0x400C);
		KUNIT_EXPECT_EQ(test, refs_le64(em.area + 0x10), 0x4000);
		refs_alloc_emit_release(&em);
		/* rows without a live page of a format-1 row on 3.4: 1, 7 and 0xA */
		KUNIT_ASSERT_EQ(test, refs_alloc_emit(al, REFS_AT_SMALL, &em), 0);
		if (minors[m] == 4) {
			KUNIT_EXPECT_EQ(test, refs_le16(em.row[0].val + 0x16), 7);
			KUNIT_EXPECT_EQ(test, refs_le16(em.row[1].val + 0x16), 0xA);
		} else {
			KUNIT_EXPECT_EQ(test, refs_le16(em.row[1].val + 0x16), 0);
		}
		refs_alloc_emit_release(&em);
		refs_alloc_release(al);
	}
	/* a format-mode allocator only */
	{
		struct refs_aemit em;

		KUNIT_ASSERT_EQ(test, cv_volume(al, 7), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_emit(al, REFS_AT_MEDIUM, &em), -EINVAL);
		refs_alloc_release(al);
	}
}

struct cnt {
	const struct refs_vbr *v;
	u32 puts, cpp;
	u64 next;
};

static int cnt_put(void *ctx, const struct refs_wnode *n,
		   const struct refs_pageref *old, struct refs_pageref *out)
{
	struct cnt *c = ctx;
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 j;
	int ret;

	for (j = 0; j < c->cpp; j++)
		lcns[j] = 8 + c->next++;
	c->puts++;
	refs_wnode_args(n, &a);
	a.volsig = RB_VOLSIG;
	a.clock = 1;
	a.lcns = lcns;
	ret = refs_wpage_init(&pg, &a);
	if (!ret)
		ret = refs_wnode_emit(n, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret)
		*out = pg.ref;
	refs_wpage_free(&pg);
	return ret;
}

static const struct refs_wtree_ops cnt_wops = { .put = cnt_put };

/*
 * T042: the page count refs_alloc_table_pages() gives is the page count the
 * bulk build of spec 032 makes of the emitted rows, both fill shares
 */
static void fmt_table_pages(struct kunit *test)
{
	static const struct refs_bparams bp[2] = { { 14, 4096, 8192 },
						   { 4, 65536, 512 } };
	struct fl *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct refs_alloc *al = fx_new(test);
	u32 k, pct;

	KUNIT_ASSERT_NOT_NULL(test, f);
	for (k = 0; k < 2; k++) {
		u32 cs = bp[k].cluster_size, t;
		u8 sec[REFS_VBR_SECTOR_SIZE];
		struct refs_vbr *v = kunit_kzalloc(test, sizeof(*v), GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, v);
		rb_vbr(sec, &bp[k]);
		KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec),
						     rb_bytes(&bp[k]), false, v), 0);
		fl_make(f, bp[k].minor, cs);
		KUNIT_ASSERT_EQ(test, refs_alloc_format(&f->l, al), 0);
		take_pages(test, al, bp[k].minor, cs);
		refs_alloc_commit(al);
		for (t = 0; t < REFS_AT_COUNT; t++)
			for (pct = 50; pct <= 100; pct += 25) {
				struct refs_aemit em;
				struct refs_row *rows;
				struct refs_wbulk a = {};
				struct refs_pageref root;
				struct cnt c = { .v = v, .cpp = v->clusters_per_page };
				u64 below = 0;
				u32 i, est = 0;

				KUNIT_ASSERT_EQ(test, refs_alloc_emit(al, t, &em), 0);
				rows = kunit_kzalloc(test, em.n * sizeof(*rows),
						     GFP_KERNEL);
				KUNIT_ASSERT_NOT_NULL(test, rows);
				for (i = 0; i < em.n; i++) {
					rows[i].key = em.row[i].key;
					rows[i].key_len = REFS_AROW_KEY_LEN;
					rows[i].val = em.row[i].val;
					rows[i].val_len = em.row[i].vlen;
				}
				a.v = v;
				a.ops = &cnt_wops;
				a.ops_ctx = &c;
				a.table_id = t == REFS_AT_MEDIUM ? 0x21 :
					     t == REFS_AT_CONTAINER ? 0x20 : 0x22;
				a.schema = 0xE010;
				a.cmp = refs_cmp_u64_pair;
				a.tsa = em.area;
				a.tsa_len = em.area_len;
				a.fill_pct = pct;
				KUNIT_ASSERT_EQ(test, refs_wtree_bulk(&a, rows, em.n,
								      &root, &below, NULL), 0);
				KUNIT_ASSERT_EQ(test, refs_alloc_table_pages(al, t,
									     v->page_size, pct,
									     &est), 0);
				KUNIT_EXPECT_EQ(test, est, c.puts);
				KUNIT_EXPECT_EQ(test, est, below + 1);
				refs_alloc_emit_release(&em);
			}
		refs_alloc_release(al);
	}
	KUNIT_EXPECT_EQ(test, refs_alloc_table_pages(al, REFS_AT_MEDIUM, 4096, 90,
						     &k), -EINVAL);
}

static struct kunit_case refs_alloc_fmt_test_cases[] = {
	KUNIT_CASE(fmt_layout_check),
	KUNIT_CASE(fmt_rows),
	KUNIT_CASE(fmt_set_and_meta),
	KUNIT_CASE(fmt_area),
	KUNIT_CASE(fmt_small_tables),
	KUNIT_CASE(fmt_table_pages),
	{}
};

static struct kunit_suite refs_alloc_fmt_test_suite = {
	.name = "refs_alloc_fmt",
	.test_cases = refs_alloc_fmt_test_cases,
};

kunit_test_suite(refs_alloc_fmt_test_suite);
