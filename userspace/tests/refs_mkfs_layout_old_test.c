// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_layout_old_test.c - the layout of 3.1, 3.2 and 3.3 (spec 047
 * T003 to T007): every worked example F-WR-103, F-WR-125 "Q-110 (3)" and
 * F-WR-130 give, typed here from the fact text and not from the code, the
 * minimum sizes, the band items that are H, and the refusals. Userspace
 * only; no image is read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_mkfs.h"

#define CONT	0x4000000ULL

static int lay(u32 minor, u64 containers, u32 cs, struct refs_mkfs_layout *l)
{
	struct refs_mkfs_in in = { .minor = minor, .cluster_size = cs,
				   .sector_size = 512,
				   .target_bytes = containers * CONT };

	return refs_mkfs_layout_old(&in, l);
}

struct run {
	u64 start, len;
};

static void expect_runs(struct kunit *test, const struct refs_mkfs_run *r,
			u32 n, const struct run *want, u32 nw)
{
	u32 i;

	KUNIT_EXPECT_EQ(test, n, nw);
	for (i = 0; i < n && i < nw; i++) {
		KUNIT_EXPECT_EQ(test, r[i].start, want[i].start);
		KUNIT_EXPECT_EQ(test, r[i].len, want[i].len);
	}
}

static bool has_resv(const struct refs_mkfs_layout *l, u64 lcn)
{
	u32 i;

	for (i = 0; i < l->old.nresv; i++)
		if (l->old.resv[i] == lcn)
			return true;
	return false;
}

static u64 total(const struct refs_mkfs_run *r, u32 n)
{
	u64 t = 0;
	u32 i;

	for (i = 0; i < n; i++)
		t += r[i].len;
	return t;
}

/* F-WR-103 "Per-size layout": 3.1/3.2 640 MiB (T 0x28000) at 4 KiB */
static void ex_640_31(struct kunit *test)
{
	static const struct run r22[] = { { 0x24, 0xC }, { 0x30, 0x658 },
					  { 0x68C, 0x21DC } };
	static const struct run r20[] = { { 0x2868, 0x374 } };
	struct refs_mkfs_layout l;
	u32 minor;

	for (minor = 1; minor <= 2; minor++) {
		KUNIT_ASSERT_EQ(test, lay(minor, 10, 4096, &l), 0);
		KUNIT_EXPECT_EQ(test, l.al.clusters, 0x28000);
		expect_runs(test, l.old.r22, l.old.n22, r22, 3);
		expect_runs(test, l.old.r20, l.old.n20, r20, 1);
		KUNIT_EXPECT_EQ(test, l.old.band_end, 0x2BDC);
		/* control 0x2BDC/0x2BDD, log 0x8000 to 0x18000 (F-WR-103) */
		KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x2BDC);
		KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x2BDD);
		KUNIT_EXPECT_EQ(test, l.al.log_start, 0x8000);
		KUNIT_EXPECT_EQ(test, l.al.log_end, 0x18000);
		KUNIT_EXPECT_EQ(test, l.old.h, 0);
		refs_mkfs_layout_free(&l);
	}
}

/* F-WR-103: 3.3 896 MiB (14 containers, the minimum) at 4 KiB */
static void ex_896_33(struct kunit *test)
{
	static const struct run r22[] = { { 0x24, 0xC }, { 0x34, 0x8E4 },
					  { 0x91C, 0x1F50 } };
	static const struct run r20[] = { { 0x286C, 0x4BC } };
	struct refs_mkfs_layout l;

	KUNIT_ASSERT_EQ(test, lay(3, 14, 4096, &l), 0);
	expect_runs(test, l.old.r22, l.old.n22, r22, 3);
	expect_runs(test, l.old.r20, l.old.n20, r20, 1);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x30);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x31);
	refs_mkfs_layout_free(&l);
}

/*
 * F-WR-103 and F-WR-125 "Q-110 (3)": 3.1 1,984 MiB at 4 KiB; F-WR-130: the
 * flags 0x6 rows at 0x4000 and 0x20000
 */
static void ex_1984_31(struct kunit *test)
{
	static const struct run r22[] = { { 0x24, 0xC }, { 0x30, 0x13C8 },
					  { 0x13FC, 0x146C } };
	static const struct run r20[] = { { 0x2868, 0xA2C } };
	struct refs_mkfs_layout l;
	u32 minor;

	for (minor = 1; minor <= 2; minor++) {
		KUNIT_ASSERT_EQ(test, lay(minor, 31, 4096, &l), 0);
		expect_runs(test, l.old.r22, l.old.n22, r22, 3);
		expect_runs(test, l.old.r20, l.old.n20, r20, 1);
		KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x3294);
		KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x3295);
		KUNIT_EXPECT_EQ(test, l.al.log_start, 0x10000);
		KUNIT_EXPECT_EQ(test, l.al.log_end, 0x20000);
		KUNIT_EXPECT_EQ(test, l.old.nresv, 2);
		KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x4000));
		KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x20000));
		/* P = ru(T x 70 / 1000) = 0xC000 (F-WR-103 item 5) */
		KUNIT_EXPECT_EQ(test, l.old.zone, 0xC000);
		refs_mkfs_layout_free(&l);
	}
}

/*
 * F-WR-103 "Small volumes": the control blocks right after E and the log
 * by size, 3.1 at 4 KiB (container counts of the captures)
 */
static void ex_small_31(struct kunit *test)
{
	static const struct {
		u64 n, ctl, log;
	} t[] = {
		{ 10, 0x2BDC, 0x8000 }, { 11, 0x2C30, 0x8000 },
		{ 15, 0x2D74, 0x8000 }, { 19, 0x2EBC, 0xC000 },
		{ 23, 0x3004, 0xC000 }, { 31, 0x3294, 0x10000 },
	};
	struct refs_mkfs_layout l;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		KUNIT_ASSERT_EQ(test, lay(1, t[i].n, 4096, &l), 0);
		KUNIT_EXPECT_EQ(test, l.al.ctl[0], t[i].ctl);
		KUNIT_EXPECT_EQ(test, l.old.band_end, t[i].ctl);
		KUNIT_EXPECT_EQ(test, l.al.log_start, t[i].log);
		KUNIT_EXPECT_EQ(test, l.al.log_end, t[i].log + 0x10000);
		KUNIT_EXPECT_EQ(test, l.old.h & REFS_MKFS_H_CTL, 0);
		refs_mkfs_layout_free(&l);
	}
}

/*
 * F-WR-103 "Per-size layout": 3.1 10 GiB at 4 KiB, 0x20 rows (0x2864,
 * 0x179C) and (0x4000, 0x1B88), log 0x8000 to 0x18000, control 0x18000;
 * reservations 0x1C000 (F-WR-130) and P = 0x30000 (F-WR-103 item 5)
 */
static void ex_10g_31(struct kunit *test)
{
	static const struct run r20[] = { { 0x2864, 0x179C },
					  { 0x4000, 0x1B88 } };
	struct refs_mkfs_layout l;

	KUNIT_ASSERT_EQ(test, lay(1, 159, 4096, &l), 0);
	expect_runs(test, l.old.r20, l.old.n20, r20, 2);
	KUNIT_EXPECT_EQ(test, l.al.log_start, 0x8000);
	KUNIT_EXPECT_EQ(test, l.al.log_end, 0x18000);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x18000);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0x30000);
	KUNIT_EXPECT_EQ(test, l.old.nresv, 2);
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x1C000));
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x30000));
	refs_mkfs_layout_free(&l);
}

/*
 * F-WR-103 "20 GiB check": T 0x4F4000. 3.1: 0x22 [0x24, 0x2864), 0x20 of
 * 0x65B0 to 0x8E14, log 0x10000 to 0x20000, control after it, reserved P =
 * 0x5C000; 3.3: 0x20 to 0x8E18, log 0x10000 to 0x30000, control 0x30/0x31,
 * reserved 0x30000 (M = 0x28000 inside the log)
 */
static void ex_20g(struct kunit *test)
{
	struct refs_mkfs_layout l;
	u32 i;

	KUNIT_ASSERT_EQ(test, lay(1, 317, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.al.clusters, 0x4F4000);
	KUNIT_EXPECT_EQ(test, l.old.r22[0].start, 0x24);
	KUNIT_EXPECT_EQ(test, l.old.r22[l.old.n22 - 1].start +
			l.old.r22[l.old.n22 - 1].len, 0x2864);
	for (i = 1; i < l.old.n22; i++)	/* one run, no gap */
		KUNIT_EXPECT_EQ(test, l.old.r22[i].start,
				l.old.r22[i - 1].start + l.old.r22[i - 1].len);
	KUNIT_EXPECT_EQ(test, total(l.old.r20, l.old.n20), 0x65B0);
	KUNIT_EXPECT_EQ(test, l.old.band_end, 0x8E14);
	KUNIT_EXPECT_EQ(test, l.al.ckpt[1], 0x982AC);
	KUNIT_EXPECT_EQ(test, l.al.log_start, 0x10000);
	KUNIT_EXPECT_EQ(test, l.al.log_end, 0x20000);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x20000);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x20001);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0x5C000);
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x5C000));
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	refs_mkfs_layout_free(&l);

	KUNIT_ASSERT_EQ(test, lay(3, 317, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.band_end, 0x8E18);
	KUNIT_EXPECT_EQ(test, l.al.log_start, 0x10000);
	KUNIT_EXPECT_EQ(test, l.al.log_end, 0x30000);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x30);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x31);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0x28000);
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x30000));
	KUNIT_EXPECT_FALSE(test, has_resv(&l, 0x28000));
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	refs_mkfs_layout_free(&l);
}

/*
 * F-WR-103: 3.3 10 GiB, log 0x8000 to 0x28000, M = 0x14000 inside it, the
 * reservation 0x28000 (one: (a) and (b) are the same container)
 */
static void ex_10g_33(struct kunit *test)
{
	struct refs_mkfs_layout l;

	KUNIT_ASSERT_EQ(test, lay(3, 159, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.al.log_start, 0x8000);
	KUNIT_EXPECT_EQ(test, l.al.log_end, 0x28000);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0x14000);
	KUNIT_EXPECT_EQ(test, l.old.nresv, 1);
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x28000));
	refs_mkfs_layout_free(&l);
}

/*
 * F-WR-103 item 5 and F-WR-130: 40 GiB at 4 KiB. 3.1: P = 0xB4000
 * reserved; 3.3: M = 0x50000 reserved and (a) = 0x4000, the control blocks
 * behind the log
 */
static void ex_40g(struct kunit *test)
{
	struct refs_mkfs_layout l;

	KUNIT_ASSERT_EQ(test, lay(1, 637, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0xB4000);
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0xB4000));
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], l.al.log_end);
	refs_mkfs_layout_free(&l);

	KUNIT_ASSERT_EQ(test, lay(3, 637, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0x50000);
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x50000));
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x4000));
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], l.al.log_end);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], l.al.log_end + 1);
	/* the rows after the first start 4 clusters after the control block */
	KUNIT_EXPECT_EQ(test, l.old.r22[0].start, 0x24);
	KUNIT_EXPECT_EQ(test, l.old.r22[1].start, l.al.ctl[0] + 4);
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	refs_mkfs_layout_free(&l);
}

/* F-WR-103: 3.1 at 100 GiB, log 0x24000 to 0x34000, control 0x34000/0x34001 */
static void ex_100g_31(struct kunit *test)
{
	struct refs_mkfs_layout l;

	KUNIT_ASSERT_EQ(test, lay(1, 1597, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.al.log_start, 0x24000);
	KUNIT_EXPECT_EQ(test, l.al.log_end, 0x34000);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x34000);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x34001);
	KUNIT_EXPECT_EQ(test, total(l.old.r22, l.old.n22), 10304);
	refs_mkfs_layout_free(&l);
}

/*
 * F-WR-103: 3.3 at 1 TiB, 4 KiB: table 0x22's second row at 0x44004 (only
 * the place: the length above 100 GiB is H, and the size is refused by
 * refs_mkfs_layout_compute())
 */
static void ex_1t_33(struct kunit *test)
{
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in = { .minor = 3, .cluster_size = 4096,
				   .sector_size = 512,
				   .target_bytes = 16381 * CONT };

	KUNIT_ASSERT_EQ(test, lay(3, 16381, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.r22[1].start, 0x44004);
	KUNIT_EXPECT_TRUE(test, l.old.h & REFS_MKFS_H_SIZE);
	refs_mkfs_layout_free(&l);
	KUNIT_EXPECT_EQ(test, refs_mkfs_layout_compute(&in, &l), -ENOTSUP);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_MAX_OLD);
}

/*
 * F-WR-103 at 64 KiB: 3.1 1 GiB log 0x800 to 0xC00 with control
 * 0x334/0x335; 2 GiB log 0x400 to 0x800, control 0x800/0x801; 10 GiB log
 * 0x800 to 0x1800, control 0x1800/0x1801. 2 GiB: P = 0xC00, 3.3 M = 0x400
 * reserved (F-WR-103 item 5)
 */
static void ex_64k(struct kunit *test)
{
	static const struct {
		u64 n, ls, le, ctl;
	} t[] = {
		{ 15, 0x800, 0xC00, 0x334 },
		{ 31, 0x400, 0x800, 0x800 },
		{ 159, 0x800, 0x1800, 0x1800 },
	};
	struct refs_mkfs_layout l;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		KUNIT_ASSERT_EQ(test, lay(1, t[i].n, 65536, &l), 0);
		KUNIT_EXPECT_EQ(test, l.al.log_start, t[i].ls);
		KUNIT_EXPECT_EQ(test, l.al.log_end, t[i].le);
		KUNIT_EXPECT_EQ(test, l.al.ctl[0], t[i].ctl);
		KUNIT_EXPECT_EQ(test, l.al.ctl[1], t[i].ctl + 1);
		KUNIT_EXPECT_EQ(test, l.old.r22[0].len, 3);
		KUNIT_EXPECT_EQ(test, total(l.old.r22, l.old.n22), 704);
		KUNIT_EXPECT_EQ(test, l.old.h, 0);
		refs_mkfs_layout_free(&l);
	}
	KUNIT_ASSERT_EQ(test, lay(1, 31, 65536, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0xC00);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, lay(3, 31, 65536, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.zone, 0x400);
	KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x400));
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x27);
	KUNIT_EXPECT_EQ(test, l.old.r22[1].start, 0x29);
	refs_mkfs_layout_free(&l);
}

/* F-WR-089: 10 and 14 containers formatted, 9 and 13 refused */
static void minimum(struct kunit *test)
{
	struct refs_mkfs_layout l;

	KUNIT_EXPECT_EQ(test, lay(1, 9, 4096, &l), -ERANGE);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_MIN);
	KUNIT_EXPECT_EQ(test, lay(2, 9, 4096, &l), -ERANGE);
	KUNIT_EXPECT_EQ(test, lay(3, 13, 4096, &l), -ERANGE);
	KUNIT_ASSERT_EQ(test, lay(2, 10, 4096, &l), 0);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, lay(3, 14, 4096, &l), 0);
	refs_mkfs_layout_free(&l);
	KUNIT_EXPECT_EQ(test, refs_mkfs_min_cont(1), 10);
	KUNIT_EXPECT_EQ(test, refs_mkfs_min_cont(3), 14);
	KUNIT_EXPECT_EQ(test, refs_mkfs_min_cont(4), 18);
	KUNIT_EXPECT_EQ(test, lay(4, 20, 4096, &l), -ENOTSUP);
}

/* FR-008: an item H inside and outside its band */
static void bands(struct kunit *test)
{
	struct refs_mkfs_layout l;

	/* 3.1 4 KiB at 3 GiB: no capture, the reserved containers are H */
	KUNIT_ASSERT_EQ(test, lay(1, 47, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.h, REFS_MKFS_H_RESV);
	refs_mkfs_layout_free(&l);
	/* 3.2 at 20 GiB was not captured, 3.1 was */
	KUNIT_ASSERT_EQ(test, lay(2, 317, 4096, &l), 0);
	KUNIT_EXPECT_TRUE(test, l.old.h & REFS_MKFS_H_RESV);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, lay(1, 317, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	refs_mkfs_layout_free(&l);
	/* 3.3 between 20 and 30 GiB and between 30 and 40 GiB (M-6 (2)) */
	KUNIT_ASSERT_EQ(test, lay(3, 400, 4096, &l), 0);
	KUNIT_EXPECT_TRUE(test, l.old.h & REFS_MKFS_H_CTL);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, lay(3, 500, 4096, &l), 0);
	KUNIT_EXPECT_TRUE(test, l.old.h & REFS_MKFS_H_CTL);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, lay(3, 300, 4096, &l), 0);
	KUNIT_EXPECT_FALSE(test, l.old.h & REFS_MKFS_H_CTL);
	refs_mkfs_layout_free(&l);
	/* 3.3 at 64 KiB: 0x27/0x28 up to 20 GiB (EXP-835), H to 40 GiB */
	KUNIT_ASSERT_EQ(test, lay(3, 300, 65536, &l), 0);
	KUNIT_EXPECT_FALSE(test, l.old.h & REFS_MKFS_H_CTL);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, lay(3, 477, 65536, &l), 0);
	KUNIT_EXPECT_TRUE(test, l.old.h & REFS_MKFS_H_CTL);
	refs_mkfs_layout_free(&l);
	/* 3.1/3.2 64 KiB log: 64 MiB to 5 GiB, H to 10 GiB (M-6 (3)) */
	KUNIT_ASSERT_EQ(test, lay(2, 80, 65536, &l), 0);
	KUNIT_EXPECT_TRUE(test, l.old.h & REFS_MKFS_H_LOG);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, lay(2, 79, 65536, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	refs_mkfs_layout_free(&l);
	/* F-WR-130's exception is copied from its captures (EXP-517) */
	KUNIT_ASSERT_EQ(test, lay(1, 19, 4096, &l), 0);
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	KUNIT_EXPECT_TRUE(test, l.old.resv0_two);
	KUNIT_EXPECT_EQ(test, l.old.resv[0], 0x4000);
	KUNIT_EXPECT_EQ(test, l.old.resv[1], 0x1C000);
	refs_mkfs_layout_free(&l);
	/* above 100 GiB */
	KUNIT_ASSERT_EQ(test, lay(1, 1598, 4096, &l), 0);
	KUNIT_EXPECT_TRUE(test, l.old.h & REFS_MKFS_H_SIZE);
	refs_mkfs_layout_free(&l);
}

/*
 * F-WR-103 M-6 (1), (3), (4): 3.1 and 3.2 at 5 GiB. 4 KiB: log 0x8000 to
 * 0x18000, ck2 0x25ED8 above the log start, the one reservation P =
 * 0x18000 at the log end, so the control blocks at E = 0x41F0. 64 KiB: log
 * 64 MiB (0x400 to 0x800), reservations P = 0x1800 and 0xC00, the
 * container after the control blocks' one
 */
static void ex_5g(struct kunit *test)
{
	struct refs_mkfs_layout l;
	u32 minor;

	for (minor = 1; minor <= 2; minor++) {
		KUNIT_ASSERT_EQ(test, lay(minor, 79, 4096, &l), 0);
		KUNIT_EXPECT_EQ(test, l.al.ckpt[1], 0x25ED8);
		KUNIT_EXPECT_EQ(test, l.al.log_start, 0x8000);
		KUNIT_EXPECT_EQ(test, l.al.log_end, 0x18000);
		KUNIT_EXPECT_EQ(test, l.old.band_end, 0x41F0);
		KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x41F0);
		KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x41F1);
		KUNIT_EXPECT_EQ(test, l.old.zone, 0x18000);
		KUNIT_EXPECT_EQ(test, l.old.nresv, 1);
		KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x18000));
		KUNIT_EXPECT_EQ(test, l.old.h, 0);
		refs_mkfs_layout_free(&l);

		KUNIT_ASSERT_EQ(test, lay(minor, 79, 65536, &l), 0);
		KUNIT_EXPECT_EQ(test, l.al.log_start, 0x400);
		KUNIT_EXPECT_EQ(test, l.al.log_end, 0x800);
		KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x800);
		KUNIT_EXPECT_EQ(test, l.old.zone, 0x1800);
		KUNIT_EXPECT_EQ(test, l.old.nresv, 2);
		KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x1800));
		KUNIT_EXPECT_TRUE(test, has_resv(&l, 0xC00));
		KUNIT_EXPECT_EQ(test, l.old.h, 0);
		refs_mkfs_layout_free(&l);
	}
}

/*
 * F-WR-103 M-6 (2), (4): 30 GiB at 4 KiB. 3.1/3.2: P = 0x88000 and a second
 * reservation at 0x28000, the container after the control blocks' one.
 * 3.3: the third form, written out from EXP-834
 */
static void ex_30g(struct kunit *test)
{
	static const struct run r22[] = { { 0x24, 0xC }, { 0x34004, 0x2834 } };
	static const struct run r20[] = { { 0x30, 0x3FD0 }, { 0x4000, 0x14C },
					  { 0x36838, 0x17C8 },
					  { 0x38000, 0x4000 } };
	struct refs_mkfs_layout l;
	u32 minor;

	for (minor = 1; minor <= 2; minor++) {
		KUNIT_ASSERT_EQ(test, lay(minor, 477, 4096, &l), 0);
		KUNIT_EXPECT_EQ(test, l.old.zone, 0x88000);
		KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x88000));
		KUNIT_EXPECT_TRUE(test, has_resv(&l, 0x28000));
		KUNIT_EXPECT_EQ(test, l.al.ctl[0], l.al.log_end);
		KUNIT_EXPECT_EQ(test, l.al.ctl[0] / 0x4000 + 1, 0x28000 / 0x4000);
		KUNIT_EXPECT_EQ(test, l.old.h, 0);
		refs_mkfs_layout_free(&l);
	}
	KUNIT_ASSERT_EQ(test, lay(3, 477, 4096, &l), 0);
	expect_runs(test, l.old.r22, l.old.n22, r22, 2);
	expect_runs(test, l.old.r20, l.old.n20, r20, 4);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x34000);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x34001);
	KUNIT_EXPECT_EQ(test, l.al.log_end, 0x34000);
	KUNIT_EXPECT_EQ(test, total(l.old.r20, l.old.n20),
			((0x774000 / 200 + 64) + 3) / 4 * 4);
	KUNIT_EXPECT_EQ(test, total(l.old.r22, l.old.n22), 10304);
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	refs_mkfs_layout_free(&l);
}

/* F-WR-103 M-6 (2): 3.3 at 20 GiB with 64 KiB (EXP-835) keeps 0x27/0x28 */
static void ex_20g_33_64k(struct kunit *test)
{
	struct refs_mkfs_layout l;

	KUNIT_ASSERT_EQ(test, lay(3, 317, 65536, &l), 0);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], 0x27);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], 0x28);
	KUNIT_EXPECT_EQ(test, l.old.h, 0);
	refs_mkfs_layout_free(&l);
}

/* "a MiB, b MiB, ..." of @n sizes */
static void sizes_join(char *t, size_t len, const u32 *mib, u32 n)
{
	size_t used = 0;
	u32 i;

	t[0] = 0;
	for (i = 0; i < n; i++)
		used += snprintf(t + used, len - used, "%s%u MiB",
				 i ? ", " : "", mib[i]);
}

/* The sizes a refusal names: the captured ones (FR-008, M-6) */
static void sizes_text(struct kunit *test)
{
	static const u32 w31[] = { 640, 704, 960, 1216, 1472, 1984, 5056,
				   10176, 20288, 30528, 40768, 102208 };
	static const u32 w33[] = { 960, 1984, 10176, 20288, 40768, 102208 };
	char t[256], w[256];

	refs_mkfs_old_sizes(1, 4096, t, sizeof(t));
	sizes_join(w, sizeof(w), w31, ARRAY_SIZE(w31));
	KUNIT_EXPECT_EQ(test, strcmp(t, w), 0);
	refs_mkfs_old_sizes(2, 4096, t, sizeof(t));
	KUNIT_EXPECT_NULL(test, strstr(t, "20288"));
	refs_mkfs_old_sizes(3, 65536, t, sizeof(t));
	sizes_join(w, sizeof(w), w33, ARRAY_SIZE(w33));
	KUNIT_EXPECT_EQ(test, strcmp(t, w), 0);
	/* a short buffer keeps whole entries only */
	refs_mkfs_old_sizes(3, 65536, t, 12);
	KUNIT_EXPECT_EQ(test, strcmp(t, "960 MiB"), 0);
	refs_mkfs_old_sizes(3, 65536, t, 4);
	KUNIT_EXPECT_EQ(test, strlen(t), 0);
}

/* Every size from the minimum to 100 GiB lays out, the runs inside the volume */
static void every_size(struct kunit *test)
{
	struct refs_mkfs_layout l;
	u32 minor, n, cs;

	for (minor = 1; minor <= 3; minor++)
		for (cs = 4096; cs <= 65536; cs *= 16)
			for (n = refs_mkfs_min_cont(minor); n <= 1597;
			     n += n < 64 ? 1 : n == 471 ? 6 : 37) {
				int ret = lay(minor, n, cs, &l);

				KUNIT_EXPECT_EQ(test, ret, 0);
				if (ret)
					continue;
				KUNIT_EXPECT_EQ(test, total(l.old.r22, l.old.n22),
						cs == 4096 ? 10304 : 704);
				KUNIT_EXPECT_TRUE(test, l.old.band_end <
						  l.al.clusters);
				KUNIT_EXPECT_TRUE(test, l.al.log_end <=
						  l.al.clusters);
				KUNIT_EXPECT_TRUE(test, l.old.nresv >= 1);
				refs_mkfs_layout_free(&l);
			}
}

static struct kunit_case refs_mkfs_layout_old_test_cases[] = {
	KUNIT_CASE(ex_640_31),
	KUNIT_CASE(ex_896_33),
	KUNIT_CASE(ex_1984_31),
	KUNIT_CASE(ex_small_31),
	KUNIT_CASE(ex_10g_31),
	KUNIT_CASE(ex_20g),
	KUNIT_CASE(ex_10g_33),
	KUNIT_CASE(ex_40g),
	KUNIT_CASE(ex_100g_31),
	KUNIT_CASE(ex_1t_33),
	KUNIT_CASE(ex_64k),
	KUNIT_CASE(minimum),
	KUNIT_CASE(bands),
	KUNIT_CASE(ex_5g),
	KUNIT_CASE(ex_30g),
	KUNIT_CASE(ex_20g_33_64k),
	KUNIT_CASE(sizes_text),
	KUNIT_CASE(every_size),
	{}
};

static struct kunit_suite refs_mkfs_layout_old_test_suite = {
	.name = "refs_mkfs_layout_old",
	.test_cases = refs_mkfs_layout_old_test_cases,
};

kunit_test_suite(refs_mkfs_layout_old_test_suite);
