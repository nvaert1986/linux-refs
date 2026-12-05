// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_fixed_test.c - KUnit tests for the fixed set (spec 031 T026):
 * the totals of F-WR-033 for invented volumes with the geometry of the four
 * 2 GiB captures, the 3.7 double marking, and a part in a range without
 * bitmap. Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "refs_alloc_fix.h"

struct geo {
	unsigned int minor;
	u32 cs;
	u32 cpp;
	u64 clusters;
	u64 ctl0;
	bool dual;
	u64 area_len;
	u64 total;
};

static const struct geo geos[] = {
	/* 3.4 4 KiB: control blocks right after the 0x24 area */
	{ 4, 4096, 4, 0x7C000, 0x30, false, 12, 64 },
	/* 3.7 4 KiB: the 0x24 area holds live container table pages */
	{ 7, 4096, 4, 0x7C000, 0x8000, true, 12, 52 },
	/* 3.14 4 KiB */
	{ 14, 4096, 4, 0x7C000, 0x8000, false, 12, 64 },
	/* 64 KiB */
	{ 4, 65536, 1, 0x7C00, 0x27, false, 3, 47 },
	{ 7, 65536, 1, 0x7C00, 0x800, true, 3, 44 },
	{ 14, 65536, 1, 0x7C00, 0x800, false, 3, 47 },
};

/* The tables of a geometry: table 0x22's row at 0x24, bits as @g says */
static int geo_open(struct refs_alloc *al, const struct geo *g)
{
	int ret = refs_alloc_init(al, g->minor, g->clusters,
				  g->cs == 4096 ? 0x4000 : 0x400);

	if (!ret)
		ret = fx_bitmap(al, REFS_AT_SMALL, 0x24, g->area_len);
	if (!ret && g->dual)
		ret = refs_atable_set(al, REFS_AT_SMALL, 0x24, g->area_len, true);
	return ret;
}

static void geo_in(struct refs_fixed_in *in, const struct geo *g,
		   const struct refs_alloc *al)
{
	memset(in, 0, sizeof(*in));
	in->clusters = g->clusters;
	in->cluster_size = g->cs;
	in->cpp = g->cpp;
	in->ckpt[0] = 0x1F0;
	in->ckpt[1] = 0x1F8;
	in->have_log = true;
	in->log_start = g->cs == 4096 ? 0x10000 : 0x1000;
	in->log_end = g->cs == 4096 ? 0x20000 : 0x2000;
	in->ctl[0] = g->ctl0;
	in->ctl[1] = g->ctl0 + 1;
	in->t22 = &al->t[REFS_AT_SMALL];
}

static void fixed_totals(struct kunit *test)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(geos); i++) {
		const struct geo *g = &geos[i];
		struct refs_alloc *alp = fx_new(test);
		struct refs_fixed_in in;
		struct refs_fixed f;

		KUNIT_ASSERT_EQ(test, geo_open(alp, g), 0);
		geo_in(&in, g, alp);
		KUNIT_ASSERT_EQ(test, refs_fixed_build(&f, &in), 0);
		KUNIT_EXPECT_EQ_MSG(test, refs_fixed_clusters(&f), g->total,
				    "minor %u cluster size %u", g->minor, g->cs);
		KUNIT_EXPECT_EQ(test, f.dual, g->dual);
		KUNIT_EXPECT_EQ(test, f.part[REFS_FP_LOW].len, 0x24);
		KUNIT_EXPECT_EQ(test, f.part[REFS_FP_AREA24].len, g->area_len);
		KUNIT_EXPECT_EQ(test, f.part[REFS_FP_CKPT0].len, g->cpp);
		KUNIT_EXPECT_EQ(test, f.part[REFS_FP_CTL0].len, g->cs == 4096 ? 4 : 1);
		KUNIT_EXPECT_EQ(test, f.part[REFS_FP_CTL1].len, 1);
		KUNIT_EXPECT_EQ(test, f.part[REFS_FP_TAIL].start, g->clusters - 4);
		/* the runs are sorted, merged and disjoint */
		KUNIT_EXPECT_EQ(test, f.run[0].start, 0);
		{
			u32 k;

			for (k = 1; k < f.nrun; k++)
				KUNIT_EXPECT_GT(test, f.run[k].start,
						f.run[k - 1].start + f.run[k - 1].len);
		}
		KUNIT_EXPECT_TRUE(test, refs_fixed_overlaps(&f, 0, 1, NULL));
		KUNIT_EXPECT_TRUE(test, refs_fixed_overlaps(&f, g->clusters - 1, 1,
							    NULL));
		KUNIT_EXPECT_FALSE(test, refs_fixed_overlaps(&f, 0x100, 8, NULL));
		refs_alloc_release(alp);
	}
}

/* The dual marking only when the bits are set */
static void fixed_dual(struct kunit *test)
{
	struct geo g = geos[1];
	struct refs_alloc *alp = fx_new(test);
	struct refs_fixed_in in;
	struct refs_fixed f;

	KUNIT_ASSERT_EQ(test, geo_open(alp, &g), 0);
	geo_in(&in, &g, alp);
	KUNIT_ASSERT_EQ(test, refs_fixed_build(&f, &in), 0);
	KUNIT_EXPECT_TRUE(test, f.dual);
	KUNIT_EXPECT_EQ(test, refs_fixed_clusters(&f), 52);
	/* the pages left the area: bits clear, 0x21 alone marks it */
	KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_SMALL, 0x24, 12, true),
			0);
	KUNIT_ASSERT_EQ(test, refs_fixed_build(&f, &in), 0);
	KUNIT_EXPECT_FALSE(test, f.dual);
	KUNIT_EXPECT_EQ(test, refs_fixed_clusters(&f), 64);
	/* no 0x22 row at 0x24: no area part */
	in.t22 = NULL;
	KUNIT_ASSERT_EQ(test, refs_fixed_build(&f, &in), 0);
	KUNIT_EXPECT_EQ(test, f.part[REFS_FP_AREA24].len, 0);
	KUNIT_EXPECT_EQ(test, refs_fixed_clusters(&f), 52);
	refs_alloc_release(alp);
}

/* Refusals */
static void fixed_refuse(struct kunit *test)
{
	struct geo g = geos[0];
	struct refs_alloc *alp = fx_new(test);
	struct refs_fixed_in in;
	struct refs_fixed f;

	KUNIT_ASSERT_EQ(test, geo_open(alp, &g), 0);
	geo_in(&in, &g, alp);
	in.clusters = 0x20;
	KUNIT_EXPECT_EQ(test, refs_fixed_build(&f, &in), -EINVAL);
	geo_in(&in, &g, alp);
	in.ckpt[1] = g.clusters - 2;			/* runs off the end */
	KUNIT_EXPECT_EQ(test, refs_fixed_build(&f, &in), -REFS_EFSCORRUPTED);
	geo_in(&in, &g, alp);
	in.ctl[0] = g.clusters;
	KUNIT_EXPECT_EQ(test, refs_fixed_build(&f, &in), -REFS_EFSCORRUPTED);
	geo_in(&in, &g, alp);
	in.log_end = in.log_start;
	KUNIT_EXPECT_EQ(test, refs_fixed_build(&f, &in), -REFS_EFSCORRUPTED);
	geo_in(&in, &g, alp);
	in.cpp = 0;
	KUNIT_EXPECT_EQ(test, refs_fixed_build(&f, &in), -EINVAL);
	/* no log row: the log parts are left out */
	geo_in(&in, &g, alp);
	in.have_log = false;
	KUNIT_ASSERT_EQ(test, refs_fixed_build(&f, &in), 0);
	KUNIT_EXPECT_FALSE(test, f.have_log);
	KUNIT_EXPECT_EQ(test, f.part[REFS_FP_CTL0].len, 0);
	KUNIT_EXPECT_EQ(test, refs_fixed_clusters(&f), 64 - 4);
	refs_alloc_release(alp);
}

/* A part in a range without bitmap is pinned only: no bit to count */
static void fixed_rowless(struct kunit *test)
{
	struct geo g = geos[0];
	struct refs_alloc *alp = fx_new(test);
	struct refs_fixed_in in;
	u32 i;

	/* 3.4: the checkpoint at 0x4C53C lies in no 0x21 row */
	g.clusters = 0x280000;
	KUNIT_ASSERT_EQ(test, geo_open(alp, &g), 0);
	geo_in(&in, &g, alp);
	in.ckpt[0] = 0x4C53C;
	in.ckpt[1] = 0x1F8;
	KUNIT_ASSERT_EQ(test, refs_fixed_build(&alp->fixed, &in), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x1C000, 0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, g.clusters - 0x4000,
					0x4000), 0);
	KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0x4000, 0x4000), 0);
	for (i = 0; i < alp->fixed.nrun; i++) {
		u64 s = alp->fixed.run[i].start, l = alp->fixed.run[i].len;

		/* the part at 0x4C53C has no row, the others are marked */
		if (s >= 0x4C53C && s < 0x4C540 + 0x10)
			continue;
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, s, l, false), 0);
	}
	KUNIT_EXPECT_EQ(test, refs_fixed_clusters(&alp->fixed), 64);
	KUNIT_EXPECT_EQ(test, refs_fixed_marked(alp), 60);
	refs_alloc_release(alp);
}

/* The number of set bits per geometry */
static void fixed_marked(struct kunit *test)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(geos); i++) {
		const struct geo *g = &geos[i];
		struct refs_alloc *alp = fx_new(test);
		struct refs_fixed_in in;
		u32 k;

		KUNIT_ASSERT_EQ(test, geo_open(alp, g), 0);
		geo_in(&in, g, alp);
		KUNIT_ASSERT_EQ(test, refs_fixed_build(&alp->fixed, &in), 0);
		KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0,
						g->cs == 4096 ? 0x4000 : 0x400), 0);
		/* every other part in a bitmap row of its own */
		for (k = 0; k < alp->fixed.nrun; k++) {
			u64 s = alp->fixed.run[k].start;
			u64 cont = g->cs == 4096 ? 0x4000 : 0x400;
			u64 row = s / cont * cont;
			int r = refs_atable_lookup(&alp->t[REFS_AT_MEDIUM], s);

			if (r < 0)
				KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM,
								row, cont), 0);
			KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, s,
							      alp->fixed.run[k].len,
							      false), 0);
		}
		/* the dual area is marked in 0x21 too but counted as live pages */
		KUNIT_EXPECT_EQ(test, refs_fixed_marked(alp), g->total);
		refs_alloc_release(alp);
	}
}

static struct kunit_case refs_alloc_fixed_test_cases[] = {
	KUNIT_CASE(fixed_totals),
	KUNIT_CASE(fixed_dual),
	KUNIT_CASE(fixed_refuse),
	KUNIT_CASE(fixed_rowless),
	KUNIT_CASE(fixed_marked),
	{}
};

static struct kunit_suite refs_alloc_fixed_test_suite = {
	.name = "refs_alloc_fixed",
	.test_cases = refs_alloc_fixed_test_cases,
};

kunit_test_suite(refs_alloc_fixed_test_suite);
