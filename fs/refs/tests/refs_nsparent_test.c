// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_nsparent_test.c - a directory's parent from the parent-child table
 * (spec 094, refs_ns_parent(); F-CKPT-033, F-WR-025) on builder volumes
 * with rows in global root 4. The object IDs are invented test data.
 */
#include <kunit/test.h>
#include "../refs_ns.h"
#include "../refs_util.h"
#include "refs_build.h"

#define PCT_ROW	32

struct pct_row {
	u8 k[PCT_ROW];
};

/* key = value: u64 0, u64 parent, u64 0, u64 child (F-WR-025) */
static void pct_row(struct pct_row *r, u64 parent, u64 child)
{
	memset(r, 0, sizeof(*r));
	rb_put64(r->k + 8, parent);
	rb_put64(r->k + 24, child);
}

struct pct_vol {
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
};

/* a namespace needs more room at 4 KiB clusters, as in refs_ns_test.c */
static int pct_open(struct pct_vol *v, const struct refs_bparams *layout,
		    const struct rb_row *rows, u32 n)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
				 .ns_dirs = true, .pc_rows = rows, .pc_n = n };
	struct refs_bparams bp = *layout;
	int ret;

	if (bp.cluster_size == 4096)
		bp.clusters = RB_BIG_CLUSTERS;
	memset(v, 0, sizeof(*v));
	ret = rb_volume_ex_dev(&bp, &o, &v->dev);
	if (!ret)
		ret = refs_volume_open(v->dev, NULL, &v->vol);
	if (!ret)
		ret = refs_ns_open(v->vol, &v->ns);
	return ret;
}

static void pct_close(struct pct_vol *v)
{
	refs_ns_close(v->ns);
	refs_volume_close(v->vol);
	refs_dev_put(v->dev);
}

static u64 pct_parent(struct pct_vol *v, u64 dir, int *ret)
{
	u64 p = 0;

	*ret = refs_ns_parent(v->ns, dir, &p);
	return p;
}

/*
 * 0x701 and 0x703 in the root, 0x702 in 0x701; rows in key order (parent,
 * then child)
 */
static void nsparent_rows(struct kunit *test)
{
	struct pct_row r[3];
	struct rb_row rows[3];
	unsigned int i, j;
	int ret;

	pct_row(&r[0], 0x600, 0x701);
	pct_row(&r[1], 0x600, 0x703);
	pct_row(&r[2], 0x701, 0x702);
	for (j = 0; j < 3; j++)
		rows[j] = (struct rb_row){ r[j].k, PCT_ROW, r[j].k, PCT_ROW,
					   0, false };
	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		bool known = bp->minor == 4 || bp->minor == 7 ||
			     bp->minor == 14;
		struct pct_vol v;

		KUNIT_ASSERT_EQ(test, pct_open(&v, bp, rows, 3), 0);
		/* the root's parent is the root, on every version */
		KUNIT_EXPECT_EQ(test, pct_parent(&v, 0x600, &ret), 0x600);
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!known) {
			pct_parent(&v, 0x701, &ret);
			KUNIT_EXPECT_EQ(test, ret, -EOPNOTSUPP);
			pct_close(&v);
			continue;
		}
		KUNIT_EXPECT_EQ(test, pct_parent(&v, 0x701, &ret), 0x600);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, pct_parent(&v, 0x702, &ret), 0x701);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, pct_parent(&v, 0x703, &ret), 0x600);
		KUNIT_EXPECT_EQ(test, ret, 0);
		pct_parent(&v, 0x704, &ret);
		KUNIT_EXPECT_EQ(test, ret, -ENOENT);
		pct_close(&v);
	}
}

/* A row whose value differs from its key is damage */
static void nsparent_bad_row(struct kunit *test)
{
	const struct refs_bparams *bp = &rb_layouts[2];	/* 3.14, 4 KiB */
	struct pct_row k, val;
	struct rb_row row;
	struct pct_vol v;
	int ret;

	pct_row(&k, 0x600, 0x701);
	pct_row(&val, 0x600, 0x702);
	row = (struct rb_row){ k.k, PCT_ROW, val.k, PCT_ROW, 0, false };
	KUNIT_ASSERT_EQ(test, pct_open(&v, bp, &row, 1), 0);
	pct_parent(&v, 0x701, &ret);
	KUNIT_EXPECT_EQ(test, ret, -REFS_EFSCORRUPTED);
	pct_close(&v);
}

static struct kunit_case refs_nsparent_cases[] = {
	KUNIT_CASE(nsparent_rows),
	KUNIT_CASE(nsparent_bad_row),
	{}
};

static struct kunit_suite refs_nsparent_suite = {
	.name = "refs_nsparent",
	.test_cases = refs_nsparent_cases,
};

kunit_test_suite(refs_nsparent_suite);
