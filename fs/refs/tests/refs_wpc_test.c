// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpc_test.c - KUnit tests for the parent-child table (spec 033 part D,
 * T020, T021): add, remove, key order, -EEXIST and -ENOENT, and the check
 * that every directory has its row. IDs are invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wobj.h"
#include "refs_wchk.h"
#include "refs_wobj_fix.h"

#define NLAY	6	/* a wpc_add_remove_N for each */

struct order {
	struct refs_pc last;
	bool have;
	u32 rows, bad;
};

/* Rows must come in the order of the four words as numbers, key = value */
static int order_row(void *ctx, const struct refs_row *row)
{
	struct order *o = ctx;
	struct refs_pc pc;
	int res;

	if (refs_pc_parse(row, &pc)) {
		o->bad++;
		return 0;
	}
	if (o->have) {
		u8 a[32], b[32];

		refs_pc_key(a, o->last.parent, o->last.child);
		refs_pc_key(b, pc.parent, pc.child);
		if (refs_cmp_pc_key(NULL, a, 32, b, 32, &res) || res >= 0)
			o->bad++;
	}
	o->last = pc;
	o->have = true;
	o->rows++;
	return 0;
}

static struct order walk(struct kunit *test, struct wfx *w)
{
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .root = &w->vol->ck.roots[REFS_ROOT_PARENT_CHILD],
			       .table_id = 3, .cmp = refs_cmp_pc_key };
	struct order o = {};

	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, order_row, &o, NULL), 0);
	return o;
}

static u64 next_rnd(u64 *x)
{
	*x = *x * 6364136223846793005ULL + 1442695040888963407ULL;
	return *x >> 33;
}

/*
 * T020: rows go in and out through the tree writer, in numeric order.
 * 2400 rows on six layouts, each a tree edit in one transaction: 80 to 100
 * seconds together under KASAN, so the loops yield (an RCU stall otherwise),
 * and each layout is a case of its own: the kernel's hung task watchdog
 * stops a test machine under load after 120 seconds in one case.
 */
static void add_remove(struct kunit *test, int lay)
{
	struct wfx *w = make_vol(test, lay, false);
	u32 n = w->bp.cluster_size == 4096 ? 700 : 2400, i;
	u64 *par = kunit_kzalloc(test, n * sizeof(*par), GFP_KERNEL);
	u64 *chi = kunit_kzalloc(test, n * sizeof(*chi), GFP_KERNEL);
	u64 x = 12345 + lay;
	struct order o;
	bool has = true;

	KUNIT_ASSERT_NOT_NULL(test, par);
	KUNIT_ASSERT_NOT_NULL(test, chi);
	KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
	for (i = 0; i < n; i++) {
		par[i] = 0x600 + next_rnd(&x) % 40;
		chi[i] = 0x701 + i;
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, par[i], chi[i]), 0);
		refs_cond_resched();
	}
	/* the same row twice, a missing row */
	KUNIT_EXPECT_EQ(test, refs_pc_add(&w->tx, par[7], chi[7]), -EEXIST);
	KUNIT_EXPECT_EQ(test, refs_pc_remove(&w->tx, 0x1, 0x2), -ENOENT);
	/* what is there before the commit, asked without a change */
	KUNIT_EXPECT_EQ(test, refs_pc_has(&w->tx, 0x1, 0x2, &has), 0);
	KUNIT_EXPECT_FALSE(test, has);
	for (i = 0; i < n; i += 37) {
		KUNIT_EXPECT_EQ(test, refs_pc_has(&w->tx, par[i], chi[i],
						  &has), 0);
		KUNIT_EXPECT_TRUE(test, has);
	}
	/* parents have rows on many pages, their neighbours none */
	for (i = 0; i < 42; i++) {
		u64 c = 0;
		u32 k;

		for (k = 0; k < n; k++) {
			if (par[k] != 0x5FF + i)
				continue;
			KUNIT_ASSERT_EQ(test, refs_pc_next(&w->tx, par[k],
							   c, &c), 0);
			KUNIT_ASSERT_EQ(test, c, chi[k]);
		}
		KUNIT_EXPECT_EQ(test, refs_pc_next(&w->tx, 0x5FF + i, c,
						   &c), 0);
		KUNIT_EXPECT_EQ(test, c, 0ULL);
		refs_cond_resched();
	}
	finish(w);
	o = walk(test, w);
	KUNIT_EXPECT_EQ(test, o.rows, n);
	KUNIT_EXPECT_EQ(test, o.bad, 0U);
	KUNIT_EXPECT_EQ(test, count_tree(w, REFS_ROOT_PARENT_CHILD), n);
	{
		struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			.root = &w->vol->ck.roots[REFS_ROOT_PARENT_CHILD],
			.table_id = 3, .cmp = refs_cmp_pc_key };
		const char *why = NULL;
		u32 pages = 0;
		struct refs_page *pg;

		KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&t, WCHK_WRITER, &pages,
							 &why), 0, "checker: %s",
				    why ? why : "?");
		KUNIT_ASSERT_EQ(test, refs_page_read(t.pc, t.cmap, t.root, 3,
						     REFS_PAGE_ROOT, &pg), 0);
		KUNIT_EXPECT_GT(test, pg->level, 0);
		refs_page_put(pg);
	}
	/* remove them all, in another order */
	KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
	for (i = n; i-- > 0;) {
		u64 c;
		u32 k;

		KUNIT_ASSERT_EQ(test, refs_pc_remove(&w->tx, par[i], chi[i]), 0);
		refs_cond_resched();
		if (i % 16)
			continue;
		for (k = 0; k < i && par[k] != par[i]; k++)
			;
		KUNIT_ASSERT_EQ(test, refs_pc_next(&w->tx, par[i], 0, &c), 0);
		KUNIT_ASSERT_EQ(test, c, k < i ? chi[k] : 0);
	}
	finish(w);
	o = walk(test, w);
	KUNIT_EXPECT_EQ(test, o.rows, 0U);
	KUNIT_EXPECT_EQ(test, count_tree(w, REFS_ROOT_PARENT_CHILD), 0U);
	wfx_free(w);
}

static void wpc_add_remove_0(struct kunit *test)
{
	add_remove(test, 0);
}

static void wpc_add_remove_1(struct kunit *test)
{
	add_remove(test, 1);
}

static void wpc_add_remove_2(struct kunit *test)
{
	add_remove(test, 2);
}

static void wpc_add_remove_3(struct kunit *test)
{
	add_remove(test, 3);
}

static void wpc_add_remove_4(struct kunit *test)
{
	add_remove(test, 4);
}

static void wpc_add_remove_5(struct kunit *test)
{
	add_remove(test, 5);
}

/* T021: the check reports a missing row and a stray one */
static void wpc_verify(struct kunit *test)
{
	int lay;

	for (lay = 3; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, true);
		u32 missing = 99, extra = 99;
		const struct refs_pageref *oroot, *proot;

		/* 0x520 under 0x600 and the three directories under it */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x520), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x701), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x702), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x701, 0x703), 0);
		finish(w);
		oroot = &w->vol->ck.roots[REFS_ROOT_OBJECT];
		proot = &w->vol->ck.roots[REFS_ROOT_PARENT_CHILD];
		KUNIT_ASSERT_EQ(test, refs_pc_verify(&w->vol->pc, &w->vol->cmap, oroot,
						     proot, &missing, &extra), 0);
		KUNIT_EXPECT_EQ(test, missing, 0U);
		KUNIT_EXPECT_EQ(test, extra, 0U);
		/* a forged missing row: 0x702 loses its row */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_remove(&w->tx, 0x600, 0x702), 0);
		/* and a stray row: a child that is not an object */
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x7FF), 0);
		/* and one whose parent is not an object */
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x6FF, 0x520), 0);
		finish(w);
		oroot = &w->vol->ck.roots[REFS_ROOT_OBJECT];
		proot = &w->vol->ck.roots[REFS_ROOT_PARENT_CHILD];
		KUNIT_ASSERT_EQ(test, refs_pc_verify(&w->vol->pc, &w->vol->cmap, oroot,
						     proot, &missing, &extra), 0);
		KUNIT_EXPECT_EQ(test, missing, 1U);
		/* 0x7FF is no object, 0x6FF is no parent, 0x520 has two rows */
		KUNIT_EXPECT_EQ(test, extra, 3U);
		wfx_free(w);
	}
}

static struct kunit_case refs_wpc_test_cases[] = {
	KUNIT_CASE_SLOW(wpc_add_remove_0),
	KUNIT_CASE_SLOW(wpc_add_remove_1),
	KUNIT_CASE_SLOW(wpc_add_remove_2),
	KUNIT_CASE_SLOW(wpc_add_remove_3),
	KUNIT_CASE_SLOW(wpc_add_remove_4),
	KUNIT_CASE_SLOW(wpc_add_remove_5),
	KUNIT_CASE(wpc_verify),
	{}
};

static struct kunit_suite refs_wpc_test_suite = {
	.name = "refs_wpc",
	.test_cases = refs_wpc_test_cases,
};

kunit_test_suite(refs_wpc_test_suite);
