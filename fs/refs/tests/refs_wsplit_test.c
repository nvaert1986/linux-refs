// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wsplit_test.c - KUnit tests for the B+ tree writer's per-version
 * policy table, the split point and the separator keys (spec 032 T001,
 * T009 to T012; F-WR-050, F-BTREE-061, F-WR-054). Names, keys and row sizes
 * are invented; the two separators of F-WR-050 and the one measured 3.4
 * split are reproduced.
 */
#include <kunit/test.h>

#include "../refs_btree.h"
#include "../refs_le.h"
#include "../refs_ns.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wpolicy.h"
#include "../refs_wsplit.h"
#include "refs_build.h"
#include "refs_wchk.h"

#define TID	0x22
#define NLAY	6	/* 3.4, 3.7 and 3.14 at 4 KiB and 64 KiB */

/* T001: the table per version, and a version the writer does not write */
static void wpolicy_table(struct kunit *test)
{
	static const u32 with[] = { 0x120, 0x1A0, 0x200, 0xE010, 0xE080, 0xE0B0 };
	static const u32 without[] = { 0x130, 0x180, 0x1E0, 0xE030, 0xE0C0, 0 };
	static const u8 bad[] = { 0, 5, 6, 8, 10, 13, 15, 16, 255 };
	/* 3.1 and 3.2: their system tables, for refs-upgrade (spec 048) */
	static const u8 good[] = { 1, 2, 4, 7, 14 };
	const struct refs_wpolicy *p;
	unsigned int i, k;

	for (i = 0; i < ARRAY_SIZE(good); i++) {
		KUNIT_ASSERT_EQ(test, refs_wpolicy_get(good[i], &p), 0);
		KUNIT_EXPECT_EQ(test, p->minor, good[i]);
		/* the insert split share is the driver's 90 (D) everywhere */
		KUNIT_EXPECT_EQ(test, p->insert_split_pct, 90);
		/* every version keeps a root node over one leaf (Q-095) */
		KUNIT_EXPECT_EQ(test, p->empty, REFS_WPOL_EMPTY_KEEP_ROOT);
		KUNIT_EXPECT_EQ(test, p->merge_free_pct, 24);
		/* node flag 0x04 for the schemas of F-WR-077, on every version */
		KUNIT_EXPECT_TRUE(test, p->prop2);
		for (k = 0; k < ARRAY_SIZE(with); k++)
			KUNIT_EXPECT_EQ(test, refs_wpolicy_node_flags(p, with[k]),
					0x04);
		for (k = 0; k < ARRAY_SIZE(without); k++)
			KUNIT_EXPECT_EQ(test, refs_wpolicy_node_flags(p, without[k]),
					0);
		/* the insert share unless the update split is asked for */
		KUNIT_EXPECT_EQ(test, refs_wpolicy_grow_pct(p, false), 90);
	}
	/* merge and the 50 % update split are 3.14 only */
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(4, &p), 0);
	KUNIT_EXPECT_FALSE(test, p->merge);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_grow_pct(p, true), 90);
	/* 3.3: 3.4's shapes (spec 046, F-WR-087) */
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(3, &p), 0);
	KUNIT_EXPECT_FALSE(test, p->merge);
	KUNIT_EXPECT_EQ(test, p->insert_split_pct, 90);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_grow_pct(p, true), 90);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(7, &p), 0);
	KUNIT_EXPECT_FALSE(test, p->merge);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_grow_pct(p, true), 90);
	KUNIT_ASSERT_EQ(test, refs_wpolicy_get(14, &p), 0);
	KUNIT_EXPECT_TRUE(test, p->merge);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_grow_pct(p, true), 50);
	KUNIT_EXPECT_EQ(test, refs_wpolicy_grow_pct(p, false), 90);

	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		p = NULL;
		KUNIT_EXPECT_EQ(test, refs_wpolicy_get(bad[i], &p), -EOPNOTSUPP);
		KUNIT_EXPECT_NULL(test, p);
	}
	KUNIT_EXPECT_EQ(test, refs_wpolicy_get(14, NULL), -EINVAL);
}

/* A node with rows whose size in the page is exactly the given one */
static void mknode(struct kunit *test, struct refs_wnode *n,
		   const struct wvol *w, bool root, const u32 *sizes, u32 cnt)
{
	u8 key[16], *val = refs_alloc(70000);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, val);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(n, &w->v, TID, 0x130, 0, root,
					      NULL, root ? 0x40 : 0,
					      refs_cmp_obj_key, NULL), 0);
	memset(val, 0x5A, 70000);
	for (i = 0; i < cnt; i++) {
		KUNIT_ASSERT_TRUE(test, sizes[i] >= 32);
		rb_obj_key(key, 1000 + 10 * i);
		KUNIT_ASSERT_EQ(test, refs_wnode_add(n, key, 16, val,
						     sizes[i] - 32, 0), 0);
		KUNIT_ASSERT_EQ(test, n->rows[i].size, sizes[i]);
	}
	refs_free(val);
}

/*
 * The left count by prefix sums, written differently from the code: the
 * point of the share, moved into the range where both halves fit @cap; 0
 * when no point does
 */
static u32 oracle_left(const u32 *sizes, u32 m, u64 body, u8 pct, u64 cap)
{
	u64 target = (u64)pct * body / 100, total = 0, pre = 0;
	u32 i, best = 0, first = 0, last = 0;

	for (i = 0; i < m; i++)
		total += sizes[i] + 4;
	for (i = 0; i + 1 < m; i++) {
		pre += sizes[i] + 4;
		if (pre <= target)
			best = i + 1;
		if (pre <= cap)
			last = i + 1;
		if (!first && total - pre <= cap)
			first = i + 1;
	}
	if (best < 1)
		best = 1;
	if (!first || !last || first > last)
		return 0;
	if (best < first)
		best = first;
	if (best > last)
		best = last;
	return best;
}

/* The rows of @n with a new row of @nsize at @pos, as sizes */
static u32 combined(const struct refs_wnode *n, u32 pos, u32 nsize, u32 *out)
{
	u32 i, m = 0;

	for (i = 0; i <= n->nrows; i++) {
		if (nsize && i == pos)
			out[m++] = nsize;
		if (i < n->nrows)
			out[m++] = n->rows[i].size;
	}
	return m;
}

/* T009: any share from 10 to 99, new row first, inside and last */
static void wsplit_shares(struct kunit *test)
{
	/* static: a small stack frame; KUnit runs one test at a time */
	static struct wvol w;
	static struct refs_wnode n;
	static u32 sizes[128], all[129];
	u32 i, pct, left, m, prev;
	static const u32 poss[] = { 0, 17, 128 };
	unsigned int k;

	wvol_open(test, &rb_layouts[2], &w);
	/* 128 rows of 40 to 184 bytes, a page about 90 % full */
	for (i = 0; i < 128; i++)
		sizes[i] = 40 + 24 * (i % 7);
	mknode(test, &n, &w, false, sizes, 128);
	for (k = 0; k < ARRAY_SIZE(poss); k++) {
		m = combined(&n, poss[k], 200, all);
		KUNIT_ASSERT_EQ(test, m, 129);
		prev = 0;
		for (pct = 10; pct <= 99; pct++) {
			KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, poss[k], 200,
								pct, &left), 0);
			KUNIT_EXPECT_EQ(test, left,
					oracle_left(all, m, refs_wnode_body(&n), pct,
						    refs_wnode_cap(&n)));
			KUNIT_EXPECT_GE(test, left, 1);
			KUNIT_EXPECT_LE(test, left, m - 1);
			/* a bigger share never keeps fewer rows */
			KUNIT_EXPECT_GE(test, left, prev);
			prev = left;
		}
	}
	/* without a new row, and the first row that crosses goes right */
	for (pct = 10; pct <= 99; pct++) {
		u64 target = (u64)pct * refs_wnode_body(&n) / 100, acc = 0;

		m = combined(&n, 0, 0, all);
		KUNIT_ASSERT_EQ(test, m, 128);
		KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, 0, 0, pct, &left), 0);
		for (i = 0; i < left; i++)
			acc += all[i] + 4;
		KUNIT_EXPECT_LE(test, acc, target);
		if (left < m - 1)
			KUNIT_EXPECT_GT(test, acc + all[left] + 4, target);
	}
	refs_wnode_release(&n);
	wvol_close(&w);
}

/* Both halves of an overfull page fit a page for every share 10 to 99 */
static void wsplit_halves_fit(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct refs_wnode n, big, l, r;
		u32 *sizes = refs_alloc(1000 * sizeof(*sizes));
		u32 pct, j, cnt = 0, left;
		u32 cap;
		u8 key[16], val[512];

		KUNIT_ASSERT_NOT_NULL(test, sizes);
		wvol_open(test, &rb_layouts[i], &w);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 0,
						      false, NULL, 0,
						      refs_cmp_obj_key, NULL), 0);
		cap = refs_wnode_cap(&n);
		refs_wnode_release(&n);
		/* rows of 40 to 208 bytes up to 300 bytes short of the page */
		for (j = 0, left = 0; cnt < 1000; j++) {
			u32 sz = 40 + 8 * ((j * 7) % 25);

			if (left + sz + 4 > cap - 300)
				break;
			sizes[cnt++] = sz;
			left += sz + 4;
		}
		mknode(test, &n, &w, false, sizes, cnt);
		memset(val, 1, sizeof(val));
		/* the new row, in the middle, takes the page over its end */
		for (pct = 10; pct <= 99; pct++) {
			u32 nsize = 512;

			mknode(test, &big, &w, false, sizes, cnt);
			rb_obj_key(key, 1000 + 10 * (cnt / 2) - 5);
			KUNIT_ASSERT_EQ(test, refs_wnode_add(&big, key, 16, val,
							     nsize - 32, 0), 0);
			KUNIT_ASSERT_FALSE(test, refs_wnode_fits(&n, 16, nsize - 32));
			KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, cnt / 2, nsize,
								pct, &left), 0);
			KUNIT_ASSERT_EQ(test, refs_wnode_init(&l, &w.v, TID, 0x130, 0,
							      false, NULL, 0,
							      refs_cmp_obj_key, NULL), 0);
			KUNIT_ASSERT_EQ(test, refs_wnode_init(&r, &w.v, TID, 0x130, 0,
							      false, NULL, 0,
							      refs_cmp_obj_key, NULL), 0);
			for (j = 0; j < big.nrows; j++)
				KUNIT_ASSERT_EQ(test, refs_wnode_add(j < left ? &l : &r,
								     big.rows[j].key, 16,
								     big.rows[j].val,
								     big.rows[j].val_len, 0), 0);
			KUNIT_EXPECT_EQ(test, l.nrows, left);
			KUNIT_EXPECT_LE(test, l.used, cap);
			KUNIT_EXPECT_LE(test, r.used, cap);
			refs_wnode_release(&l);
			refs_wnode_release(&r);
			refs_wnode_release(&big);
		}
		refs_wnode_release(&n);
		refs_free(sizes);
		wvol_close(&w);
	}
}

/* T009: huge rows, a page of one row, equal rows, refusals */
static void wsplit_edges(struct kunit *test)
{
	static struct wvol w;
	static struct refs_wnode n;
	static u32 sizes[64], all[65];
	u32 left, m, pct, pos, i;

	wvol_open(test, &rb_layouts[0], &w);

	/* a new row larger than half a page, first, in the middle, last */
	sizes[0] = 3000;
	sizes[1] = 3000;
	sizes[2] = 3000;
	mknode(test, &n, &w, false, sizes, 3);
	for (pos = 0; pos <= 3; pos++) {
		m = combined(&n, pos, 9000, all);
		for (pct = 10; pct <= 99; pct++) {
			KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, pos, 9000, pct,
								&left), 0);
			KUNIT_EXPECT_EQ(test, left,
					oracle_left(all, m, refs_wnode_body(&n), pct,
						    refs_wnode_cap(&n)));
			KUNIT_EXPECT_GE(test, left, 1);
			KUNIT_EXPECT_LE(test, left, m - 1);
		}
	}
	refs_wnode_release(&n);

	/* a page that holds only huge rows: two of 8100, a third of 8000 */
	sizes[0] = 8104;
	sizes[1] = 8104;
	mknode(test, &n, &w, false, sizes, 2);
	for (pos = 0; pos <= 2; pos++) {
		m = combined(&n, pos, 8000, all);
		KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, pos, 8000, 90, &left), 0);
		KUNIT_EXPECT_EQ(test, left,
				oracle_left(all, m, refs_wnode_body(&n), 90,
					    refs_wnode_cap(&n)));
		KUNIT_EXPECT_EQ(test, left, 1);
	}
	refs_wnode_release(&n);

	/* a page of one row and a new row: one each, whatever the share */
	sizes[0] = 12000;
	mknode(test, &n, &w, false, sizes, 1);
	for (pct = 1; pct <= 99; pct++) {
		for (pos = 0; pos <= 1; pos++) {
			KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, pos, 4000, pct,
								&left), 0);
			KUNIT_EXPECT_EQ(test, left, 1);
		}
	}
	/* nothing to share: one row, no new row; or none */
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 0, 0, 90, &left), -EINVAL);
	refs_wnode_release(&n);
	mknode(test, &n, &w, false, sizes, 0);
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 0, 0, 90, &left), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 0, 400, 90, &left), -EINVAL);
	refs_wnode_release(&n);
	/* two rows and no new row: one each */
	sizes[0] = 64;
	sizes[1] = 64;
	mknode(test, &n, &w, false, sizes, 2);
	KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, 0, 0, 99, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 1);
	KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, 0, 0, 1, &left), 0);
	KUNIT_EXPECT_EQ(test, left, 1);
	refs_wnode_release(&n);

	/* all rows of one size: the share decides the count */
	for (i = 0; i < 64; i++)
		sizes[i] = 200;
	mknode(test, &n, &w, false, sizes, 64);
	m = combined(&n, 32, 200, all);
	for (pct = 10; pct <= 99; pct++) {
		u32 want = (u64)pct * refs_wnode_body(&n) / 100 / 204;

		KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, 32, 200, pct, &left), 0);
		KUNIT_EXPECT_EQ(test, left, want > m - 1 ? m - 1 : want);
	}
	/* shares and positions outside the limits */
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 32, 200, 0, &left), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 32, 200, 100, &left),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 65, 200, 90, &left), -EINVAL);
	refs_wnode_release(&n);
	wvol_close(&w);
}

/*
 * T010: the measured 3.4 split of F-WR-050: the root page of a directory
 * (table-specific area of 64 bytes) of 41 rows has a key index offset less
 * 0x28 of 15,996 bytes; the rows up to the new one keep 13,892 of them on the
 * left, 87 % to 91 %. The row sizes are invented to reproduce those numbers;
 * a mismatch means the 0x28 constant is read wrong.
 */
static void wsplit_measured(struct kunit *test)
{
	static struct wvol w;
	static struct refs_wnode n;
	static u32 sizes[41], all[42];
	u32 left, i, left_sum = 0, p, target;

	wvol_open(test, &rb_layouts[0], &w);
	/* the 0x10 row, 20 rows of 0x20, 20 rows of 0x30 */
	sizes[0] = 72;
	for (i = 1; i <= 20; i++)
		sizes[i] = 56;
	for (i = 21; i <= 36; i++)
		sizes[i] = 696;
	/* 18 name rows stay left: 16 of 696 and 2 of 704 */
	for (i = 37; i <= 40; i++)
		sizes[i] = 704;
	/* the rows 21 to 38 are the 18 on the left side */
	mknode(test, &n, &w, true, sizes, 41);
	/* the root page of a 4 KiB volume: space 16,200, 41 rows: 15,996 */
	KUNIT_EXPECT_EQ(test, n.page_size, 16384);
	KUNIT_EXPECT_EQ(test, n.space, 16200);
	KUNIT_EXPECT_EQ(test, refs_wnode_cap(&n), 16160);
	KUNIT_EXPECT_EQ(test, refs_wnode_body(&n), 15996);
	/* the new row is larger than the rest: a record that grew */
	p = 0;
	for (i = 0; i < 41; i++)
		all[p++] = sizes[i];
	all[p++] = 1200;
	KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, 41, 1200, 90, &left), 0);
	for (i = 0; i < left; i++)
		left_sum += all[i] + 4;
	/*
	 * 39 rows on the left: the 0x10 row, 20 0x20 rows, 18 name rows. The
	 * target is 90 % of 15,996 = 14,396: the 39 rows take 13,892, the
	 * 40th (708 with its slot) would take 14,600 and crosses it, so it
	 * goes right; had it stayed left the count would be 40
	 */
	target = 90 * 15996 / 100;
	KUNIT_EXPECT_EQ(test, target, 14396);
	KUNIT_EXPECT_EQ(test, left, 39);
	KUNIT_EXPECT_EQ(test, left_sum, 13892);
	KUNIT_EXPECT_LE(test, left_sum, target);
	KUNIT_EXPECT_EQ(test, left_sum + all[left] + 4, 14600);
	KUNIT_EXPECT_GT(test, left_sum + all[left] + 4, target);
	/* 87 % to 91 % of the 15,996 bytes (86.85 % rounded) */
	KUNIT_EXPECT_GE(test, left_sum * 100 / 15996, 86);
	KUNIT_EXPECT_LE(test, left_sum * 100 / 15996, 91);
	/* the page was really overfull with that row: a split was needed */
	KUNIT_EXPECT_GT(test, n.used + 1204, refs_wnode_cap(&n));
	refs_wnode_release(&n);
	wvol_close(&w);
}

/*
 * A new row that makes one half too big for a page: the split moves to the
 * nearest point where both halves fit, and is refused when none does
 */
static void wsplit_halves_must_fit(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < NLAY; i++) {
		static struct wvol w;
		static struct refs_wnode n;
		u32 *sizes = refs_alloc(2000 * sizeof(*sizes));
		u32 *all = refs_alloc(2001 * sizeof(*all));
		u32 cap, rows, big, left, m, j, plain, p;
		u64 pre, right;

		KUNIT_ASSERT_NOT_NULL(test, sizes);
		KUNIT_ASSERT_NOT_NULL(test, all);
		wvol_open(test, &rb_layouts[i], &w);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 0,
						      false, NULL, 0,
						      refs_cmp_obj_key, NULL), 0);
		cap = refs_wnode_cap(&n);
		refs_wnode_release(&n);
		/* a nearly full page of rows of 400 bytes, a new row of 15 KB */
		rows = (cap - 100) / 404;
		for (j = 0; j < rows; j++)
			sizes[j] = 400;
		mknode(test, &n, &w, false, sizes, rows);
		KUNIT_ASSERT_TRUE(test, n.used <= cap);
		big = (cap - 600) / 8 * 8;
		for (p = 0; p <= rows; p += rows) {
			m = combined(&n, p, big, all);
			plain = oracle_left(all, m, refs_wnode_body(&n), 90, ~0ULL);
			KUNIT_ASSERT_EQ(test, refs_wsplit_point(&n, p, big, 90, &left),
					0);
			KUNIT_EXPECT_EQ(test, left,
					oracle_left(all, m, refs_wnode_body(&n), 90,
						    cap));
			/* the share alone would have left a half too big: with
			 * the new row last the point moves up, first it stays
			 */
			if (p)
				KUNIT_EXPECT_GT(test, left, plain);
			else
				KUNIT_EXPECT_EQ(test, left, plain);
			pre = 0;
			for (j = 0; j < left; j++)
				pre += all[j] + 4;
			KUNIT_EXPECT_LE(test, pre, cap);
			/* and the right half too */
			for (right = 0; j < m; j++)
				right += all[j] + 4;
			KUNIT_EXPECT_LE(test, right, cap);
		}
		refs_wnode_release(&n);

		/* three rows of 60 % of a page: no two pages hold them */
		sizes[0] = cap / 10 * 6 / 8 * 8;
		sizes[1] = sizes[0];
		mknode(test, &n, &w, false, sizes, 2);
		for (p = 0; p <= 2; p++)
			KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, p, sizes[0], 90,
								&left), -ENOSPC);
		/* a row that fills a page alone, with a full page: no fit either */
		KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 1, cap - 4 - 8, 50,
							&left), -ENOSPC);
		refs_wnode_release(&n);
		wvol_close(&w);
		refs_free(sizes);
		refs_free(all);
	}
}

/* On an inner node a new row never goes behind the 0x2 row */
static void wsplit_inner_position(struct kunit *test)
{
	static struct wvol w;
	static struct refs_wnode n;
	struct refs_pageref ref;
	u8 key[16];
	u32 j, left;

	wvol_open(test, &rb_layouts[0], &w);
	KUNIT_ASSERT_EQ(test, refs_wnode_init(&n, &w.v, TID, 0x130, 1, false,
					      NULL, 0, refs_cmp_obj_key, NULL), 0);
	for (j = 0; j < 4; j++) {
		memset(&ref, 0, sizeof(ref));
		ref.csum_type = REFS_CSUM_CRC64;
		ref.digest_len = 8;
		ref.digest = j + 1;
		ref.lcn[0] = 60 + j;
		rb_obj_key(key, 100 + j * 10);
		KUNIT_ASSERT_EQ(test, refs_wnode_add_child(&n, j == 3 ? NULL : key,
							   j == 3 ? 0 : 16, &ref,
							   j == 3), 0);
	}
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 4, 100, 90, &left), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 3, 100, 90, &left), 0);
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 0, 100, 90, &left), 0);
	/* without a new row there is no position to refuse */
	KUNIT_EXPECT_EQ(test, refs_wsplit_point(&n, 4, 0, 90, &left), 0);
	refs_wnode_release(&n);
	wvol_close(&w);
}

/* A name key: key type 0x30, sub-type 1, then the units (F-NS-027) */
static u16 name_key(u8 *k, const u16 *u, u32 n)
{
	u32 i;

	refs_put_le16(k, 0x30);
	refs_put_le16(k + 2, 1);
	for (i = 0; i < n; i++)
		refs_put_le16(k + 4 + 2 * i, u[i]);
	return 4 + 2 * n;
}

static u16 ascii_key(u8 *k, const char *s)
{
	u16 u[64];
	u32 n = 0;

	while (s[n]) {
		u[n] = (u8)s[n];
		n++;
	}
	return name_key(k, u, n);
}

/* The upcase table of the tests: ASCII and the Latin-1 letters */
static u16 *upcase_map(struct kunit *test)
{
	u16 *m = refs_alloc(REFS_UPCASE_ENTRIES * sizeof(*m));
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, m);
	for (i = 0; i < REFS_UPCASE_ENTRIES; i++)
		m[i] = i;
	for (i = 'a'; i <= 'z'; i++)
		m[i] = i - 0x20;
	for (i = 0xE0; i <= 0xFE; i++)
		if (i != 0xF7)
			m[i] = i - 0x20;
	return m;
}

/* The separator of two names given as text, as text */
static void expect_sep(struct kunit *test, const u16 *map, const char *left,
		       const char *right, const char *want)
{
	static u8 l[600], r[600], out[600], e[600];
	u16 ll = ascii_key(l, left), rl = ascii_key(r, right), ol = 0;
	u16 el = ascii_key(e, want);

	KUNIT_ASSERT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l, ll,
					     r, rl, out, &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, el);
	KUNIT_EXPECT_MEMEQ(test, out, e, el);
}

/* T011: the separators of F-WR-050 and the cases around them */
static void wsep_names(struct kunit *test)
{
	u16 *map = upcase_map(test);
	static u8 l[600], r[600], out[600], e[40];
	static u16 la[300], ra[300];
	u16 ll, rl, ol;
	u32 i;

	/* the two examples of F-WR-050 */
	expect_sep(test, map, "f00017.txt", "f00018.txt", "f00017/");
	expect_sep(test, map, "f00009.txt", "f00010.txt", "f0000:");
	/* the last character is raised, one after the first difference */
	expect_sep(test, map, "f02221.txt", "f02222.txt", "f02221/");
	expect_sep(test, map, "ab.c", "ac.c", "ab/");
	expect_sep(test, map, "alpha", "beta", "am");
	/* the left name is a prefix of the right one: the left key stays */
	expect_sep(test, map, "abc", "abcd", "abc");
	/* the left name ends at the first difference: no unit behind it */
	expect_sep(test, map, "f1", "f2zz", "f1");
	expect_sep(test, map, "a", "b", "a");
	/* the fold: the first difference is found on the upcased units */
	expect_sep(test, map, "Alpha", "alpine", "Alphb");
	expect_sep(test, map, "ALPHA", "alpine", "ALPHB");
	/* raising the unit would sort below the left key once folded */
	expect_sep(test, map, "ab`c", "ac", "ab`c");

	/*
	 * without the fold table the first difference is found on the raw
	 * units: "Am" would sort above "alpine" once folded, so the left key
	 * is used
	 */
	ll = ascii_key(l, "Alpha");
	rl = ascii_key(r, "alpine");
	KUNIT_ASSERT_EQ(test, refs_wsep_name(NULL, refs_ns_key_cmp, map, l, ll, r,
					     rl, out, &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, ll);
	KUNIT_EXPECT_MEMEQ(test, out, l, ll);
	ll = ascii_key(l, "f00017.txt");
	rl = ascii_key(r, "f00018.txt");
	KUNIT_ASSERT_EQ(test, refs_wsep_name(NULL, refs_ns_key_cmp, map, l, ll, r,
					     rl, out, &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, ascii_key(e, "f00017/"));
	KUNIT_EXPECT_MEMEQ(test, out, e, ol);

	/* units beyond ASCII: e acute and E circumflex, upcased by the table */
	{
		u16 a[] = { 'c', 'a', 'f', 0xE9, '.', 't' };
		u16 b[] = { 'c', 'a', 'f', 0xEA, '.', 't' };
		u16 want[] = { 'c', 'a', 'f', 0xE9, '/' };
		u8 w[40];
		u16 wl;

		ll = name_key(l, a, ARRAY_SIZE(a));
		rl = name_key(r, b, ARRAY_SIZE(b));
		wl = name_key(w, want, ARRAY_SIZE(want));
		KUNIT_ASSERT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l,
						     ll, r, rl, out, &ol), 0);
		KUNIT_EXPECT_EQ(test, ol, wl);
		KUNIT_EXPECT_MEMEQ(test, out, w, wl);
	}
	/* the last unit 0xFFFF cannot be raised */
	{
		u16 a[] = { 'a', 'b', 0xFFFF, 'c' };
		u16 b[] = { 'a', 'c' };

		ll = name_key(l, a, ARRAY_SIZE(a));
		rl = name_key(r, b, ARRAY_SIZE(b));
		KUNIT_ASSERT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l,
						     ll, r, rl, out, &ol), 0);
		KUNIT_EXPECT_EQ(test, ol, ll);
		KUNIT_EXPECT_MEMEQ(test, out, l, ll);
	}
	/* the longest names, differing early and at the last unit */
	for (i = 0; i < 255; i++) {
		la[i] = 'a' + i % 20;
		ra[i] = la[i];
	}
	la[100] = 'x';
	ra[100] = 'y';
	ll = name_key(l, la, 255);
	rl = name_key(r, ra, 255);
	KUNIT_ASSERT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l, ll, r,
					     rl, out, &ol), 0);
	/* cut one unit behind the difference: 102 units */
	KUNIT_EXPECT_EQ(test, ol, 4 + 2 * 102);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 4 + 2 * 101),
			la[101] + 1);
	KUNIT_EXPECT_MEMEQ(test, out, l, 4 + 2 * 101);
	la[254] = 'x';
	ra[254] = 'y';
	for (i = 0; i < 254; i++)
		la[i] = ra[i];
	ll = name_key(l, la, 255);
	rl = name_key(r, ra, 255);
	KUNIT_ASSERT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l, ll, r,
					     rl, out, &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, ll);
	KUNIT_EXPECT_MEMEQ(test, out, l, ll);

	/* refusals: odd length, too short, not in order */
	ll = ascii_key(l, "abc");
	rl = ascii_key(r, "abd");
	KUNIT_EXPECT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l, ll - 1,
					     r, rl, out, &ol), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l, 2, r,
					     rl, out, &ol), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, r, rl, l,
					     ll, out, &ol), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l, ll, l,
					     ll, out, &ol), -EINVAL);
	refs_free(map);
}

/*
 * T011: for names of a small alphabet, every pair in order gets a separator
 * that the table's comparator puts at or above the left name and below the
 * right one, no longer than the left name, with the left name's key type
 */
static void wsep_property(struct kunit *test)
{
	static const u16 alpha[] = { 'a', 'b', 'A', 'B', '0', '9', '.', '`',
				     0xE9, 0xC9, '/', 'z', 'Z', 0xFFFF, 0x7FFF };
	u16 *map = upcase_map(test);
	u32 seed = 12345, i, cuts = 0, same = 0;

	for (i = 0; i < 6000; i++) {
		u16 la[8], ra[8];
		u8 l[40], r[40], out[40];
		u16 ll, rl, ol = 0;
		u32 nl, nr, j, x;
		int c, c2;

		seed = seed * 1103515245 + 12345;
		nl = 1 + (seed >> 16) % 6;
		seed = seed * 1103515245 + 12345;
		nr = 1 + (seed >> 16) % 6;
		for (j = 0; j < nl; j++) {
			seed = seed * 1103515245 + 12345;
			la[j] = alpha[(seed >> 16) % ARRAY_SIZE(alpha)];
		}
		for (j = 0; j < nr; j++) {
			seed = seed * 1103515245 + 12345;
			ra[j] = alpha[(seed >> 16) % ARRAY_SIZE(alpha)];
		}
		/* half of the pairs share a prefix */
		if (i & 1) {
			x = (seed >> 8) % (nl < nr ? nl : nr);
			for (j = 0; j < x; j++)
				ra[j] = la[j];
		}
		ll = name_key(l, la, nl);
		rl = name_key(r, ra, nr);
		KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, l, ll, r, rl, &c), 0);
		if (c >= 0)
			continue;
		KUNIT_ASSERT_EQ(test, refs_wsep_name(map, refs_ns_key_cmp, map, l,
						     ll, r, rl, out, &ol), 0);
		KUNIT_EXPECT_LE(test, ol, ll);
		KUNIT_EXPECT_MEMEQ(test, out, l, 4);
		KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, l, ll, out, ol, &c), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, out, ol, r, rl, &c2), 0);
		KUNIT_EXPECT_LE(test, c, 0);
		KUNIT_EXPECT_LT(test, c2, 0);
		if (ol == ll && !memcmp(out, l, ll))
			same++;
		else
			cuts++;
	}
	/* both outcomes occur */
	KUNIT_EXPECT_GT(test, cuts, 100);
	KUNIT_EXPECT_GT(test, same, 100);
	refs_free(map);
}

/* T012: one separator per kind of table, in order under its comparator */
static void wsep_dispatch(struct kunit *test)
{
	u16 *map = upcase_map(test);
	u8 l[64], r[64], out[600], e[64];
	u16 ll, rl, ol, el;
	int c;

	KUNIT_EXPECT_EQ(test, refs_wsep_table_of(0x130), REFS_WSEP_DIR);
	KUNIT_EXPECT_EQ(test, refs_wsep_table_of(0x1A0), REFS_WSEP_VCN);
	KUNIT_EXPECT_EQ(test, refs_wsep_table_of(0x200), REFS_WSEP_VCN);
	KUNIT_EXPECT_EQ(test, refs_wsep_table_of(0xE010), REFS_WSEP_RANGE);
	KUNIT_EXPECT_EQ(test, refs_wsep_table_of(0xE030), REFS_WSEP_LAST);
	KUNIT_EXPECT_EQ(test, refs_wsep_table_of(0x1C0), REFS_WSEP_LAST);
	KUNIT_EXPECT_EQ(test, refs_wsep_table_of(0x150), REFS_WSEP_LAST);

	/* directory table: a name row is cut */
	ll = ascii_key(l, "f00017.txt");
	rl = ascii_key(r, "f00018.txt");
	el = ascii_key(e, "f00017/");
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_DIR, map, refs_ns_key_cmp,
					    map, l, ll, r, rl, out, sizeof(out),
					    &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, el);
	KUNIT_EXPECT_MEMEQ(test, out, e, el);
	/* a room of the left key's size is enough for a name */
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_DIR, map, refs_ns_key_cmp,
					    map, l, ll, r, rl, out, ll - 1, &ol),
			-ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_DIR, map, refs_ns_key_cmp,
					    map, l, ll, r, rl, out, ll, &ol), 0);

	/* directory table: the other row kinds keep the left key */
	memset(l, 0, 16);
	memset(r, 0, 16);
	refs_put_le16(l, 0x20);
	refs_put_le16(r, 0x20);
	refs_put_le64(l + 8, 5);
	refs_put_le64(r + 8, 9);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_DIR, map, refs_ns_key_cmp,
					    map, l, 16, r, 16, out, sizeof(out),
					    &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, 16);
	KUNIT_EXPECT_MEMEQ(test, out, l, 16);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, l, 16, out, ol, &c), 0);
	KUNIT_EXPECT_LE(test, c, 0);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, out, ol, r, 16, &c), 0);
	KUNIT_EXPECT_LT(test, c, 0);

	/* tables without a rule: the left key as it is */
	rb_obj_key(l, 10);
	rb_obj_key(r, 20);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_LAST, NULL,
					    refs_cmp_obj_key, NULL, l, 16, r, 16,
					    out, sizeof(out), &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, 16);
	KUNIT_EXPECT_MEMEQ(test, out, l, 16);
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_LAST, NULL, NULL, NULL, l,
					    16, r, 16, out, 8, &ol), -ENOSPC);

	/* ranges (first, count): the last one covered, then 1 (EXP-916) */
	refs_put_le64(l, 0x26000);
	refs_put_le64(l + 8, 0x1000);
	refs_put_le64(r, 0x27000);
	refs_put_le64(r + 8, 0x1000);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_RANGE, NULL, NULL, NULL, l,
					    16, r, 16, out, sizeof(out), &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, 16);
	KUNIT_EXPECT_EQ(test, refs_le64(out), 0x26FFF);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 8), 1);
	refs_put_le64(r, 0x26FFF);	/* ranges that overlap */
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_RANGE, NULL, NULL, NULL, l,
					    16, r, 16, out, sizeof(out), &ol),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_RANGE, NULL, NULL, NULL, l,
					    12, r, 16, out, sizeof(out), &ol),
			-EINVAL);

	/*
	 * stream tables: the last VCN the left page covers, then 1
	 * (F-WR-118, F-BTREE-063); a key that is not a 12-byte extent key
	 * covers its first VCN
	 */
	memset(l, 0, 16);
	memset(r, 0, 16);
	refs_put_le64(l, 100);
	refs_put_le64(l + 8, 1);
	refs_put_le64(r, 164);
	refs_put_le64(r + 8, 1);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL,
					    refs_cmp_u64_pair, NULL, l, 16, r, 16,
					    out, sizeof(out), &ol), 0);
	KUNIT_EXPECT_EQ(test, ol, REFS_WSEP_VCN_KEY_LEN);
	KUNIT_EXPECT_EQ(test, refs_le64(out), 100);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 8), 1);
	KUNIT_ASSERT_EQ(test, refs_cmp_u64_pair(NULL, l, 16, out, ol, &c), 0);
	KUNIT_EXPECT_LE(test, c, 0);
	KUNIT_ASSERT_EQ(test, refs_cmp_u64_pair(NULL, out, ol, r, 16, &c), 0);
	KUNIT_EXPECT_LT(test, c, 0);
	/* an extent key (VCN 0xF70, 1 cluster): exactly its VCN (F-WR-118) */
	memset(e, 0, 16);
	refs_put_le64(e, 0xF70);
	refs_put_le32(e + 8, 1);
	refs_put_le64(r, 0xF80);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL,
					    refs_cmp_extent_key, NULL, e,
					    REFS_WSEP_EXT_KEY_LEN, r, 12, out,
					    sizeof(out), &ol), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(out), 0xF70);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 8), 1);
	/* a run of 4 clusters: its last VCN */
	refs_put_le32(e + 8, 4);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL,
					    refs_cmp_extent_key, NULL, e,
					    REFS_WSEP_EXT_KEY_LEN, r, 12, out,
					    sizeof(out), &ol), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(out), 0xF73);
	KUNIT_EXPECT_EQ(test, refs_wsep_vcn_last(e, REFS_WSEP_EXT_KEY_LEN),
			0xF73);
	KUNIT_EXPECT_EQ(test, refs_wsep_vcn_last(e, 16), 0xF70);
	/* a run reaching the right key: the right first VCN less one */
	refs_put_le32(e + 8, 0x20);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL,
					    refs_cmp_extent_key, NULL, e,
					    REFS_WSEP_EXT_KEY_LEN, r, 12, out,
					    sizeof(out), &ol), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(out), 0xF7F);
	refs_put_le64(r, 164);
	/* a left key right below: the separator may equal it */
	refs_put_le64(r, 101);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL,
					    refs_cmp_u64_pair, NULL, l, 16, r, 16,
					    out, sizeof(out), &ol), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(out), 100);
	/* a right VCN of 0 has no VCN below it: the left key stays */
	refs_put_le64(r, 0);
	KUNIT_ASSERT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL,
					    refs_cmp_u64_pair, NULL, l, 16, r, 16,
					    out, sizeof(out), &ol), 0);
	KUNIT_EXPECT_MEMEQ(test, out, l, 16);
	/* room and form */
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL, NULL, NULL, l,
					    16, r, 16, out, 8, &ol), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_VCN, NULL, NULL, NULL, l,
					    4, r, 16, out, 16, &ol), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wsep_key(REFS_WSEP_LAST, NULL, NULL, NULL,
					    NULL, 16, r, 16, out, 16, &ol),
			-EINVAL);
	refs_free(map);
}

static struct kunit_case refs_wsplit_test_cases[] = {
	KUNIT_CASE(wpolicy_table),
	KUNIT_CASE(wsplit_shares),
	KUNIT_CASE(wsplit_halves_fit),
	KUNIT_CASE(wsplit_edges),
	KUNIT_CASE(wsplit_measured),
	KUNIT_CASE(wsplit_halves_must_fit),
	KUNIT_CASE(wsplit_inner_position),
	KUNIT_CASE(wsep_names),
	KUNIT_CASE(wsep_property),
	KUNIT_CASE(wsep_dispatch),
	{}
};

static struct kunit_suite refs_wsplit_test_suite = {
	.name = "refs_wsplit",
	.test_cases = refs_wsplit_test_cases,
};

kunit_test_suite(refs_wsplit_test_suite);
