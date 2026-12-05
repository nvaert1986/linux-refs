/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_alloc_fix.h - invented allocator volumes for the allocator tests
 * (spec 031): rows of the three tables built row by row. Test code only.
 */
#ifndef REFS_ALLOC_FIX_H
#define REFS_ALLOC_FIX_H

#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_shim.h"

/* An allocator for a test, off the test's stack (KUnit stacks are small) */
static inline struct refs_alloc *fx_new(struct kunit *test)
{
	struct refs_alloc *al = kunit_kzalloc(test, sizeof(*al), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, al);
	return al;
}

/* A bitmap row, all free, inserted into table @tbl */
static inline int fx_bitmap(struct refs_alloc *al, enum refs_atab tbl,
			    u64 start, u64 len)
{
	struct refs_arow r = {};
	int ret;

	r.start = start;
	r.len = len;
	r.minor = al->minor;
	ret = refs_arow_make_bitmap(&r);
	if (ret)
		return ret;
	r.free = len;
	r.flags = REFS_AF_BITMAP;
	r.bmoff = REFS_AROW_BMOFF_BITMAP;
	r.fmt = refs_arow_fmt(al->minor, tbl);
	r.table = tbl;
	ret = refs_atable_insert(al, tbl, &r);
	if (ret)
		refs_arow_release(&r);
	return ret;
}

/* A row without bitmap, all used or all free */
static inline int fx_whole(struct refs_alloc *al, enum refs_atab tbl,
			   u64 start, u64 len, bool used)
{
	struct refs_arow r = {};

	r.start = start;
	r.len = len;
	r.free = refs_arow_free_of(len, 0, false, used);
	r.flags = REFS_AF_WHOLE;
	r.fmt = refs_arow_fmt(al->minor, tbl);
	r.nc = used ? REFS_AROW_NC_USED : 0;
	r.table = tbl;
	return refs_atable_insert(al, tbl, &r);
}

/* The summaries of tables 0x21 and 0x20 from their rows */
static inline void fx_sums(struct refs_alloc *al)
{
	u32 t, i;

	for (t = 0; t < REFS_AT_SMALL; t++) {
		struct refs_asum *s = &al->sum[t];

		s->have = true;
		s->free = 0;
		s->total = t == REFS_AT_MEDIUM ? al->clusters : 0;
		for (i = 0; i < al->t[t].n; i++) {
			s->free += refs_arow_free_clusters(&al->t[t].rows[i]);
			if (t == REFS_AT_CONTAINER)
				s->total += al->t[t].rows[i].len;
		}
	}
}

/*
 * A 3.7-like volume of 0x20000 clusters with 0x4000 per container: table
 * 0x21 has a used row, a bitmap row, an all-free row without bitmap and a
 * bitmap row with a few clusters set; table 0x20 has two bitmap rows.
 */
static inline int fx_volume(struct refs_alloc *al, unsigned int minor)
{
	int ret = refs_alloc_init(al, minor, 0x20000, 0x4000);

	if (!ret)
		ret = fx_whole(al, REFS_AT_MEDIUM, 0, 0x4000, true);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, 0x4000, 0x4000);
	if (!ret)
		ret = fx_whole(al, REFS_AT_MEDIUM, 0x8000, 0x4000, false);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, 0xC000, 0x4000);
	if (!ret)
		ret = fx_whole(al, REFS_AT_MEDIUM, 0x10000, 0x10000, false);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_CONTAINER, 0x18000, 0x4000);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_CONTAINER, 0x1C000, 0x4000);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_SMALL, 0x24, 0xC);
	if (!ret)
		ret = refs_arow_set(&al->t[REFS_AT_MEDIUM].rows[1], 0x4010, 8,
				    true, NULL);
	if (!ret)
		ret = refs_arow_set(&al->t[REFS_AT_MEDIUM].rows[3], 0xC000, 3,
				    false, NULL);
	if (!ret)
		fx_sums(al);
	return ret;
}

/*
 * A volume of eight containers of 0x4000 clusters for the placement tests
 * (spec 031 Part C): a metadata container with the start of the volume, the
 * range of table 0x22, a second metadata container, a data container, the
 * log, a reserved container, the range of table 0x20 and the last
 * container. 3.7 and 3.14 rows cover the whole volume, 3.4 has no 0x21 row
 * for the ranges of other owners. The states are those of F-WR-042.
 */
enum {
	CV_META0, CV_OWN22, CV_META1, CV_DATA, CV_LOG, CV_RESV, CV_OWN20,
	CV_TAIL, CV_N
};

#define CV_CLUSTERS	0x20000
#define CV_CONT		0x4000

static inline u64 cv_start(int i)
{
	return (u64)i * CV_CONT;
}

static inline int cv_volume(struct refs_alloc *al, unsigned int minor)
{
	static const u32 flags[CV_N] = { 0x0001, 0x0001, 0x0001, 0x0000,
					 0x0001, 0x0040, 0x0200, 0x0001 };
	struct refs_fixed_in in = { .clusters = CV_CLUSTERS,
				    .cluster_size = 4096, .cpp = 4,
				    .ckpt = { 0x40, 0x44 }, .have_log = true,
				    .log_start = cv_start(CV_LOG),
				    .log_end = cv_start(CV_LOG) + CV_CONT,
				    .ctl = { 0x30, 0x31 } };
	struct refs_acont c[CV_N] = {};
	bool whole = minor != 4;
	u32 i;
	int ret = refs_alloc_init(al, minor, CV_CLUSTERS, CV_CONT);

	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(CV_META0), CV_CONT);
	if (!ret && whole)
		ret = fx_whole(al, REFS_AT_MEDIUM, cv_start(CV_OWN22), CV_CONT,
			       true);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(CV_META1), CV_CONT);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(CV_DATA), CV_CONT);
	if (!ret && whole)
		ret = fx_whole(al, REFS_AT_MEDIUM, cv_start(CV_LOG), CV_CONT,
			       true);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(CV_RESV), CV_CONT);
	if (!ret && whole)
		ret = fx_whole(al, REFS_AT_MEDIUM, cv_start(CV_OWN20), CV_CONT,
			       true);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(CV_TAIL), CV_CONT);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_CONTAINER, cv_start(CV_OWN20),
				CV_CONT);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_SMALL, cv_start(CV_OWN22), CV_CONT);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_SMALL, 0x24, 0xC);
	in.t22 = &al->t[REFS_AT_SMALL];
	if (!ret)
		ret = refs_fixed_build(&al->fixed, &in);
	for (i = 0; !ret && i < al->fixed.nrun; i++)
		ret = refs_atable_set(al, REFS_AT_MEDIUM, al->fixed.run[i].start,
				      al->fixed.run[i].len, false);
	if (ret)
		return ret;
	fx_sums(al);
	for (i = 0; i < CV_N; i++) {
		c[i].id = 2 + i;
		c[i].start = cv_start(i);
		c[i].len = CV_CONT;
		c[i].flags = flags[i];
		c[i].live = minor == 4;
		if (minor != 4 && i == CV_DATA)
			c[i].flags = 0x0000;
		if (minor != 4 && i == CV_RESV)
			c[i].flags = 0x2040;
		if (minor == 4)
			c[i].alloc = refs_alloc_cont_alloc(al, c[i].start,
							   c[i].len);
	}
	return refs_alloc_set_conts(al, c, CV_N);
}

/* Change the state word of container @i (the rows are set again) */
static inline int cv_setflags(struct refs_alloc *al, int i, u32 flags)
{
	struct refs_acont c[CV_N];

	memcpy(c, al->cont, sizeof(c));
	c[i].flags = flags;
	return refs_alloc_set_conts(al, c, CV_N);
}

/* Fill a container's row of table @tbl but its first @left clusters */
static inline int cv_fill(struct refs_alloc *al, enum refs_atab tbl, int i,
			  u32 left)
{
	int idx = refs_atable_lookup(&al->t[tbl], cv_start(i));
	u64 at, end;

	if (idx < 0)
		return idx;
	end = al->t[tbl].rows[idx].start + al->t[tbl].rows[idx].len;
	for (at = al->t[tbl].rows[idx].start + left; at < end; at++) {
		u64 set = 0;
		int ret;

		refs_arow_count(&al->t[tbl].rows[idx], at, 1, &set);
		if (set)
			continue;
		ret = refs_atable_set(al, tbl, at, 1, tbl == REFS_AT_MEDIUM);
		if (ret)
			return ret;
	}
	return 0;
}

#endif /* REFS_ALLOC_FIX_H */
