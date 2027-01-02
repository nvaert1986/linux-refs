// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_cls_test.c - KUnit tests for the version rules, the container
 * classes, the placement, the real to virtual conversion and the guards of
 * take and free (spec 031 T013 to T019). Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_shim.h"
#include "../refs_volume.h"
#include "../refs_util.h"
#include "refs_alloc_fix.h"
#include "refs_build.h"

#define SERMAX	(96 * 1024)

/* All rows of all tables and the summaries as bytes, to compare states */
static u32 ser(const struct refs_alloc *al, u8 *buf)
{
	u32 t, i, off = 0, len;

	for (t = 0; t < REFS_AT_COUNT; t++) {
		for (i = 0; i < al->t[t].n; i++) {
			const struct refs_arow *r = &al->t[t].rows[i];

			buf[off++] = (u8)t;
			if (refs_arow_encode(r, buf + off, SERMAX - off, &len))
				return 0;
			off += len;
			buf[off++] = r->pinned;
		}
		buf[off++] = 0xEE;
	}
	memcpy(buf + off, al->sum, sizeof(al->sum));
	off += sizeof(al->sum);
	/* the hold list, the container counters and the transaction too */
	if (al->hold.n)
		memcpy(buf + off, al->hold.runs,
		       al->hold.n * sizeof(*al->hold.runs));
	off += al->hold.n * sizeof(*al->hold.runs);
	memcpy(buf + off, &al->hold.total, sizeof(al->hold.total));
	off += sizeof(al->hold.total);
	if (al->ncont)
		memcpy(buf + off, al->cont, al->ncont * sizeof(*al->cont));
	off += al->ncont * sizeof(*al->cont);
	buf[off++] = al->txn.active;
	memcpy(buf + off, &al->txn.n, sizeof(al->txn.n));
	off += sizeof(al->txn.n);
	memcpy(buf + off, &al->txn.freed, sizeof(al->txn.freed));
	off += sizeof(al->txn.freed);
	memcpy(buf + off, &al->seq, sizeof(al->seq));
	return off + sizeof(al->seq);
}

static const unsigned int minors[3] = { 4, 7, 14 };

static void alloc_cls_rules(struct kunit *test)
{
	const struct refs_ver_rules *r;
	unsigned int m;
	u32 i;

	for (m = 0; m < 20; m++) {
		r = refs_ver_rules(m);
		if (m > 4 && m != 7 && m != 14) {
			KUNIT_EXPECT_NULL(test, r);
			continue;
		}
		if (!m) {
			KUNIT_EXPECT_NULL(test, r);
			continue;
		}
		KUNIT_ASSERT_NOT_NULL(test, r);
		KUNIT_EXPECT_EQ(test, r->minor, m);
		/* the row format agrees with the codec's table */
		for (i = 0; i < REFS_AT_COUNT; i++)
			KUNIT_EXPECT_EQ(test, r->fmt[i],
					refs_arow_fmt(m, (enum refs_atab)i));
		/* 1 and 2 always (F-WR-022) */
		KUNIT_EXPECT_TRUE(test, r->roots & (1U << REFS_ROOT_ALLOC_MEDIUM));
		KUNIT_EXPECT_TRUE(test,
				  r->roots & (1U << REFS_ROOT_ALLOC_CONTAINER));
	}
	/* 3.1 to 3.3 (spec 046, F-WR-130) */
	for (m = 1; m <= 3; m++) {
		r = refs_ver_rules(m);
		KUNIT_EXPECT_TRUE(test, r->old);
		KUNIT_EXPECT_EQ(test, r->meta_live, m != 1);
		KUNIT_EXPECT_FALSE(test, r->data_states);
		KUNIT_EXPECT_EQ(test, r->nc, REFS_NC_AS_FOUND);
		KUNIT_EXPECT_FALSE(test, r->whole_rows);
		KUNIT_EXPECT_EQ(test, r->cmode, REFS_CM_LIVE);
		for (i = 0; i < REFS_AT_COUNT; i++)
			KUNIT_EXPECT_EQ(test, r->fmt[i], 1);
		KUNIT_EXPECT_EQ(test, r->roots, (1U << 1) | (1U << 2) |
				(1U << 7) | (1U << 8) | (1U << 12));
	}
	KUNIT_EXPECT_FALSE(test, refs_ver_rules(4)->old);
	KUNIT_EXPECT_TRUE(test, refs_ver_rules(7)->data_states);
	KUNIT_EXPECT_TRUE(test, refs_ver_rules(14)->data_states);
	r = refs_ver_rules(4);
	KUNIT_EXPECT_EQ(test, r->nc, REFS_NC_AS_FOUND);
	KUNIT_EXPECT_FALSE(test, r->whole_rows);
	KUNIT_EXPECT_EQ(test, r->cmode, REFS_CM_LIVE);
	KUNIT_EXPECT_EQ(test, r->start_run, 0x34);
	KUNIT_EXPECT_EQ(test, r->roots, (1U << 1) | (1U << 2) | (1U << 7) |
			(1U << 8) | (1U << 12));
	r = refs_ver_rules(7);
	KUNIT_EXPECT_EQ(test, r->nc, REFS_NC_META);
	KUNIT_EXPECT_TRUE(test, r->whole_rows);
	KUNIT_EXPECT_EQ(test, r->cmode, REFS_CM_ONES);
	KUNIT_EXPECT_TRUE(test, r->ones_2c);
	KUNIT_EXPECT_EQ(test, r->start_run, 0x24);
	KUNIT_EXPECT_EQ(test, r->roots, (1U << 1) | (1U << 2));
	r = refs_ver_rules(14);
	KUNIT_EXPECT_EQ(test, r->nc, REFS_NC_META);
	KUNIT_EXPECT_TRUE(test, r->whole_rows);
	KUNIT_EXPECT_EQ(test, r->cmode, REFS_CM_ONES);
	KUNIT_EXPECT_FALSE(test, r->ones_2c);
	KUNIT_EXPECT_EQ(test, r->start_run, 0x30);
	KUNIT_EXPECT_EQ(test, r->roots, (1U << 1) | (1U << 2));
}

/* The class of container @i with the state word @flags */
static enum refs_acls class_of(struct refs_alloc *al, int i, u32 flags)
{
	struct refs_acont c = al->cont[i];

	c.flags = flags;
	return refs_alloc_class(al, &c);
}

static void alloc_cls_class(struct kunit *test)
{
	static const struct {
		u32 flags;
		enum refs_acls c34;
		enum refs_acls c37;
		enum refs_acls c314;
	} plain[] = {
		/* a container no table owns (the second metadata container) */
		{ 0x0000, REFS_ACLS_DATA, REFS_ACLS_DATA, REFS_ACLS_DATA },
		{ 0x2000, REFS_ACLS_UNKNOWN, REFS_ACLS_DATA, REFS_ACLS_DATA },
		{ 0x4000, REFS_ACLS_UNKNOWN, REFS_ACLS_DATA, REFS_ACLS_DATA },
		{ 0x0001, REFS_ACLS_META, REFS_ACLS_META, REFS_ACLS_META },
		{ 0x4001, REFS_ACLS_UNKNOWN, REFS_ACLS_META, REFS_ACLS_META },
		/* 0x0200 and 0x4200 only inside a 0x20 range */
		{ 0x0200, REFS_ACLS_UNKNOWN, REFS_ACLS_UNKNOWN,
		  REFS_ACLS_UNKNOWN },
		{ 0x4200, REFS_ACLS_UNKNOWN, REFS_ACLS_UNKNOWN,
		  REFS_ACLS_UNKNOWN },
		{ 0x0040, REFS_ACLS_RESERVED, REFS_ACLS_RESERVED,
		  REFS_ACLS_RESERVED },
		{ 0x2040, REFS_ACLS_RESERVED, REFS_ACLS_RESERVED,
		  REFS_ACLS_RESERVED },
		{ 0x2440, REFS_ACLS_RESERVED, REFS_ACLS_RESERVED,
		  REFS_ACLS_RESERVED },
		/* invented */
		{ 0x0800, REFS_ACLS_UNKNOWN, REFS_ACLS_UNKNOWN,
		  REFS_ACLS_UNKNOWN },
		{ 0x8000, REFS_ACLS_UNKNOWN, REFS_ACLS_UNKNOWN,
		  REFS_ACLS_UNKNOWN },
		{ 0x0003, REFS_ACLS_UNKNOWN, REFS_ACLS_UNKNOWN,
		  REFS_ACLS_UNKNOWN },
	};
	int m;
	u32 i;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		for (i = 0; i < ARRAY_SIZE(plain); i++) {
			enum refs_acls want = m == 0 ? plain[i].c34 :
					      m == 1 ? plain[i].c37 :
					      plain[i].c314;

			KUNIT_EXPECT_EQ_MSG(test,
					    class_of(alp, CV_META1,
						     plain[i].flags),
					    want, "minor %u flags 0x%x",
					    minors[m], plain[i].flags);
		}
		/* the real containers of the volume */
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_META0, 0x0001),
				REFS_ACLS_META);
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_META1, 0x0001),
				REFS_ACLS_META);
		/* the 0x22 range and the log carry 0x0001 and are not META */
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_OWN22, 0x0001),
				REFS_ACLS_OWN22);
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_LOG, 0x0001),
				REFS_ACLS_LOG);
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_TAIL, 0x0001),
				REFS_ACLS_TAIL);
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_OWN20, 0x0200),
				REFS_ACLS_OWN20);
		/* 0x0200 outside a 0x20 range, 0x0001 inside one: unknown */
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_DATA, 0x0200),
				REFS_ACLS_UNKNOWN);
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_OWN20, 0x0001),
				REFS_ACLS_UNKNOWN);
		/* data flags in the log or the 0x22 range: unknown */
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_LOG, 0x0000),
				REFS_ACLS_UNKNOWN);
		KUNIT_EXPECT_EQ(test, class_of(alp, CV_OWN22, 0x0000),
				REFS_ACLS_UNKNOWN);
		if (m)
			KUNIT_EXPECT_EQ(test, class_of(alp, CV_OWN20, 0x4200),
					REFS_ACLS_OWN20);
		/* the real volume's containers */
		KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &alp->cont[CV_DATA]),
				REFS_ACLS_DATA);
		KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &alp->cont[CV_RESV]),
				REFS_ACLS_RESERVED);
		refs_alloc_release(alp);
	}
}

/* Take pages until a container's row has no run of @n left */
static int fill_pages(struct refs_alloc *al, u32 n, u32 *taken)
{
	struct refs_walloc_place pl;
	int ret;

	*taken = 0;
	while (!(ret = refs_alloc_take(al, REFS_WA_PAGE, n, &pl))) {
		(*taken)++;
		if (*taken > 0x10000)
			return -EINVAL;
	}
	return ret;
}

static void alloc_cls_find(struct kunit *test)
{
	static const u32 sizes[2] = { 4, 1 };	/* 4 KiB and 64 KiB clusters */
	int m, s;

	for (m = 0; m < 3; m++) {
		for (s = 0; s < 2; s++) {
			struct refs_alloc *alp = fx_new(test);
			struct refs_walloc_place pl;
			u32 n = sizes[s], taken;
			u64 lcn, free;

			KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
			/* first fit: the lowest free run of the first container */
			KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, n, &pl), 0);
			KUNIT_EXPECT_EQ(test, pl.n, n);
			KUNIT_EXPECT_GE(test, pl.lcn, cv_start(CV_META0));
			KUNIT_EXPECT_LT(test, pl.lcn, cv_start(CV_META0) + CV_CONT);
			/* a second page comes right behind the first */
			lcn = pl.lcn;
			KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, n, &pl), 0);
			KUNIT_EXPECT_EQ(test, pl.lcn, lcn + n);
			/*
			 * the first container full: the rule for the next one
			 * is H, the search stops and says so
			 */
			KUNIT_EXPECT_EQ(test, fill_pages(alp, n, &taken),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_NEXT_META);
			KUNIT_EXPECT_GT(test, taken, 1000);
			/* the rule known: the next metadata container, in order */
			alp->next_meta = true;
			KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, n, &pl), 0);
			KUNIT_EXPECT_GE(test, pl.lcn, cv_start(CV_META1));
			KUNIT_EXPECT_LT(test, pl.lcn, cv_start(CV_META1) + CV_CONT);
			/*
			 * a run never crosses a container end; then the data
			 * container in key order (F-WR-117), never the reserved
			 * one or the last
			 */
			KUNIT_EXPECT_EQ(test, fill_pages(alp, n, &taken), -ENOSPC);
			KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_NONE);
			free = refs_alloc_free_in(alp, cv_start(CV_DATA),
						  CV_CONT);
			KUNIT_EXPECT_LT(test, free, (u64)n);
			free = refs_alloc_free_in(alp, cv_start(CV_RESV),
						  CV_CONT);
			KUNIT_EXPECT_EQ(test, free, (u64)CV_CONT);
			KUNIT_EXPECT_EQ(test, refs_alloc_find(alp, REFS_WA_PAGE, n, &lcn),
					-ENOSPC);
			refs_alloc_abort(alp);
			refs_alloc_release(alp);
		}
	}
}

/*
 * Q-116 (e): a container whose container table row holds checksum slots
 * takes pages like any other on every version (Windows puts its run-time
 * metadata there)
 */
static void alloc_cls_slots(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		u32 taken;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		alp->next_meta = true;
		KUNIT_ASSERT_EQ(test, alp->cont[CV_META1].start,
				cv_start(CV_META1));
		alp->cont[CV_META1].slots = true;
		/* the pages fill container 0, then the slot container */
		KUNIT_EXPECT_EQ(test, fill_pages(alp, 4, &taken), -ENOSPC);
		KUNIT_EXPECT_GT(test, taken, 1000);
		KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_NONE);
		KUNIT_EXPECT_LT(test, refs_alloc_free_in(alp,
							 cv_start(CV_META1),
							 CV_CONT), 4ULL);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		refs_alloc_abort(alp);
		refs_alloc_release(alp);
	}
}

static void alloc_cls_find_other(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;
		u64 lcn;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		/* pages of tables 0x20 and 0x21 only in 0x20's range */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl),
				0);
		KUNIT_EXPECT_EQ(test, pl.lcn, cv_start(CV_OWN20));
		KUNIT_EXPECT_EQ(test, pl.vlcn,
				(u64)(2 + CV_OWN20) * 2 * CV_CONT);
		/* container table pages in 0x22's range, real addressed */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_CONT, 4, &pl),
				0);
		KUNIT_EXPECT_EQ(test, pl.lcn, cv_start(CV_OWN22));
		KUNIT_EXPECT_EQ(test, pl.vlcn, pl.lcn);
		/* data only in the data container */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 100, &pl), 0);
		KUNIT_EXPECT_EQ(test, pl.lcn, cv_start(CV_DATA));
		/* the 0x22 row's free count and table 0x20's follow */
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_CONTAINER].rows[0].free,
				CV_CONT - 4);
		/* an invalid kind and size */
		KUNIT_EXPECT_EQ(test, refs_alloc_find(alp, REFS_WA_KINDS, 1, &lcn),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_find(alp, REFS_WA_PAGE, 0, &lcn),
				-EINVAL);
		refs_alloc_abort(alp);
		refs_alloc_release(alp);
	}
}

/* A kind in every container: only the matching class works (T016) */
static void alloc_cls_kinds(struct kunit *test)
{
	static const struct {
		enum refs_walloc_kind k;
		int cont;
	} ok[] = {
		{ REFS_WA_PAGE, CV_META0 }, { REFS_WA_PAGE, CV_META1 },
		{ REFS_WA_PAGE_ALLOC, CV_OWN20 },
		{ REFS_WA_PAGE_CONT, CV_OWN22 }, { REFS_WA_DATA, CV_DATA },
	};
	int m, k, c;

	for (m = 0; m < 3; m++) {
		for (k = 0; k < REFS_WA_KINDS; k++) {
			for (c = 0; c < CV_N; c++) {
				struct refs_alloc *alp = fx_new(test);
				struct refs_walloc_place pl;
				bool good = false;
				u32 i;
				u64 at = cv_start(c) + CV_CONT - 0x100;
				int ret;

				for (i = 0; i < ARRAY_SIZE(ok); i++)
					good |= ok[i].k == (enum refs_walloc_kind)k &&
						ok[i].cont == c;
				KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
				ret = refs_alloc_take_at(alp,
							 (enum refs_walloc_kind)k,
							 at, 4, &pl);
				if (c == CV_TAIL || c == CV_LOG)
					KUNIT_EXPECT_NE(test, ret, 0);
				else if (good)
					KUNIT_EXPECT_EQ_MSG(test, ret, 0,
							    "kind %d cont %d", k, c);
				else
					KUNIT_EXPECT_NE(test, ret, 0);
				refs_alloc_abort(alp);
				refs_alloc_release(alp);
			}
		}
	}
}

static void alloc_cls_virt(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	u64 v;
	u32 i;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 7), 0);
	for (i = 0; i < CV_N; i++) {
		KUNIT_EXPECT_EQ(test, refs_alloc_virt(alp, REFS_WA_PAGE,
						      cv_start(i) + 5, 4, &v), 0);
		KUNIT_EXPECT_EQ(test, v, (u64)(2 + i) * 2 * CV_CONT + 5);
		/* a real-addressed kind keeps the number */
		KUNIT_EXPECT_EQ(test, refs_alloc_virt(alp, REFS_WA_PAGE_CONT,
						      cv_start(i) + 5, 4, &v), 0);
		KUNIT_EXPECT_EQ(test, v, cv_start(i) + 5);
	}
	/* a run over a container end, and beyond the volume */
	KUNIT_EXPECT_EQ(test, refs_alloc_virt(alp, REFS_WA_PAGE,
					      cv_start(1) - 2, 4, &v), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_alloc_virt(alp, REFS_WA_DATA, CV_CLUSTERS, 1,
					      &v), -ENOENT);
	refs_alloc_release(alp);
}

/* Virtual then the reader's translation gives the start back, builder volumes */
static void alloc_cls_virt_volume(struct kunit *test)
{
	u32 l, done = 0;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		const struct refs_bparams *bp = &rb_layouts[l];
		struct refs_dev *dev;
		struct refs_volume *vol;
		struct refs_alloc *alp = fx_new(test);
		struct refs_acont *c;
		u32 i;

		if (bp->minor != 4 && bp->minor != 7 && bp->minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, vol->vbr.minor,
						      vol->vbr.clusters,
						      vol->vbr.clusters_per_container),
				0);
		c = kunit_kzalloc(test, vol->cmap.count * sizeof(*c), 0);
		KUNIT_ASSERT_NOT_NULL(test, c);
		for (i = 0; i < vol->cmap.count; i++) {
			c[i].id = vol->cmap.e[i].id;
			c[i].start = vol->cmap.e[i].start;
			c[i].len = vol->cmap.e[i].len;
			c[i].flags = vol->cmap.e[i].flags;
		}
		KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(alp, c, vol->cmap.count), 0);
		for (i = 0; i < alp->ncont; i++) {
			u64 v, back;
			u64 first = alp->cont[i].start, last = first + alp->cont[i].len - 1;

			KUNIT_ASSERT_EQ(test, refs_alloc_virt(alp, REFS_WA_PAGE,
							      first, 1, &v), 0);
			KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&vol->cmap, v, &back), 0);
			KUNIT_EXPECT_EQ(test, back, first);
			KUNIT_ASSERT_EQ(test, refs_alloc_virt(alp, REFS_WA_DATA,
							      last, 1, &v), 0);
			KUNIT_EXPECT_EQ(test, refs_vlcn_to_lcn(&vol->cmap, v, &back), 0);
			KUNIT_EXPECT_EQ(test, back, last);
		}
		done++;
		refs_alloc_release(alp);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	KUNIT_EXPECT_GT(test, done, 0);
}

static void alloc_cls_guards(struct kunit *test)
{
	u8 *a, *b;
	int m;

	a = kunit_kzalloc(test, SERMAX, 0);
	b = kunit_kzalloc(test, SERMAX, 0);
	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;
		u32 n0;
		u64 held;
		int prow;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		/* a metadata page in a base state, committed */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
		held = pl.lcn;
		refs_alloc_durable(alp);
		n0 = ser(alp, a);
		KUNIT_ASSERT_TRUE(test, n0 > 0);
		/* double free */
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, held, 4), 0);
		refs_alloc_abort(alp);
		KUNIT_EXPECT_EQ(test, ser(alp, b), n0);
		KUNIT_EXPECT_EQ(test, memcmp(a, b, n0), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, held, 4), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, held, 4),
				-EINVAL);
		refs_alloc_abort(alp);
		/* free of a cluster that was never allocated */
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE,
							 cv_start(CV_META0) + 0x2000, 4),
				-EINVAL);
		/* the fixed set: the start of the volume, a checkpoint */
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0x40, 4),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0, 4),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, 0x40, 4,
							 &pl), -EINVAL);
		/* wrong class: a page into data, data into 0x22's range */
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE_CONT,
							 held, 4), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE,
							 cv_start(CV_DATA), 4, &pl),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA,
							 cv_start(CV_OWN22), 4, &pl),
				-EINVAL);
		/* outside every container and the volume */
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE,
							 CV_CLUSTERS, 4, &pl),
				-ERANGE);
		/* a take on a cluster that is allocated */
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, held, 4,
							 &pl), -EINVAL);
		/* a pinned row is never taken from or freed into */
		prow = refs_atable_lookup(&alp->t[REFS_AT_MEDIUM],
					  cv_start(CV_DATA));
		KUNIT_ASSERT_TRUE(test, prow >= 0);
		alp->t[REFS_AT_MEDIUM].rows[prow].pinned = true;
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA,
							 cv_start(CV_DATA), 4, &pl),
				-EPERM);
		KUNIT_EXPECT_EQ(test, refs_alloc_find(alp, REFS_WA_DATA, 4, &held),
				-ENOSPC);
		alp->t[REFS_AT_MEDIUM].rows[prow].pinned = false;
		/* every guard left the rows as they were, no transaction open */
		KUNIT_EXPECT_FALSE(test, alp->txn.active);
		KUNIT_EXPECT_EQ(test, ser(alp, b), n0);
		KUNIT_EXPECT_EQ(test, memcmp(a, b, n0), 0);
		refs_alloc_release(alp);
	}
}

static void alloc_cls_busy(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place pl;
	u64 lcn;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 7), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	lcn = pl.lcn;
	refs_alloc_durable(alp);
	KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, lcn, 4), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE, lcn, 4, &pl),
			-EBUSY);
	refs_alloc_release(alp);
}

/*
 * The deny set (spec 055 FR-008): clusters with deduplication flags are
 * never found or taken, and their free ones leave the free space
 */
static void alloc_cls_deny(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place pl;
	u64 lcn, first, free0;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 14), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_find(alp, REFS_WA_DATA, 4, &first), 0);
	free0 = refs_alloc_free_data(alp);
	KUNIT_ASSERT_EQ(test, refs_hold_reserve(&alp->deny, 1), 0);
	KUNIT_ASSERT_EQ(test, refs_hold_insert(&alp->deny, first, 6, 0), 0);
	refs_alloc_set_deny(alp);
	KUNIT_EXPECT_EQ(test, alp->deny_free, 6);
	KUNIT_EXPECT_EQ(test, refs_alloc_free_data(alp), free0 - 6);
	KUNIT_ASSERT_EQ(test, refs_alloc_find(alp, REFS_WA_DATA, 4, &lcn), 0);
	KUNIT_EXPECT_TRUE(test, lcn >= first + 6);
	KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA, first + 2, 1,
						 &pl), -EBUSY);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), 0);
	KUNIT_EXPECT_TRUE(test, pl.lcn < first || pl.lcn >= first + 6);
	refs_alloc_release(alp);
}

/* The reserve is untouchable for pages and data (F-WR-042, F-WR-096) */
static void alloc_cls_reserve(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;
		u64 res, free, budget;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		/* no summary area: the reserve is not known, not enforced */
		KUNIT_EXPECT_EQ(test, refs_alloc_reserve(alp, &res), -ENODATA);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), 0);
		refs_alloc_abort(alp);
		/* R5 + R6 + the reserved container + 0x20 (4 KiB clusters) */
		free = alp->sum[REFS_AT_MEDIUM].free;
		alp->area[REFS_AT_MEDIUM].len = REFS_AAREA_ZONES + 8;
		refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R5, 100);
		refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R6, 0x500);
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		KUNIT_EXPECT_EQ(test, res, 100 + 0x500 + CV_CONT + 0x20);
		budget = refs_alloc_budget(alp);
		KUNIT_EXPECT_EQ(test, budget, free - res);
		/* leave room for 10 clusters: pages and data count the same */
		refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R5,
			      100 + budget - 10);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 10);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 2);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), -ENOSPC);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), -ENOSPC);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA,
							 cv_start(CV_DATA) + 0x100, 3, &pl),
				-ENOSPC);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 2, &pl), 0);
		/* the allocator's own pages come from their own ranges */
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_CONT, 4, &pl), 0);
		/* a freed run is held, so it is no budget either */
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 0);
		refs_alloc_abort(alp);
		/* 16 KiB clusters were not measured */
		alp->cont_clusters = 0x1000;
		KUNIT_EXPECT_EQ(test, refs_alloc_reserve(alp, &res), -EOPNOTSUPP);
		refs_alloc_release(alp);
	}
}

/*
 * The log replay holds every run a 0x06 or a 0x07 of its window names,
 * allocated ones too (spec 041 FR-024): those are no free space, so the
 * budget does not take them off the free count (@held_used). EXP-819 (3.2,
 * a delete of large files) held more clusters than the volume had free,
 * and every page take of its replay failed with -ENOSPC.
 */
static void alloc_cls_held_used(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl, d;
		u64 res, budget;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		alp->area[REFS_AT_MEDIUM].len = REFS_AAREA_ZONES + 8;
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 64, &d),
				0);
		refs_alloc_commit(alp);
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		budget = refs_alloc_budget(alp);
		/* room for one page of 4 clusters beyond the reserve */
		refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R5,
			      budget - 4);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 4);
		/* the allocated run held as the replay holds it */
		KUNIT_ASSERT_EQ(test, refs_hold_insert(&alp->hold, d.lcn, 64, 0),
				0);
		alp->held_used = 64;
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 4);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl),
				0);
		KUNIT_EXPECT_FALSE(test, pl.lcn + 4 > d.lcn && pl.lcn < d.lcn + 64);
		refs_alloc_abort(alp);
		/* counted as free, the same hold left no room */
		alp->held_used = 0;
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl),
				-ENOSPC);
		/* a durable checkpoint releases the replay's holds */
		alp->held_used = 64;
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, alp->held_used, 0);
		KUNIT_EXPECT_EQ(test, refs_hold_clusters(&alp->hold), 0);
		refs_alloc_release(alp);
	}
}

/*
 * The writer's margin (037 FR-015): creates and data writes leave it free,
 * deletes, renames and truncates may use it; Total Reserved stays untouched
 * either way (F-WR-042, F-WR-096)
 */
static void alloc_cls_margin(struct kunit *test)
{
	static const u8 depths[] = { 1, 2, 2, 1, 1, 1, 1 };
	int m;

	/* the formula: 16 x sum(depth + 1), at least 64 pages */
	KUNIT_EXPECT_EQ(test, refs_wmargin_pages(depths, ARRAY_SIZE(depths)),
			16 * (2 + 3 + 3 + 2 + 2 + 2 + 2));
	KUNIT_EXPECT_EQ(test, refs_wmargin_pages(depths, 1), 64);
	KUNIT_EXPECT_EQ(test, refs_wmargin_pages(NULL, 0), 64);
	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;
		u64 res, budget, avail, fd;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		alp->area[REFS_AT_MEDIUM].len = REFS_AAREA_ZONES + 8;
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		budget = refs_alloc_budget(alp);
		/* room for 20 clusters beyond a margin of 64 pages of 4 clusters */
		refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R5,
			      budget - 20 - 256);
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		fd = refs_alloc_free_data(alp);
		refs_alloc_set_margin(alp, 256);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 20);
		avail = refs_alloc_free_avail(alp);
		/*
		 * the free space of the data containers is more than data may
		 * take: Windows shows the free count less Total Reserved
		 * (F-WR-042), so that the figure is 0 when a write is refused
		 */
		KUNIT_ASSERT_TRUE(test, fd > 256 + 20);
		KUNIT_EXPECT_EQ(test, avail, 20);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 16, &pl), 0);
		/* a create or a data write may not cut into the margin */
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl),
				-ENOSPC);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl),
				-ENOSPC);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_avail(alp), 0);
		/* a delete, rename or truncate may */
		refs_alloc_margin_use(alp, true);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 256);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_avail(alp), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 252, &pl),
				0);
		/* never beyond it: Total Reserved stays */
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl),
				-ENOSPC);
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 0);
		refs_alloc_margin_use(alp, false);
		refs_alloc_abort(alp);
		/* the margin is all there is: statfs shows 0, not less */
		refs_alloc_set_margin(alp, fd + 8);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_avail(alp), 0);
		refs_alloc_release(alp);
	}
}

/* Free of the allocator's own pages, data in a metadata container, 0x24 */
static void alloc_cls_free_kinds(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;
		struct refs_arow *r22;
		u64 free0;
		int i;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		/* a page of tables 0x20/0x21: table 0x20's bits, 0x20's summary */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl), 0);
		free0 = alp->sum[REFS_AT_CONTAINER].free;
		refs_alloc_durable(alp);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE_ALLOC,
							 pl.lcn, 4), 0);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_CONTAINER].free, free0 + 4);
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, pl.lcn));
		KUNIT_EXPECT_FALSE(test, refs_alloc_can_reuse(alp, pl.lcn));
		KUNIT_EXPECT_EQ(test, alp->hold.n, 1);
		/* the other kinds are wrong there */
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, pl.lcn + 8, 4),
				-EINVAL);
		refs_alloc_durable(alp);
		/* a container table page: table 0x22's bits, real addressed */
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_CONT, 4, &pl), 0);
		refs_alloc_durable(alp);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE_CONT, pl.lcn, 4),
				0);
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, pl.lcn));
		KUNIT_EXPECT_EQ(test, alp->hold.n, 1);
		KUNIT_EXPECT_EQ(test, alp->hold.runs[0].start, pl.lcn);
		refs_alloc_abort(alp);
		/* data in a metadata container: the free is allowed, a page in data is not */
		pl.lcn = cv_start(CV_META1) + 0x100;
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, pl.lcn, 4, false), 0);
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, pl.lcn, 4), 0);
		refs_alloc_abort(alp);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), 0);
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, pl.lcn, 4), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE_ALLOC, pl.lcn, 4),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, pl.lcn, 4), 0);
		refs_alloc_abort(alp);
		/* the last container: data and pages Windows put there, not the fixed set */
		pl.lcn = cv_start(CV_TAIL) + 0x100;
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, pl.lcn, 4, false), 0);
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, pl.lcn + 4, 4, true), 0);
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, pl.lcn, 4), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, pl.lcn + 4, 4), 0);
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, pl.lcn));
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, CV_CLUSTERS - 1, 1),
				-EINVAL);
		refs_alloc_abort(alp);
		/* the live container table pages at 0x24 (3.7): table 0x22 only */
		r22 = &alp->t[REFS_AT_SMALL].rows[0];
		for (i = 0; i < 2; i++)
			if (alp->t[REFS_AT_SMALL].rows[i].start == 0x24)
				r22 = &alp->t[REFS_AT_SMALL].rows[i];
		KUNIT_ASSERT_EQ(test, r22->start, 0x24);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE_CONT, 0x24, 4),
				-EINVAL);
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_SMALL, 0x24, 12, true), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE_CONT, 0x24, 4),
				-EINVAL);
		alp->fixed.dual = true;
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE_CONT, 0x24, 4), 0);
		KUNIT_EXPECT_EQ(test, r22->bm[0] & 0x0F, 0);
		KUNIT_EXPECT_EQ(test, r22->bm[0] & 0xF0, 0xF0);
		/* table 0x21 keeps the area marked (the fixed set) */
		KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, 0x24) &&
				   !refs_alloc_can_reuse(alp, 0x24) == false);
		{
			int r = refs_atable_lookup(&alp->t[REFS_AT_MEDIUM], 0x24);

			KUNIT_ASSERT_TRUE(test, r >= 0);
			KUNIT_EXPECT_TRUE(test, alp->t[REFS_AT_MEDIUM].rows[r].bm[0x24 >> 3] &
						 (1u << (0x24 & 7)));
		}
		KUNIT_EXPECT_FALSE(test, refs_alloc_can_reuse(alp, 0x24));
		/* only the pages of the container table, not a page of another kind */
		KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0x28, 4), -EINVAL);
		refs_alloc_release(alp);
	}
}

/* Data into a container in state 0x2000 (3.7, 3.14): written directly (F-WR-100) */
static void alloc_cls_data_empty(struct kunit *test)
{
	int m;

	for (m = 1; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;
		u32 st = 1;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		KUNIT_ASSERT_EQ(test, cv_setflags(alp, CV_DATA, 0x2000), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &alp->cont[CV_DATA]),
				REFS_ACLS_DATA);
		KUNIT_EXPECT_TRUE(test, refs_alloc_data_state(alp, CV_DATA, &st));
		KUNIT_EXPECT_EQ(test, st, (u32)REFS_CF_EMPTY);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), 0);
		KUNIT_EXPECT_EQ(test, pl.lcn, cv_start(CV_DATA));
		/* the state the settle writes follows the bitmap (F-WR-078) */
		KUNIT_EXPECT_TRUE(test, refs_alloc_data_state(alp, CV_DATA, &st));
		KUNIT_EXPECT_EQ(test, st, (u32)REFS_CF_DATA);
		KUNIT_EXPECT_FALSE(test, refs_alloc_data_state(alp, CV_META0, &st));
		/* 0x4001 goes when there is room again, and is never set */
		if (minors[m] != 4) {
			static const int full[] = { CV_META1, CV_TAIL };
			u32 j;

			for (j = 0; j < ARRAY_SIZE(full); j++) {
				u32 was = alp->cont[full[j]].flags;

				KUNIT_EXPECT_EQ(test, was, REFS_CF_META);
				alp->cont[full[j]].flags |= REFS_CF_FULL;
				st = 0xFF;
				KUNIT_EXPECT_TRUE(test, refs_alloc_data_state(alp, full[j], &st));
				KUNIT_EXPECT_EQ(test, st, REFS_CF_META);
				alp->cont[full[j]].flags = was;
			}
		}
		refs_alloc_abort(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA,
							 cv_start(CV_DATA), 4, &pl),
				0);
		refs_alloc_abort(alp);
		/* full (0x4000) containers are data too */
		KUNIT_ASSERT_EQ(test, cv_setflags(alp, CV_DATA, 0x4000), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), 0);
		KUNIT_EXPECT_EQ(test, pl.lcn, cv_start(CV_DATA));
		refs_alloc_abort(alp);
		refs_alloc_release(alp);
	}
	{
		/* 3.4 has no 0x2000: unknown, so no data container is left */
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, 4), 0);
		KUNIT_ASSERT_EQ(test, cv_setflags(alp, CV_DATA, 0x2000), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &alp->cont[CV_DATA]),
				REFS_ACLS_UNKNOWN);
		KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), -ENOSPC);
		refs_alloc_release(alp);
	}
}

/* The row forms of a data container on 3.7 and 3.14 (F-WR-100) */
static void alloc_cls_data_forms(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_atable *t = &alp->t[REFS_AT_MEDIUM];
		u64 s0 = cv_start(CV_DATA), free0;
		struct refs_arow *r;
		int i;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		/* the whole container in one transaction */
		free0 = alp->sum[REFS_AT_MEDIUM].free;
		KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA, s0,
							 CV_CONT, NULL), 0);
		i = refs_atable_lookup(t, s0);
		KUNIT_ASSERT_TRUE(test, i >= 0);
		r = &t->rows[i];
		if (minors[m] == 4) {
			/* 3.4 keeps its bitmap row */
			KUNIT_EXPECT_NOT_NULL(test, r->bm);
			KUNIT_EXPECT_EQ(test, r->free, 0);
			refs_alloc_abort(alp);
			refs_alloc_release(alp);
			continue;
		}
		/* full: a used row without bitmap, +0x16 0 (F-WR-139) */
		KUNIT_EXPECT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_WHOLE);
		KUNIT_EXPECT_EQ(test, r->bmoff, 0);
		KUNIT_EXPECT_EQ(test, r->free, 0);
		KUNIT_EXPECT_EQ(test, r->nc, 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		refs_alloc_checkpointed(alp);
		refs_alloc_durable(alp);
		/* a partial free: a bitmap row again, every other bit set */
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA,
							 s0 + 8, 16), 0);
		r = &t->rows[refs_atable_lookup(t, s0)];
		KUNIT_ASSERT_NOT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
		KUNIT_EXPECT_EQ(test, r->bmoff, REFS_AROW_BMOFF_BITMAP);
		KUNIT_EXPECT_EQ(test, r->free, 16);
		KUNIT_EXPECT_EQ(test, r->nc, 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		/* abort: the used row without bitmap is back */
		refs_alloc_abort(alp);
		r = &t->rows[refs_atable_lookup(t, s0)];
		KUNIT_EXPECT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->nc, 0);
		/* every cluster freed: an all-free row without bitmap, +0x16 0 */
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, s0,
							 CV_CONT / 2), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA,
							 s0 + CV_CONT / 2,
							 CV_CONT / 2), 0);
		r = &t->rows[refs_atable_lookup(t, s0)];
		KUNIT_EXPECT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_WHOLE);
		KUNIT_EXPECT_EQ(test, r->free, CV_CONT);
		KUNIT_EXPECT_EQ(test, r->nc, 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, free0);
		refs_alloc_abort(alp);
		refs_alloc_release(alp);
	}
}

/*
 * F-WR-139 (V): a full container with file data and pages loses its bitmap,
 * too, and +0x16 keeps the pages' clusters. Freed data does not change the
 * count, a freed page does; a container of pages alone has 0xFFFF.
 */
static void alloc_cls_full_mixed(struct kunit *test)
{
	static const u32 metas[] = { 16, CV_CONT };
	u32 m, c;

	for (m = 1; m < 3; m++) {
		for (c = 0; c < ARRAY_SIZE(metas); c++) {
			struct refs_alloc *alp = fx_new(test);
			struct refs_atable *t = &alp->t[REFS_AT_MEDIUM];
			u64 s0 = cv_start(CV_DATA);
			u32 meta = metas[c];
			bool all = meta == CV_CONT;
			struct refs_arow *r;

			KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
			KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM,
							      s0, meta, true), 0);
			if (!all)
				KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM,
								      s0 + meta,
								      CV_CONT - meta,
								      false), 0);
			r = &t->rows[refs_atable_lookup(t, s0)];
			KUNIT_EXPECT_NULL(test, r->bm);
			KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_WHOLE);
			KUNIT_EXPECT_EQ(test, r->free, 0);
			KUNIT_EXPECT_EQ(test, r->nc, all ? REFS_AROW_NC_USED : meta);
			if (!all) {
				KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM,
									s0 + meta, 8,
									false), 0);
				r = &t->rows[refs_atable_lookup(t, s0)];
				KUNIT_EXPECT_NOT_NULL(test, r->bm);
				KUNIT_EXPECT_EQ(test, r->nc, meta);
				KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM,
								      s0 + meta, 8,
								      false), 0);
			}
			KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM,
								s0, 2, true), 0);
			r = &t->rows[refs_atable_lookup(t, s0)];
			KUNIT_ASSERT_NOT_NULL(test, r->bm);
			KUNIT_EXPECT_EQ(test, r->free, 2);
			KUNIT_EXPECT_EQ(test, r->nc, meta - 2);
			KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
			refs_alloc_release(alp);
		}
	}
}

/*
 * Q-115 G-25 through the writer's free: on 3.4 a full container has no
 * table 0x21 row (Windows removes it, F-WR-100); a free there adds a bitmap
 * row for the container. On 3.7 and 3.14 the used row without bitmap of a
 * container with metadata (+0x16 0x7C) becomes a bitmap row with +0x16
 * kept. An abort takes either back.
 */
static void alloc_cls_free_g25(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_atable *t = &alp->t[REFS_AT_MEDIUM];
		u64 s0 = cv_start(minors[m] == 4 ? CV_DATA : CV_META1), free0;
		struct refs_arow *r;
		u32 n0;
		int i;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		i = refs_atable_lookup(t, s0);
		KUNIT_ASSERT_TRUE(test, i >= 0);
		if (minors[m] == 4) {
			/* the full container's row as Windows leaves it: none */
			refs_free(t->rows[i].bm);
			memmove(&t->rows[i], &t->rows[i + 1],
				(t->n - i - 1) * sizeof(*t->rows));
			t->n--;
		} else {
			r = &t->rows[i];
			refs_free(r->bm);
			r->bm = NULL;
			r->bm_len = 0;
			r->bmoff = 0;
			r->flags = REFS_AF_WHOLE;
			r->free = 0;
			r->nc = 0x7C;
		}
		refs_alloc_cont_refresh(alp, s0, CV_CONT);
		fx_sums(alp);
		alp->sum[REFS_AT_MEDIUM].meta = 0x7C;
		alp->clock = 0x52;
		n0 = t->n;
		free0 = alp->sum[REFS_AT_MEDIUM].free;
		KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA,
							 s0 + 8, 16), 0);
		i = refs_atable_lookup(t, s0);
		KUNIT_ASSERT_TRUE(test, i >= 0);
		r = &t->rows[i];
		KUNIT_ASSERT_NOT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->start, s0);
		KUNIT_EXPECT_EQ(test, r->len, CV_CONT);
		KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
		KUNIT_EXPECT_EQ(test, r->bmoff, REFS_AROW_BMOFF_BITMAP);
		KUNIT_EXPECT_EQ(test, r->free, 16);
		KUNIT_EXPECT_EQ(test, r->fmt, minors[m] == 4 ? 1 : 2);
		KUNIT_EXPECT_EQ(test, r->nc, minors[m] == 4 ? 0x53 : 0x7C);
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, s0 + 8));
		KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, s0 + 23));
		KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, s0 + 7));
		KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, s0 + 24));
		KUNIT_EXPECT_EQ(test, t->n, minors[m] == 4 ? n0 + 1 : n0);
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, free0 + 16);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		/* abort: the row is as it was */
		refs_alloc_abort(alp);
		KUNIT_EXPECT_EQ(test, t->n, n0);
		i = refs_atable_lookup(t, s0);
		if (minors[m] == 4) {
			KUNIT_EXPECT_LT(test, i, 0);
		} else {
			KUNIT_ASSERT_TRUE(test, i >= 0);
			KUNIT_EXPECT_NULL(test, t->rows[i].bm);
			KUNIT_EXPECT_EQ(test, t->rows[i].nc, 0x7C);
		}
		KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, s0 + 8));
		KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, free0);
		refs_alloc_release(alp);
	}
}

/*
 * F-WR-131 W-10: on 3.1 to 3.3 a free into a container without a table
 * 0x21 row writes the same row as on 3.4 (G-25): an ordinary bitmap row
 * for the whole container, flags 0x1, +0x14 0x18, format 1, +0x16 the
 * clock of the commit that writes it; an abort takes it back
 */
static void alloc_cls_free_w10(struct kunit *test)
{
	static const unsigned int old[] = { 1, 2, 3 };
	u32 m;

	for (m = 0; m < ARRAY_SIZE(old); m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_atable *t = &alp->t[REFS_AT_MEDIUM];
		u64 s0 = cv_start(CV_DATA);
		struct refs_arow *r;
		u32 n0;
		int i;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, 4), 0);
		alp->vkey = old[m];
		i = refs_atable_lookup(t, s0);
		KUNIT_ASSERT_TRUE(test, i >= 0);
		refs_free(t->rows[i].bm);
		memmove(&t->rows[i], &t->rows[i + 1],
			(t->n - i - 1) * sizeof(*t->rows));
		t->n--;
		refs_alloc_cont_refresh(alp, s0, CV_CONT);
		fx_sums(alp);
		alp->clock = 0x52;
		n0 = t->n;
		KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA,
							 s0 + 8, 16), 0);
		i = refs_atable_lookup(t, s0);
		KUNIT_ASSERT_TRUE(test, i >= 0);
		r = &t->rows[i];
		KUNIT_ASSERT_NOT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->start, s0);
		KUNIT_EXPECT_EQ(test, r->len, CV_CONT);
		KUNIT_EXPECT_EQ(test, r->flags, REFS_AF_BITMAP);
		KUNIT_EXPECT_EQ(test, r->bmoff, REFS_AROW_BMOFF_BITMAP);
		KUNIT_EXPECT_EQ(test, r->fmt, 1);
		KUNIT_EXPECT_EQ(test, r->free, 16);
		KUNIT_EXPECT_EQ(test, r->nc, 0x53);
		KUNIT_EXPECT_EQ(test, t->n, n0 + 1);
		/*
		 * the settle gives it the commit's own clock (a real one,
		 * EXP-411's range), also when the allocator's count lags
		 */
		KUNIT_EXPECT_TRUE(test, r->stamp);
		refs_alloc_stamp(alp, 1021);
		KUNIT_EXPECT_EQ(test, r->nc, 1021);
		refs_alloc_stamp(alp, 0x10003);
		KUNIT_EXPECT_EQ(test, r->nc, 3);
		refs_alloc_stamp(alp, 1021);
		refs_alloc_abort(alp);
		KUNIT_EXPECT_EQ(test, t->n, n0);
		KUNIT_EXPECT_LT(test, refs_atable_lookup(t, s0), 0);
		/* committed: the row keeps the clock it was written with */
		KUNIT_ASSERT_EQ(test, refs_alloc_begin(alp), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA,
							 s0 + 8, 16), 0);
		refs_alloc_stamp(alp, 1021);
		refs_alloc_checkpointed(alp);
		r = &t->rows[refs_atable_lookup(t, s0)];
		KUNIT_EXPECT_FALSE(test, r->stamp);
		refs_alloc_stamp(alp, 1022);
		KUNIT_EXPECT_EQ(test, r->nc, 1021);
		refs_alloc_release(alp);
	}
}

/*
 * A data container that holds pages (F-WR-117) keeps their count in +0x16
 * when it turns full and loses its bitmap (F-WR-139), so both a data free
 * and a page free of the full row work (3.7, 3.14)
 */
static void alloc_cls_data_pages(struct kunit *test)
{
	int m;

	for (m = 1; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_atable *t = &alp->t[REFS_AT_MEDIUM];
		u64 s0 = cv_start(CV_DATA);
		struct refs_arow *r;
		u32 st = 0;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		alp->next_meta = true;
		KUNIT_ASSERT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE,
							 s0 + 4, 4, NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA, s0,
							 4, NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA,
							 s0 + 8, CV_CONT - 8,
							 NULL), 0);
		r = &t->rows[refs_atable_lookup(t, s0)];
		/* full: no bitmap, +0x16 holds the four page clusters */
		KUNIT_EXPECT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->free, 0);
		KUNIT_EXPECT_EQ(test, r->nc, 4);
		KUNIT_EXPECT_TRUE(test, refs_alloc_data_state(alp, CV_DATA, &st));
		KUNIT_EXPECT_EQ(test, st, (u32)REFS_CF_FULL);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		refs_alloc_checkpointed(alp);
		refs_alloc_durable(alp);
		/* a data free leaves the page count alone */
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, s0,
							 4), 0);
		r = &t->rows[refs_atable_lookup(t, s0)];
		KUNIT_EXPECT_EQ(test, r->free, 4);
		KUNIT_EXPECT_EQ(test, r->nc, 4);
		/* the page free counts it down */
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE,
							 s0 + 4, 4), 0);
		r = &t->rows[refs_atable_lookup(t, s0)];
		KUNIT_EXPECT_EQ(test, r->free, 8);
		KUNIT_EXPECT_EQ(test, r->nc, 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		refs_alloc_abort(alp);
		/* the page free alone, on the full row */
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE,
							 s0 + 4, 4), 0);
		r = &t->rows[refs_atable_lookup(t, s0)];
		KUNIT_EXPECT_EQ(test, r->free, 4);
		KUNIT_EXPECT_EQ(test, r->nc, 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		refs_alloc_abort(alp);
		refs_alloc_release(alp);
	}
}

/* The fixed set is never handed out, whatever a damaged row says */
static void alloc_cls_find_fixed(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_arow *r;
		u64 lcn;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		/* everything above 0x100 taken: only the start is left */
		KUNIT_ASSERT_EQ(test, cv_fill(alp, REFS_AT_MEDIUM, CV_META0, 0x100), 0);
		/* the checkpoint run 0x40 to 0x47 shows free (a damaged row) */
		r = &alp->t[REFS_AT_MEDIUM].rows[refs_atable_lookup(&alp->t[REFS_AT_MEDIUM], 0)];
		KUNIT_ASSERT_EQ(test, refs_atable_clear(alp, REFS_AT_MEDIUM, 0x40, 8, false), 0);
		KUNIT_EXPECT_NOT_NULL(test, r);
		KUNIT_ASSERT_TRUE(test, refs_fixed_overlaps(&alp->fixed, 0x40, 8, NULL));
		/* 0x34 to 0x47 would fit 16 clusters if the fixed run did not count */
		KUNIT_ASSERT_EQ(test, refs_alloc_find(alp, REFS_WA_PAGE, 16, &lcn), 0);
		KUNIT_EXPECT_EQ(test, lcn, 0x48);
		KUNIT_ASSERT_EQ(test, refs_alloc_find(alp, REFS_WA_PAGE, 4, &lcn), 0);
		KUNIT_EXPECT_EQ(test, lcn, 0x34);
		refs_alloc_abort(alp);
		refs_alloc_release(alp);
	}
}

/* The reserve: held clusters, the 64 KiB constant, flagged containers */
static void alloc_cls_reserve_parts(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_walloc_place pl;
		u64 res, b0, b1;

		KUNIT_ASSERT_EQ(test, cv_volume(alp, minors[m]), 0);
		alp->area[REFS_AT_MEDIUM].len = REFS_AAREA_ZONES + 8;
		refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R5, 7);
		refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R6, 3);
		/* flagged containers: 0x40 and 0x400, on every version (Q-093) */
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		KUNIT_EXPECT_EQ(test, res, 7 + 3 + 0x20 + CV_CONT);
		KUNIT_ASSERT_EQ(test, cv_setflags(alp, CV_DATA, 0x0400), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		KUNIT_EXPECT_EQ(test, res, 7 + 3 + 0x20 + 2 * CV_CONT);
		KUNIT_ASSERT_EQ(test, cv_setflags(alp, CV_META1, 0x2440), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		KUNIT_EXPECT_EQ(test, res, 7 + 3 + 0x20 + 3 * CV_CONT);
		KUNIT_ASSERT_EQ(test, cv_setflags(alp, CV_DATA, 0x0000), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		KUNIT_EXPECT_EQ(test, res, 7 + 3 + 0x20 + 2 * CV_CONT);
		/* 64 KiB clusters: 8 instead of 0x20 */
		alp->cont_clusters = 0x400;
		KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
		KUNIT_EXPECT_EQ(test, res, 7 + 3 + 8 + 2 * CV_CONT);
		alp->cont_clusters = CV_CONT;
		/* the hold takes from the budget: a free changes neither free nor budget */
		KUNIT_ASSERT_EQ(test, cv_setflags(alp, CV_META1, 0x0001), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 40, &pl), 0);
		refs_alloc_durable(alp);
		b0 = refs_alloc_budget(alp);
		KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA, pl.lcn, 40), 0);
		b1 = refs_alloc_budget(alp);
		KUNIT_EXPECT_EQ(test, b1, b0);
		refs_alloc_durable(alp);
		refs_alloc_durable(alp);
		KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), b0 + 40);
		refs_alloc_release(alp);
	}
}

/* Only net growth is refused: a delete's copy-on-write pages on a full volume */
static void alloc_cls_reserve_net(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place pl;
	u64 res;

	KUNIT_ASSERT_EQ(test, cv_volume(alp, 14), 0);
	alp->area[REFS_AT_MEDIUM].len = REFS_AAREA_ZONES + 8;
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 8, &pl), 0);
	refs_alloc_durable(alp);
	/* the budget is used up */
	KUNIT_ASSERT_EQ(test, refs_alloc_reserve(alp, &res), 0);
	refs_put_le64(alp->area[REFS_AT_MEDIUM].b + REFS_AAREA_R5,
		      alp->sum[REFS_AT_MEDIUM].free - res);
	KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), -ENOSPC);
	/* free 8 and take 8 again in one transaction: no net growth */
	KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0x34, 4), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0x38, 4), 0);
	KUNIT_EXPECT_EQ(test, alp->txn.freed, 8);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 1, &pl), -ENOSPC);
	refs_alloc_abort(alp);
	/*
	 * a data take gets no credit: the freed pages stay held, data in their
	 * place would come out of the reserve (F-WR-096)
	 */
	KUNIT_ASSERT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, 0x34, 4), 0);
	KUNIT_EXPECT_EQ(test, alp->txn.freed, 4);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	refs_alloc_abort(alp);
	KUNIT_EXPECT_EQ(test, alp->txn.freed, 0);
	/* clusters this transaction took itself and gave back are no credit */
	KUNIT_EXPECT_EQ(test, refs_alloc_budget(alp), 0);
	refs_alloc_release(alp);
}

/* The rest of the volume as one all-free row: found and split (F-WR-034, F-WR-100) */
static void alloc_cls_long_row(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_acont c[8] = {};
		struct refs_walloc_place pl;
		struct refs_arow *r;
		u64 lcn;
		u32 i;

		KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, minors[m], CV_CLUSTERS, CV_CONT), 0);
		KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_MEDIUM, 0, CV_CONT), 0);
		KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, CV_CONT,
					       CV_CLUSTERS - CV_CONT, false), 0);
		fx_sums(alp);
		for (i = 0; i < 8; i++) {
			c[i].id = 2 + i;
			c[i].start = cv_start(i);
			c[i].len = CV_CONT;
			c[i].flags = i == 0 || i == 7 ? 0x0001 : 0x0000;
			c[i].live = minors[m] == 4;
			c[i].alloc = i ? 0 : refs_alloc_cont_alloc(alp, 0, CV_CONT);
		}
		KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(alp, c, 8), 0);
		/*
		 * a row beyond the volume's containers (F-CONT-017) is never
		 * a source (spec 053 FR-004), whatever its state
		 */
		{
			struct refs_acont b = alp->cont[3];

			KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &b),
					REFS_ACLS_DATA);
			b.id = 2 + (CV_CLUSTERS + CV_CONT - 1) / CV_CONT;
			KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &b),
					REFS_ACLS_RESERVED);
		}
		/* data: the first data container, split out of the long row */
		KUNIT_ASSERT_EQ(test, refs_alloc_find(alp, REFS_WA_DATA, 4, &lcn), 0);
		KUNIT_EXPECT_EQ(test, lcn, CV_CONT);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 4, &pl), 0);
		KUNIT_EXPECT_EQ(test, pl.lcn, CV_CONT);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 3);
		r = &alp->t[REFS_AT_MEDIUM].rows[1];
		KUNIT_EXPECT_EQ(test, r->start, CV_CONT);
		KUNIT_EXPECT_EQ(test, r->len, CV_CONT);
		KUNIT_EXPECT_NOT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->free, CV_CONT - 4);
		r = &alp->t[REFS_AT_MEDIUM].rows[2];
		KUNIT_EXPECT_EQ(test, r->start, 2 * CV_CONT);
		KUNIT_EXPECT_EQ(test, r->len, CV_CLUSTERS - 2 * CV_CONT);
		KUNIT_EXPECT_NULL(test, r->bm);
		KUNIT_EXPECT_EQ(test, r->free, 0xFFFF);
		/* the data of a fresh row does not count as metadata (+0x16 as found) */
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].rows[1].nc, 0);
		/* the container full: the next one, split in turn */
		KUNIT_ASSERT_EQ(test, refs_atable_set(alp, REFS_AT_MEDIUM, CV_CONT + 4,
						      CV_CONT - 4, false), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 8, &pl), 0);
		KUNIT_EXPECT_EQ(test, pl.lcn, 2 * CV_CONT);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 4);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		/* an abort puts the long row back */
		refs_alloc_abort(alp);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].n, 2);
		KUNIT_EXPECT_EQ(test, alp->t[REFS_AT_MEDIUM].rows[1].len,
				CV_CLUSTERS - CV_CONT);
		KUNIT_EXPECT_NULL(test, alp->t[REFS_AT_MEDIUM].rows[1].bm);
		KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
		refs_alloc_release(alp);
	}
	{
		/* a row that is not aligned is not split: the same answer as take_at */
		struct refs_alloc *alp = fx_new(test);
		struct refs_acont c[2] = {};
		u64 lcn;

		KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, 7, CV_CLUSTERS, CV_CONT), 0);
		KUNIT_ASSERT_EQ(test, fx_whole(alp, REFS_AT_MEDIUM, 0x10, CV_CLUSTERS - 0x10,
					       false), 0);
		c[0].id = 2;
		c[0].start = 0;
		c[0].len = CV_CONT;
		c[1] = c[0];
		c[1].id = 3;
		c[1].start = CV_CONT;
		KUNIT_ASSERT_EQ(test, refs_alloc_set_conts(alp, c, 2), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_find(alp, REFS_WA_DATA, 4, &lcn), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_LONG_ROW);
		KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA, 0x20, 4, NULL),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_LONG_ROW);
		refs_alloc_release(alp);
	}
}

/* A range of table 0x20 split over two rows still owns its container (F-WR-017) */
static void alloc_cls_two_rows(struct kunit *test)
{
	int m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *alp = fx_new(test);
		struct refs_acont c;

		KUNIT_ASSERT_EQ(test, refs_alloc_init(alp, minors[m], CV_CLUSTERS, CV_CONT), 0);
		KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_CONTAINER, cv_start(CV_OWN20),
						CV_CONT / 2), 0);
		KUNIT_ASSERT_EQ(test, fx_bitmap(alp, REFS_AT_CONTAINER,
						cv_start(CV_OWN20) + CV_CONT / 2,
						CV_CONT / 2), 0);
		c.id = 2 + CV_OWN20;
		c.start = cv_start(CV_OWN20);
		c.len = CV_CONT;
		c.flags = 0x0200;
		c.live = false;
		KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &c), REFS_ACLS_OWN20);
		/* one half only: not the whole range, unknown */
		alp->t[REFS_AT_CONTAINER].n = 1;
		KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &c), REFS_ACLS_UNKNOWN);
		alp->t[REFS_AT_CONTAINER].n = 2;
		refs_alloc_release(alp);
	}
}

/*
 * Spec 046: a 3.3-like volume (F-WR-103, F-WR-130) of eight containers:
 * container 0 (0x0201) with the start of the volume, the runs of tables
 * 0x22 and 0x20 and a free tail; a reserved container (0x0040, a flags
 * 0x6 row of table 0x21); a data container; a checkpoint's container
 * (0x0001); the log (no 0x21 row); two data containers in one long free
 * row; the last container. The data start M is container 1.
 */
enum { OV_C0, OV_RESV, OV_DATA, OV_CK, OV_LOG, OV_D2, OV_D3, OV_TAIL, OV_N };

#define OV_RUN22	0x34
#define OV_RUN22_LEN	0x1000
#define OV_RUN20	(OV_RUN22 + OV_RUN22_LEN)
#define OV_RUN20_LEN	0x400
#define OV_RUN_END	(OV_RUN20 + OV_RUN20_LEN)

static int ov_volume(struct refs_alloc *al, u64 data_start)
{
	static const u32 flags[OV_N] = { 0x0201, 0x0040, 0x0000, 0x0001,
					 0x0001, 0x0000, 0x0000, 0x0001 };
	struct refs_fixed_in in = { .clusters = CV_CLUSTERS,
				    .cluster_size = 4096, .cpp = 4,
				    .ckpt = { OV_RUN_END, cv_start(OV_CK) },
				    .have_log = true,
				    .log_start = cv_start(OV_LOG),
				    .log_end = cv_start(OV_LOG) + CV_CONT,
				    .ctl = { 0x30, 0x31 } };
	struct refs_acont c[OV_N] = {};
	struct refs_arow *r6;
	int idx;
	u32 i;
	int ret = refs_alloc_init(al, 3, CV_CLUSTERS, CV_CONT);

	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(OV_C0), CV_CONT);
	if (!ret)
		ret = fx_whole(al, REFS_AT_MEDIUM, cv_start(OV_RESV), CV_CONT,
			       false);
	if (!ret)
		ret = fx_whole(al, REFS_AT_MEDIUM, cv_start(OV_DATA), CV_CONT,
			       false);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(OV_CK), CV_CONT);
	if (!ret)
		ret = fx_whole(al, REFS_AT_MEDIUM, cv_start(OV_D2), 2 * CV_CONT,
			       false);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_MEDIUM, cv_start(OV_TAIL), CV_CONT);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_SMALL, 0x24, 0xC);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_SMALL, OV_RUN22, OV_RUN22_LEN);
	if (!ret)
		ret = fx_bitmap(al, REFS_AT_CONTAINER, OV_RUN20, OV_RUN20_LEN);
	if (ret)
		return ret;
	/* the reserved row: flags 0x6, no bitmap, all free (F-WR-130) */
	idx = refs_atable_lookup(&al->t[REFS_AT_MEDIUM], cv_start(OV_RESV));
	if (idx < 0)
		return idx;
	r6 = &al->t[REFS_AT_MEDIUM].rows[idx];
	r6->flags = REFS_AF_WHOLE | REFS_AF_RESERVE4;
	r6->pinned = true;
	in.t22 = &al->t[REFS_AT_SMALL];
	ret = refs_fixed_build(&al->fixed, &in);
	for (i = 0; !ret && i < al->fixed.nrun; i++)
		ret = refs_atable_set(al, REFS_AT_MEDIUM, al->fixed.run[i].start,
				      al->fixed.run[i].len, false);
	/* table 0x21 marks the runs used as a whole (F-WR-089, F-WR-103) */
	if (!ret)
		ret = refs_atable_set(al, REFS_AT_MEDIUM, OV_RUN22,
				      OV_RUN_END - OV_RUN22, true);
	if (ret)
		return ret;
	fx_sums(al);
	for (i = 0; i < OV_N; i++) {
		c[i].id = 2 + i;
		c[i].start = cv_start(i);
		c[i].len = CV_CONT;
		c[i].flags = flags[i];
		c[i].live = true;
		c[i].alloc = refs_alloc_cont_alloc(al, c[i].start, c[i].len);
	}
	al->data_start = data_start;
	al->area[REFS_AT_MEDIUM].len = REFS_AAREA_MAX;
	return refs_alloc_set_conts(al, c, OV_N);
}

/*
 * 3.1 to 3.3: a cluster inside a run of table 0x20 or 0x22 is free or not
 * by that table's row, not by table 0x21, which marks the runs used as a
 * whole (F-WR-125 Q-110 (3)): the hold seed relies on it for the older
 * checkpoint's allocator pages (F-WR-021; an R1 replay of EXP-814 wrote a
 * new table 0x21 page over the older checkpoint's)
 */
static void alloc_cls_old_is_free(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place pl;

	KUNIT_ASSERT_EQ(test, ov_volume(alp, cv_start(OV_RESV)), 0);
	/* table 0x21 says used over both runs; their own rows say free */
	KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, OV_RUN20));
	KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, OV_RUN22 + 0x10));
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl),
			0);
	KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, pl.lcn));
	KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, pl.lcn + 4));
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_CONT, 4, &pl),
			0);
	KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, pl.lcn));
	/* outside the runs table 0x21 decides, as before */
	KUNIT_EXPECT_TRUE(test, refs_alloc_is_free(alp, OV_RUN_END + 0x10));
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), 0);
	KUNIT_EXPECT_FALSE(test, refs_alloc_is_free(alp, pl.lcn));
	refs_alloc_abort(alp);
	refs_alloc_release(alp);
}

static void alloc_cls_old(struct kunit *test)
{
	static const enum refs_acls want[OV_N] = {
		REFS_ACLS_BAND, REFS_ACLS_RESERVED, REFS_ACLS_DATA,
		REFS_ACLS_IDLE, REFS_ACLS_LOG, REFS_ACLS_DATA, REFS_ACLS_DATA,
		REFS_ACLS_TAIL,
	};
	struct refs_alloc *alp = fx_new(test);
	struct refs_walloc_place pl;
	u64 res = 0, lcn, before20, before21;
	u32 state = 0, i, n;
	int ret;

	KUNIT_ASSERT_EQ(test, ov_volume(alp, cv_start(OV_RESV)), 0);
	for (i = 0; i < OV_N; i++)
		KUNIT_EXPECT_EQ_MSG(test, refs_alloc_class(alp, &alp->cont[i]),
				    want[i], "container %u", i);
	/* states 3.4 or 3.7 know but 3.3 does not (F-WR-130) */
	KUNIT_EXPECT_EQ(test, class_of(alp, OV_DATA, 0x2000), REFS_ACLS_UNKNOWN);
	KUNIT_EXPECT_EQ(test, class_of(alp, OV_DATA, 0x0200), REFS_ACLS_UNKNOWN);
	/* reserved: the flags 0x6 row also with state 0 (3.1, 3.2) */
	KUNIT_EXPECT_EQ(test, class_of(alp, OV_RESV, 0x0000),
			REFS_ACLS_RESERVED);
	/* never a state transition (F-WR-130) */
	KUNIT_EXPECT_FALSE(test, refs_alloc_data_state(alp, OV_DATA, &state));
	/* the reserve is the flags 0x6 rows (FR-041) */
	KUNIT_EXPECT_EQ(test, refs_alloc_reserve(alp, &res), 0);
	KUNIT_EXPECT_EQ(test, res, (u64)CV_CONT);

	/* each kind in its place */
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	KUNIT_EXPECT_GE(test, pl.lcn, (u64)OV_RUN_END);
	KUNIT_EXPECT_LT(test, pl.lcn, cv_start(OV_C0) + CV_CONT);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl),
			0);
	KUNIT_EXPECT_GE(test, pl.lcn, (u64)OV_RUN20);
	KUNIT_EXPECT_LT(test, pl.lcn, (u64)OV_RUN_END);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_CONT, 4, &pl),
			0);
	KUNIT_EXPECT_GE(test, pl.lcn, (u64)OV_RUN22);
	KUNIT_EXPECT_LT(test, pl.lcn, (u64)OV_RUN20);
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), 0);
	KUNIT_EXPECT_EQ(test, pl.lcn, cv_start(OV_DATA));
	/* no page in a data, a checkpoint's or the reserved container */
	KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_PAGE,
						 cv_start(OV_DATA) + 8, 4, NULL),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA,
						 cv_start(OV_CK) + 8, 1, NULL),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_alloc_take_at(alp, REFS_WA_DATA,
						 cv_start(OV_RESV), 1, NULL),
			-EINVAL);

	/* a page of the 0x20 run goes back to table 0x20, never to 0x21 */
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl),
			0);
	refs_alloc_commit(alp);
	before20 = alp->sum[REFS_AT_CONTAINER].free;
	before21 = alp->sum[REFS_AT_MEDIUM].free;
	KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_PAGE, pl.lcn, 4),
			0);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_CONTAINER].free, before20 + 4);
	KUNIT_EXPECT_EQ(test, alp->sum[REFS_AT_MEDIUM].free, before21);
	/* data inside a run is refused */
	KUNIT_EXPECT_EQ(test, refs_alloc_free_at(alp, REFS_WA_DATA,
						 OV_RUN20 + 0x100, 1), -EINVAL);
	refs_alloc_commit(alp);

	/* 10,000 data takes never touch the reserved row (T011) */
	for (n = 0; n < 10000; n++) {
		ret = refs_alloc_take(alp, REFS_WA_DATA, 1, &pl);
		if (ret)
			break;
		KUNIT_EXPECT_FALSE(test, pl.lcn >= cv_start(OV_RESV) &&
				   pl.lcn < cv_start(OV_RESV) + CV_CONT);
	}
	KUNIT_EXPECT_EQ(test, n, 10000U);
	refs_alloc_commit(alp);

	/*
	 * container 0 full: no other container takes pages on 3.1 to 3.3
	 * (refs_alloc_open(), F-WR-130 follow-up): ENOSPC with the reason
	 */
	KUNIT_ASSERT_EQ(test, fill_pages(alp, 4, &n), -ENOSPC);
	KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_META_CONT0);
	KUNIT_EXPECT_EQ(test, refs_alloc_meta_room(alp, 4, 8), 0);
	refs_alloc_commit(alp);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);

	/*
	 * W-7 (F-WR-130 "Metadata space", V; refs_alloc_open() sets
	 * next_meta): past container 0 the free containers in ascending
	 * real order, sharing them with data, a checkpoint's container
	 * included; never the reserved one, the log's or the last
	 */
	alp->next_meta = true;
	KUNIT_ASSERT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl), 0);
	KUNIT_EXPECT_GE(test, pl.lcn, cv_start(OV_DATA));
	KUNIT_EXPECT_LT(test, pl.lcn, cv_start(OV_DATA) + CV_CONT);
	{
		u32 per[OV_N] = {};

		while (!(ret = refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl))) {
			for (i = 0; i < OV_N; i++)
				if (pl.lcn >= cv_start(i) &&
				    pl.lcn < cv_start(i) + CV_CONT)
					per[i]++;
			if (++n > 0x10000)
				break;
		}
		KUNIT_EXPECT_EQ(test, ret, -ENOSPC);
		KUNIT_EXPECT_EQ(test, per[OV_C0], 0);
		KUNIT_EXPECT_EQ(test, per[OV_RESV], 0);
		KUNIT_EXPECT_EQ(test, per[OV_LOG], 0);
		KUNIT_EXPECT_EQ(test, per[OV_TAIL], 0);
		KUNIT_EXPECT_GT(test, per[OV_DATA], 0);
		KUNIT_EXPECT_GT(test, per[OV_CK], 0);
		KUNIT_EXPECT_GT(test, per[OV_D2], 0);
		KUNIT_EXPECT_GT(test, per[OV_D3], 0);
	}
	refs_alloc_commit(alp);
	/* the runs of tables 0x20 and 0x22 full: still open (W-7) */
	while (!refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl))
		;
	KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_RUNS_FULL);
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_PAGE_ALLOC, 4, &pl),
			-EOPNOTSUPP);
	refs_alloc_commit(alp);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);

	/* below the data start nothing takes data (FR-016, FR-017) */
	alp = fx_new(test);
	KUNIT_ASSERT_EQ(test, ov_volume(alp, cv_start(OV_D2)), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_class(alp, &alp->cont[OV_DATA]),
			REFS_ACLS_IDLE);
	KUNIT_ASSERT_EQ(test, refs_alloc_find(alp, REFS_WA_DATA, 1, &lcn), 0);
	KUNIT_EXPECT_EQ(test, lcn, cv_start(OV_D2));
	refs_alloc_release(alp);
}

/*
 * 3.1 to 3.3 (Server 2016 fails on metadata outside container 0, RE 2026-12-16):
 * ordinary pages stay in container 0 until it is full (no floor: owner
 * decision 2026-12-16, the floor came from a withdrawn hypothesis); the
 * full container ends with -ENOSPC and REFS_AQ_META_CONT0, no page lies
 * outside container 0, and the budget's count (refs_alloc_meta_room())
 * is the pages container 0 holds
 */
static void alloc_cls_cont0_only(struct kunit *test)
{
	struct refs_alloc *alp = fx_new(test);
	const struct refs_acont *c0;
	struct refs_walloc_place pl;
	u64 free0, room;
	u32 n = 0;
	int ret;

	KUNIT_ASSERT_EQ(test, ov_volume(alp, cv_start(OV_RESV)), 0);
	alp->next_meta = false;
	alp->meta_cont0 = true;
	c0 = &alp->cont[OV_C0];
	free0 = refs_alloc_free_in(alp, c0->start, c0->len);
	KUNIT_ASSERT_TRUE(test, free0 > 4);
	/* the budget's count: the pages container 0 holds */
	room = refs_alloc_meta_room(alp, 4, U32_MAX);
	KUNIT_EXPECT_LE(test, room, free0 / 4);
	KUNIT_EXPECT_GT(test, room, 0ULL);
	while (!(ret = refs_alloc_take(alp, REFS_WA_PAGE, 4, &pl))) {
		KUNIT_EXPECT_LT(test, pl.lcn, c0->start + c0->len);
		if (++n > 0x10000)
			break;
	}
	KUNIT_EXPECT_EQ(test, ret, -ENOSPC);
	KUNIT_EXPECT_EQ(test, alp->why, REFS_AQ_META_CONT0);
	KUNIT_EXPECT_EQ(test, (u64)n, room);
	free0 = refs_alloc_free_in(alp, c0->start, c0->len);
	KUNIT_EXPECT_LT(test, free0, 4ULL);
	KUNIT_EXPECT_EQ(test, refs_alloc_meta_room(alp, 4, 8), 0ULL);
	/* data still goes into the data containers */
	KUNIT_EXPECT_EQ(test, refs_alloc_take(alp, REFS_WA_DATA, 1, &pl), 0);
	refs_alloc_commit(alp);
	KUNIT_EXPECT_EQ(test, refs_alloc_check(alp, NULL), 0);
	refs_alloc_release(alp);
}

static struct kunit_case refs_alloc_cls_test_cases[] = {
	KUNIT_CASE(alloc_cls_old),
	KUNIT_CASE(alloc_cls_cont0_only),
	KUNIT_CASE(alloc_cls_slots),
	KUNIT_CASE(alloc_cls_rules),
	KUNIT_CASE(alloc_cls_class),
	KUNIT_CASE(alloc_cls_find),
	KUNIT_CASE(alloc_cls_find_other),
	KUNIT_CASE(alloc_cls_kinds),
	KUNIT_CASE(alloc_cls_virt),
	KUNIT_CASE(alloc_cls_virt_volume),
	KUNIT_CASE(alloc_cls_guards),
	KUNIT_CASE(alloc_cls_busy),
	KUNIT_CASE(alloc_cls_deny),
	KUNIT_CASE(alloc_cls_reserve),
	KUNIT_CASE(alloc_cls_held_used),
	KUNIT_CASE(alloc_cls_old_is_free),
	KUNIT_CASE(alloc_cls_margin),
	KUNIT_CASE(alloc_cls_free_kinds),
	KUNIT_CASE(alloc_cls_data_empty),
	KUNIT_CASE(alloc_cls_data_forms),
	KUNIT_CASE(alloc_cls_full_mixed),
	KUNIT_CASE(alloc_cls_free_g25),
	KUNIT_CASE(alloc_cls_free_w10),
	KUNIT_CASE(alloc_cls_data_pages),
	KUNIT_CASE(alloc_cls_find_fixed),
	KUNIT_CASE(alloc_cls_reserve_parts),
	KUNIT_CASE(alloc_cls_reserve_net),
	KUNIT_CASE(alloc_cls_long_row),
	KUNIT_CASE(alloc_cls_two_rows),
	{}
};

static struct kunit_suite refs_alloc_cls_test_suite = {
	.name = "refs_alloc_cls",
	.test_cases = refs_alloc_cls_test_cases,
};

kunit_test_suite(refs_alloc_cls_test_suite);
