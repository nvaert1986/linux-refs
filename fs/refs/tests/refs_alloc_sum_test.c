// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_sum_test.c - KUnit tests for the summaries, the +0x16 count,
 * the container counters and the format-time constants (spec 031 T031 to
 * T036, T040, T041): random takes and frees against a model, the state
 * word, R5, R6 and the allocation zones of F-WR-096 against the examples of
 * the fact, the allocator fields of a container row. Test data is invented.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "../refs_wtx.h"
#include "refs_alloc_fix.h"

static const unsigned int minors[3] = { 4, 7, 14 };

static u64 rnd(u64 *s)
{
	*s ^= *s << 13;
	*s ^= *s >> 7;
	*s ^= *s << 17;
	return *s;
}

/* T040 part: the state word of every class and version (F-WR-042) */
static void sum_state_word(struct kunit *test)
{
	u32 m;

	for (m = 0; m < 3; m++) {
		bool old = minors[m] == 4;

		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_META, 0), 0x1);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_TAIL, 0), 0x1);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_LOG, 0),
				old ? 0x1 : 0x4001);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_OWN22, 0),
				old ? 0x1 : 0x4001);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_OWN20, 0),
				old ? 0x200 : 0x4200);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_DATA, 0),
				old ? 0x0 : 0x2000);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_RESERVED, 0),
				old ? 0x40 : 0x2040);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_RESERVED, 3),
				old ? 0x40 : minors[m] == 7 ? 0x2040 : 0x2440);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(minors[m], REFS_ACLS_UNKNOWN, 0),
				U32_MAX);
	}
	KUNIT_EXPECT_EQ(test, refs_alloc_state_word(5, REFS_ACLS_META, 0), U32_MAX);
}

/* T041 part: R5 and R6 (F-WR-096) */
static void sum_r5_r6(struct kunit *test)
{
	/* at least 256 MiB; the partition share rounded down to 4 */
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(4096, 520176), 0x10000);
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(4096, 10481408), 0x10000);
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(4096, 26210001), 0x19988);
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(4096, 268431001ULL), 0x10623C);
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(4096, 1006628001ULL), 0x3D7090);
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(65536, 32511), 0x1000);
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(65536, 5000000), 20000);
	KUNIT_EXPECT_EQ(test, refs_alloc_r5(0, 5000000), 0);
	KUNIT_EXPECT_EQ(test, refs_alloc_r6(4, 4096), 0x500);
	KUNIT_EXPECT_EQ(test, refs_alloc_r6(7, 4096), 0x500);
	KUNIT_EXPECT_EQ(test, refs_alloc_r6(14, 4096), 0x1000);
	KUNIT_EXPECT_EQ(test, refs_alloc_r6(4, 65536), 0x50);
	KUNIT_EXPECT_EQ(test, refs_alloc_r6(7, 65536), 0x50);
	KUNIT_EXPECT_EQ(test, refs_alloc_r6(14, 65536), 0x100);
	KUNIT_EXPECT_EQ(test, refs_alloc_r6(14, 0), 0);
}

static void zone_check(struct kunit *test, u32 cs, u64 mib, u64 m, u64 l,
		       bool tail)
{
	u64 t = mib * 1048576 / cs, c = 67108864 / cs;
	struct refs_azone z[REFS_AZONE_MAX];
	u32 nz = 0;

	KUNIT_ASSERT_EQ(test, refs_alloc_zones(cs, t, c, z, &nz), 0);
	KUNIT_ASSERT_EQ(test, nz, tail ? 4 : 2);
	KUNIT_EXPECT_EQ(test, z[0].start, 0);
	KUNIT_EXPECT_EQ(test, z[0].len, m);
	KUNIT_EXPECT_EQ(test, z[0].packed, 0x011);
	KUNIT_EXPECT_EQ(test, z[1].start, m);
	KUNIT_EXPECT_EQ(test, z[1].len, l);
	KUNIT_EXPECT_EQ(test, z[1].packed, 0x111);
	if (tail) {
		KUNIT_EXPECT_EQ(test, z[2].start, m + l);
		KUNIT_EXPECT_EQ(test, z[2].len, t - m - l);
		KUNIT_EXPECT_EQ(test, z[2].packed, 0x012);
		KUNIT_EXPECT_EQ(test, z[3].start, m + l);
		KUNIT_EXPECT_EQ(test, z[3].len, t - m - l);
		KUNIT_EXPECT_EQ(test, z[3].packed, 0x211);
	}
}

/* T040: the zones, against the examples of F-WR-096 */
static void sum_zones(struct kunit *test)
{
	struct refs_azone z[REFS_AZONE_MAX];
	u32 nz = 0;

	/* 32 GiB or less: [0, 2C) and the rest (the 2 GiB grid volumes) */
	zone_check(test, 4096, 1984, 0x8000, 0x7C000 - 0x8000, false);
	zone_check(test, 65536, 1984, 0x800, 0x7C00 - 0x800, false);
	/* 4 KiB: 40 GiB, 100 GiB, 1 TiB, 3.75 TiB */
	zone_check(test, 4096, 40896, 0x70000, 0xB4000, true);
	zone_check(test, 4096, 102336, 0xE0000, 0x1C0000, true);
	zone_check(test, 4096, 1048512, 0x7F0000, 0x11EC000, true);
	zone_check(test, 4096, 3932096, 0x1D10000, 0x4334000, true);
	/* 64 KiB: 40 GiB, 100 GiB, 1 TiB */
	zone_check(test, 65536, 40896, 0x6000, 0x4000, true);
	zone_check(test, 65536, 102336, 0x6000, 0xA000, true);
	zone_check(test, 65536, 1048512, 0xC400, 0x66800, true);
	/* refusals: another cluster size, a volume that is not whole containers */
	KUNIT_EXPECT_EQ(test, refs_alloc_zones(8192, 0x7C000, 0x2000, z, &nz),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_alloc_zones(4096, 0x7C001, 0x4000, z, &nz),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_alloc_zones(4096, 0x4000, 0x4000, z, &nz),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_alloc_zones(4096, 0x7C000, 0x2000, z, &nz),
			-EINVAL);
}

/* The sum of +0x16 over the bitmap rows of table 0x21 */
static u64 nc_sum(const struct refs_alloc *al)
{
	u64 s = 0;
	u32 i;

	for (i = 0; i < al->t[REFS_AT_MEDIUM].n; i++)
		if (al->t[REFS_AT_MEDIUM].rows[i].bm)
			s += al->t[REFS_AT_MEDIUM].rows[i].nc;
	return s;
}

struct held {
	u64 lcn;
	u32 n;
	enum refs_walloc_kind kind;
};

/*
 * T031 to T036: random takes and frees of pages and data against a model.
 * After every call the self check (free counts against bits, the summary's
 * sums against the rows, the 3.4 container counters) is clean; the
 * metadata count of the summary moves by the pages only; +0x16 follows the
 * pages on 3.7 and 3.14 and does not move on 3.4; the container state
 * words never change; the container row fields are the version's.
 */
static void sum_random(struct kunit *test)
{
	u32 m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *al = fx_new(test);
		const struct refs_ver_rules *vr = refs_ver_rules(minors[m]);
		struct held *h = kunit_kzalloc(test, 64 * sizeof(*h), GFP_KERNEL);
		u32 flags0[CV_N], nh = 0, i, j, nc34[16];
		u64 seed = 0x9E3779B97F4A7C15ULL + m, meta0, nc0, model = 0;
		struct refs_acheck rep = {};

		KUNIT_ASSERT_NOT_NULL(test, h);
		KUNIT_ASSERT_EQ(test, cv_volume(al, minors[m]), 0);
		meta0 = al->sum[REFS_AT_MEDIUM].meta;
		nc0 = nc_sum(al);
		for (i = 0; i < CV_N; i++)
			flags0[i] = al->cont[i].flags;
		for (i = 0; i < al->t[REFS_AT_MEDIUM].n && i < 16; i++)
			nc34[i] = al->t[REFS_AT_MEDIUM].rows[i].nc;
		KUNIT_ASSERT_EQ(test, refs_alloc_check(al, &rep), 0);
		for (i = 0; i < 400; i++) {
			u64 r = rnd(&seed);

			if (nh && (r & 3) == 0) {
				u32 k = (r >> 8) % nh;
				bool meta = h[k].kind != REFS_WA_DATA;

				KUNIT_ASSERT_EQ(test, refs_alloc_free_at(al, h[k].kind,
									 h[k].lcn, h[k].n), 0);
				if (meta)
					model -= h[k].n;
				h[k] = h[--nh];
			} else if (nh < 60) {
				enum refs_walloc_kind kind = (r >> 4) & 1 ? REFS_WA_PAGE :
							     REFS_WA_DATA;
				u32 n = kind == REFS_WA_PAGE ? 4 : 1 + (r >> 12) % 40;
				struct refs_walloc_place pl;
				int ret = refs_alloc_take(al, kind, n, &pl);

				KUNIT_ASSERT_EQ(test, ret, 0);
				h[nh].lcn = pl.lcn;
				h[nh].n = n;
				h[nh].kind = kind;
				nh++;
				if (kind == REFS_WA_PAGE)
					model += n;
			}
			if (!(r & 0x70))
				refs_alloc_durable(al);
			KUNIT_ASSERT_EQ(test, refs_alloc_check(al, &rep), 0);
			KUNIT_ASSERT_EQ(test, al->sum[REFS_AT_MEDIUM].meta, meta0 + model);
			/* T032, T033 */
			if (vr->nc == REFS_NC_META) {
				KUNIT_ASSERT_EQ(test, nc_sum(al), nc0 + model);
			} else {
				for (j = 0; j < al->t[REFS_AT_MEDIUM].n && j < 16; j++)
					KUNIT_ASSERT_EQ(test,
							al->t[REFS_AT_MEDIUM].rows[j].nc,
							nc34[j]);
			}
			/* T036: no state bit moves, DATA never moves the count */
			for (j = 0; j < CV_N; j++)
				KUNIT_ASSERT_EQ(test, al->cont[j].flags, flags0[j]);
		}
		/* T035: the changed roots of 3.7 and 3.14 never name 7, 8, 12 */
		if (vr->cmode == REFS_CM_ONES)
			KUNIT_EXPECT_EQ(test, vr->roots &
					((1U << REFS_ROOT_CONTAINER) |
					 (1U << REFS_ROOT_CONTAINER2) |
					 (1U << REFS_ROOT_ALLOC_SMALL)), 0);
		refs_alloc_release(al);
	}
}

/* T032: a row whose count is 0 refuses a metadata free, nothing changes */
static void sum_nc_refuse(struct kunit *test)
{
	struct refs_alloc *al = fx_new(test);
	struct refs_arow r = {};
	u8 *before = kunit_kzalloc(test, 2 * 4096, GFP_KERNEL), *after;
	u32 l1 = 0, l2 = 0;

	KUNIT_ASSERT_NOT_NULL(test, before);
	after = before + 4096;
	KUNIT_ASSERT_EQ(test, refs_alloc_init(al, 7, 0x20000, 0x4000), 0);
	r.start = 0;
	r.len = 0x4000;
	r.minor = 7;
	r.table = REFS_AT_MEDIUM;
	r.fmt = 2;
	KUNIT_ASSERT_EQ(test, refs_arow_make_bitmap(&r), 0);
	r.free = r.len;
	r.flags = REFS_AF_BITMAP;
	r.bmoff = REFS_AROW_BMOFF_BITMAP;
	/* a data cluster, then a metadata free of it: count 0 */
	KUNIT_ASSERT_EQ(test, refs_arow_set(&r, 10, 3, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, r.nc, 0);
	KUNIT_ASSERT_EQ(test, refs_arow_encode(&r, before, 4096, &l1), 0);
	KUNIT_EXPECT_EQ(test, refs_arow_clear(&r, 10, 3, true, NULL),
			-REFS_EFSCORRUPTED);
	KUNIT_ASSERT_EQ(test, refs_arow_encode(&r, after, 4096, &l2), 0);
	KUNIT_EXPECT_EQ(test, l1, l2);
	KUNIT_EXPECT_EQ(test, memcmp(before, after, l1), 0);
	/* a metadata set and a data free of other clusters: +3, then 0 moves */
	KUNIT_ASSERT_EQ(test, refs_arow_set(&r, 100, 4, true, NULL), 0);
	KUNIT_EXPECT_EQ(test, r.nc, 4);
	KUNIT_ASSERT_EQ(test, refs_arow_clear(&r, 10, 3, false, NULL), 0);
	KUNIT_EXPECT_EQ(test, r.nc, 4);
	KUNIT_ASSERT_EQ(test, refs_arow_clear(&r, 100, 4, true, NULL), 0);
	KUNIT_EXPECT_EQ(test, r.nc, 0);
	refs_arow_release(&r);
}

/* T034, T035: the allocator fields of a container row */
static void sum_cont_fill(struct kunit *test)
{
	u32 m;

	for (m = 0; m < 3; m++) {
		struct refs_alloc *al = fx_new(test);
		u8 a[0xE0], b[0xE0];
		u32 i;

		KUNIT_ASSERT_EQ(test, cv_volume(al, minors[m]), 0);
		for (i = 0; i < CV_N; i++) {
			memset(a, 0x5A, sizeof(a));
			memset(b, 0x5A, sizeof(b));
			KUNIT_ASSERT_EQ(test, refs_alloc_cont_fill(al, i, a, 0xA0), 0);
			/* a second copy gets the same bytes (F-WR-078) */
			KUNIT_ASSERT_EQ(test, refs_alloc_cont_fill(al, i, b, 0xA0), 0);
			KUNIT_EXPECT_EQ(test, memcmp(a, b, 0xA0), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(a + 0x14), al->cont[i].flags);
			if (minors[m] == 4) {
				KUNIT_EXPECT_EQ(test, refs_le64(a + 0x20), al->cont[i].alloc);
				KUNIT_EXPECT_EQ(test, refs_le64(a + 0x28), al->cont[i].meta);
			} else {
				u32 k;

				for (k = 0x20; k < 0x2C; k++)
					KUNIT_EXPECT_EQ(test, a[k], 0xFF);
				KUNIT_EXPECT_EQ(test, refs_le32(a + 0x2C),
						minors[m] == 7 ? 0xFFFFFFFF : 0);
				KUNIT_EXPECT_EQ(test, refs_le32(a + 0x3C), 0);
			}
			/* every other byte is the caller's */
			KUNIT_EXPECT_EQ(test, a[0x10], 0x5A);
			KUNIT_EXPECT_EQ(test, a[0x18], 0x5A);
			KUNIT_EXPECT_EQ(test, a[0x40], 0x5A);
			KUNIT_EXPECT_EQ(test, a[0x9F], 0x5A);
		}
		KUNIT_EXPECT_EQ(test, refs_alloc_cont_fill(al, CV_N, a, 0xA0), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_alloc_cont_fill(al, 0, a, 0x40), -EINVAL);
		refs_alloc_release(al);
	}
}

/* T034: 3.4 counters after takes and frees: +0x20 follows the bits exactly */
static void sum_cont_live(struct kunit *test)
{
	struct refs_alloc *al = fx_new(test);
	struct refs_walloc_place pl[3];
	u64 m0, a0;
	int i;

	KUNIT_ASSERT_EQ(test, cv_volume(al, 4), 0);
	m0 = al->cont[CV_META0].meta;
	a0 = al->cont[CV_META0].alloc;
	for (i = 0; i < 3; i++)
		KUNIT_ASSERT_EQ(test, refs_alloc_take(al, REFS_WA_PAGE, 4, &pl[i]), 0);
	KUNIT_EXPECT_EQ(test, al->cont[CV_META0].alloc, a0 + 12);
	KUNIT_EXPECT_EQ(test, al->cont[CV_META0].meta, m0 + 12);
	KUNIT_EXPECT_EQ(test, refs_alloc_cont_alloc(al, cv_start(CV_META0), CV_CONT),
			al->cont[CV_META0].alloc);
	KUNIT_ASSERT_EQ(test, refs_alloc_free_at(al, REFS_WA_PAGE, pl[1].lcn, 4), 0);
	KUNIT_EXPECT_EQ(test, al->cont[CV_META0].alloc, a0 + 8);
	KUNIT_EXPECT_EQ(test, al->cont[CV_META0].meta, m0 + 8);
	/* data moves +0x20 and not +0x28 */
	KUNIT_ASSERT_EQ(test, refs_alloc_take(al, REFS_WA_DATA, 10, &pl[2]), 0);
	KUNIT_EXPECT_EQ(test, al->cont[CV_DATA].alloc, 10);
	KUNIT_EXPECT_EQ(test, al->cont[CV_DATA].meta, 0);
	/* abort puts everything back */
	refs_alloc_abort(al);
	KUNIT_EXPECT_EQ(test, al->cont[CV_META0].alloc, a0);
	KUNIT_EXPECT_EQ(test, al->cont[CV_META0].meta, m0);
	KUNIT_EXPECT_EQ(test, al->cont[CV_DATA].alloc, 0);
	refs_alloc_release(al);
}

/* T037: data into a container in state 0x2000 is taken (F-WR-100) */
static void sum_empty_container(struct kunit *test)
{
	u32 m;

	for (m = 1; m < 3; m++) {
		struct refs_alloc *al = fx_new(test);
		struct refs_walloc_place pl;
		u64 free0;

		KUNIT_ASSERT_EQ(test, cv_volume(al, minors[m]), 0);
		KUNIT_ASSERT_EQ(test, cv_setflags(al, CV_DATA, REFS_CF_EMPTY), 0);
		free0 = al->sum[REFS_AT_MEDIUM].free;
		KUNIT_EXPECT_EQ(test, refs_alloc_take(al, REFS_WA_DATA, 8, &pl), 0);
		KUNIT_EXPECT_EQ(test, al->sum[REFS_AT_MEDIUM].free, free0 - 8);
		refs_alloc_abort(al);
		KUNIT_EXPECT_EQ(test, al->sum[REFS_AT_MEDIUM].free, free0);
		KUNIT_EXPECT_EQ(test, al->cont[CV_DATA].flags, (u32)REFS_CF_EMPTY);
		refs_alloc_release(al);
	}
}

/* T047: a transaction with nothing changed settles to nothing */
static void sum_settle_idle(struct kunit *test)
{
	struct refs_alloc *al = fx_new(test);
	struct refs_wtx *tx = kunit_kzalloc(test, sizeof(*tx), GFP_KERNEL);
	struct refs_walloc_ops ops;

	KUNIT_ASSERT_NOT_NULL(test, tx);
	KUNIT_ASSERT_EQ(test, cv_volume(al, 7), 0);
	refs_alloc_walloc_ops(&ops);
	KUNIT_EXPECT_EQ(test, ops.settle(al, tx), 0);
	/* the same after a commit of the allocator's own transaction */
	KUNIT_ASSERT_EQ(test, refs_alloc_begin(al), 0);
	KUNIT_EXPECT_EQ(test, ops.settle(al, tx), 0);
	refs_alloc_abort(al);
	refs_alloc_release(al);
	/* a version the allocator does not write */
	KUNIT_ASSERT_EQ(test, refs_alloc_init(al, 14, 0x20000, 0x4000), 0);
	al->minor = 5;
	KUNIT_EXPECT_EQ(test, refs_alloc_settle(al, tx), -EINVAL);
	refs_alloc_release(al);
}

static struct kunit_case refs_alloc_sum_test_cases[] = {
	KUNIT_CASE(sum_settle_idle),
	KUNIT_CASE(sum_state_word),
	KUNIT_CASE(sum_r5_r6),
	KUNIT_CASE(sum_zones),
	KUNIT_CASE(sum_random),
	KUNIT_CASE(sum_nc_refuse),
	KUNIT_CASE(sum_cont_fill),
	KUNIT_CASE(sum_cont_live),
	KUNIT_CASE(sum_empty_container),
	{}
};

static struct kunit_suite refs_alloc_sum_test_suite = {
	.name = "refs_alloc_sum",
	.test_cases = refs_alloc_sum_test_cases,
};

kunit_test_suite(refs_alloc_sum_test_suite);
