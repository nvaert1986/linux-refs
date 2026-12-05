// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_layout_test.c - the layout of a fresh volume (spec 040 T021 to
 * T031): every grid size of F-WR-066 against a second copy of the documented
 * numbers, typed here from the fact text and not from the code, the size
 * rounding, the refusals, sizes between the grid sizes and the golden text of
 * -n. Userspace only; no image is read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_mkfs.h"

#define MIB	0x100000ULL

/* F-WR-066 "Checkpoint places": MiB of the volume, 4 KiB then 64 KiB pairs */
struct ck {
	u64 mib;
	u64 c4[2];
	u64 c64[2];	/* {0, 0}: not stated */
};

static const struct ck cks[] = {
	{ 960, { 0x9BC, 0x7350 }, { 0xBD, 0x752 } },
	{ 1984, { 0x13F8, 0xEE34 }, { 0x161, 0xF00 } },
	{ 10176, { 0x65E4, 0x4C53C }, { 0x67F, 0x4C71 } },
	{ 40896, { 0x19918, 0x132BA4 }, { 0x19B3, 0x132D8 } },
	{ 20416, { 0xCC4C, 0x99208 }, { 0, 0 } },
	{ 102336, { 0x3FF7C, 0x2FF870 }, { 0x4019, 0x2FFA4 } },
	{ 1048512, { 0x28F540, 0x1EB7D90 }, { 0x28F75, 0x1EB7F6 } },
	{ 3932096, { 0x999918, 0x7332BA4 }, { 0x999B3, 0x7332D8 } },
};

/* F-WR-066 "Log area and control blocks": 3.4 and "3.7 and 3.14" */
struct lg {
	u64 mib;
	u32 cs;
	u32 minor;	/* 4 or 7 (7 stands for 3.7 and 3.14) */
	u64 start, end, c0, c1;
};

static const struct lg lgs[] = {
	/* 4 KiB, 3.4 */
	{ 1984, 4096, 4, 0x10000, 0x30000, 0x30, 0x31 },
	{ 10176, 4096, 4, 0x8000, 0x28000, 0x30, 0x31 },
	{ 40896, 4096, 4, 0x1C000, 0x3C000, 0x3C000, 0x3C001 },
	{ 20416, 4096, 4, 0x10000, 0x30000, 0x30, 0x31 },
	{ 102336, 4096, 4, 0x4000, 0x24000, 0x24000, 0x24001 },
	{ 1048512, 4096, 4, 0x4000, 0x44000, 0x44000, 0x44001 },
	{ 3932096, 4096, 4, 0x4000, 0x44000, 0x44000, 0x44001 },
	/* 4 KiB, 3.7 and 3.14 */
	{ 960, 4096, 7, 0xC000, 0x1C000, 0x1C000, 0x1C001 },
	{ 1984, 4096, 7, 0x10000, 0x20000, 0x8000, 0x8001 },
	{ 10176, 4096, 7, 0xC000, 0x2C000, 0x2C000, 0x2C001 },
	{ 40896, 4096, 7, 0x1C000, 0x3C000, 0x30, 0x31 },
	{ 20416, 4096, 7, 0x10000, 0x30000, 0x8000, 0x8001 },
	{ 102336, 4096, 7, 0x8000, 0x28000, 0x30, 0x31 },
	{ 1048512, 4096, 7, 0x8000, 0x48000, 0x30, 0x31 },
	{ 3932096, 4096, 7, 0x8000, 0x48000, 0x30, 0x31 },
	/* 64 KiB, 3.4 */
	{ 1984, 65536, 4, 0x1000, 0x3000, 0x27, 0x28 },
	{ 10176, 65536, 4, 0x800, 0x2800, 0x27, 0x28 },
	{ 40896, 65536, 4, 0x1C00, 0x3C00, 0x3C00, 0x3C01 },
	{ 102336, 65536, 4, 0x400, 0x2400, 0x2400, 0x2401 },
	{ 1048512, 65536, 4, 0x400, 0x4400, 0x4400, 0x4401 },
	{ 3932096, 65536, 4, 0x400, 0x4400, 0x4400, 0x4401 },
	/* 64 KiB, 3.7 and 3.14 */
	{ 960, 65536, 7, 0xC00, 0x1C00, 0x1C00, 0x1C01 },
	{ 1984, 65536, 7, 0x1000, 0x2000, 0x800, 0x801 },
	{ 10176, 65536, 7, 0xC00, 0x2C00, 0x2C00, 0x2C01 },
	{ 40896, 65536, 7, 0x1C00, 0x3C00, 0x27, 0x28 },
	{ 102336, 65536, 7, 0x800, 0x2800, 0x27, 0x28 },
	{ 1048512, 65536, 7, 0x800, 0x4800, 0x27, 0x28 },
	{ 3932096, 65536, 7, 0x800, 0x4800, 0x27, 0x28 },
};

static int compute(u32 minor, u64 mib, u32 cs, u32 sector, u32 minc,
		   struct refs_mkfs_layout *l)
{
	struct refs_mkfs_in in = { .minor = minor, .target_bytes = mib * MIB,
				   .cluster_size = cs, .sector_size = sector,
				   .min_containers = minc };

	return refs_mkfs_layout_compute(&in, l);
}

static const u32 minors[] = { 4, 7, 14 };
static const u32 sizes[] = { 4096, 65536 };

static void struct_state(struct kunit *test)
{
	struct refs_mkfs_layout l;

	KUNIT_ASSERT_EQ(test, compute(7, 1984, 4096, 512, 0, &l), 0);
	KUNIT_EXPECT_NOT_NULL(test, l.al.cid);
	KUNIT_EXPECT_NOT_NULL(test, l.al.cls);
	refs_mkfs_layout_free(&l);
	KUNIT_EXPECT_NULL(test, l.al.cid);
	/* a refusal allocates nothing and leaves the struct zero but the reason */
	KUNIT_EXPECT_EQ(test, compute(7, 100, 4096, 512, 0, &l), -ERANGE);
	KUNIT_EXPECT_NULL(test, l.mem);
	KUNIT_EXPECT_EQ(test, l.al.clusters, 0);
}

static void rounding_and_places(struct kunit *test)
{
	static const struct { u64 given, vol; u32 n; } r[] = {
		{ 1023, 960, 15 }, { 2047, 1984, 31 }, { 10239, 10176, 159 },
		{ 40959, 40896, 639 },
	};
	struct refs_mkfs_layout l;
	size_t i;
	u32 m, s;
	int ret;

	for (i = 0; i < ARRAY_SIZE(r); i++)
		for (m = 0; m < 3; m++)
			for (s = 0; s < 2; s++) {
				/*
				 * 3.4 needs 18 and 3.14 17 containers: 15 leave
				 * no room for their two and five reserved ones
				 */
				if (r[i].n == 15 && minors[m] != 7) {
					ret = compute(minors[m], r[i].given, sizes[s], 512, 15, &l);
					KUNIT_EXPECT_EQ(test, ret, -ENOSPC);
					KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_ROOM);
					continue;
				}
				KUNIT_ASSERT_EQ(test, compute(minors[m], r[i].given,
							      sizes[s], 512, 15, &l),
						0);
				KUNIT_EXPECT_EQ(test, l.al.ncont, r[i].n);
				KUNIT_EXPECT_EQ(test, l.volume_bytes, r[i].vol * MIB);
				KUNIT_EXPECT_EQ(test, l.al.clusters,
						r[i].vol * MIB / sizes[s]);
				/* F-SUPB-002 to F-SUPB-004 */
				KUNIT_EXPECT_EQ(test, l.supb[0], 0x1E);
				KUNIT_EXPECT_EQ(test, l.supb[1], l.al.clusters - 2);
				KUNIT_EXPECT_EQ(test, l.supb[2], l.al.clusters - 3);
				KUNIT_EXPECT_EQ(test, l.al.part_clusters,
						r[i].given * MIB / sizes[s]);
				refs_mkfs_layout_free(&l);
			}
}

static void checkpoint_places(struct kunit *test)
{
	struct refs_mkfs_layout l;
	size_t i;
	u32 m;

	for (i = 0; i < ARRAY_SIZE(cks); i++)
		for (m = 0; m < 3; m++) {
			u64 f, s;

			if (cks[i].mib == 960 && minors[m] != 7)
				continue;
			KUNIT_ASSERT_EQ(test, compute(minors[m], cks[i].mib, 4096,
						      512, 15, &l), 0);
			KUNIT_EXPECT_EQ(test, l.al.ckpt[0], cks[i].c4[0]);
			KUNIT_EXPECT_EQ(test, l.al.ckpt[1], cks[i].c4[1]);
			refs_mkfs_ckpt_places(4096, l.al.clusters, &f, &s);
			KUNIT_EXPECT_EQ(test, f, cks[i].c4[0]);
			KUNIT_EXPECT_EQ(test, s, cks[i].c4[1]);
			refs_mkfs_layout_free(&l);
			if (!cks[i].c64[0])
				continue;
			KUNIT_ASSERT_EQ(test, compute(minors[m], cks[i].mib, 65536,
						      512, 15, &l), 0);
			KUNIT_EXPECT_EQ(test, l.al.ckpt[0], cks[i].c64[0]);
			KUNIT_EXPECT_EQ(test, l.al.ckpt[1], cks[i].c64[1]);
			refs_mkfs_layout_free(&l);
		}
}

static void log_rows_and_length(struct kunit *test)
{
	struct refs_mkfs_layout l;
	size_t i;
	u32 m;

	for (i = 0; i < ARRAY_SIZE(lgs); i++) {
		for (m = 0; m < 3; m++) {
			const struct lg *g = &lgs[i];
			bool want34 = g->minor == 4;
			bool is34 = minors[m] == 4;

			if (want34 != is34 || (g->mib == 960 && minors[m] != 7))
				continue;
			KUNIT_ASSERT_EQ(test, compute(minors[m], g->mib, g->cs, 512,
						      15, &l), 0);
			KUNIT_EXPECT_EQ(test, l.al.log_start, g->start);
			KUNIT_EXPECT_EQ(test, l.al.log_end, g->end);
			KUNIT_EXPECT_EQ(test, l.al.ctl[0], g->c0);
			KUNIT_EXPECT_EQ(test, l.al.ctl[1], g->c1);
			KUNIT_EXPECT_TRUE(test, l.from_table);
			/* the rule for the length agrees with every row */
			KUNIT_EXPECT_EQ(test,
					refs_mkfs_log_bytes(minors[m], l.volume_bytes),
					(g->end - g->start) * g->cs);
			refs_mkfs_layout_free(&l);
		}
	}
	/*
	 * F-WR-066: 256 MiB below 4 GiB on 3.7 and 3.14, 512 from 4 GiB, 1 GiB
	 * from 512 GiB; 3.4 made 512 MiB at 1,984 MiB
	 */
	KUNIT_EXPECT_EQ(test, refs_mkfs_log_bytes(7, 4032 * MIB), 256 * MIB);
	KUNIT_EXPECT_EQ(test, refs_mkfs_log_bytes(14, 4096 * MIB), 512 * MIB);
	KUNIT_EXPECT_EQ(test, refs_mkfs_log_bytes(7, 524224 * MIB), 512 * MIB);
	KUNIT_EXPECT_EQ(test, refs_mkfs_log_bytes(7, 524288 * MIB), 1024 * MIB);
	KUNIT_EXPECT_EQ(test, refs_mkfs_log_bytes(4, 1984 * MIB), 512 * MIB);
	KUNIT_EXPECT_EQ(test, refs_mkfs_log_bytes(4, 524288 * MIB), 1024 * MIB);
}

/* F-WR-017: table 0x22's container at the sizes named there */
static void r22_documented(struct kunit *test)
{
	static const struct { u32 minor; u64 mib; u32 idx; } r[] = {
		{ 4, 1984, 1 }, { 4, 10176, 10 }, { 4, 40896, 16 },
		{ 7, 960, 2 }, { 7, 1984, 1 }, { 7, 10176, 2 }, { 7, 40896, 1 },
		{ 14, 1984, 1 }, { 14, 10176, 2 }, { 14, 40896, 1 },
	};
	struct refs_mkfs_layout l;
	size_t i;
	u32 s;

	for (i = 0; i < ARRAY_SIZE(r); i++)
		for (s = 0; s < 2; s++) {
			KUNIT_ASSERT_EQ(test, compute(r[i].minor, r[i].mib, sizes[s],
						      512, 15, &l), 0);
			KUNIT_EXPECT_EQ(test, l.al.r22 / l.al.cont_clusters, r[i].idx);
			refs_mkfs_layout_free(&l);
		}
}

static u32 count_cls(const struct refs_mkfs_layout *l, enum refs_acls c)
{
	u32 i, n = 0;

	for (i = 0; i < l->al.ncont; i++)
		n += l->al.cls[i] == c;
	return n;
}

/* every size and version: the allocator accepts it, the counts are right */
static void every_size_is_valid(struct kunit *test)
{
	static const u32 big[] = { 70, 100, 159, 200, 319, 511, 512, 513, 639,
				   700, 1000, 1599, 2000, 5000, 16383, 30000,
				   61438, 61439 };
	struct refs_mkfs_layout l;
	u32 m, s, n, k;

	for (m = 0; m < 3; m++)
		for (s = 0; s < 2; s++)
			for (k = 0; k < 53 + ARRAY_SIZE(big); k++) {
				u32 resv = minors[m] == 4 ? 2 : minors[m] == 7 ? 1 : 5;

				n = k < 53 ? 18 + k : big[k - 53];
				if (compute(minors[m], n * 64ULL, sizes[s], 512, 0, &l))
					printf("        # layout failed: 3.%u cs %u n %u\n",
					       minors[m], sizes[s], n);
				KUNIT_ASSERT_EQ(test, l.al.ncont, n);
				KUNIT_EXPECT_EQ(test, l.al.ncont, n);
				KUNIT_EXPECT_EQ(test, count_cls(&l, REFS_ACLS_RESERVED), resv);
				KUNIT_EXPECT_EQ(test, count_cls(&l, REFS_ACLS_OWN22), 1);
				KUNIT_EXPECT_EQ(test, count_cls(&l, REFS_ACLS_TAIL), 1);
				KUNIT_EXPECT_EQ(test, count_cls(&l, REFS_ACLS_OWN20), l.al.nr20);
				/* no container table page at 0x24 (F-WR-033) */
				KUNIT_EXPECT_FALSE(test, l.al.area24_live);
				KUNIT_EXPECT_EQ(test, l.al.nr20,
						sizes[s] == 4096 && n > 512 ? 5 : 2);
				KUNIT_EXPECT_EQ(test,
						(l.al.log_end - l.al.log_start) * sizes[s],
						refs_mkfs_log_bytes(minors[m], l.volume_bytes));
				KUNIT_EXPECT_EQ(test, refs_alloc_layout_check(&l.al, NULL), 0);
				refs_mkfs_layout_free(&l);
			}
}

static void refusals(struct kunit *test)
{
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in = { .minor = 7, .cluster_size = 4096,
				   .sector_size = 512 };

	/* below the minimum: 17 containers; 18 is the default minimum */
	KUNIT_EXPECT_EQ(test, compute(7, 17 * 64, 4096, 512, 0, &l), -ERANGE);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_MIN);
	KUNIT_EXPECT_EQ(test, compute(7, 18 * 64, 4096, 512, 0, &l), 0);
	refs_mkfs_layout_free(&l);
	/* the hidden minimum lowers it */
	KUNIT_EXPECT_EQ(test, compute(7, 15 * 64, 4096, 512, 15, &l), 0);
	refs_mkfs_layout_free(&l);
	KUNIT_EXPECT_EQ(test, compute(7, 14 * 64, 4096, 512, 15, &l), -ERANGE);
	/* above 3.75 TiB: not supported yet (Q-094 (3)) */
	KUNIT_EXPECT_EQ(test, compute(7, 61440ULL * 64, 4096, 512, 0, &l), -ENOTSUP);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_MAX);
	KUNIT_EXPECT_NOT_NULL(test, strstr(refs_mkfs_why_text(l.why), "not supported yet"));
	in.target_bytes = ~0ULL;
	KUNIT_EXPECT_EQ(test, refs_mkfs_layout_compute(&in, &l), -ENOTSUP);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_MAX);
	/* version, cluster and sector size */
	KUNIT_EXPECT_EQ(test, compute(5, 4096, 4096, 512, 0, &l), -ENOTSUP);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_VERSION);
	KUNIT_EXPECT_EQ(test, compute(7, 4096, 8192, 512, 0, &l), -ENOTSUP);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_CLUSTER);
	KUNIT_EXPECT_EQ(test, compute(7, 4096, 4096, 1024, 0, &l), -ENOTSUP);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_SECTOR);
	/* the largest volume works */
	KUNIT_EXPECT_EQ(test, compute(14, 3932096, 65536, 4096, 0, &l), 0);
	refs_mkfs_layout_free(&l);
}

/*
 * 3.4 at 960 MiB is documented as refused by Windows; with the hidden
 * minimum the layout has no room for its two reserved containers either
 */
static void minimum_cell(struct kunit *test)
{
	struct refs_mkfs_layout l;

	KUNIT_EXPECT_EQ(test, compute(4, 960, 4096, 512, 15, &l), -ENOSPC);
	KUNIT_EXPECT_EQ(test, l.why, REFS_MKFS_WHY_ROOM);
	KUNIT_EXPECT_NOT_NULL(test, strstr(refs_mkfs_why_text(l.why), "not supported yet"));
	/* 3.14 needs five reserved containers: no room in 15 either */
	KUNIT_EXPECT_EQ(test, compute(14, 960, 4096, 512, 15, &l), -ENOSPC);
	KUNIT_ASSERT_EQ(test, compute(7, 960, 4096, 512, 15, &l), 0);
	KUNIT_EXPECT_TRUE(test, l.from_table);
	KUNIT_EXPECT_EQ(test, l.al.log_start, 0xC000);
	refs_mkfs_layout_free(&l);
}

static bool same_layout(const struct refs_mkfs_layout *a,
			const struct refs_mkfs_layout *b)
{
	u32 i;

	if (memcmp(a->al.ckpt, b->al.ckpt, sizeof(a->al.ckpt)) ||
	    memcmp(a->al.ctl, b->al.ctl, sizeof(a->al.ctl)) ||
	    memcmp(a->al.r20, b->al.r20, sizeof(a->al.r20)) ||
	    a->al.log_start != b->al.log_start || a->al.log_end != b->al.log_end ||
	    a->al.r22 != b->al.r22 || a->al.nr20 != b->al.nr20 ||
	    a->al.clusters != b->al.clusters || a->al.ncont != b->al.ncont ||
	    a->al.area24_live != b->al.area24_live)
		return false;
	for (i = 0; i < a->al.ncont; i++)
		if (a->al.cls[i] != b->al.cls[i] || a->al.cid[i] != b->al.cid[i])
			return false;
	return true;
}

/* 512- and 4096-byte sectors give the same layout (F-WR-066); no randomness */
static void sector_and_determinism(struct kunit *test)
{
	struct refs_mkfs_layout a, b, c;
	u32 m, s;

	for (m = 0; m < 3; m++)
		for (s = 0; s < 2; s++) {
			KUNIT_ASSERT_EQ(test, compute(minors[m], 1984, sizes[s], 512, 0, &a), 0);
			KUNIT_ASSERT_EQ(test, compute(minors[m], 1984, sizes[s], 4096, 0, &b), 0);
			KUNIT_ASSERT_EQ(test, compute(minors[m], 1984, sizes[s], 512, 0, &c), 0);
			KUNIT_EXPECT_TRUE(test, same_layout(&a, &b));
			KUNIT_EXPECT_TRUE(test, same_layout(&a, &c));
			KUNIT_EXPECT_EQ(test, b.sector_size, 4096);
			refs_mkfs_layout_free(&a);
			refs_mkfs_layout_free(&b);
			refs_mkfs_layout_free(&c);
		}
}

static void layout_text_golden(struct kunit *test)
{
	static const char want[] =
		"version 3.7\n"
		"cluster-size 4096\n"
		"sector-size 512\n"
		"containers 31\n"
		"volume-bytes 2080374784\n"
		"clusters 0x7c000\n"
		"superblocks 0x1e 0x7bffe 0x7bffd\n"
		"checkpoints 0x13f8 0xee34\n"
		"log 0x10000 0x20000\n"
		"control 0x8000 0x8001\n"
		"table-0x20 0x20000 0x24000\n"
		"table-0x22 0x4000\n"
		"area-0x24 dead\n"
		"class 0-0 metadata\n"
		"class 1-1 table 0x22 range\n"
		"class 2-3 metadata\n"
		"class 4-7 log\n"
		"class 8-9 table 0x20 range\n"
		"class 10-10 reserved\n"
		"class 30-30 last container\n";
	struct refs_mkfs_layout l;
	char text[2048], small[16];

	KUNIT_ASSERT_EQ(test, compute(7, 1984, 4096, 512, 0, &l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_text(&l, text, sizeof(text)), 0);
	KUNIT_EXPECT_TRUE(test, !strcmp(text, want));
	if (strcmp(text, want))
		printf("%s", text);
	KUNIT_EXPECT_EQ(test, refs_mkfs_layout_text(&l, small, sizeof(small)), -ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_mkfs_layout_text(&l, small, 0), -ENOSPC);
	refs_mkfs_layout_free(&l);
}

static struct kunit_case refs_mkfs_layout_test_cases[] = {
	KUNIT_CASE(struct_state),
	KUNIT_CASE(rounding_and_places),
	KUNIT_CASE(checkpoint_places),
	KUNIT_CASE(log_rows_and_length),
	KUNIT_CASE(r22_documented),
	KUNIT_CASE(every_size_is_valid),
	KUNIT_CASE(refusals),
	KUNIT_CASE(minimum_cell),
	KUNIT_CASE(sector_and_determinism),
	KUNIT_CASE(layout_text_golden),
	{}
};

static struct kunit_suite refs_mkfs_layout_test_suite = {
	.name = "refs_mkfs_layout",
	.test_cases = refs_mkfs_layout_test_cases,
};

kunit_test_suite(refs_mkfs_layout_test_suite);
