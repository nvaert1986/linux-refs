// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wdata_test.c - KUnit tests of the data writer's policy table and
 * extent map (spec 035 T001, T005, T006): the entries per version, the
 * checksum geometry, extent row decode and encode with the refusals of the
 * load rules, and a property test of refs_wext_replace() against a model
 * of one entry per cluster: random ranges, flags, digests and holes, after
 * every edit the map equals the model, the dropped parts are the model's
 * old clusters, and no two neighbours are left unmerged. Data is generated
 * from seeds.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_vbr.h"
#include "../refs_wdata.h"
#include "../refs_wext.h"
#include "../refs_btree.h"
#include "../refs_wbulk.h"
#include "../refs_wres.h"
#include "../refs_wintg.h"
#include "../refs_cont.h"
#include "refs_wfix.h"

/* T001: one entry per version with the values of the plan's table */
static void wdata_policy(struct kunit *test)
{
	static const u8 bad[] = { 0, 5, 6, 9, 13, 15 };
	const struct refs_wdata_policy *p;
	u32 i;

	/* 3.1 and 3.2 (spec 046): the 0x120 table, 3.1 refuses the pin bits */
	for (i = 1; i <= 2; i++) {
		KUNIT_ASSERT_EQ(test, refs_wdata_policy_get(i, &p), 0);
		KUNIT_EXPECT_EQ(test, p->table_schema, 0x120);
		KUNIT_EXPECT_EQ(test, p->summary_form, REFS_WDATA_FORM_34);
		KUNIT_EXPECT_EQ(test, p->stream_max, 131072);
		KUNIT_EXPECT_EQ(test, p->attr_refused, i == 1 ? 0x180000U : 0U);
	}

	KUNIT_ASSERT_EQ(test, refs_wdata_policy_get(4, &p), 0);
	KUNIT_EXPECT_FALSE(test, p->resident_ok);
	KUNIT_EXPECT_EQ(test, p->table_schema, 0x1A0);
	KUNIT_EXPECT_EQ(test, p->summary_form, REFS_WDATA_FORM_34);
	KUNIT_EXPECT_FALSE(test, p->element_row);
	KUNIT_EXPECT_EQ(test, p->csum_flag_4k, 0xD0);
	KUNIT_EXPECT_EQ(test, p->csum_flag_64k, 0x150);
	KUNIT_EXPECT_EQ(test, p->stream_max, 131072);
	KUNIT_EXPECT_FALSE(test, p->bytes_alloc_eq_alloc);
	KUNIT_EXPECT_FALSE(test, p->last_access_on_write);
	KUNIT_ASSERT_EQ(test, refs_wdata_policy_get(7, &p), 0);
	KUNIT_EXPECT_EQ(test, p->summary_form, REFS_WDATA_FORM_37);
	KUNIT_EXPECT_TRUE(test, p->element_row);
	KUNIT_EXPECT_EQ(test, p->csum_flag_64k, 0x150);
	KUNIT_EXPECT_TRUE(test, p->bytes_alloc_eq_alloc);
	KUNIT_EXPECT_FALSE(test, p->stream_nonres);
	KUNIT_ASSERT_EQ(test, refs_wdata_policy_get(14, &p), 0);
	KUNIT_EXPECT_TRUE(test, p->resident_ok);
	KUNIT_EXPECT_EQ(test, p->resident_max, 2047);
	KUNIT_EXPECT_EQ(test, p->table_schema, 0x200);
	KUNIT_EXPECT_EQ(test, p->csum_flag_64k, 0xD0);
	KUNIT_EXPECT_TRUE(test, p->stream_nonres);
	KUNIT_EXPECT_EQ(test, p->stream_max, 0);
	KUNIT_EXPECT_TRUE(test, p->last_access_on_write);
	for (i = 0; i < ARRAY_SIZE(bad); i++)
		KUNIT_EXPECT_EQ(test, refs_wdata_policy_get(bad[i], &p),
				-EOPNOTSUPP);
	/* 3.3 is 3.4's entry (spec 046 FR-031) */
	{
		const struct refs_wdata_policy *p4;
		struct refs_wdata_policy x;

		KUNIT_ASSERT_EQ(test, refs_wdata_policy_get(3, &p), 0);
		KUNIT_ASSERT_EQ(test, refs_wdata_policy_get(4, &p4), 0);
		x = *p;
		KUNIT_EXPECT_EQ(test, x.minor, 3);
		x.minor = 4;
		KUNIT_EXPECT_EQ(test, memcmp(&x, p4, sizeof(x)), 0);
	}
}

static void geom_of(struct kunit *test, u8 minor, u32 cs,
		    struct refs_wext_geom *g)
{
	struct refs_vbr v = {};

	v.major = 3;
	v.minor = minor;
	v.cluster_size = cs;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, g), 0);
}

/* F-FEAT-006, F-FEAT-007, F-FEAT-031 */
static void wdata_geom(struct kunit *test)
{
	struct refs_wext_geom g;
	struct refs_vbr v = {};

	geom_of(test, 4, 4096, &g);
	KUNIT_EXPECT_EQ(test, g.unit, 4096);
	KUNIT_EXPECT_EQ(test, g.dsize, 4);
	KUNIT_EXPECT_EQ(test, g.units_per_cluster, 1);
	KUNIT_EXPECT_EQ(test, g.csum_type, REFS_CSUM_CRC32C);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0xD0);
	geom_of(test, 7, 65536, &g);
	KUNIT_EXPECT_EQ(test, g.unit, 16384);
	KUNIT_EXPECT_EQ(test, g.dsize, 8);
	KUNIT_EXPECT_EQ(test, g.units_per_cluster, 4);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0x150);
	geom_of(test, 14, 65536, &g);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0xD0);
	v.major = 3;
	v.minor = 14;
	v.cluster_size = 4096;
	v.csum_type = 4;		/* SHA-256: refused */
	KUNIT_EXPECT_EQ(test, refs_wext_geom_get(&v, &g), -EOPNOTSUPP);
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	/* 3.1 (spec 046): flags 0xD0 at 4 KiB (F-V31-012) */
	v.minor = 1;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, &g), 0);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0xD0);
	v.minor = 5;
	KUNIT_EXPECT_EQ(test, refs_wext_geom_get(&v, &g), -EOPNOTSUPP);
	/*
	 * F-CKPT-054: checkpoint flag 0x80 picks the checksummed run flag on
	 * 3.14; with it clear (a Server 2025 upgrade, 0x2602) CRC-64 rows
	 * (64 KiB) get 0x100, CRC-32C rows (4 KiB) 0x80 either way
	 */
	v.minor = 14;
	v.cluster_size = 65536;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_ck(&v, 0x2682, &g), 0);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0xD0);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_ck(&v, 0x2602, &g), 0);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0x150);
	KUNIT_EXPECT_EQ(test, g.dsize, 8);
	v.cluster_size = 4096;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_ck(&v, 0x2602, &g), 0);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0xD0);
	/* 3.4 and 3.7 keep their table's flags (0x2, F-FEAT-003) */
	v.minor = 7;
	v.cluster_size = 65536;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_ck(&v, 0x2, &g), 0);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0x150);
	v.minor = 1;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_ck(&v, 0, &g), 0);
	KUNIT_EXPECT_EQ(test, g.csum_flag, 0x150);
	v.minor = 5;
	KUNIT_EXPECT_EQ(test, refs_wext_geom_ck(&v, 0x2602, &g), -EOPNOTSUPP);
}

/* T005: decode, encode and the refusals of the load rules */
static void wdata_rows(struct kunit *test)
{
	struct refs_wext_geom g;
	struct refs_wext e = {}, back;
	struct refs_wext_map m;
	u8 row[0x18 + 8 * 4 * 3], dig[8 * 4 * 3];
	u32 len, i;

	geom_of(test, 14, 65536, &g);
	for (i = 0; i < sizeof(dig); i++)
		dig[i] = (u8)(i * 7 + 1);
	e.vcn = 10;
	e.vlcn = 0x123456;
	e.n = 3;
	e.flags = 0xD0;
	e.dig = dig;
	KUNIT_ASSERT_EQ(test, refs_wext_row_build(&g, &e, row, sizeof(row), &len),
			0);
	KUNIT_EXPECT_EQ(test, len, 0x18 + 3 * 4 * 8);
	KUNIT_EXPECT_EQ(test, refs_le16(row + 0x0A), len);
	KUNIT_ASSERT_EQ(test, refs_wext_row_parse(&g, row, len, &back), 0);
	KUNIT_EXPECT_EQ(test, back.vcn, 10);
	KUNIT_EXPECT_EQ(test, back.vlcn, 0x123456);
	KUNIT_EXPECT_EQ(test, back.n, 3);
	KUNIT_EXPECT_MEMEQ(test, back.dig, dig, 3 * 4 * 8);
	/* the length field must say the bytes there are */
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len - 8, &back),
			-REFS_EFSCORRUPTED);
	/*
	 * more groups than the count: 3.14's leftovers after a cut, the
	 * run keeps the count's (F-FEAT-025, Q-119); fewer refused
	 */
	refs_put_le32(row + 0x14, 2);
	KUNIT_ASSERT_EQ(test, refs_wext_row_parse(&g, row, len, &back), 0);
	KUNIT_EXPECT_EQ(test, back.n, 2);
	KUNIT_EXPECT_EQ(test, back.xlen, 4 * 8);
	KUNIT_EXPECT_EQ(test, refs_wext_row_len(&g, &back), len);
	KUNIT_EXPECT_MEMEQ(test, back.dig, dig, 2 * 4 * 8);
	refs_put_le32(row + 0x14, 4);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-REFS_EFSCORRUPTED);
	/* not whole groups (one digest of a group of four) */
	refs_put_le32(row + 0x14, 2);
	refs_put_le16(row + 0x0A, len - 8);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len - 8, &back),
			-REFS_EFSCORRUPTED);
	refs_put_le16(row + 0x0A, len);
	/*
	 * loaded into a map: the run is the count's clusters; unchanged (and
	 * in a clone) it is written back as it was, leftovers included; cut,
	 * each part is written exact
	 */
	refs_wext_init(&m, &g);
	KUNIT_ASSERT_EQ(test, refs_wext_load_row(&m, row, len), 0);
	KUNIT_ASSERT_EQ(test, m.n, 1);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 2);
	KUNIT_EXPECT_EQ(test, m.r[0].xlen, 4 * 8);
	KUNIT_EXPECT_MEMEQ(test, m.r[0].dig, dig, 2 * 4 * 8);
	{
		struct refs_wext_map cm;
		struct refs_wext *dr = NULL;
		u8 out[sizeof(row)];
		u32 olen, nd = 0;

		KUNIT_ASSERT_EQ(test, refs_wext_clone(&cm, &m), 0);
		KUNIT_ASSERT_EQ(test, refs_wext_row_build(&g, &cm.r[0], out,
							  sizeof(out), &olen),
				0);
		KUNIT_EXPECT_EQ(test, olen, len);
		KUNIT_EXPECT_MEMEQ(test, out, row, len);
		refs_wext_free(&cm);
		/* VCN 11 cut away: VCN 10 alone, digest group 0, exact */
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 11, 1, NULL, 0, &dr,
							&nd), 0);
		refs_wext_free_runs(dr, nd);
		KUNIT_ASSERT_EQ(test, m.n, 1);
		KUNIT_EXPECT_EQ(test, m.r[0].xlen, 0);
		KUNIT_ASSERT_EQ(test, refs_wext_row_build(&g, &m.r[0], out,
							  sizeof(out), &olen),
				0);
		KUNIT_EXPECT_EQ(test, olen, 0x18 + 4 * 8);
		KUNIT_EXPECT_MEMEQ(test, out + 0x18, dig, 4 * 8);
	}
	refs_wext_free(&m);
	/* back to three clusters, the whole row again */
	refs_put_le32(row + 0x14, 3);
	refs_put_le16(row + 0x0A, 0x18 + 3 * 4 * 8);
	memcpy(row + 0x18, dig, sizeof(dig));
	len = 0x18 + 3 * 4 * 8;
	/* zero clusters, a run past the end of the VCN space */
	refs_put_le32(row + 0x14, 0);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-REFS_EFSCORRUPTED);
	refs_put_le32(row + 0x14, 3);
	refs_put_le64(row + 0x0C, U64_MAX - 1);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-REFS_EFSCORRUPTED);
	refs_put_le64(row + 0x0C, 10);
	/* flags the writer does not edit: 0x150 on 3.14, snapshots, 0x200 */
	refs_put_le16(row + 0x08, 0x150);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-EOPNOTSUPP);
	refs_put_le16(row + 0x08, 0x58);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-EOPNOTSUPP);
	refs_put_le16(row + 0x08, 0x250);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-EOPNOTSUPP);
	/* a zeroed row keeps its digests (0xC0, F-WR-135) */
	refs_put_le16(row + 0x08, 0xC0);
	KUNIT_ASSERT_EQ(test, refs_wext_row_parse(&g, row, len, &back), 0);
	KUNIT_EXPECT_EQ(test, back.flags, 0xC0);
	KUNIT_EXPECT_MEMEQ(test, back.dig, dig, 3 * 4 * 8);
	KUNIT_EXPECT_EQ(test, refs_wext_row_len(&g, &back), len);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, 0x18, &back),
			-REFS_EFSCORRUPTED);
	/* not beside 0x150 (no fact), not in a layered map */
	g.csum_flag = 0x150;
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-EOPNOTSUPP);
	g.csum_flag = 0xD0;
	g.layered = 1;
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-EOPNOTSUPP);
	g.layered = 0;
	/* a plain row with digests behind it */
	refs_put_le16(row + 0x08, 0x50);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-REFS_EFSCORRUPTED);
	/* loading: order and overlap */
	refs_wext_init(&m, &g);
	e.flags = 0x50;
	e.dig = NULL;
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	e.vcn = 12;
	KUNIT_EXPECT_EQ(test, refs_wext_add(&m, &e), -REFS_EFSCORRUPTED);
	e.vcn = 5;
	KUNIT_EXPECT_EQ(test, refs_wext_add(&m, &e), -REFS_EFSCORRUPTED);
	e.vcn = 13;
	e.flags = 0xD0;
	KUNIT_EXPECT_EQ(test, refs_wext_add(&m, &e), -EINVAL);
	e.flags = 0x60;
	KUNIT_EXPECT_EQ(test, refs_wext_add(&m, &e), 0);
	KUNIT_EXPECT_EQ(test, m.n, 2);
	/* a replace may drop a 0x60 run whole, never cut it */
	KUNIT_EXPECT_EQ(test, refs_wext_replace(&m, 14, 1, NULL, 0, NULL, NULL),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, m.n, 2);
	KUNIT_EXPECT_EQ(test, refs_wext_replace(&m, 13, 3, NULL, 0, NULL, NULL),
			0);
	KUNIT_EXPECT_EQ(test, m.n, 1);
	/* new runs are never 0x60, never outside the range */
	e.vcn = 20;
	e.n = 2;
	KUNIT_EXPECT_EQ(test, refs_wext_replace(&m, 20, 2, &e, 1, NULL, NULL),
			-EINVAL);
	e.flags = 0x50;
	KUNIT_EXPECT_EQ(test, refs_wext_replace(&m, 20, 1, &e, 1, NULL, NULL),
			-EINVAL);
	refs_wext_free(&m);
}

/* --- the property test ------------------------------------------------- */

#define PV	192		/* clusters of the model */

struct pcl {
	u16 flags;		/* 0: hole */
	u64 vlcn;
	u8 dig[32];		/* units x digest of the cluster */
};

struct prop {
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct pcl c[PV];
	struct pcl old[PV];
	u64 rng;
	u32 cdig;		/* digest bytes per cluster */
	int mix;
};

static u64 prnd(struct prop *p)
{
	p->rng ^= p->rng << 13;
	p->rng ^= p->rng >> 7;
	p->rng ^= p->rng << 17;
	return p->rng;
}

static u16 pflags(struct prop *p)
{
	switch (p->mix) {
	case 0:
		return REFS_WEXT_WRITTEN;
	case 1:
		return prnd(p) & 1 ? REFS_WEXT_WRITTEN : REFS_WEXT_UNWRITTEN;
	default:
		return prnd(p) % 3 ? p->g.csum_flag :
		       (prnd(p) & 1 ? REFS_WEXT_WRITTEN : REFS_WEXT_UNWRITTEN);
	}
}

/* The map, cluster by cluster, against the model */
static void pcompare(struct kunit *test, struct prop *p)
{
	u32 i, k;
	u64 v = 0;

	KUNIT_ASSERT_EQ(test, refs_wext_check(&p->m, true), 0);
	for (i = 0; i < p->m.n; i++) {
		const struct refs_wext *e = &p->m.r[i];

		KUNIT_ASSERT_TRUE(test, e->vcn + e->n <= PV);
		for (; v < e->vcn; v++)
			KUNIT_ASSERT_EQ(test, p->c[v].flags, 0);
		for (k = 0; k < e->n; k++, v++) {
			KUNIT_ASSERT_EQ(test, p->c[v].flags, e->flags);
			KUNIT_ASSERT_EQ(test, p->c[v].vlcn, e->vlcn + k);
			if (e->dig)
				KUNIT_ASSERT_EQ(test, memcmp(p->c[v].dig,
							     e->dig + k * p->cdig,
							     p->cdig), 0);
		}
	}
	for (; v < PV; v++)
		KUNIT_ASSERT_EQ(test, p->c[v].flags, 0);
}

static void prop_one(struct kunit *test, struct prop *p, struct refs_wext *nr,
		     u8 *dig)
{
	struct refs_wext *drop = NULL;
	u64 vcn = prnd(p) % PV, n = 1 + prnd(p) % (PV - vcn), at, k;
	u32 nn = 0, nd = 0, i, used = 0;
	int ret;

	if (n > 24 && prnd(p) % 4)
		n = 1 + prnd(p) % 24;
	memcpy(p->old, p->c, sizeof(p->c));
	/* new pieces: holes and runs, sometimes following on from the last */
	for (at = vcn; at < vcn + n;) {
		u64 len = 1 + prnd(p) % (vcn + n - at);
		struct refs_wext *e = &nr[nn];

		if (len > 6 && prnd(p) % 2)
			len = 1 + prnd(p) % 6;
		if (prnd(p) % 4 == 0) {
			at += len;	/* a hole */
			continue;
		}
		e->vcn = at;
		e->n = (u32)len;
		e->flags = pflags(p);
		e->vlcn = nn && prnd(p) % 2 ? nr[nn - 1].vlcn + (at - nr[nn - 1].vcn) :
			  0x1000 + prnd(p) % 0x10000;
		e->dig = NULL;
		if (e->flags == p->g.csum_flag) {
			e->dig = dig + used;
			for (k = 0; k < len * p->cdig; k++)
				e->dig[k] = (u8)prnd(p);
			used += len * p->cdig;
		}
		nn++;
		at += len;
	}
	ret = refs_wext_replace(&p->m, vcn, n, nr, nn, &drop, &nd);
	KUNIT_ASSERT_EQ(test, ret, 0);
	/* the dropped parts are exactly the old clusters of the range */
	{
		u64 seen = 0;

		for (i = 0; i < nd; i++) {
			for (k = 0; k < drop[i].n; k++) {
				const struct pcl *o = &p->old[drop[i].vcn + k];

				KUNIT_ASSERT_TRUE(test, drop[i].vcn + k >= vcn &&
						  drop[i].vcn + k < vcn + n);
				KUNIT_ASSERT_EQ(test, o->flags, drop[i].flags);
				KUNIT_ASSERT_EQ(test, o->vlcn, drop[i].vlcn + k);
				if (drop[i].dig)
					KUNIT_ASSERT_EQ(test,
							memcmp(o->dig,
							       drop[i].dig + k * p->cdig,
							       p->cdig), 0);
				seen++;
			}
		}
		for (k = vcn; k < vcn + n; k++)
			if (p->old[k].flags)
				seen--;
		KUNIT_ASSERT_EQ(test, seen, 0);
	}
	refs_wext_free_runs(drop, nd);
	/* the model */
	for (k = vcn; k < vcn + n; k++)
		memset(&p->c[k], 0, sizeof(p->c[k]));
	for (i = 0; i < nn; i++)
		for (k = 0; k < nr[i].n; k++) {
			struct pcl *c = &p->c[nr[i].vcn + k];

			c->flags = nr[i].flags;
			c->vlcn = nr[i].vlcn + k;
			if (nr[i].dig)
				memcpy(c->dig, nr[i].dig + k * p->cdig, p->cdig);
		}
	pcompare(test, p);
}

#ifdef __KERNEL__
#define PROP_EDITS	4000
#else
#define PROP_EDITS	100000
#endif

/* T006: random edits per flag mix, at 4 KiB and 64 KiB */
static void wdata_replace_model(struct kunit *test)
{
	struct prop *p = kunit_kzalloc(test, sizeof(*p), GFP_KERNEL);
	struct refs_wext *nr = kunit_kzalloc(test, PV * sizeof(*nr), GFP_KERNEL);
	u8 *dig = kunit_kzalloc(test, PV * 32, GFP_KERNEL);
	u32 cs, i;

	KUNIT_ASSERT_TRUE(test, p && nr && dig);
	for (cs = 0; cs < 2; cs++) {
		for (p->mix = 0; p->mix < 3; p->mix++) {
			memset(p->c, 0, sizeof(p->c));
			geom_of(test, cs ? 14 : 7, cs ? 65536 : 4096, &p->g);
			p->cdig = p->g.units_per_cluster * p->g.dsize;
			refs_wext_init(&p->m, &p->g);
			p->rng = 0x9e3779b97f4a7c15ULL + cs * 3 + p->mix;
			for (i = 0; i < PROP_EDITS; i++)
				prop_one(test, p, nr, dig);
			refs_wext_free(&p->m);
		}
	}
}

/* Merging: a run written in pieces is one run (F-WR-054) */
static void wdata_merge(struct kunit *test)
{
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_wext e = {};
	u32 i;

	geom_of(test, 4, 4096, &g);
	refs_wext_init(&m, &g);
	for (i = 0; i < 100; i++) {
		e.vcn = i;
		e.vlcn = 0x5000 + i;
		e.n = 1;
		e.flags = REFS_WEXT_WRITTEN;
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, i, 1, &e, 1, NULL,
							NULL), 0);
	}
	KUNIT_EXPECT_EQ(test, m.n, 1);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 100);
	/* an unwritten range written in its middle: three runs (F-WR-058) */
	e.vcn = 0;
	e.vlcn = 0x5000;
	e.n = 100;
	e.flags = REFS_WEXT_UNWRITTEN;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 0, 100, &e, 1, NULL, NULL), 0);
	e.vcn = 40;
	e.vlcn = 0x5000 + 40;
	e.n = 10;
	e.flags = REFS_WEXT_WRITTEN;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 40, 10, &e, 1, NULL, NULL), 0);
	KUNIT_EXPECT_EQ(test, m.n, 3);
	KUNIT_EXPECT_EQ(test, m.r[1].flags, REFS_WEXT_WRITTEN);
	KUNIT_EXPECT_EQ(test, m.r[2].vlcn, 0x5000 + 50);
	refs_wext_free(&m);
}

/* --- the cap on checksummed runs (REFS_WEXT_CSUM_ROW_DIG_MAX) ---------- */

/*
 * Byte @j of the digest group of cluster @vcn (@j counts across its units:
 * unit j / dsize): every byte differs with the VCN, the unit and the byte
 */
static u8 cap_byte(u64 vcn, u32 j)
{
	return (u8)(vcn * 131 + (vcn >> 8) * 7 + j * 29 + 0x5A);
}

/* Digests of clusters [@vcn, @vcn + @n), every byte cap_byte() */
static u8 *cap_digs(struct kunit *test, const struct refs_wext_geom *g,
		    u64 vcn, u32 n)
{
	u32 dl = g->units_per_cluster * g->dsize, k, j;
	u8 *d = kunit_kzalloc(test, (size_t)n * dl, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, d);
	for (k = 0; k < n; k++)
		for (j = 0; j < dl; j++)
			d[(size_t)k * dl + j] = cap_byte(vcn + k, j);
	return d;
}

/*
 * Every run within the cap, its row exact, every digest group the one of
 * its own cluster, the runs one after the other from VCN 0; @lens the
 * expected counts
 */
static void cap_expect(struct kunit *test, const struct refs_wext_map *m,
		       const u32 *lens, u32 nlens)
{
	u32 dl = m->g.units_per_cluster * m->g.dsize, i, k, j;
	u64 at = 0;

	KUNIT_ASSERT_EQ(test, m->n, nlens);
	KUNIT_EXPECT_EQ(test, refs_wext_check(m, true), 0);
	for (i = 0; i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];

		KUNIT_EXPECT_EQ(test, e->vcn, at);
		KUNIT_EXPECT_EQ(test, e->n, lens[i]);
		KUNIT_EXPECT_LE(test, (u64)e->n * dl,
				(u64)REFS_WEXT_CSUM_ROW_DIG_MAX);
		KUNIT_EXPECT_EQ(test, refs_wext_row_len(&m->g, e),
				REFS_WEXT_ROW_LEN + e->n * dl);
		KUNIT_ASSERT_NOT_NULL(test, e->dig);
		/* every byte of every unit (units 1 to 3 at 64 KiB too) */
		for (k = 0; k < e->n; k++)
			for (j = 0; j < dl; j++)
				if (e->dig[(size_t)k * dl + j] !=
				    cap_byte(e->vcn + k, j)) {
					/* the first wrong byte only */
					KUNIT_EXPECT_EQ(test, e->vcn + k, 0);
					KUNIT_EXPECT_EQ(test, j, U32_MAX);
					return;
				}
		at += e->n;
	}
}

static void wdata_csum_cap(struct kunit *test)
{
	static const u32 one[] = { 768 }, two[] = { 768, 1 };
	static const u32 big[] = { 768, 768, 464 }, mid[] = { 768, 232 };
	static const u32 l64[] = { 96, 96, 8 }, win[] = { 768, 256 };
	static const u32 cow[] = { 768, 232, 1, 535, 464 };
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_wext e = {};
	u32 i;

	/* 4 KiB, CRC32C: 4 bytes a cluster, 768 clusters a row */
	geom_of(test, 4, 4096, &g);
	KUNIT_ASSERT_EQ(test, g.units_per_cluster * g.dsize, 4);
	refs_wext_init(&m, &g);
	/* contiguous one-cluster writes merge up to the cap, not past it */
	for (i = 0; i < 769; i++) {
		e.vcn = i;
		e.vlcn = 0x9000 + i;
		e.n = 1;
		e.flags = g.csum_flag;
		e.dig = cap_digs(test, &g, i, 1);
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, i, 1, &e, 1, NULL,
							NULL), 0);
		if (i == 767)
			cap_expect(test, &m, one, ARRAY_SIZE(one));
	}
	cap_expect(test, &m, two, ARRAY_SIZE(two));
	for (; i < 2000; i++) {
		e.vcn = i;
		e.vlcn = 0x9000 + i;
		e.dig = cap_digs(test, &g, i, 1);
		KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, i, 1, &e, 1, NULL,
							NULL), 0);
	}
	cap_expect(test, &m, big, ARRAY_SIZE(big));
	refs_wext_free(&m);

	/* one big new run is cut at the cap, each piece its own digests */
	refs_wext_init(&m, &g);
	e.vcn = 0;
	e.vlcn = 0x20000;
	e.n = 2000;
	e.dig = cap_digs(test, &g, 0, 2000);
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 0, 2000, &e, 1, NULL, NULL),
			0);
	cap_expect(test, &m, big, ARRAY_SIZE(big));
	KUNIT_EXPECT_EQ(test, m.r[1].vlcn, 0x20000 + 768);
	KUNIT_EXPECT_EQ(test, m.r[2].vlcn, 0x20000 + 1536);
	/*
	 * a copy on write of one cluster in the middle: no row over the cap,
	 * the pieces keep their own digests, the right part of the cut run
	 * its own place
	 */
	e.vcn = 1000;
	e.vlcn = 0x40000;
	e.n = 1;
	e.dig = cap_digs(test, &g, 1000, 1);
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 1000, 1, &e, 1, NULL, NULL),
			0);
	cap_expect(test, &m, cow, ARRAY_SIZE(cow));
	KUNIT_EXPECT_EQ(test, m.r[0].vlcn, 0x20000);
	KUNIT_EXPECT_EQ(test, m.r[1].vlcn, 0x20000 + 768);
	KUNIT_EXPECT_EQ(test, m.r[2].vlcn, 0x40000);
	KUNIT_EXPECT_EQ(test, m.r[3].vlcn, 0x20000 + 1001);
	KUNIT_EXPECT_EQ(test, m.r[4].vlcn, 0x20000 + 1536);
	refs_wext_free(&m);

	/* a longer loaded run cut by a replace: its edge parts are capped */
	refs_wext_init(&m, &g);
	e.vcn = 0;
	e.vlcn = 0x50000;
	e.n = 2000;
	e.dig = cap_digs(test, &g, 0, 2000);
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 1000, 1000, NULL, 0, NULL,
						NULL), 0);
	cap_expect(test, &m, mid, ARRAY_SIZE(mid));
	refs_wext_free(&m);

	/* in place switch: a 1,024-cluster run becomes 0+768, 768+256 */
	refs_wext_init(&m, &g);
	e.vcn = 0;
	e.vlcn = 0x60000;
	e.n = 1024;
	e.dig = cap_digs(test, &g, 0, 1024);
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	KUNIT_ASSERT_EQ(test, refs_wext_cut_csum(&m), 0);
	cap_expect(test, &m, win, ARRAY_SIZE(win));
	/* and back: the plain pieces join into one run (F-WR-054) */
	for (i = 0; i < m.n; i++) {
		refs_free(m.r[i].dig);
		m.r[i].dig = NULL;
		m.r[i].flags = REFS_WEXT_WRITTEN;
	}
	KUNIT_ASSERT_EQ(test, refs_wext_cut_csum(&m), 0);
	KUNIT_ASSERT_EQ(test, m.n, 1);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 1024);
	KUNIT_EXPECT_EQ(test, refs_wext_check(&m, true), 0);
	refs_wext_free(&m);

	/* plain runs have no cap */
	refs_wext_init(&m, &g);
	e.vcn = 0;
	e.vlcn = 0x70000;
	e.n = 30000;
	e.flags = REFS_WEXT_WRITTEN;
	e.dig = NULL;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 0, 30000, &e, 1, NULL,
						NULL), 0);
	KUNIT_ASSERT_EQ(test, m.n, 1);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 30000);
	refs_wext_free(&m);

	/* 64 KiB, CRC64 per 16 KiB unit: 32 bytes a cluster, 96 a row */
	geom_of(test, 7, 65536, &g);
	KUNIT_ASSERT_EQ(test, g.units_per_cluster * g.dsize, 32);
	refs_wext_init(&m, &g);
	e.vcn = 0;
	e.vlcn = 0x1000;
	e.n = 200;
	e.flags = g.csum_flag;
	e.dig = cap_digs(test, &g, 0, 200);
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 0, 200, &e, 1, NULL, NULL),
			0);
	cap_expect(test, &m, l64, ARRAY_SIZE(l64));
	refs_wext_free(&m);
}

/*
 * No run is merged across the virtual window of a container (2 * clusters
 * per container, refs_vlcn_map()): neighbours in two containers stay two
 * runs, neighbours inside one window join (F-WR-054)
 */
static void wdata_merge_window(struct kunit *test)
{
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_wext e = {};

	geom_of(test, 14, 4096, &g);
	g.cpc = 0x100;
	refs_wext_init(&m, &g);
	e.vcn = 0;
	e.vlcn = 0x1F0;
	e.n = 0x10;
	e.flags = REFS_WEXT_WRITTEN;
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	/* the next container's window starts at 0x200 */
	e.vcn = 0x10;
	e.vlcn = 0x200;
	e.n = 4;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 0x10, 4, &e, 1, NULL, NULL),
			0);
	KUNIT_EXPECT_EQ(test, m.n, 2);
	/* inside the window: one run */
	e.vcn = 0x14;
	e.vlcn = 0x204;
	e.n = 4;
	KUNIT_ASSERT_EQ(test, refs_wext_replace(&m, 0x14, 4, &e, 1, NULL, NULL),
			0);
	KUNIT_ASSERT_EQ(test, m.n, 2);
	KUNIT_EXPECT_EQ(test, m.r[1].n, 8);
	refs_wext_free(&m);
}

/* --- the plain write paths against a byte model (T010 to T015, T036) --- */

#define DM_MAX		(40 * 4096)

static u32 used_clusters(const struct wfx *w)
{
	u32 r, n = 0;
	u64 l;

	for (r = 0; r < w->al.nar; r++)
		for (l = w->al.start[r]; l < w->al.end[r]; l++)
			n += w->al.cur.used[l];
	return n;
}

static void dm_check(struct kunit *test, struct wfx *w,
		     struct refs_wdata_ctx *c, const u8 *model, u8 *back,
		     u32 base_used)
{
	u32 i, mapped = 0;

	KUNIT_ASSERT_EQ(test, refs_wext_check(c->m, true), 0);
	if (c->size)
		KUNIT_ASSERT_EQ(test, refs_wdata_read(c, 0, back, (u32)c->size),
				0);
	KUNIT_ASSERT_EQ(test, memcmp(back, model, c->size), 0);
	for (i = 0; i < c->m->n; i++) {
		mapped += c->m->r[i].n;
		/* no run past the last cluster of the size */
		KUNIT_ASSERT_TRUE(test, (c->m->r[i].vcn + c->m->r[i].n) * 4096 <
				  c->size + 4096);
	}
	/* every cluster the map names is taken, nothing else (leak check) */
	KUNIT_ASSERT_EQ(test, used_clusters(w) - base_used, mapped);
}

/*
 * 2.4, F-WR-075: integrity on keeps every run in place, written runs get
 * 0xD0 and the digests of their clusters, 0x40 runs stay (F-WR-048); a
 * write then copies on write; off goes back to 0x50 without digests
 */
static void wdata_integ_switch(struct kunit *test, struct wfx *w,
			       struct refs_wdata_ctx *c, u8 *model, u8 *back,
			       u8 *buf, u32 base_used)
{
	struct refs_wext_map before;
	u32 i, k, cdig = c->m->g.units_per_cluster * c->m->g.dsize;

	KUNIT_ASSERT_EQ(test, refs_wext_clone(&before, c->m), 0);
	KUNIT_ASSERT_EQ(test, refs_wdata_integrity(c, true), 0);
	KUNIT_EXPECT_TRUE(test, c->integrity);
	KUNIT_ASSERT_EQ(test, c->m->n, before.n);
	for (i = 0; i < c->m->n; i++) {
		const struct refs_wext *e = &c->m->r[i];

		KUNIT_EXPECT_EQ(test, e->vlcn, before.r[i].vlcn);
		KUNIT_EXPECT_EQ(test, e->n, before.r[i].n);
		if (before.r[i].flags == REFS_WEXT_UNWRITTEN) {
			KUNIT_EXPECT_EQ(test, e->flags, REFS_WEXT_UNWRITTEN);
			KUNIT_EXPECT_TRUE(test, !e->dig);
			continue;
		}
		KUNIT_EXPECT_EQ(test, e->flags, 0xD0);
		KUNIT_ASSERT_TRUE(test, e->dig);
		for (k = 0; k < e->n; k++) {
			u64 vcn = e->vcn + k;

			if ((vcn + 1) * 4096 > c->size)
				break;
			KUNIT_ASSERT_EQ(test, refs_wdata_read(c, vcn * 4096, back,
							      4096), 0);
			KUNIT_EXPECT_EQ(test, refs_wintg_verify(&c->m->g, back, 1,
								e->dig + k * cdig),
					0);
		}
	}
	/* a second on: the runs are checksummed already */
	KUNIT_EXPECT_EQ(test, refs_wdata_integrity(c, true), -EOPNOTSUPP);
	dm_check(test, w, c, model, back, base_used);
	/* a write into the integrity file: copy on write (F-WR-048) */
	if (c->size) {
		memset(buf, 0x5A, 10);
		KUNIT_ASSERT_EQ(test, refs_wdata_write(c, 0, buf, 10), 0);
		memcpy(model, buf, 10);
		wfx_alloc_ops.durable(&w->al, 0);
		wfx_alloc_ops.durable(&w->al, 0);
		dm_check(test, w, c, model, back, base_used);
	}
	KUNIT_ASSERT_EQ(test, refs_wdata_integrity(c, false), 0);
	KUNIT_EXPECT_FALSE(test, c->integrity);
	for (i = 0; i < c->m->n; i++) {
		KUNIT_EXPECT_NE(test, c->m->r[i].flags, 0xD0);
		KUNIT_EXPECT_TRUE(test, !c->m->r[i].dig);
	}
	dm_check(test, w, c, model, back, base_used);
	refs_wext_free(&before);
}

static void wdata_paths_model(struct kunit *test)
{
	u32 switched = 0;
	int l;

	for (l = 0; l < 3; l++) {
		struct wfx *w = wfx_make(test, l);
		struct refs_wext_map m;
		struct refs_wext_geom g;
		struct refs_wdata_ctx c = {};
		u8 *model = kunit_kzalloc(test, DM_MAX, GFP_KERNEL);
		u8 *back = kunit_kzalloc(test, DM_MAX, GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 3 * 4096, GFP_KERNEL);
		u64 rng = 0x2545F4914F6CDD1DULL + l;
		u32 base_used, step, k, writes = 0, maxsize = 0, punches = 0;

		KUNIT_ASSERT_TRUE(test, model && back && buf);
		wfx_mem(w);
		wfx_open(w);
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
		refs_wext_init(&m, &g);
		c.dev = w->mem;
		c.v = &w->vol->vbr;
		c.cmap = &w->vol->cmap;
		c.al = &wfx_alloc_ops;
		c.al_ctx = &w->al;
		c.m = &m;
		c.sparse = l == 2;
		base_used = used_clusters(w);
		for (step = 0; step < 600; step++) {
			u32 op, len;
			u64 off;

			rng ^= rng << 13;
			rng ^= rng >> 7;
			rng ^= rng << 17;
			op = rng % 8;
			if (op < 5) {
				off = (rng >> 8) % (c.size + 3 * 4096 + 1);
				len = 1 + (u32)((rng >> 24) % (3 * 4096));
				if (off + len > DM_MAX)
					continue;
				for (k = 0; k < len; k++)
					buf[k] = (u8)(rng >> (k % 40)) + k;
				KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, off, buf,
								       len), 0);
				memcpy(model + off, buf, len);
				writes++;
			} else if (op < 6) {
				off = c.size + (rng >> 8) % (4 * 4096);
				if (off > DM_MAX)
					continue;
				KUNIT_ASSERT_EQ(test, refs_wdata_extend(&c, off), 0);
			} else if (op == 7 && c.size) {
				/*
				 * zeroing (F-WR-031, F-WR-075, F-WR-135): holes,
				 * or 0x40 rows at the same LCNs when not sparse
				 */
				off = (rng >> 8) % c.size;
				len = 1 + (u32)((rng >> 24) % (6 * 4096));
				KUNIT_ASSERT_EQ(test, refs_wdata_punch(&c, off, len),
						0);
				if (off + len > c.size)
					len = (u32)(c.size - off);
				memset(model + off, 0, len);
				punches++;
			} else {
				off = c.size ? (rng >> 8) % (c.size + 1) : 0;
				KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, off),
						0);
				memset(model + off, 0, DM_MAX - off);
			}
			dm_check(test, w, &c, model, back, base_used);
			if (c.size > maxsize)
				maxsize = (u32)c.size;
			/* checkpoints: the hold is released (F-WR-051) */
			if (step % 16 == 15) {
				wfx_alloc_ops.durable(&w->al, 0);
				wfx_alloc_ops.durable(&w->al, 0);
			}
		}
		KUNIT_EXPECT_GT(test, writes, 250);
		KUNIT_EXPECT_GT(test, punches, 20);
		KUNIT_EXPECT_GT(test, maxsize, 8 * 4096);
		/* the writes merged runs where they followed on (F-WR-054) */
		KUNIT_EXPECT_LT(test, m.n, 200);
		if (!c.sparse && g.csum_flag == 0xD0) {
			wdata_integ_switch(test, w, &c, model, back, buf,
					   base_used);
			switched++;
		}
		/* plain rows in an integrity file: refused (F-WR-048 (5)) */
		c.integrity = true;
		if (c.size > 4096 && m.n && m.r[0].flags == REFS_WEXT_WRITTEN) {
			KUNIT_EXPECT_EQ(test, refs_wdata_punch(&c, 0, 1),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, refs_wdata_write(&c, 0, buf, 10),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, refs_wdata_extend(&c, c.size + 1),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, refs_wdata_truncate(&c, 1),
					-EOPNOTSUPP);
		}
		refs_wext_free(&m);
		wfx_free(w);
	}
	/* the integrity switch ran on the plain files (2.4) */
	KUNIT_EXPECT_GT(test, switched, 0);
}

/* F-WR-058: a write into an unwritten range splits it in three */
static void wdata_unwritten_split(struct kunit *test)
{
	struct wfx *w = wfx_make(test, 1);
	struct refs_wext_map m;
	struct refs_wext_geom g;
	struct refs_wdata_ctx c = {};
	u8 b[100];

	wfx_mem(w);
	wfx_open(w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
	refs_wext_init(&m, &g);
	c.dev = w->mem;
	c.v = &w->vol->vbr;
	c.cmap = &w->vol->cmap;
	c.al = &wfx_alloc_ops;
	c.al_ctx = &w->al;
	c.m = &m;
	KUNIT_ASSERT_EQ(test, refs_wdata_extend(&c, 16 * 4096), 0);
	KUNIT_ASSERT_EQ(test, m.n, 1);
	KUNIT_EXPECT_EQ(test, m.r[0].flags, REFS_WEXT_UNWRITTEN);
	memset(b, 0x5A, sizeof(b));
	KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, 8 * 4096 + 7, b, sizeof(b)),
			0);
	KUNIT_ASSERT_EQ(test, m.n, 3);
	KUNIT_EXPECT_EQ(test, m.r[1].flags, REFS_WEXT_WRITTEN);
	KUNIT_EXPECT_EQ(test, m.r[1].vcn, 8);
	KUNIT_EXPECT_EQ(test, m.r[1].n, 1);
	/* the rest of the written cluster reads as zeros, the data back */
	{
		u8 *r = kunit_kzalloc(test, 4096, GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, r);
		KUNIT_ASSERT_EQ(test, refs_wdata_read(&c, 8 * 4096, r, 4096), 0);
		KUNIT_EXPECT_EQ(test, r[0], 0);
		KUNIT_EXPECT_EQ(test, r[7], 0x5A);
		KUNIT_EXPECT_EQ(test, r[107], 0);
	}
	/* a write past the end of a 100-byte file at 10 clusters (FR-015) */
	KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, 100), 0);
	KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, 10 * 4096, b, sizeof(b)), 0);
	KUNIT_EXPECT_EQ(test, c.size, 10 * 4096 + 100);
	refs_wext_free(&m);
	wfx_free(w);
}

/* wfx_alloc_ops counting what comes back (wdata_free_whole_runs()) */
static struct {
	u32 calls;
	u32 clusters;
} fw;

static int fw_free_at(void *ctx, enum refs_walloc_kind k, u64 lcn, u32 n,
		      struct refs_w1x_own *own)
{
	fw.calls++;
	fw.clusters += n;
	return wfx_alloc_ops.free_at(ctx, k, lcn, n, own);
}

/*
 * A truncate gives a run's clusters back in one call, not one by one: a
 * deleted file of 1 GiB took 260,000 calls and 19 s with refs-fuse
 */
static void wdata_free_whole_runs(struct kunit *test)
{
	struct refs_walloc_ops ops = wfx_alloc_ops;
	struct wfx *w = wfx_make(test, 1);
	struct refs_wdata_ctx c = {};
	struct refs_wext_geom g;
	struct refs_wext_map m;
	u32 base;
	u8 b = 1;

	ops.free_at = fw_free_at;
	memset(&fw, 0, sizeof(fw));
	wfx_mem(w);
	wfx_open(w);
	base = used_clusters(w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
	refs_wext_init(&m, &g);
	c.dev = w->mem;
	c.v = &w->vol->vbr;
	c.cmap = &w->vol->cmap;
	c.al = &ops;
	c.al_ctx = &w->al;
	c.m = &m;
	KUNIT_ASSERT_EQ(test, refs_wdata_extend(&c, 16 * 4096), 0);
	KUNIT_ASSERT_EQ(test, m.n, 1);
	KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, 12 * 4096), 0);
	KUNIT_EXPECT_EQ(test, fw.calls, 1);
	KUNIT_EXPECT_EQ(test, fw.clusters, 4);
	/* a written cluster splits the run: a call for each of the three */
	KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, 8 * 4096, &b, 1), 0);
	KUNIT_ASSERT_EQ(test, m.n, 3);
	KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, 0), 0);
	KUNIT_EXPECT_EQ(test, fw.calls, 4);
	KUNIT_EXPECT_EQ(test, fw.clusters, 16);
	KUNIT_EXPECT_EQ(test, used_clusters(w), base);
	refs_wext_free(&m);
	wfx_free(w);
}

/*
 * A raw EFS restore cluster by cluster (refs_wdata_efs_mask(), F-FEAT-072
 * F-9, F-11): a 0x40 row per cluster without data, the clusters holding
 * data of one chunk in one 0x850 row (VCN 0 apart, after the rest), the
 * size the one given; a present bit past the covered clusters is refused;
 * a short last chunk maps only its clusters
 */
static void wdata_efs_sparse(struct kunit *test)
{
	struct wfx *w = wfx_make(test, 1);
	struct refs_wext_map m;
	struct refs_wext_geom g;
	struct refs_wdata_ctx c = {};
	u8 *b = kunit_kzalloc(test, 3 * 4096, GFP_KERNEL);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, b);
	wfx_mem(w);
	wfx_open(w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
	KUNIT_ASSERT_EQ(test, w->vol->vbr.cluster_size, 4096U);
	g.efs = 1;
	refs_wext_init(&m, &g);
	c.dev = w->mem;
	c.v = &w->vol->vbr;
	c.cmap = &w->vol->cmap;
	c.al = &wfx_alloc_ops;
	c.al_ctx = &w->al;
	c.m = &m;
	memset(b, 0xC3, 3 * 4096);
	/* not a chunk's offset, data missing, not at the mapped end */
	KUNIT_EXPECT_EQ(test, refs_wdata_efs_mask(&c, 4096, 0x7, b, 65536),
			-EINVAL);
	c.sparse = true;
	KUNIT_EXPECT_EQ(test, refs_wdata_efs_mask(&c, 0, 0x7, NULL, 65536),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wdata_efs_mask(&c, 65536, 0, NULL, 131072),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wdata_efs_mask(&c, 0, 0x7, b, 4096 * 2),
			-EINVAL);
	/* clusters 0 to 2 hold data, 3 to 15 are holes */
	KUNIT_ASSERT_EQ(test, refs_wdata_efs_mask(&c, 0, 0x7, b, 65536), 0);
	KUNIT_EXPECT_EQ(test, c.size, 65536ULL);
	KUNIT_ASSERT_EQ(test, m.n, 15U);
	KUNIT_EXPECT_EQ(test, m.r[0].vcn, 0ULL);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 1U);
	KUNIT_EXPECT_EQ(test, m.r[0].flags, REFS_WEXT_EFS);
	KUNIT_EXPECT_EQ(test, m.r[1].vcn, 1ULL);
	KUNIT_EXPECT_EQ(test, m.r[1].n, 2U);
	KUNIT_EXPECT_EQ(test, m.r[1].flags, REFS_WEXT_EFS);
	KUNIT_EXPECT_EQ(test, m.r[0].vlcn, m.r[1].vlcn + 2);
	for (i = 2; i < 15; i++) {
		KUNIT_EXPECT_EQ(test, m.r[i].vcn, (u64)i + 1);
		KUNIT_EXPECT_EQ(test, m.r[i].n, 1U);
		KUNIT_EXPECT_EQ(test, m.r[i].flags, REFS_WEXT_UNWRITTEN);
	}
	/* a hole chunk: 16 rows of 0x40 */
	KUNIT_ASSERT_EQ(test, refs_wdata_efs_mask(&c, 65536, 0, NULL, 131072),
			0);
	KUNIT_EXPECT_EQ(test, m.n, 31U);
	KUNIT_EXPECT_EQ(test, c.size, 131072ULL);
	/* a chunk with data in clusters 15 and 0 of it */
	KUNIT_ASSERT_EQ(test, refs_wdata_efs_mask(&c, 131072, 0x8001, b,
						  196608), 0);
	KUNIT_EXPECT_EQ(test, m.n, 47U);
	KUNIT_EXPECT_EQ(test, m.r[31].flags, REFS_WEXT_EFS);
	KUNIT_EXPECT_EQ(test, m.r[46].flags, REFS_WEXT_EFS);
	KUNIT_EXPECT_EQ(test, m.r[46].vcn, 47ULL);
	/* a last chunk of 4,464 bytes: two clusters, the second unwritten */
	KUNIT_EXPECT_EQ(test, refs_wdata_efs_mask(&c, 196608, 0x4, b,
						  196608 + 4464), -EINVAL);
	KUNIT_ASSERT_EQ(test, refs_wdata_efs_mask(&c, 196608, 0x1, b,
						  196608 + 4464), 0);
	KUNIT_EXPECT_EQ(test, m.n, 49U);
	KUNIT_EXPECT_EQ(test, m.r[47].flags, REFS_WEXT_EFS);
	KUNIT_EXPECT_EQ(test, m.r[48].flags, REFS_WEXT_UNWRITTEN);
	KUNIT_EXPECT_EQ(test, m.r[48].vcn, 49ULL);
	KUNIT_EXPECT_EQ(test, c.size, 196608ULL + 4464);
	refs_wext_free(&m);
	wfx_free(w);
}

/*
 * The same for a file that is not sparse (F-FEAT-072 F-13): every cluster
 * without data an 0x840 row of its own, the data in 0x850 rows
 */
static void wdata_efs_unwritten(struct kunit *test)
{
	struct wfx *w = wfx_make(test, 1);
	struct refs_wext_map m;
	struct refs_wext_geom g;
	struct refs_wdata_ctx c = {};
	u8 *b = kunit_kzalloc(test, 2 * 4096, GFP_KERNEL);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, b);
	wfx_mem(w);
	wfx_open(w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
	KUNIT_ASSERT_EQ(test, w->vol->vbr.cluster_size, 4096U);
	g.efs = 1;
	refs_wext_init(&m, &g);
	c.dev = w->mem;
	c.v = &w->vol->vbr;
	c.cmap = &w->vol->cmap;
	c.al = &wfx_alloc_ops;
	c.al_ctx = &w->al;
	c.m = &m;
	memset(b, 0xC3, 2 * 4096);
	/* clusters 0 and 1 hold data, 2 to 15 are unwritten */
	KUNIT_ASSERT_EQ(test, refs_wdata_efs_mask(&c, 0, 0x3, b, 65536), 0);
	KUNIT_ASSERT_EQ(test, m.n, 16U);
	KUNIT_EXPECT_EQ(test, m.r[0].flags, REFS_WEXT_EFS);
	KUNIT_EXPECT_EQ(test, m.r[1].vcn, 1ULL);
	KUNIT_EXPECT_EQ(test, m.r[1].flags, REFS_WEXT_EFS);
	for (i = 2; i < 16; i++) {
		KUNIT_EXPECT_EQ(test, m.r[i].vcn, (u64)i);
		KUNIT_EXPECT_EQ(test, m.r[i].n, 1U);
		KUNIT_EXPECT_EQ(test, m.r[i].flags, REFS_WEXT_EFS_UNWR);
	}
	/* a chunk without data: 16 rows of 0x840 */
	KUNIT_ASSERT_EQ(test, refs_wdata_efs_mask(&c, 65536, 0, NULL, 131072),
			0);
	KUNIT_ASSERT_EQ(test, m.n, 32U);
	for (i = 16; i < 32; i++)
		KUNIT_EXPECT_EQ(test, m.r[i].flags, REFS_WEXT_EFS_UNWR);
	KUNIT_EXPECT_EQ(test, c.size, 131072ULL);
	refs_wext_free(&m);
	wfx_free(w);
}

/*
 * Spec 054 T009: a raw EFS restore's clusters (refs_wdata_efs()): whole
 * clusters as 0x850 rows in an efs map only, never in a plain map, and
 * an efs map takes no other row flags
 */
static void wdata_efs(struct kunit *test)
{
	struct wfx *w = wfx_make(test, 1);
	struct refs_wext_map m;
	struct refs_wext_geom g;
	struct refs_wdata_ctx c = {};
	struct refs_wext e = {};
	u8 row[0x18];
	u32 len;
	u8 *b = kunit_kzalloc(test, 3 * 4096, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, b);
	wfx_mem(w);
	wfx_open(w);
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
	refs_wext_init(&m, &g);
	c.dev = w->mem;
	c.v = &w->vol->vbr;
	c.cmap = &w->vol->cmap;
	c.al = &wfx_alloc_ops;
	c.al_ctx = &w->al;
	c.m = &m;
	memset(b, 0xC3, 3 * 4096);
	/* a plain map refuses */
	KUNIT_EXPECT_EQ(test, refs_wdata_efs(&c, 0, b, 3, 10004), -EINVAL);
	refs_wext_free(&m);
	g.efs = 1;
	refs_wext_init(&m, &g);
	/* the size must end in the last cluster */
	KUNIT_EXPECT_EQ(test, refs_wdata_efs(&c, 0, b, 3, 3 * 4096 + 1),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wdata_efs(&c, 0, b, 3, 2 * 4096), -EINVAL);
	KUNIT_ASSERT_EQ(test, refs_wdata_efs(&c, 0, b, 3, 10004), 0);
	KUNIT_EXPECT_EQ(test, c.size, 10004);
	/* F-FEAT-072 F-9: VCN 0 a row of its own, after the chunk's rest */
	KUNIT_ASSERT_EQ(test, m.n, 2);
	KUNIT_EXPECT_EQ(test, m.r[0].flags, REFS_WEXT_EFS);
	KUNIT_EXPECT_EQ(test, m.r[0].vcn, 0);
	KUNIT_EXPECT_EQ(test, m.r[0].n, 1);
	KUNIT_EXPECT_EQ(test, m.r[1].vcn, 1);
	KUNIT_EXPECT_EQ(test, m.r[1].n, 2);
	KUNIT_EXPECT_EQ(test, m.r[0].vlcn, m.r[1].vlcn + 2);
	/* the next chunk follows on but stays a row of its own */
	KUNIT_ASSERT_EQ(test, refs_wdata_efs(&c, 3 * 4096, b, 2, 5 * 4096), 0);
	KUNIT_ASSERT_EQ(test, m.n, 3);
	KUNIT_EXPECT_EQ(test, m.r[2].vcn, 3);
	KUNIT_EXPECT_EQ(test, m.r[2].n, 2);
	KUNIT_EXPECT_EQ(test, m.r[2].vlcn, m.r[0].vlcn + 1);
	/* a chunk that starts before the mapped end, a sparse file */
	KUNIT_EXPECT_EQ(test, refs_wdata_efs(&c, 2 * 4096, b, 1, 3 * 4096),
			-EINVAL);
	c.sparse = true;
	KUNIT_EXPECT_EQ(test, refs_wdata_efs(&c, 3 * 4096, b, 1, 4 * 4096),
			-EOPNOTSUPP);
	c.sparse = false;
	/* the cluster form starts at a chunk boundary only */
	KUNIT_EXPECT_EQ(test, refs_wdata_efs_mask(&c, 5 * 4096, 1, b,
						  6 * 4096), -EINVAL);
	/* rows: 0x850 builds in the efs map, 0x50 does not */
	e.vcn = 0;
	e.vlcn = 0x1000;
	e.n = 1;
	e.flags = REFS_WEXT_EFS;
	KUNIT_EXPECT_EQ(test, refs_wext_row_build(&m.g, &e, row, sizeof(row),
						  &len), 0);
	e.flags = REFS_WEXT_WRITTEN;
	KUNIT_EXPECT_EQ(test, refs_wext_row_build(&m.g, &e, row, sizeof(row),
						  &len), -EINVAL);
	g.efs = 0;
	e.flags = REFS_WEXT_EFS;
	KUNIT_EXPECT_EQ(test, refs_wext_row_build(&g, &e, row, sizeof(row),
						  &len), -EINVAL);
	refs_wext_free(&m);
	wfx_free(w);
}

/* The length of a 3.14 file record holding @rows (F-WR-095: fit to size) */
static u32 rec_len(struct kunit *test, const struct refs_vbr *v,
		   const struct refs_row *rows, u32 n)
{
	struct refs_wbulk a = {};
	u8 *out = kunit_kzalloc(test, REFS_WBULK_EMB_MAX, GFP_KERNEL);
	u8 std[128] = {};
	u32 len = 0;

	KUNIT_ASSERT_NOT_NULL(test, out);
	a.v = v;
	a.schema = 0x1E0;
	a.tsa = std;
	a.tsa_len = sizeof(std);
	KUNIT_ASSERT_EQ(test, refs_wbulk_embedded(&a, rows, n, out,
						  REFS_WBULK_EMB_MAX, &len), 0);
	return len;
}

/*
 * T017, T018, T009 (sizes): 3.14 records of 312 bytes (empty), 416 (100
 * bytes), 2,360 (2,047 bytes, resident) and, at 2,048 bytes, 616 with a
 * 248-byte 0x200 stream table of one run (F-WR-095, F-WR-114 part 2)
 */
static void wdata_res_sizes(struct kunit *test)
{
	struct refs_vbr v = {};
	struct refs_row rows[2];
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_wext e = {};
	u8 *buf = kunit_kzalloc(test, 4096, GFP_KERNEL);
	u8 *data = kunit_kzalloc(test, 2048, GFP_KERNEL);
	u8 *tbl = kunit_kzalloc(test, 1024, GFP_KERNEL);
	u32 tlen;

	KUNIT_ASSERT_TRUE(test, buf && data && tbl);
	v.major = 3;
	v.minor = 14;
	v.cluster_size = 4096;
	v.clusters_per_page = 4;
	v.page_size = 16384;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	KUNIT_ASSERT_EQ(test, refs_wres_data_row(&v, NULL, 0, false, rows, buf,
						 4096), 0);
	KUNIT_EXPECT_EQ(test, rows[0].val_len, 60);
	KUNIT_EXPECT_EQ(test, rec_len(test, &v, rows, 1), 312);
	KUNIT_ASSERT_EQ(test, refs_wres_data_row(&v, data, 100, false, rows, buf,
						 4096), 0);
	KUNIT_EXPECT_EQ(test, rec_len(test, &v, rows, 1), 416);
	/* F-REC-049: a value created by a write is rounded up to 8 ... */
	KUNIT_EXPECT_EQ(test, rows[0].val_len, 0x3C + 104);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[0].val + 0x18), 104);
	KUNIT_EXPECT_FALSE(test, refs_wres_value_exact(rows[0].val,
						       rows[0].val_len));
	/* ... one whose size changed has allocated = the size */
	KUNIT_ASSERT_EQ(test, refs_wres_data_row(&v, data, 1501, true, rows, buf,
						 4096), 0);
	KUNIT_EXPECT_EQ(test, rows[0].val_len, 0x3C + 1501);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[0].val + 0x18), 1501);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[0].val + 0x30), 1501);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 0x04), 0x30 + 1501);
	KUNIT_EXPECT_TRUE(test, refs_wres_value_exact(rows[0].val,
						      rows[0].val_len));
	KUNIT_ASSERT_EQ(test, refs_wres_data_row(&v, data, 2047, false, rows, buf,
						 4096), 0);
	KUNIT_EXPECT_EQ(test, rec_len(test, &v, rows, 1), 2360);
	KUNIT_EXPECT_EQ(test, refs_wres_data_row(&v, data, 2048, false, rows, buf,
						 4096), -E2BIG);
	/* the conversion: one 0x50 run of one cluster */
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, &g), 0);
	refs_wext_init(&m, &g);
	e.vcn = 0;
	e.n = 1;
	e.vlcn = 0x4321;
	e.flags = REFS_WEXT_WRITTEN;
	KUNIT_ASSERT_EQ(test, refs_wext_add(&m, &e), 0);
	KUNIT_ASSERT_EQ(test, refs_wres_table(&v, &m, 2048, false, false, tbl, 1024,
					      &tlen), 0);
	KUNIT_EXPECT_EQ(test, tlen, 248);
	KUNIT_ASSERT_EQ(test, refs_wres_data_set(tbl, tlen, rows, buf, 4096), 0);
	KUNIT_EXPECT_EQ(test, rec_len(test, &v, rows, 2), 616);
	/* the table reads back through the reader (an embedded stream table) */
	{
		struct refs_page *pg = kunit_kzalloc(test, sizeof(*pg), GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, pg);
		KUNIT_ASSERT_EQ(test, refs_node_embedded(pg, tbl, tlen, 0x701,
							 REFS_PAGE_COMPACT), 0);
		KUNIT_EXPECT_EQ(test, pg->schema, 0x200);
		KUNIT_EXPECT_EQ(test, pg->nrows, 1);
		KUNIT_EXPECT_EQ(test, pg->tree_rows, 1);
		KUNIT_EXPECT_EQ(test, refs_le64(tbl + 0x28 + 0x10), 2048);
	}
	/*
	 * the integrity switch sets and clears the root's u16 +0x16 of a
	 * table the tree writer edited (F-WR-075); nothing else changes
	 */
	KUNIT_EXPECT_EQ(test, refs_le16(tbl + 0x16), 0);
	{
		u8 *was = kunit_kzalloc(test, tlen, GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, was);
		memcpy(was, tbl, tlen);
		KUNIT_EXPECT_EQ(test, refs_wres_table_csum(&v, 2, tbl, tlen),
				0);
		KUNIT_EXPECT_EQ(test, refs_le16(tbl + 0x16), 2);
		/* every other byte of the value as it was */
		KUNIT_EXPECT_EQ(test, memcmp(was, tbl, 0x16), 0);
		KUNIT_EXPECT_EQ(test, memcmp(was + 0x18, tbl + 0x18,
					     tlen - 0x18), 0);
		KUNIT_EXPECT_EQ(test, refs_wres_table_csum(&v, 0, tbl, tlen),
				0);
		KUNIT_EXPECT_EQ(test, memcmp(was, tbl, tlen), 0);
		KUNIT_EXPECT_EQ(test, refs_wres_table_csum(&v, 2, tbl, 0x10),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, memcmp(was, tbl, tlen), 0);
	}
	refs_wext_free(&m);
	/* 3.4 and 3.7 have no resident data */
	v.minor = 7;
	KUNIT_EXPECT_EQ(test, refs_wres_data_row(&v, data, 1, false, rows, buf,
						 4096), -EOPNOTSUPP);
}

/* Rows of a resident value of @size bytes (multiple of 8) by the chunk rule */
static u32 parts_of(const struct refs_vbr *v, u32 klen, u32 size)
{
	u32 part = refs_wres_part_len(v, klen);

	return (0x3C + size + part - 1) / part;
}

/*
 * T025 (the chunk rule, F-WR-030, F-STRM-008) and the refusal of named
 * stream values while their allocated-size fields are not stated
 */
static void wdata_stream_chunks(struct kunit *test)
{
	static const u8 nm[2] = { 's', 0 };
	struct refs_vbr v = {};
	struct refs_row rows[4];
	u8 buf[1024], data[16] = {};
	u32 n;

	v.major = 3;
	v.cluster_size = 4096;
	v.page_size = 16384;
	v.clusters_per_page = 4;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	v.minor = 4;
	/* keys of up to 8 bytes: 4,080; of 9 to 16 bytes: 4,072 */
	KUNIT_EXPECT_EQ(test, refs_wres_part_len(&v, 6), 4080);
	KUNIT_EXPECT_EQ(test, refs_wres_part_len(&v, 10), 4072);
	KUNIT_EXPECT_EQ(test, parts_of(&v, 6, 70000), 18);
	KUNIT_EXPECT_EQ(test, parts_of(&v, 6, 5000), 2);
	KUNIT_EXPECT_EQ(test, parts_of(&v, 6, 131072), 33);
	KUNIT_EXPECT_EQ(test, parts_of(&v, 6, 4000), 1);
	v.cluster_size = 65536;
	v.page_size = 65536;
	v.clusters_per_page = 1;
	KUNIT_EXPECT_EQ(test, parts_of(&v, 6, 131072), 9);
	/* a stream with integrity at 64 KiB: +0x38 0x20002 (F-STRM-018) */
	KUNIT_ASSERT_EQ(test, refs_wres_stream_rows(&v, nm, 1, data, 10, true,
						    rows, 4, &n, buf, sizeof(buf)),
			0);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 0x38), 0x20002);
	v.cluster_size = 4096;
	KUNIT_ASSERT_EQ(test, refs_wres_stream_rows(&v, nm, 1, data, 10, true,
						    rows, 4, &n, buf, sizeof(buf)),
			0);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 0x38), 0x10002);
	v.cluster_size = 65536;
	KUNIT_EXPECT_EQ(test, refs_wres_stream_rows(&v, nm, 1, data, 10, false,
						    rows, 4, &n, buf, sizeof(buf)),
			0);
}

/* T024, T025: resident named-stream values and rows (F-STRM-018) */
static void wdata_stream_values(struct kunit *test)
{
	static const u8 nm[4] = { 's', 0, '1', 0 };
	static const u8 minors[3] = { 4, 7, 14 };
	struct refs_vbr v = {};
	struct refs_row *rows = kunit_kzalloc(test, 40 * sizeof(*rows),
					      GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 160 * 1024, GFP_KERNEL);
	u8 *data = kunit_kzalloc(test, 131073, GFP_KERNEL);
	u8 *join = kunit_kzalloc(test, 140 * 1024, GFP_KERNEL);
	u32 n, i, k, at;

	KUNIT_ASSERT_TRUE(test, rows && buf && data && join);
	for (i = 0; i < 131073; i++)
		data[i] = (u8)(i * 7 + 3);
	v.major = 3;
	v.cluster_size = 4096;
	v.page_size = 16384;
	v.clusters_per_page = 4;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	for (k = 0; k < 3; k++) {
		static const u32 sizes[] = { 0, 26, 300, 2047 };

		v.minor = minors[k];
		for (i = 0; i < ARRAY_SIZE(sizes); i++) {
			u32 sz = sizes[i];
			u8 *val = buf;

			KUNIT_ASSERT_EQ(test, refs_wres_stream_rows(&v, nm, 2, data,
								    sz, i == 2, rows,
								    40, &n, buf,
								    160 * 1024), 0);
			KUNIT_ASSERT_EQ(test, n, 1);
			KUNIT_EXPECT_EQ(test, rows[0].val_len, 0x3C + sz);
			KUNIT_EXPECT_EQ(test, refs_le32(rows[0].key), 0x3C + sz);
			KUNIT_EXPECT_EQ(test, refs_le32(rows[0].key + 4), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(val), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(val + 4), 0x30 + sz);
			KUNIT_EXPECT_EQ(test, refs_le16(val + 8), 0x0C);
			KUNIT_EXPECT_EQ(test, refs_le32(val + 0x0C), 0x30);
			KUNIT_EXPECT_EQ(test, refs_le64(val + 0x18), sz);
			KUNIT_EXPECT_EQ(test, refs_le64(val + 0x20), sz);
			KUNIT_EXPECT_EQ(test, refs_le64(val + 0x28), sz);
			KUNIT_EXPECT_EQ(test, refs_le32(val + 0x30),
					v.minor == 4 ? 0 : sz);
			KUNIT_EXPECT_EQ(test, refs_le32(val + 0x34), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(val + 0x38),
					i == 2 ? 0x10002 : 2);
			KUNIT_EXPECT_EQ(test, memcmp(val + 0x3C, data, sz), 0);
		}
	}
	/* 3.14: 2,048 bytes are a reference (F-STRM-018) */
	KUNIT_EXPECT_EQ(test, refs_wres_stream_rows(&v, nm, 2, data, 2048, false,
						    rows, 40, &n, buf,
						    160 * 1024), -E2BIG);
	/* 3.4 and 3.7: parts by the chunk rule, 131,073 bytes too many */
	for (k = 0; k < 2; k++) {
		u32 part;

		v.minor = minors[k];
		part = refs_wres_part_len(&v, k ? 12 : 8);
		KUNIT_ASSERT_EQ(test, refs_wres_stream_rows(&v, nm, 2, data, 70000,
							    false, rows, 40, &n,
							    buf, 160 * 1024), 0);
		KUNIT_EXPECT_EQ(test, n, (0x3C + 70000 + part - 1) / part);
		for (i = 0, at = 0; i < n; i++) {
			KUNIT_EXPECT_EQ(test, refs_le32(rows[i].key), 0x3C + 70000);
			KUNIT_EXPECT_EQ(test, refs_le32(rows[i].key + 4), at);
			memcpy(join + at, rows[i].val, rows[i].val_len);
			at += rows[i].val_len;
		}
		KUNIT_EXPECT_EQ(test, at, 0x3C + 70000);
		KUNIT_EXPECT_EQ(test, memcmp(join + 0x3C, data, 70000), 0);
		KUNIT_EXPECT_EQ(test, refs_wres_stream_rows(&v, nm, 2, data, 131073,
							    false, rows, 40, &n,
							    buf, 160 * 1024),
				-EFBIG);
	}
}

/* T026: references of non-resident 3.14 streams (F-STRM-018) */
static void wdata_stream_ref(struct kunit *test)
{
	static const u8 nm[2] = { 'p', 0 };
	struct refs_vbr v = {};
	struct refs_row rows[3];
	u8 *buf = kunit_kzalloc(test, 2048, GFP_KERNEL);
	u8 tbl[8] = {}, old[0x74];
	const u8 *val;
	u32 n;

	KUNIT_ASSERT_NOT_NULL(test, buf);
	v.major = 3;
	v.minor = 14;
	v.cluster_size = 4096;
	v.page_size = 16384;
	v.clusters_per_page = 4;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	/* a new reference (F-STRM-018): ID at +0x3C, 0x1000 at +0x44 */
	KUNIT_ASSERT_EQ(test, refs_wres_stream_ref(&v, nm, 1, 0xF001, 5000, true,
						   tbl, 8, rows, buf, 2048), 0);
	val = rows[0].val;
	KUNIT_EXPECT_EQ(test, rows[0].val_len, 0x74);
	KUNIT_EXPECT_EQ(test, refs_le32(val), 0x10000000);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 0x04), 0x68);
	KUNIT_EXPECT_EQ(test, refs_le64(val + 0x18), 8192);
	KUNIT_EXPECT_EQ(test, refs_le64(val + 0x20), 5000);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 0x30), 8192);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 0x38), 0x10002);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 0x3C), 0xF001);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 0x40), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 0x44), 0x1000);
	for (n = 0x48; n < 0x74 && !val[n]; n++)
		;
	KUNIT_EXPECT_EQ(test, n, 0x74);
	KUNIT_EXPECT_EQ(test, rows[1].val_len, 40);
	KUNIT_EXPECT_EQ(test, rows[2].val_len, 8);
	/* it takes new sizes, every other byte kept */
	memcpy(old, val, sizeof(old));
	refs_put_le64(old + 0x18, 0);
	refs_put_le64(old + 0x20, 0);
	refs_put_le64(old + 0x28, 0);
	refs_put_le32(old + 0x30, 0);
	KUNIT_ASSERT_EQ(test, refs_wres_stream_ref_patch(&v, old, 0x74, 5000,
							 buf + 1024), 0);
	val = buf + 1024;
	KUNIT_EXPECT_EQ(test, refs_le64(val + 0x18), 8192);
	KUNIT_EXPECT_EQ(test, refs_le64(val + 0x20), 5000);
	KUNIT_EXPECT_EQ(test, refs_le64(val + 0x28), 5000);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 0x30), 8192);
	KUNIT_EXPECT_EQ(test, memcmp(val + 0x34, old + 0x34, 0x74 - 0x34), 0);
	/* the IDs (F-STRM-017, F-WR-064, F-REC-025) */
	KUNIT_EXPECT_EQ(test, refs_wres_next_stream_id(0, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 0xF000);
	KUNIT_EXPECT_EQ(test, refs_wres_next_stream_id(0xF002, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 0xF003);
	KUNIT_EXPECT_EQ(test, refs_wres_next_stream_id(5, &n),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_wres_next_stream_id(U32_MAX, &n), -EFBIG);
	/* a snapshot stream's reference is refused (F-STRM-018) */
	refs_put_le32(old + 0x44, 0x1001);
	KUNIT_EXPECT_EQ(test, refs_wres_stream_ref_patch(&v, old, 0x74, 1, buf),
			-EOPNOTSUPP);
	refs_put_le32(old + 0x44, 0x1000);
	old[0x50] = 1;
	KUNIT_EXPECT_EQ(test, refs_wres_stream_ref_patch(&v, old, 0x74, 1, buf),
			-EOPNOTSUPP);
	old[0x50] = 0;
	KUNIT_EXPECT_EQ(test, refs_wres_stream_ref_patch(&v, old, 0x74, 100,
							 buf), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(buf + 0x18), 4096);
	KUNIT_EXPECT_EQ(test, refs_wres_stream_ref_patch(&v, old, 0x74,
							 1ULL << 32, buf), -EFBIG);
	KUNIT_EXPECT_EQ(test, refs_wres_stream_ref_patch(&v, old, 0x70, 1, buf),
			-EINVAL);
	v.minor = 7;
	KUNIT_EXPECT_EQ(test, refs_wres_stream_ref(&v, nm, 1, 0xF001, 5000,
						   false, tbl, 8, rows, buf, 2048),
			-EOPNOTSUPP);
	/* residence (F-WR-057, F-WR-053, F-STRM-018) */
	KUNIT_EXPECT_TRUE(test, refs_wres_stays_resident(&v, true, false, false,
							 131072));
	KUNIT_EXPECT_FALSE(test, refs_wres_stays_resident(&v, false, false,
							  false, 1));
	v.minor = 14;
	KUNIT_EXPECT_TRUE(test, refs_wres_stays_resident(&v, false, false, false,
							 2047));
	KUNIT_EXPECT_FALSE(test, refs_wres_stays_resident(&v, false, false,
							  false, 2048));
	KUNIT_EXPECT_FALSE(test, refs_wres_stays_resident(&v, true, false, true,
							  100));
	KUNIT_EXPECT_TRUE(test, refs_wres_stays_resident(&v, false, true, false,
							 0));
	KUNIT_EXPECT_FALSE(test, refs_wres_stays_resident(&v, false, true, false,
							  100));
	KUNIT_EXPECT_TRUE(test, refs_wres_stays_resident(&v, true, true, false,
							 100));
}

/* --- integrity streams against a byte model (T019 to T023, FR-019) --- */

/* Every checksummed run's digests match the device; no plain written run */
static void im_check_digests(struct kunit *test, struct wfx *w,
			     struct refs_wdata_ctx *c, u8 *cl)
{
	const struct refs_wext_geom *g = &c->m->g;
	u32 i, k, cs = g->cluster_size;

	for (i = 0; i < c->m->n; i++) {
		const struct refs_wext *e = &c->m->r[i];

		KUNIT_ASSERT_NE(test, e->flags, REFS_WEXT_WRITTEN);
		if (e->flags == REFS_WEXT_UNWRITTEN) {
			KUNIT_ASSERT_TRUE(test, !e->dig);
			continue;
		}
		/* 0xC0: the old data's digests, the clusters as they were */
		if (e->flags != REFS_WEXT_ZEROED)
			KUNIT_ASSERT_EQ(test, e->flags, g->csum_flag);
		for (k = 0; k < e->n; k++) {
			u64 lcn;

			KUNIT_ASSERT_EQ(test, refs_vlcn_to_lcn(c->cmap, e->vlcn + k,
							       &lcn), 0);
			KUNIT_ASSERT_EQ(test, refs_dev_read(w->mem, lcn * cs, cl,
							    cs), 0);
			KUNIT_ASSERT_EQ(test, refs_wintg_verify(g, cl, 1, e->dig +
								(u64)k * g->units_per_cluster *
								g->dsize), 0);
			/* zeros after the end of file (F-WR-048 (1)) */
			if (e->flags != REFS_WEXT_ZEROED &&
			    (e->vcn + k + 1) * cs > c->size &&
			    (e->vcn + k) * cs < c->size) {
				u32 z, off = (u32)(c->size - (e->vcn + k) * cs);

				for (z = off; z < cs; z++)
					KUNIT_ASSERT_EQ(test, cl[z], 0);
			}
		}
	}
}

/* The device LCN of cluster @vcn, or 0 */
static u64 lcn_of(struct refs_wdata_ctx *c, u64 vcn)
{
	u32 i;
	u64 lcn = 0;

	for (i = 0; i < c->m->n; i++)
		if (vcn >= c->m->r[i].vcn && vcn < c->m->r[i].vcn + c->m->r[i].n)
			refs_vlcn_to_lcn(c->cmap, c->m->r[i].vlcn + vcn -
					 c->m->r[i].vcn, &lcn);
	return lcn;
}

static void wdata_integrity_model(struct kunit *test)
{
	int l;

	for (l = 0; l < 6; l++) {
		struct wfx *w = wfx_make(test, l);
		struct refs_wext_map m;
		struct refs_wext_geom g;
		struct refs_wdata_ctx c = {};
		u32 cs = w->bp.cluster_size, max = 10 * cs;
		u8 *model = kunit_kzalloc(test, max + cs, GFP_KERNEL);
		u8 *back = kunit_kzalloc(test, max + cs, GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 3 * cs, GFP_KERNEL);
		u8 *cl = kunit_kzalloc(test, cs, GFP_KERNEL);
		u64 rng = 0x9E3779B97F4A7C15ULL + l, lcn0;
		u32 base_used, step, k, i, mapped, steps = cs == 4096 ? 400 : 120;
		u32 zeroes = 0;

		KUNIT_ASSERT_TRUE(test, model && back && buf && cl);
		wfx_mem(w);
		wfx_open(w);
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
		refs_wext_init(&m, &g);
		c.dev = w->mem;
		c.v = &w->vol->vbr;
		c.cmap = &w->vol->cmap;
		c.al = &wfx_alloc_ops;
		c.al_ctx = &w->al;
		c.m = &m;
		c.integrity = true;
		c.sparse = l == 1;
		base_used = used_clusters(w);
		/* copy on write: an overwrite moves the cluster (F-WR-048 (3)) */
		memset(buf, 0x11, 2 * cs);
		KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, 0, buf, 2 * cs - 100), 0);
		memcpy(model, buf, 2 * cs - 100);
		lcn0 = lcn_of(&c, 1);
		memset(buf, 0x22, 1024);
		KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, cs + 7, buf, 1024), 0);
		memcpy(model + cs + 7, buf, 1024);
		KUNIT_EXPECT_NE(test, lcn_of(&c, 1), lcn0);
		im_check_digests(test, w, &c, cl);
		for (step = 0; step < steps; step++) {
			u32 op, len;
			u64 off;

			rng ^= rng << 13;
			rng ^= rng >> 7;
			rng ^= rng << 17;
			op = rng % 8;
			if (op < 5) {
				off = (rng >> 8) % (c.size + 2 * cs + 1);
				len = 1 + (u32)((rng >> 24) % (2 * cs));
				if (off + len > max)
					continue;
				for (k = 0; k < len; k++)
					buf[k] = (u8)(rng >> (k % 40)) + k;
				KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, off, buf,
								       len), 0);
				memcpy(model + off, buf, len);
			} else if (op < 6) {
				off = c.size + (rng >> 8) % (3 * cs);
				if (off > max)
					continue;
				KUNIT_ASSERT_EQ(test, refs_wdata_extend(&c, off), 0);
			} else if (op == 7 && c.size &&
				   (c.sparse || g.csum_flag == 0xD0)) {
				/*
				 * zeroing (F-WR-135): holes, or 0xC0 rows with
				 * the old digests; partial clusters copied
				 */
				off = (rng >> 8) % c.size;
				len = 1 + (u32)((rng >> 24) % (4 * cs));
				KUNIT_ASSERT_EQ(test, refs_wdata_punch(&c, off, len),
						0);
				if (off + len > c.size)
					len = (u32)(c.size - off);
				memset(model + off, 0, len);
				zeroes++;
			} else {
				off = c.size ? (rng >> 8) % (c.size + 1) : 0;
				KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, off),
						0);
				memset(model + off, 0, max + cs - off);
			}
			KUNIT_ASSERT_EQ(test, refs_wext_check(c.m, true), 0);
			if (c.size)
				KUNIT_ASSERT_EQ(test, refs_wdata_read(&c, 0, back,
								      (u32)c.size), 0);
			KUNIT_ASSERT_EQ(test, memcmp(back, model, c.size), 0);
			im_check_digests(test, w, &c, cl);
			for (i = 0, mapped = 0; i < m.n; i++)
				mapped += m.r[i].n;
			KUNIT_ASSERT_EQ(test, used_clusters(w) - base_used, mapped);
			if (step % 16 == 15) {
				wfx_alloc_ops.durable(&w->al, 0);
				wfx_alloc_ops.durable(&w->al, 0);
			}
		}
		if (c.sparse || g.csum_flag == 0xD0)
			KUNIT_EXPECT_GT(test, zeroes, 5);
		/* F-WR-052: a partial write into a bad unit fails, nothing moves */
		if (c.size < 2 * cs)
			KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, 0, buf, 2 * cs),
					0);
		memset(model, 0, 2 * cs);
		KUNIT_ASSERT_EQ(test, refs_wdata_read(&c, 0, model, 2 * cs), 0);
		{
			struct refs_wext_map before;
			u64 lcn = lcn_of(&c, 0), sz = c.size;

			KUNIT_ASSERT_NE(test, lcn, 0);
			KUNIT_ASSERT_EQ(test, refs_dev_read(w->mem, lcn * cs, cl, cs),
					0);
			cl[5] ^= 0x40;
			KUNIT_ASSERT_EQ(test, refs_dev_write_clusters(w->mem, c.v, lcn,
								      cl, 1), 0);
			KUNIT_ASSERT_EQ(test, refs_wext_clone(&before, &m), 0);
			KUNIT_EXPECT_EQ(test, refs_wdata_write(&c, 100, buf, 10),
					-EIO);
			KUNIT_EXPECT_EQ(test, refs_wdata_write(&c, cs - 10, buf, 20),
					-EIO);
			KUNIT_EXPECT_EQ(test, c.size, sz);
			KUNIT_ASSERT_EQ(test, before.n, m.n);
			for (i = 0; i < m.n; i++) {
				KUNIT_EXPECT_EQ(test, before.r[i].vlcn, m.r[i].vlcn);
				KUNIT_EXPECT_EQ(test, before.r[i].n, m.r[i].n);
			}
			/* the unit overwritten whole carries nothing: allowed */
			KUNIT_EXPECT_EQ(test, refs_wdata_write(&c, 0, buf, g.unit),
					0);
			refs_wext_free(&before);
		}
		refs_wext_free(&m);
		wfx_free(w);
	}
}

/* T018: the conversion by a write of 2,048 bytes and by an extend */
/* The stored cluster at @lcn: bytes [@off, end of cluster) are zero */
static void tt_zero_tail(struct kunit *test, struct wfx *w, u64 lcn, u32 cs,
			 u8 *cl, u32 off)
{
	u32 z;

	KUNIT_ASSERT_EQ(test, refs_dev_read(w->mem, lcn * cs, cl, cs), 0);
	for (z = off; z < cs; z++)
		KUNIT_ASSERT_EQ(test, cl[z], 0);
}

/*
 * A plain stale tail as an older writer left it after a cut to 2 clusters
 * and 1,000 bytes: the next truncate inside that cluster zeroes it in
 * place, a growth reads zeros after the end
 */
static void tt_stale(struct kunit *test, struct wfx *w,
		     struct refs_wdata_ctx *c, const u8 *buf, u8 *back, u8 *cl)
{
	u32 cs = c->v->cluster_size, k;
	u64 lc = lcn_of(c, 2);

	KUNIT_ASSERT_EQ(test, refs_dev_write(w->mem, lc * cs + 1000, buf,
					     cs - 1000), 0);
	KUNIT_ASSERT_EQ(test, refs_wdata_truncate(c, 2 * cs + 500), 0);
	KUNIT_EXPECT_EQ(test, lcn_of(c, 2), lc);
	tt_zero_tail(test, w, lc, cs, cl, 500);
	KUNIT_ASSERT_EQ(test, refs_dev_write(w->mem, lc * cs + 500, buf,
					     cs - 500), 0);
	KUNIT_ASSERT_EQ(test, refs_wdata_extend(c, 4 * cs), 0);
	KUNIT_ASSERT_EQ(test, refs_wdata_read(c, 2 * cs, back, 2 * cs), 0);
	for (k = 500; k < 2 * cs; k++)
		KUNIT_ASSERT_EQ(test, back[k], 0);
}

/*
 * F-WR-136 (V; EXP-896 to EXP-899): a file of four clusters of random
 * data cut to two clusters and 1,000 bytes. Plain: the tail is zeroed in
 * place (same LCN), the clusters past the end leave the row. Integrity:
 * the last cluster is copied on write to a one-cluster row on a new LCN
 * with a zero tail and digests over the stored cluster (every unit, also
 * those wholly past the end at 64 KiB); clusters 0 and 1 stay. Growing
 * back to four clusters reads zeros after the cut. A file written two
 * clusters and 1,000 bytes long in one go has a zero tail. A plain stale
 * tail (an image cut by an older writer) is zeroed by the next truncate
 * inside that cluster and before any growth.
 */
static void wdata_trunc_tail(struct kunit *test)
{
	int l, integ;

	for (l = 0; l < 6; l++) {
		for (integ = 0; integ < 2; integ++) {
			struct wfx *w = wfx_make(test, l);
			struct refs_wext_map m;
			struct refs_wext_geom g;
			struct refs_wdata_ctx c = {};
			u32 cs = w->bp.cluster_size, k, cut = 2 * cs + 1000;
			u8 *buf = kunit_kzalloc(test, 4 * cs, GFP_KERNEL);
			u8 *back = kunit_kzalloc(test, 4 * cs, GFP_KERNEL);
			u8 *cl = kunit_kzalloc(test, cs, GFP_KERNEL);
			u64 rng = 0xD1B54A32D192ED03ULL + l, l0, l1, l2;
			int ri;

			KUNIT_ASSERT_TRUE(test, buf && back && cl);
			wfx_mem(w);
			wfx_open(w);
			KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g),
					0);
			refs_wext_init(&m, &g);
			c.dev = w->mem;
			c.v = &w->vol->vbr;
			c.cmap = &w->vol->cmap;
			c.al = &wfx_alloc_ops;
			c.al_ctx = &w->al;
			c.m = &m;
			c.integrity = integ;
			for (k = 0; k < 4 * cs; k++) {
				rng ^= rng << 13;
				rng ^= rng >> 7;
				rng ^= rng << 17;
				buf[k] = (u8)rng | 1;
			}
			KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, 0, buf, 4 * cs),
					0);
			l0 = lcn_of(&c, 0);
			l1 = lcn_of(&c, 1);
			l2 = lcn_of(&c, 2);
			KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, cut), 0);
			KUNIT_EXPECT_EQ(test, c.size, cut);
			KUNIT_ASSERT_EQ(test, m.n ? m.r[m.n - 1].vcn +
					m.r[m.n - 1].n : 0, 3);
			KUNIT_EXPECT_EQ(test, lcn_of(&c, 0), l0);
			KUNIT_EXPECT_EQ(test, lcn_of(&c, 1), l1);
			for (ri = 0; ri < (int)m.n &&
			     m.r[ri].vcn + m.r[ri].n <= 2; ri++)
				;
			KUNIT_ASSERT_TRUE(test, ri < (int)m.n);
			if (integ) {
				KUNIT_EXPECT_NE(test, lcn_of(&c, 2), l2);
				KUNIT_EXPECT_EQ(test, m.r[ri].vcn, 2);
				KUNIT_EXPECT_EQ(test, m.r[ri].n, 1);
				KUNIT_EXPECT_EQ(test, m.r[ri].flags, g.csum_flag);
				im_check_digests(test, w, &c, cl);
			} else {
				KUNIT_EXPECT_EQ(test, lcn_of(&c, 2), l2);
				KUNIT_EXPECT_EQ(test, m.r[ri].flags,
						REFS_WEXT_WRITTEN);
			}
			tt_zero_tail(test, w, lcn_of(&c, 2), cs, cl, 1000);
			KUNIT_EXPECT_EQ(test, memcmp(cl, buf + 2 * cs, 1000), 0);
			/* back to four clusters: zeros after the cut */
			KUNIT_ASSERT_EQ(test, refs_wdata_extend(&c, 4 * cs), 0);
			KUNIT_ASSERT_EQ(test, refs_wdata_read(&c, 0, back, 4 * cs),
					0);
			KUNIT_EXPECT_EQ(test, memcmp(back, buf, cut), 0);
			for (k = cut; k < 4 * cs; k++)
				KUNIT_ASSERT_EQ(test, back[k], 0);
			if (integ)
				im_check_digests(test, w, &c, cl);
			/* written to a size inside a cluster in one go */
			KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, 0), 0);
			KUNIT_ASSERT_EQ(test, refs_wdata_write(&c, 0, buf, cut), 0);
			tt_zero_tail(test, w, lcn_of(&c, 2), cs, cl, 1000);
			if (integ)
				im_check_digests(test, w, &c, cl);
			if (!integ)
				tt_stale(test, w, &c, buf, back, cl);
			refs_wext_free(&m);
			wfx_free(w);
		}
	}
}

static void wdata_res_convert(struct kunit *test)
{
	int l;

	for (l = 2; l < 6; l += 3) {	/* 3.14 at 4 KiB and 64 KiB */
		struct wfx *w = wfx_make(test, l);
		struct refs_wext_map m;
		struct refs_wext_geom g;
		struct refs_wdata_ctx c = {};
		u8 *data = kunit_kzalloc(test, 4096, GFP_KERNEL);
		u8 *back = kunit_kzalloc(test, 4096, GFP_KERNEL);
		u8 *tbl = kunit_kzalloc(test, 4096, GFP_KERNEL);
		u32 tlen, i, cs;

		KUNIT_ASSERT_TRUE(test, data && back && tbl);
		wfx_mem(w);
		wfx_open(w);
		cs = w->vol->vbr.cluster_size;
		KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&w->vol->vbr, &g), 0);
		for (i = 0; i < 2048; i++)
			data[i] = (u8)(i * 3 + 1);
		refs_wext_init(&m, &g);
		c.dev = w->mem;
		c.v = &w->vol->vbr;
		c.cmap = &w->vol->cmap;
		c.al = &wfx_alloc_ops;
		c.al_ctx = &w->al;
		c.m = &m;
		KUNIT_ASSERT_EQ(test, refs_wres_convert(&c, data, 2048, 2048, tbl,
							4096, &tlen), 0);
		KUNIT_EXPECT_EQ(test, tlen, 248);
		KUNIT_EXPECT_EQ(test, m.n, 1);
		KUNIT_EXPECT_EQ(test, m.r[0].flags, REFS_WEXT_WRITTEN);
		KUNIT_ASSERT_EQ(test, refs_wdata_read(&c, 0, back, 2048), 0);
		KUNIT_EXPECT_EQ(test, memcmp(back, data, 2048), 0);
		/* nothing converts back: a truncate to 100 keeps the table */
		KUNIT_ASSERT_EQ(test, refs_wdata_truncate(&c, 100), 0);
		KUNIT_EXPECT_EQ(test, m.n, 1);
		KUNIT_EXPECT_EQ(test, refs_wres_convert(&c, data, 10, 10, tbl, 4096,
							&tlen), -EINVAL);
		refs_wext_free(&m);
		/* by an extend: 100 resident bytes, then 16 clusters */
		refs_wext_init(&m, &g);
		c.size = 0;
		KUNIT_ASSERT_EQ(test, refs_wres_convert(&c, data, 100, 16ULL * cs,
							tbl, 4096, &tlen), 0);
		KUNIT_EXPECT_EQ(test, m.n, 2);
		KUNIT_EXPECT_EQ(test, m.r[1].flags, REFS_WEXT_UNWRITTEN);
		KUNIT_EXPECT_EQ(test, refs_le64(tbl + 0x28 + 0x10), 16ULL * cs);
		KUNIT_ASSERT_EQ(test, refs_wdata_read(&c, 0, back, 200), 0);
		KUNIT_EXPECT_EQ(test, memcmp(back, data, 100), 0);
		KUNIT_EXPECT_EQ(test, back[150], 0);
		refs_wext_free(&m);
		/* T019: integrity data is never resident: 100 bytes, a cluster */
		refs_wext_init(&m, &g);
		c.size = 0;
		c.integrity = true;
		KUNIT_ASSERT_EQ(test, refs_wres_convert(&c, data, 100, 100, tbl,
							4096, &tlen), 0);
		KUNIT_ASSERT_EQ(test, m.n, 1);
		KUNIT_EXPECT_EQ(test, m.r[0].flags, 0xD0);
		KUNIT_EXPECT_EQ(test, m.r[0].n, 1);
		KUNIT_EXPECT_EQ(test, refs_le16(tbl + 0x16), cs == 4096 ? 1 : 2);
		{
			struct refs_page *pg = kunit_kzalloc(test, sizeof(*pg),
							     GFP_KERNEL);

			KUNIT_ASSERT_NOT_NULL(test, pg);
			KUNIT_ASSERT_EQ(test, refs_node_embedded(pg, tbl, tlen,
								 0x701,
								 REFS_PAGE_COMPACT),
					0);
			KUNIT_EXPECT_EQ(test, pg->nrows, 1);
		}
		KUNIT_ASSERT_EQ(test, refs_wdata_read(&c, 0, back, 100), 0);
		KUNIT_EXPECT_EQ(test, memcmp(back, data, 100), 0);
		c.integrity = false;
		refs_wext_free(&m);
		wfx_free(w);
	}
}

static struct kunit_case refs_wdata_test_cases[] = {
	KUNIT_CASE(wdata_policy),
	KUNIT_CASE(wdata_geom),
	KUNIT_CASE(wdata_rows),
	KUNIT_CASE(wdata_merge),
	KUNIT_CASE(wdata_csum_cap),
	KUNIT_CASE(wdata_merge_window),
	KUNIT_CASE(wdata_replace_model),
	KUNIT_CASE(wdata_unwritten_split),
	KUNIT_CASE(wdata_free_whole_runs),
	KUNIT_CASE(wdata_paths_model),
	KUNIT_CASE(wdata_res_sizes),
	KUNIT_CASE(wdata_res_convert),
	KUNIT_CASE(wdata_stream_chunks),
	KUNIT_CASE(wdata_stream_values),
	KUNIT_CASE(wdata_stream_ref),
	KUNIT_CASE(wdata_integrity_model),
	KUNIT_CASE(wdata_trunc_tail),
	KUNIT_CASE(wdata_efs),
	KUNIT_CASE(wdata_efs_sparse),
	KUNIT_CASE(wdata_efs_unwritten),
	{}
};

static struct kunit_suite refs_wdata_test_suite = {
	.name = "refs_wdata",
	.test_cases = refs_wdata_test_cases,
};

kunit_test_suite(refs_wdata_test_suite);
