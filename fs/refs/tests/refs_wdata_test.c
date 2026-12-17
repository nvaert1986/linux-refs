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
	/* a checksummed row with the digests of another count */
	refs_put_le32(row + 0x14, 2);
	KUNIT_EXPECT_EQ(test, refs_wext_row_parse(&g, row, len, &back),
			-REFS_EFSCORRUPTED);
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

static void wdata_paths_model(struct kunit *test)
{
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
		u32 base_used, step, k, writes = 0, maxsize = 0;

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
		KUNIT_EXPECT_GT(test, maxsize, 8 * 4096);
		/* the writes merged runs where they followed on (F-WR-054) */
		KUNIT_EXPECT_LT(test, m.n, 200);
		/* plain rows in an integrity file: refused (F-WR-048 (5)) */
		c.integrity = true;
		if (c.size > 4096 && m.n && m.r[0].flags == REFS_WEXT_WRITTEN) {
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
			if ((e->vcn + k + 1) * cs > c->size &&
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
	KUNIT_CASE(wdata_replace_model),
	KUNIT_CASE(wdata_unwritten_split),
	KUNIT_CASE(wdata_paths_model),
	KUNIT_CASE(wdata_res_sizes),
	KUNIT_CASE(wdata_res_convert),
	KUNIT_CASE(wdata_stream_chunks),
	KUNIT_CASE(wdata_stream_values),
	KUNIT_CASE(wdata_stream_ref),
	KUNIT_CASE(wdata_integrity_model),
	{}
};

static struct kunit_suite refs_wdata_test_suite = {
	.name = "refs_wdata",
	.test_cases = refs_wdata_test_cases,
};

kunit_test_suite(refs_wdata_test_suite);
