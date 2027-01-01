// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_strict_test.c - KUnit-style tests of the strict checker (spec 029
 * T007, plan part A): refs_strict_supported(), refs_strict_run() and
 * refs_strict_free() on the synthetic volumes of the test builders
 * (invented content). Userspace only.
 *
 * The builders write no allocator tables, no log and no data attributes,
 * so a synthetic volume is never free of findings: it always carries the
 * same "baseline" (S11 position 0, S7/S6 on the empty allocator tables,
 * S13 file numbers, S4 missing data attributes). A corruption test builds
 * the baseline of the same layout, damages one thing in the image (the
 * test owns it; a page edit repairs the page digest in both checkpoints)
 * and asserts that the pairs (check, fact) that are new against the
 * baseline are exactly the expected ones.
 *
 * Checks reached by a corruption: S1, S2, S3, S10, S11, S12, S13 (the two
 * object table roots keep different last IDs).
 * Reached only as baseline findings (the empty allocator tables and the
 * missing data attributes are the defects): S4, S6, S7.
 *
 * Not covered, with the reason:
 *  - S5 link counts against names: the builders always write matching
 *    link counts; the file identity per 0x20 row is covered by
 *    strict_s5_identity (builder faults RB_NS_NUM_KEPT, RB_NS_NUM_KEPT_NOID).
 *  - S8: runs only on a clean payload and needs a complete allocator;
 *    the builders write none (it is reported as not checked).
 *  - S13, file numbers above a counter: the builders write no directory
 *    counters beyond the baseline's.
 *  - S9 on 3.1 to 3.3: refs_strict_old_test.c.
 *  - S14: needs a log control area; the builders write no log.
 */
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_le.h"
#include "refs_strict.h"
#include "refs_volume.h"
#include "tests/refs_build.h"
#include "tests/refs_overlay.h"

#define OBJ_ROOT_LAST_ID	0x88	/* the object table root's last ID */
#define MAX_PAIRS		32

struct sv {
	u8 *img;
	struct refs_bparams b;
	struct refs_dev *dev;
	struct refs_volume *vol;
};

struct pair {
	const char *check;
	const char *fact;
};

struct result {
	struct pair p[MAX_PAIRS];
	u32 np;
	u32 errors;
	u32 warnings;
	bool clean;
	int ret;
	u32 s5;
};

/* The layouts 3.4, 3.7 and 3.14, each on 4 KiB and 64 KiB clusters */
static const int sup_layouts[] = { 0, 1, 2, 3, 4, 5 };

static void set_last_id(struct kunit *test, struct sv *s, unsigned int idx,
			u64 id);

/* The builder leaves the last object ID 0; its folders go up to 0x703 */
static void build_f(struct kunit *test, struct sv *s, int layout,
		    u32 nobj2, int ns_fault)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
				 .ns_dirs = true, .nobj2 = nobj2,
				 .ns_fault = ns_fault };

	memset(s, 0, sizeof(*s));
	s->b = rb_layouts[layout];
	if (s->b.cluster_size == 4096)
		s->b.clusters = RB_BIG_CLUSTERS;
	s->img = rb_volume_ex(&s->b, &o);
	KUNIT_ASSERT_NOT_NULL(test, s->img);
	if (s->b.minor > 4) {
		set_last_id(test, s, REFS_ROOT_OBJECT, 0x704);
		set_last_id(test, s, REFS_ROOT_OBJECT2, 0x704);
	}
}

static void build(struct kunit *test, struct sv *s, int layout,
		  u32 nobj2)
{
	build_f(test, s, layout, nobj2, RB_NS_OK);
}

static void sv_open(struct kunit *test, struct sv *s)
{
	KUNIT_ASSERT_EQ(test, refs_memdev_create(s->img, rb_bytes(&s->b),
						 &s->dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(s->dev, NULL, &s->vol), 0);
}

static void sv_close(struct sv *s)
{
	if (s->vol)
		refs_volume_close(s->vol);
	if (s->dev)
		refs_dev_put(s->dev);
	s->vol = NULL;
	s->dev = NULL;
}

static void sv_free(struct sv *s)
{
	sv_close(s);
	refs_free(s->img);
	s->img = NULL;
}

static bool has_pair(const struct result *r, const char *check,
		     const char *fact)
{
	u32 i;

	for (i = 0; i < r->np; i++)
		if (!strcmp(r->p[i].check, check) &&
		    !strcmp(r->p[i].fact, fact))
			return true;
	return false;
}

static void run(struct kunit *test, struct sv *s, struct result *res)
{
	struct refs_strict_report r = {};
	u32 i;

	memset(res, 0, sizeof(*res));
	sv_open(test, s);
	res->ret = refs_strict_run(s->vol, &r);
	res->errors = r.errors;
	res->warnings = r.warnings;
	res->clean = r.clean;
	for (i = 0; i < r.n; i++) {
		res->s5 += !strcmp(r.f[i].check, "S5");
		if (has_pair(res, r.f[i].check, r.f[i].fact) ||
		    res->np == MAX_PAIRS)
			continue;
		res->p[res->np].check = r.f[i].check;
		res->p[res->np].fact = r.f[i].fact;
		res->np++;
	}
	refs_strict_free(&r);
	sv_close(s);
}

/*
 * Assert that the pairs of @cur that @base lacks are exactly the @n
 * expected ones (@check[i], @fact[i]).
 */
static void expect_added(struct kunit *test, const struct result *base,
			 const struct result *cur, const char *const *check,
			 const char *const *fact, u32 n)
{
	u32 i, added = 0;

	KUNIT_EXPECT_EQ(test, cur->ret, 0);
	for (i = 0; i < cur->np; i++)
		if (!has_pair(base, cur->p[i].check, cur->p[i].fact))
			added++;
	KUNIT_EXPECT_EQ(test, added, n);
	for (i = 0; i < n; i++)
		KUNIT_EXPECT_TRUE(test, has_pair(cur, check[i], fact[i]));
}

static void expect_one(struct kunit *test, const struct result *base,
		       const struct result *cur, const char *check,
		       const char *fact)
{
	expect_added(test, base, cur, &check, &fact, 1);
}

/* Real byte offset of cluster @lcn as the root references it */
static u64 root_real(const struct sv *s, bool real, u64 lcn)
{
	return (real ? lcn : rb_vlcn_real(&s->b, lcn)) * s->b.cluster_size;
}

/* Gather the page of root @idx; the reference's cluster list is @lcns */
static u8 *load_root(struct sv *s, unsigned int idx, u64 *lcns)
{
	const struct refs_global_root *g = &s->vol->ck.groots[idx];
	u32 i, cs = s->b.cluster_size, cpp = rb_cpp(&s->b);
	u8 *page = malloc(rb_page_size(&s->b));

	if (!page)
		return NULL;
	for (i = 0; i < cpp; i++) {
		lcns[i] = s->vol->ck.roots[idx].lcn[i];
		memcpy(page + i * cs, s->img + root_real(s, g->real, lcns[i]),
		       cs);
	}
	return page;
}

/* Put the page back and repair its digest in both checkpoints */
static void store_root(struct sv *s, unsigned int idx, const u64 *lcns,
		       const u8 *page)
{
	const struct refs_global_root *g = &s->vol->ck.groots[idx];
	u32 i, cs = s->b.cluster_size, cpp = rb_cpp(&s->b);
	u8 ref[0x100];

	for (i = 0; i < cpp; i++)
		memcpy(s->img + root_real(s, g->real, lcns[i]), page + i * cs,
		       cs);
	rb_page_ref(ref, rb_ref_size(&s->b), &s->b, page, lcns);
	rb_ckpt_set_root(s->img + RB_CKPT_LCN0 * cs, &s->b, idx, ref);
	rb_ckpt_set_root(s->img + RB_CKPT_LCN1 * cs, &s->b, idx, ref);
}

/* Set the last object ID in the root of table copy @idx */
static void set_last_id(struct kunit *test, struct sv *s, unsigned int idx,
			u64 id)
{
	u64 lcns[REFS_REF_LCNS] = {};
	u8 *page;

	sv_open(test, s);
	page = load_root(s, idx, lcns);
	KUNIT_ASSERT_NOT_NULL(test, page);
	rb_put64(page + OBJ_ROOT_LAST_ID, id);
	store_root(s, idx, lcns, page);
	free(page);
	sv_close(s);
}

/* Write @v at @off in both checkpoint copies and repair the checksums */
static void ckpt_put(struct sv *s, u32 off, u64 v, bool wide)
{
	u32 cs = s->b.cluster_size, i;

	for (i = 0; i < 2; i++) {
		u8 *c = s->img + (i ? RB_CKPT_LCN1 : RB_CKPT_LCN0) * cs;

		if (wide)
			rb_put64(c + off, v);
		else
			rb_put32(c + off, (u32)v);
		rb_ckpt_fix_csum(c, cs);
	}
}

/*
 * refs_strict_supported() on every layout the builders make (3.1 too since
 * spec 049 FR-001)
 */
static void strict_supported(struct kunit *test)
{
	struct sv s;
	int l;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		build(test, &s, l, 0);
		sv_open(test, &s);
		KUNIT_EXPECT_TRUE(test, refs_strict_supported(s.vol));
		sv_close(&s);
		sv_free(&s);
	}
}

/*
 * A version the checker does not know (3.5, 3.0, 1.3): refused, nothing
 * reported (spec 049 FR-001: outside 1 to 4, 7, 14 as before)
 */
static void strict_unsupported_run(struct kunit *test)
{
	static const u8 minors[][2] = { { 3, 5 }, { 3, 0 }, { 3, 6 },
					{ 3, 15 } };
	struct refs_strict_report r = {};
	struct refs_volume *v;
	u32 i;

	v = calloc(1, sizeof(*v));
	KUNIT_ASSERT_NOT_NULL(test, v);
	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		v->vbr.major = minors[i][0];
		v->vbr.minor = minors[i][1];
		KUNIT_EXPECT_FALSE(test, refs_strict_supported(v));
		KUNIT_EXPECT_EQ(test, refs_strict_run(v, &r), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, r.n, 0);
	}
	/* 1.1 and 1.2 are (spec 057 FR-005) */
	v->vbr.major = 1;
	v->vbr.v1x = true;
	for (i = 0; i <= 3; i++) {
		v->vbr.minor = i;
		KUNIT_EXPECT_EQ(test, refs_strict_supported(v),
				i == 1 || i == 2);
	}
	free(v);
}

/*
 * The baseline of every supported layout: the run works, the checkpoint
 * has the clean payload, and the findings are the known builder gaps.
 * That also covers S4, S6 and S7 as detections (no allocator table
 * covers the volume, files lack their data attribute).
 */
static void strict_baseline(struct kunit *test)
{
	struct result r;
	struct sv s;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sup_layouts); i++) {
		int l = sup_layouts[i];

		build(test, &s, l, 0);
		run(test, &s, &r);
		KUNIT_EXPECT_EQ(test, r.ret, 0);
		KUNIT_EXPECT_TRUE(test, r.clean);
		KUNIT_EXPECT_GT(test, r.errors, 0);
		KUNIT_EXPECT_TRUE(test, has_pair(&r, "S7", "F-WR-018"));
		KUNIT_EXPECT_TRUE(test, has_pair(&r, "S11", "F-WR-003"));
		KUNIT_EXPECT_TRUE(test, has_pair(&r, "S4", "F-WR-037"));
		KUNIT_EXPECT_TRUE(test, has_pair(&r, "S13", "F-WR-026"));
		KUNIT_EXPECT_EQ(test, has_pair(&r, "S6", "F-WR-017"),
				rb_layouts[l].minor != 4);
		/* no corruption: none of the checks the tests below break */
		KUNIT_EXPECT_FALSE(test, has_pair(&r, "S1", "F-CKPT-029"));
		KUNIT_EXPECT_FALSE(test, has_pair(&r, "S2", "F-WR-015"));
		KUNIT_EXPECT_FALSE(test, has_pair(&r, "S3", "F-BTREE-005"));
		KUNIT_EXPECT_FALSE(test, has_pair(&r, "S10", "F-WR-006"));
		KUNIT_EXPECT_FALSE(test, has_pair(&r, "S12", "F-WR-012"));
		KUNIT_EXPECT_FALSE(test, has_pair(&r, "S13", "F-WR-039"));
		sv_free(&s);
	}
}

/* Run a layout's baseline, apply @damage to its image, run again */
typedef void (*damage_fn)(struct kunit *test, struct sv *s);

static void corrupt_all(struct kunit *test, damage_fn damage, bool v37_only,
			const char *check, const char *fact)
{
	struct result base, cur;
	struct sv s;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sup_layouts); i++) {
		int l = sup_layouts[i];

		if (v37_only && rb_layouts[l].minor == 4)
			continue;
		build(test, &s, l, 0);
		run(test, &s, &base);
		damage(test, &s);
		run(test, &s, &cur);
		expect_one(test, &base, &cur, check, fact);
		sv_free(&s);
	}
}

/* S1: a byte flipped in a page the reference digest covers */
static void dmg_s1(struct kunit *test, struct sv *s)
{
	u64 lcns[REFS_REF_LCNS] = {};
	u8 *page;

	sv_open(test, s);
	page = load_root(s, REFS_ROOT_OBJECT2, lcns);
	KUNIT_ASSERT_NOT_NULL(test, page);
	free(page);
	/* damage in place, the digest in the checkpoint stays */
	s->img[root_real(s, s->vol->ck.groots[REFS_ROOT_OBJECT2].real,
			 lcns[0]) + 0x200] ^= 0x01;
	sv_close(s);
}

static void strict_s1_page_digest(struct kunit *test)
{
	corrupt_all(test, dmg_s1, false, "S1", "F-CKPT-029");
}

/* S2: the second object table copy holds fewer rows (3.4: two objects) */
static void strict_s2_copies_differ(struct kunit *test)
{
	struct result base, cur;
	struct sv s;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sup_layouts); i++) {
		build(test, &s, sup_layouts[i], 0);
		run(test, &s, &base);
		sv_free(&s);
		build(test, &s, sup_layouts[i], 2);
		run(test, &s, &cur);
		expect_one(test, &base, &cur, "S2", "F-WR-015");
		sv_free(&s);
	}
}

/* S3: the clock in a page header above the checkpoint's */
static void dmg_s3(struct kunit *test, struct sv *s)
{
	u64 lcns[REFS_REF_LCNS] = {};
	u8 *page;

	sv_open(test, s);
	page = load_root(s, REFS_ROOT_OBJECT2, lcns);
	KUNIT_ASSERT_NOT_NULL(test, page);
	rb_put64(page + REFS_HDR_CLOCK_OFF, 0x7000);
	store_root(s, REFS_ROOT_OBJECT2, lcns, page);
	free(page);
	sv_close(s);
}

static void strict_s3_page_clock(struct kunit *test)
{
	corrupt_all(test, dmg_s3, false, "S3", "F-BTREE-005");
}

/* S10: payload length 0 with an offset */
static void dmg_s10(struct kunit *test, struct sv *s)
{
	ckpt_put(s, REFS_CKPT_PAYLOAD_LEN, 0, false);
	ckpt_put(s, REFS_CKPT_PAYLOAD_OFF, 0xB0, false);
}

static void strict_s10_payload(struct kunit *test)
{
	struct result base, cur;
	struct sv s;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sup_layouts); i++) {
		build(test, &s, sup_layouts[i], 0);
		run(test, &s, &base);
		dmg_s10(test, &s);
		run(test, &s, &cur);
		KUNIT_EXPECT_FALSE(test, cur.clean);
		/* without the clean payload S8 reports "not checked" */
		KUNIT_EXPECT_TRUE(test, has_pair(&cur, "S10", "F-WR-006"));
		KUNIT_EXPECT_TRUE(test, has_pair(&cur, "S8", "F-WR-020"));
		sv_free(&s);
	}
}

/* S11: a log position the volume has no log for */
static void dmg_s11(struct kunit *test, struct sv *s)
{
	ckpt_put(s, REFS_CKPT_LOG_LSN_OFF, 5, true);
}

static void strict_s11_log_position(struct kunit *test)
{
	struct result base, cur;
	struct sv s;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sup_layouts); i++) {
		build(test, &s, sup_layouts[i], 0);
		run(test, &s, &base);
		dmg_s11(test, &s);
		run(test, &s, &cur);
		KUNIT_EXPECT_EQ(test, cur.ret, 0);
		KUNIT_EXPECT_TRUE(test, has_pair(&base, "S11", "F-WR-003"));
		KUNIT_EXPECT_FALSE(test, has_pair(&cur, "S11", "F-WR-003"));
		KUNIT_EXPECT_TRUE(test, has_pair(&cur, "S11", "F-LOG-001") ||
				  has_pair(&cur, "S11", "F-WR-036"));
		sv_free(&s);
	}
}

/* S12: the VBR upgrade flag */
static void dmg_s12(struct kunit *test, struct sv *s)
{
	u32 fl = refs_le32(s->img + REFS_VBR_FLAGS_OFF);

	rb_put32(s->img + REFS_VBR_FLAGS_OFF, fl | 0x80);
	rb_vbr_fix_csum(s->img);
}

static void strict_s12_upgrade_flag(struct kunit *test)
{
	corrupt_all(test, dmg_s12, false, "S12", "F-WR-012");
}

/* S13: the object table roots keep different last IDs (3.7 and 3.14) */
static void dmg_s13_differ(struct kunit *test, struct sv *s)
{
	set_last_id(test, s, REFS_ROOT_OBJECT2, 0x7777);
}

static void strict_s13_last_ids_differ(struct kunit *test)
{
	corrupt_all(test, dmg_s13_differ, true, "S13", "F-WR-039");
}

/* S13: the last ID is below a folder's, found without its parent-child row */
static void dmg_s13_low(struct kunit *test, struct sv *s)
{
	set_last_id(test, s, REFS_ROOT_OBJECT, 0x702);
	set_last_id(test, s, REFS_ROOT_OBJECT2, 0x702);
}

static void strict_s13_last_id_low(struct kunit *test)
{
	corrupt_all(test, dmg_s13_low, true, "S13", "F-WR-039");
}

/* refs_strict_free() on an empty and on a filled report */
/*
 * S5 counts names per file identity, the 0x20 row that names a record
 * (F-NS-036), not its +0x58: a moved record that keeps another file's
 * number there (F-REC-023, Server 2025 upgrade of 3.4) gives no finding;
 * a second name without a 0x20 row of its own is still found (the fallback
 * to +0x58 makes it a second name of file 3, which has one link)
 */
static void strict_s5_identity(struct kunit *test)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sup_layouts); i++) {
		struct result base, moved, noid;
		struct sv s;

		build(test, &s, sup_layouts[i], 0);
		run(test, &s, &base);
		sv_free(&s);
		build_f(test, &s, sup_layouts[i], 0, RB_NS_NUM_KEPT);
		run(test, &s, &moved);
		sv_free(&s);
		build_f(test, &s, sup_layouts[i], 0, RB_NS_NUM_KEPT_NOID);
		run(test, &s, &noid);
		sv_free(&s);
		/*
		 * the builder's hard-linked file shows fewer names than links
		 * (its other directories are not listed: no parent-child
		 * table); the cases are counted against that baseline
		 */
		KUNIT_EXPECT_EQ_MSG(test, moved.s5, base.s5, "layout %u", i);
		KUNIT_EXPECT_EQ_MSG(test, moved.errors, base.errors, "layout %u", i);
		KUNIT_EXPECT_EQ_MSG(test, noid.s5, base.s5 + 1, "layout %u", i);
	}
}

/*
 * Two names of one folder that differ only in case (F-V1X-057 (d), F-NS-024):
 * a warning, as no lookup without case can tell them apart; the names a
 * folder with the case-sensitive flag holds are none
 */
static void strict_s5_case(struct kunit *test)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(sup_layouts); i++) {
		struct result base, cur;
		struct sv s;

		build(test, &s, sup_layouts[i], 0);
		run(test, &s, &base);
		sv_free(&s);
		KUNIT_EXPECT_FALSE(test, has_pair(&base, "S5", "F-NS-028"));
		build_f(test, &s, sup_layouts[i], 0, RB_NS_CASE_ROOT);
		run(test, &s, &cur);
		sv_free(&s);
		KUNIT_EXPECT_TRUE(test, has_pair(&cur, "S5", "F-NS-028"));
		/* the new file has faults of its own, like all of the builder */
		KUNIT_EXPECT_EQ_MSG(test, cur.s5, base.s5 + 1, "layout %u", i);
	}
}

static void strict_free(struct kunit *test)
{
	struct refs_strict_report r = {};
	struct sv s;

	refs_strict_free(&r);
	KUNIT_EXPECT_NULL(test, r.f);
	KUNIT_EXPECT_EQ(test, r.n, 0);

	build(test, &s, 5, 0);
	sv_open(test, &s);
	KUNIT_ASSERT_EQ(test, refs_strict_run(s.vol, &r), 0);
	KUNIT_EXPECT_GT(test, r.n, 0);
	KUNIT_EXPECT_NOT_NULL(test, r.f);
	refs_strict_free(&r);
	KUNIT_EXPECT_NULL(test, r.f);
	KUNIT_EXPECT_EQ(test, r.n, 0);
	KUNIT_EXPECT_EQ(test, r.errors, 0);
	refs_strict_free(&r);
	sv_close(&s);
	sv_free(&s);
}

static struct kunit_case refs_strict_test_cases[] = {
	KUNIT_CASE(strict_supported),
	KUNIT_CASE(strict_unsupported_run),
	KUNIT_CASE(strict_baseline),
	KUNIT_CASE(strict_s1_page_digest),
	KUNIT_CASE(strict_s2_copies_differ),
	KUNIT_CASE(strict_s3_page_clock),
	KUNIT_CASE(strict_s10_payload),
	KUNIT_CASE(strict_s11_log_position),
	KUNIT_CASE(strict_s12_upgrade_flag),
	KUNIT_CASE(strict_s13_last_ids_differ),
	KUNIT_CASE(strict_s13_last_id_low),
	KUNIT_CASE(strict_s5_identity),
	KUNIT_CASE(strict_s5_case),
	KUNIT_CASE(strict_free),
	{}
};

static struct kunit_suite refs_strict_test_suite = {
	.name = "refs_strict",
	.test_cases = refs_strict_test_cases,
};

kunit_test_suite(refs_strict_test_suite);
