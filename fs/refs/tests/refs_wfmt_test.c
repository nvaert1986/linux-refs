// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wfmt_test.c - KUnit tests for the format set of a new volume (spec
 * 033 part F, T025 to T027, T030, T031): the objects and counters per
 * version (expectations typed from F-WR-068, F-WR-069 and Q-094 (4)), the
 * marker for a value no fact states, and the three tables built through the
 * bulk build into a page store and read back by the reader. Roots and
 * counters are invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wobj.h"
#include "refs_build.h"
#include "refs_wchk.h"
#include "refs_wobj_fix.h"

#define NLAY		6
#define ST_FIRST	8
#define T_LSN		0x30001ULL

static const struct refs_bparams bp_lay[NLAY] = {
	{ 4, 4096, 4096 }, { 7, 4096, 4096 }, { 14, 4096, 4096 },
	{ 4, 65536, 256 }, { 7, 65536, 256 }, { 14, 65536, 256 },
};

/* F-WR-068, typed here as the expectation (not read from the code's table) */
static const u64 ids_34[] = { 0x7, 0x8, 0x9, 0xA, 0xD, 0x500, 0x501, 0x520,
			      0x530, 0x540, 0x541, 0x600 };
static const u64 ids_314[] = { 0x7, 0x8, 0x9, 0xA, 0xD, 0x30, 0x40, 0x500,
			       0x501, 0x520, 0x530, 0x540, 0x541, 0x600 };

struct store {
	struct refs_vbr v;
	struct refs_dev *dev;
	struct refs_pctx pc;
	u32 next, nslots, cpp, puts;
	u64 clock;
};

static int st_put(void *ctx, const struct refs_wnode *n,
		  const struct refs_pageref *old, struct refs_pageref *out)
{
	struct store *h = ctx;
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 j;
	int ret;

	if (h->next >= h->nslots)
		return -ENOSPC;
	for (j = 0; j < h->cpp; j++)
		lcns[j] = ST_FIRST + (u64)h->next * h->cpp + j;
	h->next++;
	h->puts++;
	refs_wnode_args(n, &a);
	a.volsig = RB_VOLSIG;
	a.clock = ++h->clock;
	a.lcns = lcns;
	ret = refs_wpage_init(&pg, &a);
	if (!ret)
		ret = refs_wnode_emit(n, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret)
		ret = refs_dev_write(h->dev, lcns[0] * h->v.cluster_size, pg.data,
				     pg.size);
	if (!ret)
		*out = pg.ref;
	refs_wpage_free(&pg);
	return ret;
}

static const struct refs_wtree_ops st_ops = { .put = st_put };

static struct store *st_open(struct kunit *test, unsigned int lay)
{
	const struct refs_bparams *bp = &bp_lay[lay];
	struct store *h = kunit_kzalloc(test, sizeof(*h), GFP_KERNEL);
	u8 sec[REFS_VBR_SECTOR_SIZE];
	u8 *zero = refs_zalloc(rb_bytes(bp));

	KUNIT_ASSERT_NOT_NULL(test, h);
	KUNIT_ASSERT_NOT_NULL(test, zero);
	rb_vbr(sec, bp);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp), false,
					     &h->v), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(zero, rb_bytes(bp), &h->dev), 0);
	refs_free(zero);
	h->pc.dev = h->dev;
	h->pc.v = &h->v;
	h->pc.volsig = RB_VOLSIG;
	h->cpp = h->v.clusters_per_page;
	h->nslots = (bp->clusters - ST_FIRST) / h->cpp;
	return h;
}

static void st_close(struct store *h)
{
	refs_dev_put(h->dev);
}

static const struct refs_wobj_policy *pol_of(struct kunit *test, u8 minor)
{
	const struct refs_wobj_policy *p;

	KUNIT_ASSERT_EQ(test, refs_wobj_policy_get(minor, &p), 0);
	return p;
}

static void expect_ids(struct kunit *test, const struct refs_wfmt_set *s,
		       u8 minor)
{
	const u64 *ids = minor == 14 ? ids_314 : ids_34;
	u32 n = minor == 14 ? ARRAY_SIZE(ids_314) : ARRAY_SIZE(ids_34), i;

	KUNIT_ASSERT_EQ(test, s->nobj, n);
	for (i = 0; i < n; i++)
		KUNIT_EXPECT_EQ(test, s->obj[i].id, ids[i]);
}

/* T025: the objects, counters and fields per version */
static void wfmt_set(struct kunit *test)
{
	static const u8 minors[] = { 4, 7, 14 };
	unsigned int m, i;

	for (m = 0; m < ARRAY_SIZE(minors); m++) {
		u8 minor = minors[m];
		const struct refs_wobj_policy *p = pol_of(test, minor);
		struct refs_wfmt_set s;

		KUNIT_ASSERT_EQ(test, refs_wfmt_set(p, NULL, &s), 0);
		expect_ids(test, &s, minor);
		/* the parent-child row 0x600 to 0x520 (F-WR-025) */
		KUNIT_EXPECT_EQ(test, s.pc.parent, 0x600ULL);
		KUNIT_EXPECT_EQ(test, s.pc.child, 0x520ULL);
		/* the object table root (F-WR-039, Q-094 (4)) */
		KUNIT_EXPECT_EQ(test, s.last_id, minor == 4 ? 0ULL : 0x700ULL);
		KUNIT_EXPECT_EQ(test, s.root_one, minor == 4 ? 0ULL : 1ULL);
		KUNIT_EXPECT_EQ(test, s.off70, minor == 14 ? 0xEULL : 0xCULL);
		KUNIT_EXPECT_EQ(test, s.off70, (u64)s.nobj);
		/* the system files of 0x520 (F-WR-069): none on 3.14 */
		KUNIT_EXPECT_EQ(test, s.nsysfiles, minor == 14 ? 0U : 3U);
		if (minor != 14) {
			KUNIT_EXPECT_EQ(test, s.sysfiles[0], 0x100ULL);
			KUNIT_EXPECT_EQ(test, s.sysfiles[1], 0x200ULL);
			KUNIT_EXPECT_EQ(test, s.sysfiles[2], 0x400ULL);
		}
		for (i = 0; i < s.nobj; i++) {
			const struct refs_wfmt_row *r = &s.obj[i];
			bool dir = r->id == 0x520 || r->id == 0x600;

			/* value lengths of F-OBJ-012: directories have a payload */
			KUNIT_EXPECT_EQ(test, r->has_payload, dir);
			KUNIT_EXPECT_EQ(test, r->val_len,
					minor == 14 ? (dir ? 88U : 80U) :
						      (dir ? 248U : 240U));
			if (r->id == 0x520)
				KUNIT_EXPECT_EQ(test, r->payload, 0x500ULL);
			if (r->id == 0x600)
				KUNIT_EXPECT_EQ(test, r->payload, 1ULL);
			/* +0x58 of the own record: the counter on 3.4 and 3.7 */
			KUNIT_EXPECT_EQ(test, r->rec_counter,
					dir && minor != 14 ? r->payload : 0ULL);
		}
	}
}

static u64 payload_of(const struct refs_wfmt_set *s, u64 id)
{
	u32 i;

	for (i = 0; i < s->nobj; i++)
		if (s->obj[i].id == id)
			return s->obj[i].payload;
	return ~0ULL;
}

/* T026: a value no fact states is never defaulted */
static void wfmt_nodata(struct kunit *test)
{
	static const u8 minors[] = { 4, 7, 14 };
	unsigned int m, k;

	for (m = 0; m < ARRAY_SIZE(minors); m++) {
		const struct refs_wobj_policy *p = pol_of(test, minors[m]);

		for (k = 0; k < 3; k++) {
			struct refs_wobj_policy q = *p;
			struct refs_wfmt_over over = {};
			struct refs_wfmt_set s;

			/* the marker: the fact is missing */
			if (k == 0)
				q.fmt_ctr_520.known = false;
			else if (k == 1)
				q.fmt_ctr_600.known = false;
			else
				q.fmt_off70.known = false;
			KUNIT_EXPECT_EQ(test, refs_wfmt_set(&q, NULL, &s), -ENODATA);
			KUNIT_EXPECT_EQ(test, refs_wfmt_set(&q, &over, &s), -ENODATA);
			/* a test passes the value */
			over.has_520 = k == 0;
			over.has_600 = k == 1;
			over.has_70 = k == 2;
			over.ctr_520 = 0x1234;
			over.ctr_600 = 0x4321;
			over.off70 = p->nfmt;
			KUNIT_ASSERT_EQ(test, refs_wfmt_set(&q, &over, &s), 0);
			if (k == 0)
				KUNIT_EXPECT_EQ(test, payload_of(&s, 0x520), 0x1234ULL);
			if (k == 1)
				KUNIT_EXPECT_EQ(test, payload_of(&s, 0x600), 0x4321ULL);
			/* with the facts, an override still wins (a test only) */
			over.has_520 = true;
			KUNIT_ASSERT_EQ(test, refs_wfmt_set(p, &over, &s), 0);
			KUNIT_EXPECT_EQ(test, payload_of(&s, 0x520), 0x1234ULL);
			KUNIT_EXPECT_EQ(test, payload_of(&s, 0x600),
					k == 1 ? 0x4321ULL : 1ULL);
		}
	}
}

/* Roots of invented object tables, one distinct page each */
static void mk_roots(struct kunit *test, struct refs_wfmt_root *roots,
		     const struct refs_wfmt_set *s, u32 cpp)
{
	u8 data[64];
	u32 i, j;

	for (i = 0; i < s->nobj; i++) {
		u64 lcns[REFS_REF_LCNS] = {};

		memset(data, i + 1, sizeof(data));
		for (j = 0; j < cpp; j++)
			lcns[j] = 0x10000 + i * 8 + j;
		roots[i].id = s->obj[i].id;
		KUNIT_ASSERT_EQ(test,
				refs_pageref_build(&roots[i].root,
						   refs_wr_page_csum_type(),
						   lcns, cpp, data, sizeof(data)),
				0);
	}
}

struct seen {
	u64 ids[REFS_WFMT_MAX_OBJ];
	struct refs_wobjrow r[REFS_WFMT_MAX_OBJ];
	u32 vlen[REFS_WFMT_MAX_OBJ];
	u64 payload[REFS_WFMT_MAX_OBJ];
	bool has[REFS_WFMT_MAX_OBJ];
	u64 lsn[REFS_WFMT_MAX_OBJ];
	struct refs_pageref root[REFS_WFMT_MAX_OBJ];
	u32 n;
	u32 cpp;
};

static int seen_row(void *ctx, const struct refs_row *row)
{
	struct seen *s = ctx;
	struct refs_object o;

	if (s->n >= REFS_WFMT_MAX_OBJ || refs_obj_parse(row, s->cpp, &o))
		return -EUCLEAN;
	s->ids[s->n] = o.id;
	s->root[s->n] = o.root;
	s->vlen[s->n] = row->val_len;
	if (refs_wobj_fields(row->val, row->val_len, &s->lsn[s->n], &s->has[s->n],
			     &s->payload[s->n]))
		return -EUCLEAN;
	s->n++;
	return 0;
}

/* T027, T030, T031: the three tables built and read back */
static void wfmt_build(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < NLAY; lay++) {
		struct store *h = st_open(test, lay);
		u8 minor = bp_lay[lay].minor;
		struct refs_wfmt_root *roots = kunit_kzalloc(test, REFS_WFMT_MAX_OBJ *
							     sizeof(*roots), GFP_KERNEL);
		struct refs_wfmt_result *resp = kunit_kzalloc(test, sizeof(*resp),
							      GFP_KERNEL);
		struct seen *sp = kunit_kzalloc(test, sizeof(*sp), GFP_KERNEL);
		struct refs_wfmt_set set;
		struct refs_wobjroot f0, f5;
		struct refs_tree t0, t5, tp;
		const char *why = NULL;
		u32 i, pages = 0;
		u8 row[32];
		struct refs_wfmt_args a = { .v = &h->v, .ops = &st_ops, .ops_ctx = h,
					    .lsn = T_LSN, .roots = roots };

		KUNIT_ASSERT_TRUE(test, roots && resp && sp);
		sp->cpp = h->cpp;
		KUNIT_ASSERT_EQ(test, refs_wfmt_set(pol_of(test, minor), NULL, &set), 0);
		mk_roots(test, roots, &set, h->cpp);
		a.nroots = set.nobj;
		/* one row has a value of its own */
		roots[3].has_lsn = true;
		roots[3].lsn = 2;
		KUNIT_ASSERT_EQ(test, refs_wfmt_objects(&a, resp), 0);
		KUNIT_EXPECT_EQ(test, resp->set.nobj, set.nobj);
		for (i = 0; i < 2; i++) {
			KUNIT_EXPECT_EQ(test, resp->obj[i].rows, (u64)set.nobj);
			KUNIT_EXPECT_EQ(test, resp->obj[i].pages_below, 0ULL);
		}
		KUNIT_EXPECT_EQ(test, resp->pc.rows, 1ULL);
		KUNIT_EXPECT_EQ(test, h->puts, 3U);
		t0 = (struct refs_tree){ .pc = &h->pc, .root = &resp->obj[0].root,
					 .table_id = REFS_TID_OBJECT,
					 .cmp = refs_cmp_obj_key };
		t5 = (struct refs_tree){ .pc = &h->pc, .root = &resp->obj[1].root,
					 .table_id = REFS_TID_OBJECT2,
					 .cmp = refs_cmp_obj_key };
		tp = (struct refs_tree){ .pc = &h->pc, .root = &resp->pc.root,
					 .table_id = 3, .cmp = refs_cmp_pc_key };
		/* the reader lists the expected IDs, with their roots and counters */
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&t0, seen_row, sp, NULL), 0);
		KUNIT_ASSERT_EQ(test, sp->n, set.nobj);
		for (i = 0; i < sp->n; i++) {
			KUNIT_EXPECT_EQ(test, sp->ids[i], set.obj[i].id);
			KUNIT_EXPECT_EQ(test, sp->vlen[i], set.obj[i].val_len);
			KUNIT_EXPECT_EQ(test, sp->has[i], set.obj[i].has_payload);
			KUNIT_EXPECT_EQ(test, sp->payload[i],
					set.obj[i].has_payload ? set.obj[i].payload : 0ULL);
			/* every format row has the same +0x18 (T031) */
			KUNIT_EXPECT_EQ(test, sp->lsn[i], i == 3 ? 2ULL : T_LSN);
			KUNIT_EXPECT_EQ(test, sp->root[i].lcn[0], roots[i].root.lcn[0]);
			KUNIT_EXPECT_EQ(test, sp->root[i].digest, roots[i].root.digest);
		}
		/* both copies equal, byte for byte */
		KUNIT_EXPECT_EQ(test, refs_wobj_verify_pair(&h->pc, NULL, &resp->obj[0].root,
							    &resp->obj[1].root), 0);
		KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&t0, WCHK_WRITER, &pages, &why),
				    0, "checker: %s", why ? why : "?");
		KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&t5, WCHK_WRITER, &pages, &why),
				    0, "checker: %s", why ? why : "?");
		KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&tp, WCHK_WRITER, &pages, &why),
				    0, "checker: %s", why ? why : "?");
		/* the root page fields of both copies */
		KUNIT_ASSERT_EQ(test, refs_wobjroot_read(&h->pc, NULL, &resp->obj[0].root,
							 REFS_TID_OBJECT, &f0), 0);
		KUNIT_ASSERT_EQ(test, refs_wobjroot_read(&h->pc, NULL, &resp->obj[1].root,
							 REFS_TID_OBJECT2, &f5), 0);
		KUNIT_EXPECT_MEMEQ(test, &f0, &f5, sizeof(f0));
		KUNIT_EXPECT_EQ(test, f0.rows, set.off70);
		KUNIT_EXPECT_EQ(test, f0.one, set.root_one);
		KUNIT_EXPECT_EQ(test, f0.last_id, set.last_id);
		KUNIT_EXPECT_EQ(test, f0.highest, 0x600ULL);
		/* the parent-child row */
		refs_pc_key(row, 0x600, 0x520);
		{
			struct refs_pc pc = {};
			struct refs_row rr = { .key = row, .key_len = 32, .val = row,
					       .val_len = 32 };

			KUNIT_EXPECT_EQ(test, refs_pc_parse(&rr, &pc), 0);
			KUNIT_EXPECT_EQ(test, pc.child, resp->set.pc.child);
		}
		/* T030: the record counters come from the same rows */
		for (i = 0; i < set.nobj; i++)
			if (set.obj[i].id == 0x600 && minor != 14)
				KUNIT_EXPECT_EQ(test, set.obj[i].rec_counter, 1ULL);
		st_close(h);
	}
}

/* The arguments are checked before anything is built */
static void wfmt_args(struct kunit *test)
{
	struct store *h = st_open(test, 1);
	struct refs_wfmt_root *roots = kunit_kzalloc(test, REFS_WFMT_MAX_OBJ *
						     sizeof(*roots), GFP_KERNEL);
	struct refs_wfmt_result *res = kunit_kzalloc(test, sizeof(*res), GFP_KERNEL);
	struct refs_wfmt_args a = { .v = &h->v, .ops = &st_ops, .ops_ctx = h,
				    .lsn = 1, .roots = roots };
	struct refs_wfmt_set set;
	struct refs_wobj_policy q = *pol_of(test, 7);

	KUNIT_ASSERT_TRUE(test, roots && res);
	KUNIT_ASSERT_EQ(test, refs_wfmt_set(&q, NULL, &set), 0);
	mk_roots(test, roots, &set, h->cpp);
	/* no arguments, no roots, no result: refused, nothing read from NULL */
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(NULL, res), -EINVAL);
	a.nroots = set.nobj;
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(&a, NULL), -EINVAL);
	a.roots = NULL;
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(&a, res), -EINVAL);
	a.roots = roots;
	/* one root short */
	a.nroots = set.nobj - 1;
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(&a, res), -EINVAL);
	/* a root twice, one missing */
	a.nroots = set.nobj;
	roots[3].id = roots[2].id;
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(&a, res), -EINVAL);
	roots[3].id = set.obj[3].id;
	/* +0x70 that is not the row count cannot be written */
	a.pol = &q;
	q.fmt_off70.val = 99;
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(&a, res), -EINVAL);
	q.fmt_off70.val = set.nobj;
	/* the marker: -ENODATA before any page is written */
	q.fmt_ctr_520.known = false;
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(&a, res), -ENODATA);
	KUNIT_EXPECT_EQ(test, h->puts, 0U);
	/* a version without rules */
	a.pol = NULL;
	h->v.minor = 9;
	KUNIT_EXPECT_EQ(test, refs_wfmt_objects(&a, res), -EOPNOTSUPP);
	st_close(h);
}

/*
 * The set built inside a write transaction (refs_wtree_tx_ops): rows whose
 * root is a page of the same transaction get their digest patched at the
 * commit; the roots 0, 5 and 4 are stored by the caller.
 */
static void wfmt_tx(struct kunit *test)
{
	int lay;

	for (lay = 0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct refs_wfmt_root *roots = kunit_kzalloc(test, REFS_WFMT_MAX_OBJ *
							     sizeof(*roots), GFP_KERNEL);
		struct refs_wfmt_result *res = kunit_kzalloc(test, sizeof(*res),
							     GFP_KERNEL);
		struct refs_wtree_tx ctx;
		struct refs_wfmt_set set;
		struct refs_wbulk wb = {};
		struct refs_pageref dummy;
		struct refs_wfmt_args a = { .ops = &refs_wtree_tx_ops, .ops_ctx = &ctx,
					    .roots = roots, .lsn = WFX_LOG_POS };
		struct refs_page *pg;
		struct refs_object ob;
		u32 i;

		KUNIT_ASSERT_TRUE(test, roots && res);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		ctx.tx = &w->tx;
		ctx.table_id = 0x7000;
		a.v = &w->vol->vbr;
		/* one empty table as the page every object's root names */
		wb.v = a.v;
		wb.ops = a.ops;
		wb.ops_ctx = &ctx;
		wb.table_id = 0x7000;
		wb.schema = 0x150;
		wb.cmp = refs_cmp_obj_key;
		KUNIT_ASSERT_EQ(test, refs_wtree_bulk(&wb, NULL, 0, &dummy, NULL, NULL), 0);
		KUNIT_ASSERT_EQ(test, refs_wfmt_set(pol_of(test, a.v->minor), NULL, &set), 0);
		for (i = 0; i < set.nobj; i++) {
			roots[i].id = set.obj[i].id;
			roots[i].root = dummy;
		}
		a.nroots = set.nobj;
		KUNIT_ASSERT_EQ(test, refs_wfmt_objects(&a, res), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&w->tx, REFS_ROOT_OBJECT,
							&res->obj[0].root), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&w->tx, REFS_ROOT_OBJECT2,
							&res->obj[1].root), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_set_root(&w->tx, REFS_ROOT_PARENT_CHILD,
							&res->pc.root), 0);
		finish(w);
		/* the reader lists the IDs; every row's root is the real page */
		KUNIT_EXPECT_EQ(test, count_tree(w, REFS_ROOT_OBJECT), set.nobj);
		KUNIT_EXPECT_EQ(test, count_tree(w, REFS_ROOT_OBJECT2), set.nobj);
		KUNIT_EXPECT_EQ(test, count_tree(w, REFS_ROOT_PARENT_CHILD), 1U);
		verify_pair(w);
		for (i = 0; i < set.nobj; i++) {
			KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, set.obj[i].id, &ob), 0);
			KUNIT_EXPECT_NE(test, ob.root.digest, 0ULL);
			/* the page is there, with the table ID it was built with */
			KUNIT_ASSERT_EQ(test, refs_page_read(&w->vol->pc, &w->vol->cmap,
							     &ob.root, 0x7000,
							     REFS_PAGE_ROOT, &pg), 0);
			refs_page_put(pg);
		}
		wfx_free(w);
	}
}

static struct kunit_case refs_wfmt_test_cases[] = {
	KUNIT_CASE(wfmt_tx),
	KUNIT_CASE(wfmt_set),
	KUNIT_CASE(wfmt_nodata),
	KUNIT_CASE(wfmt_build),
	KUNIT_CASE(wfmt_args),
	{}
};

static struct kunit_suite refs_wfmt_test_suite = {
	.name = "refs_wfmt",
	.test_cases = refs_wfmt_test_cases,
};

kunit_test_suite(refs_wfmt_test_suite);
