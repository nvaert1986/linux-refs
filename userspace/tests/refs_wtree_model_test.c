// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtree_model_test.c - the model test of the B+ tree writer (spec 032
 * part F, T040, T041). Seeded operation streams (inserts in order, reverse
 * and shuffled, long name keys; updates of the same size, growing and
 * shrinking; deletes of single rows, of runs, of every second row and of
 * all rows; a bulk build followed by random edits) run on a tree in the
 * page store of refs_wmodel.c, on every version (3.4, 3.7, 3.14) and
 * cluster size (4 KiB, 64 KiB), with a commit every few operations. After
 * every operation the tree equals the in-memory model (iteration, sampled
 * lookups and floors), the counters equal a recount, every page passes
 * the F-BTREE-062 checks, no empty leaf sits below the root and no page
 * leaked.
 *
 * Failure injection (T041): the store's allocator refuses the k-th take,
 * the device fails the k-th page write, for every k of a short stream; the
 * edit returns an error, the handle fails and the committed tree is the
 * old one. The same inside a write transaction of spec 030 on a builder
 * volume: the fixture's allocator refuses the k-th take of an edit, the
 * recording device fails the k-th event of the commit. Userspace only;
 * the keys and values are invented.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_ns.h"
#include "refs_util.h"
#include "refs_wdev.h"
#include "refs_wdirrow.h"
#include "refs_wtree.h"
#include "refs_wtx_int.h"
#include "tests/refs_wchk.h"
#include "tests/refs_wfix.h"
#include "tests/refs_wmodel.h"

#define NLAY	6
#define CAPM	4096

/* Stores of 16 MiB: room for the trees and for the pages freed in a commit */
static const struct refs_bparams mbp[NLAY] = {
	{ 4, 4096, 4096 }, { 7, 4096, 4096 }, { 14, 4096, 4096 },
	{ 4, 65536, 256 }, { 7, 65536, 256 }, { 14, 65536, 256 },
};

/* Stores of the failure loops: one per loop, room for a stream uncommitted */
static const struct refs_bparams fbp[NLAY] = {
	{ 4, 4096, 1024 }, { 7, 4096, 1024 }, { 14, 4096, 1024 },
	{ 4, 65536, 192 }, { 7, 65536, 192 }, { 14, 65536, 192 },
};

/* --- the stream runner ------------------------------------------------------ */

struct run {
	struct kunit *test;
	struct wm h;
	unsigned int lay;
	const char *phase;
	u64 rng;
	u32 every;	/* commit after this many operations */
	u32 since;
	u32 vbase;	/* value lengths: vbase + a share of vvar by the id */
	u32 vvar;
	bool failed;
};

static u64 rnd(struct run *r)
{
	r->rng ^= r->rng << 13;
	r->rng ^= r->rng >> 7;
	r->rng ^= r->rng << 17;
	return r->rng;
}

static u32 plen_of(const struct run *r, u64 id)
{
	return r->vbase + (u32)((id * 2654435761UL >> 7) % r->vvar);
}

static void report(struct run *r, const char *why)
{
	if (r->failed)
		return;
	r->failed = true;
	fprintf(stderr,
		"    wtree model: layout %u (3.%u, %u KiB) phase %s op %llu: %s (rows %u, last bad return %d)\n",
		r->lay, mbp[r->lay].minor, mbp[r->lay].cluster_size >> 10,
		r->phase, (unsigned long long)r->h.nops, why, r->h.nm,
		r->h.last_bad);
}

/* After every operation: the full check, and a commit every few */
static void step(struct run *r)
{
	const char *why = NULL;
	int ret = wm_check(&r->h, &why);

	if (ret)
		report(r, why);
	KUNIT_ASSERT_EQ(r->test, ret, 0);
	if (++r->since >= r->every) {
		wm_commit(&r->h);
		r->since = 0;
		ret = wm_check_committed(&r->h, &why);
		if (ret)
			report(r, why);
		KUNIT_ASSERT_EQ(r->test, ret, 0);
	}
}

static void ins(struct run *r, u64 id)
{
	wm_insert(&r->h, id, 0, plen_of(r, id));
	step(r);
}

static void upd(struct run *r, u64 id, u32 plen)
{
	bool found;
	u32 pos = wm_find(&r->h, id, &found);
	u8 gen = found ? r->h.m[pos].gen + 1 : 0;

	wm_update(&r->h, id, gen, plen);
	step(r);
}

static void del(struct run *r, u64 id)
{
	wm_delete(&r->h, id);
	step(r);
}

static void run_open_kind(struct kunit *test, struct run *r, unsigned int lay,
			  enum wm_kind kind, u32 namelen, u32 every, u16 root16)
{
	u32 ps;

	memset(r, 0, sizeof(*r));
	r->test = test;
	r->lay = lay;
	r->every = every;
	r->rng = 0x9e3779b97f4a7c15ULL ^ (lay * 0x100000001b3ULL) ^ every;
	KUNIT_ASSERT_EQ(test, wm_open_kind(&r->h, &mbp[lay], NULL, kind, namelen,
					   CAPM, true, root16), 0);
	/* 25 to 50 rows of object keys per leaf, fewer with long names */
	ps = r->h.v.page_size;
	r->vbase = ps / 80;
	r->vvar = ps / 80;
}

static void run_open(struct kunit *test, struct run *r, unsigned int lay,
		     bool names, u32 namelen, u32 every)
{
	run_open_kind(test, r, lay, names ? WM_KIND_NAME : WM_KIND_OBJ, namelen,
		      every, 0);
}

static u32 umin(u32 a, u32 b)
{
	return a < b ? a : b;
}

static void shuffle(struct run *r, u64 *v, u32 n)
{
	u32 i;

	for (i = n; i > 1; i--) {
		u32 j = rnd(r) % i;
		u64 t = v[i - 1];

		v[i - 1] = v[j];
		v[j] = t;
	}
}

/* The model's ids as a list (the model changes while the list is used) */
static u32 ids_now(struct run *r, u64 *out)
{
	u32 i;

	for (i = 0; i < r->h.nm; i++)
		out[i] = r->h.m[i].id;
	return r->h.nm;
}

/* --- T040: the streams -------------------------------------------------------- */

static void stream_kind(struct kunit *test, unsigned int lay, u32 n,
			enum wm_kind kind, u16 root16)
{
	static struct run r;
	u64 *v = kunit_kzalloc(test, CAPM * sizeof(*v), GFP_KERNEL);
	u32 i, k, cnt, max;

	KUNIT_ASSERT_NOT_NULL(test, v);
	run_open_kind(test, &r, lay, kind, 0, 7, root16);
	max = wm_plen_max(&r.h);
	r.phase = "insert in order";
	for (i = 0; i < n; i++)
		ins(&r, 4 * (i + 1));
	/* more than a root: the tests of other schemas need separators */
	KUNIT_EXPECT_GE(test, r.h.max_levels, n >= 240 ? 2U : 1U);
	r.phase = "update same size";
	for (i = 0; i < n / 4; i++) {
		u32 p = rnd(&r) % r.h.nm;

		upd(&r, r.h.m[p].id, r.h.m[p].plen);
	}
	r.phase = "update grow";
	for (i = 0; i < n / 4; i++) {
		u32 p = rnd(&r) % r.h.nm;

		upd(&r, r.h.m[p].id, umin(max, r.h.m[p].plen * 3 + 64));
	}
	r.phase = "update shrink";
	for (i = 0; i < n / 4; i++) {
		u32 p = rnd(&r) % r.h.nm;

		upd(&r, r.h.m[p].id, r.h.m[p].plen / 4 + 1);
	}
	r.phase = "misses";
	ins(&r, r.h.m[0].id);
	upd(&r, 1, 8);
	del(&r, 3);
	r.phase = "delete single";
	for (i = 0; i < n / 8; i++)
		del(&r, r.h.m[rnd(&r) % r.h.nm].id);
	r.phase = "delete runs";
	for (k = 0; k < 6 && r.h.nm > 30; k++) {
		u32 at = rnd(&r) % (r.h.nm - 20);

		cnt = 1 + rnd(&r) % 20;
		for (i = 0; i < cnt; i++)
			del(&r, r.h.m[at].id);
	}
	r.phase = "insert reverse";
	for (i = n; i > 0; i--)
		ins(&r, 4 * i - 2);
	r.phase = "delete every second";
	cnt = ids_now(&r, v);
	for (i = 0; i < cnt; i += 2)
		del(&r, v[i]);
	r.phase = "insert shuffled";
	for (i = 0; i < n; i++)
		v[i] = 4 * i + 1;
	shuffle(&r, v, n);
	for (i = 0; i < n; i++)
		ins(&r, v[i]);
	r.phase = "delete all";
	cnt = ids_now(&r, v);
	shuffle(&r, v, cnt);
	for (i = 0; i < cnt; i++)
		del(&r, v[i]);
	KUNIT_EXPECT_EQ(test, r.h.nm, 0);
	r.phase = "insert after empty";
	for (i = 0; i < 40; i++)
		ins(&r, 1000 + i);
	wm_close(&r.h);
}

static void stream_obj(struct kunit *test, unsigned int lay, u32 n)
{
	stream_kind(test, lay, n, WM_KIND_OBJ, 0);
}

static void stream_names(struct kunit *test, unsigned int lay, u32 n,
			 u32 namelen)
{
	static struct run r;
	u64 *v = kunit_kzalloc(test, CAPM * sizeof(*v), GFP_KERNEL);
	u32 i, cnt;

	KUNIT_ASSERT_NOT_NULL(test, v);
	run_open(test, &r, lay, true, namelen, 5);
	r.vbase = r.h.v.page_size / 200;
	r.vvar = r.h.v.page_size / 100;
	r.phase = "names: insert shuffled";
	for (i = 0; i < n; i++)
		v[i] = 10 * (i + 1);
	shuffle(&r, v, n);
	for (i = 0; i < n; i++)
		ins(&r, v[i]);
	r.phase = "names: insert reverse";
	for (i = n; i > 0; i--)
		ins(&r, 10 * i + 5);
	r.phase = "names: update grow and shrink";
	for (i = 0; i < n / 2; i++) {
		u32 p = rnd(&r) % r.h.nm;

		upd(&r, r.h.m[p].id, i % 2 ? r.h.m[p].plen / 3 + 1 :
		    umin(wm_plen_max(&r.h), r.h.m[p].plen * 4));
	}
	r.phase = "names: delete every second";
	cnt = ids_now(&r, v);
	for (i = 1; i < cnt; i += 2)
		del(&r, v[i]);
	r.phase = "names: delete all in order";
	cnt = ids_now(&r, v);
	for (i = 0; i < cnt; i++)
		del(&r, v[i]);
	KUNIT_EXPECT_EQ(test, r.h.nm, 0);
	wm_close(&r.h);
}

/*
 * Three levels: long names (long separators, few rows per inner node) and
 * big values (few rows per leaf); inner nodes split, and empty out again
 */
static void stream_deep(struct kunit *test, unsigned int lay, u32 n)
{
	static struct run r;
	u64 *v = kunit_kzalloc(test, CAPM * sizeof(*v), GFP_KERNEL);
	u32 i, cnt;

	KUNIT_ASSERT_NOT_NULL(test, v);
	run_open(test, &r, lay, true, WM_NAME_MAX, 9);
	r.vbase = wm_plen_max(&r.h) / 2;
	r.vvar = wm_plen_max(&r.h) / 2;
	r.phase = "deep: insert shuffled";
	for (i = 0; i < n; i++)
		v[i] = 2 * (i + 1);
	shuffle(&r, v, n);
	for (i = 0; i < n; i++)
		ins(&r, v[i]);
	KUNIT_EXPECT_GE(test, r.h.max_levels, 3);
	r.phase = "deep: delete every second";
	cnt = ids_now(&r, v);
	for (i = 0; i < cnt; i += 2)
		del(&r, v[i]);
	r.phase = "deep: delete all shuffled";
	cnt = ids_now(&r, v);
	shuffle(&r, v, cnt);
	for (i = 0; i < cnt; i++)
		del(&r, v[i]);
	KUNIT_EXPECT_EQ(test, r.h.nm, 0);
	wm_close(&r.h);
}

/* A bulk build, then random edits with misses */
static void stream_bulk_kind(struct kunit *test, unsigned int lay, u32 n,
			     u32 ops, enum wm_kind kind, u16 root16)
{
	static struct run r;
	u64 *v = kunit_kzalloc(test, CAPM * sizeof(*v), GFP_KERNEL);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, v);
	run_open_kind(test, &r, lay, kind, 0, 11, root16);
	for (i = 0; i < n; i++)
		v[i] = 3 * (i + 1);
	r.phase = "bulk";
	KUNIT_ASSERT_EQ(test, wm_bulk(&r.h, v, n, r.vbase + r.vvar / 2, 0), 0);
	step(&r);
	r.phase = "edits after bulk";
	for (i = 0; i < ops; i++) {
		u32 c = rnd(&r) % 10;
		u64 id = 1 + rnd(&r) % (3 * n + 30);

		if (c < 4)
			ins(&r, id);
		else if (c < 6)
			upd(&r, id, 1 + rnd(&r) % wm_plen_max(&r.h));
		else
			del(&r, id);
	}
	wm_close(&r.h);
}

static void stream_bulk(struct kunit *test, unsigned int lay, u32 n, u32 ops)
{
	stream_bulk_kind(test, lay, n, ops, WM_KIND_OBJ, 0);
}

/* T040 on every version and cluster size */
static void wtree_model_streams(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < NLAY; lay++) {
		stream_obj(test, lay, 360);
		stream_names(test, lay, 120, 100);
		stream_names(test, lay, 60, 12);
		stream_bulk(test, lay, 400, 500);
		stream_deep(test, lay, mbp[lay].cluster_size == 4096 ? 160 : 400);
	}
}

/*
 * Tables of other schemas: a stream table (separators are VCNs, F-BTREE-063),
 * a table whose rows start their value with the key (F-BTREE-066), and roots
 * that carry a nonzero index root +0x16 (F-BTREE-065) which every edit, root
 * split, root shrink and bulk build must keep as it was loaded
 */
static void wtree_model_schemas(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < NLAY; lay++) {
		stream_kind(test, lay, 240, WM_KIND_STREAM, 0);
		stream_kind(test, lay, 240, WM_KIND_KEYED, 0);
		stream_kind(test, lay, 240, WM_KIND_OBJ, 1);
		stream_kind(test, lay, 240, WM_KIND_STREAM, 2);
		stream_bulk_kind(test, lay, 300, 200, WM_KIND_STREAM, 1);
		stream_bulk_kind(test, lay, 300, 200, WM_KIND_KEYED, 2);
	}
}

/*
 * An allocator table: every separator is (last block of its page or above,
 * 1) after every edit (F-V1X-061). A last row that grows raises it; the form
 * of the writer up to 2.0.0-beta6 is gone once a row of the page is written,
 * whichever row it is, by an update or an insert.
 */
static void wtree_model_ranges(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < NLAY; lay++) {
		static struct run r;
		u64 ids[64];
		bool found;
		u32 i, n, pos;

		stream_kind(test, lay, 240, WM_KIND_RANGE, 0);
		run_open_kind(test, &r, lay, WM_KIND_RANGE, 0, 7, 0);
		r.phase = "ranges in order";
		for (i = 0; i < 240; i++)
			ins(&r, 4 * (i + 1));
		r.phase = "the last row of a page grows";
		KUNIT_ASSERT_EQ(test, wm_old_seps(&r.h, ids, 64, &n), 0);
		KUNIT_ASSERT_TRUE(test, n >= 2);
		for (i = 0; i < n; i++) {
			pos = wm_find(&r.h, ids[i], &found);
			KUNIT_ASSERT_TRUE(test, found);
			/* the last row itself, or the one before it */
			upd(&r, r.h.m[pos - i % 2].id, r.h.m[pos - i % 2].plen);
		}
		r.h.old_seps = false;
		step(&r);
		for (i = 0; i < n; i++) {
			r.h.long_id = 0;
			del(&r, ids[i]);
			r.h.long_id = ids[i];
			ins(&r, ids[i]);
			del(&r, ids[i]);
			r.h.long_id = 0;
			ins(&r, ids[i]);
		}
		r.phase = "old separators, inserts";
		KUNIT_ASSERT_EQ(test, wm_old_seps(&r.h, ids, 64, &n), 0);
		for (i = 0; i < n; i++)
			ins(&r, ids[i] - 2);
		r.h.old_seps = false;
		step(&r);
		wm_close(&r.h);
	}
}

/* --- T041: failure injection in the store ------------------------------------ */

#define FSTREAM	32

/* The base: a committed tree of two levels */
static void fail_base(struct kunit *test, struct wm *h, unsigned int lay)
{
	u32 i;

	KUNIT_ASSERT_EQ(test, wm_open(h, &fbp[lay], NULL, false, 0, CAPM, true),
			0);
	for (i = 0; i < 48; i++) {
		KUNIT_ASSERT_EQ(test, wm_insert(h, 10 * (i + 1), 0,
						h->v.page_size / 24), 0);
		/* the small stores need the freed places back */
		if (i % 8 == 7)
			wm_commit(h);
	}
	wm_commit(h);
}

/* Operation @i of the short stream: inserts, updates, deletes. */
static int fail_op(struct wm *h, u32 i)
{
	u32 ps = h->v.page_size;

	switch (i % 4) {
	case 0:
		return wm_insert(h, 10 * (i + 1) + 5, 0, ps / 12);
	case 1:
		return wm_update(h, 10 * (i % 48 + 1), 1, ps / 8);
	case 2:
		return wm_delete(h, 10 * (i / 2 + 1));
	default:
		return wm_update(h, 10 * (i % 48 + 1), 2, 16);
	}
}

/*
 * The store refuses the k-th take (or fails the k-th page write) of the
 * stream, for every k; after each run the harness goes back to the base
 */
static void fail_loop(struct kunit *test, unsigned int lay, bool write)
{
	static struct wm h;
	const char *why = NULL;
	u32 n, k, i, base;

	fail_base(test, &h, lay);
	/* a run without failure: how many takes or writes the stream makes */
	base = write ? h.nwrite : h.ntake;
	for (i = 0; i < FSTREAM; i++)
		fail_op(&h, i);
	KUNIT_ASSERT_EQ(test, wm_check(&h, &why), 0);
	n = (write ? h.nwrite : h.ntake) - base;
	KUNIT_EXPECT_GT(test, n, FSTREAM / 2);
	KUNIT_ASSERT_EQ(test, wm_abort(&h), 0);
	KUNIT_ASSERT_EQ(test, wm_check(&h, &why), 0);
	for (k = 1; k <= n; k++) {
		int ret = 0;

		if (write)
			h.fail_write = h.nwrite + k;
		else
			h.fail_take = h.ntake + k;
		for (i = 0; i < FSTREAM && !ret; i++)
			ret = fail_op(&h, i);
		/* the edit failed with the store's error, the handle too */
		KUNIT_EXPECT_EQ(test, ret, write ? -EIO : -ENOSPC);
		KUNIT_EXPECT_EQ(test, h.bad_ret, 0);
		why = NULL;
		if (wm_check_failed(&h, ret, &why))
			fprintf(stderr, "    wtree fail: layout %u k %u: %s\n",
				lay, k, why);
		KUNIT_EXPECT_EQ(test, wm_check_failed(&h, ret, &why), 0);
		/* back to the committed tree: no page leaked, edits work again */
		KUNIT_ASSERT_EQ(test, wm_abort(&h), 0);
		KUNIT_EXPECT_EQ(test, wm_check(&h, &why), 0);
		KUNIT_EXPECT_EQ(test, wm_insert(&h, 7, 0, 32), 0);
		KUNIT_EXPECT_EQ(test, wm_check(&h, &why), 0);
		KUNIT_ASSERT_EQ(test, wm_abort(&h), 0);
	}
	wm_close(&h);
}

static void wtree_model_fail_store(struct kunit *test)
{
	unsigned int lay;

	for (lay = 0; lay < NLAY; lay++) {
		fail_loop(test, lay, false);
		fail_loop(test, lay, true);
	}
}

/* --- T041: failure injection in a write transaction -------------------------- */

#define OBJ	0x500
#define TXMAX	4096

struct txe {
	struct kunit *test;
	struct wfx *w;
	struct refs_wdev *wd;
	struct refs_tree t;
	struct refs_object o;
	const struct refs_wpolicy *pol;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	u64 *old_ids;
	u64 *new_ids;
	u32 nold, nnew;
	u64 old_clock;
};

static int tx_collect_row(void *ctx, const struct refs_row *row)
{
	u64 **p = ctx;

	if (row->key_len == 16)
		*(*p)++ = refs_le64(row->key + 8);
	return 0;
}

static u32 tx_collect(struct refs_volume *vol, u64 *ids)
{
	struct refs_object o;
	struct refs_tree t = {};
	u64 *p = ids;

	if (refs_obj_lookup(vol, OBJ, &o))
		return ~0U;
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &o.root;
	t.table_id = OBJ;
	t.cmp = refs_cmp_obj_key;
	if (refs_tree_iter(&t, tx_collect_row, &p, NULL))
		return ~0U;
	return p - ids;
}

static struct txe *txe_open(struct kunit *test, int lay)
{
	struct txe *e = kunit_kzalloc(test, sizeof(*e), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, e);
	e->test = test;
	e->w = wfx_make(test, lay);
	wfx_mem(e->w);
	KUNIT_ASSERT_EQ(test, refs_wdev_create(e->w->mem, &e->wd), 0);
	e->w->dev = &e->wd->dev;
	wfx_open(e->w);
	e->old_clock = e->w->vol->ck.clock;
	e->old_ids = kunit_kzalloc(test, TXMAX * sizeof(u64), GFP_KERNEL);
	e->new_ids = kunit_kzalloc(test, TXMAX * sizeof(u64), GFP_KERNEL);
	KUNIT_ASSERT_TRUE(test, e->old_ids && e->new_ids);
	e->nold = tx_collect(e->w->vol, e->old_ids);
	KUNIT_ASSERT_TRUE(test, e->nold < 256);
	return e;
}

static void txe_close(struct txe *e)
{
	wfx_free(e->w);
	refs_wdev_free(e->wd);
}

static void txe_begin(struct txe *e)
{
	struct wfx *w = e->w;

	KUNIT_ASSERT_EQ(e->test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(e->test, refs_obj_lookup(w->vol, OBJ, &e->o), 0);
	memset(&e->t, 0, sizeof(e->t));
	e->t.pc = &w->vol->pc;
	e->t.cmap = &w->vol->cmap;
	e->t.root = &e->o.root;
	e->t.table_id = OBJ;
	e->t.cmp = refs_cmp_obj_key;
	KUNIT_ASSERT_EQ(e->test, refs_wpolicy_get(w->vol->vbr.minor, &e->pol), 0);
	KUNIT_ASSERT_EQ(e->test, refs_wtree_open(&e->wt, &e->t, e->pol), 0);
	KUNIT_ASSERT_EQ(e->test, refs_wtree_attach(&e->wt, &e->ctx, &w->tx), 0);
}

static int cmp_u64(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;

	return x < y ? -1 : x > y;
}

/*
 * The mixed stream of one transaction: inserts that split, updates, deletes
 * of old rows; the expected ids go to @e->new_ids. Return: the first error.
 */
static int tx_stream(struct txe *e, u32 n)
{
	u32 vl = e->w->vol->vbr.page_size / 48;
	u8 key[16], *val = kunit_kzalloc(e->test, 2 * vl, GFP_KERNEL);
	u32 i, j;
	int ret = 0;

	KUNIT_ASSERT_NOT_NULL(e->test, val);
	e->nnew = 0;
	for (i = 0; i < e->nold; i++)
		if (e->old_ids[i] < 100 || i % 3)
			e->new_ids[e->nnew++] = e->old_ids[i];
	for (i = 0; i < n && !ret; i++) {
		/* from both ends inwards: splits at both edges */
		u64 id = 1000 + (i % 2 ? n - 1 - i / 2 : i / 2);

		rb_obj_key(key, id);
		memset(val, (u8)id, 2 * vl);
		ret = refs_wtree_insert(&e->wt, key, 16, val, vl, 0);
		e->new_ids[e->nnew++] = id;
		/* the same row again: a value twice as long, or a short one */
		val[0] ^= 0x5a;
		if (!ret && i % 4 == 1)
			ret = refs_wtree_update(&e->wt, key, 16, val, 2 * vl, 0);
		else if (!ret && i % 4 == 3)
			ret = refs_wtree_update(&e->wt, key, 16, val, 8, 0);
	}
	for (j = 0; j < e->nold && !ret; j++) {
		if (e->old_ids[j] >= 100 && !(j % 3)) {
			rb_obj_key(key, e->old_ids[j]);
			ret = refs_wtree_delete(&e->wt, key, 16);
		}
	}
	qsort(e->new_ids, e->nnew, sizeof(*e->new_ids), cmp_u64);
	return ret;
}

static int tx_commit(struct txe *e)
{
	int ret = refs_wtree_store_obj(&e->wt, OBJ);

	if (ret)
		return ret;
	wfx_touch_required(e->w);
	return refs_wtx_commit(&e->w->tx, true);
}

enum { TST_OLD, TST_NEW, TST_BAD };

/* The state the device holds now: the old ids, the new ones, or neither */
static int tx_state(struct txe *e)
{
	u8 *img = kunit_kzalloc(e->test, e->w->isz, GFP_KERNEL);
	struct refs_dev *d = NULL;
	struct refs_volume *vol = NULL;
	u64 *got = kunit_kzalloc(e->test, TXMAX * sizeof(*got), GFP_KERNEL);
	u32 n;
	int st = TST_BAD;

	KUNIT_ASSERT_TRUE(e->test, img && got);
	wfx_read_all(e->w, img);
	if (refs_memdev_create(img, e->w->isz, &d))
		return TST_BAD;
	if (!refs_volume_open(d, NULL, &vol)) {
		n = tx_collect(vol, got);
		if (vol->ck.clock == e->old_clock && n == e->nold &&
		    !memcmp(got, e->old_ids, n * sizeof(*got)))
			st = TST_OLD;
		else if (vol->ck.clock > e->old_clock && n == e->nnew &&
			 !memcmp(got, e->new_ids, n * sizeof(*got)))
			st = TST_NEW;
		refs_volume_close(vol);
	}
	refs_dev_put(d);
	return st;
}

/*
 * The index of the checkpoint write among the events: the last write at the
 * byte offset of the transaction's target checkpoint place, @off, which the
 * caller read before the commit.
 *
 * Return: true and the index in @idx, or false when there is no such write.
 */
static bool tx_ckpt_event(struct txe *e, u64 off, u32 *idx)
{
	u32 i = refs_wdev_nevents(e->wd);

	while (i--) {
		const struct refs_wev *ev = refs_wdev_event(e->wd, i);

		if (ev->kind == REFS_WEV_WRITE && ev->off == off) {
			*idx = i;
			return true;
		}
	}
	return false;
}

static void wtree_model_fail_tx(struct kunit *test)
{
	int lay;

	for (lay = 0; lay < NLAY; lay++) {
		struct txe *e = txe_open(test, lay);
		u32 n = 72;	/* rows of a 48th of a page: leaves split */
		u32 takes, base, events, ck, k, ev = 0;
		u64 ck_off;

		/* a run without failure: the takes of the edits, the events */
		txe_begin(e);
		base = e->w->al.ntake;
		KUNIT_ASSERT_EQ(test, tx_stream(e, n), 0);
		takes = e->w->al.ntake - base;
		KUNIT_EXPECT_GT(test, takes, 0);
		base = refs_wdev_nevents(e->wd);
		ck_off = e->w->tx.target_lcn * e->w->vol->vbr.cluster_size;
		KUNIT_ASSERT_EQ(test, tx_commit(e), 0);
		events = refs_wdev_nevents(e->wd) - base;
		KUNIT_ASSERT_TRUE(test, tx_ckpt_event(e, ck_off, &ev));
		/* a write of the commit, so ck cannot wrap */
		KUNIT_ASSERT_TRUE(test, ev >= base);
		ck = ev - base;
		KUNIT_EXPECT_EQ(test, tx_state(e), TST_NEW);
		txe_close(e);
		/* the allocator refuses the k-th take of the edits */
		for (k = 1; k <= takes; k++) {
			int ret;

			e = txe_open(test, lay);
			txe_begin(e);
			e->w->al.fail_take = e->w->al.ntake + k;
			ret = tx_stream(e, n);
			KUNIT_EXPECT_EQ(test, ret, -ENOSPC);
			KUNIT_EXPECT_TRUE(test, e->wt.failed);
			KUNIT_EXPECT_EQ(test, refs_wtx_state(&e->w->tx),
					REFS_WTX_FAILED);
			e->w->al.fail_take = 0;
			/* a failed transaction commits nothing */
			KUNIT_EXPECT_NE(test, refs_wtx_commit(&e->w->tx, true), 0);
			refs_wtx_abort(&e->w->tx);
			KUNIT_EXPECT_EQ(test, tx_state(e), TST_OLD);
			txe_close(e);
		}
		/* the device fails the k-th event of the commit */
		for (k = 0; k < events; k++) {
			int st;

			e = txe_open(test, lay);
			txe_begin(e);
			KUNIT_ASSERT_EQ(test, tx_stream(e, n), 0);
			refs_wdev_fail_at(e->wd, refs_wdev_nevents(e->wd) + k);
			KUNIT_EXPECT_EQ(test, tx_commit(e), -EIO);
			KUNIT_EXPECT_EQ(test, refs_wtx_state(&e->w->tx),
					REFS_WTX_FAILED);
			refs_wdev_fail_at(e->wd, REFS_WDEV_NEVER);
			st = tx_state(e);
			/*
			 * before the checkpoint write, and when it fails: the old
			 * tree; when only the flush after it fails: the new one
			 */
			KUNIT_EXPECT_EQ(test, st, k > ck ? TST_NEW : TST_OLD);
			refs_wtx_abort(&e->w->tx);
			txe_close(e);
		}
	}
}

/* --- spec 057 T067: a folder of ReFS 1.x --------------------------------------- */

#define V1X_N		10000	/* names; as many file-ID rows */
#define V1X_BLOCKS	8192
#define V1X_BLOCK	0x4000
#define V1X_DIR		0x701
#define V1X_REC		0x410	/* a file's record */
#define V1X_ROW_FLAG	8

/* The words of a folder's root behind the fixed ones */
static const u8 v1xm_area[0xC0];

/* A page store; places of the last commit are not taken again before the next */
struct v1xm {
	struct kunit *test;
	struct refs_vbr v;
	struct refs_dev *dev;
	struct refs_pctx pc;
	struct refs_tree t;
	struct refs_wtree wt;
	refs_key_cmp cmp;
	u16 *up;
	u8 used[V1X_BLOCKS];
	u32 hint;
	u32 ops;
	bool in[2 * V1X_N];
	u32 n;
	/* what walk() finds */
	u8 last[64];
	u16 lastlen;
	u32 seen;
	u32 names;
	u32 leaves;
	u32 full;	/* leaves of 13 names and nothing else */
	u32 pages;
	u8 rec[V1X_REC];
};

static int v1xm_free(void *ctx, const struct refs_pageref *ref)
{
	struct v1xm *m = ctx;

	if (ref->lcn[0] >= V1X_BLOCKS || m->used[ref->lcn[0]] != 1)
		return -EINVAL;
	m->used[ref->lcn[0]] = 2;
	return 0;
}

static int v1xm_put(void *ctx, const struct refs_wnode *n,
		    const struct refs_pageref *old, struct refs_pageref *out)
{
	u64 lcn[REFS_REF_LCNS] = { 0 };
	struct refs_wpage_args a;
	struct v1xm *m = ctx;
	struct refs_wpage pg;
	u32 i;
	int ret;

	for (i = 0; i < V1X_BLOCKS && m->used[m->hint]; i++)
		m->hint = (m->hint + 1) % V1X_BLOCKS;
	if (i == V1X_BLOCKS)
		return -ENOSPC;
	lcn[0] = m->hint;
	refs_wnode_args(n, &a);
	a.lcns = lcn;
	ret = refs_wpage_init(&pg, &a);
	if (ret)
		return ret;
	ret = refs_wnode_emit(n, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret)
		ret = refs_dev_write_block(m->dev, &m->v, lcn[0], pg.data);
	*out = pg.ref;
	refs_wpage_free(&pg);
	m->used[lcn[0]] = 1;
	return ret || !old ? ret : v1xm_free(ctx, old);
}

static const struct refs_wtree_ops v1xm_ops = {
	.put = v1xm_put,
	.free = v1xm_free,
};

/* After every edit; a commit every 16 */
static void v1xm_done(struct v1xm *m)
{
	u32 i;

	if (++m->ops % 16)
		return;
	for (i = 0; i < V1X_BLOCKS; i++)
		if (m->used[i] == 2)
			m->used[i] = 0;
}

/*
 * Row @i: the names in an order of their own, letters in mixed case, 8.3
 * long; from V1X_N on the file-ID rows
 */
static u16 v1xm_key(u32 i, u8 *k)
{
	char name[16];
	u32 j;

	if (i >= V1X_N) {
		refs_wdir_id_key_1x(V1X_DIR, i - V1X_N + 1, k);
		return REFS_WDIR_ID_KEY_LEN;
	}
	snprintf(name, sizeof(name), "%c%c%05u%c.%c%c%c", i & 1 ? 'f' : 'F',
		 i & 2 ? 'n' : 'N', i, i & 4 ? 'q' : 'Q', i & 8 ? 'd' : 'D',
		 i & 16 ? 'a' : 'A', i & 32 ? 't' : 'T');
	refs_put_le16(k, 0x30);
	refs_put_le16(k + 2, 1);
	for (j = 0; name[j]; j++)
		refs_put_le16(k + 4 + 2 * j, (u8)name[j]);
	return 4 + 2 * j;
}

static int v1xm_add(struct v1xm *m, u32 i)
{
	u8 k[64], id[40];
	u16 kl = v1xm_key(i, k);
	int ret;

	if (i >= V1X_N) {
		/* the row of a file that was not moved: its name */
		u32 l = v1xm_key(i - V1X_N, id);

		ret = refs_wtree_insert(&m->wt, k, kl, id, l, 0);
	} else {
		refs_put_le32(m->rec + 0x100, i);
		ret = refs_wtree_insert(&m->wt, k, kl, m->rec, V1X_REC,
					V1X_ROW_FLAG);
	}
	if (!ret) {
		m->in[i] = true;
		m->n++;
	}
	v1xm_done(m);
	return ret;
}

static int v1xm_del(struct v1xm *m, u32 i)
{
	u8 k[64];
	u16 kl = v1xm_key(i, k);
	int ret = refs_wtree_delete(&m->wt, k, kl);

	if (!ret) {
		m->in[i] = false;
		m->n--;
	}
	v1xm_done(m);
	return ret;
}

/*
 * The pages below @ref in key order. A separator is at or above the last key
 * on its left; a name in it has the whole length of a name; with @exact, a
 * table nothing was deleted from, it is that last key.
 */
static void v1xm_walk(struct v1xm *m, const struct refs_pageref *ref, bool root,
		      bool exact)
{
	struct kunit *test = m->test;
	struct refs_page *pg;
	u32 i, ids = 0, was = m->seen;
	int c;

	KUNIT_ASSERT_EQ(test, refs_page_read(&m->pc, NULL, ref, V1X_DIR,
					     root ? REFS_PAGE_ROOT : 0, &pg), 0);
	m->pages++;
	KUNIT_ASSERT_TRUE(test, pg->nrows || root || !m->n);
	for (i = 0; i < pg->nrows; i++) {
		struct refs_pageref child;
		struct refs_row r;

		refs_page_row(pg, i, &r);
		if (!pg->level) {
			if (m->seen)
				KUNIT_ASSERT_TRUE(test, !m->cmp(m->up, m->last, m->lastlen,
								r.key, r.key_len, &c) && c < 0);
			KUNIT_ASSERT_TRUE(test, r.key_len <= sizeof(m->last));
			memcpy(m->last, r.key, r.key_len);
			m->lastlen = r.key_len;
			m->seen++;
			if (refs_le16(r.key) == 0x20)
				ids++;
			else
				m->names++;
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(r.val, r.val_len, 0x18, 0,
							 &child), 0);
		v1xm_walk(m, &child, false, exact);
		if (i == pg->nrows - 1) {
			KUNIT_ASSERT_EQ(test, r.flags, 2);
			break;
		}
		KUNIT_ASSERT_EQ(test, r.flags, 0);
		KUNIT_ASSERT_TRUE(test, r.key_len == 24 || r.key_len == 28);
		KUNIT_ASSERT_TRUE(test, !m->seen ||
				  (!m->cmp(m->up, m->last, m->lastlen, r.key,
					   r.key_len, &c) && c <= 0));
		if (exact) {
			KUNIT_ASSERT_EQ(test, r.key_len, m->lastlen);
			KUNIT_ASSERT_TRUE(test, !memcmp(r.key, m->last, m->lastlen));
		}
		/* and below everything on its right */
		memcpy(m->last, r.key, r.key_len);
		m->lastlen = r.key_len;
	}
	if (!pg->level) {
		m->leaves++;
		m->full += !ids && m->seen - was == 13;
	}
	refs_page_put(pg);
}

static void v1xm_check(struct v1xm *m, bool exact)
{
	struct kunit *test = m->test;
	u32 i, used = 0;

	m->seen = 0;
	m->names = 0;
	m->leaves = 0;
	m->full = 0;
	m->pages = 0;
	m->lastlen = 0;
	KUNIT_ASSERT_FALSE(test, m->wt.failed);
	KUNIT_ASSERT_EQ(test, refs_wtree_check(&m->wt), 0);
	v1xm_walk(m, &m->wt.root, true, exact);
	KUNIT_ASSERT_EQ(test, m->seen, m->n);
	for (i = 0; i < V1X_BLOCKS; i++)
		used += m->used[i] == 1;
	KUNIT_ASSERT_EQ(test, used, m->pages);
	/* every row is found by its key, those that are not in are not */
	for (i = 0; i < 2 * V1X_N; i += 7) {
		struct refs_tree_step st[REFS_MAX_DEPTH];
		struct refs_tree t = m->t;
		bool found = false;
		u8 k[64];
		u32 depth;

		t.root = &m->wt.root;
		KUNIT_ASSERT_EQ(test, refs_tree_path(&t, k, v1xm_key(i, k), st,
						     REFS_MAX_DEPTH, &depth, &found), 0);
		KUNIT_ASSERT_EQ(test, found, m->in[i]);
	}
}

/*
 * A folder of 10,000 files (FR-015, FR-016): inserted in order, in reverse and
 * out of order, names and file-ID rows; emptied again. 13 names a leaf when
 * they come in order, as on Windows (F-WR-092), and whole names as
 * separators (F-V1X-057)
 */
static void wtree_model_v1x(struct kunit *test)
{
	static struct v1xm m;
	u32 *v = kunit_kzalloc(test, 2 * V1X_N * sizeof(*v), GFP_KERNEL);
	u16 *up = kunit_kzalloc(test, 65536 * sizeof(*up), GFP_KERNEL);
	const struct refs_wpolicy *pol;
	u32 round, i, k;

	KUNIT_ASSERT_TRUE(test, v && up);
	rb_upcase_map(up);
	for (round = 0; round < 6; round++) {
		struct refs_pageref ref;
		struct refs_wnode root;
		struct run r = { .rng = 0x9e3779b97f4a7c15ULL + round };
		u8 *zero = refs_zalloc((size_t)V1X_BLOCKS * V1X_BLOCK);
		u32 order = round / 2;

		KUNIT_ASSERT_NOT_NULL(test, zero);
		memset(&m, 0, sizeof(m));
		m.test = test;
		m.up = up;
		rb_v1x_geom(&m.v, 1 + round % 2, V1X_BLOCKS);
		KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(zero, (u64)V1X_BLOCKS * V1X_BLOCK,
							    &m.dev), 0);
		refs_free(zero);
		m.pc.dev = m.dev;
		m.pc.v = &m.v;
		m.cmp = refs_ns_cmp_of(refs_wver_key(&m.v), false);
		KUNIT_ASSERT_EQ(test, refs_wnode_init(&root, &m.v, V1X_DIR, 0x130, 0, true,
						      v1xm_area, sizeof(v1xm_area),
						      m.cmp, up), 0);
		KUNIT_ASSERT_EQ(test, v1xm_put(&m, &root, NULL, &ref), 0);
		refs_wnode_release(&root);
		m.t.pc = &m.pc;
		m.t.root = &ref;
		m.t.table_id = V1X_DIR;
		m.t.cmp = m.cmp;
		m.t.cmp_ctx = up;
		KUNIT_ASSERT_EQ(test, refs_wpolicy_get(refs_wver_key(&m.v), &pol), 0);
		KUNIT_ASSERT_EQ(test, refs_wtree_open(&m.wt, &m.t, pol), 0);
		m.wt.ops = &v1xm_ops;
		m.wt.ops_ctx = &m;
		m.wt.upcase = up;

		for (i = 0; i < V1X_N; i++) {
			v[2 * i] = V1X_N + i;
			v[2 * i + 1] = i;
		}
		if (order == 1)
			for (i = 0; i < V1X_N; i++) {
				u32 t = v[i];

				v[i] = v[2 * V1X_N - 1 - i];
				v[2 * V1X_N - 1 - i] = t;
			}
		for (i = 2 * V1X_N; order == 2 && i > 1; i--) {
			u32 j = rnd(&r) % i, t = v[i - 1];

			v[i - 1] = v[j];
			v[j] = t;
		}
		for (i = 0; i < 2 * V1X_N; i++) {
			KUNIT_ASSERT_EQ(test, v1xm_add(&m, v[i]), 0);
			if (i % 2500 == 2499)
				v1xm_check(&m, true);
		}
		KUNIT_EXPECT_EQ(test, m.names, V1X_N);
		/* all but the last leaf, and the one the ID rows share */
		if (!order)
			KUNIT_EXPECT_GE(test, m.full + 3, V1X_N / 13);
		printf("        # 1.%u order %u: %u leaves, %u of 13 names, %u pages\n",
		       1 + round % 2, order, m.leaves, m.full, m.pages);
		/* a name that is in, and one that is not */
		KUNIT_EXPECT_EQ(test, v1xm_add(&m, 17), -EEXIST);

		/* every second name, a run, then what is left, out of order */
		for (i = 0; i < V1X_N; i += 2)
			KUNIT_ASSERT_EQ(test, v1xm_del(&m, i), 0);
		v1xm_check(&m, false);
		KUNIT_EXPECT_EQ(test, v1xm_del(&m, 0), -ENOENT);
		for (i = 3001; i < 6000; i += 2)
			KUNIT_ASSERT_EQ(test, v1xm_del(&m, i), 0);
		v1xm_check(&m, false);
		for (i = 0; i < V1X_N; i += 2)
			if (i % 3)
				KUNIT_ASSERT_EQ(test, v1xm_add(&m, i), 0);
		v1xm_check(&m, false);
		for (i = 0, k = 0; i < 2 * V1X_N; i++)
			if (m.in[i])
				v[k++] = i;
		for (i = k; order && i > 1; i--) {
			u32 j = rnd(&r) % i, t = v[i - 1];

			v[i - 1] = v[j];
			v[j] = t;
		}
		for (i = 0; i < k; i++) {
			KUNIT_ASSERT_EQ(test, v1xm_del(&m, v[i]), 0);
			if (i % 2500 == 2499)
				v1xm_check(&m, false);
		}
		KUNIT_EXPECT_EQ(test, m.n, 0);
		v1xm_check(&m, false);
		/* the empty table takes rows again */
		for (i = 0; i < 40; i++)
			KUNIT_ASSERT_EQ(test, v1xm_add(&m, 40 - i), 0);
		v1xm_check(&m, false);
		refs_wtree_close(&m.wt);
		refs_dev_put(m.dev);
	}
}

static struct kunit_case refs_wtree_model_test_cases[] = {
	KUNIT_CASE(wtree_model_streams),
	KUNIT_CASE(wtree_model_schemas),
	KUNIT_CASE(wtree_model_ranges),
	KUNIT_CASE(wtree_model_v1x),
	KUNIT_CASE(wtree_model_fail_store),
	KUNIT_CASE(wtree_model_fail_tx),
	{}
};

static struct kunit_suite refs_wtree_model_test_suite = {
	.name = "refs_wtree_model",
	.test_cases = refs_wtree_model_test_cases,
};

kunit_test_suite(refs_wtree_model_test_suite);
