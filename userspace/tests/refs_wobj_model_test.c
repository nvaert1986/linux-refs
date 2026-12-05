// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wobj_model_test.c - model test of the object code (spec 033 part G,
 * T032, T034, and the strict checker of T016): a dictionary of directories
 * (ID, file number counter, parent, root) and a seeded random sequence of
 * new directories, file numbers, root changes and removals (rows only), on a
 * builder volume per version. After each committed batch the tables equal
 * the model, both object table copies are equal, +0x88 equals the model's
 * last ID and the parent-child table equals the model's parents. A second
 * case fails every event of a commit in turn and requires an atomic result
 * and an ID that is never reused. Userspace only (the recording device);
 * IDs, counters and roots are invented.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_ns.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_wdev.h"
#include "refs_wobj.h"
#include "tests/refs_wfix.h"
#include "tests/refs_wobj_fix.h"

#define LAY0		3	/* the 64 KiB builder volumes have room for it */
#define NLAY		6
#define MAXD		64
#define STEPS		10000
#define PER_TX		25
/* the counter of a directory right after format, on every version (Q-094 (4)) */
#define FIRST_COUNTER	1ULL

struct mdir {
	u64 id;
	u64 counter;
	u64 parent;
	u64 lsn;
	struct refs_pageref root;
	bool alive;
};

struct model {
	struct mdir d[STEPS];
	u32 n;
	u32 npend;		/* root changes waiting for the end of the batch */
	u64 pend[PER_TX];
	struct refs_pageref pend_root[PER_TX];
	u64 last;
	u64 rng;
	struct refs_pageref cand[3];
	struct refs_wids ids;
	const struct refs_wobj_policy *pol;
};

static u64 rnd(struct model *m)
{
	m->rng ^= m->rng << 13;
	m->rng ^= m->rng >> 7;
	m->rng ^= m->rng << 17;
	return m->rng;
}

static u32 alive(const struct model *m)
{
	u32 i, n = 0;

	for (i = 0; i < m->n; i++)
		n += m->d[i].alive;
	return n;
}

static struct mdir *pick(struct model *m)
{
	u32 k = rnd(m) % alive(m), i;

	for (i = 0; i < m->n; i++)
		if (m->d[i].alive && !k--)
			return &m->d[i];
	return NULL;
}

static bool has_children(const struct model *m, u64 id)
{
	u32 i;

	for (i = 0; i < m->n; i++)
		if (m->d[i].alive && m->d[i].parent == id)
			return true;
	return false;
}

/* A file number: the payload of the row changes in both copies, nothing else */
static int set_counter_row(struct wfx *w, const struct refs_wobj_policy *pol,
			   u64 id, u64 counter)
{
	struct refs_wobj_tx *o = calloc(1, sizeof(*o));
	u8 old[256], val[256];
	u32 olen, len;
	u16 flags;
	int ret;

	if (!o)
		return -ENOMEM;
	ret = refs_wobj_get(&w->tx, id, old, sizeof(old), &olen, &flags);
	if (!ret)
		ret = refs_wobj_gain_payload(pol, old, olen, counter, val,
					     sizeof(val), &len);
	if (!ret)
		ret = refs_wobj_open(o, &w->tx);
	if (!ret)
		ret = refs_wobj_apply(o, REFS_WOBJ_UPDATE, id, val, len, flags);
	if (!ret)
		ret = refs_wobj_close(o);
	free(o);
	return ret;
}

/* The root changes of the batch, for the directories that are still there */
static void flush_roots(struct kunit *test, struct wfx *w, struct model *m)
{
	u32 i, j;

	for (i = 0; i < m->npend; i++) {
		for (j = 0; j < m->n; j++) {
			if (!m->d[j].alive || m->d[j].id != m->pend[i])
				continue;
			KUNIT_ASSERT_EQ(test, refs_wobj_set_root(&w->tx, m->pend[i],
								 &m->pend_root[i]), 0);
			m->d[j].root = m->pend_root[i];
		}
	}
	m->npend = 0;
}

static void step(struct kunit *test, struct wfx *w, struct model *m)
{
	u64 op = rnd(m) % 8;
	struct mdir *d;

	if (alive(m) >= MAXD)
		op = 7;
	if (op < 3) {
		/* a new directory under a random one */
		struct refs_wobjrow r = { .has_payload = true };
		struct mdir nd = {};
		u64 id;

		d = pick(m);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&m->ids, &id), 0);
		r.id = id;
		r.payload = FIRST_COUNTER;
		r.root = m->cand[rnd(m) % 3];
		KUNIT_ASSERT_EQ(test, refs_wobj_lsn(REFS_WLSN_CKPT, NULL, 0,
						    refs_wtx_base(&w->tx), &r.lsn), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_add(&w->tx, &r,
						    m->pol->root_fields ? id : 0), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, d->id, id), 0);
		nd.id = id;
		nd.counter = r.payload;
		nd.parent = d->id;
		nd.lsn = r.lsn;
		nd.root = r.root;
		nd.alive = true;
		KUNIT_ASSERT_TRUE(test, m->n < ARRAY_SIZE(m->d));
		m->d[m->n++] = nd;
		if (m->pol->root_fields)
			m->last = id;
	} else if (op < 5) {
		/* a file number in a random directory */
		u64 number, out;

		d = pick(m);
		KUNIT_ASSERT_EQ(test, refs_wids_next_file(m->pol, d->counter, &number,
							  &out), 0);
		KUNIT_ASSERT_EQ(test, set_counter_row(w, m->pol, d->id, out), 0);
		d->counter = out;
	} else if (op == 5) {
		/* the directory's table got a new root */
		struct refs_pageref nr = m->cand[rnd(m) % 3];

		/*
		 * the slot refs_wobj_set_root() registers is bound to the leaf
		 * page that holds the row, so the changes go in after the last
		 * edit of the batch
		 */
		d = pick(m);
		m->pend[m->npend] = d->id;
		m->pend_root[m->npend++] = nr;
	} else {
		/* a directory leaves: its rows only, the ID is never given again */
		u32 tries;

		for (tries = 0; tries < 8; tries++) {
			d = pick(m);
			if (d->id == 0x600 || has_children(m, d->id))
				continue;
			KUNIT_ASSERT_EQ(test, refs_wobj_remove(&w->tx, d->id), 0);
			KUNIT_ASSERT_EQ(test, refs_pc_remove(&w->tx, d->parent, d->id), 0);
			d->alive = false;
			return;
		}
	}
}

struct got {
	struct {
		u64 id, counter, lsn;
		u64 root0;
		bool has;
		u32 vlen;
	} r[MAXD + 8];
	u32 n, bad;
};

static int got_row(void *ctx, const struct refs_row *row)
{
	struct got *g = ctx;
	struct refs_object o;

	if (g->n >= ARRAY_SIZE(g->r) || refs_obj_parse(row, 4, &o)) {
		g->bad++;
		return 0;
	}
	g->r[g->n].id = o.id;
	g->r[g->n].root0 = o.root.lcn[0];
	g->r[g->n].vlen = row->val_len;
	if (refs_wobj_fields(row->val, row->val_len, &g->r[g->n].lsn,
			     &g->r[g->n].has, &g->r[g->n].counter))
		g->bad++;
	g->n++;
	return 0;
}

struct gotpc {
	struct refs_pc p[MAXD + 8];
	u32 n, bad;
};

static int gotpc_row(void *ctx, const struct refs_row *row)
{
	struct gotpc *g = ctx;

	if (g->n >= ARRAY_SIZE(g->p) || refs_pc_parse(row, &g->p[g->n]))
		g->bad++;
	else
		g->n++;
	return 0;
}

/* The volume equals the model */
static void check(struct kunit *test, struct wfx *w, struct model *m)
{
	struct got *g = calloc(1, sizeof(*g));
	struct gotpc *gp = calloc(1, sizeof(*gp));
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .root = &w->vol->ck.roots[REFS_ROOT_OBJECT],
			       .table_id = REFS_TID_OBJECT, .cmp = refs_cmp_obj_key };
	struct refs_tree tp = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
				.root = &w->vol->ck.roots[REFS_ROOT_PARENT_CHILD],
				.table_id = 3, .cmp = refs_cmp_pc_key };
	struct refs_wobjroot f0, f5;
	struct refs_wids ids;
	u32 i, j, nalive = alive(m), found, missing = 0, extra = 0;

	KUNIT_ASSERT_TRUE(test, g && gp);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, got_row, g, NULL), 0);
	KUNIT_EXPECT_EQ(test, g->bad, 0U);
	/* the three builder objects and every live directory */
	KUNIT_ASSERT_EQ(test, g->n, 3 + nalive);
	for (i = 0; i < m->n; i++) {
		if (!m->d[i].alive)
			continue;
		for (j = 0, found = 0; j < g->n; j++) {
			if (g->r[j].id != m->d[i].id)
				continue;
			found++;
			KUNIT_EXPECT_TRUE(test, g->r[j].has);
			KUNIT_EXPECT_EQ(test, g->r[j].counter, m->d[i].counter);
			KUNIT_EXPECT_EQ(test, g->r[j].root0, m->d[i].root.lcn[0]);
			KUNIT_EXPECT_EQ(test, g->r[j].lsn, m->d[i].lsn);
		}
		KUNIT_EXPECT_EQ(test, found, 1U);
	}
	for (j = 0; j < g->n; j++) {
		/* a removed ID is gone */
		for (i = 0; i < m->n; i++)
			if (!m->d[i].alive && m->d[i].id == g->r[j].id)
				KUNIT_EXPECT_TRUE(test, false);
	}
	verify_pair(w);
	/* +0x88, +0x78 and +0x70 of both roots */
	KUNIT_ASSERT_EQ(test, vol_fields(w->vol, REFS_ROOT_OBJECT, &f0), 0);
	KUNIT_ASSERT_EQ(test, vol_fields(w->vol, REFS_ROOT_OBJECT2, &f5), 0);
	KUNIT_EXPECT_MEMEQ(test, &f0, &f5, sizeof(f0));
	KUNIT_EXPECT_EQ(test, f0.one, m->pol->root_fields ? 1ULL : 0ULL);
	KUNIT_EXPECT_EQ(test, f0.last_id, m->pol->root_fields ? m->last : 0ULL);
	KUNIT_EXPECT_EQ(test, f0.rows, (u64)(3 + nalive));
	/* the parent-child table: one row per directory but 0x600 */
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&tp, gotpc_row, gp, NULL), 0);
	KUNIT_EXPECT_EQ(test, gp->bad, 0U);
	KUNIT_ASSERT_EQ(test, gp->n, nalive - 1);
	for (i = 0; i < m->n; i++) {
		if (!m->d[i].alive || m->d[i].id == 0x600)
			continue;
		for (j = 0, found = 0; j < gp->n; j++)
			found += gp->p[j].child == m->d[i].id &&
				 gp->p[j].parent == m->d[i].parent;
		KUNIT_EXPECT_EQ(test, found, 1U);
	}
	KUNIT_EXPECT_EQ(test, refs_pc_verify(&w->vol->pc, &w->vol->cmap,
					     &w->vol->ck.roots[REFS_ROOT_OBJECT],
					     &w->vol->ck.roots[REFS_ROOT_PARENT_CHILD],
					     &missing, &extra), 0);
	/* the builder's directories (0x520) have no row here; 0x600 has none */
	KUNIT_EXPECT_EQ(test, missing, 1U);
	KUNIT_EXPECT_EQ(test, extra, 0U);
	/* a new handle on the committed volume: never at or below an ID of the table */
	KUNIT_ASSERT_EQ(test, vol_ids(w->vol, &ids), 0);
	if (m->pol->root_fields)
		KUNIT_EXPECT_EQ(test, ids.last_id, m->last);
	else
		KUNIT_EXPECT_EQ(test, ids.last_id, f0.highest > 0x700 ? f0.highest :
				0x700ULL);
	KUNIT_EXPECT_GE(test, ids.last_id, f0.highest);
	free(g);
	free(gp);
}

/* T032: 10,000 steps per version */
static void wobj_model(struct kunit *test)
{
	int lay;

	for (lay = LAY0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct model *m = calloc(1, sizeof(*m));
		struct refs_object ob;
		u32 s;
		int k;

		KUNIT_ASSERT_NOT_NULL(test, m);
		m->rng = 0x9E3779B97F4A7C15ULL + lay;
		KUNIT_ASSERT_EQ(test, refs_wobj_policy_get(w->vol->vbr.minor, &m->pol), 0);
		/* three roots of the builder objects as invented table roots */
		for (k = 0; k < 3; k++) {
			static const u64 ids[] = { 0x500, 0x520, 0x530 };

			KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, ids[k], &ob), 0);
			m->cand[k] = ob.root;
		}
		seed_roots(w);
		m->d[m->n++] = (struct mdir){ .id = 0x600, .counter = 1, .lsn = 0x10,
					      .root = m->cand[0], .alive = true };
		m->last = 0x700;
		KUNIT_ASSERT_EQ(test, vol_ids(w->vol, &m->ids), 0);
		check(test, w, m);
		for (s = 0; s < STEPS; s++) {
			if (!(s % PER_TX))
				KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			step(test, w, m);
			if (s % PER_TX == PER_TX - 1 || s == STEPS - 1) {
				flush_roots(test, w, m);
				finish(w);
				refs_wids_commit(&m->ids);
				check(test, w, m);
				if (test->failed)
					break;
			}
		}
		free(m);
		wfx_free(w);
	}
}

struct fenv {
	struct wfx *w;
	struct refs_wdev *wd;
	u8 *scratch;
};

static struct fenv *fenv_open(struct kunit *test, int lay)
{
	struct fenv *c = kunit_kzalloc(test, sizeof(*c), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, c);
	c->w = make_vol(test, lay, false);
	/* the device of the volume goes through the recording device */
	wfx_close(c->w);
	KUNIT_ASSERT_EQ(test, refs_wdev_create(c->w->mem, &c->wd), 0);
	c->w->dev = &c->wd->dev;
	wfx_open(c->w);
	c->scratch = kunit_kzalloc(test, c->w->isz, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, c->scratch);
	return c;
}

static void fenv_close(struct fenv *c)
{
	wfx_free(c->w);
	refs_wdev_free(c->wd);
}

/* One new directory in a transaction; returns what the commit returns */
static int add_dir(struct fenv *c, struct refs_wids *ids, const struct refs_pageref *root,
		   u64 *id)
{
	struct wfx *w = c->w;
	const struct refs_wobj_policy *pol;
	struct refs_wobjrow r = { .has_payload = true };
	int ret;

	KUNIT_ASSERT_EQ(w->test, refs_wobj_policy_get(w->vol->vbr.minor, &pol), 0);
	KUNIT_ASSERT_EQ(w->test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wids_next_dir(ids, id), 0);
	r.id = *id;
	r.payload = FIRST_COUNTER;
	r.root = *root;
	KUNIT_ASSERT_EQ(w->test, refs_wobj_lsn(REFS_WLSN_CKPT, NULL, 0,
					       refs_wtx_base(&w->tx), &r.lsn), 0);
	KUNIT_ASSERT_EQ(w->test, refs_wobj_add(&w->tx, &r, pol->root_fields ? *id : 0),
			0);
	KUNIT_ASSERT_EQ(w->test, refs_pc_add(&w->tx, 0x600, *id), 0);
	wfx_touch_required(w);
	ret = refs_wtx_commit(&w->tx, true);
	return ret;
}

static int gotpc_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

/* The state of an image after a failed commit: old or new, nothing between */
static void classify(struct kunit *test, struct fenv *c, u64 id, u64 old_last,
		     bool *is_new)
{
	struct refs_dev *mem;
	struct refs_volume *vol;
	struct refs_wids ids;
	struct refs_wobjroot f0;
	struct refs_object o;
	struct refs_tree tp;
	u32 pcrows = 0;
	int ret;

	wfx_read_all(c->w, c->scratch);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(c->scratch, c->w->isz, &mem), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(mem, NULL, &vol), 0);
	ret = refs_obj_lookup(vol, id, &o);
	*is_new = !ret;
	KUNIT_ASSERT_TRUE(test, !ret || ret == -ENOENT);
	KUNIT_ASSERT_EQ(test, vol_ids(vol, &ids), 0);
	KUNIT_ASSERT_EQ(test, vol_fields(vol, REFS_ROOT_OBJECT, &f0), 0);
	tp = (struct refs_tree){ .pc = &vol->pc, .cmap = &vol->cmap,
				 .root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
				 .table_id = 3, .cmp = refs_cmp_pc_key };
	{
		struct refs_tree_info info = {};

		KUNIT_ASSERT_EQ(test, refs_tree_iter(&tp, gotpc_none, NULL, &info), 0);
		pcrows = info.rows;
	}
	/* the row, the parent-child row and +0x88 move together */
	KUNIT_EXPECT_EQ(test, pcrows, *is_new ? 1U : 0U);
	KUNIT_EXPECT_EQ(test, ids.last_id, *is_new ? id : old_last);
	KUNIT_EXPECT_EQ(test, f0.rows, *is_new ? 5ULL : 4ULL);
	refs_volume_close(vol);
	refs_dev_put(mem);
}

/* T034: a failed commit leaves the old ID free, never half a directory */
static void wobj_failure_injection(struct kunit *test)
{
	int lay;

	for (lay = LAY0; lay < NLAY; lay++) {
		struct fenv *probe = fenv_open(test, lay);
		struct refs_pageref root;
		struct refs_object ob;
		struct refs_wids ids;
		u64 id, old_last = 0x700, k, n;
		bool is_new;

		KUNIT_ASSERT_EQ(test, refs_obj_lookup(probe->w->vol, 0x500, &ob), 0);
		root = ob.root;
		seed_roots(probe->w);
		KUNIT_ASSERT_EQ(test, vol_ids(probe->w->vol, &ids), 0);
		refs_wdev_fail_at(probe->wd, REFS_WDEV_NEVER);
		{
			u32 before = refs_wdev_nevents(probe->wd);

			KUNIT_ASSERT_EQ(test, add_dir(probe, &ids, &root, &id), 0);
			n = refs_wdev_nevents(probe->wd) - before;
		}
		KUNIT_EXPECT_EQ(test, id, 0x701ULL);
		fenv_close(probe);
		KUNIT_ASSERT_TRUE(test, n > 3);
		for (k = 0; k < n; k++) {
			struct fenv *c = fenv_open(test, lay);
			struct refs_wids h;
			u64 id2, again;

			seed_roots(c->w);
			KUNIT_ASSERT_EQ(test, vol_ids(c->w->vol, &h), 0);
			/* the seed commit is behind us: fail the k-th event after it */
			refs_wdev_fail_at(c->wd, refs_wdev_nevents(c->wd) + k);
			KUNIT_EXPECT_NE(test, add_dir(c, &h, &root, &id2), 0);
			/* the handle goes back; the retry gets the same ID */
			refs_wids_abort(&h);
			KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&h, &again), 0);
			KUNIT_EXPECT_EQ(test, again, id2);
			KUNIT_EXPECT_EQ(test, id2, 0x701ULL);
			classify(test, c, id2, old_last, &is_new);
			fenv_close(c);
		}
	}
}

static u32 count_check(const struct refs_strict_report *r, const char *check)
{
	u32 i, n = 0;

	for (i = 0; i < r->n; i++)
		n += r->f[i].sev == REFS_STRICT_ERR && !strcmp(r->f[i].check, check);
	return n;
}

/*
 * The strict checker's own rules for the parent-child table (S1, F-WR-025)
 * and the file number counters (S13, F-WR-026) hold after our writes. The
 * builder's other errors (log, allocator, link counts) are the builder's.
 */
static void wobj_strict(struct kunit *test)
{
	int lay;

	for (lay = LAY0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, true);
		const struct refs_wobj_policy *p;
		struct refs_strict_report r = {};
		struct refs_ns *ns;
		u32 s13_before;

		KUNIT_ASSERT_EQ(test, refs_wobj_policy_get(w->vol->vbr.minor, &p), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(w->vol, &ns), 0);
		KUNIT_ASSERT_EQ(test, refs_strict_run(w->vol, &r), 0);
		/* the builder's counter of 0x600 is below its files' numbers */
		s13_before = count_check(&r, "S13");
		KUNIT_EXPECT_GT(test, s13_before, 0U);
		refs_strict_free(&r);
		/* the counter and the parent-child rows through the writer */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_set_counter(&w->tx, 0x600, 10, ns->upcase), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x520), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x701), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x702), 0);
		KUNIT_ASSERT_EQ(test, refs_pc_add(&w->tx, 0x600, 0x703), 0);
		/* +0x78 and +0x88 as Windows has them: the last ID covers 0x703 */
		{
			struct refs_wobj_tx *o = calloc(1, sizeof(*o));
			u8 val[256];
			u32 len, i;
			u16 flags;

			KUNIT_ASSERT_NOT_NULL(test, o);
			KUNIT_ASSERT_EQ(test, refs_wobj_get(&w->tx, 0x530, val, sizeof(val),
							    &len, &flags), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
			for (i = 0; i < 2; i++) {
				o->c[i].hook.set_one = true;
				o->c[i].hook.one = p->root_fields ? 1 : 0;
				o->c[i].hook.set_last = true;
				o->c[i].hook.last_id = p->root_fields ? 0x703 : 0;
			}
			KUNIT_ASSERT_EQ(test, refs_wobj_apply(o, REFS_WOBJ_UPDATE, 0x530,
							      val, len, flags), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_close(o), 0);
			free(o);
		}
		finish(w);
		KUNIT_ASSERT_EQ(test, refs_strict_run(w->vol, &r), 0);
		KUNIT_EXPECT_EQ(test, count_check(&r, "S13"), 0U);
		KUNIT_EXPECT_EQ(test, count_check(&r, "S1"), 0U);
		KUNIT_EXPECT_GT(test, r.counters, 0ULL);
		refs_strict_free(&r);
		refs_ns_close(ns);
		wfx_free(w);
	}
}

/* The payload of an object table row as the transaction sees it */
static u64 tx_counter(struct kunit *test, struct wfx *w, u64 id)
{
	u8 val[256];
	u64 counter = 0;
	u32 len;
	bool has;

	KUNIT_ASSERT_EQ(test, refs_wobj_get(&w->tx, id, val, sizeof(val), &len,
					    NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_wobj_fields(val, len, NULL, &has, &counter), 0);
	return counter;
}

/*
 * A failed allocation in refs_wobj_set_counter(): the call either changed
 * nothing and left the transaction usable, or failed the transaction. It
 * never returns an error with the object table changed and the directory's
 * own record not, in an open transaction (D3). The point of failure runs
 * through every allocation of the call.
 */
static void wobj_counter_faults(struct kunit *test)
{
	int lay;

	for (lay = LAY0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, true);
		struct refs_ns *ns;
		u32 n, failed = 0, clean = 0;
		bool done = false;

		KUNIT_ASSERT_EQ(test, refs_ns_open(w->vol, &ns), 0);
		for (n = 0; n < 200 && !done; n++) {
			u64 before;
			int ret;

			KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			before = tx_counter(test, w, 0x701);
			refs_user_fail_alloc_after(n);
			ret = refs_wobj_set_counter(&w->tx, 0x701, before + 7,
						    ns->upcase);
			refs_user_fail_alloc_after(-1);
			if (!ret) {
				KUNIT_EXPECT_EQ(test, tx_counter(test, w, 0x701),
						before + 7);
				done = true;
				break;
			}
			if (w->tx.state == REFS_WTX_FAILED) {
				failed++;
				continue;
			}
			/* an open transaction must hold the old value */
			clean++;
			KUNIT_EXPECT_EQ(test, tx_counter(test, w, 0x701), before);
		}
		KUNIT_EXPECT_TRUE(test, done);
		KUNIT_EXPECT_GT(test, clean, 0U);
		/* a failure after the first edit fails the transaction (D3) */
		KUNIT_EXPECT_GT(test, failed, 0U);
		refs_ns_close(ns);
		wfx_free(w);
	}
}

/*
 * A failed allocation in refs_wobj_apply() on the second copy (D2): after an
 * error the transaction is failed, or neither copy was changed
 */
static void wobj_apply_faults(struct kunit *test)
{
	int lay;

	for (lay = LAY0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct refs_wobj_tx *o = kunit_kzalloc(test, sizeof(*o), GFP_KERNEL);
		u32 n;
		bool done = false;

		KUNIT_ASSERT_NOT_NULL(test, o);
		for (n = 0; n < 300 && !done; n++) {
			u8 val[256];
			u32 len;
			u16 flags;
			int ret;

			KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_get(&w->tx, 0x500, val,
							    sizeof(val), &len, &flags), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_patch_lsn(val, len, 0x4321 + n), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
			refs_user_fail_alloc_after(n);
			ret = refs_wobj_apply(o, REFS_WOBJ_UPDATE, 0x500, val, len,
					      flags);
			refs_user_fail_alloc_after(-1);
			if (!ret) {
				done = true;
				KUNIT_EXPECT_EQ(test, refs_wobj_close(o), 0);
				break;
			}
			if (w->tx.state != REFS_WTX_FAILED) {
				/* nothing changed in either copy */
				KUNIT_EXPECT_FALSE(test, o->c[0].wt.root_changed);
				KUNIT_EXPECT_FALSE(test, o->c[1].wt.root_changed);
			}
			refs_wobj_cancel(o);
		}
		KUNIT_EXPECT_TRUE(test, done);
		wfx_free(w);
	}
}

static struct kunit_case refs_wobj_model_test_cases[] = {
	KUNIT_CASE(wobj_model),
	KUNIT_CASE(wobj_failure_injection),
	KUNIT_CASE(wobj_strict),
	KUNIT_CASE(wobj_counter_faults),
	KUNIT_CASE(wobj_apply_faults),
	{}
};

static struct kunit_suite refs_wobj_model_test_suite = {
	.name = "refs_wobj_model",
	.test_cases = refs_wobj_model_test_cases,
};

kunit_test_suite(refs_wobj_model_test_suite);
