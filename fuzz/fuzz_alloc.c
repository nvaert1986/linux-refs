// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_alloc.c - libFuzzer harness for the allocator (spec 031 T053). The
 * first input byte selects one of two modes.
 *
 * Mode 1, operations against a model: the input drives take, take at a
 * given run, free, begin, commit, checkpointed (a checkpoint written and not
 * flushed yet), durable and abort on an invented volume
 * of ten containers (3.4, 3.7 or 3.14, containers of 0x100 or 0x400
 * clusters, with or without a summary area that switches the reserve guard
 * on, with a long all-free row or bitmap rows in the data containers, the
 * data containers in state 0x0000 or, on 3.7 and 3.14, 0x2000). A
 * model of one byte per cluster (allocated, held until which commit
 * sequence, taken by the open transaction) follows every call as the spec
 * states it: a free clears the bits at once and holds the run until the
 * second checkpoint after it is durable, unless the open transaction took
 * all of it itself; abort restores bits and hold to the start of the
 * transaction, minus the runs a durable call inside it released; a failed
 * call changes nothing. After every step the self
 * check of the allocator (refs_alloc_check(), T012) must pass and the
 * tables, the hold list, the sequence, the transaction flag and the free
 * space figure must equal the model. A take must hand out clusters the
 * model has free and not held, inside one container of the class the kind
 * allows, outside the fixed set. The per-row metadata count (+0x16 of the
 * format 2 rows of table 0x21, FR-001) follows the metadata takes and frees,
 * and the free figure of table 0x21's summary follows the takes and frees of
 * pages and data. The rows of 3.7/3.14 data containers take the forms of
 * F-WR-100 and F-WR-139 (full: used without bitmap; partly used: a bitmap
 * row; both with +0x16 = the clusters of its pages, 0xFFFF when they are all
 * of a full row; empty: +0x16 0, either form, an untouched row keeps its)
 * and the state word the settle would write (refs_alloc_data_state(),
 * F-WR-078) follows the model's clusters.
 * Calls must succeed where the model says nothing stands in
 * the way: a take_at of a free, unheld run of the right class outside the
 * fixed set (unless the reserve guard refuses it: the model works out
 * F-WR-096, free count - R5 - R6 - 8 clusters - reserved containers - held,
 * plus, for a page, the clusters this transaction freed, minus the writer's
 * margin unless a delete may use it, 037 FR-015), a take that finds
 * a run exists
 * only when it fails, and a free of a fully allocated, unheld place of the
 * kind it was taken with. Every cluster is compared every step, but for
 * containers where nothing changed since the last. Any mismatch aborts.
 *
 * Mode 2, the row decoder: bytes become the key and value of a leaf row of
 * one of the three tables. refs_arow_decode() must refuse the row or give
 * one that encodes back to the same bytes; a bit operation on a decoded row
 * must leave a row that still decodes and round-trips.
 */
#include <stdio.h>

#include "fuzz_common.h"
#include "refs_alloc.h"

/* Mode 1 volume: ten containers, the largest holds 0x400 clusters each */
#define NCONT		10
#define MAXCS		0x400
#define MAXCL		(NCONT * MAXCS)
#define MAXSTEPS	80
#define MAXLIVE		32

/* The containers, in key order; the order of the allocator's own tests */
enum {
	C_META0, C_OWN22, C_META1, C_DATA, C_LOG, C_RESV, C_OWN20, C_DATA2,
	C_DATA3, C_TAIL
};

struct place {
	enum refs_walloc_kind k;
	u64 lcn;
	u32 n;
};

struct model {
	u8 alloc[MAXCL];	/* allocated in the tables (held ones are not) */
	u8 taken[MAXCL];	/* set by the open transaction, not freed since */
	u8 kind[MAXCL];		/* 1 + the kind a take gave the cluster, 0 if none */
	u8 s_kind[MAXCL];
	u32 hseq[MAXCL];	/* 0, or the sequence that releases the hold */
	u8 s_alloc[MAXCL];	/* the state at the start of the transaction */
	u32 s_hseq[MAXCL];
	bool active;
	u64 seq;		/* checkpoints written */
	u64 dseq;		/* checkpoints durable */
	u64 cs;			/* clusters per container */
	u64 ncl;		/* clusters of the volume */
	struct place live[MAXLIVE];
	u32 nlive;
	u16 nc0[NCONT];		/* +0x16 of the table 0x21 rows at the start */
	bool counted;		/* +0x16 counted file data at the start */
	u64 free_med;		/* free clusters of table 0x21 (its summary) */
	u64 s_free_med;
	u64 tfreed;		/* pages and data the transaction freed (held) */
	bool guard;		/* the reserve guard is on (a summary area) */
	u64 res;		/* Total Reserved, F-WR-096 */
	u64 margin;		/* the writer's margin (037 FR-015) */
	bool mopen;		/* a delete, rename or truncate may use it */
	u64 sig[NCONT];		/* part_sig() at the last compare(), 0: none */
	u32 held[NCONT];	/* held clusters then */
};

static struct refs_alloc al;
static struct model mod;

static const unsigned char *in_p;
static size_t in_left;

#define MISMATCH(...) do {						\
	fprintf(stderr, "fuzz_alloc: ");				\
	fprintf(stderr, __VA_ARGS__);					\
	fprintf(stderr, "\n");						\
	abort();							\
} while (0)

/* FUZZ_ALLOC_TRACE=1 in the environment prints every call of a replay */
static bool trace;

#define TRACE(...) do { if (trace) fprintf(stderr, __VA_ARGS__); } while (0)

static u8 get8(void)
{
	if (!in_left)
		return 0;
	in_left--;
	return *in_p++;
}

/* ---- the invented volume ---- */

static int fx_bitmap(enum refs_atab tbl, u64 start, u64 len)
{
	struct refs_arow r = {};
	int ret;

	r.start = start;
	r.len = len;
	r.vkey = al.vkey;
	ret = refs_arow_make_bitmap(&r);
	if (ret)
		return ret;
	r.free = len;
	r.flags = REFS_AF_BITMAP;
	r.bmoff = REFS_AROW_BMOFF_BITMAP;
	r.fmt = refs_arow_fmt(al.vkey, tbl);
	r.table = tbl;
	ret = refs_atable_insert(&al, tbl, &r);
	if (ret)
		refs_arow_release(&r);
	return ret;
}

static int fx_whole(enum refs_atab tbl, u64 start, u64 len, bool used)
{
	struct refs_arow r = {};

	r.start = start;
	r.len = len;
	r.free = refs_arow_free_of(len, 0, false, used);
	r.flags = REFS_AF_WHOLE;
	r.fmt = refs_arow_fmt(al.vkey, tbl);
	r.nc = used ? REFS_AROW_NC_USED : 0;
	r.table = tbl;
	return refs_atable_insert(&al, tbl, &r);
}

static void fx_sums(void)
{
	u32 t, i;

	for (t = 0; t < REFS_AT_SMALL; t++) {
		struct refs_asum *s = &al.sum[t];

		s->have = true;
		s->free = 0;
		s->total = t == REFS_AT_MEDIUM ? al.clusters : 0;
		for (i = 0; i < al.t[t].n; i++) {
			s->free += refs_arow_free_clusters(&al.t[t].rows[i]);
			if (t == REFS_AT_CONTAINER)
				s->total += al.t[t].rows[i].len;
		}
	}
}

/*
 * The volume of ten containers: a metadata container with the start of the
 * volume, the range of table 0x22, a second metadata container, a data
 * container, the log, a reserved container, the range of table 0x20, two
 * more data containers (one long all-free row, or two bitmap rows) and the
 * last container.
 */
static int build_volume(unsigned int minor, u64 cs, bool long_row, bool empty,
			u32 *err)
{
	static const u32 flags[NCONT] = { 0x0001, 0x0001, 0x0001, 0x0000,
					  0x0001, 0x0040, 0x0200, 0x0000,
					  0x0000, 0x0001 };
	struct refs_fixed_in fin = { .clusters = NCONT * cs,
				     .cluster_size = 4096, .cpp = 4,
				     .ckpt = { 0x40, 0x44 }, .have_log = true,
				     .log_start = C_LOG * cs,
				     .log_end = (C_LOG + 1) * cs,
				     .ctl = { 0x30, 0x31 } };
	struct refs_acont c[NCONT] = {};
	bool whole = minor != 4;
	u32 i;
	int ret = refs_alloc_init(&al, minor, NCONT * cs, cs);

	*err = 0;
	if (!ret)
		ret = fx_bitmap(REFS_AT_MEDIUM, C_META0 * cs, cs);
	if (!ret && whole)
		ret = fx_whole(REFS_AT_MEDIUM, C_OWN22 * cs, cs, true);
	if (!ret)
		ret = fx_bitmap(REFS_AT_MEDIUM, C_META1 * cs, cs);
	if (!ret)
		ret = fx_bitmap(REFS_AT_MEDIUM, C_DATA * cs, cs);
	if (!ret && whole)
		ret = fx_whole(REFS_AT_MEDIUM, C_LOG * cs, cs, true);
	if (!ret)
		ret = fx_bitmap(REFS_AT_MEDIUM, C_RESV * cs, cs);
	if (!ret && whole)
		ret = fx_whole(REFS_AT_MEDIUM, C_OWN20 * cs, cs, true);
	if (!ret && long_row) {
		ret = fx_whole(REFS_AT_MEDIUM, C_DATA2 * cs, 2 * cs, false);
	} else if (!ret) {
		ret = fx_bitmap(REFS_AT_MEDIUM, C_DATA2 * cs, cs);
		if (!ret)
			ret = fx_bitmap(REFS_AT_MEDIUM, C_DATA3 * cs, cs);
	}
	if (!ret)
		ret = fx_bitmap(REFS_AT_MEDIUM, C_TAIL * cs, cs);
	if (!ret)
		ret = fx_bitmap(REFS_AT_CONTAINER, C_OWN20 * cs, cs);
	if (!ret)
		ret = fx_bitmap(REFS_AT_SMALL, C_OWN22 * cs, cs);
	if (!ret)
		ret = fx_bitmap(REFS_AT_SMALL, 0x24, 0xC);
	fin.t22 = &al.t[REFS_AT_SMALL];
	if (!ret)
		ret = refs_fixed_build(&al.fixed, &fin);
	for (i = 0; !ret && i < al.fixed.nrun; i++)
		ret = refs_atable_set(&al, REFS_AT_MEDIUM, al.fixed.run[i].start,
				      al.fixed.run[i].len, false);
	if (ret)
		return ret;
	fx_sums();
	for (i = 0; i < NCONT; i++) {
		c[i].id = 2 + i;
		c[i].start = i * cs;
		c[i].len = cs;
		c[i].flags = flags[i];
		c[i].live = minor == 4;
		if (minor != 4 && i == C_RESV)
			c[i].flags = 0x2040;
		/* empty data containers on 3.7 and 3.14 (F-WR-100) */
		if (minor != 4 && empty && !flags[i] && i != C_TAIL)
			c[i].flags = REFS_CF_EMPTY;
		if (minor == 4)
			c[i].alloc = refs_alloc_cont_alloc(&al, c[i].start,
							   c[i].len);
	}
	return refs_alloc_set_conts(&al, c, NCONT);
}

/* ---- the model ---- */

static enum refs_acls kind_class(enum refs_walloc_kind k)
{
	switch (k) {
	case REFS_WA_PAGE:
		return REFS_ACLS_META;
	case REFS_WA_PAGE_ALLOC:
		return REFS_ACLS_OWN20;
	case REFS_WA_PAGE_CONT:
		return REFS_ACLS_OWN22;
	default:
		return REFS_ACLS_DATA;
	}
}

/*
 * May a take of kind @k land in a container of class @cls: the class of the
 * kind, and for a page with al.next_meta also a data container (F-WR-117:
 * pages go on into the next table 0x21 row with room, data containers
 * included)
 */
static bool take_class_ok(enum refs_walloc_kind k, enum refs_acls cls)
{
	if (k == REFS_WA_PAGE && al.next_meta && cls == REFS_ACLS_DATA)
		return true;
	return cls == kind_class(k);
}

static bool free_class_ok(enum refs_walloc_kind k, enum refs_acls cls)
{
	if (k == REFS_WA_DATA)
		return cls == REFS_ACLS_DATA || cls == REFS_ACLS_META;
	return take_class_ok(k, cls);
}

static void txn_begin(struct model *m)
{
	if (m->active)
		return;
	memcpy(m->s_alloc, m->alloc, sizeof(m->alloc));
	memcpy(m->s_hseq, m->hseq, sizeof(m->hseq));
	memcpy(m->s_kind, m->kind, sizeof(m->kind));
	memset(m->taken, 0, sizeof(m->taken));
	m->s_free_med = m->free_med;
	m->tfreed = 0;
	m->active = true;
}

static void txn_end(struct model *m)
{
	memset(m->taken, 0, sizeof(m->taken));
	m->tfreed = 0;
	m->active = false;
}

static void push_live(struct model *m, enum refs_walloc_kind k, u64 lcn,
		      u32 n, u8 rnd)
{
	struct place *p = &m->live[m->nlive < MAXLIVE ? m->nlive++ :
				   rnd % MAXLIVE];

	p->k = k;
	p->lcn = lcn;
	p->n = n;
}

/* The container a whole run lies in, or -1 */
static int cont_idx(const struct model *m, u64 lcn, u64 n)
{
	if (lcn >= m->ncl || n > m->ncl - lcn)
		return -1;
	if (lcn / m->cs != (lcn + n - 1) / m->cs)
		return -1;
	return (int)(lcn / m->cs);
}

/* What a successful take must have handed out */
static void take_verify(const struct model *m, enum refs_walloc_kind k,
			u32 n, const struct refs_walloc_place *p)
{
	int ci;
	const struct refs_acont *c;
	u64 i, vl;

	if (p->n != n)
		MISMATCH("take: n %u, asked %u", p->n, n);
	ci = cont_idx(m, p->lcn, n);
	if (ci < 0)
		MISMATCH("take: run %#llx+%u outside one container",
			 (unsigned long long)p->lcn, n);
	for (i = 0; i < n; i++) {
		if (m->alloc[p->lcn + i])
			MISMATCH("take: cluster %#llx is allocated",
				 (unsigned long long)(p->lcn + i));
		if (m->hseq[p->lcn + i])
			MISMATCH("take: cluster %#llx is held",
				 (unsigned long long)(p->lcn + i));
	}
	if (refs_fixed_overlaps(&al.fixed, p->lcn, n, NULL))
		MISMATCH("take: run %#llx+%u in the fixed set",
			 (unsigned long long)p->lcn, n);
	c = &al.cont[ci];
	if (!take_class_ok(k, refs_alloc_class(&al, c)))
		MISMATCH("take: kind %d in a container of class %s", k,
			 refs_acls_name(refs_alloc_class(&al, c)));
	vl = refs_walloc_kind_real(k) ? p->lcn :
	     c->id * 2 * m->cs + (p->lcn - c->start);
	if (p->vlcn != vl)
		MISMATCH("take: vlcn %#llx, expected %#llx",
			 (unsigned long long)p->vlcn, (unsigned long long)vl);
}

static bool guarded_kind(enum refs_walloc_kind k)
{
	return k == REFS_WA_PAGE || k == REFS_WA_DATA;
}

static u64 held_clusters(const struct model *m)
{
	u64 i, held = 0;

	for (i = 0; i < m->ncl; i++)
		if (m->hseq[i])
			held++;
	return held;
}

/* What this transaction freed credits page takes only, never data */
static s64 guard_credit(const struct model *m, enum refs_walloc_kind k)
{
	return k == REFS_WA_PAGE ? (s64)m->tfreed : 0;
}

/*
 * Does the reserve guard refuse a take of @n clusters (F-WR-096): n <= free
 * count - Total Reserved - held, plus what this transaction freed for a page
 * (net growth only: a delete's copy-on-write pages pass). Only pages and
 * data are guarded, and only with a summary area.
 */
static bool guard_hits(const struct model *m, enum refs_walloc_kind k, u32 n)
{
	s64 avail;

	if (!m->guard || !guarded_kind(k))
		return false;
	avail = (s64)(m->free_med - m->res - held_clusters(m));
	if (!m->mopen)
		avail -= (s64)m->margin;
	return (s64)n > avail + guard_credit(m, k);
}

/*
 * The size that puts a take on the edge of the reserve guard: one less than
 * what is left, exactly what is left, one more, two more. 0 when the guard
 * is off or what is left does not fit a container (a coin flip of the input
 * keeps the other sizes in play).
 */
static u32 edge_n(const struct model *m, enum refs_walloc_kind k, u8 sel)
{
	s64 avail;

	if (!m->guard || !guarded_kind(k))
		return 0;
	avail = (s64)(m->free_med - m->res - held_clusters(m)) +
		guard_credit(m, k);
	if (!m->mopen)
		avail -= (s64)m->margin;
	if (avail < 1 || avail > (s64)m->cs)
		return 0;
	avail += (s64)(sel & 3) - 1;
	return avail < 1 ? 1 : (u32)avail;
}

/* Are all clusters of a run free in the model and not held */
static bool run_free(const struct model *m, u64 lcn, u64 n)
{
	u64 i;

	for (i = 0; i < n; i++)
		if (m->alloc[lcn + i] || m->hseq[lcn + i])
			return false;
	return true;
}

/*
 * Must refs_alloc_take_at() succeed but for the reserve guard: the run lies
 * in one container of the class the kind allows, is free and not held, and
 * is outside the fixed set (no pinned or empty container exists here).
 */
static bool take_possible(const struct model *m, enum refs_walloc_kind k,
			  u64 lcn, u32 n)
{
	int ci = cont_idx(m, lcn, n);

	if (ci < 0 || !take_class_ok(k, refs_alloc_class(&al, &al.cont[ci])))
		return false;
	if (refs_fixed_overlaps(&al.fixed, lcn, n, NULL))
		return false;
	return run_free(m, lcn, n);
}

/*
 * Is there a run of @n free, unheld clusters in a container the kind may
 * take from; @first_only: in the first such container only
 */
static bool class_has_run(const struct model *m, enum refs_walloc_kind k,
			  u32 n, bool first_only)
{
	u32 j;

	for (j = 0; j < al.ncont; j++) {
		const struct refs_acont *c = &al.cont[j];
		u64 i, run = 0;

		if (!take_class_ok(k, refs_alloc_class(&al, c)))
			continue;
		for (i = c->start; i < c->start + c->len; i++) {
			run = run_free(m, i, 1) ? run + 1 : 0;
			if (run >= n)
				return true;
		}
		if (first_only)
			break;
	}
	return false;
}

static void take_apply(struct model *m, enum refs_walloc_kind k, u32 n,
		       const struct refs_walloc_place *p, u8 rnd)
{
	u64 i;

	txn_begin(m);
	for (i = 0; i < n; i++) {
		m->alloc[p->lcn + i] = 1;
		m->taken[p->lcn + i] = 1;
		m->kind[p->lcn + i] = k + 1;
	}
	if (guarded_kind(k))
		m->free_med -= n;
	push_live(m, k, p->lcn, n, rnd);
}

static void do_take(struct model *m, bool at, u8 b1, u8 b2, u8 b3)
{
	enum refs_walloc_kind k = b1 & 3;
	u32 n = (b2 & 0x3F) == 0x3F ? 40 + (b3 & 0x3F) : 1 + (b2 % 12);
	struct refs_walloc_place p = {};
	bool guard, possible = false;
	u64 lcn = 0;
	int ret;

	if (at) {
		u64 ci = b3 % NCONT, off = (b2 & 1) ? (u64)(b3 >> 1) * 5 :
					   (u64)(b3 & 0xF);

		lcn = ci * m->cs + off % m->cs;
		if (!(b1 & 0x80))
			n = 1 + (b2 >> 1) % 8;
	}
	if ((b1 & 0x40) && edge_n(m, k, b2))
		n = edge_n(m, k, b2);
	guard = guard_hits(m, k, n);
	if (at) {
		possible = take_possible(m, k, lcn, n);
		ret = refs_alloc_take_at(&al, k, lcn, n, &p);
		if (!ret && p.lcn != lcn)
			MISMATCH("take_at: lcn %#llx, asked %#llx",
				 (unsigned long long)p.lcn,
				 (unsigned long long)lcn);
	} else {
		ret = refs_alloc_take(&al, k, n, &p);
	}
	TRACE("take%s kind %d n %u -> %d (%#llx)\n", at ? "_at" : "", k, n, ret,
	      (unsigned long long)p.lcn);
	if (!ret && guard)
		MISMATCH("take: kind %d n %u: the reserve guard must refuse (F-WR-096)",
			 k, n);
	if (at && possible && !guard && ret)
		MISMATCH("take_at: %#llx+%u kind %d refused (%d): free, unheld, class ok",
			 (unsigned long long)lcn, n, k, ret);
	if (at && possible && guard && ret != -ENOSPC)
		MISMATCH("take_at: %#llx+%u kind %d gave %d, the reserve guard says -ENOSPC",
			 (unsigned long long)lcn, n, k, ret);
	if (!at && ret) {
		/* the only refusals of a find: no room, or Q-097 (1) */
		if (ret != -ENOSPC && ret != -EOPNOTSUPP)
			MISMATCH("take: kind %d n %u: error %d", k, n, ret);
		if (ret == -EOPNOTSUPP &&
		    (k != REFS_WA_PAGE || al.next_meta ||
		     class_has_run(m, k, n, true)))
			MISMATCH("take: kind %d n %u: -EOPNOTSUPP outside the Q-097 (1) case",
				 k, n);
		if (ret == -ENOSPC && !guard && class_has_run(m, k, n, false))
			MISMATCH("take: kind %d n %u: -ENOSPC although a free run exists",
				 k, n);
	}
	if (ret)
		return;
	take_verify(m, k, n, &p);
	take_apply(m, k, n, &p, b3);
}

/*
 * A free by the kind, the run and the model's idea of what may be freed.
 * Caller contract (FR-001): a place goes back with the kind it was taken
 * with, because +0x16 of a metadata row follows the kind (refs_arow_clear())
 * and the allocator cannot see a mismatch. A run holding clusters taken with
 * another kind is therefore never offered.
 */
static void do_free(struct model *m, u8 b1, u8 b2, u8 b3)
{
	enum refs_walloc_kind k;
	u64 lcn, i;
	u32 n;
	bool junk = (b1 & 0x80) || !m->nlive, took = true, ok = true;
	bool live = true;
	int ret, ci;

	if (junk) {
		k = b1 & 3;
		lcn = (u64)(b2 % NCONT) * m->cs + ((b3 & 1) ?
		      (u64)(b3 >> 1) * 5 % m->cs : (u64)(b3 & 0xF));
		n = 1 + (b3 >> 1) % 8;
		if (b2 & 0x80)
			n *= 5;
	} else {
		struct place *p = &m->live[b2 % m->nlive];
		u32 off = b3 % p->n;

		k = p->k;
		lcn = p->lcn + off;
		n = 1 + (u32)(b1 >> 2) % (p->n - off);
	}
	if (lcn + n <= m->ncl)
		for (i = 0; i < n; i++)
			if (m->kind[lcn + i] && m->kind[lcn + i] != k + 1)
				return;
	/* a place the model knows as taken and not released is fully live */
	if (lcn + n > m->ncl) {
		live = false;
	} else {
		for (i = 0; i < n; i++)
			if (!m->alloc[lcn + i] || m->hseq[lcn + i] ||
			    m->kind[lcn + i] != k + 1)
				live = false;
	}
	ret = refs_alloc_free_at(&al, k, lcn, n);
	TRACE("free kind %d %#llx+%u -> %d\n", k, (unsigned long long)lcn, n,
	      ret);
	if (ret && !junk && live)
		MISMATCH("free: kind %d %#llx+%u refused (%d), a live, unheld place of that kind",
			 k, (unsigned long long)lcn, n, ret);
	if (ret)
		return;
	/* a success is allowed only for what the model has allocated */
	ci = cont_idx(m, lcn, n);
	if (ci < 0)
		MISMATCH("free: run %#llx+%u outside one container",
			 (unsigned long long)lcn, n);
	if (!free_class_ok(k, refs_alloc_class(&al, &al.cont[ci])))
		MISMATCH("free: kind %d in a container of class %s", k,
			 refs_acls_name(refs_alloc_class(&al, &al.cont[ci])));
	if (refs_fixed_overlaps(&al.fixed, lcn, n, NULL))
		MISMATCH("free: run %#llx+%u in the fixed set",
			 (unsigned long long)lcn, n);
	for (i = 0; i < n; i++) {
		if (!m->alloc[lcn + i])
			ok = false;
		if (m->hseq[lcn + i])
			ok = false;
		if (!m->taken[lcn + i])
			took = false;
	}
	if (!ok)
		MISMATCH("free: %#llx+%u was free or held (double free)",
			 (unsigned long long)lcn, n);
	took = took && m->active;
	txn_begin(m);
	for (i = 0; i < n; i++) {
		m->alloc[lcn + i] = 0;
		m->taken[lcn + i] = 0;
		m->kind[lcn + i] = 0;
		if (!took)
			m->hseq[lcn + i] = (u32)(m->seq + 1);
	}
	if (guarded_kind(k)) {
		m->free_med += n;
		if (!took)
			m->tfreed += n;
	}
	/* leftovers of a live place freed in part stay live */
	if (!junk) {
		struct place old = m->live[b2 % m->nlive];

		m->live[b2 % m->nlive] = m->live[--m->nlive];
		if (lcn > old.lcn)
			push_live(m, old.k, old.lcn, (u32)(lcn - old.lcn), b3);
		if (lcn + n < old.lcn + old.n)
			push_live(m, old.k, lcn + n,
				  (u32)(old.lcn + old.n - lcn - n), b3);
	}
}

/* The checkpoint is written: the transaction ends, the hold stays */
static void do_checkpointed(struct model *m)
{
	refs_alloc_checkpointed(&al);
	if (m->active)
		txn_end(m);
	m->seq++;
}

/*
 * A checkpoint is durable: one that no checkpointed call reported is
 * counted here (and ends the transaction); one that was reported leaves the
 * transaction in progress open. Freed by N, available once N + 1 is durable.
 */
static void do_durable(struct model *m)
{
	u64 i;

	refs_alloc_durable(&al);
	if (m->dseq == m->seq) {
		if (m->active)
			txn_end(m);
		m->seq++;
	}
	m->dseq++;
	for (i = 0; i < m->ncl; i++)
		if (m->hseq[i] && m->hseq[i] <= m->dseq - 1)
			m->hseq[i] = 0;
}

/*
 * Abort undoes the open transaction's takes and frees, not a durable() that
 * ran inside it: the checkpoint it reported stays durable, so a run it
 * released stays released (F-WR-021: freed by N, available once N + 1 is
 * durable; aborting the next commit does not make N + 1 less durable)
 */
static void do_abort(struct model *m)
{
	u64 i;

	refs_alloc_abort(&al);
	if (!m->active)
		return;
	memcpy(m->alloc, m->s_alloc, sizeof(m->alloc));
	memcpy(m->hseq, m->s_hseq, sizeof(m->hseq));
	if (m->dseq)
		for (i = 0; i < m->ncl; i++)
			if (m->hseq[i] && m->hseq[i] <= m->dseq - 1)
				m->hseq[i] = 0;
	memcpy(m->kind, m->s_kind, sizeof(m->kind));
	m->free_med = m->s_free_med;
	txn_end(m);
}

/* +0x16 of a row that counted file data: between its pages and all in use */
static bool nc_bounds(const struct refs_arow *r, u64 pages, u64 used)
{
	if (used == r->len && r->nc == REFS_AROW_NC_USED)
		return true;
	return r->nc >= pages && r->nc <= used;
}

/*
 * As if the volume was in Windows between two mounts, after 2.0.0-beta2 to
 * beta9 had written 0xFFFF on its full rows of data: +0x16 of a bitmap row
 * counts every used cluster, a full row of data has 0xFFFF
 */
static void count_data(const struct model *m)
{
	u32 k;

	for (k = 0; k < al.t[REFS_AT_MEDIUM].n; k++) {
		struct refs_arow *r = &al.t[REFS_AT_MEDIUM].rows[k];
		u64 i, pages = 0;

		if (r->fmt != 2 || r->len != m->cs)
			continue;
		for (i = r->start; i < r->start + r->len; i++)
			pages += m->kind[i] == REFS_WA_PAGE + 1;
		if (r->bm)
			r->nc = r->len - r->free;
		else if (!r->free && !pages)
			r->nc = REFS_AROW_NC_USED;
	}
}

static u64 mix(u64 h, const void *p, size_t n)
{
	const u8 *b = p;
	u64 w;

	for (; n >= 8; n -= 8, b += 8) {
		memcpy(&w, b, 8);
		h = (h ^ w) * 0x9E3779B97F4A7C15ULL;
		h ^= h >> 32;
	}
	for (; n; n--)
		h = (h ^ *b++) * 0x100000001B3ULL;
	return h;
}

/*
 * Everything the cluster checks of compare() read for container @k: the rows
 * that cover it, the holds in it and the model. The same value as at the last
 * step: the checks would give the same answers, so they are left out.
 */
static u64 part_sig(const struct model *m, u32 k)
{
	const u64 start = k * m->cs, end = start + m->cs;
	u64 h = 1;
	u32 t, i;

	for (t = 0; t < REFS_AT_COUNT; t++) {
		for (i = 0; i < al.t[t].n; i++) {
			const struct refs_arow *r = &al.t[t].rows[i];
			const u64 v[4] = { t, r->start, r->len,
					   (u64)r->free << 1 | !!r->bm };

			if (r->start >= end || r->start + r->len <= start)
				continue;
			h = mix(h, v, sizeof(v));
			if (r->bm)
				h = mix(h, r->bm, r->bm_len);
		}
	}
	for (i = 0; i < al.hold.n; i++) {
		const struct refs_hold_run *r = &al.hold.runs[i];
		const u64 v[2] = { r->start, r->len };

		if (r->start < end && r->start + r->len > start)
			h = mix(h, v, sizeof(v));
	}
	h = mix(h, m->alloc + start, m->cs);
	h = mix(h, m->hseq + start, m->cs * sizeof(m->hseq[0]));
	return h ? h : 1;
}

/* Cluster by cluster: what the tables and the hold list say, and the model */
static u32 compare_part(const struct model *m, u32 k, unsigned int step)
{
	u32 held = 0;
	u64 i;

	for (i = k * m->cs; i < (k + 1) * m->cs; i++) {
		if (m->hseq[i])
			held++;
		if (refs_alloc_is_free(&al, i) == (bool)m->alloc[i])
			MISMATCH("step %u: cluster %#llx: tables say %s, model %s",
				 step, (unsigned long long)i,
				 m->alloc[i] ? "free" : "allocated",
				 m->alloc[i] ? "allocated" : "free");
		if (refs_alloc_can_reuse(&al, i) == (bool)m->hseq[i])
			MISMATCH("step %u: cluster %#llx: can_reuse %d, model hold %u",
				 step, (unsigned long long)i,
				 (bool)m->hseq[i], m->hseq[i]);
	}
	return held;
}

/* Tables, hold list and counters against the model; then the T012 check */
static void compare(struct model *m, unsigned int step)
{
	struct refs_acheck rep = {};
	u64 held = 0, i, j, fd = 0;
	u32 k;

	for (k = 0; k < NCONT; k++) {
		u64 sig = part_sig(m, k);

		if (sig != m->sig[k]) {
			m->held[k] = compare_part(m, k, step);
			m->sig[k] = sig;
		}
		held += m->held[k];
	}
	/*
	 * +0x16 of a format 2 row: the start value, plus the clusters taken
	 * as pages, minus those freed (the kind array holds exactly the
	 * pages taken and not freed since); a row marked used stays so
	 */
	for (k = 0; k < al.t[REFS_AT_MEDIUM].n; k++) {
		const struct refs_arow *r = &al.t[REFS_AT_MEDIUM].rows[k];
		u64 want = m->nc0[r->start / m->cs], used = 0;
		int ci = cont_idx(m, r->start, r->len);

		/*
		 * F-WR-100, F-WR-139: the row of a 3.7/3.14 data container is
		 * a used row without bitmap when full, a bitmap row when partly
		 * used; +0x16 is its page clusters (F-WR-117), 0 for data only,
		 * 0xFFFF for a full row of pages only. An empty one has 0.
		 */
		if (al.vkey != 4 && ci >= 0 && r->len == m->cs &&
		    refs_alloc_class(&al, &al.cont[ci]) == REFS_ACLS_DATA) {
			u64 pages = 0, nc;
			bool used_row;
			u32 st = 1;

			for (i = r->start; i < r->start + r->len; i++) {
				used += m->alloc[i] != 0;
				pages += m->kind[i] == REFS_WA_PAGE + 1;
			}
			used_row = used == r->len;
			nc = used_row && pages == r->len ? REFS_AROW_NC_USED :
							   pages;
			if (m->counted && nc_bounds(r, pages, used))
				nc = r->nc;
			/* an untouched empty row keeps the bitmap it had */
			if ((used_row && r->bm) ||
			    (used && !used_row && !r->bm) ||
			    r->nc != nc)
				MISMATCH("step %u: data %#llx: bm %d nc %u, model %llu/%llu/%llu",
					 step, (unsigned long long)r->start,
					 !!r->bm, r->nc, (unsigned long long)used,
					 (unsigned long long)r->len,
					 (unsigned long long)pages);
			if (!refs_alloc_data_state(&al, ci, &st) ||
			    st != (!used ? REFS_CF_EMPTY : used == r->len ?
				   REFS_CF_FULL : REFS_CF_DATA))
				MISMATCH("step %u: data container %d: state %#x, model %llu used",
					 step, ci, st, (unsigned long long)used);
			continue;
		}
		if (r->fmt != 2)
			continue;
		if (want != REFS_AROW_NC_USED)
			for (i = r->start; i < r->start + r->len; i++)
				want += m->kind[i] == REFS_WA_PAGE + 1;
		if (m->counted && r->bm) {
			for (i = r->start, used = 0; i < r->start + r->len; i++)
				used += m->alloc[i] != 0;
			if (r->nc <= used)
				continue;
		}
		if (r->nc != want)
			MISMATCH("step %u: row %#llx+%#llx: +0x16 is %u, model %llu",
				 step, (unsigned long long)r->start,
				 (unsigned long long)r->len, r->nc,
				 (unsigned long long)want);
	}
	if (al.sum[REFS_AT_MEDIUM].free != m->free_med)
		MISMATCH("step %u: table 0x21 free %llu, model %llu", step,
			 (unsigned long long)al.sum[REFS_AT_MEDIUM].free,
			 (unsigned long long)m->free_med);
	if (al.hold.total != held)
		MISMATCH("step %u: hold total %llu, model %llu", step,
			 (unsigned long long)al.hold.total,
			 (unsigned long long)held);
	for (k = 0; k < al.hold.n; k++) {
		const struct refs_hold_run *h = &al.hold.runs[k];

		for (j = 0; j < h->len; j++)
			if (h->start + j >= m->ncl ||
			    m->hseq[h->start + j] != h->seq)
				MISMATCH("step %u: hold run %#llx+%#llx seq %llu: model differs",
					 step, (unsigned long long)h->start,
					 (unsigned long long)h->len,
					 (unsigned long long)h->seq);
	}
	if (al.seq != m->seq || al.dseq != m->dseq)
		MISMATCH("step %u: seq %llu/%llu, model %llu/%llu", step,
			 (unsigned long long)al.seq,
			 (unsigned long long)al.dseq,
			 (unsigned long long)m->seq,
			 (unsigned long long)m->dseq);
	if (al.txn.active != m->active)
		MISMATCH("step %u: transaction %d, model %d", step,
			 al.txn.active, m->active);
	for (k = 0; k < al.ncont; k++) {
		const struct refs_acont *c = &al.cont[k];

		if (refs_alloc_class(&al, c) != REFS_ACLS_DATA)
			continue;
		for (i = c->start; i < c->start + c->len; i++)
			if (!m->alloc[i] && !m->hseq[i])
				fd++;
	}
	if (refs_alloc_free_data(&al) != fd)
		MISMATCH("step %u: free data %llu, model %llu", step,
			 (unsigned long long)refs_alloc_free_data(&al),
			 (unsigned long long)fd);
	if (refs_alloc_check(&al, &rep))
		MISMATCH("step %u: self check: %s (table %u, start %#llx)",
			 step, refs_acheck_text(rep.code), rep.table,
			 (unsigned long long)rep.start);
}

static void fuzz_ops(void)
{
	static const unsigned int minors[3] = { 4, 7, 14 };
	unsigned int minor = minors[get8() % 3];
	u8 opt = get8(), r5 = get8(), r6 = get8();
	u64 cs = (opt & 1) ? 0x400 : 0x100;
	struct model *m = &mod;
	unsigned int step;
	u32 err;
	u64 i;

	memset(m, 0, sizeof(*m));
	m->cs = cs;
	m->ncl = NCONT * cs;
	FUZZ_ASSERT(!build_volume(minor, cs, opt & 8, opt & 0x10, &err));
	al.next_meta = opt & 4;
	m->counted = opt & 0x20;
	if (m->counted)
		count_data(m);
	if ((opt & 2) && cs == 0x400) {
		/* a summary area: the reserve guard is on (F-WR-096) */
		struct refs_aarea *a = &al.area[REFS_AT_MEDIUM];
		s64 left = 0x500 - (s64)r5 * 8;
		s64 base = (s64)al.sum[REFS_AT_MEDIUM].free - (r6 & 0x3F) -
			   8 - (s64)cs - left;

		/*
		 * R5 is picked so that 1280 down to -760 clusters are left for
		 * pages and data at the start: most inputs put the reserve
		 * guard within reach of a take
		 */
		a->len = REFS_AAREA_ZONES;
		refs_put_le64(a->b + REFS_AAREA_R5, base > 0 ? (u64)base : 0);
		refs_put_le64(a->b + REFS_AAREA_R6, r6 & 0x3F);
	}
	for (i = 0; i < m->ncl; i++)
		m->alloc[i] = !refs_alloc_is_free(&al, i);
	m->free_med = al.sum[REFS_AT_MEDIUM].free;
	for (i = 0; i < al.t[REFS_AT_MEDIUM].n; i++)
		m->nc0[al.t[REFS_AT_MEDIUM].rows[i].start / cs] =
			al.t[REFS_AT_MEDIUM].rows[i].nc;
	if ((opt & 2) && cs == 0x400) {
		/* R5 + R6 + 8 clusters (64 KiB) + the reserved container */
		m->guard = true;
		m->res = refs_le64(al.area[REFS_AT_MEDIUM].b + REFS_AAREA_R5) +
			 (r6 & 0x3F) + 8 + cs;
		FUZZ_ASSERT(al.reserved == cs);
	}
	compare(m, 0);
	for (step = 1; step <= MAXSTEPS && in_left; step++) {
		u8 op = get8(), b1 = get8(), b2 = get8(), b3 = get8();

		TRACE("step %u: op %u\n", step, op % 12);

		switch (op % 12) {
		case 0:
		case 1:
		case 2:
			do_take(m, false, b1, b2, b3);
			break;
		case 3:
			do_take(m, true, b1, b2, b3);
			break;
		case 4:
		case 5:
			do_free(m, b1, b2, b3);
			break;
		case 6:
			/* without a transaction a commit changes nothing */
			refs_alloc_commit(&al);
			if (m->active)
				txn_end(m);
			if (m->counted && (b1 & 1))
				count_data(m);
			break;
		case 7:
			/* a sync commit, or an async one and its later flush */
			if ((b1 & 1) && m->dseq == m->seq)
				do_checkpointed(m);
			else
				do_durable(m);
			break;
		case 8:
			do_abort(m);
			break;
		case 10:
			/* the writer's margin, 0 to 1020 clusters (037 FR-015) */
			m->margin = (u64)b1 * 4;
			refs_alloc_set_margin(&al, m->margin);
			break;
		case 11:
			/* a delete, rename or truncate starts or ends */
			m->mopen = b1 & 1;
			refs_alloc_margin_use(&al, m->mopen);
			break;
		default:
			if (m->active) {
				FUZZ_ASSERT(refs_alloc_begin(&al) == -EBUSY);
			} else {
				FUZZ_ASSERT(!refs_alloc_begin(&al));
				txn_begin(m);
			}
			break;
		}
		compare(m, step);
	}
	/* a clean end: the open transaction goes, and the rows still agree */
	do_abort(m);
	compare(m, step);
	refs_alloc_release(&al);
}

/* ---- mode 2: the row decoder ---- */

static void fuzz_row(void)
{
	u8 sel = get8(), fix = get8(), pad = get8(), bsel = get8();
	enum refs_atab tbl = sel % REFS_AT_COUNT;
	static const unsigned int minors[3] = { 4, 7, 14 };
	unsigned int minor = minors[(sel / 4) % 3];
	u64 cont = (sel & 0x40) ? 0 : ((sel & 0x80) ? 0x400 : 0x4000);
	u8 val[0x18 + 2048 + 64], out[sizeof(val)];
	u32 vlen = in_left > sizeof(val) ? sizeof(val) : (u32)in_left, olen = 0;
	struct refs_row row = { .key = val, .key_len = REFS_AROW_KEY_LEN,
				.val = val, .val_len = vlen };
	struct refs_arow a, b;
	u64 bound, at, set;
	u32 n;
	int ret;

	memset(val, 0, sizeof(val));
	memcpy(val, in_p, vlen);
	if (fix & 1) {
		/* a value that is nearly valid, so the deeper checks run */
		u64 bm_bytes = vlen > REFS_AROW_BM_OFF ?
			       vlen - REFS_AROW_BM_OFF : 0;

		bound = cont ? cont : REFS_AROW_BM_MAX;
		val[REFS_AROW_FMT_OFF] = refs_arow_fmt(minor, tbl);
		if (bm_bytes && !(fix & 2)) {
			u64 len = bm_bytes * 8 - (pad & 63);
			u64 setb = 0, i;

			if (len > bound)
				len = bound;
			if (!len)
				len = 1;
			refs_put_le64(val + 8, len);
			val[REFS_AROW_BMOFF_OFF] = REFS_AROW_BMOFF_BITMAP;
			/* the flags of a known row, or as the input has them */
			if (!(fix & 0x40))
				refs_put_le16(val + REFS_AROW_FLAGS_OFF,
					      !(fix & 4) ? REFS_AF_BITMAP :
					      REFS_AF_BITMAP |
					      ((fix & 32) ? REFS_AF_RESERVE8 :
					       REFS_AF_RESERVE4));
			/* the bitmap length the codec expects for @len */
			row.val_len = REFS_AROW_BM_OFF + refs_arow_bm_bytes(len);
			if (row.val_len > sizeof(val))
				row.val_len = REFS_AROW_BM_OFF;
			for (i = 0; i < len; i++)
				setb += (val[REFS_AROW_BM_OFF + i / 8] >> (i % 8)) & 1;
			if (!(fix & 8))
				refs_put_le16(val + REFS_AROW_FREE_OFF,
					      refs_arow_free_of(len, setb, true,
								false));
		} else {
			row.val_len = REFS_AROW_BM_OFF;
			val[REFS_AROW_BMOFF_OFF] = 0;
			refs_put_le16(val + REFS_AROW_FLAGS_OFF, REFS_AF_WHOLE);
			if (!(fix & 8) && (val[8] | val[9])) {
				u16 fc = 0;

				if (!(fix & 16))
					fc = refs_arow_free_of(refs_le64(val + 8),
							       0, false, false);
				refs_put_le16(val + REFS_AROW_FREE_OFF, fc);
			}
		}
		/* the key is the first 16 bytes of the value unless a bit says no */
		if (fix & 0x80)
			val[3] ^= 0x5A;
	}
	/* an exact-size copy, so that AddressSanitizer sees every overread */
	{
		u8 *key = malloc(REFS_AROW_KEY_LEN);
		u8 *v = malloc(row.val_len ? row.val_len : 1);

		FUZZ_ASSERT(key && v);
		memcpy(key, val, REFS_AROW_KEY_LEN);
		memcpy(v, val, row.val_len);
		row.key = key;
		row.val = v;
		if (row.val_len < REFS_AROW_KEY_LEN)
			row.key_len = (u16)row.val_len;
		ret = refs_arow_decode(&row, minor, cont, tbl, &a);
		if (ret) {
			refs_arow_release(&a);
			free(key);
			free(v);
			return;
		}
		/* a decoded row encodes back to the same bytes */
		FUZZ_ASSERT(refs_arow_val_len(&a) == row.val_len);
		FUZZ_ASSERT(!refs_arow_encode(&a, out, sizeof(out), &olen));
		FUZZ_ASSERT(olen == row.val_len);
		FUZZ_ASSERT(!memcmp(out, v, olen));
		FUZZ_ASSERT(refs_arow_encode(&a, out, olen - 1, &olen) == -ENOSPC);
		free(key);
		free(v);
	}
	/* bit operations on the decoded row keep it valid */
	b = a;
	b.bm = NULL;
	if (a.bm) {
		b.bm = malloc(a.bm_len);
		FUZZ_ASSERT(b.bm);
		memcpy(b.bm, a.bm, a.bm_len);
	}
	n = 1 + (bsel & 0x1F);
	at = a.start + (pad % (a.len < 256 ? a.len : 256));
	if (!refs_arow_count(&b, at, n, &set))
		FUZZ_ASSERT(set <= n);
	ret = (bsel & 0x80) ? refs_arow_clear(&b, at, n, bsel & 0x40, NULL) :
			      refs_arow_set(&b, at, n, bsel & 0x40, NULL);
	if (!ret) {
		struct refs_row r2 = { .key = out, .key_len = REFS_AROW_KEY_LEN,
				       .val = out };
		struct refs_arow c;
		u8 out2[sizeof(val)];

		FUZZ_ASSERT(!refs_arow_encode(&b, out, sizeof(out), &olen));
		r2.val_len = olen;
		ret = refs_arow_decode(&r2, minor, cont, tbl, &c);
		FUZZ_ASSERT(!ret);
		FUZZ_ASSERT(!refs_arow_encode(&c, out2, sizeof(out2), &olen));
		FUZZ_ASSERT(olen == r2.val_len && !memcmp(out, out2, olen));
		refs_arow_release(&c);
	}
	if (!refs_arow_find_run(&b, n, at, &bound))
		FUZZ_ASSERT(bound >= b.start && bound + n <= b.start + b.len);
	refs_arow_release(&b);
	refs_arow_release(&a);
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	in_p = data;
	in_left = size;
	trace = getenv("FUZZ_ALLOC_TRACE");
	if (!size)
		return 0;
	if (get8() & 1)
		fuzz_row();
	else
		fuzz_ops();
	return 0;
}
