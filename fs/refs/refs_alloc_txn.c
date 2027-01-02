// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_txn.c - the undo log of the allocator (spec 031 T011): every
 * bit change and row change of an open transaction is recorded, so that
 * abort restores the rows exactly and a call that fails in the middle can
 * be taken back.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 */
#include "refs_alloc.h"
#include "refs_shim.h"
#include "refs_util.h"

/**
 * refs_alloc_grow() - make room in an array of @esz byte elements
 * @p: the array, NULL when empty
 * @cap: its current room in elements, updated
 * @esz: element size
 * @need: elements needed
 *
 * The array is doubled (at least 8 elements). A failed grow leaves @p valid.
 *
 * Return: the array (@p when it already fits), NULL when out of memory.
 */
void *refs_alloc_grow(void *p, u32 *cap, size_t esz, u32 need)
{
	u32 ncap = *cap ? *cap : 8;
	size_t bytes;
	void *n;

	if (need <= *cap)
		return p;
	while (ncap < need) {
		if (ncap > U32_MAX / 2)
			return NULL;
		ncap *= 2;
	}
	if (check_mul_overflow((size_t)ncap, esz, &bytes))
		return NULL;
	n = refs_zalloc(bytes);
	if (!n)
		return NULL;
	if (p)
		memcpy(n, p, (size_t)*cap * esz);
	refs_free(p);
	*cap = ncap;
	return n;
}

/**
 * refs_atxn_reserve() - make room for @more log entries
 * @tx: the log
 * @more: entries about to be pushed
 *
 * Callers reserve before they change anything, so that the push after the
 * change cannot fail.
 *
 * Return: 0 or -ENOMEM.
 */
int refs_atxn_reserve(struct refs_atxn *tx, u32 more)
{
	void *n;

	if (more > U32_MAX - tx->n)
		return -ENOMEM;
	n = refs_alloc_grow(tx->log, &tx->cap, sizeof(*tx->log), tx->n + more);
	if (!n)
		return -ENOMEM;
	tx->log = n;
	return 0;
}

/* First run of @a that ends above @lcn; @a->n when none does */
static u32 aset_lower(const struct refs_aset *a, u64 lcn)
{
	u32 lo = 0, hi = a->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (a->runs[mid].start + a->runs[mid].len <= lcn)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* Room for @more runs; 0 or -ENOMEM */
static int aset_room(struct refs_aset *a, u32 more)
{
	void *n;

	if (more > U32_MAX - a->n)
		return -ENOMEM;
	n = refs_alloc_grow(a->runs, &a->cap, sizeof(*a->runs), a->n + more);
	if (!n)
		return -ENOMEM;
	a->runs = n;
	return 0;
}

/* Add [@start, @end): merged with every run it overlaps or touches */
static int aset_add(struct refs_aset *a, u64 start, u64 end)
{
	u32 i, j;

	/* the first run that ends at or above @start (touching counts) */
	i = start ? aset_lower(a, start - 1) : 0;
	if (i < a->n && a->runs[i].start + a->runs[i].len < start)
		i++;
	j = i;
	while (j < a->n && a->runs[j].start <= end) {
		if (a->runs[j].start < start)
			start = a->runs[j].start;
		if (a->runs[j].start + a->runs[j].len > end)
			end = a->runs[j].start + a->runs[j].len;
		j++;
	}
	if (j == i) {
		if (aset_room(a, 1))
			return -ENOMEM;
		memmove(&a->runs[i + 1], &a->runs[i],
			(size_t)(a->n - i) * sizeof(*a->runs));
		a->n++;
	} else if (j > i + 1) {
		memmove(&a->runs[i + 1], &a->runs[j],
			(size_t)(a->n - j) * sizeof(*a->runs));
		a->n -= j - i - 1;
	}
	a->runs[i].start = start;
	a->runs[i].len = end - start;
	return 0;
}

/* Remove [@start, @end) */
static int aset_remove(struct refs_aset *a, u64 start, u64 end)
{
	u32 i = aset_lower(a, start);

	while (i < a->n && a->runs[i].start < end) {
		struct refs_arun *r = &a->runs[i];
		u64 rend = r->start + r->len;

		if (r->start < start && rend > end) {
			/* split in two */
			if (aset_room(a, 1))
				return -ENOMEM;
			r = &a->runs[i];
			memmove(&a->runs[i + 1], &a->runs[i],
				(size_t)(a->n - i) * sizeof(*a->runs));
			a->n++;
			r->len = start - r->start;
			a->runs[i + 1].start = end;
			a->runs[i + 1].len = rend - end;
			return 0;
		}
		if (r->start < start) {
			r->len = start - r->start;
			i++;
			continue;
		}
		if (rend > end) {
			r->len = rend - end;
			r->start = end;
			return 0;
		}
		memmove(r, r + 1, (size_t)(a->n - i - 1) * sizeof(*r));
		a->n--;
	}
	return 0;
}

/* Does @a hold every cluster of [@start, @end) */
static bool aset_covers(const struct refs_aset *a, u64 start, u64 end)
{
	u32 i = aset_lower(a, start);

	return i < a->n && a->runs[i].start <= start &&
	       a->runs[i].start + a->runs[i].len >= end;
}

/* @tx->took follows one bit change; out of memory: the log is the truth */
static void took_note(struct refs_atxn *tx, u8 table, u64 start, u32 n,
		      bool set)
{
	struct refs_aset *a;
	int ret;

	if (tx->took_bad || table >= REFS_AT_COUNT || !n)
		return;
	a = &tx->took[table];
	ret = set ? aset_add(a, start, start + n) :
		    aset_remove(a, start, start + n);
	if (ret)
		tx->took_bad = true;
}

static void took_reset(struct refs_atxn *tx)
{
	u32 t;

	for (t = 0; t < REFS_AT_COUNT; t++)
		tx->took[t].n = 0;
	tx->took_bad = false;
}

/* After a rollback: the set again from the log that is left */
static void took_rebuild(struct refs_atxn *tx)
{
	u32 i;

	took_reset(tx);
	for (i = 0; i < tx->n && !tx->took_bad; i++) {
		const struct refs_aundo *e = &tx->log[i];

		if (e->kind == REFS_AU_BITS)
			took_note(tx, e->table, e->start, e->n, e->set);
	}
}

/**
 * refs_atxn_release() - free the memory of the took sets
 * @tx: the log
 */
void refs_atxn_release(struct refs_atxn *tx)
{
	u32 t;

	for (t = 0; t < REFS_AT_COUNT; t++) {
		refs_free(tx->took[t].runs);
		memset(&tx->took[t], 0, sizeof(tx->took[t]));
	}
	tx->took_bad = false;
}

/**
 * refs_atxn_push_bits() - record a change of bits
 * @tx: the log, after refs_atxn_reserve()
 * @table: table of the row
 * @start: first cluster
 * @n: clusters
 * @set: the change was a set
 * @meta: the clusters were metadata (+0x16 followed)
 */
void refs_atxn_push_bits(struct refs_atxn *tx, u8 table, u64 start, u32 n,
			 bool set, bool meta)
{
	struct refs_aundo *e = &tx->log[tx->n++];

	memset(e, 0, sizeof(*e));
	e->kind = REFS_AU_BITS;
	e->table = table;
	e->start = start;
	e->n = n;
	e->set = set;
	e->meta = meta;
	took_note(tx, table, start, n, set);
}

/**
 * refs_atxn_push_row() - record a change of a row
 * @tx: the log, after refs_atxn_reserve()
 * @kind: REFS_AU_TOUCH, REFS_AU_INSERT or REFS_AU_REPLACE
 * @old: the row before: for REFS_AU_REPLACE the log takes over its bitmap,
 *	for REFS_AU_TOUCH it has none, for REFS_AU_INSERT only its key counts
 */
void refs_atxn_push_row(struct refs_atxn *tx, enum refs_aundo_kind kind,
			const struct refs_arow *old)
{
	struct refs_aundo *e = &tx->log[tx->n++];

	memset(e, 0, sizeof(*e));
	e->kind = kind;
	e->table = old->table;
	e->start = old->start;
	e->old = *old;
	if (kind == REFS_AU_INSERT) {
		e->old.bm = NULL;
		e->old.bm_len = 0;
	}
}

/**
 * refs_atxn_push_hold() - record a run put on the hold list
 * @tx: the log
 * @start: first cluster
 * @n: clusters
 *
 * Makes the room itself, so it never writes past the log.
 *
 * Return: 0 or -ENOMEM.
 */
int refs_atxn_push_hold(struct refs_atxn *tx, u64 start, u32 n)
{
	struct refs_aundo *e;
	int ret = refs_atxn_reserve(tx, 1);

	if (ret)
		return ret;
	e = &tx->log[tx->n++];
	memset(e, 0, sizeof(*e));
	e->kind = REFS_AU_HOLD;
	e->start = start;
	e->n = n;
	return 0;
}

static void undo_remove_row(struct refs_atable *t, int i)
{
	refs_arow_release(&t->rows[i]);
	memmove(&t->rows[i], &t->rows[i + 1],
		(size_t)(t->n - i - 1) * sizeof(*t->rows));
	t->n--;
	memset(&t->rows[t->n], 0, sizeof(*t->rows));
}

/*
 * Undo one entry. The summary follows the rows that leave and enter; its
 * error (a leaving row's free clusters above what the summary holds) means
 * the summary no longer matches the rows and is returned, the rows are
 * still put back.
 */
static int undo_one(struct refs_alloc *al, struct refs_aundo *e)
{
	struct refs_atable *t = &al->t[e->table];
	int i, ret = 0;
	struct refs_arow *r;

	if (e->kind == REFS_AU_HOLD) {
		/* undone newest first, so the list is as after the insert */
		refs_hold_remove(&al->hold, e->start, e->n);
		return 0;
	}
	i = refs_atable_lookup(t, e->start);
	if (i < 0)
		return -REFS_EFSCORRUPTED;
	r = &t->rows[i];
	switch (e->kind) {
	case REFS_AU_BITS:
		/* the inverse change on a bitmap row cannot fail */
		if (e->set)
			refs_arow_clear(r, e->start, e->n, e->meta, NULL);
		else
			refs_arow_set(r, e->start, e->n, e->meta, NULL);
		r->nc += e->nc_cut;
		break;
	case REFS_AU_TOUCH:
		refs_free(r->bm);
		r->bm = NULL;
		r->bm_len = 0;
		r->free = e->old.free;
		r->flags = e->old.flags;
		r->bmoff = e->old.bmoff;
		break;
	case REFS_AU_INSERT:
		ret = refs_alloc_sum_row(al, e->table, r, false);
		undo_remove_row(t, i);
		break;
	case REFS_AU_REPLACE:
		ret = refs_alloc_sum_row(al, e->table, r, false);
		if (!ret)
			refs_alloc_sum_row(al, e->table, &e->old, true);
		refs_free(r->bm);
		*r = e->old;
		e->old.bm = NULL;
		break;
	default:
		break;
	}
	return ret;
}

/**
 * refs_atxn_mark() - the position in the log
 * @al: the allocator
 *
 * Return: a mark for refs_atxn_rollback().
 */
u32 refs_atxn_mark(const struct refs_alloc *al)
{
	return al->txn.n;
}

/**
 * refs_atxn_rollback() - undo the changes made since @mark
 * @al: the allocator
 * @mark: from refs_atxn_mark()
 *
 * The summary follows the rows that were inserted or replaced. The summary
 * and the container counters of bit changes are not touched; the caller that
 * changed them puts them back first, so that the row undo meets the summary
 * as it was right after the row changes (refs_alloc_abort() restores them
 * from the start of the transaction instead).
 *
 * Return: 0, or -REFS_EFSCORRUPTED when the summary did not follow a row
 * (the rows are back all the same; the summary is not to be trusted).
 */
int refs_atxn_rollback(struct refs_alloc *al, u32 mark)
{
	struct refs_atxn *tx = &al->txn;
	int ret = 0, r;

	while (tx->n > mark) {
		struct refs_aundo *e = &tx->log[--tx->n];

		r = undo_one(al, e);
		if (r && !ret)
			ret = r;
		refs_free(e->old.bm);
		memset(e, 0, sizeof(*e));
	}
	if (tx->settled > tx->n)
		tx->settled = tx->n;
	took_rebuild(tx);
	return ret;
}

/**
 * refs_atxn_open() - open a transaction
 * @al: the allocator
 * @snapshot: keep the container rows (the 3.4 counters, the state word of
 *	3.7 and 3.14 data containers, set at the settle) for abort; a call
 *	that is its own transaction and rolls back by itself passes false
 *
 * Return: 0, -EBUSY when one is open, -EIO after refs_alloc_poison(),
 * -ENOMEM.
 */
int refs_atxn_open(struct refs_alloc *al, bool snapshot)
{
	struct refs_atxn *tx = &al->txn;

	if (tx->active)
		return -EBUSY;
	if (al->poisoned)
		return -EIO;
	/* the 3.4 counters and the 3.7/3.14 data states change (F-WR-078) */
	if (snapshot && al->ncont) {
		tx->cont = refs_alloc(al->ncont * sizeof(*tx->cont));
		if (!tx->cont)
			return -ENOMEM;
		memcpy(tx->cont, al->cont, al->ncont * sizeof(*tx->cont));
		tx->ncont = al->ncont;
	}
	memcpy(tx->sum, al->sum, sizeof(tx->sum));
	tx->n = 0;
	tx->freed = 0;
	tx->settled = 0;
	took_reset(tx);
	tx->active = true;
	return 0;
}

/**
 * refs_alloc_begin() - open a transaction
 * @al: the allocator
 *
 * The summaries and the container counters are kept for abort.
 *
 * Return: 0, -EBUSY when one is open, -ENOMEM.
 */
int refs_alloc_begin(struct refs_alloc *al)
{
	return refs_atxn_open(al, true);
}

/**
 * refs_alloc_commit() - keep the changes of the open transaction
 * @al: the allocator
 */
void refs_alloc_commit(struct refs_alloc *al)
{
	struct refs_atxn *tx = &al->txn;
	u32 i;

	for (i = 0; i < tx->n; i++)
		refs_free(tx->log[i].old.bm);
	if (tx->n)
		memset(tx->log, 0, (size_t)tx->n * sizeof(*tx->log));
	tx->n = 0;
	refs_free(tx->cont);
	tx->cont = NULL;
	tx->ncont = 0;
	tx->freed = 0;
	tx->settled = 0;
	took_reset(tx);
	tx->active = false;
	/* the rows a free made keep the clock they were written with */
	for (i = 0; i < al->t[REFS_AT_MEDIUM].n; i++)
		al->t[REFS_AT_MEDIUM].rows[i].stamp = false;
}

/**
 * refs_alloc_abort() - restore the rows and summaries to the start of the
 *	open transaction
 * @al: the allocator
 */
void refs_alloc_abort(struct refs_alloc *al)
{
	struct refs_atxn *tx = &al->txn;

	if (!tx->active)
		return;
	refs_atxn_rollback(al, 0);
	memcpy(al->sum, tx->sum, sizeof(al->sum));
	if (tx->cont) {
		memcpy(al->cont, tx->cont, tx->ncont * sizeof(*al->cont));
		refs_free(tx->cont);
		tx->cont = NULL;
		tx->ncont = 0;
	}
	tx->freed = 0;
	tx->settled = 0;
	tx->active = false;
}

/**
 * refs_atxn_took() - did the open transaction itself allocate a run
 * @al: the allocator
 * @tbl: table of the bits
 * @lcn: first cluster
 * @n: clusters
 *
 * True when every cluster of the run was last set, not cleared, by this
 * transaction: its own new pages, which a free gives back with no hold
 * (031 plan, hold list). The answer comes from the transaction's took set
 * (a binary search). When the set could not follow (out of memory) the log
 * is walked once, newest first; a bit per cluster of the run remembers
 * which clusters an entry already decided. Out of memory there answers
 * false, which is the safe side: the run is held.
 *
 * Return: true or false.
 */
bool refs_atxn_took(const struct refs_alloc *al, enum refs_atab tbl, u64 lcn,
		    u32 n)
{
	const struct refs_atxn *tx = &al->txn;
	u32 i, left = n;
	u8 *done;

	if (!tx->active || !n || (unsigned int)tbl >= REFS_AT_COUNT)
		return false;
	if (!tx->took_bad)
		return aset_covers(&tx->took[tbl], lcn, lcn + n);
	done = refs_zalloc(((size_t)n + 7) / 8);
	if (!done)
		return false;
	for (i = tx->n; i > 0 && left; i--) {
		const struct refs_aundo *e = &tx->log[i - 1];
		u64 lo, hi, c;

		if (e->kind != REFS_AU_BITS || e->table != tbl)
			continue;
		lo = e->start > lcn ? e->start : lcn;
		hi = e->start + e->n < lcn + n ? e->start + e->n : lcn + n;
		for (c = lo; c < hi; c++) {
			u32 k = (u32)(c - lcn);

			if (done[k >> 3] & (1u << (k & 7)))
				continue;
			if (!e->set) {
				refs_free(done);
				return false;
			}
			done[k >> 3] |= 1u << (k & 7);
			left--;
		}
	}
	refs_free(done);
	return !left;
}
