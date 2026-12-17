// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_chk.c - the self check of the allocator (spec 031 T012): the
 * invariants of the rows, the summaries, the hold list and (3.4) the
 * container counters. The first problem found is reported; nothing is
 * changed.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 */
#include "refs_alloc.h"
#include "refs_util.h"

static const char * const refs_ack_text[REFS_ACK_COUNT] = {
	[REFS_ACK_OK] = "no problem",
	[REFS_ACK_BITMAP] = "bitmap missing, short or its offset wrong",
	[REFS_ACK_FREE] = "free count disagrees with the bits",
	[REFS_ACK_NC] = "non-compactible count above the set bits",
	[REFS_ACK_ORDER] = "rows not sorted",
	[REFS_ACK_OVERLAP] = "rows overlap",
	[REFS_ACK_SUM_TOTAL] = "summary total disagrees",
	[REFS_ACK_SUM_FREE] = "summary free count disagrees with the rows",
	[REFS_ACK_HOLD] = "hold list unsorted, overlapping or empty run",
	[REFS_ACK_CONT] = "container counter disagrees with the bits",
};

/**
 * refs_acheck_text() - the text of a check result
 * @code: the code
 *
 * Return: a message for the log.
 */
const char *refs_acheck_text(enum refs_ack code)
{
	if ((unsigned int)code >= REFS_ACK_COUNT)
		return refs_ack_text[REFS_ACK_OK];
	return refs_ack_text[code];
}

static int fail(struct refs_acheck *rep, enum refs_ack code, u8 table,
		u64 start)
{
	if (rep) {
		rep->code = code;
		rep->table = table;
		rep->start = start;
	}
	return -REFS_EFSCORRUPTED;
}

/* One row on its own: structure, free count, +0x16 */
static enum refs_ack check_row(const struct refs_arow *r)
{
	if (!r->len || r->bmoff != (r->bm ? REFS_AROW_BMOFF_BITMAP : 0))
		return REFS_ACK_BITMAP;
	if (r->bm) {
		u64 set;

		if (r->len > refs_arow_bmax(r) || !refs_arow_bm_ok(r))
			return REFS_ACK_BITMAP;
		set = refs_arow_set_bits(r);
		if (r->free != refs_arow_free_of(r->len, set, true, false))
			return REFS_ACK_FREE;
		/* V: +0x16 is at most the set bits, 0 without set bits */
		if (r->fmt == 2 && r->nc > set)
			return REFS_ACK_NC;
	} else if (r->free &&
		   r->free != refs_arow_free_of(r->len, 0, false, false)) {
		return REFS_ACK_FREE;
	} else if (r->free && r->fmt == 2 && r->nc) {
		/* V: 0 on every row without set bits */
		return REFS_ACK_NC;
	}
	return REFS_ACK_OK;
}

/**
 * refs_alloc_check() - check the invariants of the allocator
 * @al: the allocator
 * @rep: the first problem, or NULL
 *
 * Rows: bitmap structure, free count against the bits (F-WR-016), order and
 * overlap. Summaries (F-WR-018, V parts only): table 0x21's free sum and
 * total, table 0x20's covered and free counts; table 0x22's summary is H
 * and never checked. Hold list: sorted, no overlap, no empty run. 3.4:
 * the live container counters: +0x20 equals refs_alloc_cont_alloc() and
 * +0x28 is not above it (V, F-WR-078).
 *
 * Return: 0, or -REFS_EFSCORRUPTED with @rep filled.
 */
int refs_alloc_check(const struct refs_alloc *al, struct refs_acheck *rep)
{
	u64 freesum[REFS_AT_COUNT] = {}, covered[REFS_AT_COUNT] = {};
	u32 t, i;

	for (t = 0; t < REFS_AT_COUNT; t++) {
		const struct refs_atable *tb = &al->t[t];

		for (i = 0; i < tb->n; i++) {
			const struct refs_arow *r = &tb->rows[i];
			enum refs_ack c = check_row(r);

			if (c)
				return fail(rep, c, t, r->start);
			if (i) {
				const struct refs_arow *p = r - 1;

				if (r->start < p->start)
					return fail(rep, REFS_ACK_ORDER, t,
						    r->start);
				if (r->start < p->start + p->len)
					return fail(rep, REFS_ACK_OVERLAP, t,
						    r->start);
			}
			freesum[t] += refs_arow_free_clusters(r);
			covered[t] += r->len;
		}
	}
	if (al->sum[REFS_AT_MEDIUM].have) {
		const struct refs_asum *s = &al->sum[REFS_AT_MEDIUM];

		if (s->free != freesum[REFS_AT_MEDIUM])
			return fail(rep, REFS_ACK_SUM_FREE, REFS_AT_MEDIUM, 0);
		if (al->clusters && s->total != al->clusters)
			return fail(rep, REFS_ACK_SUM_TOTAL, REFS_AT_MEDIUM, 0);
	}
	if (al->sum[REFS_AT_CONTAINER].have) {
		const struct refs_asum *s = &al->sum[REFS_AT_CONTAINER];

		if (s->free != freesum[REFS_AT_CONTAINER])
			return fail(rep, REFS_ACK_SUM_FREE, REFS_AT_CONTAINER,
				    0);
		if (s->total != covered[REFS_AT_CONTAINER])
			return fail(rep, REFS_ACK_SUM_TOTAL, REFS_AT_CONTAINER,
				    0);
	}
	{
		u64 held = 0;

		for (i = 0; i < al->hold.n; i++)
			held += al->hold.runs[i].len;
		if (held != al->hold.total)
			return fail(rep, REFS_ACK_HOLD, REFS_AT_COUNT, 0);
	}
	for (i = 0; i < al->hold.n; i++) {
		const struct refs_hold_run *h = &al->hold.runs[i];

		if (!h->len)
			return fail(rep, REFS_ACK_HOLD, REFS_AT_COUNT, h->start);
		if (i && h->start < al->hold.runs[i - 1].start +
				    al->hold.runs[i - 1].len)
			return fail(rep, REFS_ACK_HOLD, REFS_AT_COUNT, h->start);
	}
	if (refs_ver_rules(al->minor) &&
	    refs_ver_rules(al->minor)->cmode == REFS_CM_LIVE) {
		for (i = 0; i < al->ncont; i++) {
			const struct refs_acont *c = &al->cont[i];

			if (!c->live)
				continue;
			if (c->alloc != refs_alloc_cont_alloc(al, c->start,
							      c->len))
				return fail(rep, REFS_ACK_CONT, REFS_AT_MEDIUM,
					    c->start);
			if (c->meta > c->alloc)
				return fail(rep, REFS_ACK_CONT, REFS_AT_MEDIUM,
					    c->start);
		}
	}
	return 0;
}
