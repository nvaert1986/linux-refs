/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wbump.h - the bump allocator of the write core tests (spec 030 T016,
 * spec 031 T001): the allocator interface of refs_walloc.h implemented by
 * handing out increasing places from a fixed range and never reusing one.
 * Test code only.
 */
#ifndef REFS_WBUMP_H
#define REFS_WBUMP_H

#include "../refs_walloc.h"

/**
 * struct refs_wbump - state of the bump allocator
 * @next: next cluster to hand out
 * @end: first cluster past the range
 * @vbase: added to the real start of a place of a virtually addressed kind
 *	to make its virtual start (kinds that are not real-addressed)
 * @mark: @next at the start of the transaction, restored by abort
 * @nfree: free_at calls
 * @nfreed: clusters given back
 * @nsettle: settle calls
 * @clock: the last clock durable() got
 * @naborts: abort calls
 */
struct refs_wbump {
	u64 next;
	u64 end;
	u64 vbase;
	u64 mark;
	u32 nfree;
	u64 nfreed;
	u32 nsettle;
	u64 clock;
	u32 naborts;
};

static inline void wbump_init(struct refs_wbump *b, u64 start, u64 end,
			      u64 vbase)
{
	memset(b, 0, sizeof(*b));
	b->next = start;
	b->mark = start;
	b->end = end;
	b->vbase = vbase;
}

static inline int wbump_take(void *ctx, enum refs_walloc_kind k, u32 n,
			     struct refs_w1x_own *own,
			     struct refs_walloc_place *out)
{
	struct refs_wbump *b = ctx;

	if (!refs_walloc_kind_valid(k) || !n)
		return -EINVAL;
	if (n > b->end - b->next)
		return -ENOSPC;
	out->lcn = b->next;
	out->vlcn = refs_walloc_kind_real(k) ? b->next : b->next + b->vbase;
	out->n = n;
	b->next += n;
	return 0;
}

static inline int wbump_free_at(void *ctx, enum refs_walloc_kind k, u64 lcn,
				u32 n, struct refs_w1x_own *own)
{
	struct refs_wbump *b = ctx;

	if (!refs_walloc_kind_valid(k) || !n || lcn + n > b->next)
		return -EINVAL;
	b->nfree++;
	b->nfreed += n;
	return 0;
}

/* A bump allocator never reuses a place: only clusters it has not handed out */
static inline bool wbump_can_reuse(void *ctx, u64 lcn)
{
	struct refs_wbump *b = ctx;

	return lcn >= b->next;
}

static inline int wbump_settle(void *ctx, struct refs_wtx *tx)
{
	struct refs_wbump *b = ctx;

	b->nsettle++;
	return 0;
}

static inline void wbump_durable(void *ctx, u64 clock_flushed)
{
	struct refs_wbump *b = ctx;

	b->clock = clock_flushed;
	b->mark = b->next;
}

static inline void wbump_abort(void *ctx)
{
	struct refs_wbump *b = ctx;

	b->next = b->mark;
	b->naborts++;
}

static const struct refs_walloc_ops refs_wbump_ops = {
	.take = wbump_take,
	.free_at = wbump_free_at,
	.can_reuse = wbump_can_reuse,
	.settle = wbump_settle,
	.durable = wbump_durable,
	.abort = wbump_abort,
};

#endif /* REFS_WBUMP_H */
