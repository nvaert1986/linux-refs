/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_walloc.h - the allocator interface of the write core (spec 030, spec
 * 031 "The interface with 030"). This header is the only contact point
 * between the write transaction (030) and the allocator (031): the
 * transaction asks for places and hands back old ones through these calls,
 * and neither side includes the other's other headers.
 *
 * The first three calls are 030's draft (take, free_at, can_reuse) with a
 * kind argument added, because the allocator keeps the non-compactible count
 * (F-WR-016 +0x16) and the container counters (F-WR-019, F-WR-078) per kind
 * and must know which table owns the clusters (F-WR-017). The next three
 * (settle, durable, abort) are new in 031: the allocator's own pages are part
 * of the transaction they are allocated for. The last three (checkpointed,
 * poison, status) end the transaction at the checkpoint boundary, so that a
 * commit without a flush (sync false) neither lets the next commit's abort
 * reach back into it nor lets a free in the next commit skip the hold.
 */
#ifndef REFS_WALLOC_H
#define REFS_WALLOC_H

#include "refs_env.h"

struct refs_w1x_own;
struct refs_wtx;

/**
 * enum refs_walloc_kind - what a place is for
 * @REFS_WA_PAGE: a B+ tree page of an ordinary table (0x21 places)
 * @REFS_WA_PAGE_ALLOC: a page of table 0x20 or 0x21 (0x20's ranges,
 *	F-WR-017)
 * @REFS_WA_PAGE_CONT: a container table page or table 0x22's own page
 *	(0x22's range, F-WR-017); real-addressed (F-CKPT-041)
 * @REFS_WA_DATA: file data (release 2.1)
 * @REFS_WA_KINDS: number of kinds
 */
enum refs_walloc_kind {
	REFS_WA_PAGE,
	REFS_WA_PAGE_ALLOC,
	REFS_WA_PAGE_CONT,
	REFS_WA_DATA,
	REFS_WA_KINDS
};

/**
 * struct refs_walloc_place - a run of consecutive clusters
 * @lcn: real start cluster; on 1.x a cluster for file data and a 16 KiB block
 *	for a page (F-V1X-004)
 * @vlcn: virtual start; equal to @lcn for the real-addressed kinds
 *	(REFS_WA_PAGE_CONT); the page builder fills the page's own LCNs with
 *	it (F-BTREE-007) without a second lookup
 * @n: clusters; on 1.x 1 for a page
 */
struct refs_walloc_place {
	u64 lcn;
	u64 vlcn;
	u32 n;
};

/**
 * struct refs_walloc_ops - the allocator as the transaction sees it
 * @take: find @n consecutive clusters for a place of kind @k and mark them
 *	allocated; -ENOSPC when none are left, -EROFS while the allocator
 *	cannot protect the fallback checkpoint (031 hold). @own names the
 *	table the page belongs to on 1.x, where a page lies in a cluster of
 *	its own table (F-V1X-051); there it is needed for every REFS_WA_PAGE
 *	place and NULL for every other kind. 3.x ignores it
 * @free_at: give a place back (the old place of a copy-on-write step), @own
 *	as for @take; the
 *	kind must equal the kind the place was taken with (the allocator keeps
 *	+0x16 of its row by it and cannot detect a mismatch); the bits clear
 *	at once, the clusters are held until the checkpoint after the one
 *	that frees them is durable (F-WR-021, H)
 * @can_reuse: false while the hold covers @lcn; for callers that choose
 *	places themselves (data runs, 2.1)
 * @settle: called by the commit after the last put and before sealing; the
 *	allocator turns its changed rows into page rewrites of tables 0x20,
 *	0x21 and 0x22 (and the container table on 3.4) through the
 *	transaction, until no more places are needed
 * @durable: called after the flush that follows the checkpoint write, once
 *	per checkpoint and in the order of @checkpointed; releases the hold,
 *	by the allocator's own sequence, not by @clock_flushed; it never ends
 *	the transaction in progress (with @sync false it runs inside the next
 *	commit, after that commit's takes and frees)
 * @abort: restore the allocator to the state at the start of the
 *	transaction in progress: the changes since the last @checkpointed
 *	call (or since the first take or free when none came)
 * @checkpointed: optional; called right after the checkpoint write of a
 *	commit succeeded, before the flush that makes it durable: the changes
 *	so far belong to that checkpoint, @abort no longer undoes them, and a
 *	later free of a place taken before it is held (F-WR-021). Without it
 *	@durable ends the transaction, which is only right for a commit that
 *	flushes at once
 * @poison: optional; the commit failed after its checkpoint was written,
 *	so the volume may hold that checkpoint or the one before it: the
 *	allocator's state cannot be trusted and every later change through
 *	it must fail until the volume is opened again
 * @status: optional; 0, or -EIO once @poison was called: refs_wtx_begin()
 *	refuses an allocator that is not usable
 * @sealed: optional; called by the commit once every page outside the two
 *	container tables is sealed and written and before the container
 *	table pages are sealed: the allocator may change rows of dirty
 *	container table leaves in place (no new place) from the bytes now on
 *	the device (the 3.1 checksum slots, F-CONT-010)
 * @own_check: 1.x; called once when a table is opened for a change, before
 *	the change: the clusters it owns are in use as the allocator sees it
 *	(spec 057 FR-051)
 *
 * Every call but @can_reuse, @durable, @checkpointed and @poison may fail
 * without having changed anything. @ctx is the allocator's own context
 * pointer.
 */
struct refs_walloc_ops {
	int (*take)(void *ctx, enum refs_walloc_kind k, u32 n,
		    struct refs_w1x_own *own, struct refs_walloc_place *out);
	int (*free_at)(void *ctx, enum refs_walloc_kind k, u64 lcn, u32 n,
		       struct refs_w1x_own *own);
	bool (*can_reuse)(void *ctx, u64 lcn);
	int (*settle)(void *ctx, struct refs_wtx *tx);
	void (*durable)(void *ctx, u64 clock_flushed);
	void (*abort)(void *ctx);
	void (*checkpointed)(void *ctx);
	void (*poison)(void *ctx);
	int (*status)(void *ctx);
	int (*sealed)(void *ctx, struct refs_wtx *tx);
	int (*own_check)(void *ctx, const struct refs_w1x_own *own);
};

/**
 * refs_walloc_kind_valid() - is @k one of the kinds
 * @k: a kind
 *
 * Return: true for the four kinds of &enum refs_walloc_kind.
 */
static inline bool refs_walloc_kind_valid(enum refs_walloc_kind k)
{
	return (unsigned int)k < REFS_WA_KINDS;
}

/**
 * refs_walloc_kind_real() - is a place of kind @k addressed with real LCNs
 * @k: a kind
 *
 * Table 0x22 and the container table pages are real-addressed and need no
 * conversion (F-BTREE-007, F-CKPT-041); every other kind has a virtual
 * start.
 *
 * Return: true for REFS_WA_PAGE_CONT.
 */
static inline bool refs_walloc_kind_real(enum refs_walloc_kind k)
{
	return k == REFS_WA_PAGE_CONT;
}

#endif /* REFS_WALLOC_H */
