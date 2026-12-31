/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wsess.h - the writer session of one read-write mount (specs 037
 * and 038): one transaction open per mount, committed every commit=
 * seconds, at fsync and at unmount, the poison path, the clean dismount.
 * refs-fuse and the kernel driver call the core (034, 035, 036) through
 * the context this state hands out, under the mount's one writer lock.
 */
#ifndef REFS_WSESS_H
#define REFS_WSESS_H

#include "refs_env.h"
#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_ns.h"
#include "refs_volume.h"
#include "refs_wgate.h"
#include "refs_wns.h"
#include "refs_wobj.h"
#include "refs_wpend.h"
#include "refs_wtx.h"
#include "refs_wusn.h"

/* commit= (FR-008, owner 2026-12-06): default and range, seconds */
#define REFS_WSESS_COMMIT_DEFAULT	5
#define REFS_WSESS_COMMIT_MIN		1
#define REFS_WSESS_COMMIT_MAX		60

/* Bounds that commit the open transaction early (FR-008): our own choice */
#define REFS_WSESS_BOUND_PAGES		4096		/* dirty pages */
#define REFS_WSESS_BOUND_DATA		(64ULL << 20)	/* file data written */

struct refs_wsess;
struct refs_w1x_alloc;

/**
 * struct refs_wsess_ask - the space a change may need (037 FR-015)
 * @data: clusters of its new data and of what waits, every byte counted as
 *	if it needed new ones
 * @waits: clusters of accepted data that writeback has still to place
 * @file: the change writes or grows a file from @has to @end; otherwise it
 *	is a new name (@data 0) or data without a place in a file
 * @has: bytes the file has clusters for
 * @end: where the change ends in the file
 * @sparse: the file is sparse: on 3.x growing it takes no clusters (F-WR-031)
 */
struct refs_wsess_ask {
	u64 data;
	u64 waits;
	bool file;
	u64 has;
	u64 end;
	bool sparse;
};

/**
 * struct refs_wsess_alloc_ops - the allocator as the session sees it
 * @open: load the allocator of the volume as of the last commit and set
 *	@w->ops; called at the start and after every commit
 * @close: release it at the end of a cycle; also after a failed @open
 * @release: optional; the session ends: release what @close kept
 * @ctx: the context of @w->ops, NULL while no allocator is there
 * @set_margin: keep that many clusters back (037 FR-015)
 * @margin_use: takes may use the margin or not
 * @meta_room: pages metadata may still take; counts no further than @want
 * @meta_fixed: metadata has one place it cannot leave (3.1 to 3.3:
 *	container 0)
 * @meta_short: a change was refused for want of that room: note why; only
 *	called where @meta_fixed is true
 * @check: optional; 0, or why no change may begin: -ENOSPC, or -EROFS
 *	after damage was found (spec 057 FR-051)
 * @hold_unknown: the clusters the older checkpoint uses could not all be
 *	read (spec 056 FR-012)
 * @free_avail: free clusters for statfs
 * @budget: clusters pages and data may still take
 * @room: may a change begin that asks for this (refs_wsess_room())
 * @fills: a file gets clusters for every byte up to its end, also for those
 *	a write leaves out (1.x)
 *
 * What the session needs besides &struct refs_walloc_ops, which is the
 * transaction's view. One table per allocator; the session picks it by the
 * version key (spec 057 FR-047). Every call but @open, @close and @ctx
 * needs a context.
 */
struct refs_wsess_alloc_ops {
	int (*open)(struct refs_wsess *w);
	void (*close)(struct refs_wsess *w);
	void (*release)(struct refs_wsess *w);
	void *(*ctx)(const struct refs_wsess *w);
	void (*set_margin)(struct refs_wsess *w, u64 clusters);
	void (*margin_use)(struct refs_wsess *w, bool on);
	u64 (*meta_room)(const struct refs_wsess *w, u64 want);
	bool (*meta_fixed)(const struct refs_wsess *w);
	void (*meta_short)(const struct refs_wsess *w);
	int (*check)(const struct refs_wsess *w);
	bool (*hold_unknown)(const struct refs_wsess *w);
	u64 (*free_avail)(const struct refs_wsess *w);
	u64 (*budget)(struct refs_wsess *w);
	bool (*room)(struct refs_wsess *w, const struct refs_wsess_ask *q);
	bool fills;
};

/**
 * struct refs_wsess - the writer of one mount (the plan's struct refs_wsess)
 * @dev: the writable device (not owned)
 * @oo: the reader's open options, for the reopen after a commit
 * @vol: the volume as of the last commit (owned; reopened at each commit)
 * @ns: its namespace (owned)
 * @aops: the allocator the volume's version has (T036)
 * @al: the 3.x allocator of the open transaction
 * @nc: rows of table 0x21 with a wrong count, kept between two opens of @al
 * @al1: the 1.x allocator, kept from commit to commit
 * @ops: its operations (the transaction keeps a pointer)
 * @tx: the open transaction
 * @ids: the directory ID handle of the transaction (034)
 * @pend: the pending deletes (FR-013), kept across commits
 * @usn: the change journal (036), NULL when the volume has none; kept
 *	across commits (its state is not read again from disk)
 * @gate: the poison state (034 FR-036)
 * @margin: the writer's margin in clusters (FR-015)
 * @clock: the clock of the session's last checkpoint
 * @replay_clock: set by the caller before refs_wsess_start() after a log
 *	replay that wrote the volume: the discard checkpoint's clock, which
 *	the session takes as its own (spec 041 FR-003); 0 otherwise
 * @changed: the open transaction holds changes
 * @committed: a commit ran in this session (a clean dismount is due)
 * @poisoned: writing stopped (FR-009)
 * @closed: the dismount ran
 * @meta_full: the first metadata container was found full (logged)
 * @gen: counts the reopens (stream handles and node caches compare it)
 * @data_bytes: file data written in the open transaction
 * @commits: commits so far (tests, log)
 * @commit_s: commit= seconds
 * @data_bound: file data that commits early (REFS_WSESS_BOUND_DATA; tests lower it)
 * @test_ctl: test tools only (refs-wstep with REFS_TEST_Q119=newlog,
 *	docs/format questions Q-119), set before refs_wsess_start(): the log
 *	control block hook of the session's first commit (struct
 *	refs_wtx_opts @ctl), which writes a new log's control blocks; NULL
 *	for every driver and shipped tool
 * @test_ctl_ctx: its context
 * @test_log_pos: the new log's position, which the first commit's
 *	checkpoint carries (struct refs_wtx_opts @log_pos)
 * @obj_counted: 1.x: the counters of the object table, @obj_pages and
 *	@obj_rows, go from a transaction to the next (struct refs_wtx), so
 *	that the table is walked once per mount
 * @obj_pages: see there
 * @obj_rows: see there
 */
struct refs_wsess {
	struct refs_dev *dev;
	struct refs_open_opts oo;
	struct refs_volume *vol;
	struct refs_ns *ns;
	const struct refs_wsess_alloc_ops *aops;
	struct refs_alloc *al;
	struct refs_ancfix nc;
	struct refs_w1x_alloc *al1;
	struct refs_walloc_ops ops;
	struct refs_wtx *tx;
	struct refs_wids ids;
	struct refs_wpend pend;
	struct refs_wusn *usn;
	struct refs_wgate gate;
	u64 margin;
	u64 clock;
	u64 replay_clock;
	bool changed;
	bool committed;
	bool poisoned;
	bool closed;
	bool meta_full;
	u64 gen;
	u64 data_bytes;
	u32 commits;
	unsigned int commit_s;
	u64 data_bound;
	int (*test_ctl)(void *ctx, u64 lsn);
	void *test_ctl_ctx;
	u64 test_log_pos;
	bool obj_counted;
	u64 obj_pages;
	u64 obj_rows;
};

int refs_wsess_start(struct refs_wsess *w, struct refs_dev *dev,
		     const struct refs_open_opts *oo, struct refs_volume *vol,
		     struct refs_ns *ns, unsigned int commit_s);
void refs_wsess_ctx(struct refs_wsess *w, struct refs_wns_ctx *c);
int refs_wsess_check(const struct refs_wsess *w);
int refs_wsess_done(struct refs_wsess *w, int ret, u64 data);
bool refs_wsess_again(struct refs_wsess *w, int ret);
bool refs_wsess_due(const struct refs_wsess *w);
int refs_wsess_commit(struct refs_wsess *w);
int refs_wsess_close(struct refs_wsess *w);
void refs_wsess_free(struct refs_wsess *w);
u64 refs_wsess_free_clusters(const struct refs_wsess *w);
u64 refs_wsess_budget(struct refs_wsess *w);
bool refs_wsess_room(struct refs_wsess *w, const struct refs_wsess_ask *q);
int refs_wsess_no_room(const struct refs_wsess *w);
void refs_wsess_margin_use(struct refs_wsess *w, bool on);

/* Does a file get a cluster for each byte up to its end (@fills)? */
static inline bool refs_wsess_fills(const struct refs_wsess *w)
{
	return w->aops && w->aops->fills;
}

#endif /* REFS_WSESS_H */
