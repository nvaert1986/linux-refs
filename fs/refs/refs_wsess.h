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

/**
 * struct refs_wsess - the writer of one mount (the plan's struct refs_wsess)
 * @dev: the writable device (not owned)
 * @oo: the reader's open options, for the reopen after a commit
 * @vol: the volume as of the last commit (owned; reopened at each commit)
 * @ns: its namespace (owned)
 * @al: the allocator of the open transaction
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
 */
struct refs_wsess {
	struct refs_dev *dev;
	struct refs_open_opts oo;
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct refs_alloc *al;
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
};

int refs_wsess_start(struct refs_wsess *w, struct refs_dev *dev,
		     const struct refs_open_opts *oo, struct refs_volume *vol,
		     struct refs_ns *ns, unsigned int commit_s);
void refs_wsess_ctx(struct refs_wsess *w, struct refs_wns_ctx *c);
int refs_wsess_check(const struct refs_wsess *w);
int refs_wsess_done(struct refs_wsess *w, int ret, u64 data);
bool refs_wsess_due(const struct refs_wsess *w);
int refs_wsess_commit(struct refs_wsess *w);
int refs_wsess_close(struct refs_wsess *w);
void refs_wsess_free(struct refs_wsess *w);
u64 refs_wsess_free_clusters(const struct refs_wsess *w);
u64 refs_wsess_budget(struct refs_wsess *w);

#endif /* REFS_WSESS_H */
