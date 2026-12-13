/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_kwr.h - the kernel writer of one super block (spec 038 part B):
 * the core's writer session (refs_wsess, shared with refs-fuse), the
 * commit work every commit= seconds, the poison path and the clean
 * dismount at unmount and remount to read-only.
 */
#ifndef REFS_KWR_H
#define REFS_KWR_H

#include <linux/atomic.h>
#include <linux/math64.h>
#include <linux/workqueue.h>

#include "refs_wsess.h"

struct super_block;
struct refs_sb_info;

/**
 * struct refs_kwr - the writer of a read-write mount
 * @w: the core's session; owns the volume and namespace while it runs
 *	(refs_sb_info's @vol and @ns follow it after every commit)
 * @sb: the super block
 * @commit_work: the commit every commit= seconds (FR-009)
 * @armed: @commit_work is queued
 * @stopped: the dismount ran (unmount, remount to read-only)
 * @frozen: freeze_fs stopped the session; unfreeze_fs starts a new one
 * @wgen: @w's reopen count (w.gen) when refs_sb_info.vgen last followed it
 * @alldirs: refs_sb_info.vgen + 1 when a name went in the open transaction
 *	without its directory's inode at hand (a pending delete at the last
 *	close): every listing commits first until the next commit
 * @dirty: bytes of dirty page cache folios not yet handed to the core,
 *	the reservation of FR-013 (refs_kresv_*); atomic, since a folio can
 *	be dirtied where the writer mutex cannot be taken
 */
struct refs_kwr {
	struct refs_wsess w;
	struct super_block *sb;
	struct delayed_work commit_work;
	bool armed;
	bool stopped;
	bool frozen;
	u64 wgen;
	u64 alldirs;
	atomic64_t dirty;
};

/*
 * Reservations (spec 038 T018, FR-013): a folio reserves its size when it
 * turns dirty and gives it back when writeback handed it to the core
 * (which then holds the clusters in the open transaction) or when it is
 * truncated away. A write is accepted when the allocator's budget (free
 * less Total Reserved, held clusters and the margin) covers the dirty
 * bytes, the new ones and 64 pages of metadata (037 FR-015). Counted in
 * bytes and rounded up to clusters once: plain overwrites in place need
 * no clusters at all, so this errs on the safe side (plan risk 3).
 */

/**
 * refs_kresv_need() - clusters a write of @len bytes needs
 * @dirty: the bytes reserved now
 * @len: the new bytes
 * @cs: the cluster size
 * @cpp: clusters per metadata page
 *
 * Return: the clusters the budget must hold.
 */
static inline u64 refs_kresv_need(u64 dirty, u64 len, u32 cs, u32 cpp)
{
	return div64_u64(dirty + len + cs - 1, cs) + 64ULL * cpp;
}

/**
 * refs_kresv_free() - statfs's free clusters less the reservations
 * @free: the allocator's free clusters (the margin left out)
 * @dirty: the bytes reserved now
 * @cs: the cluster size
 *
 * Return: the clusters statfs shows.
 */
static inline u64 refs_kresv_free(u64 free, u64 dirty, u32 cs)
{
	u64 r = div64_u64(dirty + cs - 1, cs);

	return free > r ? free - r : 0;
}

/**
 * refs_kresv_put() - give @n reserved bytes back
 * @v: the counter
 * @n: the bytes
 *
 * Never goes below zero (a folio dirtied before the writer started, for
 * example across a remount, was never counted).
 */
static inline void refs_kresv_put(atomic64_t *v, u64 n)
{
	s64 old = atomic64_read(v), new;

	do {
		new = old > (s64)n ? old - (s64)n : 0;
	} while (!atomic64_try_cmpxchg(v, &old, new));
}

int refs_kwr_start(struct super_block *sb);
int refs_kwr_check(struct super_block *sb);
int refs_kwr_done(struct super_block *sb, int ret, u64 data);
int refs_kwr_commit(struct super_block *sb);
int refs_kwr_sync(struct super_block *sb);
int refs_kwr_stop(struct super_block *sb);
int refs_kwr_freeze(struct super_block *sb);
int refs_kwr_unfreeze(struct super_block *sb);
void refs_kwr_free(struct refs_sb_info *sbi);
int refs_kwr_reload(struct super_block *sb);

/* The log replay of a mount (refs_kreplay.c, spec 041) */
struct fs_context;
int refs_kreplay_r1(struct super_block *sb, struct fs_context *fc);
int refs_kreplay_rw(struct super_block *sb, struct fs_context *fc, u64 *clock);
int refs_kreplay_remount(struct super_block *sb, struct fs_context *fc);
struct refs_wpend *refs_kwr_pend(struct refs_sb_info *sbi);
void refs_kwr_ctx(struct super_block *sb, struct refs_wns_ctx *c);
u64 refs_kwr_now(void);

#endif /* REFS_KWR_H */
