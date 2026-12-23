// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_kwr.c - the kernel writer of one super block (spec 038 part B).
 *
 * The session itself (one open transaction, commit, poison, clean
 * dismount) is the core's refs_wsess, the same code refs-fuse runs (037).
 * This file adds what the kernel needs around it:
 *  - the writer mutex is the super block's core lock (refs_sb_info.lock):
 *    every call here except refs_kwr_sync() and refs_kwr_stop() expects
 *    it held (FR-007);
 *  - a delayed work item commits commit= seconds after the first change
 *    of a transaction (FR-009, plan-2.x: default 5 s), after writing the
 *    dirty data back;
 *  - the core allocates with GFP_KERNEL; a commit runs with
 *    memalloc_nofs_save() so reclaim never re-enters the file system
 *    under the mutex (plan risk 2);
 *  - after every commit refs_sb_info's volume and namespace are the ones
 *    the session opened again from the checkpoint just written;
 *  - a poisoned session (FR-006) turns the super block read-only; reads
 *    go on from the last commit;
 *  - spec 093 on 2.x: the writer's failures go to fanotify (FAN_FS_ERROR)
 *    as the reader's do: a change that fails on damaged metadata
 *    (EUCLEAN) or a read or write error (EIO), and once the stop of
 *    writing (FR-006). Refusals (EOPNOTSUPP, EPERM, ENOSPC and the like)
 *    are not errors and are not reported (spec 093 story 2).
 */
#include <linux/fs.h>
#include <linux/sched/mm.h>
#include <linux/writeback.h>
#include <linux/timekeeping.h>

#include "refs_compat.h"
#include "refs_fs.h"
#include "refs_kernel.h"
#include "refs_kwr.h"

#define FILETIME_UNIX	116444736000000000ULL

/**
 * refs_kwr_now() - the current time as a FILETIME
 *
 * Return: 100 ns units since 1601-01-01 UTC.
 */
u64 refs_kwr_now(void)
{
	struct timespec64 ts;

	ktime_get_real_ts64(&ts);
	return (u64)ts.tv_sec * 10000000ULL + (u64)ts.tv_nsec / 100 +
	       FILETIME_UNIX;
}

/*
 * The volume and namespace the session holds now. A commit closes the
 * volume and opens it again, and the new one can get the old one's
 * address: the session's reopen count (w.gen) tells a reopen, not the
 * pointer (a stream of the old volume was used on, its extent map stale:
 * fio's verify failed in the soak, spec 038 fifth session)
 */
static void refs_kwr_follow(struct refs_sb_info *sbi)
{
	struct refs_kwr *k = sbi->kwr;

	if (sbi->vol != k->w.vol || k->wgen != k->w.gen)
		sbi->vgen++;
	k->wgen = k->w.gen;
	sbi->vol = k->w.vol;
	sbi->ns = k->w.ns;
}

/*
 * FR-006: writing stopped; the super block is read-only from now on. The
 * stop is reported to fanotify once (spec 093 on 2.x), as EIO: what every
 * later change gets.
 */
static void refs_kwr_poisoned(struct super_block *sb)
{
	if (!sb_rdonly(sb)) {
		pr_err("refs: %pg: writing stopped, the mount is read-only now\n",
		       sb->s_bdev);
		sb->s_flags |= SB_RDONLY;
		refs_fs_error(sb, NULL, EIO, true);
	}
}

static void refs_kwr_work(struct work_struct *work)
{
	struct refs_kwr *k = container_of(to_delayed_work(work),
					  struct refs_kwr, commit_work);
	struct refs_sb_info *sbi = REFS_SB(k->sb);

	/*
	 * FR-009: the dirty data first, so the commit holds every write(2)
	 * that returned before it (not under the mutex: writeback takes it).
	 * Only when s_umount can be had at once: unmount and freeze hold it
	 * while they wait for this work, and they write back themselves.
	 */
	if (down_read_trylock(&k->sb->s_umount)) {
		if (!sb_rdonly(k->sb))
			sync_inodes_sb(k->sb);
		up_read(&k->sb->s_umount);
	}
	mutex_lock(&sbi->lock);
	k->armed = false;
	if (!k->stopped)
		refs_kwr_commit(k->sb);
	mutex_unlock(&sbi->lock);
}

/**
 * refs_kwr_start() - start the writer of a read-write mount
 * @sb: the super block; its volume passed the mount gates
 *
 * Makes the device writable and starts the core's session on the volume
 * and namespace of @sb, which the session owns from now on. Nothing is
 * written until the first change commits (FR-003, F-WR-011).
 *
 * Context: holds the super block's core lock.
 * Return: 0, -EUCLEAN for a volume that was not shut down cleanly, or
 * another error of the core; the device is read-only again then.
 */
int refs_kwr_start(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_open_opts oo = { .pcache = &refs_kpcache_ops,
				     .pcache_bytes = (u64)sbi->opts.cache_mb << 20,
				     .copies = sbi->copies.n ? &sbi->copies : NULL };
	struct refs_kwr *k;
	int ret;

	k = kzalloc(sizeof(*k), GFP_KERNEL);
	if (!k)
		return -ENOMEM;
	k->sb = sb;
	INIT_DELAYED_WORK(&k->commit_work, refs_kwr_work);
	sbi->dev->writable = true;
	k->w.replay_clock = sbi->replay_clock;
	ret = refs_wsess_start(&k->w, sbi->dev, &oo, sbi->vol, sbi->ns,
			       sbi->opts.commit_s);
	if (ret) {
		/* the volume and namespace stay the super block's */
		k->w.vol = NULL;
		k->w.ns = NULL;
		refs_wsess_free(&k->w);
		sbi->dev->writable = false;
		kfree(k);
		return ret;
	}
	/* what files open across the last writer's end still hold */
	k->w.pend = sbi->kept;
	refs_wpend_init(&sbi->kept);
	sbi->kwr = k;
	return 0;
}

/**
 * refs_kwr_pend() - the pending deletes and open periods of the mount
 * @sbi: the super block's info
 *
 * The writer's, or between two writers (a freeze, a remount to
 * read-only) the ones kept for the next writer.
 *
 * Context: holds the core lock.
 * Return: the table.
 */
struct refs_wpend *refs_kwr_pend(struct refs_sb_info *sbi)
{
	return sbi->kwr ? &sbi->kwr->w.pend : &sbi->kept;
}

/**
 * refs_kwr_check() - may a change start now
 * @sb: the super block
 *
 * Context: holds the core lock.
 * Return: 0, -EROFS without a running writer, -EIO when poisoned.
 */
int refs_kwr_check(struct super_block *sb)
{
	struct refs_kwr *k = REFS_SB(sb)->kwr;

	if (!k || k->stopped)
		return -EROFS;
	return refs_wsess_check(&k->w);
}

/**
 * refs_kwr_ctx() - the core's namespace context of the open transaction
 * @sb: the super block
 * @c: filled in
 *
 * Context: holds the core lock.
 */
void refs_kwr_ctx(struct super_block *sb, struct refs_wns_ctx *c)
{
	refs_wsess_ctx(&REFS_SB(sb)->kwr->w, c);
}

/**
 * refs_kwr_done() - account a core call of a change
 * @sb: the super block
 * @ret: what the core returned
 * @data: file data bytes it wrote
 *
 * Arms the commit work after a change; commits at once when a bound is
 * passed (FR-009); a failed transaction poisons the mount (FR-006).
 *
 * Context: holds the core lock.
 * Return: @ret, or -EIO when the change poisoned the mount.
 */
int refs_kwr_done(struct super_block *sb, int ret, u64 data)
{
	struct refs_kwr *k = REFS_SB(sb)->kwr;

	ret = refs_wsess_done(&k->w, ret, data);
	if (k->w.poisoned) {
		refs_kwr_poisoned(sb);
		return ret;
	}
	/* a change that failed without stopping the writer (spec 093) */
	if (ret == -EUCLEAN || ret == -EIO)
		refs_fs_error(sb, NULL, -ret, true);
	if (ret || !k->w.changed)
		return ret;
	if (refs_wsess_due(&k->w))
		return refs_kwr_commit(sb);
	if (!k->armed) {
		k->armed = true;
		queue_delayed_work(system_unbound_wq, &k->commit_work,
				   k->w.commit_s * HZ);
	}
	return 0;
}

/**
 * refs_kwr_commit() - commit the open transaction
 * @sb: the super block
 *
 * Context: holds the core lock.
 * Return: 0 (also when nothing changed), or -EIO when the commit failed
 * and poisoned the mount.
 */
int refs_kwr_commit(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_kwr *k = sbi->kwr;
	unsigned int nofs;
	int ret;

	if (!k || k->stopped)
		return 0;
	nofs = memalloc_nofs_save();
	ret = refs_wsess_commit(&k->w);
	memalloc_nofs_restore(nofs);
	refs_kwr_follow(sbi);
	if (k->w.poisoned)
		refs_kwr_poisoned(sb);
	return ret;
}

/**
 * refs_kwr_sync() - commit now (sync_fs, fsync)
 * @sb: the super block
 *
 * Return: 0, or -EIO when poisoned.
 */
int refs_kwr_sync(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	int ret;

	if (!sbi->kwr)
		return 0;
	mutex_lock(&sbi->lock);
	ret = refs_kwr_commit(sb);
	if (!ret && sbi->kwr->w.poisoned)
		ret = -EIO;
	mutex_unlock(&sbi->lock);
	return ret;
}

/**
 * refs_kwr_stop() - the last commit and the clean dismount (FR-004)
 * @sb: the super block
 *
 * Unmount and remount to read-only: the commit work is cancelled, the
 * open transaction committed and, when the session committed anything,
 * the clean dismount written (030, 036's payload). A session without
 * changes writes nothing. The device is read-only afterwards.
 *
 * Return: 0, or the error of the commit or dismount (logged).
 */
int refs_kwr_stop(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_kwr *k = sbi->kwr;
	unsigned int nofs;
	int ret;

	if (!k || k->stopped)
		return 0;
	cancel_delayed_work_sync(&k->commit_work);
	mutex_lock(&sbi->lock);
	k->armed = false;
	if (k->w.pend.count)
		pr_warn("refs: %pg: %u file(s) unlinked while open were still open; they stay\n",
			sb->s_bdev, k->w.pend.count);
	nofs = memalloc_nofs_save();
	ret = refs_wsess_close(&k->w);
	memalloc_nofs_restore(nofs);
	refs_kwr_follow(sbi);
	k->stopped = true;
	sbi->dev->writable = false;
	if (!ret && k->w.committed)
		pr_info("refs: %pg: %u commit(s), clean dismount\n", sb->s_bdev,
			k->w.commits);
	mutex_unlock(&sbi->lock);
	return ret;
}

/**
 * refs_kwr_free() - free the writer
 * @sbi: the super block's info
 *
 * The volume and namespace go back to the super block, which closes them.
 * Also used after a remount to read-only or a freeze, before the writer
 * starts again: files open across that keep their open periods (F-USN-010)
 * and pending deletes, which the super block holds until the next writer
 * (sbi->kept; freed with it at the unmount).
 */
void refs_kwr_free(struct refs_sb_info *sbi)
{
	struct refs_kwr *k = sbi->kwr;

	if (!k)
		return;
	cancel_delayed_work_sync(&k->commit_work);
	mutex_lock(&sbi->lock);
	/* sbi->vol, ns and vgen change only under the lock */
	refs_kwr_follow(sbi);
	k->w.vol = NULL;
	k->w.ns = NULL;
	refs_wpend_free(&sbi->kept);
	sbi->kept = k->w.pend;
	refs_wpend_init(&k->w.pend);
	if (k->w.committed)
		sbi->kreload = true;
	sbi->kwr = NULL;
	mutex_unlock(&sbi->lock);
	refs_wsess_free(&k->w);
	kfree(k);
}

/**
 * refs_kwr_reload() - open the volume again before the next writer
 * @sb: the super block; its writer was freed (refs_kwr_free())
 *
 * A writer that committed ended with the clean dismount, which no reopen
 * followed: the super block's volume still holds the checkpoint before
 * it, without the journal's payload, and the next writer refused to start
 * on a volume with the journal (-EOPNOTSUPP, F-CKPT-048); the remount's
 * mount gates read it too. Streams and listings open again (vgen), as
 * after a commit.
 *
 * Context: holds the core lock.
 * Return: 0, or the error of the open (the old volume stays then).
 */
int refs_kwr_reload(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_open_opts oo = { .pcache = &refs_kpcache_ops,
				     .pcache_bytes = (u64)sbi->opts.cache_mb << 20,
				     .copies = sbi->copies.n ? &sbi->copies : NULL };
	struct refs_volume *vol;
	struct refs_ns *ns = NULL;
	unsigned int nofs;
	int ret;

	if (!sbi->kreload)
		return 0;
	nofs = memalloc_nofs_save();
	ret = refs_volume_open(sbi->dev, &oo, &vol);
	if (!ret) {
		ret = refs_ns_open(vol, &ns);
		if (ret)
			refs_volume_close(vol);
	}
	memalloc_nofs_restore(nofs);
	if (ret)
		return ret;
	refs_ns_close(sbi->ns);
	/* spec 056 FR-012: the refused directories stay refused */
	vol->pc.dmg = sbi->vol->pc.dmg;
	sbi->vol->pc.dmg = NULL;
	refs_volume_close(sbi->vol);
	sbi->vol = vol;
	sbi->ns = ns;
	sbi->vgen++;
	sbi->kreload = false;
	return 0;
}

/**
 * refs_kwr_freeze() - freeze_fs (FR-005)
 * @sb: the super block; freeze_super() wrote back and synced it already
 *
 * The session ends as at a remount to read-only: the last commit and,
 * when it committed anything, the clean dismount, so a copy of the device
 * taken while frozen is a clean volume. A file unlinked while open would
 * lose its pending delete with the session: the freeze is refused then.
 *
 * Return: 0, -EBUSY with pending deletes, or the error of the dismount.
 */
int refs_kwr_freeze(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_kwr *k = sbi->kwr;
	int ret;

	if (!k || k->stopped)
		return 0;
	mutex_lock(&sbi->lock);
	ret = k->w.pend.count ? -EBUSY : 0;
	mutex_unlock(&sbi->lock);
	if (ret) {
		pr_warn("refs: %pg: freeze refused: %u file(s) unlinked while open\n",
			sb->s_bdev, k->w.pend.count);
		return ret;
	}
	ret = refs_kwr_stop(sb);
	if (!ret)
		k->frozen = true;
	return ret;
}

/**
 * refs_kwr_unfreeze() - unfreeze_fs: a new session, as at a remount to rw
 * @sb: the super block
 *
 * When the writer cannot start again the mount turns read-only (logged).
 *
 * Return: 0.
 */
int refs_kwr_unfreeze(struct super_block *sb)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	int ret;

	if (!sbi->kwr || !sbi->kwr->frozen)
		return 0;
	refs_kwr_free(sbi);
	mutex_lock(&sbi->lock);
	ret = refs_kwr_reload(sb);
	if (!ret)
		ret = refs_kwr_start(sb);
	mutex_unlock(&sbi->lock);
	if (ret) {
		pr_err("refs: %pg: the writer did not start after the freeze (%d), the mount is read-only now\n",
		       sb->s_bdev, ret);
		sb->s_flags |= SB_RDONLY;
	}
	return 0;
}
