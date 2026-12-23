// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_kreplay.c - the log replay in the kernel driver (spec 041 T027,
 * T033): R1 for a read-only mount with "replay", and the hook of a
 * read-write mount of a volume that was not shut down cleanly. Both call
 * the core's one entry point, refs_replay_prepare(), at mount time
 * (FR-006: once per mount, inside fill_super, before any user change).
 */
#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/slab.h>

#include "refs_fs.h"
#include "refs_kernel.h"
#include "refs_kwr.h"
#include "refs_replay.h"

/* The open options of the replay: the mount's, at the newest checkpoint */
static void replay_oo(struct refs_sb_info *sbi, struct refs_open_opts *oo)
{
	const struct refs_mount_opts *o = &sbi->opts;

	*oo = (struct refs_open_opts){ .force_version = o->force_version,
				       .nocsum = o->nocsum,
				       .pcache = &refs_kpcache_ops,
				       .pcache_bytes = (u64)o->cache_mb << 20,
				       /* spec 056: replay reads through the views too */
				       .copies = sbi->copies.n ? &sbi->copies : NULL };
}

static unsigned int replay_flags(const struct refs_mount_opts *o)
{
	return o->unverified_replay ? REFS_REPLAY_UNVERIFIED : 0;
}

/**
 * refs_kreplay_r1() - R1 for a read-only mount with "replay" (FR-004)
 * @sb: the super block; REFS_SB(sb)->dev is the block device's core device
 * @fc: the mount's context, for the refusal line
 *
 * The replay is built into an overlay that from now on is the super
 * block's device (it owns the block device's core device and is freed with
 * it at unmount); the volume is then opened through it and reads as
 * Windows shows it after its replay. Nothing is written to the device.
 * A volume that was shut down cleanly mounts as without the option.
 *
 * Return: 0, -EROFS for a refusal (logged with its reason, FR-043), or the
 * reader's error.
 */
int refs_kreplay_r1(struct super_block *sb, struct fs_context *fc)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_open_opts oo;
	struct refs_replay *r;
	int ret;

	if (sbi->opts.unverified_replay)
		pr_warn("refs: %pg: unverified=replay: log replay rules that are not verified on real volumes\n",
			sb->s_bdev);
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return -ENOMEM;
	replay_oo(sbi, &oo);
	ret = refs_replay_prepare(sbi->dev, &oo, REFS_REPLAY_MEMORY,
				  replay_flags(&sbi->opts) |
				  REFS_REPLAY_OWN_BASE, r);
	if (ret == -EROFS) {
		errorfc(fc, "%pg: log replay refused: %s", sb->s_bdev, r->msg);
	} else if (ret) {
		errorfc(fc, "%pg: log replay failed (%d)", sb->s_bdev, ret);
	} else if (r->dev) {
		sbi->dev = r->dev;
		pr_info("refs: %pg: log replay (read-only, in memory): window 0x%llx to 0x%llx, %u entries, %u transactions applied, %u skipped\n",
			sb->s_bdev, (unsigned long long)r->first_lsn,
			(unsigned long long)r->last_lsn, r->entries,
			r->applied, r->skipped);
		if (r->dropped)
			pr_warn("refs: %pg: log replay: the entry at LSN 0x%llx is damaged; %u later entries are ignored, as Windows does\n",
				sb->s_bdev, (unsigned long long)r->bad_lsn,
				r->dropped);
	}
	kfree(r);
	return ret;
}

/**
 * refs_kreplay_rw() - the replay of a read-write mount (FR-002), the hook
 *	the write start calls for a volume that needs one
 * @sb: the super block, its volume open
 * @fc: the mount's context, for the refusal line
 * @clock: set to the discard checkpoint's clock after a replay that wrote
 *	the volume, else 0; the write start passes it to the mount gates
 *	(refs_wgate_mount_replayed(), FR-003)
 *
 * Called after refs_wgate_early() (spec 042 FR-006). The refusal line
 * keeps the driver's form (spec 042 FR-014) and 041's reason (FR-043):
 * "read-write refused: volume not shut down cleanly; log replay refused:
 * REASON; mount with -o ro to read".
 *
 * A replay that wrote the volume is followed by a reload of the volume
 * from the device (refs_kwr_reload()), so that the gates and the writer
 * see the discard checkpoint (FR-002, FR-003).
 *
 * Return: 0 when the volume needs no replay or was replayed; -EROFS for a
 * refusal (nothing written, or the volume as at a cut before the discard).
 */
int refs_kreplay_rw(struct super_block *sb, struct fs_context *fc, u64 *clock)
{
	struct refs_sb_info *sbi = REFS_SB(sb);
	struct refs_open_opts oo;
	struct refs_replay *r;
	int ret;

	*clock = 0;
	if (!refs_replay_needed(sbi->vol))
		return 0;
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return -ENOMEM;
	replay_oo(sbi, &oo);
	sbi->dev->writable = true;
	ret = refs_replay_prepare(sbi->dev, &oo, REFS_REPLAY_WRITE,
				  replay_flags(&sbi->opts), r);
	sbi->dev->writable = false;
	if (ret == -EROFS) {
		errorfc(fc,
			"%pg: read-write refused: volume not shut down cleanly; log replay refused: %s; mount with -o ro to read",
			sb->s_bdev, r->msg);
	} else if (ret) {
		errorfc(fc,
			"%pg: read-write refused: volume not shut down cleanly; log replay failed (%d); mount with -o ro to read",
			sb->s_bdev, ret);
		ret = -EROFS;
	} else {
		pr_info("refs: %pg: log replay: window 0x%llx to 0x%llx, %u entries, %u transactions applied, %u skipped\n",
			sb->s_bdev, (unsigned long long)r->first_lsn,
			(unsigned long long)r->last_lsn, r->entries,
			r->applied, r->skipped);
		if (r->dropped)
			pr_warn("refs: %pg: log replay: the entry at LSN 0x%llx is damaged; %u later entries are ignored, as Windows does\n",
				sb->s_bdev, (unsigned long long)r->bad_lsn,
				r->dropped);
		/* the journal recreated, as Windows does after the discard */
		sbi->dev->writable = true;
		ret = refs_replay_journal(sbi->dev, &oo, r, refs_kwr_now());
		sbi->dev->writable = false;
		if (ret) {
			errorfc(fc,
				"%pg: read-write refused: the change journal could not be recreated after the log replay (%d); mount with -o ro to read",
				sb->s_bdev, ret);
			ret = -EROFS;
		} else {
			/* the gates and the writer read the replayed volume */
			sbi->kreload = true;
			ret = refs_kwr_reload(sb);
			if (ret) {
				errorfc(fc,
					"%pg: read-write refused: the replayed volume cannot be opened (%d); mount with -o ro to read",
					sb->s_bdev, ret);
				ret = -EROFS;
			} else {
				*clock = r->clock;
			}
		}
	}
	kfree(r);
	return ret;
}

/**
 * refs_kreplay_remount() - may a read-only mount become read-write (FR-005)
 * @sb: the super block
 * @fc: the remount's context
 *
 * A mount with "replay", or of a volume that needs a replay, is refused:
 * the read-only view would change under open files. The line of a volume
 * that needs a replay is spec 042 FR-013's with 041's reason.
 *
 * Return: 0 or -EROFS (logged).
 */
int refs_kreplay_remount(struct super_block *sb, struct fs_context *fc)
{
	struct refs_sb_info *sbi = REFS_SB(sb);

	if (refs_replay_needed(sbi->vol))
		errorfc(fc,
			"%pg: the volume needs its redo log replayed: unmount it and mount it with -o rw (%s)",
			sb->s_bdev, refs_rwhy_text(REFS_RWHY_REMOUNT));
	else if (sbi->opts.replay)
		errorfc(fc, "%pg: %s", sb->s_bdev,
			refs_rwhy_text(REFS_RWHY_REMOUNT));
	else
		return 0;
	return -EROFS;
}
