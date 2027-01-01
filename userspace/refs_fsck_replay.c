// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_replay.c - a volume that was not shut down cleanly (spec 058
 * FR-050, FR-051): what a read-write mount and its clean end do, without a
 * change in between. 3.x replays the log (spec 041); 1.x has none, its last
 * checkpoint goes into both slots (spec 057). Userspace only.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "refs_ckpt.h"
#include "refs_fsck.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_replay.h"
#include "refs_volume.h"
#include "refs_wgate.h"
#include "refs_wsess.h"

/* The log, on @dev; @f->clock: of the checkpoint the replay wrote */
static int replay(struct refs_dev *dev, struct refs_fsck_replay *f)
{
	struct refs_mkfs_opts now = {};
	struct refs_replay r;
	int ret;

	ret = refs_replay_prepare(dev, NULL, REFS_REPLAY_WRITE, 0, &r);
	if (ret == -EROFS)
		snprintf(f->msg, sizeof(f->msg), "%s", r.msg);
	if (ret)
		return ret;
	ret = refs_replay_journal(dev, NULL, &r, refs_mkfs_filetime(&now));
	if (ret) {
		snprintf(f->msg, sizeof(f->msg),
			 "the change journal could not be made again (%d)", ret);
		return ret;
	}
	f->clock = r.clock;
	f->applied = r.applied;
	f->dropped = r.dropped;
	return 0;
}

/* The session of a mount that ends at once: both slots get the clean mark */
static int session(struct refs_dev *dev, struct refs_volume *vol, u64 clock)
{
	struct refs_wsess *w = calloc(1, sizeof(*w));
	struct refs_ns *ns = NULL;
	int ret = -ENOMEM;

	if (w)
		ret = refs_ns_open(vol, &ns);
	if (ret) {
		refs_volume_close(vol);
		free(w);
		return ret;
	}
	w->replay_clock = clock;
	/* it owns both from here on, also after an error */
	ret = refs_wsess_start(w, dev, NULL, vol, ns, 0);
	if (!ret)
		ret = refs_wsess_close(w);
	refs_wsess_free(w);
	free(w);
	return ret;
}

/**
 * refs_fsck_fix_replay() - finish what a power cut left open
 * @dev: the device of a step
 * @ctx: struct refs_fsck_replay, filled
 *
 * Return: 0, also when the volume was shut down cleanly; -EROFS when the
 * log or the volume is refused (@msg), or another error.
 */
int refs_fsck_fix_replay(struct refs_dev *dev, void *ctx)
{
	struct refs_fsck_replay *f = ctx;
	struct refs_volume *vol;
	int ret;

	*f = (struct refs_fsck_replay){ 0 };
	ret = refs_volume_open(dev, NULL, &vol);
	if (ret)
		return ret;
	if (!vol->ck.unclean) {
		refs_volume_close(vol);
		return 0;
	}
	ret = refs_wgate_early(vol, REFS_WGATE_RW, f->msg, sizeof(f->msg));
	if (!ret && !vol->vbr.v1x) {
		refs_volume_close(vol);
		ret = replay(dev, f);
		if (!ret)
			ret = refs_volume_open(dev, NULL, &vol);
		if (ret)
			return ret;
	}
	if (!ret)
		ret = refs_wgate_mount_replayed(vol, REFS_WGATE_RW, f->clock,
						f->msg, sizeof(f->msg));
	if (ret) {
		refs_volume_close(vol);
		return ret;
	}
	return session(dev, vol, f->clock);
}
