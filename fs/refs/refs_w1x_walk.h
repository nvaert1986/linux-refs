/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_w1x_walk.h - the last checkpoint of a ReFS 1.1 or 1.2 volume that was
 * not shut down cleanly (spec 057 FR-009)
 */
#ifndef REFS_W1X_WALK_H
#define REFS_W1X_WALK_H

#include "refs_env.h"
#include "refs_volume.h"

/**
 * refs_w1x_dirty() - was a 1.x volume not shut down cleanly
 * @vol: an open volume of 1.1 or 1.2
 *
 * Its newest checkpoint has no payload (F-V1X-028), or the other slot is torn:
 * a cut in the first commit after a clean dismount leaves the clean mark in the
 * slot that is still valid (FR-007).
 *
 * Return: true when it was not.
 */
static inline bool refs_w1x_dirty(const struct refs_volume *vol)
{
	return vol->ck.unclean || !vol->ck.other_valid;
}

int refs_w1x_journal(struct refs_volume *vol, bool *on);
int refs_w1x_intact(struct refs_volume *vol);

#endif /* REFS_W1X_WALK_H */
