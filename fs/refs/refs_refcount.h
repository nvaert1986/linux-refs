/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_refcount.h - the block reference count table, read only for the
 * shared-cluster marker (spec 090; docs/format/write-side.md F-WR-046,
 * checkpoint.md F-CKPT-035, records.md F-FEAT-020).
 */
#ifndef REFS_REFCOUNT_H
#define REFS_REFCOUNT_H

#include "refs_env.h"

struct refs_volume;

bool refs_refcount_known(const struct refs_volume *vol);
int refs_refcount_shared(struct refs_volume *vol, u64 vlcn, u64 count,
			 u64 *shared);

#endif /* REFS_REFCOUNT_H */
