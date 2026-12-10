/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs-fuse-wr.h - refs-fuse's side of the writer session: the session
 * itself (one transaction per mount, commit, poison path, clean dismount)
 * is the core's refs_wsess (fs/refs/refs_wsess.c), shared with the kernel
 * driver (spec 038).
 */
#ifndef REFS_FUSE_WR_H
#define REFS_FUSE_WR_H

#include "refs_wsess.h"

u64 fwr_now(void);

#endif /* REFS_FUSE_WR_H */
