/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wfeat.h - the compressed-data writer of spec 053 (refs_wcz.c); the
 * per-version table of the feature writes of release 2.4 (snapshotted
 * files, compressed volumes) is refs_wpolicy_feat.h's.
 */
#ifndef REFS_WFEAT_H
#define REFS_WFEAT_H

#include "refs_env.h"
#include "refs_wpolicy_feat.h"

struct refs_cmap;
struct refs_wext;
struct refs_wext_map;
struct refs_wrc;
struct refs_wtx;

/**
 * struct refs_wcz_cont - one compressed container an operation releases
 *	clusters of
 * @id: the container ID
 * @val: its root 10 type 5 row (current allocation bitmap, F-FEAT-035),
 *	the value as found with the bits cleared so far
 * @len: the value's length
 * @flags: the row's flags
 * @first: the first virtual LCN of the container (bitmap +0x18)
 * @bits: the bitmap's bits (bitmap +0x20)
 * @freed: bits cleared and not yet stored
 */
struct refs_wcz_cont {
	u64 id;
	u8 *val;
	u32 len;
	u16 flags;
	u64 first;
	u64 bits;
	u32 freed;
};

/**
 * struct refs_wcz - the compressed containers of one operation (spec 053
 *	Story 2)
 * @c: the containers
 * @n: their number
 * @cap: room in @c
 * @read: reads the old bytes of compressed cluster @vlcn into @cl (one
 *	cluster), or NULL: a partial overwrite is then refused
 * @rctx: its context
 */
struct refs_wcz {
	struct refs_wcz_cont *c;
	u32 n;
	u32 cap;
	int (*read)(void *rctx, u64 vlcn, u8 *cl);
	void *rctx;
};

bool refs_wcz_run(const struct refs_cmap *cmap, const struct refs_wext *e);
bool refs_wcz_owns(const struct refs_cmap *cmap, u64 vlcn);
int refs_wcz_range(const struct refs_cmap *cmap, const struct refs_wext_map *m,
		   u64 vcn, u64 n);
int refs_wcz_map(const struct refs_cmap *cmap, const struct refs_wext_map *m);
int refs_wcz_key_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res);
int refs_wcz_prepare(struct refs_wcz *z, struct refs_wtx *tx,
		     const struct refs_wext_map *m, u64 vcn, u64 end,
		     const struct refs_wrc *rc, bool integrity);
int refs_wcz_release(struct refs_wcz *z, const struct refs_cmap *cmap,
		     u64 vlcn);
int refs_wcz_store(struct refs_wcz *z, struct refs_wtx *tx);
void refs_wcz_free(struct refs_wcz *z);

#endif /* REFS_WFEAT_H */
