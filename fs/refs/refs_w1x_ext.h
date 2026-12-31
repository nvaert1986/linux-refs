/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_w1x_ext.h - the stream table of ReFS 1.1 and 1.2 (spec 057 FR-036,
 * FR-037): its extent rows and its summary.
 */
#ifndef REFS_W1X_EXT_H
#define REFS_W1X_EXT_H

#include "refs_env.h"

struct refs_wext;
struct refs_wext_geom;

/**
 * struct refs_w1x_sum - the summary of a stream table (F-V1X-037,
 *	F-V1X-046 (f)); bytes, and offsets in the row's value
 * @sparse: summary flag 0x8000 (+0x2A)
 * @alloc: allocated size (+0x34); of a sparse stream the size in whole
 *	clusters
 * @size: size (+0x3C)
 * @vdl: valid data length (+0x44): zeros are read from here on
 * @bytes: bytes really allocated once the stream was sparse (+0x4C)
 */
struct refs_w1x_sum {
	bool sparse;
	u64 alloc;
	u64 size;
	u64 vdl;
	u64 bytes;
};

int refs_w1x_ext_parse(const struct refs_wext_geom *g, const u8 *row, u32 len,
		       struct refs_wext *e);
u32 refs_w1x_ext_len(const struct refs_wext_geom *g, const struct refs_wext *e);
int refs_w1x_ext_build(const struct refs_wext_geom *g,
		       const struct refs_wext *e, u8 *out, u32 max, u32 *len);
int refs_w1x_sum_get(const u8 *tbl, u32 len, struct refs_w1x_sum *s);
int refs_w1x_sum_put(u8 *tbl, u32 len, const struct refs_w1x_sum *s);

#endif /* REFS_W1X_EXT_H */
