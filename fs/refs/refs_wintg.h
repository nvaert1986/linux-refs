/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wintg.h - the integrity digests of file data (spec 035 part E).
 */
#ifndef REFS_WINTG_H
#define REFS_WINTG_H

#include "refs_env.h"

struct refs_wext_geom;

int refs_wintg_digests(const struct refs_wext_geom *g, const u8 *data,
		       u32 ncl, u8 *out);
int refs_wintg_verify(const struct refs_wext_geom *g, const u8 *data, u32 ncl,
		      const u8 *dig);

#endif /* REFS_WINTG_H */
