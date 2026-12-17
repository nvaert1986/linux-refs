/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_volinfo.h - the volume label (spec 095; F-WR-069, F-WR-072) and the
 * Windows security descriptors of files and directories (spec 096;
 * F-WR-044, F-REC-016), read only.
 */
#ifndef REFS_VOLINFO_H
#define REFS_VOLINFO_H

#include "refs_env.h"

struct refs_volume;

/* the longest label Windows gives a ReFS volume is 32 characters */
#define REFS_LABEL_MAX_UNITS	32
/* a descriptor larger than this is refused as damaged */
#define REFS_SD_MAX		65536

bool refs_volinfo_known(const struct refs_volume *vol);
int refs_volume_label(struct refs_volume *vol, u8 *utf16, u32 *units);
int refs_volume_label_old(struct refs_volume *vol, u8 *utf16, u32 *units);
int refs_security_get(struct refs_volume *vol, u32 hash, u32 index, u8 *buf,
		      u32 cap, u32 *len);

#endif /* REFS_VOLINFO_H */
