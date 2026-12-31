/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wsd.h - the security descriptor of a new file or directory when no
 * object to copy it from exists (spec 034 T014a, FR-017 step 2):
 * inheritance from the parent's descriptor (F-WR-116) and the hash of a
 * descriptor row (F-WR-044).
 */
#ifndef REFS_WSD_H
#define REFS_WSD_H

#include "refs_env.h"

/* Largest descriptor the writer builds or reads (a bound of ours) */
#define REFS_WSD_MAX	4096

/* Header of a 0x530 row value: u32 hash, u32 index, u32 row length */
#define REFS_WSD_ROW_HDR	12
#define REFS_WSD_KEY_LEN	16

#define REFS_WSD_DROP_DUP	0x2	/* 3.14 (F-WR-116) */

u32 refs_wsd_hash(const u8 *sd, u32 len);
u32 refs_wsd_default_1x(unsigned int vkey, bool dir);
u32 refs_wsd_hash_ver(const u8 *sd, u32 len, unsigned int vkey);
int refs_wsd_sid_len(const u8 *sid, u32 room, u32 *len);
int refs_wsd_inherit(const u8 *parent, u32 plen, bool dir, const u8 *owner,
		     const u8 *group, u8 *out, u32 max, u32 *olen);
int refs_wsd_inherit_ex(const u8 *parent, u32 plen, bool dir,
			unsigned int flags, const u8 *owner, const u8 *group,
			u8 *out, u32 max, u32 *olen);
int refs_wsd_group(const u8 *parent, u32 plen, const u8 **group);
const u8 *refs_wsd_group_none(const u8 *sd, u32 len);
int refs_wsd_key_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res);
u32 refs_wsd_index(u32 same, u32 match);
u32 refs_wsd_row(const u8 *sd, u32 len, u32 hash, u32 index, u8 *key,
		 u8 *val, u32 max);

extern const u8 refs_wsd_sid_admins[16];

#endif /* REFS_WSD_H */
