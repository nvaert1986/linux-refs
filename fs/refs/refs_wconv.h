/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wconv.h - the conversion of an old-form file or directory record
 * to the form of the volume's version (spec 045, F-WR-129): what Windows
 * does to such a record when it opens it on an upgraded volume, done by
 * the writer before it changes the record.
 */
#ifndef REFS_WCONV_H
#define REFS_WCONV_H

#include "refs_env.h"

struct refs_vbr;
struct refs_pctx;
struct refs_cmap;

/* Which conversion a record needs on a volume (refs_wconv_kind()) */
enum refs_wconv_from {
	REFS_WCONV_NONE,	/* the record has the volume's form */
	REFS_WCONV_FROM34,	/* 3.1 or 3.4 form (0x110/0x170, 0x180/0x190) */
	REFS_WCONV_FROM37,	/* 3.7 form (0x1C0/0x1D0) on a 3.14 volume */
	REFS_WCONV_OTHER,	/* a schema no rule takes (corrupt or newer) */
};

/* Room a caller gives refs_wconv_record() */
#define REFS_WCONV_MAX		0x2000

enum refs_wconv_from refs_wconv_kind(u8 vkey, u32 schema, bool dir);
bool refs_wconv_old_row(u8 vkey, const u8 *key, u16 klen, const u8 *val,
			u32 vlen);
int refs_wconv_record(const struct refs_vbr *v, const struct refs_pctx *pc,
		      const struct refs_cmap *cmap, const u8 *rec, u32 len,
		      bool dir, u64 table_id, u8 *out, u32 max, u32 *out_len,
		      u16 *row_flags, const char **why);
int refs_wconv_dir_split(const struct refs_vbr *v, const struct refs_pctx *pc,
			 const struct refs_cmap *cmap, const u8 *rec, u32 len,
			 u64 table_id, u8 *out, u32 max, u32 *out_len,
			 struct refs_row *name, u8 *nbuf, u32 nmax,
			 const char **why);
int refs_wconv_unspill(const struct refs_vbr *v, const struct refs_pctx *pc,
		       const struct refs_cmap *cmap, const u8 *rec, u32 len,
		       u64 table_id, u8 *out, u32 max, u32 *out_len);

#endif /* REFS_WCONV_H */
