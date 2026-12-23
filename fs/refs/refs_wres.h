/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wres.h - resident values, named streams and the 3.14 conversion of
 * the data writer (spec 035 parts D and F, the data side).
 */
#ifndef REFS_WRES_H
#define REFS_WRES_H

#include "refs_env.h"

struct refs_vbr;
struct refs_row;
struct refs_wext_map;
struct refs_wdata_ctx;

u32 refs_wres_value_len(u32 size, bool exact);
bool refs_wres_value_exact(const u8 *val, u32 len);
int refs_wres_value(const u8 *data, u32 size, bool exact, u8 *out, u32 max);
u32 refs_wres_part_len(const struct refs_vbr *v, u32 klen);
u32 refs_wres_stream_value_len(u32 size);
int refs_wres_stream_value(const struct refs_vbr *v, const u8 *data, u32 size,
			   bool integrity, u8 *out, u32 max);
int refs_wres_stream_rows(const struct refs_vbr *v, const u8 *name, u16 units,
			  const u8 *data, u32 size, bool integrity,
			  struct refs_row *rows, u32 max, u32 *n, u8 *buf,
			  u32 buflen);
bool refs_wres_stays_resident(const struct refs_vbr *v, bool named,
			      bool integrity, bool converted, u64 size);
int refs_wres_data_row(const struct refs_vbr *v, const u8 *data, u32 size,
		       bool exact, struct refs_row *row, u8 *buf, u32 buflen);
int refs_wres_table(const struct refs_vbr *v, const struct refs_wext_map *m,
		    u64 size, bool integrity, bool sparse, u8 *out, u32 max,
		    u32 *len);
int refs_wres_table_summary(const struct refs_vbr *v,
			    const struct refs_wext_map *m, u64 size,
			    bool sparse, u8 *val, u32 len);
int refs_wres_table_csum(const struct refs_vbr *v, u16 csum, u8 *val,
			 u32 len);
int refs_wres_data_set(const u8 *table, u32 tlen, struct refs_row *rows,
		       u8 *buf, u32 buflen);
int refs_wres_stream_ref(const struct refs_vbr *v, const u8 *name, u16 units,
			 u32 id, u64 size, bool integrity, const u8 *table,
			 u32 tlen, struct refs_row *rows, u8 *buf, u32 buflen);
int refs_wres_next_stream_id(u32 last, u32 *id);
int refs_wres_stream_ref_patch(const struct refs_vbr *v, const u8 *old, u32 len,
			       u64 size, u8 *out);

int refs_wres_convert(struct refs_wdata_ctx *c, const u8 *data, u32 len,
		      u64 size, u8 *table, u32 max, u32 *tlen);

#endif /* REFS_WRES_H */
