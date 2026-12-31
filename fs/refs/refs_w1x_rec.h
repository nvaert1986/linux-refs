/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_w1x_rec.h - new records of ReFS 1.1 and 1.2 (spec 057 FR-011b,
 * FR-029, FR-030).
 */
#ifndef REFS_W1X_REC_H
#define REFS_W1X_REC_H

#include "refs_env.h"

struct refs_vbr;
struct refs_row;
struct refs_wrec_new;

/* Length of a file's record, and of the stream table in it (F-V1X-046) */
#define REFS_W1X_REC_LEN	0x410
#define REFS_W1X_STREAM_LEN	0x160
/* Where the second index root of a file's record starts (F-V1X-051) */
#define REFS_W1X_REC_OWN	0x320

int refs_w1x_rec_file(const struct refs_vbr *v, const struct refs_wrec_new *in,
		      u8 *out, u32 max, u32 *len);

int refs_w1x_rec_dir(const struct refs_vbr *v, const struct refs_wrec_new *in,
		     u8 *out, u32 max, u32 *len);

int refs_w1x_rec_name(const struct refs_vbr *v, u64 parent, const u8 *name,
		      u16 units, const u8 *times, u32 attr, u32 tag,
		      struct refs_row *row, u8 *buf, u32 buflen);

#endif /* REFS_W1X_REC_H */
