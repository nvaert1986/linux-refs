/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wdata.h - file data of the writer (spec 035): the per-version data
 * policy (refs_wpolicy_data.c), the extent map of one stream (refs_wext.c)
 * and the integrity digests (refs_wintg.c), for 034, 037 and 038.
 */
#ifndef REFS_WDATA_H
#define REFS_WDATA_H

#include "refs_env.h"

struct refs_vbr;

/* The two summary forms of a stream table's root area (F-REC-080) */
enum refs_wdata_form {
	REFS_WDATA_FORM_34,	/* 3.4: flags at +0x00 (F-REC-057) */
	REFS_WDATA_FORM_37,	/* 3.7, 3.14: header, flags at +0x28 */
};

/**
 * struct refs_wdata_policy - what the data writer knows of one version;
 *	constants only, every one with its fact in refs_wpolicy_data.c
 * @minor: version key (refs_wver_key())
 * @resident_ok: unnamed data can be resident in the record (F-WR-057)
 * @resident_max: the most bytes resident data holds (F-WR-057)
 * @table_schema: schema of a data stream table (F-REC-005)
 * @summary_form: see enum refs_wdata_form (F-REC-057 to F-REC-062)
 * @element_row: the data attribute has the 40-byte element row
 *	(F-REC-056)
 * @csum_flag_4k: row flags of a checksummed extent at 4 KiB clusters
 *	(F-FEAT-003)
 * @csum_flag_64k: the same at 64 KiB clusters (F-FEAT-003)
 * @stream_nonres: named streams of 2,048 bytes or more are non-resident
 *	(F-WR-059)
 * @stream_max: the largest named stream in bytes, 0 for no limit
 *	(F-STRM-015, F-WR-064)
 * @bytes_alloc_eq_alloc: the bytes actually allocated of a file that is
 *	not sparse equal its allocated size; 3.4 writes 0 (F-REC-062)
 * @last_access_on_write: data writes set the last access time (F-WR-028)
 * @attr_refused: attribute bits a set refuses with EINVAL, writing nothing
 *	and no USN record: 0x80000 and 0x100000 on 3.1 (F-WR-087 "3.1 only")
 * @sparse_clear: a sparse file can be made plain again, asked on 1.x only
 *	(F-V1X-052 (b))
 * @no_streams: the version's Windows makes no named streams (F-V1X-025 (e))
 */
struct refs_wdata_policy {
	u8 minor;
	bool resident_ok;
	u32 resident_max;
	u16 table_schema;
	enum refs_wdata_form summary_form;
	bool element_row;
	u16 csum_flag_4k;
	u16 csum_flag_64k;
	bool stream_nonres;
	u32 stream_max;
	bool bytes_alloc_eq_alloc;
	bool last_access_on_write;
	u32 attr_refused;
	bool sparse_clear;
	bool no_streams;
};

int refs_wdata_policy_get(u8 vkey, const struct refs_wdata_policy **out);
int refs_wdata_policy_3x(u8 vkey, const struct refs_wdata_policy **out);

struct refs_row;
struct refs_dev;
struct refs_cmap;
struct refs_wext_map;
struct refs_walloc_ops;

/**
 * struct refs_wdata_ctx - one stream being written
 * @dev: the device (writable)
 * @v: geometry of the volume
 * @cmap: the container map, virtual to real LCNs (F-REC-068)
 * @al: the allocator (031): data takes REFS_WA_DATA
 * @al_ctx: its context
 * @m: the stream's extent map, edited in place
 * @size: the stream's size in bytes, kept by the paths
 * @sparse: the file is sparse (F-REC-057): holes stay holes
 * @integrity: the file has integrity streams: copy on write with digests
 *	(F-WR-048)
 * @rc: the root 6 rows of the clusters the change touches (refs_wrc.c,
 *	spec 055), NULL when the volume shares none of them: a shared
 *	cluster is copied on write and its count lowered, a released one
 *	lowered instead of freed (F-WR-046 writer rules)
 * @cz: the compressed containers the change was prepared for
 *	(refs_wcz_prepare(), spec 053 Story 2), or NULL: a written cluster
 *	there is copied on write to a new plain cluster and its compressed
 *	one released (F-WR-083 (1)); without @cz such a change is refused
 */
struct refs_wrc;
struct refs_wcz;
struct refs_wdata_ctx {
	struct refs_dev *dev;
	const struct refs_vbr *v;
	const struct refs_cmap *cmap;
	const struct refs_walloc_ops *al;
	void *al_ctx;
	struct refs_wext_map *m;
	u64 size;
	bool sparse;
	bool integrity;
	struct refs_wrc *rc;
	struct refs_wcz *cz;
};

int refs_wdata_empty_table(const struct refs_vbr *v, u16 schema,
			   bool integrity, u8 *out, u32 max, u32 *len);
int refs_wdata_empty_rows(const struct refs_vbr *v, bool integrity,
			  struct refs_row *rows, u32 max, u32 *n, u8 *buf,
			  u32 buflen);
int refs_wdata_write(struct refs_wdata_ctx *c, u64 off, const u8 *buf,
		     u32 len);
int refs_wdata_extend(struct refs_wdata_ctx *c, u64 size);
int refs_wdata_truncate(struct refs_wdata_ctx *c, u64 size);
int refs_wdata_punch(struct refs_wdata_ctx *c, u64 off, u64 len);
bool refs_wdata_punch_cz(const struct refs_cmap *cmap,
			 const struct refs_wext_map *m, u32 cs, u64 size,
			 bool sparse, bool integrity, u64 off, u64 len);
int refs_wdata_integrity(struct refs_wdata_ctx *c, bool on);
int refs_wdata_read(struct refs_wdata_ctx *c, u64 off, u8 *buf, u32 len);
int refs_wdata_efs_mask(struct refs_wdata_ctx *c, u64 off, u16 present,
			const u8 *data, u64 size);
int refs_wdata_efs(struct refs_wdata_ctx *c, u64 off, const u8 *data, u32 n,
		   u64 size);

#endif /* REFS_WDATA_H */
