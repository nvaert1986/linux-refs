/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wext.h - the extent map of one stream (spec 035 part B): runs
 * decoded from the compact extent rows of a stream table (F-REC-063 to
 * F-REC-067, F-BTREE-049), checked, edited and encoded again.
 */
#ifndef REFS_WEXT_H
#define REFS_WEXT_H

#include "refs_env.h"

struct refs_vbr;

/* Length of an extent row without digests (F-REC-065) */
#define REFS_WEXT_ROW_LEN	0x18
/* Key of an extent row: start VCN and count (F-BTREE-049, F-REC-066) */
#define REFS_WEXT_KEY_LEN	12
/* Row flags of extents (F-REC-064, F-REC-081, F-REC-085) */
#define REFS_WEXT_UNWRITTEN	0x40	/* allocated, never written: zeros */
#define REFS_WEXT_WRITTEN	0x50	/* written data */
#define REFS_WEXT_NODATA	0x60	/* maps no data (F-REC-070) */

/**
 * struct refs_wext_geom - the data checksum geometry of a volume
 * @cluster_size: bytes per cluster
 * @unit: bytes per digest unit (F-FEAT-006, F-FEAT-007)
 * @units_per_cluster: @cluster_size / @unit
 * @dsize: bytes per digest
 * @csum_type: REFS_CSUM_CRC32C or REFS_CSUM_CRC64 (F-FEAT-031)
 * @csum_flag: row flags of a checksummed extent (F-FEAT-003)
 */
struct refs_wext_geom {
	u32 cluster_size;
	u32 unit;
	u32 units_per_cluster;
	u32 dsize;
	u16 csum_type;
	u16 csum_flag;
};

/**
 * struct refs_wext - one run of a stream
 * @vcn: first cluster of the stream it covers
 * @vlcn: its virtual LCN (F-REC-063, F-REC-068); not an address for a
 *	0x60 run (F-REC-070)
 * @n: clusters
 * @flags: row flags, see REFS_WEXT_*, or the checksummed flag
 * @dig: the digests of its units in order, or NULL (owned by the map)
 */
struct refs_wext {
	u64 vcn;
	u64 vlcn;
	u32 n;
	u16 flags;
	u8 *dig;
};

/**
 * struct refs_wext_map - the runs of one stream, sorted by VCN
 * @r: the runs
 * @n: their number
 * @cap: room in @r
 * @g: the volume's checksum geometry
 * @dirty: a replace changed the runs
 */
struct refs_wext_map {
	struct refs_wext *r;
	u32 n;
	u32 cap;
	struct refs_wext_geom g;
	bool dirty;
};

int refs_wext_geom_get(const struct refs_vbr *v, struct refs_wext_geom *g);
int refs_wext_geom_ck(const struct refs_vbr *v, u32 ck_flags,
		      struct refs_wext_geom *g);
int refs_wext_row_parse(const struct refs_wext_geom *g, const u8 *row,
			u32 len, struct refs_wext *e);
u32 refs_wext_row_len(const struct refs_wext_geom *g, const struct refs_wext *e);
int refs_wext_row_build(const struct refs_wext_geom *g,
			const struct refs_wext *e, u8 *out, u32 max, u32 *len);
void refs_wext_init(struct refs_wext_map *m, const struct refs_wext_geom *g);
void refs_wext_free(struct refs_wext_map *m);
void refs_wext_free_runs(struct refs_wext *r, u32 n);
int refs_wext_add(struct refs_wext_map *m, const struct refs_wext *e);
int refs_wext_load_row(struct refs_wext_map *m, const u8 *row, u32 len);
int refs_wext_replace(struct refs_wext_map *m, u64 vcn, u64 n,
		      const struct refs_wext *nr, u32 nn,
		      struct refs_wext **dropped, u32 *ndropped);
int refs_wext_check(const struct refs_wext_map *m, bool merged);

struct refs_wtree;

int refs_wext_clone(struct refs_wext_map *dst, const struct refs_wext_map *src);
int refs_wext_store(struct refs_wtree *wt, const struct refs_wext_map *old,
		    const struct refs_wext_map *m);

#endif /* REFS_WEXT_H */
