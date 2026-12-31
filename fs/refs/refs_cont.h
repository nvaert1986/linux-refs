/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_cont.h - the container table and virtual-to-real LCN translation
 * (docs/format/containers.md, spec 003 FR-060, FR-061).
 */
#ifndef REFS_CONT_H
#define REFS_CONT_H

#include "refs_ckpt.h"
#include "refs_page.h"

/**
 * struct refs_czrow - the compression fields of a compacted container's row
 * (F-FEAT-034, F-CONT-013)
 * @format: compression format (REFS_CZ_FORMAT_*)
 * @uph: units per compression header
 * @csum: checksum type of the units
 * @unit: unit size in bytes (uncompressed)
 * @nranges: compacted ranges, 1 to REFS_CONT_MAX_RANGES
 * @rstart: each range's start, a virtual LCN in another container
 * @rlen: each range's length in clusters
 */
struct refs_czrow {
	u16 format;
	u16 uph;
	u16 csum;
	u32 unit;
	u32 nranges;
	u64 rstart[REFS_CONT_MAX_RANGES];
	u64 rlen[REFS_CONT_MAX_RANGES];
};

/**
 * struct refs_cont - one container (F-CONT-002 to F-CONT-009)
 * @id: container ID
 * @start: real start LCN of its single range (the first compacted range,
 *	a virtual LCN, for a compacted container)
 * @len: length of that range in clusters
 * @flags: the u32 at value +0x14 (F-FEAT-027): bit 0x2 compressed, 0x8
 *	compacted
 * @cz: index of its compression fields in the map's @cz, or U32_MAX
 */
struct refs_cont {
	u64 id;
	u64 start;
	u64 len;
	u32 flags;
	u32 cz;
};

/**
 * struct refs_cmap - the container table, sorted by ID
 * @n: clusters per container (F-CONT-011)
 * @ident: ReFS 1.x, which has no containers (@n is 0): the number of
 *	addresses, each of which is its own place on disk
 * @vol_clusters: volume length in clusters
 * @max: room in @e
 * @count: containers in @e
 * @e: the containers
 * @czmax: room in @cz
 * @czcount: compacted containers in @cz
 * @cz: the compression fields of compacted containers
 */
struct refs_cmap {
	u64 n;
	u64 ident;
	u64 vol_clusters;
	u32 max;
	u32 count;
	struct refs_cont *e;
	u32 czmax;
	u32 czcount;
	struct refs_czrow *cz;
};

/* refs_vlcn_map(): the run lies in a compressed container */
#define REFS_XLAT_COMPRESSED	1

int refs_cmap_init(struct refs_cmap *m, const struct refs_vbr *v);
void refs_cmap_init_ident(struct refs_cmap *m, u64 count);
void refs_cmap_free(struct refs_cmap *m);
int refs_cmap_add_row(struct refs_cmap *m, const struct refs_row *row);
int refs_cmap_load(struct refs_cmap *m, const struct refs_pctx *pc,
		   const struct refs_pageref *root, u64 table_id);
int refs_cmap_load_pair(struct refs_cmap *m, const struct refs_pctx *pc,
			const struct refs_ckpt *ck, int *copy);
int refs_vlcn_to_lcn(const struct refs_cmap *m, u64 vlcn, u64 *lcn);
int refs_vlcn_map(const struct refs_cmap *m, u64 vlcn, u64 n, u64 *lcn,
		  u64 *count, u32 *ci);

/*
 * The checksum slots of a container row on 3.1 at 4 KiB (F-CONT-010, V):
 * 16 little-endian u32 parity words at +0x50 over the CRC32C of every
 * allocated cluster of the container
 */
#define REFS_CSLOT_OFF		REFS_CONT_FIXED_SIZE
#define REFS_CSLOT_WORDS	16
#define REFS_CSLOT_BYTES	(REFS_CSLOT_WORDS * 4)

u32 refs_gf32_mul(u32 a, u32 b);
void refs_cslot_add(u32 *p, u32 crc, u32 idx);
void refs_cslot_put(u8 *area, const u32 *p);
void refs_cslot_get(const u8 *area, u32 *p);

#endif /* REFS_CONT_H */
