/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_mkfs_v1x.h - mkfs.refs for ReFS 1.1 and 1.2 (spec 059): where
 * everything goes. Units are blocks of 16 KiB unless a name says otherwise.
 */
#ifndef REFS_MKFS_V1X_H
#define REFS_MKFS_V1X_H

#include "refs_mkfs.h"
#include "refs_page.h"
#include "refs_w1x_alloc.h"

/* The pages of the tables outside the allocators, one each after format */
enum refs_mkfs_v1x_page {
	REFS_MKFS_V1X_OBJ,		/* object table */
	REFS_MKFS_V1X_PARENT,		/* parent-child table */
	REFS_MKFS_V1X_SCHEMA,
	REFS_MKFS_V1X_VOLINFO,		/* object 0x500 */
	REFS_MKFS_V1X_ROOTDIR,		/* object 0x600 */
	REFS_MKFS_V1X_SYSDIR,		/* object 0x520 */
	REFS_MKFS_V1X_SECURITY,		/* object 0x530 */
	REFS_MKFS_V1X_PAGES
};

/**
 * struct refs_mkfs_v1x_layout - a 1.x volume right after format
 * @vkey: REFS_WVER_11 or REFS_WVER_12
 * @nblocks: blocks of the volume
 * @sector: bytes per sector
 * @backup_sector: where the copy of the boot sector goes, from the start of
 *	the target (F-V1X-025)
 * @sb: the superblock and its two copies
 * @ck: the two checkpoints
 * @reserve: first block of the reserve of table 0x0C
 * @nreserve: its blocks
 * @page: the page of each table
 * @upcase: the upcase table, eight blocks
 * @stream: the stream of row 0x540, four blocks
 * @al: the three allocator tables; only @al.tab and @al.nblocks are filled
 * @root: the root page of each allocator table
 * @leaf: the first page below each root, in the order of the rows
 * @nleaf: how many there are, 0 when the table is one page
 */
struct refs_mkfs_v1x_layout {
	u32 vkey;
	u64 nblocks;
	u32 sector;
	u64 backup_sector;
	u64 sb[3];
	u64 ck[2];
	u64 reserve;
	u64 nreserve;
	u64 page[REFS_MKFS_V1X_PAGES];
	u64 upcase;
	u64 stream;
	struct refs_w1x_alloc al;
	u64 root[REFS_W1X_TABS];
	u64 leaf[REFS_W1X_TABS];
	u32 nleaf[REFS_W1X_TABS];
};

#define REFS_MKFS_V1X_UPCASE_LEN	8
#define REFS_MKFS_V1X_STREAM_LEN	4

int refs_mkfs_v1x_layout(const struct refs_mkfs_in *in,
			 struct refs_mkfs_v1x_layout *out,
			 enum refs_mkfs_why *why);
void refs_mkfs_v1x_layout_free(struct refs_mkfs_v1x_layout *l);
u32 refs_mkfs_v1x_leaf_first(const struct refs_mkfs_v1x_layout *l,
			     enum refs_w1x_tab t, u32 leaf);
void refs_mkfs_v1x_upcase(u16 *map);

/**
 * struct refs_mkfs_v1x_rin - what the rows of a new volume are built from
 * @vkey: REFS_WVER_11 or REFS_WVER_12
 * @nblocks: blocks of the volume
 * @filetime: the time of the format
 * @filetime_90: the one at +0x90 of row 0x520; Windows reads the clock twice,
 *	a writer gives @filetime again
 * @label: UTF-16LE, @label_len code units, or 0 of them
 * @label_len: see @label
 * @integrity: -I: integrity on for the root folder
 * @upcase: the upcase table, refs_mkfs_v1x_upcase()
 * @upcase_at: its first block
 * @stream_at: first block of the stream of row 0x540
 */
struct refs_mkfs_v1x_rin {
	u32 vkey;
	u64 nblocks;
	u64 filetime;
	u64 filetime_90;
	const u8 *label;
	u32 label_len;
	bool integrity;
	const u16 *upcase;
	u64 upcase_at;
	u64 stream_at;
};

/* The most rows of a table: those of the schema table */
#define REFS_MKFS_V1X_MAXROWS	13

/**
 * struct refs_mkfs_v1x_rows - the rows of one table
 * @rows: in key order; keys and values point into @mem
 * @n: their number
 * @mem: owned
 */
struct refs_mkfs_v1x_rows {
	struct refs_row rows[REFS_MKFS_V1X_MAXROWS];
	u32 n;
	void *mem;
};

int refs_mkfs_v1x_rows(const struct refs_mkfs_v1x_rin *in,
		       enum refs_mkfs_v1x_page page,
		       struct refs_mkfs_v1x_rows *out);
void refs_mkfs_v1x_rows_free(struct refs_mkfs_v1x_rows *rows);
void refs_mkfs_v1x_stream(const struct refs_mkfs_v1x_rin *in, u8 *block);

/**
 * struct refs_mkfs_v1x_image - the blocks of a new volume, ready to write
 * @b: the pages of the tables and the two streams, each with its block
 * @n: their number
 * @cap: room in @b
 * @ck: the two checkpoints, for the places of the layout
 * @sb: the superblock and its two copies
 * @vbr: the boot sector, one sector of it
 */
struct refs_mkfs_v1x_image {
	struct refs_mkfs_v1x_block {
		u64 block;
		u8 *data;
	} *b;
	u32 n;
	u32 cap;
	u8 *ck[2];
	u8 *sb[3];
	u8 vbr[4096];
};

int refs_mkfs_v1x_image(const struct refs_mkfs_v1x_layout *l,
			const struct refs_mkfs_v1x_rin *in, u64 serial,
			const u8 *guid, struct refs_mkfs_v1x_image *img);
void refs_mkfs_v1x_image_free(struct refs_mkfs_v1x_image *img);
int refs_mkfs_v1x_build_dev(const struct refs_mkfs_opts *o,
			    const struct refs_mkfs_target *t,
			    const struct refs_mkfs_v1x_layout *l,
			    struct refs_dev *dev, char *err, size_t errlen);

#endif /* REFS_MKFS_V1X_H */
