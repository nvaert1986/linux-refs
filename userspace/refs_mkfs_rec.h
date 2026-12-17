/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_mkfs_rec.h - the rows of the two directory tables of a fresh volume
 * that hold records: object 0x600 (the root directory) and object 0x520 (the
 * system directory), spec 040 part G (F-WR-037, F-WR-043, F-WR-069,
 * F-WR-072, F-WR-095, F-WR-106, F-WR-110). Userspace only.
 *
 * The rows come out in the key order of the directory table, with the flags
 * of F-BTREE-047 and F-OBJ-025 to F-OBJ-028, ready for refs_wtree_bulk().
 * Their values are the embedded roots of the records, built with
 * refs_wbulk_embedded().
 */
#ifndef REFS_MKFS_REC_H
#define REFS_MKFS_REC_H

#include "refs_btree.h"
#include "refs_vbr.h"
#include "refs_mkfs.h"

/* Most rows of either table: 0x520 on 3.4 and 3.7 has 7 (F-WR-069) */
#define REFS_MKFS_REC_MAXROWS	8

/* The record form of 3.1 and 3.2 (F-WR-127): 400 bytes */
#define REFS_MKFS_REC31_LEN	400

/*
 * Writes a leaf page of @n rows of table @table_id (a record whose rows
 * live in a leaf page, F-WR-127) and gives its reference
 */
typedef int (*refs_mkfs_leaf_fn)(void *ctx, u64 table_id,
				 const struct refs_row *rows, u32 n,
				 struct refs_pageref *ref);

/**
 * struct refs_mkfs_rec_in - what the rows are built from
 * @v: the volume's geometry: minor version and cluster size (3.4 for the
 *	forms of 3.1 to 3.3, which write their rows as 3.4)
 * @filetime: the four times of every record (a FILETIME)
 * @integrity: -I: attribute 0x8000 on the root directory's record (F-WR-072)
 * @root_sd: the hash of the root's descriptor row, 0 for
 *	REFS_MKFS_SD_HASH_B (3.2, 3.3: 0x487E2D1B, F-WR-127)
 * @rec31: the 400-byte records of 3.1 and 3.2 (F-WR-127), with the rows of
 *	the root, 0x520 and `Security Descriptor Stream` in leaf pages
 * @leaf: @rec31: writes those leaf pages, in the order root, 0x520,
 *	`Security Descriptor Stream`
 * @leaf_ctx: its context
 */
struct refs_mkfs_rec_in {
	const struct refs_vbr *v;
	u64 filetime;
	bool integrity;
	u32 root_sd;
	bool rec31;
	refs_mkfs_leaf_fn leaf;
	void *leaf_ctx;
};

/**
 * struct refs_mkfs_recrows - the rows of one directory table
 * @rows: the rows in key order; keys and values point into @mem
 * @n: their number
 * @mem: the memory behind them, freed by refs_mkfs_rec_free()
 */
struct refs_mkfs_recrows {
	struct refs_row rows[REFS_MKFS_REC_MAXROWS];
	u32 n;
	void *mem;
};

int refs_mkfs_rec_rows(const struct refs_mkfs_rec_in *in, u64 obj,
		       struct refs_mkfs_recrows *out);
void refs_mkfs_rec_free(struct refs_mkfs_recrows *out);
u16 refs_mkfs_rec_table16(const struct refs_vbr *v, u64 obj, bool integrity);

#endif /* REFS_MKFS_REC_H */
