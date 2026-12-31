/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wbulk.h - building a whole table from sorted rows, and the embedded
 * roots of records (spec 032 part D, FR-009, FR-010): what mkfs needs for
 * the tables of a new volume.
 */
#ifndef REFS_WBULK_H
#define REFS_WBULK_H

#include "refs_wtree.h"

struct refs_w1x_own;

/* Share of a page a bulk build fills (owner's choice of 2026-12-02: 90 %) */
#define REFS_WBULK_FILL_DEFAULT		90
/* Largest embedded root this writer builds: a bound of ours (F-WR-095) */
#define REFS_WBULK_EMB_MAX		0x2000
/* Most rows refs_wtree_bulk() takes: a bound on its working arrays (our limit) */
#define REFS_WBULK_MAX_ROWS		0x1000000U

/**
 * struct refs_wbulk - what a bulk build is told about the table
 * @v: geometry of the volume (3.4, 3.7 or 3.14)
 * @ops: how the pages are written (put is used; the transaction of spec
 *	030 implements it, refs_wtree_tx_ops, the tests use a page store)
 * @ops_ctx: passed to @ops
 * @table_id: the table (F-BTREE-008); for an embedded root the table its
 *	child pages would belong to (0 when it has none)
 * @schema: schema ID of the table (F-BTREE-020)
 * @cmp: key order of the table (not needed for an embedded root: its rows
 *	are taken in the order given)
 * @cmp_ctx: passed to @cmp
 * @upcase: the volume's upcase table, for the separators of the name rows
 *	of a directory table (refs_wsep_name()); NULL compares raw units
 * @tsa: the table-specific area of the root, @tsa_len bytes, NULL for zeros
 * @tsa_len: its length; 0 takes the length of the schema (F-BTREE-068,
 *	refs_wbulk_tsa_len())
 * @vol_value: index root +0x14 (F-BTREE-022), 0 for the usual 2
 * @root16: index root +0x16 of the root, embedded or a page (F-BTREE-065):
 *	0 except on the format-time roots of object 0x520 F-WR-037 names, and 2
 *	on 1.x for a table of a file with checksums (F-V1X-052 (a))
 * @fill_pct: share of a page a leaf or inner node is filled to, 1 to 100;
 *	0 is REFS_WBULK_FILL_DEFAULT
 * @emb_size: an embedded root of exactly this size, a multiple of 8, in
 *	place of the version's rule (a converted record or stream table keeps
 *	the length F-WR-129 gives it, spec 045); 0 for the rule
 * @plain_keys: an embedded root keeps the plain key index even where a
 *	3.14 stream table would get delta keys (a converted stream table keeps
 *	its index header, F-WR-129)
 * @own: an embedded root on 1.x: the clusters of a file's record, written as
 *	its second index root (F-V1X-051), or NULL
 */
struct refs_wbulk {
	const struct refs_vbr *v;
	const struct refs_wtree_ops *ops;
	void *ops_ctx;
	u64 table_id;
	u32 schema;
	refs_key_cmp cmp;
	const void *cmp_ctx;
	const u16 *upcase;
	const u8 *tsa;
	u32 tsa_len;
	u16 vol_value;
	u16 root16;
	u8 fill_pct;
	u32 emb_size;
	bool plain_keys;
	const struct refs_w1x_own *own;
};

int refs_wbulk_tsa_len(u32 schema, u32 *len);
u32 refs_wbulk_emb_size_v1x(u32 schema);
int refs_wbulk_emb_size(u8 vkey, u32 schema, u32 used, u32 *size);
int refs_wtree_bulk(const struct refs_wbulk *a, const struct refs_row *rows,
		    u32 n, struct refs_pageref *root, u64 *pages_below,
		    u64 *tree_rows);
int refs_wbulk_embedded(const struct refs_wbulk *a, const struct refs_row *rows,
			u32 n, u8 *out, u32 outmax, u32 *len);
int refs_wnode_emit_emb(const struct refs_wnode *n, u8 *out, u32 outmax,
			u32 *len);

#endif /* REFS_WBULK_H */
