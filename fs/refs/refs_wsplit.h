/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wsplit.h - where a page splits and what the separator between the
 * two halves is (spec 032 T009 to T012; F-WR-050, F-BTREE-061,
 * F-BTREE-063).
 */
#ifndef REFS_WSPLIT_H
#define REFS_WSPLIT_H

#include "refs_wnode.h"

/**
 * enum refs_wsep_table - how the separators of a table are made
 * @REFS_WSEP_LAST: no rule in the facts: the left page's last key as it is
 *	(valid for a reader, F-BTREE-056)
 * @REFS_WSEP_DIR: a directory table: name rows (key type 0x30) are cut
 *	(F-WR-050, F-BTREE-061), every other row kind is @REFS_WSEP_LAST
 * @REFS_WSEP_VCN: a stream table: the last VCN the left page covers
 *	(F-WR-118, F-BTREE-063)
 * @REFS_WSEP_RANGE: the allocator tables, keys (first block, blocks): the
 *	last block of the left page's last range, then 1 (F-WR-141,
 *	F-V1X-061). Windows takes the first word as the last block the page may
 *	hold: with a copy of the row's key there, Server 2025 cannot put a
 *	full row back at the end of the page and does not mount the volume
 *	again
 */
enum refs_wsep_table {
	REFS_WSEP_LAST,
	REFS_WSEP_DIR,
	REFS_WSEP_VCN,
	REFS_WSEP_RANGE,
};

/* A stream table separator: u64 VCN, then 1 (F-WR-054) */
#define REFS_WSEP_VCN_KEY_LEN	16
/* An extent row's key: u64 start VCN, u32 cluster count (F-REC-066, F-REC-067) */
#define REFS_WSEP_EXT_KEY_LEN	12
/* Schema of the allocator tables: 0x20 to 0x22, 0x0C to 0x0E on 1.x */
#define REFS_WSEP_SCHEMA_RANGE	0xE010
/*
 * The share of a stream table leaf that stays left in a split: 248 of 580
 * extent rows (F-WR-118: V for the counts on 3.4, 3.7 and 3.14, D for the
 * formula, H for 50 % as the rule of every stream table split)
 */
#define REFS_WSPLIT_STREAM_PCT	50

int refs_wsplit_point(const struct refs_wnode *n, u32 new_pos, u32 new_size,
		      u8 pct, u32 *left_rows);
int refs_wsplit_half_old(const struct refs_wnode *n, u32 new_pos,
			 u32 new_size, u32 *left_rows);
int refs_wsplit_half_index(const struct refs_wnode *n, u32 *left_rows);
int refs_wsep_name(const u16 *upcase, refs_key_cmp cmp, const void *cmp_ctx,
		   const u8 *left, u16 llen, const u8 *right, u16 rlen,
		   u8 *out, u16 *outlen);
enum refs_wsep_table refs_wsep_table_of(u32 schema);
u64 refs_wsep_vcn_last(const u8 *key, u16 klen);
u64 refs_wsep_range_last(const u8 *key, u16 klen);
int refs_wsep_key(enum refs_wsep_table kind, const u16 *upcase,
		  refs_key_cmp cmp, const void *cmp_ctx, const u8 *left,
		  u16 llen, const u8 *right, u16 rlen, u8 *out, u16 outmax,
		  u16 *outlen);

#endif /* REFS_WSPLIT_H */
