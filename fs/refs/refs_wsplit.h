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
 * @REFS_WSEP_VCN: a stream table: the right page's first VCN minus 1
 *	(F-WR-054, F-BTREE-063)
 */
enum refs_wsep_table {
	REFS_WSEP_LAST,
	REFS_WSEP_DIR,
	REFS_WSEP_VCN,
};

/* A stream table separator: u64 VCN, then 1 (F-WR-054) */
#define REFS_WSEP_VCN_KEY_LEN	16

int refs_wsplit_point(const struct refs_wnode *n, u32 new_pos, u32 new_size,
		      u8 pct, u32 *left_rows);
int refs_wsep_name(const u16 *upcase, refs_key_cmp cmp, const void *cmp_ctx,
		   const u8 *left, u16 llen, const u8 *right, u16 rlen,
		   u8 *out, u16 *outlen);
enum refs_wsep_table refs_wsep_table_of(u32 schema);
int refs_wsep_key(enum refs_wsep_table kind, const u16 *upcase,
		  refs_key_cmp cmp, const void *cmp_ctx, const u8 *left,
		  u16 llen, const u8 *right, u16 rlen, u8 *out, u16 outmax,
		  u16 *outlen);

#endif /* REFS_WSPLIT_H */
