/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wupg.h - the tree changes of a refs-upgrade step (spec 043 block E):
 * the rows the step adds to the schema table, row 0x520 of the volume
 * information, the object table roots' fields and a restarted change
 * journal, in one write transaction on the source volume with the source
 * version's rules. The checkpoint of the
 * step is not the transaction's ordinary one (refs_wckpt_convert()).
 */
#ifndef REFS_WUPG_H
#define REFS_WUPG_H

#include "refs_wtx.h"

/* The roots a step's transaction may set besides F-WR-022's: roots 3, 9 */
#define REFS_WUPG_ROOTS_EXTRA	(REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA) | \
				 REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA2))

/**
 * struct refs_wupg_row - one row a step adds to the schema table
 * @id: the schema ID; the key is its 4 bytes (F-BTREE-068)
 * @val: the row value
 * @vlen: its length
 */
struct refs_wupg_row {
	u32 id;
	const u8 *val;
	u32 vlen;
};

int refs_wupg_cmp_u32(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, int *res);
int refs_wupg_schema_add(struct refs_wtx *tx, const struct refs_wupg_row *rows,
			 u32 n);
int refs_wupg_cmp_u64(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, int *res);
int refs_wupg_volinfo(struct refs_wtx *tx, const struct refs_pageref *root500,
		      const struct refs_pageref *root501, u8 from, u8 to,
		      bool b0, u64 time);
int refs_wupg_objroot(struct refs_wtx *tx);
int refs_wupg_journal(struct refs_wtx *tx, const struct refs_pageref *root,
		      const u16 *upcase, u64 journal_id);

#endif /* REFS_WUPG_H */
