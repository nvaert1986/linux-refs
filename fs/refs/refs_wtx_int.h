/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wtx_int.h - the inside of a write transaction, shared by refs_wtx.c
 * (the dirty set) and refs_wcommit.c (sealing and the commit). Not for
 * callers of the transaction.
 */
#ifndef REFS_WTX_INT_H
#define REFS_WTX_INT_H

#include "refs_wtx.h"

/* A page changed in this transaction */
/**
 * struct refs_wdirty - one dirty page
 * @node: the rows as they will be written
 * @real: the table is addressed with real LCNs (refs_wpage_table_real())
 * @has_old: the page replaces a page of an earlier checkpoint
 * @old_lcn: that page's first LCN, in the table's own addressing; the key
 *	of the entry (FR-007)
 * @place: the new place from the allocator
 * @pref: the provisional reference (new LCNs, digest 0); the digest is set
 *	when the page is sealed
 * @sealed: the page is built and written
 * @visiting: guards the dependency walk of the commit
 */
struct refs_wdirty {
	struct refs_wnode node;
	bool real;
	bool has_old;
	u64 old_lcn;
	struct refs_walloc_place place;
	struct refs_pageref pref;
	bool sealed;
	bool visiting;
};

/**
 * struct refs_wfix - a row slot that holds a reference to a dirty page
 * @e: the dirty page that holds the row
 * @key: key of the row (allocated)
 * @klen: its length
 * @voff: offset of the 0x30-byte reference inside the row value
 * @target_lcn: first LCN of the dirty page the slot names (its new place)
 * @target_real: that page's LCNs are real
 */
struct refs_wfix {
	struct refs_wdirty *e;
	u8 *key;
	u16 klen;
	u32 voff;
	u64 target_lcn;
	bool target_real;
};

struct refs_wdirty *refs_wtx_find_new(const struct refs_wtx *tx, bool real,
				      u64 lcn);
int refs_wtx_fail(struct refs_wtx *tx, int err);
void refs_wtx_reset(struct refs_wtx *tx);

#endif /* REFS_WTX_INT_H */
