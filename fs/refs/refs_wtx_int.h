/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wtx_int.h - the inside of a write transaction, shared by refs_wtx.c
 * (the dirty set) and refs_wcommit.c (sealing and the commit). Not for
 * callers of the transaction.
 */
#ifndef REFS_WTX_INT_H
#define REFS_WTX_INT_H

#include "refs_util.h"
#include "refs_w1x_own.h"
#include "refs_wtx.h"
#include "refs_wver.h"

/* Room for the reference of a row of either form */
#define REFS_WTX_REF_MAX	REFS_REF_ROW_SIZE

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
 * @own: 1.x: whose cluster the page lies in (struct refs_wtx_own); NULL on
 *	3.x and for a page of an allocator table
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
	struct refs_wtx_own *own;
	bool sealed;
	bool visiting;
};

/**
 * struct refs_wfix - a row slot that holds a reference to a dirty page
 * @e: the dirty page that holds the row; NULL once that page was dropped
 *	(emptied by a merge or collapse: the row moved to another page of
 *	the same table and level, fix_follow() finds it at the commit)
 * @table_id: the table of that page
 * @real: its LCNs are real
 * @level: its level
 * @key: key of the row (allocated)
 * @klen: its length
 * @voff: offset of the reference inside the row value
 * @target_lcn: first LCN of the dirty page the slot names (its new place)
 * @target_real: that page's LCNs are real
 * @hnext: the next slot of the same hash bucket, as its index + 1; 0 ends
 *	the chain (the index of struct refs_wtx @fix_head)
 *
 * A slot whose @key is NULL is forgotten (refs_wtx_unslot()): every walk
 * of the array skips it until the array is compacted.
 */
struct refs_wfix {
	struct refs_wdirty *e;
	u64 table_id;
	bool real;
	u8 level;
	u8 *key;
	u16 klen;
	u32 voff;
	u64 target_lcn;
	bool target_real;
	u32 hnext;
};

/**
 * struct refs_wtx_own - the clusters of a table that is open for a change
 *	(1.x, F-V1X-051)
 * @table_id: the table ID on its pages
 * @key: NULL for a table with a root page; for a file, whose pages carry the
 *	ID of its folder, the key of its row there (allocated)
 * @klen: length of @key
 * @rows: its clusters as they are now; the copy in the root node or in the
 *	record is out of date until refs_wtx_own_store()
 * @changed: a page was taken or given back: @rows must reach the root page
 *	or the record in this transaction
 */
struct refs_wtx_own {
	u64 table_id;
	u8 *key;
	u16 klen;
	struct refs_w1x_own rows;
	bool changed;
};

/* Is the volume of ReFS 1.x */
static inline bool refs_wtx_1x(const struct refs_wtx *tx)
{
	return refs_wver_rf1x(refs_wver_key(tx->pc->v));
}

/*
 * Are the pages of a table addressed by their place on the device: on 1.x
 * every one (F-V1X-004), else as refs_wpage_table_real() has it
 */
static inline bool refs_wtx_real(const struct refs_wtx *tx, u64 table_id)
{
	return refs_wtx_1x(tx) || refs_wpage_table_real(table_id);
}

/* Bytes of a page reference in a row: 0x18 on 1.x, else 0x30 */
static inline u32 refs_wtx_ref_len(const struct refs_wtx *tx)
{
	return refs_wpage_ref_size(refs_wver_key(tx->pc->v));
}

/* The reference at @p, refs_wtx_ref_len() bytes */
static inline int refs_wtx_ref_get(const struct refs_wtx *tx, const u8 *p,
				   struct refs_pageref *ref)
{
	u32 len = refs_wtx_ref_len(tx);

	return refs_pageref_parse(p, len, len, tx->pc->v->clusters_per_page,
				  ref);
}

static inline int refs_wtx_ref_put(const struct refs_wtx *tx, u8 *p,
				   const struct refs_pageref *ref)
{
	return refs_wtx_1x(tx) ? refs_pageref_put_v1x(p, ref) :
				 refs_pageref_put(p, refs_wtx_ref_len(tx), ref);
}

struct refs_wdirty *refs_wtx_find_new(const struct refs_wtx *tx, bool real,
				      u64 lcn);
int refs_wtx_fail(struct refs_wtx *tx, int err);
void refs_wtx_obj_counted(struct refs_wtx *tx);
void refs_wtx_reset(struct refs_wtx *tx);

/* refs_wtx_own.c */
struct refs_wtx_own *refs_wtx_own_find(const struct refs_wtx *tx, u64 table_id,
				       const u8 *key, u16 klen);
int refs_wtx_own_page(struct refs_wtx *tx, const struct refs_wnode *node,
		      const struct refs_pageref *old, struct refs_wtx_own **own);
int refs_wtx_own_store(struct refs_wtx *tx);
void refs_wtx_own_reset(struct refs_wtx *tx);

#endif /* REFS_WTX_INT_H */
