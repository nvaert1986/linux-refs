/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_btree.h - walking and searching B+ trees with every page checked
 * and every walk bounded (docs/format/btree.md, spec 003 FR-051 to
 * FR-054).
 */
#ifndef REFS_BTREE_H
#define REFS_BTREE_H

#include "refs_page.h"

/* Deepest tree accepted: root level below this (plan: bounds the stack) */
#define REFS_MAX_DEPTH		16
/* A row callback returns this to end a walk early without an error */
#define REFS_ITER_STOP		1

/**
 * typedef refs_key_cmp - compare two keys of a table
 * @ctx: the tree's cmp_ctx (for example a volume's upcase table)
 * @a: first key
 * @alen: its length
 * @b: second key
 * @blen: its length
 * @res: set to <0, 0 or >0
 *
 * Return: 0, or -REFS_EFSCORRUPTED when a key does not have the form of
 * the table's keys.
 */
typedef int (*refs_key_cmp)(const void *ctx, const u8 *a, u16 alen,
			    const u8 *b, u16 blen, int *res);

/**
 * typedef refs_row_fn - called for each row a walk or lookup delivers
 * @ctx: caller's context
 * @row: the row; valid only during the call
 *
 * Return: 0 to continue, REFS_ITER_STOP to stop, or a negative errno.
 */
typedef int (*refs_row_fn)(void *ctx, const struct refs_row *row);

/**
 * struct refs_tree - a B+ tree to walk or search
 * @pc: device, geometry and volume signature
 * @cmap: container map for a virtually addressed table, NULL for real LCNs
 * @root: reference to the root page
 * @table_id: the table ID every page must carry (F-BTREE-008)
 * @cmp: key comparison of the table, or NULL when no order is known (then
 *	no lookup and no key order checks)
 * @cmp_ctx: passed to @cmp
 * @emb: when set, the root is the index root at the start of this row
 *	value (an embedded table, F-REC-002) instead of the page @root names;
 *	its child pages carry @table_id (F-REC-008)
 * @emb_len: length of @emb
 * @compact: leaves may hold compact rows (stream tables, F-BTREE-049,
 *	F-BTREE-054)
 * @sep: refs_tree_iter() calls it for every row of an inner page but the
 *	page's last one, that is for each separator, before the rows below
 *	it; NULL when not wanted
 * @sep_ctx: passed to @sep
 */
struct refs_tree {
	const struct refs_pctx *pc;
	const struct refs_cmap *cmap;
	const struct refs_pageref *root;
	u64 table_id;
	refs_key_cmp cmp;
	const void *cmp_ctx;
	const u8 *emb;
	u32 emb_len;
	bool compact;
	refs_row_fn sep;
	void *sep_ctx;
};

/**
 * struct refs_tree_info - facts about a walked tree
 * @schema: schema ID of the root (F-BTREE-020)
 * @root_level: level of the root page
 * @pages: pages visited
 * @rows: leaf rows delivered
 * @root_rows: the root's row count (F-BTREE-024), not a bound; 0 on 1.x
 */
struct refs_tree_info {
	u32 schema;
	u8 root_level;
	u64 pages;
	u64 rows;
	u64 root_rows;
};

int refs_tree_iter(const struct refs_tree *t, refs_row_fn fn, void *ctx,
		   struct refs_tree_info *info);
int refs_tree_lookup(const struct refs_tree *t, const u8 *key, u16 klen,
		     refs_row_fn fn, void *ctx, struct refs_tree_info *info);
int refs_tree_floor(const struct refs_tree *t, const u8 *key, u16 klen,
		    refs_row_fn fn, void *ctx, struct refs_tree_info *info);
int refs_tree_next(const struct refs_tree *t, const u8 *key, u16 klen,
		   refs_row_fn fn, void *ctx, struct refs_tree_info *info);
int refs_tree_lookup_range(const struct refs_tree *t, refs_key_cmp scmp,
			   const u8 *key, u16 klen, refs_row_fn fn, void *ctx,
			   struct refs_tree_info *info);

/**
 * struct refs_tree_step - one level of the path refs_tree_path() returns
 * @ref: reference of the page; all zero for an embedded root
 * @pos: an inner node: the row taken; a leaf: the first row whose key is
 *	not below the key searched, @nrows when all are
 * @nrows: rows in the page
 * @level: level of the page
 */
struct refs_tree_step {
	struct refs_pageref ref;
	u32 pos;
	u32 nrows;
	u8 level;
};

int refs_tree_root(const struct refs_tree *t, struct refs_page **pg);
unsigned int refs_tree_page_flags(const struct refs_tree *t);
int refs_tree_path(const struct refs_tree *t, const u8 *key, u16 klen,
		   struct refs_tree_step *steps, u32 max, u32 *depth,
		   bool *found);

/**
 * struct refs_tree_pair - a table with a second copy (F-CKPT-043)
 * @t: the first and the second copy
 * @first_bad: the first copy failed once; the second is used from then on
 *	(plan "Second copies": sticky for the volume's lifetime)
 */
struct refs_tree_pair {
	struct refs_tree t[2];
	bool first_bad;
};

int refs_pair_iter(struct refs_tree_pair *p, refs_row_fn fn, void *ctx,
		   struct refs_tree_info *info);
int refs_pair_lookup(struct refs_tree_pair *p, const u8 *key, u16 klen,
		     refs_row_fn fn, void *ctx);

int refs_cmp_u64_pair(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, int *res);
int refs_cmp_obj_key(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res);
int refs_cmp_extent_key(const void *ctx, const u8 *a, u16 alen, const u8 *b,
			u16 blen, int *res);

#endif /* REFS_BTREE_H */
