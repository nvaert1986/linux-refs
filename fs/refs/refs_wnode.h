/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wnode.h - the B+ tree writer's in-memory copy of one page (spec 032
 * layer 1, T002 to T005): the live rows in key order with their sizes and
 * the free space as F-BTREE-062 counts it. A node never builds bytes and
 * never writes: refs_wnode_emit() hands its rows to the page builder
 * (refs_wpage.h), which does.
 */
#ifndef REFS_WNODE_H
#define REFS_WNODE_H

#include "refs_wpage.h"

/*
 * Bytes of the index header in front of the rows on 3.x (F-BTREE-026); 1.x
 * has fewer: refs_wpage_ihdr_size()
 */
#define REFS_WNODE_IHDR		REFS_IHDR_SIZE
/* Key index slot of one row (F-BTREE-038) */
#define REFS_WNODE_SLOT		REFS_KIDX_ENTRY_SIZE
/* Most rows a node accepts; more than any page holds, a bound on memory */
#define REFS_WNODE_MAX_ROWS	16384

/**
 * struct refs_wrow - one live row held in memory
 * @key: the key; the key and the value share one allocation, freed with
 *	the node, @key being its start
 * @key_len: key length
 * @val: the value (of a keyed leaf row: starting with the key,
 *	F-BTREE-066)
 * @val_len: value length
 * @flags: row flags (F-BTREE-042); 0x2 only on the last row of an inner
 *	node, 0x1 only in a leaf; on 1.x 0x8 in place of 0x1, a hint that
 *	stays as found (F-V1X-053)
 * @size: row size in the page, a multiple of 8 (F-BTREE-039), as the page
 *	builder lays the row out
 * @inkey: the row is the name row of a record in its own form: the value is
 *	the key without its first 8 bytes and lies inside the key (F-BTREE-067)
 */
struct refs_wrow {
	u8 *key;
	u16 key_len;
	u8 *val;
	u32 val_len;
	u16 flags;
	u32 size;
	bool inkey;
};

/**
 * struct refs_wnode - the rows of one page
 * @rows: the live rows in key order; an inner node's last row (flag 0x2)
 *	is last and takes no part in the order (F-BTREE-056)
 * @nrows: their number
 * @cap: entries allocated in @rows
 * @v: geometry of the volume (not owned)
 * @page_size: 16 KiB or 64 KiB
 * @space: bytes from the index header to the end of the page: the key
 *	index ends at its end (F-BTREE-035); less on a root, which carries the
 *	index root in front, and on a 1.x root, where the key index ends at a
 *	fixed place before the end (struct refs_wpage_form_v1x)
 * @used: the sum of (@size + 4) over the rows (F-BTREE-062); it may exceed
 *	the page while a split is being worked out
 * @level: 0 for a leaf (F-BTREE-029)
 * @root: the node is the root page of its table
 * @keyed: the rows (of a leaf) hold their key at the start of the value
 * @inkey_rule: the leaf may hold name rows in the form of F-BTREE-067: 3.7
 *	and 3.14, a record schema (0x1C0, 0x1D0, 0x1E0, 0x1F0)
 * @schema: schema ID of the table (F-BTREE-020)
 * @table_id: the table (F-BTREE-008)
 * @cmp: key order of the table
 * @cmp_ctx: its context
 * @tsa: table-specific area of a root page (F-BTREE-025), owned
 * @tsa_len: its length, a multiple of 8
 * @vol_value: index root +0x14 (F-BTREE-022), root only
 * @root16: index root +0x16 (F-BTREE-065), root only: 0 on a new table's
 *	root, set by the bulk builder from refs_wbulk; on a loaded root kept as
 *	read, through clones, edits and a root split or shrink
 * @root_flags: 1.x root: index root +0x08 as found (F-V1X-049); 0 on 3.x
 * @own: 1.x root: the clusters the table owns, its second index root
 *	(F-V1X-051), owned by the node and copied with it; NULL for a table
 *	without one, and on every other node. Whoever moves a page of the
 *	table changes it before the root is written
 * @pages_below: index root +0x18 as loaded (F-BTREE-023), root only
 * @tree_rows: index root +0x20 as loaded (F-BTREE-024), root only; a 1.x
 *	root in a row value is written with 0 at level 0 whatever this holds
 *	(F-V1X-045 (b))
 * @ref: reference of the page the node was loaded from
 * @has_ref: @ref is set
 * @dead_rows: dead rows (flag 0x4) seen at load, not copied (F-WR-073)
 * @dead_bytes: their size
 * @delta: write the key index with delta keys (node flag 0x08,
 *	F-BTREE-060) and @base; set by the writer right before the node is
 *	written (the tree writer's stream tables, F-WR-118), false after
 *	init and load (a loaded node comes out plain unless the writer says)
 * @base: the base key of @delta (index header +0x18, F-BTREE-034)
 */
struct refs_wnode {
	struct refs_wrow *rows;
	u32 nrows;
	u32 cap;
	const struct refs_vbr *v;
	u32 page_size;
	u32 space;
	u32 used;
	u8 level;
	bool root;
	bool keyed;
	bool inkey_rule;
	u32 schema;
	u64 table_id;
	refs_key_cmp cmp;
	const void *cmp_ctx;
	u8 *tsa;
	u32 tsa_len;
	u16 vol_value;
	u16 root16;
	u32 root_flags;
	struct refs_w1x_own *own;
	u64 pages_below;
	u64 tree_rows;
	struct refs_pageref ref;
	bool has_ref;
	u32 dead_rows;
	u32 dead_bytes;
	bool delta;
	u64 base;
};

int refs_wnode_geometry(const struct refs_vbr *v, bool root, u32 tsa_len,
			u32 *page_size, u32 *space);
int refs_wnode_init(struct refs_wnode *n, const struct refs_vbr *v,
		    u64 table_id, u32 schema, u8 level, bool root,
		    const u8 *tsa, u32 tsa_len, refs_key_cmp cmp,
		    const void *cmp_ctx);
int refs_wnode_load(struct refs_wnode *n, const struct refs_vbr *v,
		    const struct refs_page *pg, u32 schema, refs_key_cmp cmp,
		    const void *cmp_ctx);
void refs_wnode_keep_form(struct refs_wnode *n, const struct refs_page *pg);
void refs_wnode_keep_root(struct refs_wnode *n, struct refs_wnode *old);
void refs_wnode_no_own(struct refs_wnode *n);
void refs_wnode_release(struct refs_wnode *n);
int refs_wnode_clone(struct refs_wnode *dst, const struct refs_wnode *src);
u32 refs_wnode_row_size(const struct refs_wnode *n, u16 key_len, u32 val_len);
bool refs_wnode_inkey_schema(u8 vkey, u32 schema);
bool refs_wnode_inkey_row(const u8 *key, u16 klen, const u8 *val, u32 vlen,
			  u16 flags);
u32 refs_wnode_cap(const struct refs_wnode *n);
u32 refs_wnode_body(const struct refs_wnode *n);
u32 refs_wnode_room(const struct refs_wnode *n);
bool refs_wnode_fits(const struct refs_wnode *n, u16 key_len, u32 val_len);
bool refs_wnode_row_fits(const struct refs_wnode *n, const u8 *key, u16 klen,
			 const u8 *val, u32 vlen);
int refs_wnode_search_by(const struct refs_wnode *n, refs_key_cmp cmp,
			 const u8 *key, u16 klen, u32 *pos, bool *found);
int refs_wnode_search(const struct refs_wnode *n, const u8 *key, u16 klen,
		      u32 *pos, bool *found);
int refs_wnode_add(struct refs_wnode *n, const u8 *key, u16 klen,
		   const u8 *val, u32 vlen, u16 flags);
int refs_wnode_replace(struct refs_wnode *n, const u8 *key, u16 klen,
		       const u8 *val, u32 vlen, u16 flags);
int refs_wnode_remove(struct refs_wnode *n, const u8 *key, u16 klen);
void refs_wnode_remove_at(struct refs_wnode *n, u32 pos);
int refs_wnode_add_child(struct refs_wnode *n, const u8 *key, u16 klen,
			 const struct refs_pageref *ref, bool last);
int refs_wnode_new_size(const struct refs_wnode *n, const u8 *key, u16 klen,
			const u8 *val, u32 vlen, u16 flags, u32 *size);
int refs_wnode_move_rows(struct refs_wnode *dst, struct refs_wnode *src,
			 u32 from);
int refs_wnode_mark_last(struct refs_wnode *n);
void refs_wnode_args(const struct refs_wnode *n, struct refs_wpage_args *a);
int refs_wnode_emit(const struct refs_wnode *n, struct refs_wpage *pg);

#endif /* REFS_WNODE_H */
