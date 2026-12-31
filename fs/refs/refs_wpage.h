/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wpage.h - the B+ tree page builder of the write core (spec 030
 * block C): the inverse of refs_page.c. Rows go in, a checksummed page
 * comes out, laid out the way Windows lays out the pages it writes
 * (F-WR-023, F-WR-077): header, index root on a root page, index header,
 * rows from the front, key index at the end of the page, zeroed free space
 * between them.
 */
#ifndef REFS_WPAGE_H
#define REFS_WPAGE_H

#include "refs_btree.h"
#include "refs_w1x_own.h"

/* Deepest level the driver accepts (F-BTREE-030) */
#define REFS_WPAGE_MAX_LEVEL	247
/* Largest table-specific area a root page can hold (F-BTREE-025) */
#define REFS_WPAGE_MAX_TSA	0x1000

/**
 * enum refs_wpage_own - does a second index root follow the first (1.x)
 * @REFS_WPAGE_OWN_NONE: never: the allocators, stream tables
 * @REFS_WPAGE_OWN_ALWAYS: always: objects, global roots 0, 4 and 5
 * @REFS_WPAGE_OWN_FILE: in a file's record, not in a directory's
 */
enum refs_wpage_own {
	REFS_WPAGE_OWN_NONE,
	REFS_WPAGE_OWN_ALWAYS,
	REFS_WPAGE_OWN_FILE,
};

/**
 * struct refs_wpage_form_v1x - the root node of a ReFS 1.x table kind
 *	(F-V1X-049, F-V1X-051)
 * @schema: the table's schema, which decides the rest
 * @root_size: bytes of the index root, the table-specific area included
 * @selector: index root +0x06
 * @kidx_end: end of the key index, from the index header: fixed, at every
 *	level; the second index root, where there is one, starts there
 * @emb_len: length of the row value the root is embedded in; 0 for a page
 * @own: whether it has a second index root (@root flags bit 0 clear)
 */
struct refs_wpage_form_v1x {
	u32 schema;
	u16 root_size;
	u16 selector;
	u16 kidx_end;
	u16 emb_len;
	enum refs_wpage_own own;
};

/**
 * struct refs_wpage_args - what refs_wpage_init() needs
 * @v: geometry of the volume; 1.1, 1.2, or 3.x with a CRC-64 metadata
 *	checksum
 * @volsig: the volume's per-page value (F-BTREE-004), @sb.volsig of the
 *	superblock
 * @table_id: the table the page belongs to (F-BTREE-008)
 * @schema: schema ID of the table (F-BTREE-020); written to the index root
 *	of a root page, and decides node flag 0x04 on every page (F-WR-077)
 * @clock: the newest checkpoint already written, one below the checkpoint
 *	that first references the page (F-WR-023); header +0x10
 * @level: 0 for a leaf, 1 or more for an inner node (F-BTREE-029)
 * @root: the page is the root of its table
 * @lcns: 1.x: the page's block number (not used for a root in a row value,
 *	whose schema says that it is one). Else
 *	the page's own LCNs, one per cluster of the page (F-BTREE-007):
 *	virtual LCNs, except for the real-addressed tables
 *	(refs_wpage_table_real()), which hold real LCNs. The page reference
 *	names the same LCNs.
 * @vol_value: index root +0x14 (F-BTREE-022), 0 for the usual 2; root only
 * @root16: index root +0x16 (F-BTREE-065); root only
 * @delta_keys: a node with delta keys (node flag 0x08, F-BTREE-060): the
 *	high half of each key index entry is the first u64 of the row's key
 *	less @base_key (64-bit, wrapping), which must be below 0x10000; of an
 *	inner node every entry but the last, which keeps 0xFFFF. Used where a
 *	fact gives the form (root 11 on 3.14 at format, F-WR-112; stream
 *	tables, F-WR-118)
 * @base_key: index header +0x18 of a node with @delta_keys (F-BTREE-034);
 *	0 otherwise
 * @pages_below: pages in the tree minus one (F-BTREE-023); root only
 * @tree_rows: leaf rows in the whole tree (F-BTREE-024); root only
 * @tsa: the table-specific area of a root page (F-BTREE-025), @tsa_len
 *	bytes copied after the fixed part of the index root; NULL for zeros
 * @tsa_len: its length, a multiple of 8; at least 8 on a root, because the
 *	index header must lie behind the fixed part (F-BTREE-016); 0 otherwise
 * @root_flags: 1.x root: index root +0x08; bit 0 clear exactly when @own is
 *	given (F-V1X-051). 3.x roots always get 1
 * @own: 1.x root: the clusters of the table, written as its second index
 *	root; NULL for a table without one
 * @cmp: key order of the table, or NULL when the caller guarantees the
 *	order itself; with it refs_wpage_add_row() refuses a key that is not
 *	above the previous one
 * @cmp_ctx: passed to @cmp
 */
struct refs_wpage_args {
	const struct refs_vbr *v;
	u32 volsig;
	u64 table_id;
	u32 schema;
	u64 clock;
	u8 level;
	bool root;
	const u64 *lcns;
	u16 vol_value;
	u16 root16;
	bool delta_keys;
	u64 base_key;
	u64 pages_below;
	u64 tree_rows;
	const u8 *tsa;
	u32 tsa_len;
	u32 root_flags;
	const struct refs_w1x_own *own;
	refs_key_cmp cmp;
	const void *cmp_ctx;
};

/**
 * struct refs_wpage - a page being built (what the builder holds, never
 *	what is on disk)
 * @data: the page bytes, zeroed at init (spec 030 FR-004)
 * @size: page size, 16 KiB at 4 KiB clusters, 64 KiB at 64 KiB clusters; on
 *	1.x 16 KiB, or header plus value for a root in a row value, the value
 *	being the bytes from the index root on
 * @nclusters: clusters per page, 4 or 1; 0 on 1.x
 * @table_id: the table (F-BTREE-008)
 * @level: level of the node
 * @node_flags: node flags written at seal (F-BTREE-030)
 * @root: root page, with an index root
 * @keyed: the rows (of a leaf) hold their key as the start of the value
 *	(refs_wpage_schema_keyed())
 * @compact_ok: a leaf of a stream table: compact rows may be added
 *	(F-BTREE-054)
 * @delta: the key index has delta keys (node flag 0x08,
 *	refs_wpage_args.delta_keys)
 * @base_key: their base (index header +0x18), refs_wpage_args.base_key
 * @real_addr: the table is addressed with real LCNs (F-CKPT-042)
 * @sealed: refs_wpage_seal() ran; the page accepts no more rows
 * @vkey: version key (refs_wver_key())
 * @pass: header +0x18 (F-BTREE-006), 0 unless the caller sets it
 * @clock: header +0x10
 * @self: the page's own LCNs, also the LCNs of @ref
 * @ihdr: offset of the index header in the page
 * @kend: offset of the end of the key index: the page's end, except on a 1.x
 *	root (struct refs_wpage_form_v1x)
 * @own: refs_wpage_args.own, written behind @kend at seal
 * @rows_end: offset of the end of the row area, from the index header
 * @prev_row: offset of the previous row, from the index header, 0 for none
 * @nrows: rows added
 * @cmp: key order, or NULL
 * @cmp_ctx: its context
 * @ref: the reference to the page, set by refs_wpage_seal(): CRC-64 of
 *	the whole page
 */
struct refs_wpage {
	u8 *data;
	u32 size;
	u32 nclusters;
	u64 table_id;
	u8 level;
	u8 node_flags;
	bool root;
	bool real_addr;
	bool keyed;
	bool compact_ok;
	bool delta;
	bool sealed;
	u64 base_key;
	u8 vkey;
	u64 pass;
	u64 clock;
	u64 self[REFS_REF_LCNS];
	u32 ihdr;
	u32 kend;
	const struct refs_w1x_own *own;
	u32 rows_end;
	u32 prev_row;
	u32 nrows;
	refs_key_cmp cmp;
	const void *cmp_ctx;
	struct refs_pageref ref;
};

bool refs_wpage_table_real(u64 table_id);
u8 refs_wpage_schema_flags(u32 schema);
bool refs_wpage_schema_keyed(u32 schema);
bool refs_wpage_leaf_keyed(u8 vkey, u32 schema);
const struct refs_wpage_form_v1x *refs_wpage_form_v1x(u32 schema);
u32 refs_wpage_ihdr_size(u8 vkey);
u32 refs_wpage_ref_size(u8 vkey);
u32 refs_wpage_row_size(u16 key_len, u32 val_len);
u32 refs_wpage_keyed_row_size(u32 val_len);
int refs_wpage_init(struct refs_wpage *pg, const struct refs_wpage_args *a);
int refs_wpage_add_row(struct refs_wpage *pg, const struct refs_row *row);
int refs_wpage_add_row_inkey(struct refs_wpage *pg, const struct refs_row *row);
u32 refs_wpage_room(const struct refs_wpage *pg);
int refs_wpage_seal(struct refs_wpage *pg);
void refs_wpage_free(struct refs_wpage *pg);

#endif /* REFS_WPAGE_H */
