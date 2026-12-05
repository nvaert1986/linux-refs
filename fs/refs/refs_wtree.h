/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wtree.h - the B+ tree writer's handle on one tree (spec 032 layer 2):
 * the reader's view of the tree, the version's policy, the root and the root
 * counters, which are kept exact by deltas (FR-005, F-BTREE-023,
 * F-BTREE-024), and the edit functions: insert, update and delete of one
 * row with splits, new roots, merges and shrinking (spec 032 part C,
 * refs_wedit.c).
 *
 * The edits work on nodes and reach pages only through struct
 * refs_wtree_ops: the write transaction of spec 030 implements it (spec 032
 * part E), the tests use a page store in memory.
 */
#ifndef REFS_WTREE_H
#define REFS_WTREE_H

#include "refs_btree.h"
#include "refs_wnode.h"
#include "refs_wpolicy.h"

struct refs_wtx;

/* Flag of struct refs_wtree: 3.14 updates that grow a row split at 50 % (D) */
#define REFS_WTREE_3_14_UPDATE_SPLIT	0x1

/**
 * struct refs_wtree_ops - how the edits reach the pages
 * @load: read a page of the tree, a page changed earlier in the same
 *	transaction included, and check it as refs_page_read() does; NULL
 *	reads through the tree's page context (the reader, no dirty set).
 *	@flags are the flags refs_page_read() takes (REFS_PAGE_ROOT for the
 *	root page). Release the page with refs_page_put().
 * @put: write a node as a copy-on-write page (spec 030 FR-006): take a
 *	place, build the page from the node's rows, remember @old as freed
 *	(NULL for a page that is new), and return the reference the parent
 *	row names. A root node carries the counters to write
 *	(@n->pages_below, @n->tree_rows).
 * @free: give the place of a page that is no longer part of the tree back
 *	(an emptied or merged page, a page absorbed into the root)
 *
 * Every call may fail; after a failure of @put or @free during an edit the
 * transaction is failed (the edit stops half done and the handle refuses
 * further edits), as spec 030 and 031 ask: the tree on the device stays
 * the old one.
 */
struct refs_wtree_ops {
	int (*load)(void *ctx, const struct refs_tree *t,
		    const struct refs_pageref *ref, unsigned int flags,
		    struct refs_page **pg);
	int (*put)(void *ctx, const struct refs_wnode *n,
		   const struct refs_pageref *old, struct refs_pageref *out);
	int (*free)(void *ctx, const struct refs_pageref *old);
};

/**
 * struct refs_wtree - a tree being edited
 * @tx: the write transaction of spec 030 the edits go through; NULL until
 *	the transaction layer exists
 * @ops: how the edits reach the pages; set by the caller after
 *	refs_wtree_open()
 * @ops_ctx: passed to @ops
 * @upcase: the volume's upcase table, for the separators of the names of a
 *	directory table (refs_wsep_name()); NULL compares raw units
 * @flags: REFS_WTREE_3_14_UPDATE_SPLIT, set by the caller, default off
 * @schema: schema ID of the table, from the root
 * @failed: an edit stopped half done after it had changed pages; every
 *	further edit returns -EIO
 * @t: the reader's view of the tree: device, geometry, table ID, key order,
 *	and the root as it was when the handle was opened
 * @pol: the version's rules
 * @root: the current root page; the same as @t->root until an edit makes a
 *	new one (not used for an embedded root)
 * @root_changed: an edit wrote a new root page (every edit does: the root
 *	is copied like any page, and it also moves when it splits or shrinks):
 *	the caller stores @root where the root reference lives
 * @pages_below: pages in the tree minus one (F-BTREE-023); for an embedded
 *	root the pages below it
 * @tree_rows: leaf rows in the whole tree (F-BTREE-024)
 */
struct refs_wtree {
	struct refs_wtx *tx;
	const struct refs_wtree_ops *ops;
	void *ops_ctx;
	const u16 *upcase;
	unsigned int flags;
	u32 schema;
	bool failed;
	const struct refs_tree *t;
	const struct refs_wpolicy *pol;
	struct refs_pageref root;
	bool root_changed;
	u64 pages_below;
	u64 tree_rows;
};

int refs_wtree_open(struct refs_wtree *wt, const struct refs_tree *t,
		    const struct refs_wpolicy *pol);
int refs_wtree_pages(struct refs_wtree *wt, s64 delta);
int refs_wtree_rows(struct refs_wtree *wt, s64 delta);
int refs_wtree_recount(const struct refs_tree *t, u64 *pages_below,
		       u64 *tree_rows);
int refs_wtree_check(const struct refs_wtree *wt);
int refs_wtree_insert(struct refs_wtree *wt, const u8 *key, u16 klen,
		      const u8 *val, u32 vlen, u16 flags);
int refs_wtree_update(struct refs_wtree *wt, const u8 *key, u16 klen,
		      const u8 *val, u32 vlen, u16 flags);
int refs_wtree_delete(struct refs_wtree *wt, const u8 *key, u16 klen);
int refs_wtree_shrink(struct refs_wtree *wt);

/**
 * struct refs_wtree_tx - what the edits of a tree need of a transaction
 * @tx: the write transaction (spec 030)
 * @table_id: the table the tree is (F-BTREE-008); set by refs_wtree_attach()
 */
struct refs_wtree_tx {
	struct refs_wtx *tx;
	u64 table_id;
};

extern const struct refs_wtree_ops refs_wtree_tx_ops;

int refs_wtree_attach(struct refs_wtree *wt, struct refs_wtree_tx *ctx,
		      struct refs_wtx *tx);
int refs_wtree_store_obj(struct refs_wtree *wt, u64 obj_id);
int refs_wtree_store_root(struct refs_wtree *wt, unsigned int idx);

#endif /* REFS_WTREE_H */
