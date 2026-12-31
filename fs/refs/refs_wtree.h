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

struct refs_vbr;
struct refs_wtx;
struct refs_wtx_own;

/* Flag of struct refs_wtree: 3.14 updates that grow a row split at 50 % (D) */
#define REFS_WTREE_3_14_UPDATE_SPLIT	0x1
/*
 * Flag of struct refs_wtree: a trial edit before any change; a 3.14
 * embedded root that would move its rows to a page answers -EFBIG instead
 * (nothing is put)
 */
#define REFS_WTREE_EMB_TRY		0x2
/*
 * Flag of struct refs_wtree, set by refs_wtree_open() on 3.1 and 3.2 for a
 * 0x110 or 0x170 record: its rows always live in leaf pages below the
 * embedded root, never in the root itself (F-WR-087 "Record header words
 * and growth": +0x18 = 0 never seen, V). F-WR-131 W-3a (V): the root
 * holds one row over one leaf, then two (the left leaf's last key, then
 * an empty key), and from the third leaf on one row over one index page;
 * a leaf splits by bytes (refs_wsplit_half_old()). F-WR-132 (b) (V): when
 * that index page splits the tree grows a level, a root of one row over
 * one level-2 index page over the level-1 index pages (an index page
 * splits by bytes too, refs_wsplit_half_index()); a level-2 page that
 * would split (a level 4 root, H) is refused with -EOPNOTSUPP
 */
#define REFS_WTREE_EMB_LEAF		0x4
/*
 * Flag of struct refs_wtree, set by refs_wtree_open() on 3.1 and 3.2 for a
 * 0x120 stream table root: at most 5 extent rows at level 0, then one row
 * over one leaf, and from the first leaf split on one row over one index
 * page (F-WR-131 W-3b, V); an index page that would split is refused
 */
#define REFS_WTREE_EMB_S31		0x8
/* 3.1 and 3.2: the most extent rows a 0x120 root holds (F-WR-131 W-3b) */
#define REFS_WTREE_ROOT_MAX_S31		5
/*
 * 3.14: the largest record the writer grows in place when the key of its
 * row in the parent is not named (refs_wtree_emb_key()): 3,344 bytes, the
 * largest single-level record observed before the size rule was known.
 * With the key named, refs_wtree_emb_cap() gives the rule of F-WR-114
 * part 2 (a quarter of the metadata page minus the key: 4,096 less the key
 * at 16 KiB pages). Past the limit the rows move to one page below a
 * one-row root, as on 3.4 and 3.7 (F-WR-118, F-WR-122; Windows' exact
 * moment of the split is H), and a reader takes any split point
 * (F-WR-050)
 */
#define REFS_WTREE_EMB_314_MAX		3344
/* The metadata page size the 3.14 size rule is known for (F-WR-114 part 2) */
#define REFS_WTREE_FIT_PAGE		16384
/*
 * 3.14: the largest stream table root, at level 0 (138 extent rows in 4,040
 * bytes; the 139th row moves all rows to one leaf) and with children (46
 * children in 4,024 bytes; the 47th moves them to an inner page), F-WR-118.
 * The bulk builder and the tree writer use the same limit, so a one-level
 * table the bulk builder wrote is a root the tree writer can edit.
 */
#define REFS_WTREE_EMB_314_STREAM_MAX	4040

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
 * @flags: REFS_WTREE_3_14_UPDATE_SPLIT, REFS_WTREE_EMB_TRY, set by the
 *	caller, default off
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
 * @emb_cap: for a tree whose root is embedded in a row value (@t->emb,
 *	F-REC-002): the most bytes the value may take, a multiple of 8;
 *	refs_wtree_open() sets the version's rule (the fixed size on 1.x, 3.4
 *	and 3.7, F-WR-095; REFS_WTREE_EMB_314_MAX on 3.14), refs_wtree_emb_key()
 *	the 3.14 rule by the key of the root's row (F-WR-114 part 2), the
 *	caller may lower it to the room its record has; 0 when the schema has
 *	no size rule (edits are then refused)
 * @emb: the embedded value the last edit made (owned, freed by
 *	refs_wtree_close()); NULL until an edit; the next edit starts from it;
 *	the caller puts it into its row when @root_changed is set
 * @emb_len: its length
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
	u32 emb_cap;
	u8 *emb;
	u32 emb_len;
};

int refs_wtree_open(struct refs_wtree *wt, const struct refs_tree *t,
		    const struct refs_wpolicy *pol);
int refs_wtree_open_counted(struct refs_wtree *wt, const struct refs_tree *t,
			    const struct refs_wpolicy *pol, u64 pages_below,
			    u64 tree_rows);
void refs_wtree_close(struct refs_wtree *wt);
u32 refs_wtree_emb_cap(const struct refs_vbr *v, u32 schema, u32 klen);
void refs_wtree_emb_key(struct refs_wtree *wt, u32 klen);
int refs_wtree_pages(struct refs_wtree *wt, s64 delta);
int refs_wtree_rows(struct refs_wtree *wt, s64 delta);
int refs_wtree_recount(const struct refs_tree *t, u64 *pages_below,
		       u64 *tree_rows);
int refs_wtree_check(const struct refs_wtree *wt);
int refs_wtree_insert(struct refs_wtree *wt, const u8 *key, u16 klen,
		      const u8 *val, u32 vlen, u16 flags);
int refs_wtree_update(struct refs_wtree *wt, const u8 *key, u16 klen,
		      const u8 *val, u32 vlen, u16 flags);
int refs_wtree_update_key(struct refs_wtree *wt, const u8 *key, u16 klen,
			  const u8 *val, u32 vlen, u16 flags);
int refs_wtree_delete(struct refs_wtree *wt, const u8 *key, u16 klen);
int refs_wtree_shrink(struct refs_wtree *wt);

/**
 * struct refs_wtree_tx - what the edits of a tree need of a transaction
 * @tx: the write transaction (spec 030)
 * @table_id: the table the tree is (F-BTREE-008); set by refs_wtree_attach()
 * @own: 1.x: in whose clusters the tree's pages lie; NULL on 3.x and for an
 *	allocator table
 */
struct refs_wtree_tx {
	struct refs_wtx *tx;
	u64 table_id;
	struct refs_wtx_own *own;
};

/*
 * Pages one trial edit may write by default (a record and its leaf, a
 * split's parts); a caller may allow more (@max of struct refs_wtree_dry)
 */
#define REFS_WTREE_DRY_MAX	16

/*
 * Pages of a stream table a trial may write for one change: the 64
 * metadata pages the drivers allow one change (037 FR-015,
 * WSESS_META_PAGES in refs_wsess.c) less 16 for the record's path, the
 * object table, the allocator and the change journal. Our own bound: an
 * edit past it is refused before the first change.
 */
#define REFS_WTREE_DRY_STREAM_MAX	48

/**
 * struct refs_wtree_dry - the pages of a trial edit (refs_wtree_attach_dry())
 * @base: the transaction it reads through
 * @node: the pages the trial wrote (grows as needed)
 * @ref: their stand-in places
 * @n: their number
 * @cap: room in @node and @ref
 * @max: most pages the trial may write, 0 for REFS_WTREE_DRY_MAX; past it
 *	the trial answers -EOPNOTSUPP
 */
struct refs_wtree_dry {
	struct refs_wtree_tx base;
	struct refs_wnode *node;
	struct refs_pageref *ref;
	u32 n;
	u32 cap;
	u32 max;
};

extern const struct refs_wtree_ops refs_wtree_tx_ops;
extern const struct refs_wtree_ops refs_wtree_dry_ops;

int refs_wtree_attach(struct refs_wtree *wt, struct refs_wtree_tx *ctx,
		      struct refs_wtx *tx);
int refs_wtree_attach_own(struct refs_wtree *wt, struct refs_wtree_tx *ctx,
			  struct refs_wtx *tx, struct refs_wtx_own *own);
int refs_wtree_attach_dry(struct refs_wtree *wt, struct refs_wtree_dry *ctx,
			  struct refs_wtx *tx);
void refs_wtree_dry_release(struct refs_wtree_dry *ctx);
int refs_wtree_store_obj(struct refs_wtree *wt, u64 obj_id);
int refs_wtree_store_root(struct refs_wtree *wt, unsigned int idx);

#endif /* REFS_WTREE_H */
