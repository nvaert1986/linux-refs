// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtree.c - the B+ tree writer's tree handle and its root counters
 * (spec 032 T014).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Writer choices, not format facts:
 *  - the counters are exact: the 3.4 stream tables and global root 11
 *    (table 0x0F) that Windows leaves one above the leaf rows
 *    (F-BTREE-024) are counted again when the handle is opened, so the
 *    first root the writer makes holds the true counts; other tables are
 *    trusted (exact on every image, F-BTREE-023, F-BTREE-024);
 *  - refs_wtree_recount() counts with the reader's page functions, never
 *    with the counters it checks, and bounds the walk by the depth limit of
 *    the reader and by the number of pages the volume holds.
 */
#include "refs_format.h"
#include "refs_util.h"
#include "refs_wbulk.h"
#include "refs_wtree.h"
#include "refs_wver.h"

/* Stream tables and table 0x0F can hold a count above their rows */
#define REFS_WTREE_SCHEMA_STREAM1	0x1A0
#define REFS_WTREE_SCHEMA_STREAM2	0x200
#define REFS_WTREE_TID_GLOBAL11		0x0F

/*
 * The most bytes an embedded root may take when its row's key is not named:
 * the fixed size of the schema on 3.4 and 3.7 (F-WR-095),
 * REFS_WTREE_EMB_314_STREAM_MAX for a 3.14 stream table (F-WR-118),
 * REFS_WTREE_EMB_314_MAX for the other 3.14 roots; 0 for a schema without
 * a size rule
 */
static u32 emb_cap(u8 vkey, u32 schema)
{
	u32 size;

	if (refs_wver_rf1x(vkey))
		return refs_wbulk_emb_size_v1x(schema);
	if (vkey == 14 && (schema == REFS_WTREE_SCHEMA_STREAM1 ||
			   schema == REFS_WTREE_SCHEMA_STREAM2))
		return refs_wbulk_emb_size(vkey, schema, 0, &size) ? 0 :
		       REFS_WTREE_EMB_314_STREAM_MAX;
	if (vkey == 14)
		return refs_wbulk_emb_size(vkey, schema, 0, &size) ? 0 :
		       REFS_WTREE_EMB_314_MAX;
	return refs_wbulk_emb_size(vkey, schema, 0, &size) ? 0 : size;
}

/*
 * 3.1 and 3.2 (F-WR-087, F-WR-131): a 0x110/0x170 record keeps its rows
 * in leaf pages (REFS_WTREE_EMB_LEAF); a 0x120 stream table's root has the
 * forms of REFS_WTREE_EMB_S31
 */
static void rf31_rules(struct refs_wtree *wt, u32 schema)
{
	if (!wt->t->emb || !refs_wver_rf31(refs_wver_key(wt->t->pc->v)))
		return;
	if (schema == REFS_SCHEMA_FILE_31 || schema == REFS_SCHEMA_DIRREC_31)
		wt->flags |= REFS_WTREE_EMB_LEAF;
	else if (schema == REFS_SCHEMA_STREAM_120)
		wt->flags |= REFS_WTREE_EMB_S31;
}

/* 3.14 roots fit to size (schema flag 0x1000, F-WR-114 part 2) */
static bool fit_schema(u32 schema)
{
	return schema == REFS_SCHEMA_FILE_314 ||
	       schema == REFS_SCHEMA_DIRREC_314 ||
	       schema == REFS_SCHEMA_STREAM_200;
}

/**
 * refs_wtree_emb_cap() - the most bytes an embedded root may take
 * @v: the volume
 * @schema: the root's schema
 * @klen: the length of the key of the row that holds the root in its
 *	parent table, the 8-byte prefix of F-REC-027 included where that
 *	table's keys carry one; 0 when the caller does not know it
 *
 * A 3.14 root fit to size (file and directory records, the 0x200 stream
 * table) grows in place in steps of 8 while its size stays at most a
 * quarter of the metadata page size, rounded down to 8, minus @klen
 * (F-WR-114 part 2, D; V for 3,824 bytes). The rule is applied at 16 KiB
 * pages (4 KiB clusters) only: at 64 KiB pages it is H (not seen in the
 * lab), and there, as without @klen, the fixed limits of before stay.
 *
 * Return: the limit, a multiple of 8; 0 when the schema has no size rule
 * or the key leaves no room.
 */
u32 refs_wtree_emb_cap(const struct refs_vbr *v, u32 schema, u32 klen)
{
	u32 quarter;

	if (refs_wver_key(v) != 14 || !fit_schema(schema) || !klen ||
	    (u64)v->cluster_size * v->clusters_per_page != REFS_WTREE_FIT_PAGE)
		return emb_cap(refs_wver_key(v), schema);
	quarter = (REFS_WTREE_FIT_PAGE / 4) & ~7U;
	if (klen >= quarter)
		return 0;
	return (quarter - klen) & ~7U;
}

/**
 * refs_wtree_emb_key() - set the room of an embedded root by its row's key
 * @wt: the handle, from refs_wtree_open() on an embedded root
 * @klen: as for refs_wtree_emb_cap()
 *
 * Call before the first edit. Sets @wt->emb_cap; a handle on a tree of
 * pages, or on a schema without a size rule, is left as it is.
 */
void refs_wtree_emb_key(struct refs_wtree *wt, u32 klen)
{
	if (wt->t && wt->t->emb && wt->emb_cap)
		wt->emb_cap = refs_wtree_emb_cap(wt->t->pc->v, wt->schema,
						 klen);
}

/**
 * refs_wtree_open() - open a tree for the writer
 * @wt: the handle; overwritten
 * @t: the reader's view of the tree; it must outlive the handle
 * @pol: the version's policy
 *
 * Reads the root and takes its two counters as the starting point of the
 * deltas, except for the tables whose counters Windows leaves one too high
 * (stream tables, global root 11; F-BTREE-024), the embedded roots of 1.x,
 * which say 0 at level 0, and the object table of 1.x, whose rows Windows
 * leaves too low, below zero too (F-V1X-045 (b)): those are counted again by
 * walking the tree, so that the writer writes exact counts (FR-005). A
 * transaction opens that object table by refs_wobj_tree_open(), which keeps
 * the count.
 * For a root embedded in a row value the room the value may take is set
 * (@wt->emb_cap). Release with refs_wtree_close().
 *
 * Return: 0, or the reader's error for the root page.
 */
int refs_wtree_open(struct refs_wtree *wt, const struct refs_tree *t,
		    const struct refs_wpolicy *pol)
{
	struct refs_page *pg = NULL;
	int ret;

	if (!wt || !t || !pol || !t->pc)
		return -EINVAL;
	memset(wt, 0, sizeof(*wt));
	ret = refs_tree_root(t, &pg);
	if (ret)
		return ret;
	wt->t = t;
	wt->pol = pol;
	wt->schema = pg->schema;
	if (!t->emb)
		wt->root = *t->root;
	else
		wt->emb_cap = emb_cap(refs_wver_key(t->pc->v), pg->schema);
	rf31_rules(wt, pg->schema);
	wt->pages_below = pg->pages_below;
	wt->tree_rows = pg->tree_rows;
	if (pg->schema == REFS_WTREE_SCHEMA_STREAM1 ||
	    pg->schema == REFS_WTREE_SCHEMA_STREAM2 ||
	    pg->schema == REFS_SCHEMA_STREAM_120 ||
	    ((t->emb || t->table_id == REFS_TID_OBJECT) &&
	     refs_wver_rf1x(refs_wver_key(t->pc->v))) ||
	    t->table_id == REFS_WTREE_TID_GLOBAL11)
		ret = refs_wtree_recount(t, &wt->pages_below, &wt->tree_rows);
	refs_page_put(pg);
	return ret;
}

/**
 * refs_wtree_open_counted() - refs_wtree_open() with the counters given
 * @wt: the handle
 * @t: the tree
 * @pol: the version's rules
 * @pages_below: pages below the root (F-BTREE-023)
 * @tree_rows: leaf rows (F-BTREE-024)
 *
 * For a caller that counted the tree itself through a transaction whose
 * pages the reader cannot see yet (the log replay, spec 041): a stream
 * table that an earlier edit of the same transaction made multi-level.
 *
 * Return: 0, or the reader's error for the root.
 */
int refs_wtree_open_counted(struct refs_wtree *wt, const struct refs_tree *t,
			    const struct refs_wpolicy *pol, u64 pages_below,
			    u64 tree_rows)
{
	struct refs_page *pg = NULL;
	int ret;

	if (!wt || !t || !pol || !t->pc)
		return -EINVAL;
	memset(wt, 0, sizeof(*wt));
	ret = refs_tree_root(t, &pg);
	if (ret)
		return ret;
	wt->t = t;
	wt->pol = pol;
	wt->schema = pg->schema;
	if (!t->emb)
		wt->root = *t->root;
	else
		wt->emb_cap = emb_cap(refs_wver_key(t->pc->v), pg->schema);
	rf31_rules(wt, pg->schema);
	wt->pages_below = pages_below;
	wt->tree_rows = tree_rows;
	refs_page_put(pg);
	return 0;
}

/**
 * refs_wtree_close() - free what the handle owns
 * @wt: the handle, or NULL
 *
 * The embedded value of the last edit (@wt->emb); a tree of pages owns
 * nothing. The handle may be opened again.
 */
void refs_wtree_close(struct refs_wtree *wt)
{
	if (!wt)
		return;
	refs_free(wt->emb);
	wt->emb = NULL;
	wt->emb_len = 0;
}

static int bump(u64 *v, s64 delta)
{
	if (delta < 0) {
		if (-(u64)delta > *v)
			return -EINVAL;
		*v -= -(u64)delta;
	} else {
		if (*v + (u64)delta < *v)
			return -EINVAL;
		*v += (u64)delta;
	}
	return 0;
}

/**
 * refs_wtree_pages() - change the count of pages below the root
 * @wt: the tree
 * @delta: +1 or +2 for a split, -1 for a freed page, and so on
 *
 * Return: 0, or -EINVAL when the count would go below zero (nothing
 * changes).
 */
int refs_wtree_pages(struct refs_wtree *wt, s64 delta)
{
	return bump(&wt->pages_below, delta);
}

/**
 * refs_wtree_rows() - change the count of leaf rows
 * @wt: the tree
 * @delta: +1 for an insert, -1 for a delete
 *
 * Return: 0, or -EINVAL when the count would go below zero (nothing
 * changes).
 */
int refs_wtree_rows(struct refs_wtree *wt, s64 delta)
{
	return bump(&wt->tree_rows, delta);
}

/* Counts the pages and leaf rows under @pg, which is at level @pg->level */
static int count_below(const struct refs_tree *t, const struct refs_page *pg,
		       u32 depth, u64 max_pages, u64 *pages, u64 *rows)
{
	u32 i, cpp = t->pc->v->clusters_per_page;
	u32 rlen = refs_wpage_ref_size(refs_wver_key(t->pc->v));
	int ret = 0;

	if (!pg->level) {
		*rows += pg->nrows;
		return 0;
	}
	if (depth >= REFS_MAX_DEPTH)
		return -REFS_EFSCORRUPTED;
	for (i = 0; i < pg->nrows && !ret; i++) {
		struct refs_pageref ref;
		struct refs_page *child;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		ret = refs_pageref_parse(row.val, row.val_len, rlen, cpp, &ref);
		if (ret)
			return ret;
		if (++*pages > max_pages)
			return -REFS_EFSCORRUPTED;
		ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id,
				     refs_tree_page_flags(t), &child);
		if (ret)
			return ret;
		if (child->level != pg->level - 1)
			ret = -REFS_EFSCORRUPTED;
		else
			ret = count_below(t, child, depth + 1, max_pages, pages,
					  rows);
		refs_page_put(child);
	}
	return ret;
}

/**
 * refs_wtree_recount() - count a tree's pages and leaf rows again
 * @t: the tree, with the root to count from
 * @pages_below: set to the pages below the root: the pages of the tree
 *	less one, or for an embedded root all of its pages
 * @tree_rows: set to the leaf rows of the whole tree
 *
 * Walks every page with the reader's page functions and does not look at
 * the counters of the index root, so it also counts a tree whose counters
 * are wrong.
 *
 * Return: 0, or the reader's error (-REFS_EFSCORRUPTED for a tree that
 * is deeper than the limit or holds more pages than the volume).
 */
int refs_wtree_recount(const struct refs_tree *t, u64 *pages_below,
		       u64 *tree_rows)
{
	const struct refs_vbr *v = t->pc->v;
	struct refs_page *root = NULL;
	u64 pages = 0, rows = 0, max;
	int ret;

	ret = refs_tree_root(t, &root);
	if (ret)
		return ret;
	/* a page of 1.x is a block of its own (F-V1X-004) */
	max = refs_wver_rf1x(refs_wver_key(v)) ? v->v1x_blocks :
	      v->clusters / v->clusters_per_page;
	ret = count_below(t, root, 0, max, &pages, &rows);
	refs_page_put(root);
	if (ret)
		return ret;
	*pages_below = pages;
	*tree_rows = rows;
	return 0;
}

/**
 * refs_wtree_check() - the handle's counters against the tree
 * @wt: the tree, after an edit
 *
 * The counters kept by deltas, and the ones in the current root page (when
 * it is written), must both equal a recount (FR-005): exact, not an upper
 * bound. Only the rows of 1.x's object table are not compared with a root page
 * no edit wrote: Windows leaves them too low there (F-V1X-045 (b)).
 *
 * Return: 0, -REFS_EFSCORRUPTED when a counter is off, or the error of
 * the recount.
 */
int refs_wtree_check(const struct refs_wtree *wt)
{
	struct refs_tree t = *wt->t;
	struct refs_page *root = NULL;
	u64 pages, rows;
	int ret;

	if (!t.emb) {
		t.root = &wt->root;
	} else if (wt->emb) {
		/* the value the last edit made */
		t.emb = wt->emb;
		t.emb_len = wt->emb_len;
	}
	ret = refs_wtree_recount(&t, &pages, &rows);
	if (ret)
		return ret;
	if (pages != wt->pages_below || rows != wt->tree_rows)
		return -REFS_EFSCORRUPTED;
	ret = refs_tree_root(&t, &root);
	if (ret)
		return ret;
	/* a 1.x root in a row value counts from level 1 on (F-V1X-045 (b)) */
	if (t.emb && !root->level && refs_wver_rf1x(refs_wver_key(t.pc->v)))
		rows = 0;
	if (!wt->root_changed && t.table_id == REFS_TID_OBJECT &&
	    refs_wver_rf1x(refs_wver_key(t.pc->v)))
		rows = root->tree_rows;
	if (root->pages_below != pages || root->tree_rows != rows)
		ret = -REFS_EFSCORRUPTED;
	refs_page_put(root);
	return ret;
}
