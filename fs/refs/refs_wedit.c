// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wedit.c - insert, update and delete of one row in a B+ tree (spec
 * 032 part C): the path to the leaf, the edit of the leaf's node, splits,
 * new roots, merges, freeing of emptied pages and shrinking of the root,
 * with the root counters kept exact.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * How an edit runs: the nodes of the path are loaded (every page checked
 * against the separators above it, as the reader's walk does), the leaf's
 * node is changed in memory, and each level is then written bottom up as a
 * copy-on-write page (struct refs_wtree_ops). A level hands an edit to its
 * parent: the parent's rows [first, first + cnt) become k rows, one per
 * page the level now consists of (k = 1 for a changed page, 2 or 3 for a
 * split, 1 for two merged pages, 0 for an emptied page). The last of the
 * replaced rows gives its key and its row flag 0x2 to the last of the new
 * rows, so the rule for the last row of a node (F-BTREE-046, F-BTREE-061)
 * holds without any other repair.
 *
 * Facts followed (docs/format/write-side.md F-WR-050, F-WR-073,
 * docs/format/btree.md F-BTREE-023, F-BTREE-024, F-BTREE-046,
 * F-BTREE-061, F-BTREE-062):
 *  - D, the split share and formula (refs_wsplit_point(), policy table);
 *  - V, separators between leaves (refs_wsep_key()), the last row of an
 *    inner node, exact counters, a root over one leaf in an emptied table
 *    (Q-095), 3.14 merges of leaves with more than 24 % free (D) when both
 *    fit one page, no merges on 3.4 and 3.7.
 *
 * Writer choices, not format facts:
 *  - every page the writer rewrites comes out without dead rows (FR-006),
 *    because a node holds live rows only;
 *  - the separator between two halves of an inner node is the key of the
 *    left half's last row, which becomes that half's last row (flag 0x2)
 *    with the same key: the tightest separator and no cut, as the facts
 *    name no shortening of inner keys;
 *  - the split of a root makes two plain nodes and a new root with the
 *    same table-specific area and volume value; the share of the split is
 *    that of the root's own space, which is smaller than a page's;
 *  - a leaf that cannot be split in two pages (the new row is big and sits
 *    between big rows) is split in three: the rows before the new row, the
 *    new row alone, the rows after it; every page of the old tree held
 *    the other rows together, and a row fits a page alone (-E2BIG at the
 *    start otherwise);
 *  - on 1.x the separator between two leaves is the left one's whole last
 *    key, and a new name that equals a separator but for case takes its place
 *    (name_sep(); F-V1X-057, H: computed, not tried on Windows);
 *  - merges look at the neighbours under the same parent only, the right
 *    one first, then the left one (the facts do not say); the free share
 *    is measured against the capacity of an empty page;
 *  - the last leaf of the root in an emptied table stays, with no rows,
 *    when the policy keeps the root (REFS_WPOL_EMPTY_KEEP_ROOT): it is the
 *    one empty leaf below a root, in a tree where every other level has
 *    one page. A root over many levels keeps its levels. The policy
 *    REFS_WPOL_EMPTY_COLLAPSE frees every page and leaves a root leaf
 *    with no rows, and also shrinks a root over one child whose rows fit
 *    the root page;
 *  - an update that does not fit its page is a remove and an insert, the
 *    stored key kept as it is (the caller's key may differ in case only);
 *  - after a failed call that had already changed pages the handle refuses
 *    further edits (-EIO): the transaction fails as a whole (spec 030);
 *  - a root embedded in a row value (a record, a stream table, F-REC-002)
 *    is edited as a root node with the value's room (@wt->emb_cap); the
 *    new value goes to @wt->emb for the caller's row instead of a page. A
 *    root that no longer fits its value turns into an inner root over one
 *    page that takes all its rows (the one-row root of F-WR-054: an empty
 *    key with flag 0x2 naming one page): 3.4 and 3.7 records and stream
 *    tables keep their fixed size and become multi-level (F-WR-095,
 *    F-WR-114 part 2); on 3.14 when the value would grow past its room:
 *    the size rule of F-WR-114 part 2 for the key of its row
 *    (refs_wtree_emb_key(): a quarter of the 16 KiB page less the key;
 *    F-WR-118's 138 extent rows fit), else REFS_WTREE_EMB_314_MAX (a
 *    stream table: REFS_WTREE_EMB_314_STREAM_MAX), or the caller's room
 *    (F-WR-118, F-WR-122; Windows' exact moment of the split is H);
 *    an embedded root that is already multi-level is edited as a tree on
 *    every version, its root fit to size on 3.14 (F-WR-114 part 2);
 *  - the pages below an embedded root carry the table ID of the tree
 *    (@t->table_id, the holding table, F-REC-008);
 *  - leaves with compact rows (F-BTREE-049) are refused: the writer only
 *    writes plain rows and does not convert compact ones.
 *
 * ReFS 1.x (spec 057 FR-018, FR-052): a record and a stream table keep the
 * length of their value and grow into pages the same way (F-V1X-045); a
 * stream table of a second leaf, a record of level 2 and any tree of that
 * kind found on the volume are refused with -EFBIG before a page is put.
 *
 * Stream tables (schemas 0x1A0 and 0x200) take the shapes of F-WR-118
 * (V for the counts of appends in VCN order on 3.4, 3.7 and 3.14):
 *  - a leaf splits at 50 % (REFS_WSPLIT_STREAM_PCT: 248 of 580 extent rows
 *    stay left, D for the formula, H for the share as the rule), also
 *    for inserts in other orders and updates (no fact for those);
 *  - the separator is the last VCN the left page covers (refs_wsep_key());
 *    a run inserted into a leaf that is not the last and ending behind the
 *    separator above it raises that separator to its last VCN, in the
 *    inner row and in the last rows below it that carry it (writer
 *    choice: F-WR-118 measured appends only, and F-BTREE-063 needs every
 *    VCN of a run to lead to its leaf);
 *  - key index entries with delta keys (node flag 0x08, F-BTREE-060)
 *    where every delta fits in 16 bits: on 3.4 and 3.7 every leaf that has
 *    a separator on either side (a leaf after its first split; a single
 *    leaf and the root keep 0xFFFF), on 3.14 every leaf and a root at level
 *    0; the base is the VCN of the separator to the page's left, 0 for the
 *    first page. A 3.14 root with two or more children has delta keys with
 *    the base its first separator's VCN less 1 (V for two children, H for
 *    more), the last entry 0xFFFF; inner pages and the 3.4 and 3.7 roots
 *    above leaves stay plain. A page whose base does not equal its left
 *    separator (a separator raised above an untouched right page) is still
 *    valid: base and entries are stored in the page itself.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_upcase.h"
#include "refs_util.h"
#include "refs_wbulk.h"
#include "refs_wconv.h"
#include "refs_wsplit.h"
#include "refs_wtree.h"
#include "refs_wver.h"

/* Most pages a node is cut into: the new row may need a page of its own */
#define WT_MAX_PARTS	3
/* Type of the name rows of a directory table (F-NS-005) */
#define WT_KEY_NAME	0x30

/* One level of the path from the root to a leaf */
struct wt_level {
	struct refs_wnode n;
	struct refs_pageref ref;
	u32 pos;		/* inner: the row taken; leaf: place of the key */
	const u8 *lo;		/* separator below the node's range (borrowed) */
	const u8 *hi;		/* separator above it (borrowed) */
	u16 lolen;
	u16 hilen;
	bool has_lo;
	bool has_hi;
};

/*
 * @store: the pages a node is cut into; here and not on the stack of the
 * functions that cut (a node is large, they are on the kernel stack); only
 * one cut is in use at a time
 */
struct wt_path {
	struct wt_level lv[REFS_MAX_DEPTH];
	struct refs_wnode store[WT_MAX_PARTS];
	u32 depth;
};

/* Where an overfull node is cut: @n cut points, rows before each */
struct wt_cuts {
	u32 n;
	u32 at[WT_MAX_PARTS - 1];
};

/* What a level hands to its parent (see the head of this file) */
struct wt_edit {
	u32 first;
	u32 cnt;
	u32 k;
	struct refs_pageref ref[WT_MAX_PARTS];
	u8 *sep[WT_MAX_PARTS - 1];
	u16 seplen[WT_MAX_PARTS - 1];
};

/* The state of one insert, update, delete or shrink */
struct wt_op {
	struct refs_wtree *wt;
	struct wt_path *p;
	u8 pct;			/* share that stays left in a split */
	s64 pages;		/* change of the pages below the root */
	s64 rows;		/* change of the leaf rows */
	bool touched;		/* a page was put or freed */
	bool keep_empty;	/* the leaf stays when it is emptied */
	bool fold;		/* 3.1/3.2 record delete: W-15 (a) */
	u32 leaf;		/* index of the leaf's level */
	struct wt_edit e;
};

static int op_begin(struct wt_op *op, struct refs_wtree *wt, u8 pct)
{
	if (!wt || !wt->t || !wt->pol || !wt->ops || !wt->ops->put ||
	    !wt->ops->free)
		return -EINVAL;
	if (wt->failed)
		return -EIO;
	/* an embedded root needs the room its value may take */
	if (wt->t->emb && (!wt->emb_cap || wt->emb_cap % 8))
		return -EOPNOTSUPP;
	if (!wt->t->cmp)
		return -EINVAL;
	memset(op, 0, sizeof(*op));
	op->wt = wt;
	op->pct = pct;
	op->p = refs_zalloc(sizeof(*op->p));
	return op->p ? 0 : -ENOMEM;
}

static void edit_clear(struct wt_edit *e)
{
	u32 i;

	for (i = 0; i < WT_MAX_PARTS - 1; i++) {
		refs_free(e->sep[i]);
		e->sep[i] = NULL;
	}
	memset(e, 0, sizeof(*e));
}

/* Leaves the path empty, for another one */
static void path_release(struct wt_path *p)
{
	u32 i;

	for (i = 0; i < p->depth; i++)
		refs_wnode_release(&p->lv[i].n);
	p->depth = 0;
}

static int op_end(struct wt_op *op, int ret)
{
	path_release(op->p);
	edit_clear(&op->e);
	refs_free(op->p);
	if (ret && op->touched)
		op->wt->failed = true;
	return ret;
}

static int op_put(struct wt_op *op, const struct refs_wnode *n,
		  const struct refs_pageref *old, struct refs_pageref *out)
{
	op->touched = true;
	return op->wt->ops->put(op->wt->ops_ctx, n, old, out);
}

static int op_free(struct wt_op *op, const struct refs_pageref *ref)
{
	op->touched = true;
	return op->wt->ops->free(op->wt->ops_ctx, ref);
}

/* Reads a page of the tree into a node: the rows, live ones only */
static int load_node(struct refs_wtree *wt, const struct refs_pageref *ref,
		     bool root, struct refs_wnode *n)
{
	const struct refs_tree *t = wt->t;
	unsigned int fl = (root ? REFS_PAGE_ROOT : 0) | refs_tree_page_flags(t);
	struct refs_page *pg = NULL;
	int ret;

	if (wt->ops->load)
		ret = wt->ops->load(wt->ops_ctx, t, ref, fl, &pg);
	else
		ret = refs_page_read(t->pc, t->cmap, ref, t->table_id, fl, &pg);
	if (ret)
		return ret;
	ret = refs_wnode_load(n, t->pc->v, pg, wt->schema, t->cmp, t->cmp_ctx);
	refs_page_put(pg);
	return ret;
}

static bool is_v1x(const struct refs_wtree *wt)
{
	return refs_wver_rf1x(refs_wver_key(wt->t->pc->v));
}

/* The forms of an embedded 1.x table no fact shows (FR-018, FR-052) */
static int v1x_refused(const char *what)
{
	refs_log_ratelimited(REFS_LOG_WARN,
			     "not supported yet: a 1.x table over one page (%s)",
			     what);
	return -EFBIG;
}

/*
 * A root as found: one leaf below a stream table; below a record leaves, or one
 * inner page with the leaves (F-V1X-045 (c))
 */
static int v1x_root_ok(const struct refs_wtree *wt, const struct refs_wnode *n)
{
	bool stream = wt->schema == REFS_SCHEMA_STREAM_120;

	if (n->level > (stream ? 1 : 2))
		return v1x_refused("too many levels, OQ-32");
	if (n->nrows != 1 && n->level == (stream ? 1 : 2))
		return v1x_refused(stream ? "stream table of several leaves" :
				   "record of several inner pages, OQ-32");
	return 0;
}

/*
 * Reads the embedded root (the value the last edit made, or the tree's own)
 * into a root node whose room is the value's limit (@wt->emb_cap)
 */
static int load_emb(struct refs_wtree *wt, struct refs_wnode *n)
{
	const struct refs_tree *t = wt->t;
	const u8 *val = wt->emb ? wt->emb : t->emb;
	u32 len = wt->emb ? wt->emb_len : t->emb_len;
	struct refs_page *pg;
	u32 head;
	int ret;

	pg = refs_zalloc(sizeof(*pg));
	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, val, len, t->table_id,
				 refs_tree_page_flags(t));
	if (!ret)
		ret = refs_wnode_load(n, t->pc->v, pg, wt->schema, t->cmp,
				      t->cmp_ctx);
	refs_page_put(pg);
	if (ret)
		return ret;
	head = REFS_IROOT_MIN_FIXED + n->tsa_len;
	if (wt->emb_cap < head + REFS_WNODE_IHDR ||
	    n->space > wt->emb_cap - head) {
		/* a value larger than the room the caller gave */
		refs_wnode_release(n);
		return -EOPNOTSUPP;
	}
	/* on 1.x the room ends where the key index does (F-V1X-051) */
	if (!is_v1x(wt)) {
		n->space = wt->emb_cap - head;
		return 0;
	}
	ret = v1x_root_ok(wt, n);
	if (ret)
		refs_wnode_release(n);
	return ret;
}

/* The new embedded root: the value for the caller's row (refs_wnode_emit_emb()) */
static int put_emb(struct wt_op *op, const struct refs_wnode *n)
{
	struct refs_wtree *wt = op->wt;
	u8 *buf = refs_zalloc(wt->emb_cap);
	u32 len;
	int ret;

	if (!buf)
		return -ENOMEM;
	op->touched = true;
	ret = refs_wnode_emit_emb(n, buf, wt->emb_cap, &len);
	if (ret) {
		refs_free(buf);
		return ret;
	}
	refs_free(wt->emb);
	wt->emb = buf;
	wt->emb_len = len;
	return 0;
}

/*
 * The keys of a loaded node against the separators above it, as the
 * reader checks them (F-BTREE-056): the first above @lo, the last at or
 * below @hi; the last row of an inner node has an empty key or exactly
 * @hi (F-BTREE-046, F-BTREE-061)
 */
static int check_bounds(const struct refs_wtree *wt,
			const struct wt_level *lv)
{
	const struct refs_tree *t = wt->t;
	const struct refs_wnode *n = &lv->n;
	const struct refs_wrow *r;
	u32 nb = n->nrows;
	int c, ret;

	if (n->level) {
		if (!n->nrows)
			return -REFS_EFSCORRUPTED;
		nb--;
		r = &n->rows[nb];
		if (r->key_len &&
		    (!lv->has_hi || lv->hilen != r->key_len ||
		     memcmp(lv->hi, r->key, r->key_len)))
			return -REFS_EFSCORRUPTED;
	}
	if (!nb)
		return 0;
	if (lv->has_lo) {
		ret = t->cmp(t->cmp_ctx, n->rows[0].key, n->rows[0].key_len,
			     lv->lo, lv->lolen, &c);
		if (ret)
			return ret;
		if (c <= 0)
			return -REFS_EFSCORRUPTED;
	}
	if (lv->has_hi) {
		ret = t->cmp(t->cmp_ctx, n->rows[nb - 1].key,
			     n->rows[nb - 1].key_len, lv->hi, lv->hilen, &c);
		if (ret)
			return ret;
		if (c > 0)
			return -REFS_EFSCORRUPTED;
	}
	return 0;
}

/* The separators around child @i of the node of @par (F-BTREE-056) */
static void child_range(const struct wt_level *par, u32 i,
			struct wt_level *c)
{
	const struct refs_wnode *n = &par->n;
	bool last = i == n->nrows - 1;

	c->has_lo = i > 0 || par->has_lo;
	if (i > 0) {
		c->lo = n->rows[i - 1].key;
		c->lolen = n->rows[i - 1].key_len;
	} else {
		c->lo = par->lo;
		c->lolen = par->lolen;
	}
	c->has_hi = !last || par->has_hi;
	if (!last) {
		c->hi = n->rows[i].key;
		c->hilen = n->rows[i].key_len;
	} else {
		c->hi = par->hi;
		c->hilen = par->hilen;
	}
}

/* The page reference in row @i of an inner node */
static int row_ref(const struct refs_wtree *wt, const struct refs_wnode *n,
		   u32 i, struct refs_pageref *ref)
{
	return refs_pageref_parse(n->rows[i].val, n->rows[i].val_len,
				  refs_wpage_ref_size(refs_wver_key(n->v)),
				  wt->t->pc->v->clusters_per_page, ref);
}

/* A stream table: extent rows, the shapes of F-WR-118 */
static bool stream_table(u32 schema)
{
	return refs_wsep_table_of(schema) == REFS_WSEP_VCN;
}

/* The split share of an edit: 50 % for stream tables, else the policy's */
static u8 split_pct(const struct refs_wtree *wt, u8 pct)
{
	return stream_table(wt->schema) ? REFS_WSPLIT_STREAM_PCT : pct;
}

/* Delta keys with base @base when every delta fits 16 bits (F-BTREE-060) */
static void form_try(struct refs_wnode *n, u64 base)
{
	u32 cnt = n->level ? n->nrows - 1 : n->nrows, i;

	if (!n->nrows || !cnt)
		return;
	for (i = 0; i < cnt; i++) {
		const struct refs_wrow *r = &n->rows[i];

		if (r->key_len < 8 || refs_le64(r->key) - base > 0xFFFF)
			return;
	}
	n->delta = true;
	n->base = base;
}

/*
 * The key index form of a node about to be written (see the head of this
 * file): @lo is the separator to the page's left (NULL for none), @alone
 * a leaf with no separator on either side
 */
static void set_form(struct refs_wnode *n, const u8 *lo, u16 lolen,
		     bool alone)
{
	n->delta = false;
	n->base = 0;
	/* 1.x has no delta keys: the entries are u32 offsets (F-V1X-034) */
	if (!stream_table(n->schema) || refs_wver_rf1x(refs_wver_key(n->v)))
		return;
	if (!n->level) {
		if (refs_wver_key(n->v) == 14 || !alone)
			form_try(n, lo && lolen >= 8 ? refs_le64(lo) : 0);
		return;
	}
	if (refs_wver_key(n->v) != 14 || n->nrows < 2 || n->rows[0].key_len < 8)
		return;
	/*
	 * 3.14 inner nodes: the root and the first inner page of a level
	 * take the first key less one as base, a later inner page the
	 * separator to its left; delta keys only while every delta fits 16
	 * bits, else flags 0x05 (F-FEAT-076 (b), F-FEAT-079 (c), F-WR-118)
	 */
	if (n->root || !lo || lolen < 8)
		form_try(n, refs_le64(n->rows[0].key) - 1);
	else
		form_try(n, refs_le64(lo));
}

/* set_form() of the root */
static void root_form(struct refs_wnode *n)
{
	set_form(n, NULL, 0, true);
}

/*
 * Loads the nodes from the root to the leaf the key belongs to, with the
 * walk's own checks (levels, separators), and finds the key in the leaf
 */
static int descend(struct wt_op *op, const u8 *key, u16 klen, bool *found)
{
	struct refs_wtree *wt = op->wt;
	struct wt_path *p = op->p;
	struct refs_pageref ref = wt->root;
	u32 d, pos;
	int ret;

	for (d = 0;; d++) {
		struct wt_level *lv;

		if (d >= REFS_MAX_DEPTH)
			return -REFS_EFSCORRUPTED;
		lv = &p->lv[d];
		if (d)
			child_range(&p->lv[d - 1], p->lv[d - 1].pos, lv);
		if (!d && wt->t->emb) {
			ret = load_emb(wt, &lv->n);
			memset(&ref, 0, sizeof(ref));
		} else {
			ret = load_node(wt, &ref, !d, &lv->n);
		}
		if (ret)
			return ret;
		lv->ref = ref;
		p->depth = d + 1;
		if (d ? lv->n.level + 1 != p->lv[d - 1].n.level :
			lv->n.level >= REFS_MAX_DEPTH)
			return -REFS_EFSCORRUPTED;
		ret = check_bounds(wt, lv);
		if (ret)
			return ret;
		if (!lv->n.level) {
			ret = refs_wnode_search(&lv->n, key, klen, &pos, found);
			lv->pos = pos;
			op->leaf = d;
			return ret;
		}
		ret = refs_wnode_search(&lv->n, key, klen, &pos, NULL);
		if (ret)
			return ret;
		lv->pos = pos;
		ret = row_ref(wt, &lv->n, pos, &ref);
		if (ret)
			return ret;
	}
}

/* Where an overfull node is cut when nobody said: the policy's share */
static int default_cuts(const struct refs_wnode *n, u8 pct,
			struct wt_cuts *c)
{
	u32 left;
	int ret;

	ret = refs_wsplit_point(n, 0, 0, pct, &left);
	if (ret)
		return ret;
	c->n = 1;
	c->at[0] = left;
	return 0;
}

/*
 * Cuts the rows of @n at @c: the parts are @part[0..c->n]. With @all_new
 * (a root, which does not stay a root) every part is a new plain node in
 * @store, else @part[0] is @n itself with the rows before the first cut
 */
static int cut_node(struct refs_wnode *n, const struct wt_cuts *c,
		    bool all_new, struct refs_wnode *store,
		    struct refs_wnode **part)
{
	u32 np = c->n + 1, first = all_new ? 0 : 1, i;
	int ret;

	for (i = np; i-- > first;) {
		ret = refs_wnode_init(&store[i], n->v, n->table_id, n->schema,
				      n->level, false, NULL, 0, n->cmp,
				      n->cmp_ctx);
		if (ret)
			return ret;
		ret = refs_wnode_move_rows(&store[i], n, i ? c->at[i - 1] : 0);
		if (ret)
			return ret;
		part[i] = &store[i];
	}
	if (!all_new)
		part[0] = n;
	return 0;
}

static void release_parts(struct refs_wnode *store, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		refs_wnode_release(&store[i]);
}

/*
 * The separators between the parts of a cut node, into @e: between two
 * leaves by the table's rule (names cut, on 1.x whole; stream VCN, else the
 * left key);
 * between two inner halves the key of the left half's last row, which
 * then becomes its row 0x2
 */
static int make_seps(struct wt_op *op, struct refs_wnode **part, u32 np,
		     struct wt_edit *e)
{
	const struct refs_wtree *wt = op->wt;
	enum refs_wsep_table kind = wt->pol && wt->pol->range_sep ?
		REFS_WSEP_RANGE : refs_wsep_table_of(wt->schema);
	u32 i;
	int ret;

	/* a cut name can hide a name from Server 2012 (F-V1X-057 (c)) */
	if (kind == REFS_WSEP_DIR && wt->pol && wt->pol->whole_names)
		kind = REFS_WSEP_LAST;
	for (i = 0; i + 1 < np; i++) {
		struct refs_wnode *l = part[i];
		const struct refs_wrow *lr = &l->rows[l->nrows - 1];
		u16 max = lr->key_len > REFS_WSEP_VCN_KEY_LEN ? lr->key_len :
			  REFS_WSEP_VCN_KEY_LEN;

		e->sep[i] = refs_alloc(max);
		if (!e->sep[i])
			return -ENOMEM;
		if (l->level) {
			memcpy(e->sep[i], lr->key, lr->key_len);
			e->seplen[i] = lr->key_len;
			ret = refs_wnode_mark_last(l);
		} else {
			const struct refs_wrow *rr = &part[i + 1]->rows[0];

			ret = refs_wsep_key(kind, wt->upcase, wt->t->cmp,
					    wt->t->cmp_ctx, lr->key,
					    lr->key_len, rr->key, rr->key_len,
					    e->sep[i], max, &e->seplen[i]);
		}
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Gives the last row of an inner node another key, and another page
 * reference when @ref is given (the same reference otherwise)
 */
static int rekey_last(struct refs_wnode *n, const u8 *key, u16 klen,
		      const struct refs_pageref *ref)
{
	u32 rlen = refs_wpage_ref_size(refs_wver_key(n->v));
	u8 val[REFS_REF_ROW_SIZE];
	const struct refs_wrow *r;

	if (!n->nrows)
		return -REFS_EFSCORRUPTED;
	r = &n->rows[n->nrows - 1];
	if (r->val_len != rlen)
		return -REFS_EFSCORRUPTED;
	memcpy(val, r->val, rlen);
	refs_wnode_remove_at(n, n->nrows - 1);
	if (ref)
		return refs_wnode_add_child(n, key, klen, ref, true);
	return refs_wnode_add(n, key, klen, val, rlen,
			      REFS_ROW_FLAG_LAST);
}

/* Gives row @i of an inner node, which is not its last row, another key */
static int rekey_row(struct refs_wnode *n, u32 i, const u8 *key, u16 klen)
{
	u32 rlen = refs_wpage_ref_size(refs_wver_key(n->v));
	u8 val[REFS_REF_ROW_SIZE];
	const struct refs_wrow *r;

	if (i + 1 >= n->nrows)
		return -REFS_EFSCORRUPTED;
	r = &n->rows[i];
	if (r->val_len != rlen || (r->flags & REFS_ROW_FLAG_LAST))
		return -REFS_EFSCORRUPTED;
	memcpy(val, r->val, rlen);
	refs_wnode_remove_at(n, i);
	return refs_wnode_add(n, key, klen, val, rlen, 0);
}

/*
 * Gives the separator above the leaf of the path another key: in the inner
 * row that holds it, and in the last rows of the nodes below that carry it
 * (F-BTREE-061); those nodes are on the path and are written by the edit. The
 * separators around the levels below are read again, as their keys moved.
 */
static int set_hi(struct wt_op *op, const u8 *sep, u16 len)
{
	struct wt_path *p = op->p;
	u32 a, d;
	int ret;

	/* the lowest level whose path row is not its last row holds it */
	for (a = op->leaf; a-- > 0;)
		if (p->lv[a].pos + 1 < p->lv[a].n.nrows)
			break;
	if (a >= op->leaf)
		return -REFS_EFSCORRUPTED;
	ret = rekey_row(&p->lv[a].n, p->lv[a].pos, sep, len);
	for (d = a + 1; d < op->leaf && !ret; d++) {
		struct refs_wnode *n = &p->lv[d].n;

		if (n->rows[n->nrows - 1].key_len)
			ret = rekey_last(n, sep, len, NULL);
	}
	for (d = a + 1; d <= op->leaf && !ret; d++)
		child_range(&p->lv[d - 1], p->lv[d - 1].pos, &p->lv[d]);
	return ret;
}

/*
 * Range tables: the separator above a leaf is (last block of its last row,
 * 1). It is raised when a row ends behind it, and made anew when it is not
 * of that form: the writer up to 2.0.0-beta6 left a copy of the last row's
 * key there, which Windows cannot work with.
 */
static int raise_range(struct wt_op *op, const u8 *key, u16 klen)
{
	struct wt_level *lv = &op->p->lv[op->leaf];
	u8 sep[REFS_WSEP_VCN_KEY_LEN];
	u64 end, last;

	if (!op->leaf || !lv->has_hi || klen != sizeof(sep) ||
	    lv->hilen != sizeof(sep))
		return 0;
	end = refs_wsep_range_last(key, klen);
	if (lv->n.nrows) {
		const struct refs_wrow *r = &lv->n.rows[lv->n.nrows - 1];

		last = refs_wsep_range_last(r->key, r->key_len);
		end = last > end ? last : end;
	}
	if (end <= refs_le64(lv->hi) && refs_le64(lv->hi + 8) == 1)
		return 0;
	if (end < refs_le64(lv->hi))
		end = refs_le64(lv->hi);
	refs_put_le64(sep, end);
	refs_put_le64(sep + 8, 1);
	return set_hi(op, sep, sizeof(sep));
}

/*
 * Stream tables: the separator above a leaf is the last VCN the leaf covers
 * (F-BTREE-063). A run that ends behind the separator above the leaf it
 * goes to (it grew at the end of a page that is not the last) raises the
 * separator to its last VCN. Range tables: raise_range().
 */
static int raise_sep(struct wt_op *op, const u8 *key, u16 klen)
{
	struct wt_level *lv = &op->p->lv[op->leaf];
	u8 sep[REFS_WSEP_VCN_KEY_LEN];
	u64 end;

	if (refs_wsep_table_of(op->wt->schema) == REFS_WSEP_RANGE)
		return raise_range(op, key, klen);
	if (!stream_table(op->wt->schema) || !op->leaf || !lv->has_hi ||
	    klen < 8 || lv->hilen < 8)
		return 0;
	end = refs_wsep_vcn_last(key, klen);
	if (end <= refs_le64(lv->hi))
		return 0;
	refs_put_le64(sep, end);
	refs_put_le64(sep + 8, 1);
	return set_hi(op, sep, sizeof(sep));
}

/* Is directory key @a, a name, equal to @b without case, but not the same */
static bool other_case(const struct refs_wtree *wt, const u8 *a, u16 alen,
		       const u8 *b, u16 blen)
{
	return alen == blen && alen > 4 && refs_le16(a) == WT_KEY_NAME &&
	       refs_le16(b) == WT_KEY_NAME && memcmp(a + 4, b + 4, alen - 4) &&
	       refs_name_eq_nocase(wt->upcase, a + 4, (alen - 4) / 2, b + 4,
				   (blen - 4) / 2);
}

/*
 * 1.x: a new name that equals a separator but for case goes left of it, as
 * the last row there, and the separator takes its spelling. Server 2012
 * looks left of an equal separator only, 2012 R2 by the full order; so both
 * find it (F-V1X-057, FR-016). Called with the path to the place of @key by
 * the full order; it is that of the left page on return. A name between the
 * two that equals both (a folder with two equal names, which no create here
 * makes) keeps the order of the rows, and @key its place.
 */
static int name_sep(struct wt_op *op, const u8 *key, u16 klen)
{
	struct refs_wtree *wt = op->wt;
	struct wt_level *lv = &op->p->lv[op->leaf];
	bool found = false;
	u8 *sep;
	int ret;

	if (!wt->pol || !wt->pol->whole_names || !wt->upcase || !op->leaf ||
	    refs_wsep_table_of(wt->schema) != REFS_WSEP_DIR)
		return 0;
	if (lv->has_lo && !lv->pos &&
	    other_case(wt, key, klen, lv->lo, lv->lolen)) {
		/* the separator belongs to the path that goes */
		sep = refs_alloc(klen);
		if (!sep)
			return -ENOMEM;
		memcpy(sep, lv->lo, klen);
		path_release(op->p);
		ret = descend(op, sep, klen, &found);
		refs_free(sep);
		if (ret)
			return ret;
		lv = &op->p->lv[op->leaf];
		if (found)	/* before the last row; the name exists */
			return -EEXIST;
	}
	if (lv->has_hi && lv->pos == lv->n.nrows &&
	    other_case(wt, key, klen, lv->hi, lv->hilen))
		return set_hi(op, key, klen);
	return 0;
}

/* Pages a rightmost chain is loaded into, see retarget() */
struct wt_chain {
	struct refs_wnode n[REFS_MAX_DEPTH];
	struct refs_pageref ref[REFS_MAX_DEPTH];
	u32 cnt;
};

/*
 * The last row of an inner node carries the separator above the node
 * (F-BTREE-061), and the same holds for the last row of its last child,
 * down to the lowest inner level; a last row may also carry an empty key
 * (F-BTREE-046: Windows' own pages and the builder's have them), which is
 * rekeyed the same way. When the separator above the last child
 * of @x changes from the key of @x's last row to @key (the child's right
 * neighbour is gone), those rows change with it: the chain of last children
 * is rewritten, bottom up. With *@changed set on return, @ref is the new
 * reference of @x's last child, for @x's own row to name.
 */
static int retarget(struct wt_op *op, const struct refs_wnode *x,
		    const u8 *key, u16 klen, struct refs_pageref *ref,
		    bool *changed)
{
	const struct refs_wrow *xr = &x->rows[x->nrows - 1];
	struct refs_wtree *wt = op->wt;
	struct refs_pageref cur, nref;
	const struct refs_wnode *par = x;
	struct wt_chain *ch;
	u32 i;
	int ret;

	*changed = false;
	if (x->level < 2)
		return 0;
	ch = refs_zalloc(sizeof(*ch));
	if (!ch)
		return -ENOMEM;
	ret = row_ref(wt, x, x->nrows - 1, &cur);
	while (!ret && par->level > 1) {
		struct refs_wnode *c = &ch->n[ch->cnt];
		const struct refs_wrow *lr;

		ch->ref[ch->cnt] = cur;
		ret = load_node(wt, &cur, false, c);
		if (ret)
			break;
		ch->cnt++;
		lr = c->nrows ? &c->rows[c->nrows - 1] : NULL;
		if (c->level + 1 != par->level || !lr ||
		    !(lr->flags & REFS_ROW_FLAG_LAST) ||
		    (lr->key_len && (lr->key_len != xr->key_len ||
				     memcmp(lr->key, xr->key, xr->key_len)))) {
			ret = -REFS_EFSCORRUPTED;
			break;
		}
		ret = row_ref(wt, c, c->nrows - 1, &cur);
		par = c;
	}
	for (i = ch->cnt; i-- > 0 && !ret;) {
		ret = rekey_last(&ch->n[i], key, klen,
				 i + 1 < ch->cnt ? &nref : NULL);
		if (!ret)
			ret = op_put(op, &ch->n[i], &ch->ref[i], &nref);
	}
	if (!ret) {
		*ref = nref;
		*changed = true;
	}
	for (i = 0; i < ch->cnt; i++)
		refs_wnode_release(&ch->n[i]);
	refs_free(ch);
	return ret;
}

/*
 * Removes the rows of the edit from an inner node and puts the new ones in
 * their place, the last one taking the key and the 0x2 flag of the last
 * removed row
 */
static int apply_edit(struct wt_op *op, struct refs_wnode *n,
		      const struct wt_edit *e)
{
	struct refs_wrow *last = &n->rows[e->first + e->cnt - 1];
	u16 klen = last->key_len, fend = last->flags;
	u8 *kend;
	u32 i;
	int ret = 0;

	kend = refs_alloc(klen ? klen : 1);
	if (!kend)
		return -ENOMEM;
	memcpy(kend, last->key, klen);
	for (i = 0; i < e->cnt; i++)
		refs_wnode_remove_at(n, e->first);
	if (!e->k) {
		/*
		 * the row before becomes the last row with the node's key,
		 * and so does the last row of each last child below it
		 */
		if ((fend & REFS_ROW_FLAG_LAST) && n->nrows) {
			struct refs_pageref nref;
			bool changed;

			ret = retarget(op, n, kend, klen, &nref, &changed);
			if (!ret)
				ret = rekey_last(n, kend, klen,
						 changed ? &nref : NULL);
		}
		goto out;
	}
	for (i = 0; i + 1 < e->k && !ret; i++)
		ret = refs_wnode_add_child(n, e->sep[i], e->seplen[i],
					   &e->ref[i], false);
	if (!ret)
		ret = refs_wnode_add_child(n, kend, klen, &e->ref[e->k - 1],
					   fend & REFS_ROW_FLAG_LAST);
out:
	refs_free(kend);
	return ret;
}

/* The counters the root page gets; refuses a count below zero */
static int root_counters(struct wt_op *op, struct refs_wnode *n)
{
	const struct refs_wtree *wt = op->wt;

	if ((op->pages < 0 && (u64)-op->pages > wt->pages_below) ||
	    (op->rows < 0 && (u64)-op->rows > wt->tree_rows))
		return -EINVAL;
	n->pages_below = wt->pages_below + op->pages;
	n->tree_rows = wt->tree_rows + op->rows;
	return 0;
}

/*
 * A node of level @level in place of the root node, with its table-specific
 * area and what refs_wnode_keep_root() names
 */
static int root_replace(struct refs_wnode *n, u8 level, struct refs_wnode *src)
{
	struct refs_wnode nr;
	int ret;

	ret = refs_wnode_init(&nr, n->v, n->table_id, n->schema, level, true,
			      n->tsa, n->tsa_len, n->cmp, n->cmp_ctx);
	if (ret)
		return ret;
	if (src) {
		ret = refs_wnode_move_rows(&nr, src, 0);
		if (ret) {
			refs_wnode_release(&nr);
			return ret;
		}
	}
	refs_wnode_keep_root(&nr, n);
	refs_wnode_release(n);
	*n = nr;
	return 0;
}

/*
 * A root node over one child whose rows fit the root page takes the
 * child's rows and the child is freed; repeated for as long as it applies
 * (policy COLLAPSE only; the check is made by the caller)
 */
static int shrink_node(struct wt_op *op, struct refs_wnode *n)
{
	struct refs_wtree *wt = op->wt;

	while (n->level && n->nrows == 1) {
		struct wt_level cl = {};
		struct refs_pageref ref;
		int ret;

		ret = row_ref(wt, n, 0, &ref);
		if (ret)
			return ret;
		ret = load_node(wt, &ref, false, &cl.n);
		if (ret)
			return ret;
		if (cl.n.level + 1 != n->level)
			ret = -REFS_EFSCORRUPTED;
		else
			ret = check_bounds(wt, &cl);
		if (ret || cl.n.used > refs_wnode_cap(n)) {
			refs_wnode_release(&cl.n);
			return ret;
		}
		ret = root_replace(n, cl.n.level, &cl.n);
		refs_wnode_release(&cl.n);
		if (ret)
			return ret;
		ret = op_free(op, &ref);
		if (ret)
			return ret;
		op->pages--;
	}
	return 0;
}

/*
 * 3.1/3.2 records, on delete (W-15 (a), EXP-865/866, V on Server 2016 and
 * Windows 10 1703): a root above level 1 whose one page below holds one row
 * takes that row: the page is freed and the root's level drops by one, down
 * to level 1 over a single leaf (the rows never move back into the record's
 * root). A page below the root with two or more rows stays: the two-row
 * root is not rebuilt (two leaves keep root, index page, leaves).
 */
static int fold_top(struct wt_op *op, struct refs_wnode *n)
{
	struct refs_wtree *wt = op->wt;

	while (n->level >= 2 && n->nrows == 1) {
		struct wt_level cl = {};
		struct refs_pageref ref;
		int ret;

		ret = row_ref(wt, n, 0, &ref);
		if (ret)
			return ret;
		ret = load_node(wt, &ref, false, &cl.n);
		if (ret)
			return ret;
		if (cl.n.level + 1 != n->level)
			ret = -REFS_EFSCORRUPTED;
		else
			ret = check_bounds(wt, &cl);
		if (ret || cl.n.nrows != 1) {
			refs_wnode_release(&cl.n);
			return ret;
		}
		ret = root_replace(n, cl.n.level, &cl.n);
		refs_wnode_release(&cl.n);
		if (ret)
			return ret;
		ret = op_free(op, &ref);
		if (ret)
			return ret;
		op->pages--;
	}
	return 0;
}

/*
 * An embedded root that is the leaf: the row is added against the room of
 * a page, as the page it will move to has it (the root splits in
 * finish_root() when the value cannot hold it); returns the value's own
 * room for put_space()
 */
static u32 take_space(struct wt_op *op, struct refs_wnode *n)
{
	u32 own = n->space, space;

	if (op->leaf || !op->wt->t->emb ||
	    refs_wnode_geometry(n->v, false, 0, NULL, &space) ||
	    space <= own)
		return own;
	n->space = space;
	return own;
}

static void put_space(struct refs_wnode *n, u32 own)
{
	n->space = own;
}

static int rf31_refused(const char *what)
{
	refs_log_ratelimited(REFS_LOG_WARN, "refs: write refused: %s", what);
	return -EOPNOTSUPP;
}

/*
 * 3.1 and 3.2 (F-WR-087, F-WR-131, F-WR-132): what the facts do not state
 * is refused before the first page of the edit is put (the leaf is the
 * first level written, an inner page the second, each before its parent),
 * so the transaction is untouched and the refusal is per operation. A
 * record's level-1 index page splits and the tree grows to level 3
 * (F-WR-132 (b), V); its level-2 index page splitting (a level 4 root) is
 * H and refused, as is a 0x120 table's index page that would split (W-3b:
 * one index page is all the facts show)
 */
static int rf31_leaf_ok(struct wt_op *op, const struct refs_wnode *n,
			bool split)
{
	const struct refs_wtree *wt = op->wt;

	if (!n->level || !split)
		return 0;
	if ((wt->flags & REFS_WTREE_EMB_LEAF) && n->level > 1)
		return rf31_refused("a 3.1/3.2 record tree past level 3 (W-3a)");
	if (wt->flags & REFS_WTREE_EMB_S31)
		return rf31_refused("a 3.1/3.2 stream table index page split (W-3b)");
	return 0;
}

/*
 * 3.1 and 3.2: the most rows an embedded root of a record or of a 0x120
 * stream table holds at @level (F-WR-131 W-3a, W-3b; a record root above
 * level 1 holds one row, F-WR-132 (b)); U32_MAX elsewhere
 */
static u32 rf31_root_max(const struct refs_wtree *wt, u8 level)
{
	if (wt->flags & REFS_WTREE_EMB_LEAF)
		return !level ? 0 : level == 1 ? 2 : 1;
	if (wt->flags & REFS_WTREE_EMB_S31)
		return !level ? REFS_WTREE_ROOT_MAX_S31 : 1;
	return U32_MAX;
}

/*
 * 3.1 and 3.2: a root over pages that moves its rows to one index page
 * below a one-row root (F-WR-131): a record's at its third row (or at its
 * second when two do not fit the value: Windows' own EXP-851 s6 k5\s04
 * has an index page of two rows), a 0x120 table's at its second; an index
 * page of one row is not a stated form
 */
static int rf31_index_ok(const struct wt_op *op, const struct refs_wnode *n)
{
	const struct refs_wtree *wt = op->wt;

	if (!n->level)
		return 0;
	if ((wt->flags & REFS_WTREE_EMB_LEAF) && n->nrows < 2)
		return rf31_refused("a 3.1/3.2 record index page of one row (W-3a)");
	if ((wt->flags & REFS_WTREE_EMB_S31) && n->nrows < 2)
		return rf31_refused("a 3.1/3.2 stream table index page of one row (W-3b)");
	return 0;
}

/*
 * An embedded root that outgrew its value: all its rows go to one page
 * below it (no cut: the value is far smaller than a page), the one-row
 * root of F-WR-054 (F-WR-095, F-WR-114 part 2). 3.14 records and stream
 * tables grow in place up to their room (@wt->emb_cap: the size rule of
 * F-WR-114 part 2, or the caller's room) and then move the same way
 * (F-WR-118: all rows to one leaf, the root one empty-key row; F-WR-122: a
 * record's table grows into pages); a trial edit (REFS_WTREE_EMB_TRY)
 * answers -EFBIG there instead
 */
static int emb_cuts(struct wt_op *op, struct refs_wnode *n,
		    const struct wt_cuts *hint, struct wt_cuts *cuts)
{
	u32 space, saved;
	int ret;

	if (refs_wver_key(n->v) == 14 && (op->wt->flags & REFS_WTREE_EMB_TRY))
		return -EFBIG;
	ret = refs_wnode_geometry(n->v, false, 0, NULL, &space);
	if (ret)
		return ret;
	if (n->used <= space - refs_wpage_ihdr_size(refs_wver_key(n->v))) {
		cuts->n = 0;
		ret = rf31_index_ok(op, n);
		return ret ? ret : rf31_leaf_ok(op, n, false);
	}
	if (is_v1x(op->wt) && op->wt->schema == REFS_SCHEMA_STREAM_120)
		return v1x_refused("second leaf of a stream table");
	/* a 3.1/3.2 record's rows that do not fit one leaf: not stated */
	if (op->wt->flags & REFS_WTREE_EMB_LEAF)
		return rf31_refused("a 3.1/3.2 record of two leaves at once (W-3a)");
	ret = rf31_leaf_ok(op, n, true);
	if (ret)
		return ret;
	/* a big row: cut as a page would be (the insert's hint, or the share) */
	if (hint && hint->n) {
		*cuts = *hint;
		return 0;
	}
	saved = n->space;
	n->space = space;
	ret = default_cuts(n, op->pct, cuts);
	n->space = saved;
	return ret;
}

/* Splits the overfull root: new plain nodes below a new root node */
static int split_root(struct wt_op *op, const struct wt_cuts *hint,
		      struct refs_pageref *ref)
{
	struct wt_level *lv = &op->p->lv[0];
	struct refs_wnode *n = &lv->n;
	struct refs_wnode *store = op->p->store, *part[WT_MAX_PARTS];
	struct wt_edit *e = &op->e;
	struct wt_cuts cuts = {};
	u32 np, i, stored;
	int ret;

	if (n->level + 1 >= REFS_MAX_DEPTH)
		return -E2BIG;
	/*
	 * A 1.x record over its room at level 1: all its child rows go into one
	 * inner page (F-V1X-045 (c)), as the rows of a leaf root do
	 */
	if (op->wt->t->emb) {
		ret = emb_cuts(op, n, hint, &cuts);
		if (ret)
			return ret;
	} else if (hint && hint->n) {
		cuts = *hint;
	} else {
		ret = default_cuts(n, op->pct, &cuts);
		if (ret)
			return ret;
	}
	np = cuts.n + 1;
	stored = np;
	memset(store, 0, sizeof(op->p->store));
	ret = cut_node(n, &cuts, true, store, part);
	if (!ret)
		ret = make_seps(op, part, np, e);
	/* an embedded root had no page of its own to replace */
	for (i = 0; i < np && !ret; i++) {
		set_form(part[i], i ? e->sep[i - 1] : NULL,
			 i ? e->seplen[i - 1] : 0, np == 1);
		ret = op_put(op, part[i], i || op->wt->t->emb ? NULL : &lv->ref,
			     &e->ref[i]);
	}
	release_parts(store, stored);
	if (ret)
		return ret;
	ret = root_replace(n, n->level + 1, NULL);
	for (i = 0; i + 1 < np && !ret; i++)
		ret = refs_wnode_add_child(n, e->sep[i], e->seplen[i],
					   &e->ref[i], false);
	if (!ret)
		ret = refs_wnode_add_child(n, NULL, 0, &e->ref[np - 1], true);
	if (!ret) {
		/* the old root's page is now np pages, plus the new root */
		op->pages += np;
		ret = root_counters(op, n);
	}
	if (!ret) {
		root_form(n);
		ret = op->wt->t->emb ? put_emb(op, n) : op_put(op, n, NULL, ref);
	}
	return ret;
}

/* Writes the root: shrunk, split into a new root, or as it is */
static int finish_root(struct wt_op *op, const struct wt_cuts *hint)
{
	struct refs_wtree *wt = op->wt;
	struct wt_level *lv = &op->p->lv[0];
	struct refs_wnode *n = &lv->n;
	struct refs_pageref ref;
	int ret;

	if (n->level && wt->pol->empty == REFS_WPOL_EMPTY_COLLAPSE) {
		ret = shrink_node(op, n);
		if (ret)
			return ret;
	}
	if (op->fold) {
		ret = fold_top(op, n);
		if (ret)
			return ret;
	}
	/* an inner node with no rows is never written */
	if (n->level && !n->nrows) {
		ret = root_replace(n, 0, NULL);
		if (ret)
			return ret;
	}
	/*
	 * 3.1/3.2 records: no row stays in the root (REFS_WTREE_EMB_LEAF);
	 * records and 0x120 tables: the root's row limits (rf31_root_max())
	 */
	if (n->used <= refs_wnode_cap(n) &&
	    !(wt->t->emb && n->nrows > rf31_root_max(wt, n->level))) {
		ret = root_counters(op, n);
		root_form(n);
		if (!ret)
			ret = wt->t->emb ? put_emb(op, n) :
			      op_put(op, n, &lv->ref, &ref);
	} else {
		ret = split_root(op, hint, &ref);
	}
	if (ret)
		return ret;
	if (!wt->t->emb)
		wt->root = ref;
	wt->root_changed = true;
	wt->pages_below = n->pages_below;
	wt->tree_rows = n->tree_rows;
	return 0;
}

/*
 * Embedded 1.x tables: a leaf below level @d about to become @np pages with the
 * separators of @e. A stream table keeps one leaf. A record's root gets a level
 * 2 when it cannot hold the new rows; its one inner page must hold them, as a
 * second one was never seen (OQ-32). Asked before the first page is put.
 */
static int v1x_split_ok(const struct wt_op *op, u32 d, u32 np,
			const struct wt_edit *e)
{
	const struct refs_wtree *wt = op->wt;
	const struct refs_wnode *par = &op->p->lv[d].n;
	u32 used = par->used, i;

	if (np < 2 || !wt->t->emb || !is_v1x(wt))
		return 0;
	if (wt->schema == REFS_SCHEMA_STREAM_120)
		return v1x_refused("second leaf of a stream table");
	if (!d)
		return 0;
	for (i = 0; i + 1 < np; i++)
		used += refs_wpage_row_size(e->seplen[i], REFS_V1X_REF_SIZE) +
			REFS_WNODE_SLOT;
	return used <= refs_wnode_cap(par) ? 0 :
	       v1x_refused("second inner page of a record, OQ-32");
}

/*
 * Writes a node below the root: freed when it is empty, as it is when it
 * fits, else cut into two or three pages. Sets the edit for the parent.
 */
static int finish_node(struct wt_op *op, u32 d, const struct wt_cuts *hint)
{
	struct wt_level *lv = &op->p->lv[d];
	struct refs_wnode *n = &lv->n;
	struct refs_wnode *store = op->p->store, *part[WT_MAX_PARTS];
	struct wt_edit *e = &op->e;
	struct wt_cuts cuts = {};
	u32 np, i;
	int ret;

	edit_clear(e);
	e->first = op->p->lv[d - 1].pos;
	e->cnt = 1;
	if (!n->nrows && !(op->keep_empty && d == op->leaf)) {
		ret = op_free(op, &lv->ref);
		if (!ret)
			op->pages--;
		return ret;
	}
	ret = rf31_leaf_ok(op, n, n->used > refs_wnode_cap(n));
	if (ret)
		return ret;
	memset(store, 0, sizeof(op->p->store));
	if (n->used > refs_wnode_cap(n)) {
		u32 left;

		if (hint && hint->n) {
			cuts = *hint;
		} else if (n->level && (op->wt->flags & REFS_WTREE_EMB_LEAF) &&
			   !refs_wsplit_half_index(n, &left)) {
			/* a 3.1/3.2 record index page: the leaves' fit (H) */
			cuts.n = 1;
			cuts.at[0] = left;
		} else {
			ret = default_cuts(n, op->pct, &cuts);
			if (ret)
				return ret;
		}
	}
	np = cuts.n + 1;
	ret = cut_node(n, &cuts, false, store, part);
	if (!ret && np > 1)
		ret = make_seps(op, part, np, e);
	if (!ret)
		ret = v1x_split_ok(op, d - 1, np, e);
	for (i = 0; i < np && !ret; i++) {
		if (i)
			set_form(part[i], e->sep[i - 1], e->seplen[i - 1],
				 false);
		else
			set_form(part[0], lv->has_lo ? lv->lo : NULL,
				 lv->has_lo ? lv->lolen : 0,
				 np == 1 && !lv->has_lo && !lv->has_hi);
		ret = op_put(op, part[i], i ? NULL : &lv->ref, &e->ref[i]);
	}
	release_parts(store, np);
	if (ret)
		return ret;
	e->k = np;
	op->pages += np - 1;
	return 0;
}

static noinline_for_stack int try_merge(struct wt_op *op, u32 d,
					bool *merged);

/* Runs the edit up the path: write each level, hand the edit to its parent */
static int run_up(struct wt_op *op, const struct wt_cuts *hint,
		  bool edit_ready)
{
	u32 d = op->leaf;
	bool gone;
	int ret;

	for (;;) {
		if (!edit_ready) {
			ret = d ? finish_node(op, d, hint) :
				  finish_root(op, hint);
			if (ret || !d)
				return ret;
		}
		edit_ready = false;
		hint = NULL;
		d--;
		gone = op->e.k < op->e.cnt;
		ret = apply_edit(op, &op->p->lv[d].n, &op->e);
		edit_clear(&op->e);
		if (ret)
			return ret;
		/* 3.1/3.2 records: an index page that lost a child (W-15 (a)) */
		if (gone && d && op->fold && op->p->lv[d].n.nrows) {
			ret = try_merge(op, d, &edit_ready);
			if (ret)
				return ret;
		}
	}
}

/*
 * The last row of inner node @n (flag 0x2) becomes an ordinary row with
 * the separator above @n as its key, as the node is merged with the one to
 * its right
 */
static int unlast_row(struct refs_wnode *n, const u8 *key, u16 klen)
{
	u32 rlen = refs_wpage_ref_size(refs_wver_key(n->v));
	u8 val[REFS_REF_ROW_SIZE];
	const struct refs_wrow *r;

	if (!n->nrows || !klen)
		return -REFS_EFSCORRUPTED;
	r = &n->rows[n->nrows - 1];
	if (r->val_len != rlen ||
	    !(r->flags & REFS_ROW_FLAG_LAST) ||
	    (r->key_len && (r->key_len != klen || memcmp(r->key, key, klen))))
		return -REFS_EFSCORRUPTED;
	memcpy(val, r->val, rlen);
	refs_wnode_remove_at(n, n->nrows - 1);
	return refs_wnode_add(n, key, klen, val, rlen, 0);
}

/*
 * The bytes two merged pages may take: a page's capacity; for a 3.1/3.2
 * record three quarters of it (H, the fit of EXP-865/866: Windows merged
 * leaves that came to 68 % of the page and kept apart two that would have
 * filled 99.7 %, the data row and three streams of 5,000 bytes)
 */
static u32 merge_cap(const struct wt_op *op, const struct refs_wnode *n)
{
	u32 cap = refs_wnode_cap(n);

	return op->fold ? cap / 4 * 3 : cap;
}

/*
 * Merges node @d of the path with the neighbour under the same parent, the
 * right one first, when both fit one page: a leaf on 3.14 (F-WR-050); on
 * a delete in a 3.1/3.2 record (W-15 (a), EXP-865/866) its leaf, and an
 * index page that lost a child, when both take at most three quarters
 * of a page (merge_cap()). Windows' results (V) need both: deletes from
 * the start leave the data row's leaf merged with the next one (5, then 3
 * rows: the data row and one or two streams), deletes from the end leave
 * the two level-1 pages of 42 and 33 rows as one page of 75; the 5 and 2
 * rows of three streams stay apart. The moment Windows merges is H. On a
 * merge the edit for the parent is set and *@merged is true.
 */
static noinline_for_stack int try_merge(struct wt_op *op, u32 d,
					bool *merged)
{
	struct refs_wtree *wt = op->wt;
	struct wt_level *par = &op->p->lv[d - 1];
	struct wt_level *lv = &op->p->lv[d];
	struct wt_edit *e = &op->e;
	u32 pos = par->pos, side;

	*merged = false;
	for (side = 0; side < 2; side++) {
		struct wt_level sl = {};
		struct refs_pageref sref, ref;
		u32 i;
		int ret;

		if (side == 0 ? pos + 1 >= par->n.nrows : !pos)
			continue;
		i = side == 0 ? pos + 1 : pos - 1;
		ret = row_ref(wt, &par->n, i, &sref);
		if (ret)
			return ret;
		child_range(par, i, &sl);
		ret = load_node(wt, &sref, false, &sl.n);
		if (ret)
			return ret;
		if (sl.n.level != lv->n.level)
			ret = -REFS_EFSCORRUPTED;
		else
			ret = check_bounds(wt, &sl);
		if (ret || lv->n.used + sl.n.used > merge_cap(op, &lv->n)) {
			refs_wnode_release(&sl.n);
			if (ret)
				return ret;
			continue;
		}
		/* an index page's last row before the other's rows: the separator */
		if (lv->n.level) {
			const struct refs_wrow *sep = &par->n.rows[side ? pos - 1 :
								   pos];

			ret = unlast_row(side ? &sl.n : &lv->n, sep->key,
					 sep->key_len);
			if (ret) {
				refs_wnode_release(&sl.n);
				return ret;
			}
		}
		/* the page on the left keeps its place, the other is freed */
		if (side == 0) {
			ret = refs_wnode_move_rows(&lv->n, &sl.n, 0);
			set_form(&lv->n, lv->has_lo ? lv->lo : NULL,
				 lv->has_lo ? lv->lolen : 0,
				 !lv->has_lo && !sl.has_hi);
			if (!ret)
				ret = op_put(op, &lv->n, &lv->ref, &ref);
			if (!ret)
				ret = op_free(op, &sref);
			e->first = pos;
		} else {
			ret = refs_wnode_move_rows(&sl.n, &lv->n, 0);
			set_form(&sl.n, sl.has_lo ? sl.lo : NULL,
				 sl.has_lo ? sl.lolen : 0,
				 !sl.has_lo && !lv->has_hi);
			if (!ret)
				ret = op_put(op, &sl.n, &sref, &ref);
			if (!ret)
				ret = op_free(op, &lv->ref);
			e->first = pos - 1;
		}
		refs_wnode_release(&sl.n);
		if (ret)
			return ret;
		e->cnt = 2;
		e->k = 1;
		e->ref[0] = ref;
		op->pages--;
		*merged = true;
		return 0;
	}
	return 0;
}

/*
 * Spec 045 FR-006: a record row of a directory table is never written in
 * an older form than the volume's (refs_wconv_old_row()); an operation
 * that would is refused before any change of the tree
 */
static bool old_record(const struct refs_wtree *wt, const u8 *key, u16 klen,
		       const u8 *val, u32 vlen)
{
	return wt->pol && wt->schema == REFS_SCHEMA_DIRECTORY &&
	       refs_wconv_old_row(refs_wver_key(wt->t->pc->v), key, klen, val, vlen);
}

/**
 * refs_wtree_insert() - insert a row
 * @wt: the tree, with its store set (struct refs_wtree_ops)
 * @key: the key
 * @klen: its length
 * @val: the value; of a row of a keyed table it starts with the key
 *	(F-BTREE-066)
 * @vlen: its length
 * @flags: row flags: 0, or 0x1 for a row whose value holds an embedded
 *	tree
 *
 * The row goes into its leaf. When it does not fit, the leaf splits: the
 * rows with the new one at its place stay left up to the policy's share of
 * the page (F-WR-050, D), the rest go to a new page; the separator goes
 * into the parent, which may split in turn, up to a new root. Every page
 * on the path is written as a new copy; the counters are exact afterwards.
 * Dead rows of a page that is rewritten are dropped (F-WR-073). For a root
 * embedded in a row value the new value is in @wt->emb (see the head of
 * this file for its growth into pages).
 *
 * Return: 0, -EEXIST when the key is in the tree, -E2BIG for a row no page
 * holds, -EINVAL for a bad row or handle, -EOPNOTSUPP for an embedded root
 * that would outgrow its value on 3.14 or has no size rule, a compact row
 * or a page the writer does not write, -EIO after an earlier
 * failure, -REFS_EFSCORRUPTED for a tree the reader would refuse, or the
 * store's error. After an error from the store the handle is failed.
 */
int refs_wtree_insert(struct refs_wtree *wt, const u8 *key, u16 klen,
		      const u8 *val, u32 vlen, u16 flags)
{
	struct wt_op op;
	struct wt_cuts hint = {};
	struct refs_wnode *n;
	bool found = false;
	u32 size, left, own;
	int ret;

	if (!wt || (klen && !key) || (vlen && !val))
		return -EINVAL;
	if (old_record(wt, key, klen, val, vlen))
		return -EOPNOTSUPP;
	ret = op_begin(&op, wt,
		       split_pct(wt, wt->pol ? wt->pol->insert_split_pct : 0));
	if (ret)
		return ret;
	ret = descend(&op, key, klen, &found);
	if (!ret && found)
		ret = -EEXIST;
	if (!ret)
		ret = raise_sep(&op, key, klen);
	if (!ret)
		ret = name_sep(&op, key, klen);
	if (ret)
		return op_end(&op, ret);
	n = &op.p->lv[op.leaf].n;
	own = take_space(&op, n);
	ret = refs_wnode_new_size(n, key, klen, val, vlen, flags, &size);
	if (!ret && n->used + size + REFS_WNODE_SLOT > refs_wnode_cap(n)) {
		ret = -EINVAL;
		/* a 3.1/3.2 record leaf: F-WR-131 W-3a's share */
		if (op.leaf && (wt->flags & REFS_WTREE_EMB_LEAF))
			ret = refs_wsplit_half_old(n, op.p->lv[op.leaf].pos,
						   size, &left);
		if (ret)
			ret = refs_wsplit_point(n, op.p->lv[op.leaf].pos, size,
						op.pct, &left);
		if (!ret) {
			hint.n = 1;
			hint.at[0] = left;
		} else if (ret == -ENOSPC) {
			/* the new row on a page of its own */
			hint.n = 2;
			hint.at[0] = op.p->lv[op.leaf].pos;
			hint.at[1] = hint.at[0] + 1;
			ret = 0;
		}
	}
	if (!ret)
		ret = refs_wnode_add(n, key, klen, val, vlen, flags);
	put_space(n, own);
	if (!ret) {
		op.rows = 1;
		ret = run_up(&op, &hint, false);
	}
	return op_end(&op, ret);
}

/* refs_wtree_update() and refs_wtree_update_key() */
static int update(struct refs_wtree *wt, const u8 *key, u16 klen,
		  const u8 *val, u32 vlen, u16 flags, bool rekey)
{
	struct wt_op op;
	struct wt_cuts hint = {};
	struct wt_level *lv;
	struct refs_wnode *n;
	u8 *skey = NULL;
	u16 slen;
	bool found = false, grow;
	u32 size, left, pos, own;
	int ret;

	if (!wt || !wt->pol || (klen && !key) || (vlen && !val))
		return -EINVAL;
	if (old_record(wt, key, klen, val, vlen))
		return -EOPNOTSUPP;
	grow = !!(wt->flags & REFS_WTREE_3_14_UPDATE_SPLIT);
	ret = op_begin(&op, wt,
		       split_pct(wt, refs_wpolicy_grow_pct(wt->pol, grow)));
	if (ret)
		return ret;
	ret = descend(&op, key, klen, &found);
	if (!ret && !found)
		ret = -ENOENT;
	if (ret)
		return op_end(&op, ret);
	lv = &op.p->lv[op.leaf];
	n = &lv->n;
	pos = lv->pos;
	if (rekey && n->rows[pos].key_len != klen)
		return op_end(&op, -EINVAL);
	if (refs_wsep_table_of(wt->schema) == REFS_WSEP_RANGE) {
		ret = raise_range(&op, key, klen);
		if (ret)
			return op_end(&op, ret);
	}
	own = take_space(&op, n);
	/* the row's form and size follow the stored key, not the caller's */
	ret = refs_wnode_new_size(n, n->rows[pos].key, n->rows[pos].key_len,
				  val, vlen, flags, &size);
	if (ret) {
		put_space(n, own);
		return op_end(&op, ret);
	}
	if (n->used - n->rows[pos].size + size <= refs_wnode_cap(n) &&
	    !rekey) {
		ret = refs_wnode_replace(n, key, klen, val, vlen, flags);
	} else if (rekey && n->used - n->rows[pos].size + size <=
		   refs_wnode_cap(n)) {
		/* the same size: the row with the caller's key at its place */
		refs_wnode_remove_at(n, pos);
		ret = refs_wnode_add(n, key, klen, val, vlen, flags);
	} else {
		/* remove and insert, with the stored key (or the caller's) */
		slen = n->rows[pos].key_len;
		skey = refs_alloc(slen ? slen : 1);
		if (!skey)
			return op_end(&op, -ENOMEM);
		memcpy(skey, rekey ? key : n->rows[pos].key, slen);
		refs_wnode_remove_at(n, pos);
		ret = refs_wsplit_point(n, pos, size, op.pct, &left);
		if (!ret) {
			hint.n = 1;
			hint.at[0] = left;
		} else if (ret == -ENOSPC) {
			hint.n = 2;
			hint.at[0] = pos;
			hint.at[1] = pos + 1;
			ret = 0;
		}
		if (!ret)
			ret = refs_wnode_add(n, skey, slen, val, vlen, flags);
		refs_free(skey);
	}
	put_space(n, own);
	if (!ret)
		ret = run_up(&op, &hint, false);
	return op_end(&op, ret);
}

/**
 * refs_wtree_update() - replace the value of a row
 * @wt: the tree, with its store set
 * @key: the key of an existing row; the stored key stays as it is
 * @klen: its length
 * @val: the new value
 * @vlen: its length
 * @flags: the new row flags
 *
 * A value of the same size is replaced in place (no dead row, F-WR-073),
 * as is any value that still fits the page. A value that makes the page
 * overfull is a remove and an insert and splits like one; the share is the
 * insert share, or 50 % on 3.14 when REFS_WTREE_3_14_UPDATE_SPLIT is set in
 * @wt->flags (D, off by default).
 *
 * Return: 0, -ENOENT when the key is not in the tree, otherwise as
 * refs_wtree_insert().
 */
int refs_wtree_update(struct refs_wtree *wt, const u8 *key, u16 klen,
		      const u8 *val, u32 vlen, u16 flags)
{
	return update(wt, key, klen, val, vlen, flags, false);
}

/**
 * refs_wtree_update_key() - replace the value of a row and its stored key
 * @wt: the tree, with its store set
 * @key: the new stored key: the comparator finds the existing row by it,
 *	and it has the stored key's length (an attribute row's new 8-byte
 *	prefix, F-REC-027, which the record order does not compare)
 * @klen: its length
 * @val: the new value
 * @vlen: its length
 * @flags: the new row flags
 *
 * As refs_wtree_update(), but the row keeps @key instead of its stored key.
 *
 * Return: as refs_wtree_update(); -EINVAL when @klen differs from the
 * stored key's length.
 */
int refs_wtree_update_key(struct refs_wtree *wt, const u8 *key, u16 klen,
			  const u8 *val, u32 vlen, u16 flags)
{
	return update(wt, key, klen, val, vlen, flags, true);
}

/**
 * refs_wtree_delete() - delete a row
 * @wt: the tree, with its store set
 * @key: the key of an existing row
 * @klen: its length
 *
 * The row leaves its leaf and the page is rewritten without dead rows. A
 * leaf that is empty is freed and its row leaves the parent, which is
 * freed in turn when it is empty (the last leaf of the root stays under
 * the policy REFS_WPOL_EMPTY_KEEP_ROOT, see the head of refs_wedit.c). On
 * 3.14 a leaf with more than the policy's free share is merged with a
 * neighbour when both fit one page (F-WR-050); 3.4 and 3.7 never merge. The
 * policy REFS_WPOL_EMPTY_COLLAPSE also shrinks the root.
 *
 * Return: 0, -ENOENT when the key is not in the tree, otherwise as
 * refs_wtree_insert().
 */
int refs_wtree_delete(struct refs_wtree *wt, const u8 *key, u16 klen)
{
	struct wt_op op;
	struct wt_level *lv;
	struct refs_wnode *n;
	bool found = false, merged = false;
	u32 i;
	int ret;

	if (!wt || !wt->pol || (klen && !key))
		return -EINVAL;
	ret = op_begin(&op, wt, split_pct(wt, wt->pol->insert_split_pct));
	if (ret)
		return ret;
	ret = descend(&op, key, klen, &found);
	if (!ret && !found)
		ret = -ENOENT;
	if (ret)
		return op_end(&op, ret);
	op.fold = !!(wt->flags & REFS_WTREE_EMB_LEAF);
	lv = &op.p->lv[op.leaf];
	n = &lv->n;
	refs_wnode_remove_at(n, lv->pos);
	op.rows = -1;
	if (op.leaf) {
		if (!n->nrows) {
			/* the only leaf of a spine stays when the root stays */
			op.keep_empty = wt->pol->empty ==
					REFS_WPOL_EMPTY_KEEP_ROOT;
			for (i = 0; i < op.leaf; i++)
				if (op.p->lv[i].n.nrows != 1)
					op.keep_empty = false;
		} else if (op.fold || (wt->pol->merge &&
			   (u64)refs_wnode_room(n) * 100 >
			   (u64)wt->pol->merge_free_pct * refs_wnode_cap(n))) {
			/* 3.1/3.2 records: merge_cap() decides (W-15 (a)) */
			ret = try_merge(&op, op.leaf, &merged);
		}
	}
	if (!ret)
		ret = run_up(&op, NULL, merged);
	return op_end(&op, ret);
}

/**
 * refs_wtree_shrink() - collapse a root that has become needless
 * @wt: the tree, with its store set
 *
 * With the policy REFS_WPOL_EMPTY_COLLAPSE a root node over one child
 * whose rows fit the root page takes the child's rows and the child is
 * freed. Edits that delete rows do this by themselves; this call is for a
 * tree that was shrunk some other way. With the policy that keeps the root
 * (the default of every version) it does nothing.
 *
 * Return: 0, or an error as for refs_wtree_insert().
 */
int refs_wtree_shrink(struct refs_wtree *wt)
{
	struct wt_op op;
	struct refs_wnode *n;
	int ret;

	if (!wt || !wt->pol)
		return -EINVAL;
	ret = op_begin(&op, wt, split_pct(wt, wt->pol->insert_split_pct));
	if (ret)
		return ret;
	if (wt->pol->empty != REFS_WPOL_EMPTY_COLLAPSE)
		return op_end(&op, 0);
	ret = load_node(wt, &wt->root, true, &op.p->lv[0].n);
	if (ret)
		return op_end(&op, ret);
	op.p->lv[0].ref = wt->root;
	op.p->depth = 1;
	n = &op.p->lv[0].n;
	if (n->level && n->nrows == 1) {
		ret = shrink_node(&op, n);
		if (!ret && op.pages)
			ret = finish_root(&op, NULL);
	}
	return op_end(&op, ret);
}
