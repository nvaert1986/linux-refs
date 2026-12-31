// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wcz.c - writing files with data in compressed containers (spec 053
 * T005, Story 2: T007, T008, T010): which runs of a stream lie in a
 * compressed container, the accounting of the compressed clusters a
 * write, truncate or delete leaves unreferenced, and the read of a
 * compressed cluster's old bytes for a partial overwrite.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed:
 *  - F-FEAT-027 (bits 0x2 compressed and 0x8 compacted at container row
 *    +0x14), F-CONT-011 and the reader's translation (a virtual LCN's
 *    container, refs_vlcn_map()); an extent lies in one container (checked
 *    by the reader at open);
 *  - F-WR-083 (1) and (4) (V): a write into compressed data is copy on
 *    write to new plain clusters, only the clusters written (the extent row
 *    split around them); appends and new data are plain; no compressed
 *    container is decompressed, recompressed or rewritten;
 *  - F-WR-083 (1) "Corrected 2026-12-11" (spec 053 C-1, V on EXP-456, exact
 *    match): for the virtual clusters a write, truncate or delete leaves
 *    unreferenced, their bits in the container's root 10 type 5 row
 *    (current allocation bitmap, F-FEAT-035) are cleared, the container
 *    row's u32 +0x20 and the container table root's u64 +0x48 (the area of
 *    F-FEAT-029) drop by their count; type 3, +0x24, +0x38, +0x40, +0x50,
 *    table 0x21 and the compacted output stay as found;
 *  - C-2 (V, two experiments): Windows never allocates in compressed,
 *    compacted or reserve containers; the allocator leaves them out (053
 *    T003), so freed virtual clusters are never taken again;
 *  - F-FEAT-035 (V): root 10 rows have the key (u64 container ID, u32
 *    index, u32 type) and start with a copy of it; the bitmap value has
 *    +0x10 = 1, +0x18 the first virtual LCN, +0x20 the bits, +0x28 the
 *    bitmap offset 0x30, bit n for cluster n of the container.
 *
 * Writer choices, not format facts:
 *  - a run whose container has either bit counts as compressed data: the
 *    reader reads only containers with both bits (Principle I);
 *  - 0x60 runs (F-REC-070) and runs that name no clusters are not looked
 *    up (their LCN is no address);
 *  - only written (0x50) rows of compressed data are changed; an unwritten
 *    or checksummed row there, a file with integrity streams (gap C-3, H)
 *    and a cluster root 6 counts (no capture) are refused before any
 *    change;
 *  - the order of root 10's keys is not stated: the rows are read in tree
 *    order and must ascend as (u64, u32, u32) numbers before a row is
 *    updated in place (same key, same length) through that order;
 *    otherwise the change is refused;
 *  - a root 10 or container table that this transaction changed already
 *    is -EAGAIN (the caller commits and runs the operation again, as for
 *    root 6).
 */
#include "refs_btree.h"
#include "refs_cont.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wext.h"
#include "refs_wfeat.h"
#include "refs_wnode.h"
#include "refs_wobj.h"
#include "refs_wpolicy.h"
#include "refs_wrc.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define WCZ_TOMB_314	0x48	/* F-FEAT-061 */
#define WCZ_ROW_CURRENT	5	/* root 10 row type: current bitmap */
#define WCZ_CONT_USED	0x20	/* container row: clusters in use, u32 */
#define WCZ_AREA_FREED	0x48	/* container table area: u64 (F-WR-083) */
#define WCZ_CONT_VMAX	0x100	/* a container row is 0xA0 or 0xE0 bytes */

/* The container of a virtual LCN, or NULL */
static const struct refs_cont *cont_of(const struct refs_cmap *cmap, u64 vlcn)
{
	u64 id;
	u32 i;

	if (!cmap || !cmap->n)
		return NULL;
	id = vlcn / (2 * cmap->n);
	for (i = 0; i < cmap->count; i++)
		if (cmap->e[i].id == id)
			return &cmap->e[i];
	return NULL;
}

/**
 * refs_wcz_run() - does a run lie in a compressed or compacted container
 * @cmap: the container map
 * @e: the run
 *
 * Return: true for a run whose virtual LCN's container has bit 0x2 or 0x8
 * (F-FEAT-027); false for other runs, 0x60 runs, 3.14 tombstones and LCNs
 * of no container.
 */
bool refs_wcz_run(const struct refs_cmap *cmap, const struct refs_wext *e)
{
	const struct refs_cont *c;

	/* a 0x60 row and a 3.14 tombstone name no clusters (F-WR-035) */
	if (e->flags == REFS_WEXT_NODATA || e->flags == WCZ_TOMB_314)
		return false;
	c = cont_of(cmap, e->vlcn);
	return c && (c->flags & (REFS_CONT_FLAG_COMPRESSED |
				 REFS_CONT_FLAG_COMPACTED));
}

/**
 * refs_wcz_range() - may the clusters of a VCN range of a file with stream
 *	snapshots change
 * @cmap: the container map
 * @m: the stream's runs
 * @vcn: first cluster
 * @n: clusters
 *
 * Files with stream snapshots and compressed data are not written (spec
 * 052 FR-002); plain files go through refs_wcz_prepare().
 *
 * Return: 0 when no run in [@vcn, @vcn + @n) lies in a compressed or
 * compacted container, else -EOPNOTSUPP with one rate-limited log line
 * (constitution II).
 */
int refs_wcz_range(const struct refs_cmap *cmap, const struct refs_wext_map *m,
		   u64 vcn, u64 n)
{
	u32 i;

	if (!n)
		return 0;
	for (i = 0; i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];

		if (e->vcn + e->n <= vcn || e->vcn >= vcn + n)
			continue;
		if (refs_wcz_run(cmap, e)) {
			refs_log_ratelimited(REFS_LOG_WARN,
					     "refs: write refused: compressed data in a file with stream snapshots");
			return -EOPNOTSUPP;
		}
	}
	return 0;
}

/**
 * refs_wcz_map() - refs_wcz_range() over every run of a stream
 * @cmap: the container map
 * @m: the stream's runs
 *
 * Return: as refs_wcz_range().
 */
int refs_wcz_map(const struct refs_cmap *cmap, const struct refs_wext_map *m)
{
	return refs_wcz_range(cmap, m, 0, U64_MAX);
}

/**
 * refs_wcz_key_cmp() - the order of root 10 rows
 * @ctx: unused
 * @a: first key
 * @alen: its length
 * @b: second key
 * @blen: its length
 * @res: -1, 0 or 1
 *
 * The row type (u32 at +0x0C) first, then the container ID (u64 at
 * +0x00), then the index (u32 at +0x08), all unsigned (F-FEAT-035, V on
 * EXP-883 s2): with several containers all type 3 rows come first, then
 * the type 5 rows, then the type 7 rows.
 *
 * Return: 0; -REFS_EFSCORRUPTED for a key that is not 16 bytes.
 */
int refs_wcz_key_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		     u16 blen, int *res)
{
	u64 x, y;

	if (alen != REFS_CZ_KEY_LEN || blen != REFS_CZ_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	x = refs_le32(a + REFS_CZ_KEY_TYPE_OFF);
	y = refs_le32(b + REFS_CZ_KEY_TYPE_OFF);
	if (x == y) {
		x = refs_le64(a);
		y = refs_le64(b);
	}
	if (x == y) {
		x = refs_le32(a + REFS_CZ_KEY_INDEX_OFF);
		y = refs_le32(b + REFS_CZ_KEY_INDEX_OFF);
	}
	*res = x < y ? -1 : x > y;
	return 0;
}

static struct refs_wcz_cont *cz_find(struct refs_wcz *z, u64 id)
{
	u32 i;

	for (i = 0; i < z->n; i++)
		if (z->c[i].id == id)
			return &z->c[i];
	return NULL;
}

static int cz_add(struct refs_wcz *z, u64 id)
{
	struct refs_wcz_cont *c;

	if (cz_find(z, id))
		return 0;
	if (z->n == z->cap) {
		u32 nc = z->cap ? 2 * z->cap : 4;

		c = refs_zalloc((size_t)nc * sizeof(*c));
		if (!c)
			return -ENOMEM;
		if (z->c)
			memcpy(c, z->c, (size_t)z->n * sizeof(*c));
		refs_free(z->c);
		z->c = c;
		z->cap = nc;
	}
	z->c[z->n++].id = id;
	return 0;
}

struct wcz_load {
	struct refs_wcz *z;
	u32 from;	/* the containers this call loads: @from to the end */
	u8 last[REFS_CZ_KEY_LEN];
	bool any;
	int err;
};

/* Root 10: the order check, and the type 5 rows of the wanted containers */
static int load_cb(void *ctx, const struct refs_row *row)
{
	struct wcz_load *l = ctx;
	struct refs_wcz_cont *c;
	int order = 1;

	if (row->key_len == REFS_CZ_KEY_LEN && l->any)
		refs_wcz_key_cmp(NULL, l->last, REFS_CZ_KEY_LEN, row->key,
				 row->key_len, &order);
	if (row->key_len != REFS_CZ_KEY_LEN || (l->any && order >= 0)) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: root 10 rows not in the order the writer edits");
		l->err = -EOPNOTSUPP;
		return l->err;
	}
	memcpy(l->last, row->key, REFS_CZ_KEY_LEN);
	l->any = true;
	if (refs_le32(row->key + REFS_CZ_KEY_TYPE_OFF) != WCZ_ROW_CURRENT)
		return 0;
	c = cz_find(l->z, refs_le64(row->key));
	if (!c || c < l->z->c + l->from)
		return 0;	/* not wanted, or loaded by an earlier call */
	if (c->val || refs_le32(row->key + REFS_CZ_KEY_INDEX_OFF) ||
	    row->val_len < REFS_CZ_BM_DATA_OFF ||
	    memcmp(row->val, row->key, REFS_CZ_KEY_LEN) ||
	    row->val[REFS_CZ_BM_ONE_OFF] != 1 ||
	    row->val[REFS_CZ_BM_DATA_OFF_OFF] != REFS_CZ_BM_DATA_OFF) {
		l->err = -REFS_EFSCORRUPTED;
		return l->err;
	}
	c->first = refs_le64(row->val + REFS_CZ_BM_FIRST_OFF);
	c->bits = refs_le64(row->val + REFS_CZ_BM_BITS_OFF);
	if (!refs_in_bounds(row->val_len, REFS_CZ_BM_DATA_OFF,
			    (c->bits + 7) / 8)) {
		l->err = -REFS_EFSCORRUPTED;
		return l->err;
	}
	c->val = refs_alloc(row->val_len);
	if (!c->val) {
		l->err = -ENOMEM;
		return l->err;
	}
	memcpy(c->val, row->val, row->val_len);
	c->len = row->val_len;
	c->flags = row->flags;
	return 0;
}

/* Is bit @vlcn of container row @c set; -1 when outside it */
static int cz_bit(const struct refs_wcz_cont *c, u64 vlcn)
{
	u64 k;

	if (vlcn < c->first || vlcn - c->first >= c->bits)
		return -1;
	k = vlcn - c->first;
	return !!(c->val[REFS_CZ_BM_DATA_OFF + k / 8] & (1U << (k % 8)));
}

/* The type 5 rows of the containers z->c[@before..] (refs_wcz_prepare()) */
static int cz_load(struct refs_wcz *z, struct refs_wtx *tx, u32 before)
{
	struct wcz_load l = { .z = z, .from = before };
	const struct refs_pageref *root;
	struct refs_wtx_tbl tbl;
	struct refs_tree t = {};
	u32 i;
	int ret;

	ret = refs_wtx_global_tbl(REFS_ROOT_COMPRESSION, &tbl);
	if (ret)
		return ret;
	root = refs_wtx_root(tx, REFS_ROOT_COMPRESSION);
	if (!root)
		return -EINVAL;
	if (refs_wtx_peek(tx, tbl.table_id, root))
		return -EAGAIN;
	t.pc = tx->pc;
	t.cmap = refs_global_roots[REFS_ROOT_COMPRESSION].real ? NULL :
		 tx->cmap;
	t.root = root;
	t.table_id = tbl.table_id;
	/*
	 * no order check by the tree walk: load_cb() refuses rows that are
	 * not in the order the writer edits (a healthy volume is refused,
	 * not reported as damaged)
	 */
	ret = refs_tree_iter(&t, load_cb, &l, NULL);
	if (l.err)
		ret = l.err;
	if (ret > 0)
		ret = 0;
	for (i = before; !ret && i < z->n; i++)
		if (!z->c[i].val || z->c[i].first != z->c[i].id * 2 *
		    tx->cmap->n)
			ret = -REFS_EFSCORRUPTED;
	return ret;
}

/*
 * The row kinds a change may release from a compressed container: the
 * written row (0x50, or the checksummed one with integrity streams), and
 * a row of zeros (0x40, or 0xC0 with integrity streams), which keeps its
 * virtual clusters in the type 5 row (F-WR-083 (1) W-2, V on EXP-900)
 */
static bool wcz_flags_ok(const struct refs_wext_map *m,
			 const struct refs_wext *e, bool integrity)
{
	if (e->flags == REFS_WEXT_UNWRITTEN)
		return true;
	if (integrity)
		return e->flags == m->g.csum_flag ||
		       e->flags == REFS_WEXT_ZEROED;
	return e->flags == REFS_WEXT_WRITTEN;
}

/**
 * refs_wcz_prepare() - load and check what a change of compressed runs
 *	needs, before anything changes
 * @z: the set (zeroed before the first call; the calls of one operation
 *	add to it)
 * @tx: the transaction
 * @m: the stream's runs
 * @vcn: first cluster of the range the change may release or rewrite
 * @end: the cluster after it (U64_MAX: to the end)
 * @rc: the root 6 rows loaded for the range, or NULL
 * @integrity: the stream has integrity streams
 *
 * Every run in the range that lies in a compressed or compacted container
 * must be a written row of a container with both bits: 0x50, or in a file
 * with integrity streams the checksummed row (0xD0 at 4 KiB; 053 C-3,
 * F-FEAT-074, V: compaction keeps such rows and their digests, which are
 * those of the uncompressed data), or a row of zeros (0x40, 0xC0) whose
 * clusters a delete, truncate or write releases the same way (F-WR-083
 * (1) W-2, V on EXP-900); root 6 must not count any of
 * its clusters, and each of its clusters must have its bit set in the
 * container's type 5 row.
 *
 * Return: 0; -EAGAIN (root 10 changed in this transaction: commit first);
 * -EOPNOTSUPP (with a log line); -REFS_EFSCORRUPTED; -ENOMEM; a reader
 * error.
 */
int refs_wcz_prepare(struct refs_wcz *z, struct refs_wtx *tx,
		     const struct refs_wext_map *m, u64 vcn, u64 end,
		     const struct refs_wrc *rc, bool integrity)
{
	const struct refs_wpolicy_feat *fp;
	u32 i, before = z->n;
	u64 k;
	int ret = 0;

	for (i = 0; !ret && i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];
		const struct refs_cont *c;

		if (e->vcn + e->n <= vcn || e->vcn >= end ||
		    !refs_wcz_run(tx->cmap, e))
			continue;
		c = cont_of(tx->cmap, e->vlcn);
		if (refs_wpolicy_feat_get(refs_wver_key(tx->pc->v), &fp) ||
		    !fp->cz_free_known ||
		    (integrity && !m->g.csum_flag) ||
		    !wcz_flags_ok(m, e, integrity) ||
		    (c->flags & (REFS_CONT_FLAG_COMPRESSED |
				 REFS_CONT_FLAG_COMPACTED)) !=
		    (REFS_CONT_FLAG_COMPRESSED | REFS_CONT_FLAG_COMPACTED)) {
			refs_log_ratelimited(REFS_LOG_WARN,
					     "refs: write refused: compressed data in a row of another kind (spec 053)");
			return -EOPNOTSUPP;
		}
		for (k = 0; k < e->n; k++)
			if (refs_wrc_entry(rc, e->vlcn + k)) {
				refs_log_ratelimited(REFS_LOG_WARN,
						     "refs: write refused: shared compressed clusters (spec 053)");
				return -EOPNOTSUPP;
			}
		ret = cz_add(z, c->id);
	}
	if (ret)
		return ret;
	if (z->n > before) {
		ret = cz_load(z, tx, before);
		if (ret)
			return ret;
	}
	/* every cluster the change may release is in use now */
	for (i = 0; i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];
		struct refs_wcz_cont *c;

		if (e->vcn + e->n <= vcn || e->vcn >= end ||
		    !refs_wcz_run(tx->cmap, e))
			continue;
		c = cz_find(z, cont_of(tx->cmap, e->vlcn)->id);
		for (k = 0; k < e->n; k++)
			if (cz_bit(c, e->vlcn + k) != 1)
				return -REFS_EFSCORRUPTED;
	}
	return 0;
}

/**
 * refs_wcz_owns() - is a virtual LCN a cluster of a compressed container
 * @cmap: the container map
 * @vlcn: the cluster
 *
 * Return: true when its container has bit 0x2 or 0x8 (F-FEAT-027).
 */
bool refs_wcz_owns(const struct refs_cmap *cmap, u64 vlcn)
{
	const struct refs_cont *c = cont_of(cmap, vlcn);

	return c && (c->flags & (REFS_CONT_FLAG_COMPRESSED |
				 REFS_CONT_FLAG_COMPACTED));
}

/**
 * refs_wcz_release() - a compressed cluster no longer referenced
 * @z: the set its container was prepared in (refs_wcz_prepare())
 * @cmap: the container map
 * @vlcn: the cluster
 *
 * Its bit in the type 5 row is cleared and counted (F-WR-083 (1)).
 *
 * Return: 0; -EOPNOTSUPP for a container that was not prepared;
 * -REFS_EFSCORRUPTED for a bit that is clear (released twice).
 */
int refs_wcz_release(struct refs_wcz *z, const struct refs_cmap *cmap,
		     u64 vlcn)
{
	const struct refs_cont *cc = cont_of(cmap, vlcn);
	struct refs_wcz_cont *c = z && cc ? cz_find(z, cc->id) : NULL;
	u64 k;

	if (!c || !c->val)
		return -EOPNOTSUPP;
	if (cz_bit(c, vlcn) != 1)
		return -REFS_EFSCORRUPTED;
	k = vlcn - c->first;
	c->val[REFS_CZ_BM_DATA_OFF + k / 8] &= ~(1U << (k % 8));
	c->freed++;
	return 0;
}

/* The value of row @key in the transaction's view of a table, into @val */
static int tx_row(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		  const struct refs_pageref *root, const u8 *key, u16 klen,
		  u8 *val, u32 max, u32 *len)
{
	struct refs_tree_step *steps;
	struct refs_wnode leaf;
	u32 depth, pos;
	bool found, exact;
	int ret;

	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, tbl, root, key, klen, steps, REFS_MAX_DEPTH,
			    &depth, &found);
	if (!ret)
		ret = refs_wtx_load(tx, tbl, &steps[depth - 1].ref, depth == 1,
				    &leaf);
	refs_free(steps);
	if (ret)
		return ret;
	ret = refs_wnode_search(&leaf, key, klen, &pos, &exact);
	if (!ret && (!exact || pos >= leaf.nrows))
		ret = -REFS_EFSCORRUPTED;
	if (!ret && leaf.rows[pos].val_len > max)
		ret = -REFS_EFSCORRUPTED;
	if (!ret) {
		memcpy(val, leaf.rows[pos].val, leaf.rows[pos].val_len);
		*len = leaf.rows[pos].val_len;
	}
	refs_wnode_release(&leaf);
	return ret;
}

/* Container rows +0x20 and the root area's +0x48 of one container table */
static int store_cont(struct refs_wcz *z, struct refs_wtx *tx,
		      const struct refs_wpolicy *pol, unsigned int idx,
		      u64 total)
{
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	struct refs_wtree *wt;
	struct refs_wtree_tx ctx;
	struct refs_wnode *n;
	u8 key[REFS_CONT_KEY_LEN] = {}, *val;
	u32 i, len, used;
	int ret = refs_wtx_global_tbl(idx, &tbl);

	if (ret)
		return ret;
	wt = refs_zalloc(sizeof(*wt));
	val = refs_alloc(WCZ_CONT_VMAX);
	if (!wt || !val) {
		refs_free(wt);
		refs_free(val);
		return -ENOMEM;
	}
	ret = refs_wobj_tree_open(tx, &tbl, refs_global_roots[idx].real ?
				  NULL : tx->cmap, refs_wtx_root(tx, idx), pol,
				  &t, wt, &ctx, NULL);
	memcpy(key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8);
	for (i = 0; !ret && i < z->n; i++) {
		if (!z->c[i].freed)
			continue;
		refs_put_le64(key + REFS_CONT_KEY_ID_OFF, z->c[i].id);
		ret = tx_row(tx, &tbl, &wt->root, key, sizeof(key), val,
			     WCZ_CONT_VMAX, &len);
		if (!ret && len < WCZ_CONT_USED + 4)
			ret = -REFS_EFSCORRUPTED;
		if (ret)
			break;
		used = refs_le32(val + WCZ_CONT_USED);
		if (used < z->c[i].freed) {
			ret = -REFS_EFSCORRUPTED;
			break;
		}
		refs_put_le32(val + WCZ_CONT_USED, used - z->c[i].freed);
		ret = refs_wtree_update(wt, key, sizeof(key), val, len, 0);
	}
	/* the root is dirty after the edits: its area's +0x48 */
	if (!ret) {
		n = refs_wtx_dirty_node(tx, tbl.table_id, &wt->root);
		if (!n || !n->tsa || n->tsa_len < WCZ_AREA_FREED + 8 ||
		    refs_le64(n->tsa + WCZ_AREA_FREED) < total)
			ret = -REFS_EFSCORRUPTED;
		else
			refs_put_le64(n->tsa + WCZ_AREA_FREED,
				      refs_le64(n->tsa + WCZ_AREA_FREED) -
				      total);
	}
	if (!ret)
		ret = refs_wtree_store_root(wt, idx);
	refs_wtree_close(wt);
	refs_free(wt);
	refs_free(val);
	return ret;
}

/**
 * refs_wcz_store() - write the accounting of the released clusters
 * @z: the set
 * @tx: the transaction
 *
 * The type 5 rows of root 10 with their cleared bits, each container's row
 * +0x20 lowered by its count and the container table root's +0x48 by the
 * total, in both copies of the container table (F-WR-083 (1)); nothing
 * when no cluster was released.
 *
 * Return: 0 or the tree writer's error (the caller fails the transaction);
 * -REFS_EFSCORRUPTED when a counter is below what is subtracted.
 */
int refs_wcz_store(struct refs_wcz *z, struct refs_wtx *tx)
{
	const struct refs_wpolicy *pol;
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	struct refs_wtree *wt;
	struct refs_wtree_tx ctx;
	u64 total = 0;
	u32 i;
	int ret;

	for (i = 0; i < z->n; i++)
		total += z->c[i].freed;
	if (!total)
		return 0;
	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
	if (!ret)
		ret = refs_wtx_global_tbl(REFS_ROOT_COMPRESSION, &tbl);
	if (ret)
		return ret;
	tbl.cmp = refs_wcz_key_cmp;
	wt = refs_zalloc(sizeof(*wt));
	if (!wt)
		return -ENOMEM;
	ret = refs_wobj_tree_open(tx, &tbl,
				  refs_global_roots[REFS_ROOT_COMPRESSION].real ?
				  NULL : tx->cmap,
				  refs_wtx_root(tx, REFS_ROOT_COMPRESSION), pol,
				  &t, wt, &ctx, NULL);
	for (i = 0; !ret && i < z->n; i++) {
		if (!z->c[i].freed)
			continue;
		ret = refs_wtree_update(wt, z->c[i].val, REFS_CZ_KEY_LEN,
					z->c[i].val, z->c[i].len,
					z->c[i].flags);
	}
	if (!ret)
		ret = refs_wtree_store_root(wt, REFS_ROOT_COMPRESSION);
	refs_wtree_close(wt);
	refs_free(wt);
	if (!ret)
		ret = store_cont(z, tx, pol, REFS_ROOT_CONTAINER, total);
	if (!ret)
		ret = store_cont(z, tx, pol, REFS_ROOT_CONTAINER2, total);
	for (i = 0; !ret && i < z->n; i++)
		z->c[i].freed = 0;
	return ret;
}

/**
 * refs_wcz_free() - release the rows held
 * @z: the set (emptied)
 */
void refs_wcz_free(struct refs_wcz *z)
{
	u32 i;

	if (!z)
		return;
	for (i = 0; i < z->n; i++)
		refs_free(z->c[i].val);
	refs_free(z->c);
	z->c = NULL;
	z->n = 0;
	z->cap = 0;
}
