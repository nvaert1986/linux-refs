// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wrc.c - the block reference count table on the write side (spec
 * 055 T002, T003, T009, T010; spec 035 T030 to T033): the rows of root 6
 * an operation touches, checked and held in memory; the class of each
 * cluster; decrements; the changed rows written back through the tree
 * writer; the clusters with flag bits for the allocator's deny set.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed (V unless marked):
 *  - a row per 0x400 clusters at both cluster sizes: key u64 start
 *    (virtual LCN), u64 0x400; value 2,080 bytes: the key again, +0x10 a
 *    u32 whose bit 0 is required and whose upper bits are not read, +0x14
 *    u32 1, +0x18 the sum, one u16 per cluster from +0x1C, 4 trailing
 *    bytes (F-WR-046, Q-103 (7));
 *  - the count rule without exception (F-WR-046 "Reference counts,
 *    checked", 35 images): an entry's low 14 bits are the references
 *    minus one, the cluster is shared exactly when they are not 0, +0x18
 *    is the sum of the low 14 bits; 0x8000 and 0x4000 are deduplication's
 *    flags, never both, 0x4000 never with a count (F-WR-081);
 *  - a writer lowers the count and +0x18 and keeps the flags, +0x10 and
 *    the trailing bytes as found; rows stay when their entries reach 0;
 *    the writer never sets a flag and never writes a row with +0x10 bit 0
 *    clear (F-WR-046, F-WR-081, H that Windows accepts other kept header
 *    values: 055 FR-002);
 *  - flag bits only on 3.14 (deduplication, F-WR-081): elsewhere such a
 *    row is not on the allow-list (055 FR-004).
 * Owner decisions (2026-12-11): counts of entries with flag bits are not
 * lowered (055 O-1 not taken: every change touching them is refused,
 * FR-005); the allocator skips clusters with flag bits (O-2, FR-008).
 */
#include "refs_alloc.h"
#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_cont.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_volume.h"
#include "refs_wckpt.h"
#include "refs_wext.h"
#include "refs_wobj.h"
#include "refs_wpolicy.h"
#include "refs_wpolicy_feat.h"
#include "refs_wrc.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define WRC_ROOT	6	/* F-CKPT-035 */

#define WRC_TAIL_OFF	(REFS_WRC_ENT_OFF + 2 * REFS_WRC_RANGE)

/**
 * refs_wrc_class() - the class of an entry (055 FR-001)
 * @e: the u16 of root 6
 *
 * Return: REFS_WRC_FLAGGED with a flag bit, else REFS_WRC_SHARED when the
 * low 14 bits are not 0, else REFS_WRC_PLAIN.
 */
enum refs_wrc_cls refs_wrc_class(u16 e)
{
	if (e & REFS_WRC_FLAGS)
		return REFS_WRC_FLAGGED;
	return e & REFS_WRC_COUNT ? REFS_WRC_SHARED : REFS_WRC_PLAIN;
}

/**
 * refs_wrc_marks_void() - do the weak marks of root 6 no longer count
 * @vkey: version key (refs_wver_key())
 * @ckpt_flags: the flags of the checkpoint the transaction starts from
 *
 * A deduplicated 3.14 volume the write gate let in (F-CKPT-055, V): the
 * first commit of a session clears checkpoint flag 0x20, Windows wipes
 * every weak mark at its next mount and sets 0x20 again; no mark needs to
 * be kept or broken, only the counts must stay right.
 *
 * Return: true on such a volume.
 */
bool refs_wrc_marks_void(u8 vkey, u32 ckpt_flags)
{
	return vkey == 14 && (ckpt_flags == REFS_WCKPT_DEDUP_314 ||
			       ckpt_flags == REFS_WCKPT_DEDUP_314_CLEARED);
}

/**
 * refs_wrc_cls_of() - the class of an entry for the rows of @rc
 * @rc: the rows held, or NULL
 * @e: the u16 of root 6
 *
 * Where the weak marks no longer count (@rc->marks_void) an entry is
 * classed by its count alone; elsewhere as refs_wrc_class().
 *
 * Return: the class.
 */
enum refs_wrc_cls refs_wrc_cls_of(const struct refs_wrc *rc, u16 e)
{
	if (rc && rc->marks_void)
		e &= REFS_WRC_COUNT;
	return refs_wrc_class(e);
}

/**
 * refs_wrc_row_ok() - a root 6 row in a form the writer may change or meet
 *	(055 FR-001, FR-004)
 * @vkey: version key (refs_wver_key())
 * @key: the row's key
 * @klen: its length
 * @val: the row's value
 * @len: its length
 *
 * The layout of F-WR-046, +0x10 bit 0 set, +0x14 1, +0x18 the sum of the
 * low 14 bits; flag bits only where deduplication exists (3.14), never
 * both on one entry and 0x4000 never with a count (F-WR-081). The upper
 * bits of +0x10 and the trailing bytes are not read.
 *
 * Return: true when the row may be met and changed.
 */
bool refs_wrc_row_ok(u8 vkey, const u8 *key, u16 klen, const u8 *val,
		     u32 len)
{
	const struct refs_wpolicy_feat *fp;
	u32 i, sum = 0;

	if (klen != REFS_WRC_KEY_LEN || len != REFS_WRC_VAL_LEN ||
	    refs_le64(key + 8) != REFS_WRC_RANGE ||
	    memcmp(val, key, REFS_WRC_KEY_LEN) ||
	    !(refs_le32(val + REFS_WRC_HDR_OFF) & 1) ||
	    refs_le32(val + REFS_WRC_ONE_OFF) != 1 ||
	    refs_wpolicy_feat_get(vkey, &fp))
		return false;
	for (i = 0; i < REFS_WRC_RANGE; i++) {
		u16 e = refs_le16(val + REFS_WRC_ENT_OFF + 2 * i);

		if ((e & REFS_WRC_FLAGS) && !fp->rc_flags)
			return false;
		if ((e & REFS_WRC_FLAGS) == REFS_WRC_FLAGS ||
		    ((e & 0x4000) && (e & REFS_WRC_COUNT)))
			return false;
		sum += e & REFS_WRC_COUNT;
	}
	return sum == refs_le32(val + REFS_WRC_SUM_OFF);
}

/**
 * refs_wrc_row_dec() - lower one entry of a row value (055 FR-002)
 * @val: the value (REFS_WRC_VAL_LEN bytes)
 * @idx: the entry, 0 to 0x3FF
 * @marks_void: the weak marks no longer count (refs_wrc_marks_void())
 *
 * The count and +0x18 drop by one; flags, +0x10 and the trailing bytes
 * stay.
 *
 * Return: 0; -EOPNOTSUPP for an entry with flag bits unless @marks_void
 * (owner, O-1 not taken; F-CKPT-055); -REFS_EFSCORRUPTED for a count or
 * sum of 0.
 */
int refs_wrc_row_dec(u8 *val, u32 idx, bool marks_void)
{
	u8 *p = val + REFS_WRC_ENT_OFF + 2 * idx;
	u16 e = refs_le16(p);
	u32 sum = refs_le32(val + REFS_WRC_SUM_OFF);

	if (idx >= REFS_WRC_RANGE)
		return -EINVAL;
	if ((e & REFS_WRC_FLAGS) && !marks_void)
		return -EOPNOTSUPP;
	if (!(e & REFS_WRC_COUNT) || !sum)
		return -REFS_EFSCORRUPTED;
	refs_put_le16(p, e - 1);
	refs_put_le32(val + REFS_WRC_SUM_OFF, sum - 1);
	return 0;
}

static struct refs_wrc_row *wrc_row(const struct refs_wrc *rc, u64 vlcn)
{
	u32 lo = 0, hi = rc->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		struct refs_wrc_row *r = &rc->r[mid];

		if (vlcn < r->start)
			hi = mid;
		else if (vlcn >= r->start + REFS_WRC_RANGE)
			lo = mid + 1;
		else
			return r;
	}
	return NULL;
}

/* The runs of a map inside [vcn, end) that name clusters */
struct wrc_load {
	struct refs_wrc *rc;
	const struct refs_wext_map *m;
	u64 vcn;
	u64 end;
	bool old;
	int err;
};

/* Does row [start, start + 0x400) hold a cluster of a run in the range */
static bool wrc_overlaps(const struct wrc_load *l, u64 start)
{
	u32 i;

	for (i = 0; i < l->m->n; i++) {
		const struct refs_wext *e = &l->m->r[i];
		u64 lo, hi;

		if (e->flags == REFS_WEXT_NODATA || e->vcn + e->n <= l->vcn ||
		    e->vcn >= l->end)
			continue;
		lo = e->vlcn + (e->vcn < l->vcn ? l->vcn - e->vcn : 0);
		hi = e->vlcn + (e->vcn + e->n > l->end ? l->end - e->vcn : e->n);
		if (lo < start + REFS_WRC_RANGE && hi > start)
			return true;
	}
	return false;
}

static int wrc_room(struct refs_wrc *rc)
{
	struct refs_wrc_row *r;
	u32 cap;

	if (rc->n < rc->cap)
		return 0;
	cap = rc->cap ? 2 * rc->cap : 8;
	r = refs_zalloc(cap * sizeof(*r));
	if (!r)
		return -ENOMEM;
	if (rc->n)
		memcpy(r, rc->r, rc->n * sizeof(*r));
	refs_free(rc->r);
	rc->r = r;
	rc->cap = cap;
	return 0;
}

static int wrc_load_cb(void *ctx, const struct refs_row *row)
{
	struct wrc_load *l = ctx;
	struct refs_wrc_row *r;
	u64 start;
	u8 *val;
	u32 k;

	if (row->key_len != REFS_WRC_KEY_LEN) {
		l->err = -REFS_EFSCORRUPTED;
		return l->err;
	}
	start = refs_le64(row->key);
	if (start > U64_MAX - REFS_WRC_RANGE) {
		l->err = -REFS_EFSCORRUPTED;
		return l->err;
	}
	if (l->old) {
		/* release 2.3's rule on 3.1 to 3.3 (refs_wrc_load()) */
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: shared clusters on the volume (block reference count table not empty)");
		l->err = -EOPNOTSUPP;
		return l->err;
	}
	if (!wrc_overlaps(l, start) || wrc_row(l->rc, start))
		return 0;	/* not touched, or held already */
	if (!refs_wrc_row_ok(l->rc->vkey, row->key, row->key_len, row->val,
			     row->val_len)) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: a block reference count row at 0x%llx of another form",
				     (unsigned long long)start);
		l->err = -EOPNOTSUPP;
		return l->err;
	}
	l->err = wrc_room(l->rc);
	if (l->err)
		return l->err;
	val = refs_alloc(REFS_WRC_VAL_LEN);
	if (!val) {
		l->err = -ENOMEM;
		return l->err;
	}
	/* sorted by start: rows of an earlier load may lie above */
	for (k = l->rc->n; k && l->rc->r[k - 1].start > start; k--)
		;
	memmove(&l->rc->r[k + 1], &l->rc->r[k],
		(l->rc->n - k) * sizeof(*l->rc->r));
	r = &l->rc->r[k];
	r->val = val;
	memcpy(r->val, row->val, REFS_WRC_VAL_LEN);
	r->start = start;
	r->flags = row->flags;
	r->dirty = false;
	l->rc->n++;
	return 0;
}

/**
 * refs_wrc_old_rule() - does release 2.3's root 6 rule refuse a change
 * @vkey: version key (refs_wver_key())
 * @m: the stream's runs
 * @vcn: first cluster of the range
 * @end: the cluster after it (U64_MAX: to the end)
 *
 * Versions without the 2.4 rules (refs_wpolicy_feat_get(): 3.1 to 3.3)
 * keep release 2.3's: a change that names clusters (a run that maps data
 * inside [@vcn, @end)) is refused while root 6 holds any row; which
 * clusters are shared is not looked up there (F-WR-046).
 *
 * Return: true when @vkey has no 2.4 rules and the range names clusters.
 */
bool refs_wrc_old_rule(u8 vkey, const struct refs_wext_map *m, u64 vcn,
		       u64 end)
{
	const struct refs_wpolicy_feat *fp;
	u32 i;

	if (!m || !refs_wpolicy_feat_get(vkey, &fp))
		return false;
	for (i = 0; i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];

		if (e->flags != REFS_WEXT_NODATA && e->vcn + e->n > vcn &&
		    e->vcn < end)
			return true;
	}
	return false;
}

/**
 * refs_wrc_load() - the root 6 rows that hold clusters of a stream's runs
 *	inside [@vcn, @end)
 * @rc: the set, empty (zeroed) or holding rows of this operation's other
 *	streams (a row is held once)
 * @tx: the transaction
 * @m: the stream's runs
 * @vcn: first cluster of the range
 * @end: the cluster after it (U64_MAX: to the end)
 *
 * Read from the transaction's root 6 as the base checkpoint has it: a
 * root 6 this transaction changed already is -EAGAIN (the caller commits
 * and runs the operation again, as for records).
 *
 * Versions without the 2.4 rules keep release 2.3's (refs_wrc_old_rule()):
 * any row of root 6 at all refuses the change; no row is held.
 *
 * Return: 0; -EAGAIN; -EOPNOTSUPP for a row not in a form the writer
 * changes (another version's flags, +0x10 bit 0 clear, a wrong sum) or
 * for any row on such a version; a reader error.
 */
int refs_wrc_load(struct refs_wrc *rc, struct refs_wtx *tx,
		  const struct refs_wext_map *m, u64 vcn, u64 end)
{
	struct wrc_load l = { .rc = rc, .m = m, .vcn = vcn, .end = end };
	const struct refs_wpolicy_feat *fp;
	const struct refs_pageref *root;
	struct refs_wtx_tbl tbl;
	struct refs_tree t = {};
	int ret;

	if (!rc || !tx || !m || vcn >= end)
		return -EINVAL;
	rc->vkey = refs_wver_key(tx->pc->v);
	rc->marks_void = refs_wrc_marks_void(rc->vkey, tx->base.flags);
	/* 1.x has no root 6 of its kind, so not release 2.3's rule either */
	if (refs_wver_rf1x(rc->vkey))
		return -EOPNOTSUPP;
	if (!m->n)
		return 0;
	if (refs_wpolicy_feat_get(rc->vkey, &fp)) {
		l.old = refs_wrc_old_rule(rc->vkey, m, vcn, end);
		if (!l.old)
			return 0;	/* no cluster named in the range */
	}
	ret = refs_wtx_global_tbl(WRC_ROOT, &tbl);
	if (ret)
		return ret;
	root = refs_wtx_root(tx, WRC_ROOT);
	if (!root)
		return -EINVAL;
	if (refs_wtx_peek(tx, tbl.table_id, root))
		return -EAGAIN;	/* changed in this transaction: commit first */
	t.pc = tx->pc;
	t.cmap = refs_global_roots[WRC_ROOT].real ? NULL : tx->cmap;
	t.root = root;
	t.table_id = tbl.table_id;
	t.cmp = refs_cmp_u64_pair;
	ret = refs_tree_iter(&t, wrc_load_cb, &l, NULL);
	if (l.err)
		ret = l.err;
	if (ret > 0)
		ret = 0;
	return ret;
}

/**
 * refs_wrc_entry() - the entry of a cluster among the rows held
 * @rc: the set (NULL: no rows)
 * @vlcn: the cluster's virtual LCN
 *
 * Return: the u16, 0 when no row holds it (one name, F-WR-046).
 */
u16 refs_wrc_entry(const struct refs_wrc *rc, u64 vlcn)
{
	const struct refs_wrc_row *r = rc ? wrc_row(rc, vlcn) : NULL;

	return r ? refs_le16(r->val + REFS_WRC_ENT_OFF +
			     2 * (vlcn - r->start)) : 0;
}

/**
 * refs_wrc_check() - may the clusters of [@vcn, @end) be overwritten or
 *	released (055 FR-005)
 * @rc: the rows loaded for the range (refs_wrc_load())
 * @m: the stream's runs
 * @vcn: first cluster of the range
 * @end: the cluster after it
 *
 * Refused, before anything changes: a cluster whose entry carries a flag
 * bit (deduplicated clusters: the owner's decision of 2026-12-10, O-1 not
 * taken), except where the weak marks no longer count (F-CKPT-055,
 * refs_wrc_cls_of()), and a shared cluster in an unwritten run (not stated). A shared
 * cluster's count is lowered: the root 6 page that holds it is rewritten
 * from table 0x20's range (F-WR-017, gap D-5 answered 2026-12-11,
 * refs_wtx_kind()).
 *
 * Return: 0 or -EOPNOTSUPP (with one log line).
 */
int refs_wrc_check(const struct refs_wrc *rc, const struct refs_wext_map *m,
		   u64 vcn, u64 end)
{
	u32 i, k;

	for (k = 0; k < rc->n; k++) {
		const struct refs_wrc_row *r = &rc->r[k];

		for (i = 0; i < m->n; i++) {
			const struct refs_wext *e = &m->r[i];
			u64 lo, hi, c;

			if (e->flags == REFS_WEXT_NODATA ||
			    e->vcn + e->n <= vcn || e->vcn >= end)
				continue;
			lo = e->vlcn + (e->vcn < vcn ? vcn - e->vcn : 0);
			hi = e->vlcn + (e->vcn + e->n > end ? end - e->vcn :
					e->n);
			if (lo < r->start)
				lo = r->start;
			if (hi > r->start + REFS_WRC_RANGE)
				hi = r->start + REFS_WRC_RANGE;
			for (c = lo; c < hi; c++) {
				u16 en = refs_le16(r->val + REFS_WRC_ENT_OFF +
						   2 * (c - r->start));
				enum refs_wrc_cls cls = refs_wrc_cls_of(rc, en);

				if (cls == REFS_WRC_FLAGGED ||
				    (cls == REFS_WRC_SHARED &&
				     e->flags == REFS_WEXT_UNWRITTEN)) {
					refs_log_ratelimited(REFS_LOG_WARN,
							     "refs: write refused: %s",
							     cls == REFS_WRC_FLAGGED ?
							     "deduplicated clusters" :
							     "shared unwritten clusters");
					return -EOPNOTSUPP;
				}
			}
		}
	}
	return 0;
}

/**
 * refs_wrc_dec() - one reference of a shared cluster goes (055 FR-002)
 * @rc: the rows held
 * @vlcn: the cluster
 *
 * Return: 0; -EOPNOTSUPP for an entry with flag bits;
 * -REFS_EFSCORRUPTED for a cluster no row holds or a count of 0.
 */
int refs_wrc_dec(struct refs_wrc *rc, u64 vlcn)
{
	struct refs_wrc_row *r = rc ? wrc_row(rc, vlcn) : NULL;
	int ret;

	if (!r)
		return -REFS_EFSCORRUPTED;
	ret = refs_wrc_row_dec(r->val, (u32)(vlcn - r->start), rc->marks_void);
	if (!ret)
		r->dirty = true;
	return ret;
}

/**
 * refs_wrc_dirty() - did a decrement change a row
 * @rc: the rows held
 *
 * Return: true when refs_wrc_store() has something to write.
 */
bool refs_wrc_dirty(const struct refs_wrc *rc)
{
	u32 i;

	for (i = 0; rc && i < rc->n; i++)
		if (rc->r[i].dirty)
			return true;
	return false;
}

/**
 * refs_wrc_store() - the changed rows into root 6 (055 FR-002, FR-003)
 * @rc: the rows held
 * @tx: the transaction
 *
 * Each changed row is updated under its key with its row flags; rows are
 * never removed or added.
 *
 * Return: 0 or the tree writer's error (the caller fails the
 * transaction).
 */
int refs_wrc_store(struct refs_wrc *rc, struct refs_wtx *tx)
{
	const struct refs_wpolicy *pol;
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	struct refs_wtree *wt;
	struct refs_wtree_tx ctx;
	u8 key[REFS_WRC_KEY_LEN];
	u32 i;
	int ret;

	if (!refs_wrc_dirty(rc))
		return 0;
	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
	if (!ret)
		ret = refs_wtx_global_tbl(WRC_ROOT, &tbl);
	if (ret)
		return ret;
	tbl.cmp = refs_cmp_u64_pair;
	wt = refs_zalloc(sizeof(*wt));
	if (!wt)
		return -ENOMEM;
	ret = refs_wobj_tree_open(tx, &tbl,
				  refs_global_roots[WRC_ROOT].real ? NULL :
				  tx->cmap, refs_wtx_root(tx, WRC_ROOT), pol, &t,
				  wt, &ctx, NULL);
	for (i = 0; !ret && i < rc->n; i++) {
		if (!rc->r[i].dirty)
			continue;
		refs_put_le64(key, rc->r[i].start);
		refs_put_le64(key + 8, REFS_WRC_RANGE);
		ret = refs_wtree_update(wt, key, sizeof(key), rc->r[i].val,
					REFS_WRC_VAL_LEN, rc->r[i].flags);
		if (!ret)
			rc->r[i].dirty = false;
	}
	if (!ret)
		ret = refs_wtree_store_root(wt, WRC_ROOT);
	refs_wtree_close(wt);
	refs_free(wt);
	return ret;
}

/**
 * refs_wrc_free() - release the rows held
 * @rc: the set (emptied)
 */
void refs_wrc_free(struct refs_wrc *rc)
{
	u32 i;

	if (!rc)
		return;
	for (i = 0; i < rc->n; i++)
		refs_free(rc->r[i].val);
	refs_free(rc->r);
	rc->r = NULL;
	rc->n = 0;
	rc->cap = 0;
}

/* The flagged clusters of every row, as real runs */
struct wrc_deny {
	struct refs_volume *vol;
	struct refs_hold *deny;
	u64 clusters;
	u64 run;	/* the run being built: first real LCN, length */
	u64 len;
	int err;
};

static int deny_flush(struct wrc_deny *d)
{
	int ret = 0;

	if (d->len) {
		ret = refs_hold_reserve(d->deny, 1);
		if (!ret)
			ret = refs_hold_insert(d->deny, d->run, d->len, 0);
		d->clusters += d->len;
	}
	d->len = 0;
	return ret;
}

static int deny_cb(void *ctx, const struct refs_row *row)
{
	struct wrc_deny *d = ctx;
	u64 start, lcn;
	u32 i;

	if (row->key_len != REFS_WRC_KEY_LEN || row->val_len != REFS_WRC_VAL_LEN)
		return 0;	/* the allow-list refuses such rows */
	start = refs_le64(row->key);
	for (i = 0; i < REFS_WRC_RANGE; i++) {
		u16 e = refs_le16(row->val + REFS_WRC_ENT_OFF + 2 * i);

		if (!(e & REFS_WRC_FLAGS))
			continue;
		d->err = refs_vlcn_to_lcn(&d->vol->cmap, start + i, &lcn);
		if (d->err)
			return d->err;
		if (d->len && lcn == d->run + d->len) {
			d->len++;
			continue;
		}
		d->err = deny_flush(d);
		if (d->err)
			return d->err;
		d->run = lcn;
		d->len = 1;
	}
	return 0;
}

/**
 * refs_wrc_deny() - the clusters the allocator must not hand out (055
 *	FR-008, owner question O-2)
 * @vol: the volume (its newest checkpoint)
 * @deny: an empty run list; gets the real runs of every cluster whose
 *	entry carries a flag bit
 * @clusters: set to their number
 *
 * Only where the 2.4 table says so (3.14); elsewhere the list stays
 * empty. A flag stays on a cluster later allocated from scanned space
 * (F-WR-046, F-WR-081): a cluster the writer took there would carry it
 * into a new file, whose changes FR-005 then refuses.
 *
 * Return: 0 or an error of the reader or the list.
 */
int refs_wrc_deny(struct refs_volume *vol, struct refs_hold *deny,
		  u64 *clusters)
{
	const struct refs_wpolicy_feat *fp;
	struct wrc_deny d = { .vol = vol, .deny = deny };
	struct refs_tree t = {};
	int ret;

	*clusters = 0;
	if (refs_wpolicy_feat_get(refs_wver_key(&vol->vbr), &fp) || !fp->rc_alloc_skip)
		return 0;
	t.pc = &vol->pc;
	t.cmap = refs_global_roots[WRC_ROOT].real ? NULL : &vol->cmap;
	t.root = &vol->ck.roots[WRC_ROOT];
	t.table_id = refs_global_roots[WRC_ROOT].table_id;
	t.cmp = refs_cmp_u64_pair;
	ret = refs_tree_iter(&t, deny_cb, &d, NULL);
	if (d.err)
		ret = d.err;
	if (ret > 0)
		ret = 0;
	if (!ret)
		ret = deny_flush(&d);
	*clusters = d.clusters;
	return ret;
}
