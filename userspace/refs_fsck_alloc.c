// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_alloc.c - the allocator (spec 058 R8, R9, R10): counts that do
 * not match the bitmaps, clusters in use that are marked free, and clusters
 * marked in use that nothing owns. ReFS 1.x does the same with another
 * allocator in refs_fsck_v1x.c. Userspace only.
 *
 * Each repair is one commit. A step repairs its own class only; the write
 * core never hands out a cluster that is in use but marked free, whichever
 * step runs (refs_fsck_commit()).
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_wtx.h"

/* ---- R10: the counts ---- */

struct wrong {
	enum refs_atab tbl;
	u64 start;
};

struct counts {
	struct wrong *w;
	u32 n;
	u32 cap;
	u8 *val;	/* the corrected copy of the row being read */
	u32 vcap;
};

static u64 set_bits(const u8 *b, u64 n)
{
	u64 i, set = 0;

	for (i = 0; i < n; i++)
		set += b[i / 8] >> (i % 8) & 1;
	return set;
}

/*
 * The count a row has to have; false when its form does not tell: a row
 * without a bitmap that is neither all free nor all in use (F-WR-016)
 */
static bool right_count(const struct refs_row *row, u16 *want)
{
	u64 len;

	if (row->key_len != REFS_AROW_KEY_LEN || row->val_len < REFS_AROW_BM_OFF)
		return false;
	len = refs_le64(row->key + 8);
	if (row->val[REFS_AROW_BMOFF_OFF] == REFS_AROW_BMOFF_BITMAP) {
		u64 room = (u64)(row->val_len - REFS_AROW_BM_OFF) * 8;

		if (len > room || len > REFS_AROW_BM_MAX)
			return false;
		*want = len - set_bits(row->val + REFS_AROW_BM_OFF, len);
		return true;
	}
	/* a reservation of 3.1 to 3.3: all free (F-WR-125) */
	if (refs_le16(row->val + REFS_AROW_FLAGS_OFF) != 6)
		return false;
	*want = len > U16_MAX ? U16_MAX : len;
	return true;
}

static int count_row(void *ctx, enum refs_atab tbl, struct refs_row *row)
{
	struct counts *c = ctx;
	u16 want;

	if (!right_count(row, &want) ||
	    refs_le16(row->val + REFS_AROW_FREE_OFF) == want)
		return 0;
	if (c->n == c->cap) {
		u32 cap = c->cap ? 2 * c->cap : 64;
		void *n = realloc(c->w, cap * sizeof(*c->w));

		if (!n)
			return -ENOMEM;
		c->w = n;
		c->cap = cap;
	}
	c->w[c->n++] = (struct wrong){ tbl, refs_le64(row->key) };
	if (row->val_len > c->vcap) {
		void *n = realloc(c->val, row->val_len);

		if (!n)
			return -ENOMEM;
		c->val = n;
		c->vcap = row->val_len;
	}
	memcpy(c->val, row->val, row->val_len);
	refs_put_le16(c->val + REFS_AROW_FREE_OFF, want);
	row->val = c->val;
	return 0;
}

/*
 * The allocator has the right counts in memory; a row replaced by itself is
 * written by the commit, the sums of the tables are with every commit. The
 * counters of the containers go along: with either wrong nothing else commits.
 */
static int write_counts(struct refs_ns *ns, struct refs_wtx *tx,
			const struct refs_strict_report *map, void *ctx)
{
	struct refs_alloc *al = tx->al_ctx;
	const struct counts *c = ctx;
	bool any = false;
	u32 i;
	int ret;

	(void)ns;
	ret = refs_fsck_write_conts(tx, map, &any);
	for (i = 0; !ret && i < c->n; i++) {
		const struct refs_atable *t = &al->t[c->w[i].tbl];
		int k = refs_atable_lookup(t, c->w[i].start);

		ret = k < 0 ? -ENOENT :
		      refs_fsck_rewrite(al, c->w[i].tbl, k, t->rows[k].nc);
	}
	return ret;
}

/**
 * refs_fsck_fix_count() - R10: free counts and sums from the bitmaps
 * @dev: the device of a step
 * @ctx: not used
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_count(struct refs_dev *dev, void *ctx)
{
	struct counts c = {};
	struct refs_aopen_opts o = { .row = count_row, .row_ctx = &c };
	int ret;

	(void)ctx;
	ret = refs_fsck_commit_cls(dev, &o, NULL, REFS_CLS_COUNT, write_counts,
				   &c);
	free(c.w);
	free(c.val);
	return ret;
}

/* ---- R15: the separators ---- */

/* How many commits a repair makes: with little room each corrects a part */
#define SEP_COMMITS	64

/*
 * Every commit of the write core corrects separators (refs_alloc_settle());
 * a row put back as it is makes sure that there is something to settle
 */
static int write_sep(struct refs_ns *ns, struct refs_wtx *tx,
		     const struct refs_strict_report *map, void *ctx)
{
	struct refs_alloc *al = tx->al_ctx;
	const struct refs_asep *s = al->sep.r;
	int k;

	(void)ns;
	(void)map;
	*(u32 *)ctx = al->sep.n;
	if (!al->sep.n)
		return REFS_FSCK_NO_CHANGE;
	k = refs_atable_lookup(&al->t[s->tbl], s->start);
	return k < 0 ? -ENOENT :
	       refs_fsck_rewrite(al, s->tbl, k, al->t[s->tbl].rows[k].nc);
}

/**
 * refs_fsck_fix_sep() - R15: the separators of the allocator's tables
 * @dev: the device of a step
 * @ctx: not used
 *
 * The writer up to 2.0.0-beta6 made them copies of a row's key (F-WR-141).
 *
 * Return: 0 or an error; -ENOSPC when they are still not all right after
 * SEP_COMMITS commits.
 */
int refs_fsck_fix_sep(struct refs_dev *dev, void *ctx)
{
	u32 i, left = 1;
	int ret = 0;

	(void)ctx;
	for (i = 0; !ret && left && i <= SEP_COMMITS; i++)
		ret = refs_fsck_commit(dev, NULL, NULL, write_sep, &left);
	return ret ? ret : left ? -ENOSPC : 0;
}

/* ---- R8, R9: the bits ---- */

static bool data_bit(const struct refs_strict_report *map, u64 lcn)
{
	return map->data[lcn / 8] >> (lcn % 8) & 1;
}

/*
 * The table that says whether @lcn is allocated (F-WR-034): a row of table
 * 0x22 or 0x20 goes before table 0x21. The part of the fixed set that is in
 * table 0x22 too (F-WR-033) is not for a repair to change.
 */
static int table_of(const struct refs_alloc *al, u64 lcn, enum refs_atab *tbl)
{
	const struct refs_arun *a = &al->fixed.part[REFS_FP_AREA24];

	if (lcn >= a->start && lcn < a->start + a->len)
		return -EOPNOTSUPP;
	*tbl = REFS_AT_SMALL;
	if (refs_atable_lookup(&al->t[REFS_AT_SMALL], lcn) >= 0)
		return 0;
	*tbl = REFS_AT_CONTAINER;
	if (refs_atable_lookup(&al->t[REFS_AT_CONTAINER], lcn) >= 0)
		return 0;
	*tbl = REFS_AT_MEDIUM;
	return 0;
}

/* ---- R16: +0x16 of full rows ---- */

/*
 * 0xFFFF says that a full row has no file data; with file data it is the
 * number of the other clusters, 0 for none (F-WR-139). F-WR-140: read
 * without harm, so a row over several containers of both kinds, which has no
 * one right value, stays as it is; the check does not name it either.
 */
static int write_nc(struct refs_ns *ns, struct refs_wtx *tx,
		    const struct refs_strict_report *map, void *ctx)
{
	struct refs_alloc *al = tx->al_ctx;
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	bool any = false;
	int ret = 0;
	u32 i;

	(void)ns;
	(void)ctx;
	for (i = 0; !ret && i < t->n; i++) {
		const struct refs_arow *r = &t->rows[i];
		u64 c, data = 0;

		if (r->fmt != 2 || !refs_arow_is_used(r) ||
		    r->nc != REFS_AROW_NC_USED)
			continue;
		for (c = 0; c < r->len; c++)
			data += data_bit(map, r->start + c);
		if (!data || (data < r->len && r->len > al->cont_clusters))
			continue;
		ret = refs_fsck_rewrite(al, REFS_AT_MEDIUM, i,
					(u16)(r->len - data));
		any = true;
	}
	return ret ? ret : any ? 0 : REFS_FSCK_NO_CHANGE;
}

/**
 * refs_fsck_fix_nc() - R16: the metadata counts of full rows
 * @dev: the device of a step
 * @ctx: not used
 *
 * The writer up to 2.0.0-beta9 wrote 0xFFFF for file data alone.
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_nc(struct refs_dev *dev, void *ctx)
{
	return refs_fsck_commit(dev, NULL, NULL, write_nc, ctx);
}

struct bits {
	enum refs_strict_cls cls;
};

/* What +0x28 of a container leaves out: file data and fixed parts (F-WR-078) */
static bool uncounted(const struct refs_alloc *al,
		      const struct refs_strict_report *map, u64 lcn)
{
	u32 i;

	if (data_bit(map, lcn))
		return true;
	for (i = 0; i < REFS_FP_COUNT; i++)
		if (i != REFS_FP_CTL0 && i != REFS_FP_CTL1 &&
		    lcn >= al->fixed.part[i].start &&
		    lcn - al->fixed.part[i].start < al->fixed.part[i].len)
			return true;
	return false;
}

/*
 * As meta_short() for the count of a container (+0x28, 3.2 to 3.4): with the
 * clusters in use that are marked free it must come to what the checker
 * counted without them, plus them
 */
static u64 meta_short_cont(const struct refs_alloc *al,
			   const struct refs_strict_report *map, u64 at, u64 n)
{
	const struct refs_acont *c = NULL;
	u64 want, i;
	u32 k;

	if (uncounted(al, map, at))
		return 0;
	for (k = 0; k < al->ncont && !c; k++)
		if (at >= al->cont[k].start &&
		    at < al->cont[k].start + al->cont[k].len)
			c = &al->cont[k];
	for (k = 0; c && k < map->nfix; k++)
		if (map->fix[k].cls == REFS_CLS_CONT &&
		    map->fix[k].dir == c->id && map->fix[k].at == 0x28)
			break;
	if (!c || k == map->nfix)
		return n;	/* the count was right without them */
	want = map->fix[k].want;
	for (k = 0; k < map->nruns; k++) {
		const struct refs_strict_run *r = &map->runs[k];

		for (i = 0; r->cls == REFS_CLS_INUSE && i < r->len; i++)
			want += r->lcn + i >= c->start &&
				r->lcn + i < c->start + c->len &&
				!uncounted(al, map, r->lcn + i);
	}
	return want <= c->meta ? 0 : want - c->meta < n ? want - c->meta : n;
}

/*
 * How many of the @n metadata clusters at @at, about to be marked in use,
 * the row's own count of metadata (+0x16) lacks: a lost bit alone leaves
 * that count right, a cluster freed by mistake took it along (F-WR-016)
 */
static u64 meta_short(const struct refs_alloc *al, enum refs_atab tbl,
		      const struct refs_strict_report *map, u64 at, u64 n)
{
	const struct refs_atable *t = &al->t[tbl];
	int k = refs_atable_lookup(t, at);
	const struct refs_arow *r;
	u64 i, have = n;

	if (k < 0 || t->rows[k].fmt != 2)
		return meta_short_cont(al, map, at, n);
	r = &t->rows[k];
	for (i = 0; r->bm && i < r->len; i++)
		have += (r->bm[i / 8] >> (i % 8) & 1) &&
			!data_bit(map, r->start + i);
	return have <= r->nc ? 0 : have - r->nc < n ? have - r->nc : n;
}

/* Mark [@at, @at + @n), all of one row */
static int mark_used(struct refs_alloc *al, enum refs_atab tbl,
		     const struct refs_strict_report *map, u64 at, u64 n)
{
	u64 k = data_bit(map, at) ? 0 : meta_short(al, tbl, map, at, n);
	int ret = 0;

	if (k)
		ret = refs_atable_set(al, tbl, at, k, true);
	if (!ret && k < n)
		ret = refs_atable_set(al, tbl, at + k, n - k, false);
	return ret;
}

/* The lost clusters in [@lo, @hi) */
static u64 lost(const struct refs_strict_report *map, u64 lo, u64 hi)
{
	u64 n = 0;
	u32 i;

	for (i = 0; i < map->nruns; i++) {
		const struct refs_strict_run *r = &map->runs[i];
		u64 a = r->lcn > lo ? r->lcn : lo;
		u64 b = r->lcn + r->len < hi ? r->lcn + r->len : hi;

		if (r->cls == REFS_CLS_LEAK && a < b)
			n += b - a;
	}
	return n;
}

/*
 * meta_lost() on 3.4 where the checker has no rule for +0x28: what the
 * count is above the metadata clusters still owned, so that it never falls
 * below them or below 0
 */
static u64 meta_lost_34(const struct refs_alloc *al,
			const struct refs_strict_report *map, u64 at, u64 n)
{
	u64 i, end, owned, more;
	u32 k;

	for (k = 0; k < al->ncont; k++)
		if (at >= al->cont[k].start &&
		    at < al->cont[k].start + al->cont[k].len)
			break;
	if (k == al->ncont)
		return 0;
	end = al->cont[k].start + al->cont[k].len;
	owned = refs_alloc_cont_alloc(al, al->cont[k].start, al->cont[k].len);
	more = lost(map, at, end);
	for (i = al->cont[k].start; i < end; i++)
		more += data_bit(map, i);
	owned -= more < owned ? more : owned;
	more = al->cont[k].meta > owned ? al->cont[k].meta - owned : 0;
	return more < n ? more : n;
}

/*
 * How many of the @n lost clusters at @at, the first ones, were metadata.
 * Nothing tells it of one cluster, but the counts say how many of all lost
 * ones were: a row's own (+0x16, format 2), else the container's (+0x28 on
 * 3.2 to 3.4; 3.1 keeps no such count and the answer does not matter). The
 * runs are freed in order, so what is lost from @at on is still in use.
 */
static u64 meta_lost(const struct refs_alloc *al, enum refs_atab tbl,
		     const struct refs_strict_report *map, u64 at, u64 n)
{
	const struct refs_atable *t = &al->t[tbl];
	int k = refs_atable_lookup(t, at);
	const struct refs_arow *r = k < 0 ? NULL : &t->rows[k];
	u64 i, have = 0, more, cont, data = 0;

	if (r && r->fmt == 2) {
		for (i = 0; r->bm && i < r->len; i++)
			have += (r->bm[i / 8] >> (i % 8) & 1) &&
				!data_bit(map, r->start + i);
		have -= lost(map, at, r->start + r->len);
		more = r->nc > have ? r->nc - have : 0;
		return more < n ? more : n;
	}
	if (al->vkey == 4 && map->unsure28)
		return meta_lost_34(al, map, at, n);
	/* the last ones of a container are taken as its lost file data */
	cont = at / al->cont_clusters * al->cont_clusters;
	for (i = 0; i < map->nruns; i++)
		if (map->runs[i].cls == REFS_CLS_CONT && map->runs[i].lcn == cont)
			data = map->runs[i].len;
	more = lost(map, at, cont + al->cont_clusters);
	more = more > data ? more - data : 0;
	return more < n ? more : n;
}

static int mark_free(struct refs_alloc *al, enum refs_atab tbl,
		     const struct refs_strict_report *map, u64 at, u64 n)
{
	u64 k = meta_lost(al, tbl, map, at, n);
	/* not for this commit's own pages: the checkpoint in force has them */
	int ret = refs_hold_insert(&al->hold, at, n, al->seq + 1);

	if (!ret && k)
		ret = refs_atable_clear(al, tbl, at, k, true);
	if (!ret && k < n)
		ret = refs_atable_clear(al, tbl, at + k, n - k, false);
	return ret;
}

static int write_run(struct refs_alloc *al, const struct refs_strict_report *map,
		     const struct refs_strict_run *run)
{
	bool set = run->cls == REFS_CLS_INUSE;
	u64 at = run->lcn, end = run->lcn + run->len, n;
	enum refs_atab tbl, next;
	int ret, k;

	for (; at < end; at += n) {
		ret = table_of(al, at, &tbl);
		if (ret)
			return ret;
		k = refs_atable_lookup(&al->t[tbl], at);
		for (n = 1; at + n < end && n < U32_MAX; n++) {
			if (table_of(al, at + n, &next) || next != tbl ||
			    !((at + n) % al->cont_clusters) ||
			    data_bit(map, at) != data_bit(map, at + n) ||
			    uncounted(al, map, at) !=
			    uncounted(al, map, at + n) ||
			    refs_atable_lookup(&al->t[tbl], at + n) != k)
				break;
		}
		ret = set ? mark_used(al, tbl, map, at, n) :
			    mark_free(al, tbl, map, at, n);
		if (ret)
			return ret;
	}
	return 0;
}

static int write_runs(struct refs_wtx *tx, const struct refs_strict_report *map,
		      enum refs_strict_cls cls)
{
	u32 i;
	int ret = 0;

	for (i = 0; !ret && i < map->nruns; i++)
		if (map->runs[i].cls == cls)
			ret = write_run(tx->al_ctx, map, &map->runs[i]);
	return ret;
}

static int write_bits(struct refs_ns *ns, struct refs_wtx *tx,
		      const struct refs_strict_report *map, void *ctx)
{
	const struct bits *b = ctx;
	u32 i;

	(void)ns;
	for (i = 0; i < map->nruns; i++)
		if (map->runs[i].cls == b->cls)
			return write_runs(tx, map, b->cls);
	return REFS_FSCK_NO_CHANGE;
}

/**
 * refs_fsck_free_lost() - return the clusters nothing owns, in a commit
 * @tx: the transaction of refs_fsck_commit()
 * @map: what it gave its change
 *
 * Return: 0 or an error.
 */
int refs_fsck_free_lost(struct refs_wtx *tx,
			const struct refs_strict_report *map)
{
	return write_runs(tx, map, REFS_CLS_LEAK);
}

/**
 * refs_fsck_fix_inuse() - R9: mark clusters in use that are marked free
 * @dev: the device of a step
 * @ctx: not used
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_inuse(struct refs_dev *dev, void *ctx)
{
	struct bits b = { REFS_CLS_INUSE };

	(void)ctx;
	return refs_fsck_commit_cls(dev, NULL, NULL, b.cls, write_bits, &b);
}

/**
 * refs_fsck_fix_leak() - R8: return clusters nothing owns
 * @dev: the device of a step
 * @ctx: not used
 *
 * Refused while anything is left that could own them (FR-024,
 * refs_fsck_commit()).
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_leak(struct refs_dev *dev, void *ctx)
{
	struct bits b = { REFS_CLS_LEAK };

	(void)ctx;
	return refs_fsck_commit_cls(dev, NULL, NULL, b.cls, write_bits, &b);
}
