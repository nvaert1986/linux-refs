// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_alloc.c - the allocator of the writer on ReFS 1.1 and 1.2: its
 * three bitmap tables read and checked, places taken and given back, the hold
 * and the undo log (spec 057 T032, T034; FR-019 to FR-023, FR-051).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed: F-WR-092 (the rows and the words that follow from the
 * bitmap), F-V1X-044 (rows of table 0x0C are fixed, the 0x0D bits of the runs
 * stay set, a new range adds a row and a bit of table 0x0E), F-V1X-051 (which
 * table a page's cluster belongs to).
 *
 * Writer choices, not format facts:
 *  - only the three tables are read, no other tree: a cluster in use that is
 *    marked free is found when its table or file is opened for a change
 *    (refs_w1x_data_check(), refs_w1x_own_check()), not at the mount;
 *  - what is freed is held until the checkpoint that frees it is flushed,
 *    also when it was taken in the same transaction: that costs space for one
 *    commit and needs no list of what is new;
 *  - the lowest free clusters first, as Windows did; a run of clusters lies
 *    within one row;
 *  - a commit writes each page of the three tables at most once, so clear
 *    blocks for all of them, asked before a change begins
 *    (refs_w1x_commit_room()), are enough whatever the change touches;
 *  - every change is prepared (memory, checks) before the first bit moves, so
 *    a call that fails has changed nothing.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_wckpt.h"
#include "refs_wobj.h"
#include "refs_wpolicy.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define RANGE_BLOCKS	0x1000U			/* 64 MiB, a bit of table 0x0E */
#define RANGE_CLUSTERS	(RANGE_BLOCKS / REFS_W1X_CLUSTER)
/*
 * Ranges a row of table 0x0E covers at most, 16 GiB: seven rows on the 100 GiB
 * volumes of both versions; F-WR-092 names the one row of a small volume
 */
#define ROW_RANGES	256U
#define ROW_FIXED	0x38U			/* offset of the bitmap */
#define ROW_KEY		0x10U
/* +0x28 of a new row of table 0x0D, as Windows' own (F-V1X-044) */
#define ROW_NEW_W28	0xFFFDU

static const u8 tab_shift[REFS_W1X_TABS] = { 12, 2, 0 };
static const u8 tab_id[REFS_W1X_TABS] = { 0x0E, 0x0D, 0x0C };

/* What an entry of the log undoes */
enum undo_op {
	UNDO_TAKE,	/* clusters taken */
	UNDO_FREE,	/* clusters given back */
	UNDO_RUN_TAKE,	/* a block of the runs taken */
	UNDO_RUN_FREE,
	UNDO_HOLD,	/* blocks held */
	UNDO_ROW,	/* a row of table 0x0D added */
};

struct refs_w1x_undo {
	enum undo_op op;
	bool dirty;	/* the row's flag before the change */
	u64 start;
	u32 n;
};

static int alloc_bad(enum refs_w1x_tab t, const char *what)
{
	refs_err_ratelimited("table 0x%x: %s", tab_id[t], what);
	return -REFS_EFSCORRUPTED;
}

/* FR-051: the allocator says free what something else says is used */
static int alloc_marks_free(const char *what, u64 block)
{
	refs_err_ratelimited("allocator marks a used cluster free: %s at block 0x%llx",
			     what, (unsigned long long)block);
	return -EROFS;
}

static bool bit_get(const u8 *bm, u32 i)
{
	return bm[i / 8] & (1U << (i % 8));
}

static u32 bm_len(u32 bits)
{
	return (bits + 63) / 64 * 8;
}

/* The row of table @t that holds @block, or NULL */
static struct refs_w1x_arow *row_of(const struct refs_w1x_alloc *a,
				    enum refs_w1x_tab t, u64 block)
{
	const struct refs_w1x_atab *tab = &a->tab[t];
	u32 lo = 0, hi = tab->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		struct refs_w1x_arow *r = &tab->rows[mid];

		if (block < r->start)
			hi = mid;
		else if (block >= r->start + ((u64)r->bits << tab_shift[t]))
			lo = mid + 1;
		else
			return r;
	}
	return NULL;
}

/* The row of table 0x0E for a 64 MiB range, and its bit; there is one always */
static struct refs_w1x_arow *range_row(const struct refs_w1x_alloc *a,
				       u64 range, u32 *bit)
{
	*bit = (u32)(range % ROW_RANGES);
	return &a->tab[REFS_W1X_0E].rows[range / ROW_RANGES];
}

/* Is any of the @n clusters from @cluster on one of the 0x0C runs' */
static bool in_runs(const struct refs_w1x_alloc *a, u64 cluster, u64 n)
{
	const struct refs_w1x_atab *tab = &a->tab[REFS_W1X_0C];
	u64 lo = cluster * REFS_W1X_CLUSTER, hi = lo + n * REFS_W1X_CLUSTER;
	u32 i;

	for (i = 0; i < tab->n; i++)
		if (tab->rows[i].start < hi &&
		    tab->rows[i].start + tab->rows[i].bits > lo)
			return true;
	return false;
}

/* ---- load ---- */

struct load {
	struct refs_w1x_alloc *a;
	enum refs_w1x_tab t;
	u64 *pages;		/* the blocks of the pages read */
	u32 npages;
	u32 cap;
	bool nomem;
	const struct refs_w1x_mend *mend;
};

static void load_page(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct load *l = ctx;
	void *n = refs_alloc_grow(l->pages, &l->cap, sizeof(*l->pages),
				  l->npages + 1);

	if (!n) {
		l->nomem = true;
		return;
	}
	l->pages = n;
	l->pages[l->npages++] = lcns[0];
}

/* The words of a row that do not come from its bitmap */
static int row_form(const struct refs_w1x_alloc *a, enum refs_w1x_tab t,
		    const struct refs_row *row)
{
	const u8 *v = row->val;
	u64 start, blocks;
	u32 bits;

	if (row->key_len != ROW_KEY || row->val_len < ROW_FIXED ||
	    memcmp(row->key, v, ROW_KEY))
		return alloc_bad(t, "form of a row");
	start = refs_le64(v);
	blocks = refs_le64(v + 0x08);
	bits = refs_le32(v + 0x14);
	if (!bits || blocks != (u64)bits << tab_shift[t] ||
	    blocks > a->nblocks || start > a->nblocks - blocks ||
	    refs_le32(v + 0x18) != tab_shift[t])
		return alloc_bad(t, "range of a row");
	if (refs_le32(v + 0x10) != row->val_len ||
	    refs_le32(v + 0x30) != ROW_FIXED ||
	    refs_le32(v + 0x34) != bm_len(bits) ||
	    row->val_len != ROW_FIXED + bm_len(bits))
		return alloc_bad(t, "words of a row");
	if (t == REFS_W1X_0E &&
	    (start % ((u64)ROW_RANGES * RANGE_BLOCKS) || bits > ROW_RANGES ||
	     (bits < ROW_RANGES && start + blocks != a->nblocks)))
		return alloc_bad(t, "a row that is not 16 GiB or the rest of the volume");
	if (t == REFS_W1X_0D && (start % RANGE_BLOCKS || bits != RANGE_CLUSTERS))
		return alloc_bad(t, "a row that is not one 64 MiB range");
	return 0;
}

static int load_row(void *ctx, const struct refs_row *row)
{
	struct load *l = ctx;
	struct refs_w1x_atab *tab = &l->a->tab[l->t];
	const u8 *v = row->val;
	struct refs_w1x_arow r = {};
	u32 from, run, i;
	void *n;
	int ret;

	ret = row_form(l->a, l->t, row);
	if (ret)
		return ret;
	r.start = refs_le64(v);
	r.bits = refs_le32(v + 0x14);
	r.w28 = refs_le64(v + 0x28);
	if (tab->n) {
		const struct refs_w1x_arow *p = &tab->rows[tab->n - 1];

		if (r.start < p->start + ((u64)p->bits << tab_shift[l->t]))
			return alloc_bad(l->t, "order of the rows");
	}
	refs_w1x_bm_words(v + ROW_FIXED, r.bits, &r.clear, &from, &run);
	if (refs_le32(v + 0x1C) != r.clear || refs_le32(v + 0x20) != from ||
	    refs_le32(v + 0x24) != run) {
		if (!l->mend)
			return alloc_bad(l->t, "a row's words against its bitmap");
		r.dirty = l->mend->words;
	}
	for (i = r.bits; i < 8 * bm_len(r.bits); i++)
		if (bit_get(v + ROW_FIXED, i))
			return alloc_bad(l->t, "bits behind a row's bitmap");
	n = refs_alloc_grow(tab->rows, &tab->cap, sizeof(*tab->rows), tab->n + 1);
	if (!n)
		return -ENOMEM;
	tab->rows = n;
	r.bm = refs_alloc(bm_len(r.bits));
	if (!r.bm)
		return -ENOMEM;
	memcpy(r.bm, v + ROW_FIXED, bm_len(r.bits));
	tab->rows[tab->n++] = r;
	return 0;
}

/* A block of the runs that must be in use */
static int run_used(const struct refs_w1x_alloc *a, u64 block, const char *what)
{
	const struct refs_w1x_arow *r = row_of(a, REFS_W1X_0C, block);

	if (r && !bit_get(r->bm, (u32)(block - r->start)))
		return alloc_marks_free(what, block);
	return r ? 0 : 1;
}

/* The three tables against each other, their own pages and the fixed blocks */
static int load_check(struct load *l, const struct refs_volume *vol)
{
	struct refs_w1x_alloc *a = l->a;
	const struct refs_w1x_atab *d = &a->tab[REFS_W1X_0D];
	const struct refs_w1x_atab *c = &a->tab[REFS_W1X_0C];
	const u64 fixed[] = { 0, REFS_V1X_SUPB_BLOCK, a->nblocks - 2,
			      a->nblocks - 3, vol->sb.ckpt_lcn[0],
			      vol->sb.ckpt_lcn[1] };
	const u32 nranges = (u32)(a->nblocks / RANGE_BLOCKS);
	u32 i, k = 0, bit;
	int ret;

	/* each row begins where row_form() allows, so the number says it all */
	if (a->tab[REFS_W1X_0E].n != (nranges + ROW_RANGES - 1) / ROW_RANGES)
		return alloc_bad(REFS_W1X_0E, "rows that do not cover the volume");
	for (i = 0; i < nranges; i++) {
		const struct refs_w1x_arow *e = range_row(a, i, &bit);
		bool row = k < d->n && d->rows[k].start == (u64)i * RANGE_BLOCKS;

		if (row != bit_get(e->bm, bit))
			return alloc_bad(REFS_W1X_0E, "a bit against the rows of table 0x0D");
		a->free += row ? d->rows[k].clear : RANGE_CLUSTERS;
		k += row;
	}
	for (i = 0; i < c->n; i++) {
		u64 cl = c->rows[i].start / REFS_W1X_CLUSTER;
		u64 end = (c->rows[i].start + c->rows[i].bits - 1) /
			  REFS_W1X_CLUSTER;

		for (; cl <= end; cl++) {
			const struct refs_w1x_arow *r =
				row_of(a, REFS_W1X_0D, cl * REFS_W1X_CLUSTER);

			if (!r || !bit_get(r->bm, cl % RANGE_CLUSTERS))
				return alloc_marks_free("a run of table 0x0C",
							cl * REFS_W1X_CLUSTER);
		}
	}
	for (i = 0; i < ARRAY_SIZE(fixed); i++) {
		ret = run_used(a, fixed[i], "a fixed block");
		if (ret)
			return ret < 0 ? ret :
			       alloc_bad(REFS_W1X_0C, "no run over a fixed block");
	}
	for (i = 0; i < l->npages; i++) {
		ret = run_used(a, l->pages[i], "an allocator page");
		if (ret < 0)
			return ret;
		if (ret) {
			refs_err("not supported yet: an allocator page outside the runs of table 0x0C (OQ-26), block 0x%llx",
				 (unsigned long long)l->pages[i]);
			return -EOPNOTSUPP;
		}
	}
	return 0;
}

/**
 * refs_w1x_alloc_load() - read the allocator tables of a volume
 * @a: overwritten; release with refs_w1x_alloc_release()
 * @vol: an open volume of 1.1 or 1.2
 *
 * Reads tables 0x0E, 0x0D and 0x0C and nothing else. Every word of their rows
 * is checked, the tables against each other, and that their own pages, the
 * superblocks and the checkpoints are marked in use inside the runs.
 *
 * Return: 0; -REFS_EFSCORRUPTED for rows F-WR-092 does not describe or tables
 * that disagree; -EROFS when a block or cluster that is certainly in use is
 * marked free; -EOPNOTSUPP for a volume that is not 1.x, with an allocator
 * page outside the runs (OQ-26) or with an unknown word +0x28 in a row; or
 * the reader's error.
 */
int refs_w1x_alloc_load(struct refs_w1x_alloc *a, const struct refs_volume *vol)
{
	return refs_w1x_alloc_load_mend(a, vol, NULL);
}

/**
 * refs_w1x_alloc_load_mend() - the same for a repair (spec 058 R8 to R10)
 * @a: as refs_w1x_alloc_load()
 * @vol: the same
 * @m: NULL, or what may be wrong and who puts it right before the tables are
 *	checked against each other
 *
 * Return: as refs_w1x_alloc_load(), or the error of @m->fix.
 */
int refs_w1x_alloc_load_mend(struct refs_w1x_alloc *a,
			     const struct refs_volume *vol,
			     const struct refs_w1x_mend *m)
{
	struct load l = { .a = a, .mend = m };
	struct refs_pctx pc = vol->pc;
	int ret = 0;
	u32 t;

	memset(a, 0, sizeof(*a));
	if (!refs_wver_rf1x(refs_wver_key(&vol->vbr)) ||
	    vol->ck.nroots < 1 + REFS_W1X_TABS)
		return -EOPNOTSUPP;
	a->nblocks = vol->vbr.v1x_blocks;
	a->seq = 1;
	if (!a->nblocks || a->nblocks % RANGE_BLOCKS)
		return -REFS_EFSCORRUPTED;
	pc.seen = load_page;
	pc.seen_ctx = &l;
	for (t = 0; t < REFS_W1X_TABS && !ret; t++) {
		struct refs_tree tr = { .pc = &pc, .root = &vol->ck.roots[1 + t],
					.table_id = tab_id[t] };

		l.t = t;
		ret = refs_tree_iter(&tr, load_row, &l, NULL);
	}
	if (!ret && l.nomem)
		ret = -ENOMEM;
	if (!ret && m)
		ret = m->fix(m->ctx, a);
	if (!ret)
		ret = load_check(&l, vol);
	refs_free(l.pages);
	a->pages = l.npages;
	a->keep = REFS_W1X_KEEP_LARGE;
	if (ret)
		refs_w1x_alloc_release(a);
	return ret;
}

/**
 * refs_w1x_alloc_twin() - both slots get the last checkpoint before a take
 * @a: the allocator, loaded
 * @vol: its volume, not shut down cleanly (refs_w1x_dirty())
 *
 * The other slot holds an older checkpoint, or a torn one. What only that one
 * names is free now, and so is what an interrupted commit wrote. So before the
 * first take the newest checkpoint is written there too, with its clock, as
 * the driver does at every read-write mount (F-V1X-032; spec 057 FR-009): no
 * slot names a free cluster any more when the first one is used. Nothing is
 * written here.
 *
 * Return: 0, -ENOMEM, or the error of the reader or of refs_w1x_ckpt_copy().
 */
int refs_w1x_alloc_twin(struct refs_w1x_alloc *a, const struct refs_volume *vol)
{
	u64 to = vol->sb.ckpt_lcn[1 - vol->ck.copy];
	u8 *base = refs_alloc(REFS_V1X_BLOCK_SIZE);
	u8 *twin = refs_alloc(REFS_V1X_BLOCK_SIZE);
	int ret = base && twin ? 0 : -ENOMEM;

	if (!ret)
		ret = refs_read_v1x_block(vol->dev, &vol->vbr, vol->ck.lcn, base);
	if (!ret)
		ret = refs_w1x_ckpt_copy(&vol->vbr, base, vol->ck.lcn, to, twin);
	refs_free(base);
	if (ret) {
		refs_free(twin);
		return ret;
	}
	refs_free(a->twin);
	a->twin = twin;
	a->twin_at = to * REFS_V1X_BLOCK_SIZE;
	return 0;
}

/**
 * refs_w1x_alloc_release() - free what the allocator owns
 * @a: the allocator, or NULL
 */
void refs_w1x_alloc_release(struct refs_w1x_alloc *a)
{
	u32 t, i;

	if (!a)
		return;
	for (t = 0; t < REFS_W1X_TABS; t++) {
		for (i = 0; i < a->tab[t].n; i++)
			refs_free(a->tab[t].rows[i].bm);
		refs_free(a->tab[t].rows);
	}
	refs_free(a->hold.runs);
	refs_free(a->log);
	refs_free(a->twin);
	memset(a, 0, sizeof(*a));
}

/**
 * refs_w1x_arow_size() - bytes of a row's value
 * @r: the row
 *
 * Return: 0x38 and the bitmap in whole u64.
 */
u32 refs_w1x_arow_size(const struct refs_w1x_arow *r)
{
	return ROW_FIXED + bm_len(r->bits);
}

/**
 * refs_w1x_arow_encode() - the value of a row, with its words recomputed
 * @t: the table
 * @r: the row
 * @out: gets the value; its first 16 bytes are the row's key
 * @outmax: room in @out
 *
 * Return: 0, or -ENOSPC when @outmax is less than refs_w1x_arow_size().
 */
int refs_w1x_arow_encode(enum refs_w1x_tab t, const struct refs_w1x_arow *r,
			 u8 *out, u32 outmax)
{
	u32 size = refs_w1x_arow_size(r), clear, from, run;

	if (outmax < size)
		return -ENOSPC;
	memset(out, 0, ROW_FIXED);
	memcpy(out + ROW_FIXED, r->bm, size - ROW_FIXED);
	refs_w1x_bm_words(r->bm, r->bits, &clear, &from, &run);
	refs_put_le64(out, r->start);
	refs_put_le64(out + 0x08, (u64)r->bits << tab_shift[t]);
	refs_put_le32(out + 0x10, size);
	refs_put_le32(out + 0x14, r->bits);
	refs_put_le32(out + 0x18, tab_shift[t]);
	refs_put_le32(out + 0x1C, clear);
	refs_put_le32(out + 0x20, from);
	refs_put_le32(out + 0x24, run);
	refs_put_le64(out + 0x28, r->w28);
	refs_put_le32(out + 0x30, ROW_FIXED);
	refs_put_le32(out + 0x34, size - ROW_FIXED);
	return 0;
}

/* ---- changes and their undo ---- */

/* Room for @nlog log entries and @nhold held runs, before anything changes */
static int prepare(struct refs_w1x_alloc *a, u32 nlog, u32 nhold)
{
	void *n;

	if (a->poisoned)
		return -EIO;
	if (nhold && refs_hold_reserve(&a->hold, nhold))
		return -ENOMEM;
	n = refs_alloc_grow(a->log, &a->logcap, sizeof(*a->log), a->nlog + nlog);
	if (!n)
		return -ENOMEM;
	a->log = n;
	return 0;
}

static void log_add(struct refs_w1x_alloc *a, enum undo_op op, bool dirty,
		    u64 start, u32 n)
{
	a->log[a->nlog++] = (struct refs_w1x_undo){ op, dirty, start, n };
}

/* Sets or clears @n bits of a row; all of them have the other value */
static void bits_put(struct refs_w1x_arow *r, u32 from, u32 n, bool set)
{
	u32 i;

	for (i = from; i < from + n; i++) {
		if (set)
			r->bm[i / 8] |= (u8)(1U << (i % 8));
		else
			r->bm[i / 8] &= (u8)~(1U << (i % 8));
	}
	r->clear += set ? -n : n;
	r->dirty = true;
}

/* @n clusters of one row change; logged unless @op is an undo's */
static void clusters_put(struct refs_w1x_alloc *a, u64 cluster, u32 n, bool set,
			 bool log)
{
	struct refs_w1x_arow *r = row_of(a, REFS_W1X_0D,
					 cluster * REFS_W1X_CLUSTER);

	if (log)
		log_add(a, set ? UNDO_TAKE : UNDO_FREE, r->dirty, cluster, n);
	bits_put(r, (u32)(cluster % RANGE_CLUSTERS), n, set);
	a->free += set ? -(u64)n : n;
}

/* The row of table 0x0D of range @range goes, and its bit in table 0x0E */
static void range_remove(struct refs_w1x_alloc *a, u64 range, bool dirty)
{
	struct refs_w1x_atab *d = &a->tab[REFS_W1X_0D];
	struct refs_w1x_arow *r = row_of(a, REFS_W1X_0D, range * RANGE_BLOCKS);
	u32 i = (u32)(r - d->rows), bit;
	struct refs_w1x_arow *e = range_row(a, range, &bit);

	refs_free(r->bm);
	if (r->added)
		a->nadded--;
	memmove(r, r + 1, (size_t)(d->n - i - 1) * sizeof(*r));
	d->n--;
	bits_put(e, bit, 1, false);
	e->dirty = dirty;
}

/* A row for a range that has none; everything in it is free (FR-022) */
static int range_add(struct refs_w1x_alloc *a, u64 range)
{
	struct refs_w1x_atab *d = &a->tab[REFS_W1X_0D];
	u32 i, bit;
	struct refs_w1x_arow *e = range_row(a, range, &bit);
	struct refs_w1x_arow r = { .start = range * RANGE_BLOCKS,
				   .bits = RANGE_CLUSTERS,
				   .clear = RANGE_CLUSTERS, .w28 = ROW_NEW_W28,
				   .dirty = true, .added = true };
	void *n = refs_alloc_grow(d->rows, &d->cap, sizeof(*d->rows), d->n + 1);

	if (!n)
		return -ENOMEM;
	d->rows = n;
	r.bm = refs_zalloc(bm_len(r.bits));
	if (!r.bm)
		return -ENOMEM;
	for (i = d->n; i && d->rows[i - 1].start > r.start; i--)
		d->rows[i] = d->rows[i - 1];
	d->rows[i] = r;
	d->n++;
	a->nadded++;
	log_add(a, UNDO_ROW, e->dirty, range, 1);
	bits_put(e, bit, 1, true);
	return 0;
}

/**
 * refs_w1x_alloc_mark() - a place in the log to go back to
 * @a: the allocator
 *
 * Return: the mark, for refs_w1x_alloc_undo(). It is void after the next
 * refs_w1x_alloc_checkpointed().
 */
u32 refs_w1x_alloc_mark(const struct refs_w1x_alloc *a)
{
	return a->nlog;
}

/**
 * refs_w1x_alloc_undo() - take back every change since a mark
 * @a: the allocator
 * @mark: from refs_w1x_alloc_mark(); 0 is the last checkpoint
 *
 * Bits, rows, free count and hold are as they were. The owners' rows
 * (refs_w1x_own.h) are not in the log: their holder keeps a copy
 * (refs_w1x_own_copy()) or drops them with the node they are in.
 */
void refs_w1x_alloc_undo(struct refs_w1x_alloc *a, u32 mark)
{
	while (a->nlog > mark) {
		const struct refs_w1x_undo *u = &a->log[--a->nlog];
		struct refs_w1x_arow *r;

		switch (u->op) {
		case UNDO_TAKE:
		case UNDO_FREE:
			clusters_put(a, u->start, u->n, u->op == UNDO_FREE,
				     false);
			row_of(a, REFS_W1X_0D, u->start * REFS_W1X_CLUSTER)->dirty =
				u->dirty;
			break;
		case UNDO_RUN_TAKE:
		case UNDO_RUN_FREE:
			r = row_of(a, REFS_W1X_0C, u->start);
			bits_put(r, (u32)(u->start - r->start), 1,
				 u->op == UNDO_RUN_FREE);
			r->dirty = u->dirty;
			break;
		case UNDO_HOLD:
			refs_hold_remove(&a->hold, u->start, u->n);
			break;
		case UNDO_ROW:
			range_remove(a, u->start, u->dirty);
			break;
		}
	}
}

/**
 * refs_w1x_alloc_checkpointed() - the changes so far are in a checkpoint
 * @a: the allocator
 *
 * Called when a commit has written its checkpoint: the log is empty, and what
 * is freed from now on belongs to the next checkpoint.
 */
void refs_w1x_alloc_checkpointed(struct refs_w1x_alloc *a)
{
	a->nlog = 0;
	a->seq++;
}

/**
 * refs_w1x_alloc_durable() - the next checkpoint in order is flushed
 * @a: the allocator
 *
 * Called once per refs_w1x_alloc_checkpointed(). What that checkpoint freed
 * may be used again (FR-020).
 */
void refs_w1x_alloc_durable(struct refs_w1x_alloc *a)
{
	if (a->dseq + 1 < a->seq)
		a->dseq++;
	refs_hold_release(&a->hold, a->dseq);
}

/**
 * refs_w1x_held() - is a block still held
 * @a: the allocator
 * @block: first block
 * @n: blocks
 *
 * Return: true when one of them was freed and the checkpoint that frees it is
 * not flushed.
 */
bool refs_w1x_held(const struct refs_w1x_alloc *a, u64 block, u32 n)
{
	return refs_hold_overlaps(&a->hold, block, n, NULL);
}

/**
 * refs_w1x_hold() - hold blocks until the running checkpoint is flushed
 * @a: the allocator
 * @block: first block
 * @n: blocks; those that are held already stay as they are
 *
 * Return: 0, -EIO or -ENOMEM (nothing is held then).
 */
int refs_w1x_hold(struct refs_w1x_alloc *a, u64 block, u32 n)
{
	bool whole = !refs_w1x_held(a, block, n);
	u64 end = block + n;
	int ret;

	ret = prepare(a, whole ? 1 : n, whole ? 1 : n);
	if (ret)
		return ret;
	while (block < end) {
		u64 from = block;

		while (block < end && (whole || !refs_w1x_held(a, block, 1)))
			block++;
		/* cannot fail: the room is there and the run is not held */
		if (block > from &&
		    !refs_hold_insert(&a->hold, from, block - from, a->seq))
			log_add(a, UNDO_HOLD, false, from, (u32)(block - from));
		while (block < end && refs_w1x_held(a, block, 1))
			block++;
	}
	return 0;
}

/* ---- clusters ---- */

/**
 * refs_w1x_data_check() - are clusters in use, as something says (FR-051)
 * @a: the allocator
 * @cluster: first cluster, of an extent row or an owner's row
 * @n: clusters
 *
 * Return: 0; -EROFS when one is marked free or lies in a run of table 0x0C;
 * -REFS_EFSCORRUPTED for clusters outside the volume.
 */
int refs_w1x_data_check(const struct refs_w1x_alloc *a, u64 cluster, u64 n)
{
	u64 all = a->nblocks / REFS_W1X_CLUSTER, i;

	if (!n || n > all || cluster > all - n)
		return alloc_bad(REFS_W1X_0D, "clusters outside the volume");
	if (in_runs(a, cluster, n)) {
		refs_err_ratelimited("cluster 0x%llx is in a run of table 0x0C and in a table or file",
				     (unsigned long long)cluster);
		return -EROFS;
	}
	for (i = cluster; i < cluster + n; i++) {
		const struct refs_w1x_arow *r =
			row_of(a, REFS_W1X_0D, i * REFS_W1X_CLUSTER);

		if (!r || !bit_get(r->bm, (u32)(i % RANGE_CLUSTERS)))
			return alloc_marks_free("a cluster",
						i * REFS_W1X_CLUSTER);
	}
	return 0;
}

/*
 * The first run of at least @min clear bits of @bm that are not held, at most
 * @want of it. @range is the range the bitmap (NULL: all clear) covers.
 */
static bool find_run(const struct refs_w1x_alloc *a, const u8 *bm, u64 range,
		     u32 min, u32 want, u32 *from, u32 *len)
{
	u64 base = range * RANGE_BLOCKS;
	u32 i, cur = 0;

	for (i = 0; i < RANGE_CLUSTERS; i++) {
		if (bm && !(i % 8) && bm[i / 8] == 0xFF && !cur) {
			i += 7;
			continue;
		}
		if ((!bm || !bit_get(bm, i)) &&
		    !refs_w1x_held(a, base + i * REFS_W1X_CLUSTER,
				   REFS_W1X_CLUSTER)) {
			if (++cur < want)
				continue;
			i++;
			break;
		}
		if (cur >= min)
			break;
		cur = 0;
	}
	*from = i - cur;
	*len = cur;
	return cur >= min;
}

/*
 * Room in the runs for the pages a commit writes: each page of the three
 * tables, a new leaf for each row added to table 0x0D (@more of them still to
 * come) and one page for a root that grows a level
 */
static int commit_room(const struct refs_w1x_alloc *a, u32 more)
{
	u32 now, held, rows = a->nadded + more;
	u32 need = a->pages + (rows ? rows + 1 : 0);

	refs_w1x_run_room(a, &now, &held);
	if (now >= need)
		return 0;
	return now + held >= need ? -EBUSY : -ENOSPC;
}

/*
 * The same for @more new rows of table 0x0D. Those that were added before are
 * in the table after a commit, and need no block of their own then
 */
static int range_room(const struct refs_w1x_alloc *a, u32 more)
{
	int ret = commit_room(a, more);

	return ret == -ENOSPC && a->nadded ? -EBUSY : ret;
}

/**
 * refs_w1x_data_take() - take free clusters
 * @a: the allocator
 * @min: the fewest consecutive clusters that will do, at least 1
 * @want: the most, at least @min
 * @cluster: set to the first one
 * @got: set to their number, @min to @want
 *
 * The lowest run of @min free clusters that are not held, inside one 64 MiB
 * range. For file data and for a new cluster of a table.
 *
 * Return: 0; -ENOSPC; -EBUSY when there may be one after the next flushed
 * commit; -EINVAL, -EIO or -ENOMEM. Nothing is changed on an error. A range
 * without a row of table 0x0D is only begun when the runs have room for what
 * its row can add to the commit, and passed over else.
 */
int refs_w1x_data_take(struct refs_w1x_alloc *a, u32 min, u32 want,
		       u64 *cluster, u32 *got)
{
	const struct refs_w1x_atab *d = &a->tab[REFS_W1X_0D];
	u64 range, nranges = a->nblocks / RANGE_BLOCKS;
	bool busy = refs_hold_clusters(&a->hold);
	u32 k = 0, from, len;
	int ret;

	if (!min || want < min)
		return -EINVAL;
	ret = prepare(a, 2, 0);
	if (ret)
		return ret;
	for (range = 0; range < nranges; range++) {
		const struct refs_w1x_arow *r = NULL;

		if (k < d->n && d->rows[k].start == range * RANGE_BLOCKS)
			r = &d->rows[k++];
		if (r && r->clear < min)
			continue;
		if (!find_run(a, r ? r->bm : NULL, range, min, want, &from, &len))
			continue;
		if (!r) {
			ret = range_room(a, 1);
			if (ret) {
				busy |= ret == -EBUSY;
				continue;
			}
			ret = range_add(a, range);
			if (ret)
				return ret;
		}
		*cluster = range * RANGE_CLUSTERS + from;
		*got = len;
		clusters_put(a, *cluster, len, true, true);
		return 0;
	}
	return busy ? -EBUSY : -ENOSPC;
}

/**
 * refs_w1x_data_free() - give clusters back
 * @a: the allocator
 * @cluster: first cluster; the run may cross 64 MiB ranges
 * @n: clusters
 *
 * Their bits are cleared at once and they are held (FR-020).
 *
 * Return: 0, or an error of refs_w1x_data_check(), -EIO or -ENOMEM with
 * nothing changed.
 */
int refs_w1x_data_free(struct refs_w1x_alloc *a, u64 cluster, u32 n)
{
	u32 mark = refs_w1x_alloc_mark(a), len;
	int ret;

	ret = refs_w1x_data_check(a, cluster, n);
	for (; n && !ret; n -= len, cluster += len) {
		len = RANGE_CLUSTERS - (u32)(cluster % RANGE_CLUSTERS);
		if (len > n)
			len = n;
		ret = refs_w1x_hold(a, cluster * REFS_W1X_CLUSTER,
				    len * REFS_W1X_CLUSTER);
		if (!ret)
			ret = prepare(a, 1, 0);
		if (!ret)
			clusters_put(a, cluster, len, false, true);
	}
	if (ret)
		refs_w1x_alloc_undo(a, mark);
	return ret;
}

/* ---- blocks of the runs: pages of the three tables themselves ---- */

/**
 * refs_w1x_run_room() - the blocks of the runs that are clear
 * @a: the allocator
 * @now: set to those that may be used
 * @held: set to those that may be used after the next flushed commit
 */
void refs_w1x_run_room(const struct refs_w1x_alloc *a, u32 *now, u32 *held)
{
	const struct refs_w1x_atab *c = &a->tab[REFS_W1X_0C];
	u32 i, k;

	*now = 0;
	*held = 0;
	for (i = 0; i < c->n; i++)
		for (k = 0; k < c->rows[i].bits; k++) {
			if (bit_get(c->rows[i].bm, k))
				continue;
			if (refs_w1x_held(a, c->rows[i].start + k, 1))
				(*held)++;
			else
				(*now)++;
		}
}

/**
 * refs_w1x_run_take() - a block for a page of an allocator table
 * @a: the allocator
 * @block: set to the block: the lowest clear one of the runs
 *
 * Return: 0; -EBUSY when the only clear blocks are held; -ENOSPC when no
 * block is clear; -EIO or -ENOMEM.
 */
int refs_w1x_run_take(struct refs_w1x_alloc *a, u64 *block)
{
	struct refs_w1x_atab *c = &a->tab[REFS_W1X_0C];
	bool held = false;
	u32 i, k;
	int ret;

	ret = prepare(a, 1, 0);
	if (ret)
		return ret;
	for (i = 0; i < c->n; i++) {
		struct refs_w1x_arow *r = &c->rows[i];

		for (k = 0; k < r->bits; k++) {
			if (bit_get(r->bm, k))
				continue;
			if (refs_w1x_held(a, r->start + k, 1)) {
				held = true;
				continue;
			}
			*block = r->start + k;
			log_add(a, UNDO_RUN_TAKE, r->dirty, *block, 1);
			bits_put(r, k, 1, true);
			return 0;
		}
	}
	return held ? -EBUSY : -ENOSPC;
}

/**
 * refs_w1x_run_free() - give a block of the runs back
 * @a: the allocator
 * @block: the place of a page of table 0x0E, 0x0D or 0x0C
 *
 * Only the block's bit of table 0x0C is cleared; the cluster's bit of table
 * 0x0D stays set (F-V1X-044).
 *
 * Return: 0; -EROFS when the block is outside the runs or marked free; -EIO or
 * -ENOMEM.
 */
int refs_w1x_run_free(struct refs_w1x_alloc *a, u64 block)
{
	struct refs_w1x_arow *r = row_of(a, REFS_W1X_0C, block);
	u32 mark = refs_w1x_alloc_mark(a);
	int ret;

	if (!r || !bit_get(r->bm, (u32)(block - r->start)))
		return alloc_marks_free("an allocator page", block);
	ret = refs_w1x_hold(a, block, 1);
	if (!ret)
		ret = prepare(a, 1, 0);
	if (ret) {
		refs_w1x_alloc_undo(a, mark);
		return ret;
	}
	log_add(a, UNDO_RUN_FREE, r->dirty, block, 1);
	bits_put(r, (u32)(block - r->start), 1, false);
	return 0;
}

/* ---- what the session asks ---- */

/**
 * refs_w1x_set_keep() - how many clusters file data leaves clear
 * @a: the allocator
 * @vkey: version key (refs_wver_key())
 * @margin: the writer's own margin in clusters (spec 037 FR-015)
 *
 * What Windows holds back on a volume of this version and size (F-V1X-058,
 * see REFS_W1X_KEEP), or the margin when that is more.
 */
void refs_w1x_set_keep(struct refs_w1x_alloc *a, u8 vkey, u64 margin)
{
	bool large = vkey != REFS_WVER_11 &&
		     a->nblocks / REFS_W1X_CLUSTER > REFS_W1X_KEEP_SMALL_MAX;

	a->keep = large ? REFS_W1X_KEEP_LARGE : REFS_W1X_KEEP;
	if (margin > a->keep)
		a->keep = margin;
}

/* Held clusters that are clear: free on disk, not usable yet */
static u64 held_clear(const struct refs_w1x_alloc *a)
{
	u64 n = 0, next = 0, c;
	u32 i;

	for (i = 0; i < a->hold.n; i++) {
		const struct refs_hold_run *h = &a->hold.runs[i];

		c = h->start / REFS_W1X_CLUSTER;
		if (c < next)
			c = next;
		for (; c * REFS_W1X_CLUSTER < h->start + h->len; c++) {
			const struct refs_w1x_arow *r =
				row_of(a, REFS_W1X_0D, c * REFS_W1X_CLUSTER);

			n += !r || !bit_get(r->bm, (u32)(c % RANGE_CLUSTERS));
		}
		next = c;
	}
	return n;
}

/**
 * refs_w1x_free_data() - clusters file data can take, for statfs too
 * @a: the allocator
 *
 * The clear clusters without the held ones and without @a->keep, unless the
 * running change may use that.
 *
 * Return: clusters.
 */
u64 refs_w1x_free_data(const struct refs_w1x_alloc *a)
{
	u64 out = held_clear(a) + (a->keep_open ? 0 : a->keep);

	return a->free > out ? a->free - out : 0;
}

/**
 * refs_w1x_free_pages() - clusters the pages of the tables can take
 * @a: the allocator
 *
 * Pages may use what data has to leave (@a->keep): not to is what Windows does
 * on 3.x, on 1.x nobody tested it (F-V1X-058), and a volume Windows filled
 * could not be changed at all then, not even by a delete.
 *
 * Return: the clear clusters that are not held.
 */
u64 refs_w1x_free_pages(const struct refs_w1x_alloc *a)
{
	return a->free - held_clear(a);
}

/**
 * refs_w1x_commit_room() - can a commit write the three tables (FR-021)
 * @a: the allocator
 *
 * Asked before a change begins: every page of the tables may have to move
 * and needs a clear block of the runs, and each row added to table 0x0D can
 * split a leaf. Every range has its share in the runs (4 blocks per 1,000 of
 * the volume, F-V1X-044), so this only fails when they are full of something
 * else.
 *
 * Return: 0; -EBUSY when a flushed commit makes the room; -ENOSPC.
 */
int refs_w1x_commit_room(const struct refs_w1x_alloc *a)
{
	return commit_room(a, 0);
}

/* ---- the transaction's view (refs_walloc.h) ---- */

/*
 * The tables hold no names and their rows never grow; splits leave 90 % (V,
 * F-WR-092) and pages are not merged; a separator ends with the last block
 * of the range left of it (F-V1X-061), or a look for that block goes to the
 * wrong leaf. The other tables of 1.x have the rules of refs_wpolicy.c
 */
static const struct refs_wpolicy tab_policy = {
	.insert_split_pct = 90,
	.grow_split_pct = 90,
	.empty = REFS_WPOL_EMPTY_KEEP_ROOT,
	.range_sep = true,
};

/**
 * refs_w1x_range_room() - can pages take @n clusters
 * @a: the allocator
 * @n: clusters, at most refs_w1x_free_pages()
 *
 * Return: 0; or, when some of them would lie in 64 MiB ranges without a row
 * of table 0x0D and the runs have no block for that row, -EBUSY if a commit
 * helps, -ENOSPC if not.
 */
int refs_w1x_range_room(const struct refs_w1x_alloc *a, u64 n)
{
	const struct refs_w1x_atab *d = &a->tab[REFS_W1X_0D];
	u64 clear = 0, held = held_clear(a);
	u32 i;

	for (i = 0; i < d->n; i++)
		clear += d->rows[i].clear;
	clear = clear > held ? clear - held : 0;
	if (n <= clear)
		return 0;
	return range_room(a, (u32)((n - clear + RANGE_CLUSTERS - 1) /
				   RANGE_CLUSTERS));
}

/* The words of an allocator table's root behind the fixed ones */
#define AREA_BLOCKS	0x00	/* blocks of all rows */
#define AREA_CLEAR	0x08	/* clear blocks of all rows */

/* What all rows of the table say together, into its new root page */
static int tab_area(const struct refs_w1x_alloc *a, enum refs_w1x_tab t,
		    struct refs_wnode *root)
{
	u64 blocks = 0, clear = 0;
	u32 i;

	if (!root || !root->tsa || root->tsa_len < AREA_CLEAR + 8)
		return -EINVAL;
	for (i = 0; i < a->tab[t].n; i++) {
		blocks += (u64)a->tab[t].rows[i].bits << tab_shift[t];
		clear += (u64)a->tab[t].rows[i].clear << tab_shift[t];
	}
	refs_put_le64(root->tsa + AREA_BLOCKS, blocks);
	refs_put_le64(root->tsa + AREA_CLEAR, clear);
	return 0;
}

/* The changed rows of one table into its tree; new places change rows again */
static int tab_write(struct refs_w1x_alloc *a, enum refs_w1x_tab t,
		     struct refs_wtx *tx, u8 *val, u32 max)
{
	const unsigned int idx = 1 + t;
	struct refs_wtree_tx ctx;
	struct refs_wtx_tbl tbl;
	struct refs_wtree wt;
	struct refs_tree tree;
	u32 i;
	int ret;

	ret = refs_wtx_tbl(tx, idx, &tbl);
	if (!ret)
		ret = refs_wobj_tree_open(tx, &tbl, NULL, refs_wtx_root(tx, idx),
					  &tab_policy, &tree, &wt, &ctx, NULL);
	if (ret)
		return ret;
	for (i = 0; i < a->tab[t].n && !ret; i++) {
		struct refs_w1x_arow *r = &a->tab[t].rows[i];
		bool added = r->added;

		if (!r->dirty)
			continue;
		/* before the edit: its page may be marked in this very row */
		r->dirty = false;
		r->added = false;
		if (added && t == REFS_W1X_0D)
			a->nadded--;
		ret = refs_w1x_arow_encode(t, r, val, max);
		if (!ret)
			ret = added ? refs_wtree_insert(&wt, val, ROW_KEY, val,
							refs_w1x_arow_size(r), 0) :
				      refs_wtree_update(&wt, val, ROW_KEY, val,
							refs_w1x_arow_size(r), 0);
	}
	if (!ret)
		ret = tab_area(a, t, refs_wtx_dirty_node(tx, tbl.table_id,
							 &wt.root));
	if (!ret)
		ret = refs_wtree_store_root(&wt, idx);
	refs_wtree_close(&wt);
	return ret;
}

static bool tab_dirty(const struct refs_w1x_atab *tab)
{
	u32 i;

	for (i = 0; i < tab->n; i++)
		if (tab->rows[i].dirty)
			return true;
	return false;
}

/**
 * refs_w1x_settle() - write the changed rows through the transaction
 * @a: the allocator
 * @tx: the transaction, after its last page was put
 *
 * First the clusters go back in which a table has no page left
 * (refs_wtx_own_settle()). Then the rows
 * that changed go into tables 0x0D, 0x0E and 0x0C, in rounds: the pages this
 * writes lie in the runs and change rows of table 0x0C, but a page moves only
 * once, so the third round at the latest finds nothing.
 *
 * Return: 0; -EDEADLK when the rounds do not end (a bug); or the error of a
 * step. The transaction is aborted then.
 */
int refs_w1x_settle(struct refs_w1x_alloc *a, struct refs_wtx *tx)
{
	static const u8 order[REFS_W1X_TABS] = { REFS_W1X_0D, REFS_W1X_0E,
						 REFS_W1X_0C };
	u32 i, t, max = 0, round;
	u8 *val;
	int ret = 0;

	if (a->poisoned)
		return -EIO;
	ret = refs_wtx_own_settle(tx, a);
	if (ret)
		return ret;
	for (t = 0; t < REFS_W1X_TABS; t++)
		for (i = 0; i < a->tab[t].n; i++) {
			u32 size = refs_w1x_arow_size(&a->tab[t].rows[i]);

			if (size > max)
				max = size;
		}
	val = refs_alloc(max);
	if (!val)
		return -ENOMEM;
	ret = -EDEADLK;
	for (round = 0; round < 4; round++) {
		bool any = false;

		for (i = 0; i < REFS_W1X_TABS; i++) {
			t = order[i];
			if (!tab_dirty(&a->tab[t]))
				continue;
			any = true;
			ret = tab_write(a, t, tx, val, max);
			if (ret)
				goto out;
		}
		ret = any ? -EDEADLK : 0;
		if (!any)
			break;
	}
out:
	refs_free(val);
	return ret;
}

/*
 * The result of a step for the transaction. Held places come back with the
 * next commit; for the caller it is full. A used cluster that is marked free
 * ends the writing of this mount (FR-051)
 */
static int op_result(struct refs_w1x_alloc *a, int ret)
{
	if (ret == -EROFS)
		a->damaged = true;
	return ret == -EBUSY ? -ENOSPC : ret;
}

/* The checkpoint found newest is on the medium, and the only one (FR-009) */
static int first_take(struct refs_w1x_alloc *a)
{
	int ret = refs_dev_flush(a->dev);

	if (!ret && a->twin) {
		ret = refs_dev_write(a->dev, a->twin_at, a->twin,
				     REFS_V1X_BLOCK_SIZE);
		if (!ret)
			ret = refs_dev_flush(a->dev);
	}
	if (ret)
		return ret;
	refs_free(a->twin);
	a->twin = NULL;
	a->dev = NULL;
	return 0;
}

static int op_take(void *ctx, enum refs_walloc_kind k, u32 n,
		   struct refs_w1x_own *own, struct refs_walloc_place *out)
{
	struct refs_w1x_alloc *a = ctx;
	u64 at = 0;
	u32 got;
	int ret;

	if (!n || !(k == REFS_WA_PAGE) != !own || (k != REFS_WA_DATA && n != 1) ||
	    k == REFS_WA_PAGE_CONT || !refs_walloc_kind_valid(k))
		return -EINVAL;
	if (a->dev) {
		ret = first_take(a);
		if (ret)
			return ret;
	}
	if (k == REFS_WA_PAGE)
		ret = refs_w1x_own_take(own, a, &at);
	else if (k == REFS_WA_PAGE_ALLOC)
		ret = refs_w1x_run_take(a, &at);
	else if (refs_w1x_free_data(a) < n)
		ret = a->poisoned ? -EIO : -ENOSPC;
	else
		ret = refs_w1x_data_take(a, n, n, &at, &got);
	if (ret)
		return op_result(a, ret);
	*out = (struct refs_walloc_place){ .lcn = at, .vlcn = at, .n = n };
	return 0;
}

static int op_free_at(void *ctx, enum refs_walloc_kind k, u64 lcn, u32 n,
		      struct refs_w1x_own *own)
{
	struct refs_w1x_alloc *a = ctx;

	if (!n || !(k == REFS_WA_PAGE) != !own || (k != REFS_WA_DATA && n != 1))
		return -EINVAL;
	switch (k) {
	case REFS_WA_PAGE:
		return op_result(a, refs_w1x_own_free(own, a, lcn));
	case REFS_WA_PAGE_ALLOC:
		return op_result(a, refs_w1x_run_free(a, lcn));
	case REFS_WA_DATA:
		return op_result(a, refs_w1x_data_free(a, lcn, n));
	default:
		return -EINVAL;
	}
}

/* Only asked for data, so @lcn is a cluster */
static bool op_can_reuse(void *ctx, u64 lcn)
{
	return !refs_w1x_held(ctx, lcn * REFS_W1X_CLUSTER, REFS_W1X_CLUSTER);
}

static int op_settle(void *ctx, struct refs_wtx *tx)
{
	return refs_w1x_settle(ctx, tx);
}

static void op_durable(void *ctx, u64 clock)
{
	refs_w1x_alloc_durable(ctx);
}

static void op_abort(void *ctx)
{
	refs_w1x_alloc_undo(ctx, 0);
}

static void op_checkpointed(void *ctx)
{
	refs_w1x_alloc_checkpointed(ctx);
}

static void op_poison(void *ctx)
{
	((struct refs_w1x_alloc *)ctx)->poisoned = true;
}

static int op_status(void *ctx)
{
	return ((struct refs_w1x_alloc *)ctx)->poisoned ? -EIO : 0;
}

static int op_own_check(void *ctx, const struct refs_w1x_own *own)
{
	return op_result(ctx, refs_w1x_own_check(own, ctx));
}

const struct refs_walloc_ops refs_w1x_walloc_ops = {
	.take = op_take,
	.free_at = op_free_at,
	.can_reuse = op_can_reuse,
	.settle = op_settle,
	.durable = op_durable,
	.abort = op_abort,
	.checkpointed = op_checkpointed,
	.poison = op_poison,
	.status = op_status,
	.own_check = op_own_check,
};
