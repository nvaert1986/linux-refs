// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_settle.c - the allocator's own pages (spec 031 Part H): the
 * rows the transaction changed in tables 0x20, 0x21 and 0x22 (and, on 3.4,
 * the counters of the container rows) become edits of their trees through
 * the write transaction, and the places those page rewrites need come from
 * the allocator itself, which changes its rows again: a fixed point
 * (F-WR-019, F-WR-020, F-WR-022).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices that are not format facts (the facts leave them open; change one
 * only with a fact that says otherwise):
 *  - the rows to write are found from the undo log of the allocator: every
 *    entry names the table and the row (a bit change names the rows its
 *    clusters lie in); the rows are then read from memory, never from a
 *    diff of the whole table, so a commit costs the rows it changed;
 *  - a row is searched in the tree by its start (the key is start and
 *    length: a row that changed its length, the split of a long all-free
 *    row, is a delete of the old key and an insert of the new one); an
 *    equal value is not written;
 *  - the edits are the tree writer's (refs_wtree_update(), _insert(),
 *    _delete()), so a leaf that overflows splits; the transaction's page
 *    back end is spec 032's (refs_wtree_attach());
 *  - roots 1 and 2 always change in a commit that changed anything, and on
 *    3.4 roots 7, 8 and 12 too (F-WR-022, refs_ver_rules()::roots): a root
 *    that no row edit reached is rewritten as it is (a copy of the root
 *    page alone), because Windows' checkpoint rule lists them as changing
 *    in every step and the commit refuses without them;
 *  - the index root areas of tables 0x21 and 0x20 are written from the
 *    summaries after the last round (refs_alloc_asum_emit(): only the V
 *    words are replaced); table 0x22's area is kept as found (H);
 *  - on 3.4 the two copies of the container table get the same bytes in
 *    every row they change (F-WR-078); only the containers a bit change
 *    reached are looked at, a container whose stored counters were wrong
 *    at open is not repaired unless it is changed;
 *  - on 3.7 and 3.14 the state word (+0x14) of every data container a bit
 *    change of table 0x21 reached is set exactly from the bitmap: 0x2000
 *    when all its clusters are free, 0x4000 when all are allocated, else
 *    neither (F-WR-078 writer rule; F-WR-100: Windows' states after every
 *    step); the counters stay as found; both copies get the same bytes and
 *    the container tables (roots 7 and 8) and table 0x22 (root 12, their
 *    pages) are opened only when a row really changes;
 *  - the loop gives up after REFS_ASETTLE_ROUNDS rounds (al->settle_rounds
 *    overrides it for tests) with -EDEADLK; each page gets its place once
 *    in the transaction, so a table with few pages needs three rounds;
 *  - a transaction that changed no row and made no page dirty settles to
 *    nothing at all (an empty commit stays empty).
 */
#include "refs_alloc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wtree.h"
#include "refs_wtx.h"

/* A table the settle edits: the transaction's view of one global tree */
struct stab {
	unsigned int idx;
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	bool open;
};

struct dkey {
	u8 tbl;
	u64 start;
};

struct sctx {
	struct refs_alloc *al;
	struct refs_wtx *tx;
	const struct refs_wpolicy *pol;
	struct stab tab[5];
	u32 ntab;
	struct refs_tree_step *steps;
	struct dkey *dk;
	u32 ndk, capdk;
	u64 *cd;
	u32 ncd, capcd;
	u8 *cdseen;
};

static int tab_open(struct sctx *c, unsigned int idx, struct stab **out)
{
	struct stab *s = &c->tab[c->ntab];
	int ret;

	ret = refs_wtx_global_tbl(idx, &s->tbl);
	if (ret)
		return ret;
	s->idx = idx;
	s->t.pc = c->tx->pc;
	s->t.cmap = refs_global_roots[idx].real ? NULL : c->tx->cmap;
	s->t.root = refs_wtx_root(c->tx, idx);
	s->t.table_id = s->tbl.table_id;
	s->t.cmp = s->tbl.cmp;
	ret = refs_wtree_open(&s->wt, &s->t, c->pol);
	if (!ret)
		ret = refs_wtree_attach(&s->wt, &s->ctx, c->tx);
	if (ret)
		return ret;
	s->open = true;
	c->ntab++;
	*out = s;
	return 0;
}

static struct stab *tab_of(struct sctx *c, unsigned int idx)
{
	u32 i;

	for (i = 0; i < c->ntab; i++)
		if (c->tab[i].idx == idx)
			return &c->tab[i];
	return NULL;
}

/* The table, opened when this commit has not opened it yet */
static int tab_get(struct sctx *c, unsigned int idx, struct stab **out)
{
	*out = tab_of(c, idx);
	if (*out)
		return 0;
	if (c->ntab >= ARRAY_SIZE(c->tab))
		return -EINVAL;
	return tab_open(c, idx, out);
}

static unsigned int root_of(enum refs_atab tbl)
{
	switch (tbl) {
	case REFS_AT_CONTAINER:
		return REFS_ROOT_ALLOC_CONTAINER;
	case REFS_AT_MEDIUM:
		return REFS_ROOT_ALLOC_MEDIUM;
	default:
		return REFS_ROOT_ALLOC_SMALL;
	}
}

/* Add a (table, start) pair, once, in order */
static int dk_add(struct sctx *c, u8 tbl, u64 start)
{
	u32 lo = 0, hi = c->ndk;
	struct dkey *n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		const struct dkey *k = &c->dk[mid];

		if (k->tbl < tbl || (k->tbl == tbl && k->start < start))
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < c->ndk && c->dk[lo].tbl == tbl && c->dk[lo].start == start)
		return 0;
	n = refs_alloc_grow(c->dk, &c->capdk, sizeof(*c->dk), c->ndk + 1);
	if (!n)
		return -ENOMEM;
	c->dk = n;
	memmove(&c->dk[lo + 1], &c->dk[lo], (size_t)(c->ndk - lo) * sizeof(*c->dk));
	c->dk[lo].tbl = tbl;
	c->dk[lo].start = start;
	c->ndk++;
	return 0;
}

/* The index in al->cont of the container that holds @lcn, -1 for none */
static int cont_at(const struct refs_alloc *al, u64 lcn)
{
	u32 lo = 0, hi = al->ncont;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		const struct refs_acont *k = &al->cont[mid];

		if (k->start + k->len <= lcn)
			lo = mid + 1;
		else if (k->start > lcn)
			hi = mid;
		else
			return mid;
	}
	return -1;
}

/*
 * A container whose row is rewritten, once, in the order first seen; a bit
 * per container tells whether it is listed already
 */
static int cd_add(struct sctx *c, u32 idx)
{
	u64 *n;

	if (idx >= c->al->ncont)
		return -EINVAL;
	if (!c->cdseen) {
		c->cdseen = refs_zalloc(((size_t)c->al->ncont + 7) / 8);
		if (!c->cdseen)
			return -ENOMEM;
	}
	if (c->cdseen[idx >> 3] & (1u << (idx & 7)))
		return 0;
	n = refs_alloc_grow(c->cd, &c->capcd, sizeof(*c->cd), c->ncd + 1);
	if (!n)
		return -ENOMEM;
	c->cd = n;
	c->cd[c->ncd++] = idx;
	c->cdseen[idx >> 3] |= 1u << (idx & 7);
	return 0;
}

/* The rows and containers the log entries from @from to @to touched */
static int collect(struct sctx *c, u32 from, u32 to)
{
	struct refs_alloc *al = c->al;
	bool live = refs_ver_rules(al->minor)->cmode == REFS_CM_LIVE;
	u32 st;
	u32 e;
	int ret = 0;

	c->ndk = 0;
	c->ncd = 0;
	if (c->cdseen)
		memset(c->cdseen, 0, ((size_t)al->ncont + 7) / 8);
	for (e = from; !ret && e < to; e++) {
		const struct refs_aundo *u = &al->txn.log[e];
		const struct refs_atable *t;
		u64 end, lcn;
		u32 i;

		switch (u->kind) {
		case REFS_AU_BITS:
			t = &al->t[u->table];
			end = u->start + u->n;
			for (i = refs_atable_lower(t, u->start);
			     !ret && i < t->n && t->rows[i].start < end; i++)
				ret = dk_add(c, u->table, t->rows[i].start);
			if (!ret && u->table == REFS_AT_MEDIUM) {
				for (lcn = u->start; !ret && lcn < end;) {
					int k = cont_at(al, lcn);

					if (k < 0)
						break;
					if (live || refs_alloc_data_state(al, k, &st))
						ret = cd_add(c, k);
					lcn = al->cont[k].start + al->cont[k].len;
				}
			}
			break;
		case REFS_AU_TOUCH:
		case REFS_AU_INSERT:
		case REFS_AU_REPLACE:
			ret = dk_add(c, u->table, u->start);
			break;
		default:
			break;
		}
	}
	return ret;
}

/*
 * The row of the tree that has @start as its start, if any: its key and
 * value copied into @okey and @oval, @olen set (0 when none)
 */
static int tree_row(struct sctx *c, struct stab *s, u64 start, u8 *okey,
		    u8 *oval, u32 omax, u32 *olen)
{
	u8 key[REFS_AROW_KEY_LEN] = {};
	struct refs_wnode leaf;
	u32 depth, pos;
	bool found, exact;
	int ret;

	*olen = 0;
	refs_put_le64(key, start);
	ret = refs_wtx_path(c->tx, &s->tbl, &s->wt.root, key, sizeof(key),
			    c->steps, REFS_MAX_DEPTH, &depth, &found);
	if (ret)
		return ret;
	ret = refs_wtx_load(c->tx, &s->tbl, &c->steps[depth - 1].ref, depth == 1,
			    &leaf);
	if (ret)
		return ret;
	ret = refs_wnode_search(&leaf, key, sizeof(key), &pos, &exact);
	if (!ret && pos < leaf.nrows && leaf.rows[pos].key_len == sizeof(key) &&
	    refs_le64(leaf.rows[pos].key) == start) {
		if (leaf.rows[pos].val_len > omax) {
			ret = -REFS_EFSCORRUPTED;
		} else {
			memcpy(okey, leaf.rows[pos].key, sizeof(key));
			memcpy(oval, leaf.rows[pos].val, leaf.rows[pos].val_len);
			*olen = leaf.rows[pos].val_len;
		}
	}
	refs_wnode_release(&leaf);
	return ret;
}

#define VMAX	(REFS_AROW_BM_OFF + REFS_AROW_BM_MAX / 8 + 8)
/* a container row is 0xA0 or 0xE0 bytes (F-CONT-010) */
#define CONT_VMAX	0x100

/* Write one row of the allocator's memory into its tree */
static int write_row(struct sctx *c, enum refs_atab tbl, u64 start)
{
	struct refs_alloc *al = c->al;
	struct stab *s;
	u8 key[REFS_AROW_KEY_LEN], okey[REFS_AROW_KEY_LEN];
	u8 *val, *oval;
	u32 vlen = 0, olen = 0;
	int i, ret;

	ret = tab_get(c, root_of(tbl), &s);
	if (ret)
		return ret;
	i = refs_atable_lookup(&al->t[tbl], start);
	if (!s || i < 0 || al->t[tbl].rows[i].start != start)
		return s ? 0 : -EINVAL;
	val = refs_alloc(2 * VMAX);
	if (!val)
		return -ENOMEM;
	oval = val + VMAX;
	ret = refs_arow_encode(&al->t[tbl].rows[i], val, VMAX, &vlen);
	if (ret)
		goto out;
	refs_put_le64(key, start);
	refs_put_le64(key + 8, al->t[tbl].rows[i].len);
	ret = tree_row(c, s, start, okey, oval, VMAX, &olen);
	if (ret)
		goto out;
	if (olen && !memcmp(okey, key, sizeof(key))) {
		if (olen == vlen && !memcmp(oval, val, vlen))
			goto out;
		ret = refs_wtree_update(&s->wt, key, sizeof(key), val, vlen, 0);
		goto out;
	}
	if (olen) {
		ret = refs_wtree_delete(&s->wt, okey, sizeof(okey));
		if (ret)
			goto out;
	}
	ret = refs_wtree_insert(&s->wt, key, sizeof(key), val, vlen, 0);
out:
	refs_free(val);
	return ret;
}

/*
 * Container @k in both copies of the container table: the counters on 3.4,
 * the state word of a data container on 3.7 and 3.14 (written only when it
 * differs from the word loaded at open, which both copies hold, F-WR-078)
 */
static int write_cont(struct sctx *c, u32 k)
{
	static const unsigned int roots[2] = { REFS_ROOT_CONTAINER,
					       REFS_ROOT_CONTAINER2 };
	bool live = refs_ver_rules(c->al->minor)->cmode == REFS_CM_LIVE;
	u8 key[REFS_CONT_KEY_LEN] = {}, okey[REFS_CONT_KEY_LEN];
	u8 *val, *nv;
	u32 i, olen, st = 0;
	int ret = 0;

	if (!live && (!refs_alloc_data_state(c->al, k, &st) ||
		      st == c->al->cont[k].flags))
		return 0;
	val = refs_alloc(2 * CONT_VMAX);
	if (!val)
		return -ENOMEM;
	nv = val + CONT_VMAX;
	refs_put_le64(key + REFS_CONT_KEY_ID_OFF, c->al->cont[k].id);
	memcpy(key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8);
	for (i = 0; !ret && i < 2; i++) {
		struct stab *s;

		ret = live ? (tab_of(c, roots[i]) ? 0 : -EINVAL) :
			     tab_get(c, roots[i], &s);
		if (ret)
			break;
		s = tab_of(c, roots[i]);
		/* the container's id is the row's start: the key's first u64 */
		ret = tree_row(c, s, c->al->cont[k].id, okey, val, CONT_VMAX, &olen);
		if (ret)
			break;
		if (olen < REFS_CONT_FLAGS_OFF + 4 ||
		    memcmp(okey, key, sizeof(key))) {
			ret = -REFS_EFSCORRUPTED;
			break;
		}
		memcpy(nv, val, olen);
		if (live) {
			ret = refs_alloc_cont_fill(c->al, k, nv, olen);
			/* only the counters are the allocator's: the state stays */
			memcpy(nv + REFS_CONT_FLAGS_OFF,
			       val + REFS_CONT_FLAGS_OFF, 4);
		} else {
			refs_put_le32(nv + REFS_CONT_FLAGS_OFF, st);
		}
		if (ret || !memcmp(nv, val, olen))
			continue;
		ret = refs_wtree_update(&s->wt, key, sizeof(key), nv, olen, 0);
	}
	if (!ret && !live)
		c->al->cont[k].flags = st;
	refs_free(val);
	return ret;
}

/* The root as it is, in a new place: the commit needs the root to change */
static int touch_root(struct sctx *c, struct stab *s)
{
	struct refs_wnode n;
	struct refs_pageref out;
	int ret;

	ret = refs_wtx_load(c->tx, &s->tbl, &s->wt.root, true, &n);
	if (ret)
		return ret;
	ret = refs_wtx_put(c->tx, &n, &s->wt.root, &out);
	if (ret) {
		refs_wnode_release(&n);
		return ret;
	}
	s->wt.root = out;
	s->wt.root_changed = true;
	return 0;
}

/* The index root area of a table from the summaries, into its dirty root */
static int write_area(struct sctx *c, enum refs_atab tbl)
{
	struct stab *s = tab_of(c, root_of(tbl));
	struct refs_wnode *n;
	u8 area[REFS_AAREA_MAX];
	u32 len = 0;
	int ret;

	if (!s)
		return -EINVAL;
	ret = refs_alloc_asum_emit(c->al, tbl, area, sizeof(area), &len);
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	n = refs_wtx_dirty_node(c->tx, s->tbl.table_id, &s->wt.root);
	if (!n || n->tsa_len != len || !n->tsa)
		return -EINVAL;
	memcpy(n->tsa, area, len);
	return 0;
}

static void sctx_free(struct sctx *c)
{
	refs_free(c->steps);
	refs_free(c->dk);
	refs_free(c->cd);
	refs_free(c->cdseen);
}

static int settle_rounds(struct sctx *c, u32 max)
{
	struct refs_alloc *al = c->al;
	u32 round, i;
	int ret;

	for (round = 0; round < max; round++) {
		u32 from = al->txn.settled, to = al->txn.n;

		ret = collect(c, from, to);
		if (ret)
			return ret;
		al->txn.settled = to;
		/* table 0x21 first, then the others: any order converges */
		for (i = 0; !ret && i < c->ndk; i++)
			if (c->dk[i].tbl == REFS_AT_MEDIUM)
				ret = write_row(c, REFS_AT_MEDIUM, c->dk[i].start);
		for (i = 0; !ret && i < c->ndk; i++)
			if (c->dk[i].tbl != REFS_AT_MEDIUM)
				ret = write_row(c, c->dk[i].tbl, c->dk[i].start);
		for (i = 0; !ret && i < c->ncd; i++)
			ret = write_cont(c, c->cd[i]);
		if (ret)
			return ret;
		/* nothing was taken or freed by this round: a fixed point */
		if (al->txn.n == to)
			return 0;
	}
	return -EDEADLK;
}

/**
 * refs_alloc_settle() - turn the allocator's changed rows into page rewrites
 *	(spec 031 T047 to T049, the settle op of 030)
 * @al: the allocator, with the open transaction's undo log
 * @tx: the write transaction, after the last put and before sealing
 *
 * Runs rounds until a round takes and frees nothing (the fixed point):
 * the rows changed so far are edited into the trees of tables 0x21, 0x20
 * (and on 3.4 0x22 and both container tables); the page rewrites take new
 * places in the ranges of tables 0x20 and 0x22, which changes rows again.
 * The roots F-WR-022 requires are rewritten and the index root areas of
 * tables 0x21 and 0x20 get the summaries. A transaction that changed
 * nothing settles to nothing.
 *
 * Return: 0; -EDEADLK when no fixed point is reached in REFS_ASETTLE_ROUNDS
 * rounds; -ENOSPC when a table's own range has no room; the errors of the
 * tree edits and the transaction. On an error the commit fails and the
 * allocator aborts: nothing was written.
 */
int refs_alloc_settle(struct refs_alloc *al, struct refs_wtx *tx)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->minor);
	struct sctx *c;
	u32 i, max = al->settle_rounds ? al->settle_rounds : REFS_ASETTLE_ROUNDS;
	int ret;

	if (!vr)
		return -EINVAL;
	if (!al->txn.active || (al->txn.n == al->txn.settled && !tx->ndirty))
		return 0;
	if (al->minor != tx->pc->v->minor)
		return -EINVAL;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	c->al = al;
	c->tx = tx;
	c->steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*c->steps));
	ret = c->steps ? refs_wpolicy_get(al->minor, &c->pol) : -ENOMEM;
	/* every root the version changes in every commit */
	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct stab *s;

		if (vr->roots & (1U << i))
			ret = tab_open(c, i, &s);
	}
	for (i = 0; !ret && i < c->ntab; i++)
		if (!c->tab[i].wt.root_changed)
			ret = touch_root(c, &c->tab[i]);
	if (!ret)
		ret = settle_rounds(c, max);
	if (!ret)
		ret = write_area(c, REFS_AT_MEDIUM);
	if (!ret)
		ret = write_area(c, REFS_AT_CONTAINER);
	for (i = 0; !ret && i < c->ntab; i++)
		ret = refs_wtree_store_root(&c->tab[i].wt, c->tab[i].idx);
	sctx_free(c);
	refs_free(c);
	return ret;
}
