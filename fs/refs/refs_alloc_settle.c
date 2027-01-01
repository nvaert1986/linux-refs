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
 *    nothing at all (an empty commit stays empty);
 *  - the one commit of a refs-upgrade step from 3.4 (spec 043, struct
 *    refs_aupg) first rewrites table 0x21 into one row per container
 *    (refs_alloc_upg_rows(); the transaction's own pages took their bits
 *    already, the settle's go to the ranges of tables 0x20 and 0x22), then
 *    every round gives every container of root 7 its status bits from
 *    table 0x21, and the containers whose row a round rewrites for their
 *    counters get them in root 8 too; the flags word and Server 2025's
 *    words go into both roots' areas after the last round (F-WR-126).
 */
#include "refs_alloc.h"
#include "refs_cont.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wobj.h"
#include "refs_wtree.h"
#include "refs_wtx.h"
#include "refs_wver.h"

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
	/*
	 * the transaction may have changed the table already (the container
	 * tables: refs_wcz_store()), its root is not on the device then
	 */
	ret = refs_wobj_tree_open(c->tx, &s->tbl, refs_global_roots[idx].real ?
				  NULL : c->tx->cmap, refs_wtx_root(c->tx, idx),
				  c->pol, &s->t, &s->wt, &s->ctx, NULL);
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

/*
 * 3.1 at 4 KiB: a bit change of table 0x21 in container @k makes it one
 * whose checksum slots the commits recompute (F-CONT-010) when a page was
 * taken or freed there (@meta) or its row holds slots already; never the
 * format-time container, which keeps zeros (Windows' own images)
 */
static void cslot_mark(struct refs_alloc *al, int k, bool meta)
{
	struct refs_acont *ct = &al->cont[k];

	if (al->cslot && ct->start && (meta || ct->slots))
		ct->cslot = true;
}

/* Wrong +0x16 rows a commit writes though it changes nothing else in them */
#define NC_ALL	64
/*
 * How many wrong separators a commit corrects besides those its own rows
 * reach. Each costs one new page in the ranges of table 0x20, where the
 * commit's own pages go, too: a quarter of what can be taken there, so that
 * the correction never is what fails a commit. The next commit does the rest.
 */
static u32 sep_room(const struct sctx *c)
{
	const struct refs_atable *t = &c->al->t[REFS_AT_CONTAINER];
	u32 i, cpp = c->tx->pc->v->clusters_per_page;
	u64 room = 0, held = 0;

	if (!c->al->sep.n || !cpp)
		return 0;
	for (i = 0; i < t->n; i++) {
		room += t->rows[i].free;
		held += refs_hold_count(&c->al->hold, t->rows[i].start,
					t->rows[i].len);
	}
	room = room > held ? (room - held) / 4 / cpp : 0;
	return room < c->al->sep.n ? (u32)room : c->al->sep.n;
}

/*
 * The rows and containers the log entries from @from to @to touched; in the
 * @first round also rows that need a correction
 */
static int collect(struct sctx *c, u32 from, u32 to, bool first)
{
	struct refs_alloc *al = c->al;
	bool live = refs_ver_rules(al->vkey)->cmode == REFS_CM_LIVE;
	u32 st;
	u32 e, n;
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
					cslot_mark(al, k, u->meta);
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
	/* wrong counts nothing touches, where they are few: gone at once */
	for (e = 0; !ret && al->nc.n <= NC_ALL && e < al->nc.n; e++)
		ret = dk_add(c, REFS_AT_MEDIUM, al->nc.r[e].start);
	/*
	 * wrong separators: all in one round, as every page they rewrite
	 * asks for another round and a commit has only a few
	 */
	n = first ? sep_room(c) : 0;
	for (e = 0; !ret && e < n; e++)
		ret = dk_add(c, al->sep.r[e].tbl, al->sep.r[e].start);
	/* the slots of every container the session keeps, at every commit */
	for (e = 0; !ret && al->cslot && e < al->ncont; e++)
		if (al->cont[e].cslot)
			ret = cd_add(c, e);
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

/*
 * The row goes to disk with its right +0x16 (nc_find() of refs_alloc_load.c),
 * which is never above the row's set bits (V, F-WR-016)
 */
static void nc_written(struct refs_alloc *al, struct refs_arow *r)
{
	u64 set, start = r->start;
	u32 i;

	if (r->bm && r->fmt == 2) {
		set = refs_arow_set_bits(r);
		if (r->nc > set)
			r->nc = (u16)set;
	}
	for (i = 0; i < al->nc.n && al->nc.r[i].start < start; i++)
		;
	if (i == al->nc.n || al->nc.r[i].start != start)
		return;
	al->nc.n--;
	memmove(&al->nc.r[i], &al->nc.r[i + 1],
		(size_t)(al->nc.n - i) * sizeof(*al->nc.r));
}

/*
 * Is the row next to a separator that has to be corrected (sep_find() of
 * refs_alloc_load.c)? It is off the list then.
 */
static bool sep_written(struct refs_alloc *al, enum refs_atab tbl, u64 start)
{
	bool hit = false;
	u32 i, k = 0;

	for (i = 0; i < al->sep.n; i++) {
		if (al->sep.r[i].tbl == tbl && al->sep.r[i].start == start)
			hit = true;
		else
			al->sep.r[k++] = al->sep.r[i];
	}
	al->sep.n = k;
	return hit;
}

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
	if (al->nc.bound && tbl == REFS_AT_MEDIUM)
		nc_written(al, &al->t[tbl].rows[i]);
	ret = refs_arow_encode(&al->t[tbl].rows[i], val, VMAX, &vlen);
	if (ret)
		goto out;
	refs_put_le64(key, start);
	refs_put_le64(key + 8, al->t[tbl].rows[i].len);
	ret = tree_row(c, s, start, okey, oval, VMAX, &olen);
	if (ret)
		goto out;
	if (olen && !memcmp(okey, key, sizeof(key))) {
		if (!sep_written(al, tbl, start) && olen == vlen &&
		    !memcmp(oval, val, vlen))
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

static int touch_root(struct sctx *c, struct stab *s);

/*
 * spec 043: the state word @word of container @k with the status bits of
 * an upgrade from 3.4 (F-WR-126): 0x4000 exactly when table 0x21 has no
 * free cluster in it, 0x2000 exactly when it has no allocated one (a range
 * with no row counts as used); the other bits kept
 */
static u32 upg_state(const struct refs_alloc *al, u32 k, u32 word)
{
	const struct refs_acont *ct = &al->cont[k];
	u64 alloc = refs_alloc_cont_alloc(al, ct->start, ct->len);

	word &= ~(u32)(REFS_CF_EMPTY | REFS_CF_FULL);
	if (!alloc)
		word |= REFS_CF_EMPTY;
	else if (alloc == ct->len)
		word |= REFS_CF_FULL;
	return word;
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
	bool live = refs_ver_rules(c->al->vkey)->cmode == REFS_CM_LIVE;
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
			/* an upgrade's status bits go with a rewritten row */
			if (!ret && c->al->upg.status && memcmp(nv, val, olen))
				refs_put_le32(nv + REFS_CONT_FLAGS_OFF,
					      upg_state(c->al, k,
							refs_le32(val + REFS_CONT_FLAGS_OFF)));
		} else {
			refs_put_le32(nv + REFS_CONT_FLAGS_OFF, st);
		}
		/*
		 * a container whose slots the commit writes is rewritten
		 * always, so that its leaf is dirty when
		 * refs_alloc_cslot_seal() fills the slots
		 */
		if (ret || (!memcmp(nv, val, olen) && !c->al->cont[k].cslot))
			continue;
		ret = refs_wtree_update(&s->wt, key, sizeof(key), nv, olen, 0);
	}
	/*
	 * the two roots change together (F-WR-022): on a 3.4 volume upgraded
	 * by Windows the second copy may already hold the new state word
	 * where the first does not (the upgrade sets the status bits in the
	 * first copy only, F-WR-126 "Container table"), so the copy without a
	 * row change gets its root written as it is
	 */
	if (!ret && !live) {
		struct stab *a = tab_of(c, roots[0]), *b = tab_of(c, roots[1]);

		if (a && b && a->wt.root_changed != b->wt.root_changed)
			ret = touch_root(c, a->wt.root_changed ? b : a);
	}
	if (!ret && !live)
		c->al->cont[k].flags = st;
	refs_free(val);
	return ret;
}

/*
 * spec 043: the status bits of every container in root 7 (F-WR-126: the
 * first copy gets them for every container); rows already right are left
 */
static int upg_status_all(struct sctx *c)
{
	u8 key[REFS_CONT_KEY_LEN] = {}, okey[REFS_CONT_KEY_LEN];
	struct stab *s = tab_of(c, REFS_ROOT_CONTAINER);
	u32 k, olen, old, st;
	u8 *val;
	int ret = 0;

	if (!s)
		return -EINVAL;
	val = refs_alloc(CONT_VMAX);
	if (!val)
		return -ENOMEM;
	memcpy(key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8);
	for (k = 0; !ret && k < c->al->ncont; k++) {
		refs_put_le64(key + REFS_CONT_KEY_ID_OFF, c->al->cont[k].id);
		ret = tree_row(c, s, c->al->cont[k].id, okey, val, CONT_VMAX,
			       &olen);
		if (ret)
			break;
		if (olen < REFS_CONT_FLAGS_OFF + 4 ||
		    memcmp(okey, key, sizeof(key))) {
			ret = -REFS_EFSCORRUPTED;
			break;
		}
		old = refs_le32(val + REFS_CONT_FLAGS_OFF);
		st = upg_state(c->al, k, old);
		if (st == old)
			continue;
		refs_put_le32(val + REFS_CONT_FLAGS_OFF, st);
		ret = refs_wtree_update(&s->wt, key, sizeof(key), val, olen, 0);
	}
	refs_free(val);
	return ret;
}

/* Container table root area (F-FEAT-051, F-WR-126): flags word, 3.14 words */
#define UPG_AREA_FLAGS		0x28
#define UPG_AREA_W10		0x10
#define UPG_AREA_W58		0x58
#define UPG_AREA_W78		0x78
#define UPG_AREA_W80		0x80
#define UPG_AREA_MIN		0x88

/*
 * Container state bits of an upgrade from 3.1 or 3.2 (F-WR-126 "Container
 * table and table 0x21's summary from 3.1 to 3.3"): a reserved container
 * (0x0040, 0x0400 for a row with flags 0x8), "overlaps a table 0x20 row"
 * (0x0200, F-WR-130) and Server 2019's 0x0100 next to it
 */
#define UPG_CS_RESERVED		0x0040
#define UPG_CS_RESERVED8	0x0400
#define UPG_CS_STATIONARY	0x0100
#define UPG_CS_T20		0x0200

/* The reserve bits a container gets from the reserved rows it overlaps */
static u32 upg_reserve_bits(const struct refs_alloc *al, u32 k)
{
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	const struct refs_acont *ct = &al->cont[k];
	u32 i, bits = 0;

	for (i = 0; i < t->n; i++) {
		const struct refs_arow *r = &t->rows[i];

		if (!(r->flags & (REFS_AF_RESERVE4 | REFS_AF_RESERVE8)) ||
		    r->start >= ct->start + ct->len ||
		    ct->start >= r->start + r->len)
			continue;
		bits |= UPG_CS_RESERVED;
		if (r->flags & REFS_AF_RESERVE8)
			bits |= UPG_CS_RESERVED8;
	}
	return bits;
}

/*
 * spec 048 U-8, U-10 (F-WR-126 "Container table and table 0x21's summary
 * from 3.1 to 3.3", "Reserved containers" V+D, "0x0100 on Server 2019" V
 * for the rule): the state words of both copies, before the rounds; a row
 * this rewrites in root 8 takes the status bits along (as Windows' own
 * rewrite does, F-WR-126 "Container table"), root 7 gets them from
 * upg_status_all(). The clusters of the reserved rows go to +0x10.
 */
static int upg_cont_marks(struct sctx *c)
{
	static const unsigned int roots[2] = { REFS_ROOT_CONTAINER,
					       REFS_ROOT_CONTAINER2 };
	struct refs_alloc *al = c->al;
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u8 key[REFS_CONT_KEY_LEN] = {}, okey[REFS_CONT_KEY_LEN];
	u32 i, k, olen, old, st;
	u8 *val;
	int ret = 0;

	al->upg.w10_add = 0;
	if (al->upg.reserve)
		for (i = 0; i < t->n; i++)
			if (t->rows[i].flags &
			    (REFS_AF_RESERVE4 | REFS_AF_RESERVE8))
				al->upg.w10_add += t->rows[i].len;
	val = refs_alloc(CONT_VMAX);
	if (!val)
		return -ENOMEM;
	memcpy(key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8);
	for (i = 0; !ret && i < 2; i++) {
		struct stab *s;

		ret = tab_get(c, roots[i], &s);
		for (k = 0; !ret && k < al->ncont; k++) {
			refs_put_le64(key + REFS_CONT_KEY_ID_OFF, al->cont[k].id);
			ret = tree_row(c, s, al->cont[k].id, okey, val,
				       CONT_VMAX, &olen);
			if (ret)
				break;
			if (olen < REFS_CONT_FLAGS_OFF + 4 ||
			    memcmp(okey, key, sizeof(key))) {
				ret = -REFS_EFSCORRUPTED;
				break;
			}
			old = refs_le32(val + REFS_CONT_FLAGS_OFF);
			st = old;
			if (al->upg.reserve)
				st |= upg_reserve_bits(al, k);
			if (al->upg.stationary && (st & UPG_CS_T20))
				st |= UPG_CS_STATIONARY;
			if (st == old)
				continue;
			if (i && al->upg.status)
				st = upg_state(al, k, st);
			refs_put_le32(val + REFS_CONT_FLAGS_OFF, st);
			ret = refs_wtree_update(&s->wt, key, sizeof(key), val,
						olen, 0);
		}
	}
	refs_free(val);
	return ret;
}

/*
 * spec 043: the flags word (and Server 2025's words) in both roots' areas;
 * spec 048: +0x10 of a 3.1 or 3.2 source grows by the reserved rows'
 * clusters (U-8, U-10)
 */
static int upg_cont_area(struct sctx *c)
{
	static const unsigned int roots[2] = { REFS_ROOT_CONTAINER,
					       REFS_ROOT_CONTAINER2 };
	const struct refs_aupg *u = &c->al->upg;
	u32 i;

	for (i = 0; i < 2; i++) {
		struct stab *s = tab_of(c, roots[i]);
		struct refs_wnode *n;

		if (!s)
			return -EINVAL;
		n = refs_wtx_dirty_node(c->tx, s->tbl.table_id, &s->wt.root);
		if (!n || !n->tsa || n->tsa_len < UPG_AREA_MIN)
			return -EINVAL;
		refs_put_le32(n->tsa + UPG_AREA_FLAGS, u->cont_flags);
		if (u->reserve)
			refs_put_le64(n->tsa + UPG_AREA_W10,
				      refs_le64(n->tsa + UPG_AREA_W10) +
				      u->w10_add);
		if (u->words314) {
			refs_put_le64(n->tsa + UPG_AREA_W58, 1);
			refs_put_le64(n->tsa + UPG_AREA_W78, 0x1400069780ULL);
			refs_put_le64(n->tsa + UPG_AREA_W80, 0x258);
		}
	}
	return 0;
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

		ret = collect(c, from, to, !round);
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
		if (!ret && al->upg.status)
			ret = upg_status_all(c);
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
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	struct sctx *c;
	u32 i, max = al->settle_rounds ? al->settle_rounds : REFS_ASETTLE_ROUNDS;
	int ret;

	if (!vr)
		return -EINVAL;
	if (!al->txn.active || (al->txn.n == al->txn.settled && !tx->ndirty))
		return 0;
	if (al->vkey != refs_wver_key(tx->pc->v))
		return -EINVAL;
	refs_alloc_stamp(al, tx->new_clock);
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	c->al = al;
	c->tx = tx;
	c->steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*c->steps));
	ret = c->steps ? refs_wpolicy_get(al->vkey, &c->pol) : -ENOMEM;
	/* every root the version changes in every commit */
	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct stab *s;

		if (vr->roots & (1U << i))
			ret = tab_open(c, i, &s);
	}
	for (i = 0; !ret && i < c->ntab; i++)
		if (!c->tab[i].wt.root_changed)
			ret = touch_root(c, &c->tab[i]);
	/* spec 043: table 0x21 of an upgrade, after its last bit change */
	if (!ret && (al->upg.reserve || al->upg.stationary))
		ret = upg_cont_marks(c);
	if (!ret && al->upg.rows) {
		ret = refs_alloc_upg_rows(al);
		al->upg.rows = false;
	}
	if (!ret && al->upg.zones) {
		ret = refs_alloc_upg_zones(al);
		al->upg.zones = false;
	}
	if (!ret)
		ret = settle_rounds(c, max);
	if (!ret && al->upg.cont_flags)
		ret = upg_cont_area(c);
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

/*
 * The dirty row of container @k in the container table of root @idx: the
 * leaf on the path to its key must be a page of this transaction
 */
static int cslot_row(struct refs_wtx *tx, unsigned int idx,
		     const struct refs_acont *ct, struct refs_tree_step *steps,
		     struct refs_wrow **out)
{
	u8 key[REFS_CONT_KEY_LEN] = {};
	struct refs_wtx_tbl tbl;
	struct refs_wnode *n;
	u32 depth, pos;
	bool found, exact;
	int ret;

	refs_put_le64(key + REFS_CONT_KEY_ID_OFF, ct->id);
	memcpy(key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8);
	ret = refs_wtx_global_tbl(idx, &tbl);
	if (!ret)
		ret = refs_wtx_path(tx, &tbl, refs_wtx_root(tx, idx), key,
				    sizeof(key), steps, REFS_MAX_DEPTH, &depth,
				    &found);
	if (ret)
		return ret;
	n = refs_wtx_dirty_node(tx, tbl.table_id, &steps[depth - 1].ref);
	if (!n || n->level)
		return -EINVAL;
	ret = refs_wnode_search(n, key, sizeof(key), &pos, &exact);
	if (ret)
		return ret;
	if (!exact || pos >= n->nrows)
		return -REFS_EFSCORRUPTED;
	*out = &n->rows[pos];
	return 0;
}

/**
 * refs_alloc_cslot_seal() - write the checksum slots of the containers the
 *	session keeps (3.1 at 4 KiB, F-CONT-010)
 * @al: the allocator, settled
 * @tx: the write transaction: every page outside the container tables is
 *	sealed and written, the container table pages are not
 *
 * For every container with @cslot (struct refs_acont) the 16 parity words
 * are computed from its allocated clusters as they are now on the device
 * (refs_alloc_cslot()) and stored at +0x50 of its row in both copies of
 * the container table; the settle made those rows dirty (write_cont()).
 * Nothing else changes, so no place is taken.
 *
 * Return: 0; -EINVAL when a row is not in a dirty leaf or its area does not
 * hold the slots; -REFS_EFSCORRUPTED when the row is missing; read errors.
 */
int refs_alloc_cslot_seal(struct refs_alloc *al, struct refs_wtx *tx)
{
	static const unsigned int roots[2] = { REFS_ROOT_CONTAINER,
					       REFS_ROOT_CONTAINER2 };
	struct refs_tree_step *steps;
	u32 p[REFS_CSLOT_WORDS];
	u32 k, i;
	int ret = 0;

	if (!al->cslot)
		return 0;
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	for (k = 0; !ret && k < al->ncont; k++) {
		if (!al->cont[k].cslot)
			continue;
		ret = refs_alloc_cslot(al, tx->pc->dev, tx->pc->v, k, p);
		for (i = 0; !ret && i < ARRAY_SIZE(roots); i++) {
			struct refs_wrow *r;
			u32 count;

			ret = cslot_row(tx, roots[i], &al->cont[k], steps, &r);
			if (ret)
				break;
			count = r->val_len < REFS_CSLOT_OFF ? U32_MAX :
				refs_le32(r->val + REFS_CONT_RANGE_COUNT_OFF);
			/* the area between the fixed part and the ranges */
			if (count > REFS_CONT_MAX_RANGES ||
			    r->val_len != REFS_CSLOT_OFF + REFS_CSLOT_BYTES +
					  count * REFS_CONT_RANGE_SIZE) {
				ret = -EINVAL;
				break;
			}
			refs_cslot_put(r->val + REFS_CSLOT_OFF, p);
		}
	}
	refs_free(steps);
	return ret;
}
