// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wtx.c - the write transaction: begin, the dirty set, the
 * copy-on-write of a path, the roots and the row slots (spec 030 block D).
 * Sealing and the commit are in refs_wcommit.c.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. Marks: V = verified fact, D = driver rule, H = inferred.
 *
 * Writer choices, not format facts (the facts leave these open):
 *  - a changed page always goes to a new place from the allocator and every
 *    page above it too, up to the table's root (V, F-WR-023); a page
 *    changed twice in the transaction keeps its first place (FR-007);
 *  - the old place of a replaced page is handed to the allocator at put
 *    time, the allocator decides when it may be reused (spec 031 plan:
 *    F-WR-021, F-WR-051); a never-written place of this transaction goes
 *    back at once;
 *  - the volume must be cleanly shut down (the newest checkpoint has a
 *    payload, V, F-WR-012 rule), the VBR upgrade flag 0x80 must be clear
 *    (F-WR-012); a commit on an existing 3.4 or 3.7 volume at 64 KiB
 *    follows the 4 KiB facts with the 64 KiB values (F-WR-115, V; the
 *    030 block E refusal is gone); REFS_WTX_FORMAT marks a caller that
 *    formats a new volume;
 *  - the 3.14 volume heat table (object 0x30) is not rewritten at every
 *    commit: Windows rewrites it only when its rows change (F-WR-115
 *    corrects F-WR-023 there), and this writer never changes its rows;
 *  - the dirty set is an array searched linearly: a transaction holds
 *    tens to a few thousand pages; a hash comes when a measured need does;
 *  - a provisional reference is an unwritten digest of 0; an inner row
 *    whose digest is 0 at the commit and names no dirty page is an error
 *    (a CRC-64 of exactly 0 for a real page is 2^-64 and would be refused);
 *  - any error that is more than a refused argument fails the handle for
 *    good (TX_FAILED), so a half-made multi-page change never commits;
 *  - the dirty pages are searched for their old reference first, then for
 *    their new place, so a caller may hand back either one.
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wtx_int.h"
#include "refs_wrc.h"
#include "refs_wtree.h"
#include "refs_wver.h"

/* VBR flag: an upgrade is pending (F-VBR-031, F-WR-012) */
#define REFS_WTX_VBR_UPGRADE	0x80
/**
 * refs_wtx_fail() - fail the handle for good
 * @tx: the transaction
 * @err: the (negative) error to remember
 *
 * Return: @err, for the caller to return.
 */
int refs_wtx_fail(struct refs_wtx *tx, int err)
{
	if (tx->state != REFS_WTX_FAILED) {
		tx->state = REFS_WTX_FAILED;
		tx->err = err;
	}
	return err;
}

/* A call on a handle that is not open: -EIO after a failure (T024) */
static int not_open(const struct refs_wtx *tx)
{
	return tx->state == REFS_WTX_FAILED ? -EIO : -EINVAL;
}

/**
 * refs_wtx_kind() - what a page of a table is for, as the allocator sees it
 * @table_id: table ID
 *
 * The pages of tables 0x20 and 0x21, and those of the block reference
 * count table (0x05, root 6) and the integrity state table (0x0F, root
 * 11), come from the allocator's own range (table 0x20's) and go back to
 * it; the container table pages and table 0x22 from table 0x22's range
 * (F-WR-017, spec 031); every other page is ordinary.
 *
 * Return: the allocation kind.
 */
enum refs_walloc_kind refs_wtx_kind(u64 table_id)
{
	switch (table_id) {
	case 0x05:
	case 0x0F:
	case 0x20:
	case 0x21:
		return REFS_WA_PAGE_ALLOC;
	case 0x22:
	case REFS_TID_CONTAINER:
	case REFS_TID_CONTAINER2:
		return REFS_WA_PAGE_CONT;
	}
	return REFS_WA_PAGE;
}

/**
 * refs_wtx_global_tbl() - the table of a global root
 * @idx: root index, 0 to 12 (F-CKPT-029 to F-CKPT-041)
 * @tbl: filled: table ID, schema and key order
 *
 * The object tables are ordered as one 128-bit number (F-OBJ-002), the
 * container table, the allocators and table 0x22 by two u64 (F-CONT-002,
 * F-WR-016); the other global tables have no comparator, they are never
 * edited by key.
 *
 * Return: 0, -EINVAL for an index outside the list.
 */
int refs_wtx_global_tbl(unsigned int idx, struct refs_wtx_tbl *tbl)
{
	if (idx >= REFS_CKPT_ROOT_COUNT || !tbl)
		return -EINVAL;
	memset(tbl, 0, sizeof(*tbl));
	tbl->table_id = refs_global_roots[idx].table_id;
	tbl->schema = refs_global_roots[idx].schema;
	switch (idx) {
	case REFS_ROOT_OBJECT:
	case REFS_ROOT_OBJECT2:
		tbl->cmp = refs_cmp_obj_key;
		break;
	case REFS_ROOT_ALLOC_MEDIUM:
	case REFS_ROOT_ALLOC_CONTAINER:
	case REFS_ROOT_ALLOC_SMALL:
	case REFS_ROOT_CONTAINER:
	case REFS_ROOT_CONTAINER2:
		tbl->cmp = refs_cmp_u64_pair;
		break;
	}
	return 0;
}

/**
 * refs_wtx_role() - where a volume has the global table of a role
 * @tx: the transaction
 * @role: REFS_ROOT_*, the index of the table's root on 3.x
 *
 * ReFS 1.x has six global roots in an order of its own (F-V1X-010), with no
 * second copy of any.
 *
 * Return: the root's index on this volume, or -ENOENT when it has no such
 * table.
 */
int refs_wtx_role(const struct refs_wtx *tx, unsigned int role)
{
	if (!refs_wtx_1x(tx))
		return role < REFS_CKPT_ROOT_COUNT ? (int)role : -ENOENT;
	switch (role) {
	case REFS_ROOT_OBJECT:
		return REFS_V1X_ROOT_OBJ;
	case REFS_ROOT_PARENT_CHILD:
		return REFS_V1X_ROOT_PARENT;
	case REFS_ROOT_SCHEMA:
		return REFS_V1X_ROOT_SCHEMA;
	}
	return -ENOENT;
}

/**
 * refs_wtx_tbl() - the table of a global root of the volume
 * @tx: the transaction
 * @idx: the root's index on this volume (refs_wtx_role())
 * @tbl: filled as by refs_wtx_global_tbl()
 *
 * Return: 0, -EINVAL for an index outside the volume's list.
 */
int refs_wtx_tbl(const struct refs_wtx *tx, unsigned int idx,
		 struct refs_wtx_tbl *tbl)
{
	if (!refs_wtx_1x(tx))
		return refs_wtx_global_tbl(idx, tbl);
	if (idx >= REFS_V1X_ROOT_COUNT || !tbl)
		return -EINVAL;
	memset(tbl, 0, sizeof(*tbl));
	tbl->table_id = refs_global_roots_v1x[idx].table_id;
	tbl->schema = refs_global_roots_v1x[idx].schema;
	if (idx == REFS_V1X_ROOT_OBJ)
		tbl->cmp = refs_cmp_obj_key;
	else if (idx != REFS_V1X_ROOT_SCHEMA && idx != REFS_V1X_ROOT_PARENT)
		tbl->cmp = refs_cmp_u64_pair;	/* F-WR-092 */
	return 0;
}

/*
 * What a page of a table is for: refs_wtx_kind() for 3.x; on 1.x the three
 * allocator tables have the runs to themselves (F-V1X-051)
 */
static enum refs_walloc_kind kind_of(const struct refs_wtx *tx, u64 table_id)
{
	if (!refs_wtx_1x(tx))
		return refs_wtx_kind(table_id);
	return table_id == refs_global_roots_v1x[1].table_id ||
	       table_id == refs_global_roots_v1x[2].table_id ||
	       table_id == refs_global_roots_v1x[3].table_id ?
	       REFS_WA_PAGE_ALLOC : REFS_WA_PAGE;
}

/* What the allocator is told about the owner of a page */
static struct refs_w1x_own *rows_of(struct refs_wtx_own *own)
{
	return own ? &own->rows : NULL;
}

/* The entry whose page this transaction replaced (key: old first LCN) */
static struct refs_wdirty *find_old(const struct refs_wtx *tx, bool real,
				    u64 lcn)
{
	u32 i;

	for (i = 0; i < tx->ndirty; i++) {
		struct refs_wdirty *e = tx->dirty[i];

		if (e->has_old && e->real == real && e->old_lcn == lcn)
			return e;
	}
	return NULL;
}

/**
 * refs_wtx_find_new() - the dirty page a provisional reference names
 * @tx: the transaction
 * @real: the table is addressed with real LCNs
 * @lcn: first LCN of the reference, in the table's own addressing
 *
 * Return: the entry whose new place starts at @lcn, or NULL.
 */
struct refs_wdirty *refs_wtx_find_new(const struct refs_wtx *tx, bool real,
				      u64 lcn)
{
	u32 i;

	for (i = 0; i < tx->ndirty; i++) {
		struct refs_wdirty *e = tx->dirty[i];

		if (e->real == real && e->place.vlcn == lcn)
			return e;
	}
	return NULL;
}

static struct refs_wdirty *find_ref(const struct refs_wtx *tx, bool real,
				    const struct refs_pageref *ref)
{
	struct refs_wdirty *e = find_old(tx, real, ref->lcn[0]);

	return e ? e : refs_wtx_find_new(tx, real, ref->lcn[0]);
}

static void *grow_array(void *p, u32 *cap, size_t esz, u32 need)
{
	u32 ncap = *cap ? *cap : 16;
	size_t bytes;
	void *n;

	if (need <= *cap)
		return p;
	/* doubled; a count or size that would wrap is out of memory */
	while (ncap < need) {
		if (ncap > U32_MAX / 2)
			return NULL;
		ncap *= 2;
	}
	if (check_mul_overflow(esz, (size_t)ncap, &bytes))
		return NULL;
	n = refs_zalloc(bytes);
	if (!n)
		return NULL;
	if (p)
		memcpy(n, p, esz * *cap);
	refs_free(p);
	*cap = ncap;
	return n;
}

static void entry_free(struct refs_wdirty *e)
{
	refs_wnode_release(&e->node);
	refs_free(e);
}

/*
 * The slots are found by table and key through a hash index (struct
 * refs_wtx @fix_head): a log replay registers and forgets tens of
 * thousands of them in one transaction (rec_slots()), and a walk of the
 * whole array per forget made the replay quadratic in its records.
 */

/* FNV-1a over the table and the key */
static u32 fix_hash(u64 table_id, const u8 *key, u16 klen)
{
	u32 h = 2166136261U, i;

	for (i = 0; i < 8; i++)
		h = (h ^ (u8)(table_id >> (8 * i))) * 16777619U;
	for (i = 0; i < klen; i++)
		h = (h ^ key[i]) * 16777619U;
	return h;
}

static bool fix_match(const struct refs_wfix *f, u64 table_id, const u8 *key,
		      u16 klen)
{
	return f->key && f->table_id == table_id && f->klen == klen &&
	       !memcmp(f->key, key, klen);
}

/* Slot @i heads the chain of its bucket */
static void fix_link(struct refs_wtx *tx, u32 i)
{
	struct refs_wfix *f = &tx->fix[i];
	u32 b = fix_hash(f->table_id, f->key, f->klen) & (tx->fix_buckets - 1);

	f->hnext = tx->fix_head[b];
	tx->fix_head[b] = i + 1;
}

/* Every live slot into the buckets again, in array order */
static void fix_rehash(struct refs_wtx *tx)
{
	u32 i;

	if (!tx->fix_head)
		return;
	memset(tx->fix_head, 0, sizeof(*tx->fix_head) * tx->fix_buckets);
	for (i = 0; i < tx->nfix; i++)
		if (tx->fix[i].key)
			fix_link(tx, i);
}

/* Buckets for @need slots, at most one slot per bucket on average */
static int fix_index_room(struct refs_wtx *tx, u32 need)
{
	u32 nb = tx->fix_buckets ? tx->fix_buckets : 64;
	size_t bytes;
	u32 *h;

	if (tx->fix_head && need <= tx->fix_buckets)
		return 0;
	while (nb < need) {
		if (nb > U32_MAX / 2)
			return -ENOMEM;
		nb *= 2;
	}
	if (check_mul_overflow(sizeof(*h), (size_t)nb, &bytes))
		return -ENOMEM;
	h = refs_zalloc(bytes);
	if (!h)
		return -ENOMEM;
	refs_free(tx->fix_head);
	tx->fix_head = h;
	tx->fix_buckets = nb;
	fix_rehash(tx);
	return 0;
}

/*
 * The forgotten slots leave the array, the others keep their order (the
 * commit patches in array order). Run when at least half the array is
 * forgotten, so each forget costs O(1) on average; and when all of it is,
 * so @nfix is 0 exactly when no slot is left (the commit's "nothing
 * changed" test).
 */
static void fix_compact(struct refs_wtx *tx)
{
	u32 i, j = 0;

	for (i = 0; i < tx->nfix; i++)
		if (tx->fix[i].key)
			tx->fix[j++] = tx->fix[i];
	tx->nfix = j;
	tx->nfix_dead = 0;
	/* a forgotten slot left its chain: with none live, all are empty */
	if (j)
		fix_rehash(tx);
}

/**
 * refs_wtx_reset() - drop the dirty set, the slots and the freed list
 * @tx: the transaction
 */
void refs_wtx_reset(struct refs_wtx *tx)
{
	u32 i;

	/* a commit of a log replay ends here with hundreds of pages */
	for (i = 0; i < tx->ndirty; i++) {
		entry_free(tx->dirty[i]);
		refs_cond_resched();
	}
	tx->ndirty = 0;
	for (i = 0; i < tx->nfix; i++)
		refs_free(tx->fix[i].key);
	tx->nfix = 0;
	tx->nfix_dead = 0;
	if (tx->fix_head)
		memset(tx->fix_head, 0,
		       sizeof(*tx->fix_head) * tx->fix_buckets);
	tx->nfreed = 0;
	tx->changed = 0;
	memset(tx->roots, 0, sizeof(tx->roots));
	refs_wtx_own_reset(tx);
}

/* Check a reference a caller hands in */
static int ref_ok(const struct refs_wtx *tx, const struct refs_pageref *r)
{
	u32 i;

	if (r->csum_type != refs_wr_page_csum_type() || r->digest_len != 8)
		return -EINVAL;
	for (i = 0; i < REFS_REF_LCNS; i++) {
		bool used = i < refs_wver_page_units(tx->pc->v);

		if (used != !!r->lcn[i])
			return -EINVAL;
	}
	return 0;
}

static int record_freed(struct refs_wtx *tx, enum refs_walloc_kind kind,
			u64 lcn, u32 n);

/*
 * Hand the place of the page @ref names back (free_at, record_freed()),
 * cluster by cluster as the reference lists them (F-CSUM-002: an LCN per
 * cluster): Windows' 3.1/3.2 pages may lie across two containers (EXP-816:
 * 0x13FFE, 0x13FFF, 0x50000, 0x50001), so each run of real clusters is
 * freed on its own. A page in one run is one free, as before.
 */
static int free_page_at(struct refs_wtx *tx, enum refs_walloc_kind kind,
			bool real, const struct refs_pageref *ref,
			struct refs_wtx_own *own)
{
	u32 cpp = refs_wver_page_units(tx->pc->v), i, n = 0;
	u64 start = 0, r, count;
	u32 ci;
	int ret;

	for (i = 0; i < cpp; i++) {
		if (real) {
			r = ref->lcn[i];
		} else {
			ret = refs_vlcn_map(tx->cmap, ref->lcn[i], 1, &r, &count,
					    &ci);
			if (ret < 0)
				return ret;
			if (ret || count != 1)
				return -REFS_EFSCORRUPTED;
		}
		if (n && r == start + n) {
			n++;
			continue;
		}
		if (n) {
			ret = tx->al->free_at(tx->al_ctx, kind, start, n,
					       rows_of(own));
			if (!ret)
				ret = record_freed(tx, kind, start, n);
			if (ret)
				return ret;
		}
		start = r;
		n = 1;
	}
	ret = tx->al->free_at(tx->al_ctx, kind, start, n, rows_of(own));
	return ret ? ret : record_freed(tx, kind, start, n);
}

static int record_freed(struct refs_wtx *tx, enum refs_walloc_kind kind,
			u64 lcn, u32 n)
{
	struct refs_wfreed *f;

	f = grow_array(tx->freed, &tx->freed_cap, sizeof(*f), tx->nfreed + 1);
	if (!f)
		return -ENOMEM;
	tx->freed = f;
	tx->freed[tx->nfreed].kind = kind;
	tx->freed[tx->nfreed].lcn = lcn;
	tx->freed[tx->nfreed].n = n;
	tx->nfreed++;
	return 0;
}

static void make_pref(const struct refs_wtx *tx, struct refs_wdirty *e)
{
	u32 i;

	memset(&e->pref, 0, sizeof(e->pref));
	for (i = 0; i < refs_wver_page_units(tx->pc->v); i++)
		e->pref.lcn[i] = e->place.vlcn + i;
	e->pref.csum_type = refs_wr_page_csum_type();
	e->pref.digest_len = 8;
}

/**
 * refs_wtx_begin() - start a write transaction on a volume
 * @tx: the handle, zeroed by the call; release with refs_wtx_release()
 * @pc: readers' context of the volume; its device must be open for writing
 *	and stay so; not owned
 * @cmap: container map of the volume's newest checkpoint; not owned
 * @sb: the chosen superblock (the two checkpoint slots)
 * @al: the allocator's operations (spec 031); every operation but
 *	@al->can_reuse is needed
 * @al_ctx: the allocator's context
 * @opts: the caller's choices; NULL for none
 *
 * Reads both checkpoints, takes the newer one as the base and the other
 * slot as the target (F-WR-022; the higher clock, never clock + 1 of the
 * other, F-WR-022 jump). Refuses (before anything is read from the
 * allocator or written): a device not open for writing (-EROFS), a version
 * other than 3.4, 3.7, 3.14 or a SHA-256 volume (-EOPNOTSUPP, F-WR-072), a
 * pending upgrade (VBR flag 0x80, F-WR-012), a commit on an existing 3.4 or
 * 3.7 volume at 64 KiB, a checkpoint whose reference size or roots are not
 * the version's (-EINVAL), a volume not shut down cleanly (-EUCLEAN,
 * F-CKPT-048, F-WR-012; with REFS_WTX_SESSION the session's own
 * last checkpoint is accepted, see struct refs_wtx_opts), a log position
 * outside F-WR-003 (-EINVAL) and an allocator whose @al->status is not
 * 0 (-EIO: a commit failed after its checkpoint write, the volume must be
 * opened again). On any error the
 * handle is REFS_WTX_NONE: no call but refs_wtx_begin() and
 * refs_wtx_release() works on it.
 *
 * Return: 0, or one of the errors above, or the reader's error.
 */
int refs_wtx_begin(struct refs_wtx *tx, struct refs_pctx *pc,
		   const struct refs_cmap *cmap, const struct refs_supb *sb,
		   const struct refs_walloc_ops *al, void *al_ctx,
		   const struct refs_wtx_opts *opts)
{
	const struct refs_wckpt_ver *ver;
	const struct refs_vbr *v;
	bool one;
	u8 *buf;
	int ret;

	if (!tx)
		return -EINVAL;
	memset(tx, 0, sizeof(*tx));
	if (!pc || !pc->dev || !pc->v || !cmap || !sb || !al || !al->take ||
	    !al->free_at || !al->settle || !al->durable || !al->abort)
		return -EINVAL;
	/* a commit failed after its checkpoint write: reopen first */
	if (al->status) {
		ret = al->status(al_ctx);
		if (ret)
			return ret;
	}
	v = pc->v;
	if (!pc->dev->writable)
		return -EROFS;
	ver = refs_wckpt_ver_get(refs_wver_key(v));
	if (!ver)
		return -EOPNOTSUPP;
	/* 1.x has CRC-64 pages and no word for it in the VBR (F-V1X-030) */
	one = refs_wver_rf1x(refs_wver_key(v));
	ret = one ? 0 : refs_wr_vbr_csum_check(v);
	if (ret)
		return ret;
	if (v->flags & REFS_WTX_VBR_UPGRADE)
		return -EOPNOTSUPP;
	if (opts)
		tx->opts = *opts;
	if (tx->opts.payload > REFS_WCKPT_PL_NONE)
		return -EINVAL;
	/* 1.x: no log, no format, one checkpoint form (spec 057 FR-027) */
	if (one && (tx->opts.payload != REFS_WCKPT_PL_NONE ||
		    (tx->opts.flags & ~(u32)REFS_WTX_SESSION) ||
		    tx->opts.log_floor || tx->opts.log_pos || tx->opts.ctl ||
		    tx->opts.ckpt || tx->opts.roots_extra))
		return -EINVAL;

	ret = refs_ckpt_read_which(pc->dev, v, sb, false, &tx->base);
	if (ret)
		return ret;
	if (tx->base.ref_size != ver->ref_size ||
	    tx->base.nroots != (one ? REFS_V1X_ROOT_COUNT :
				      REFS_CKPT_ROOT_COUNT) ||
	    tx->base.groots != (one ? refs_global_roots_v1x :
				      refs_global_roots))
		return -EINVAL;
	/* a half-done refs-upgrade (refs_ckpt.c): never written as either version */
	if (tx->base.major != v->major || tx->base.minor != v->minor)
		return -EOPNOTSUPP;
	/* our own session's payload-less checkpoint (F-CKPT-048, F-WR-007) */
	if (tx->base.unclean && !(tx->opts.flags & REFS_WTX_REPLAY) &&
	    (!(tx->opts.flags & REFS_WTX_SESSION) ||
	     tx->base.clock != tx->opts.session_clock))
		return -EUCLEAN;
	/* a replay's discard position, a new log's, lies above the base's (FR-034) */
	if (((tx->opts.flags & REFS_WTX_REPLAY) || tx->opts.log_pos) &&
	    tx->opts.log_pos <= tx->base.log_lsn)
		return -EINVAL;
	if (!one && refs_wckpt_log_ok(tx->base.log_lsn, tx->opts.log_floor))
		return -EINVAL;
	if (tx->base.clock == U64_MAX)
		return -EOVERFLOW;
	buf = refs_zalloc(refs_wver_ckpt_size(v));
	if (!buf)
		return -ENOMEM;
	ret = one ? refs_read_v1x_block(pc->dev, v, tx->base.lcn, buf) :
		    refs_read_cluster(pc->dev, v, tx->base.lcn, buf);
	if (ret) {
		refs_free(buf);
		return ret;
	}
	tx->base_buf = buf;
	tx->pc = pc;
	tx->cmap = cmap;
	tx->sb = *sb;
	tx->al = al;
	tx->al_ctx = al_ctx;
	tx->target_lcn = sb->ckpt_lcn[(tx->opts.flags & REFS_WTX_REPLAY) ?
				      tx->base.copy : 1 - tx->base.copy];
	tx->new_clock = tx->base.clock + 1;
	/* the previous checkpoint may not be durable yet: unknown, so yes */
	tx->ckpt_unflushed = true;
	tx->state = REFS_WTX_OPEN;
	return 0;
}

/**
 * refs_wtx_next() - start the next transaction on the same handle
 * @tx: a handle that committed or aborted
 *
 * After a commit the base is the checkpoint just written (no re-read: the
 * handle knows exactly what it wrote); after an abort it is unchanged.
 * The flush state carries over: the next commit's flush before its
 * checkpoint also makes the previous checkpoint durable (F-WR-040 rule 3).
 *
 * Return: 0, -EIO after a failure (final), -EINVAL on an open handle.
 */
int refs_wtx_next(struct refs_wtx *tx)
{
	if (tx->state == REFS_WTX_FAILED)
		return -EIO;
	if (tx->state == REFS_WTX_OPEN || !tx->base_buf || tx->opts.ckpt)
		return -EINVAL;
	refs_wtx_reset(tx);
	tx->state = REFS_WTX_OPEN;
	return 0;
}

/**
 * refs_wtx_abort() - give up the transaction
 * @tx: the handle
 *
 * Drops the dirty set and tells the allocator to go back to the state at
 * the start (031 abort). Nothing was written to the volume before the
 * commit, so nothing is undone on disk. An open handle becomes ABORTED, a
 * failed one stays failed; a committed one is left alone.
 */
void refs_wtx_abort(struct refs_wtx *tx)
{
	if (!tx || !tx->al)
		return;
	if (tx->state != REFS_WTX_OPEN && tx->state != REFS_WTX_FAILED)
		return;
	tx->al->abort(tx->al_ctx);
	refs_wtx_reset(tx);
	if (tx->state == REFS_WTX_OPEN)
		tx->state = REFS_WTX_ABORTED;
}

/**
 * refs_wtx_release() - free everything the handle holds
 * @tx: the handle; an open one is aborted first
 */
void refs_wtx_release(struct refs_wtx *tx)
{
	if (!tx)
		return;
	refs_wtx_abort(tx);
	refs_wtx_reset(tx);
	refs_free(tx->dirty);
	refs_free(tx->fix);
	refs_free(tx->fix_head);
	refs_free(tx->freed);
	refs_free(tx->own);
	refs_free(tx->base_buf);
	memset(tx, 0, sizeof(*tx));
}

/* Take the node's place away and make the entry's data final */
static int entry_new(struct refs_wtx *tx, struct refs_wnode *node,
		     const struct refs_pageref *old, struct refs_wtx_own *own,
		     struct refs_wdirty **out)
{
	enum refs_walloc_kind kind = kind_of(tx, node->table_id);
	u32 cpp = refs_wver_page_units(tx->pc->v);
	struct refs_wdirty *e, **d;
	int ret;

	e = refs_zalloc(sizeof(*e));
	if (!e)
		return -ENOMEM;
	d = grow_array(tx->dirty, &tx->dirty_cap, sizeof(*d), tx->ndirty + 1);
	if (!d) {
		refs_free(e);
		return -ENOMEM;
	}
	tx->dirty = d;
	ret = tx->al->take(tx->al_ctx, kind, cpp, rows_of(own), &e->place);
	if (ret)
		goto fail;
	if (own)
		own->changed = true;
	e->own = own;
	e->real = refs_wtx_real(tx, node->table_id);
	if (e->place.n != cpp ||
	    e->place.lcn >= refs_wver_page_end(tx->pc->v) ||
	    (e->real && e->place.vlcn != e->place.lcn)) {
		ret = -EINVAL;
		goto fail;
	}
	if (old) {
		ret = free_page_at(tx, kind, e->real, old, own);
		if (ret)
			goto fail;
		e->has_old = true;
		e->old_lcn = old->lcn[0];
	}
	e->node = *node;
	make_pref(tx, e);
	tx->dirty[tx->ndirty++] = e;
	*out = e;
	return 0;
fail:
	refs_free(e);
	return ret;
}

/**
 * refs_wtx_put() - a page changed: keep its new rows until the commit
 * @tx: the transaction
 * @node: the new rows of the page; on success the transaction owns it and
 *	@node is zeroed, on failure it is untouched and still the caller's
 * @old: the reference of the page it replaces (as found in the tree: the
 *	table's own addressing), or NULL for a page that is new; for a page
 *	already put in this transaction either its old reference or the
 *	provisional one that put returned
 * @out: set to the provisional reference of the new page: its new LCNs and
 *	a digest of 0, final at the commit; may be NULL
 *
 * The first put of a page takes a place of the kind of the node's table
 * from the allocator (spec 031 take) and hands the old place to it
 * (free_at); a second put of the same page replaces the rows and keeps the
 * place (FR-007). Nothing is written yet. On 1.x this is a page of the table
 * itself (refs_wtx_put_own()).
 *
 * Return: 0; -EINVAL for a refused argument (the handle stays open and
 * unchanged); -EIO on a handle that failed; any other error (-ENOSPC from
 * the allocator, -ENOMEM) fails the handle.
 */
int refs_wtx_put(struct refs_wtx *tx, struct refs_wnode *node,
		 const struct refs_pageref *old, struct refs_pageref *out)
{
	return refs_wtx_put_own(tx, node, old, NULL, out);
}

/**
 * refs_wtx_put_own() - refs_wtx_put() with the owner of the page
 * @tx: the transaction
 * @node: as for refs_wtx_put()
 * @old: as for refs_wtx_put()
 * @own: 1.x: in whose clusters the page lies (refs_wtx_own_table(),
 *	refs_wtx_own_file()); NULL for the table itself, which is refused for
 *	a new page that is not a root. NULL on 3.x and for allocator tables
 * @out: as for refs_wtx_put()
 *
 * Return: as refs_wtx_put(); also the errors of refs_wtx_own_table() when the
 * put of a root page opens its table, with nothing changed.
 */
int refs_wtx_put_own(struct refs_wtx *tx, struct refs_wnode *node,
		     const struct refs_pageref *old, struct refs_wtx_own *own,
		     struct refs_pageref *out)
{
	struct refs_wdirty *e = NULL;
	bool real;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return tx ? not_open(tx) : -EINVAL;
	if (!node || !node->v || node->v != tx->pc->v ||
	    node->level > REFS_WPAGE_MAX_LEVEL || (old && ref_ok(tx, old)))
		return -EINVAL;
	/*
	 * Every edit of every tree puts its pages here: the one point that
	 * the long runs of edits in one transaction share (a log replay at
	 * the mount, a large bulk build, the KUnit cases). Its callers
	 * allocate the node with GFP_KERNEL, so they may sleep.
	 */
	refs_cond_resched();
	if (!refs_wtx_1x(tx))
		own = NULL;
	real = refs_wtx_real(tx, node->table_id);
	if (old)
		e = find_ref(tx, real, old);
	if (!e) {
		ret = refs_wtx_own_page(tx, node, old, &own);
		if (ret)
			return ret;
	}
	if (e) {
		if (e->node.table_id != node->table_id || (own && own != e->own))
			return -EINVAL;
		refs_wnode_release(&e->node);
		e->node = *node;
	} else {
		ret = entry_new(tx, node, old, own, &e);
		if (ret)
			return refs_wtx_fail(tx, ret);
	}
	memset(node, 0, sizeof(*node));
	if (out)
		*out = e->pref;
	return 0;
}

/*
 * The slots of a page that is gone: a slot's row is never removed while
 * the slot exists (refs_wobj_remove() refuses it), so a page with slots is
 * dropped only when a merge or collapse moved its rows to another page of
 * the same table and level. The slots stay, without a page, and
 * fix_follow() finds their rows at the commit; dropping them left the
 * moved row with its provisional reference (a 3.14 rmdir merged the
 * object table leaf of a folder made in the same transaction: its table
 * root got no digest, spec 038 T025).
 */
static void fix_orphan(struct refs_wtx *tx, const struct refs_wdirty *e)
{
	u32 i;

	for (i = 0; i < tx->nfix; i++)
		if (tx->fix[i].e == e)
			tx->fix[i].e = NULL;
}

/**
 * refs_wtx_drop() - a page is gone: emptied, merged or collapsed
 * @tx: the transaction
 * @table_id: the table of the page
 * @old: its reference (old or provisional)
 *
 * A page of an earlier checkpoint has its place handed to the allocator
 * now (it is held until the fallback checkpoint stops needing it, spec
 * 031); a page this transaction made goes back at once, nothing ever
 * referenced its place. The caller removes the row that named it from the
 * parent; a row left naming a dropped page fails the commit.
 *
 * Return: 0, -EINVAL for a refused argument, -EIO on a failed handle, or an
 * error that fails the handle.
 */
int refs_wtx_drop(struct refs_wtx *tx, u64 table_id,
		  const struct refs_pageref *old)
{
	return refs_wtx_drop_own(tx, table_id, old, NULL);
}

/**
 * refs_wtx_drop_own() - refs_wtx_drop() with the owner of the page
 * @tx: the transaction
 * @table_id: as for refs_wtx_drop()
 * @old: as for refs_wtx_drop()
 * @own: 1.x: as for refs_wtx_put_own(); a page that is dirty knows its own
 *
 * Return: as refs_wtx_drop().
 */
int refs_wtx_drop_own(struct refs_wtx *tx, u64 table_id,
		      const struct refs_pageref *old, struct refs_wtx_own *own)
{
	enum refs_walloc_kind kind;
	bool real;
	u32 cpp, i;
	struct refs_wdirty *e;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return tx ? not_open(tx) : -EINVAL;
	if (!refs_wtx_1x(tx))
		own = NULL;
	kind = kind_of(tx, table_id);
	real = refs_wtx_real(tx, table_id);
	if (!old || ref_ok(tx, old))
		return -EINVAL;
	/* spec 056 FR-012: never free a page of a refused directory */
	if (refs_dmg_blocked(tx->pc, table_id))
		return -EIO;
	cpp = refs_wver_page_units(tx->pc->v);
	e = find_ref(tx, real, old);
	if (e) {
		if (e->node.table_id != table_id || (own && own != e->own))
			return -EINVAL;
		ret = tx->al->free_at(tx->al_ctx, kind, e->place.lcn, cpp,
				      rows_of(e->own));
		if (ret)
			return refs_wtx_fail(tx, ret);
		if (e->own)
			e->own->changed = true;
		fix_orphan(tx, e);
		for (i = 0; i < tx->ndirty && tx->dirty[i] != e; i++)
			;
		memmove(&tx->dirty[i], &tx->dirty[i + 1],
			sizeof(*tx->dirty) * (tx->ndirty - i - 1));
		tx->ndirty--;
		entry_free(e);
		return 0;
	}
	if (kind == REFS_WA_PAGE && refs_wtx_1x(tx)) {
		if (!own)
			own = refs_wtx_own_find(tx, table_id, NULL, 0);
		if (!own || own->table_id != table_id)
			return -EINVAL;
		own->changed = true;
	} else if (own) {
		return -EINVAL;
	}
	ret = free_page_at(tx, kind, real, old, own);
	return ret ? refs_wtx_fail(tx, ret) : 0;
}

/**
 * refs_wtx_peek() - the rows of a page changed in this transaction
 * @tx: the transaction
 * @table_id: the table of the page: its addressing (real or virtual)
 *	decides which references can match
 * @ref: the page's old reference or its provisional one
 *
 * The reader must see the transaction's own changes, not the device's
 * (spec 032 T007). The pointer is valid until the next call that changes
 * the dirty set; copy with refs_wtx_load() to edit.
 *
 * Return: the node, or NULL when the page is not dirty.
 */
const struct refs_wnode *refs_wtx_peek(const struct refs_wtx *tx, u64 table_id,
				       const struct refs_pageref *ref)
{
	struct refs_wdirty *e;

	if (!tx || !ref)
		return NULL;
	e = find_ref(tx, refs_wtx_real(tx, table_id), ref);
	return e ? &e->node : NULL;
}

/**
 * refs_wtx_dirty_node() - the rows of a dirty page, for editing in place
 * @tx: the transaction
 * @table_id: the table of the page
 * @ref: the page's old reference or its provisional one
 *
 * For counters and rows of a page that is already in the dirty set (the
 * root counters after an edit below it, spec 032 FR-005). The node must stay
 * valid: the page is built from it at the commit, and rows that do not fit
 * fail the commit. The pointer is valid until the next call that changes
 * the dirty set.
 *
 * Return: the node, or NULL when the page is not dirty.
 */
struct refs_wnode *refs_wtx_dirty_node(struct refs_wtx *tx, u64 table_id,
				       const struct refs_pageref *ref)
{
	struct refs_wdirty *e;

	if (!tx || !ref || tx->state != REFS_WTX_OPEN)
		return NULL;
	e = find_ref(tx, refs_wtx_real(tx, table_id), ref);
	return e ? &e->node : NULL;
}

/**
 * refs_wtx_load() - the rows of a page as the transaction sees them
 * @tx: the transaction
 * @tbl: the table of the page
 * @ref: the page's reference (old, or provisional for a dirty page)
 * @root: the page is the root of its table
 * @out: a node the caller owns and releases with refs_wnode_release()
 *
 * A page changed earlier in this transaction is copied from the dirty set,
 * any other page is read from the device through the readers and loaded.
 *
 * Return: 0, or the reader's or the loader's error.
 */
int refs_wtx_load(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		  const struct refs_pageref *ref, bool root,
		  struct refs_wnode *out)
{
	bool real;
	struct refs_wdirty *e;
	struct refs_page *pg;
	int ret;

	if (!tx || !tbl || !ref || !out)
		return -EINVAL;
	if (tx->state != REFS_WTX_OPEN && tx->state != REFS_WTX_COMMITTED)
		return not_open(tx);
	/*
	 * spec 056 FR-012: a directory with an unreadable page, or below one,
	 * is not changed: its records were not checked (refs_wgate_volume())
	 */
	if (refs_dmg_blocked(tx->pc, tbl->table_id))
		return -EIO;
	real = refs_wtx_real(tx, tbl->table_id);
	e = find_ref(tx, real, ref);
	if (e)
		return refs_wnode_clone(out, &e->node);
	ret = refs_page_read(tx->pc, real ? NULL : tx->cmap, ref,
			     tbl->table_id, root ? REFS_PAGE_ROOT : 0, &pg);
	if (ret)
		return ret;
	ret = refs_wnode_load(out, tx->pc->v, pg, tbl->schema, tbl->cmp,
			      tbl->cmp_ctx);
	refs_page_put(pg);
	return ret;
}

/**
 * refs_wtx_obj_count() - the real counters of the object table of 1.x
 * @tx: a transaction on a 1.x volume
 * @root: the table's root in the base checkpoint, not changed by @tx
 * @pages: set to the pages below the root
 * @rows: set to the leaf rows
 *
 * Windows takes a row off the count of the root page for each folder it
 * removes, also when the folder's row never reached the table: the count is
 * too low then, for good, and can be below zero (F-V1X-045 (b)). The writer
 * changes it by differences, so it starts from the rows that are there. They
 * are counted by a walk of the table the first time only; the commits keep the
 * result up to date (refs_wtx_obj_counted()).
 *
 * Return: 0, or the reader's error.
 */
int refs_wtx_obj_count(struct refs_wtx *tx, const struct refs_pageref *root,
		       u64 *pages, u64 *rows)
{
	const struct refs_tree t = { .pc = tx->pc, .cmap = tx->cmap,
				     .root = root,
				     .table_id = REFS_TID_OBJECT };
	int ret;

	if (!tx->obj_counted) {
		ret = refs_wtree_recount(&t, &tx->obj_pages, &tx->obj_rows);
		if (ret)
			return ret;
		tx->obj_counted = true;
	}
	*pages = tx->obj_pages;
	*rows = tx->obj_rows;
	return 0;
}

/**
 * refs_wtx_obj_counted() - keep the counters of 1.x's object table
 * @tx: the transaction, before the commit drops its pages
 *
 * A root page this transaction made has the real ones.
 */
void refs_wtx_obj_counted(struct refs_wtx *tx)
{
	const struct refs_wnode *n;
	int idx;

	if (!refs_wtx_1x(tx))
		return;
	idx = refs_wtx_role(tx, REFS_ROOT_OBJECT);
	if (!(tx->changed & REFS_WCKPT_ROOT(idx)))
		return;
	n = refs_wtx_peek(tx, REFS_TID_OBJECT, &tx->roots[idx]);
	tx->obj_counted = !!n;
	if (n) {
		tx->obj_pages = n->pages_below;
		tx->obj_rows = n->tree_rows;
	}
}

/*
 * @n was read from the device and is about to be written anew: the root of
 * 1.x's object table gets its real row count
 */
static int obj_exact(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		     const struct refs_pageref *root, struct refs_wnode *n)
{
	u64 pages;

	if (!refs_wtx_1x(tx) || tbl->table_id != REFS_TID_OBJECT)
		return 0;
	return refs_wtx_obj_count(tx, root, &pages, &n->tree_rows);
}

/* The row of an inner node that names @a or @b (a page's old or new LCN) */
static int find_child_row(const struct refs_wtx *tx, const struct refs_wnode *n,
			  u64 a, u64 b)
{
	u32 i;

	for (i = 0; i < n->nrows; i++) {
		struct refs_pageref r;

		if (n->rows[i].val_len != refs_wtx_ref_len(tx) ||
		    refs_wtx_ref_get(tx, n->rows[i].val, &r))
			continue;
		if (r.lcn[0] == a || r.lcn[0] == b)
			return i;
	}
	return -ENOENT;
}

/**
 * refs_wtx_cow() - copy-on-write of the path above a changed leaf
 * @tx: the transaction
 * @tbl: the table of the tree
 * @steps: the path from the root to the leaf as refs_tree_path() gives it:
 *	one entry per level, root first; the references are those of the
 *	tree before the transaction
 * @depth: levels in @steps, at least 1
 * @leaf: the leaf's new rows; the transaction owns it on success
 * @root_out: set to the provisional reference of the new root page
 *
 * Puts the leaf, then every page above it with the row that named the
 * child now naming the child's new reference (FR-006, F-WR-023). A parent
 * changed earlier in the transaction is edited in the dirty set, so a page
 * changed twice is one entry and one write (FR-007). The caller stores
 * @root_out where the root reference lives (refs_wtx_set_root(),
 * refs_wtx_obj_root()). An embedded root (no page) is refused.
 *
 * Return: 0, -EINVAL for a refused argument, -EOPNOTSUPP for an embedded
 * root, -EIO on a failed handle, or an error that fails the handle.
 */
int refs_wtx_cow(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		 const struct refs_tree_step *steps, u32 depth,
		 struct refs_wnode *leaf, struct refs_pageref *root_out)
{
	struct refs_wtx_own *own;
	u32 i;
	bool real;
	struct refs_pageref child_new;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return tx ? not_open(tx) : -EINVAL;
	if (!tbl || !steps || !depth || depth > REFS_MAX_DEPTH || !leaf ||
	    !root_out || leaf->table_id != tbl->table_id)
		return -EINVAL;
	if (!steps[0].ref.lcn[0])
		return -EOPNOTSUPP;
	real = refs_wtx_real(tx, tbl->table_id);
	ret = refs_wtx_own_table(tx, tbl, &steps[0].ref, &own);
	if (ret)
		return ret;
	ret = refs_wtx_put_own(tx, leaf, &steps[depth - 1].ref, own, &child_new);
	if (ret)
		return ret;
	for (i = depth - 1; i-- > 0;) {
		struct refs_wdirty *pe = find_ref(tx, real, &steps[i].ref);
		struct refs_wnode loaded, *pn;
		struct refs_pageref pnew;
		u8 val[REFS_WTX_REF_MAX];
		int row;

		if (pe) {
			pn = &pe->node;
		} else {
			ret = refs_wtx_load(tx, tbl, &steps[i].ref, i == 0,
					    &loaded);
			if (ret)
				return refs_wtx_fail(tx, ret);
			pn = &loaded;
			ret = i ? 0 : obj_exact(tx, tbl, &steps[0].ref, pn);
			if (ret) {
				refs_wnode_release(&loaded);
				return refs_wtx_fail(tx, ret);
			}
		}
		row = pn->level ? find_child_row(tx, pn,
						 steps[i + 1].ref.lcn[0],
						 child_new.lcn[0]) : -EINVAL;
		if (row < 0 || refs_wtx_ref_put(tx, val, &child_new)) {
			if (!pe)
				refs_wnode_release(&loaded);
			return refs_wtx_fail(tx, -EINVAL);
		}
		memcpy(pn->rows[row].val, val, refs_wtx_ref_len(tx));
		if (pe) {
			pnew = pe->pref;
		} else {
			ret = refs_wtx_put_own(tx, &loaded, &steps[i].ref, own,
					       &pnew);
			if (ret) {
				refs_wnode_release(&loaded);
				return ret;
			}
		}
		child_new = pnew;
	}
	*root_out = child_new;
	return 0;
}

/**
 * refs_wtx_touch_required() - carry the roots every checkpoint must change
 * @tx: an open transaction
 * @skip: roots left alone (REFS_WCKPT_ROOT() bits): the ones the
 *	allocator's settle rewrites itself (031, struct refs_ver_rules @roots)
 *
 * Every checkpoint carries the roots of refs_wckpt_required() anew
 * (F-WR-022); a root this transaction did not change gets its page
 * rewritten unchanged at a new place (F-WR-023). For the writers of 2.1
 * (specs 037, 038) before each commit.
 *
 * Return: 0, or the error of the load or the put (which fails the handle
 * where refs_wtx_put() does).
 */
int refs_wtx_touch_required(struct refs_wtx *tx, u32 skip)
{
	u32 need, i;
	int ret = 0;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return -EINVAL;
	need = refs_wckpt_required(refs_wver_key(tx->pc->v));
	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref old, nw;

		if (!(need & REFS_WCKPT_ROOT(i)) || (skip & (1U << i)) ||
		    (tx->changed & REFS_WCKPT_ROOT(i)))
			continue;
		ret = refs_wtx_tbl(tx, i, &tbl);
		old = *refs_wtx_root(tx, i);
		if (!ret)
			ret = refs_wtx_load(tx, &tbl, &old, true, &n);
		if (!ret) {
			ret = obj_exact(tx, &tbl, &old, &n);
			if (!ret)
				ret = refs_wtx_put(tx, &n, &old, &nw);
			if (ret)
				refs_wnode_release(&n);
		}
		if (!ret)
			ret = refs_wtx_set_root(tx, i, &nw);
	}
	return ret;
}

/**
 * refs_wtx_set_root() - a global table has a new root
 * @tx: the transaction
 * @idx: root index (F-CKPT-029 to F-CKPT-041)
 * @ref: the new root's reference: provisional (a page of this transaction)
 *	or final
 *
 * The roots that may change per version are those of F-WR-022 (refs_wckpt
 * table): 0, 5, 1, 2, 4, and on 3.4 also 7, 8 and 12. The pairs 0/5 and
 * 7/8 are checked together at the commit.
 *
 * Return: 0, -EINVAL for an index outside the table of F-WR-022 for this
 * version or a bad reference, -EIO on a failed handle.
 */
int refs_wtx_set_root(struct refs_wtx *tx, unsigned int idx,
		      const struct refs_pageref *ref)
{
	if (!tx || tx->state != REFS_WTX_OPEN)
		return tx ? not_open(tx) : -EINVAL;
	if (!ref || idx >= REFS_CKPT_ROOT_COUNT ||
	    (!refs_wckpt_root_allowed(refs_wver_key(tx->pc->v), idx) &&
	     !(tx->opts.roots_extra & REFS_WCKPT_ROOT(idx))) ||
	    ref_ok(tx, ref))
		return -EINVAL;
	tx->roots[idx] = *ref;
	tx->changed |= REFS_WCKPT_ROOT(idx);
	return 0;
}

/**
 * refs_wtx_root() - the reference of a global root as the transaction sees it
 * @tx: the transaction
 * @idx: root index
 *
 * Return: the new (provisional) reference when the transaction set the
 * root, else the base checkpoint's; NULL for an index outside the list.
 */
const struct refs_pageref *refs_wtx_root(const struct refs_wtx *tx,
					 unsigned int idx)
{
	if (!tx || idx >= REFS_CKPT_ROOT_COUNT)
		return NULL;
	return (tx->changed & REFS_WCKPT_ROOT(idx)) ? &tx->roots[idx] :
						      &tx->base.roots[idx];
}

/**
 * refs_wtx_slot() - a row holds a reference to a page of this transaction
 * @tx: the transaction
 * @table_id: the table of the page that holds the row
 * @page: the dirty page that holds the row (old or provisional reference)
 * @key: the row's key
 * @klen: its length
 * @voff: offset of the reference inside the row value
 * @target: the provisional reference stored there (its LCNs name the dirty
 *	page); the digest is patched into the row at the commit
 * @target_real: the target's LCNs are real (a real-addressed table)
 *
 * For a reference that is not in an inner row: the object table row's root
 * (F-OBJ-010). The page is sealed after the one it names.
 *
 * Return: 0, -EINVAL (no such dirty page or row, or an offset outside the
 * value), -EIO on a failed handle, or -ENOMEM, which fails the handle.
 */
int refs_wtx_slot(struct refs_wtx *tx, u64 table_id,
		  const struct refs_pageref *page, const u8 *key, u16 klen, u32 voff,
		  const struct refs_pageref *target, bool target_real)
{
	struct refs_wdirty *e;
	struct refs_wfix *f;
	u32 i;
	u8 *k;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return tx ? not_open(tx) : -EINVAL;
	if (!page || !key || !target)
		return -EINVAL;
	e = find_ref(tx, refs_wtx_real(tx, table_id), page);
	if (!e)
		return -EINVAL;
	for (i = 0; i < e->node.nrows; i++) {
		const struct refs_wrow *r = &e->node.rows[i];

		if (r->key_len == klen && !memcmp(r->key, key, klen))
			break;
	}
	if (i == e->node.nrows || voff > e->node.rows[i].val_len ||
	    e->node.rows[i].val_len - voff < refs_wtx_ref_len(tx))
		return -EINVAL;
	f = grow_array(tx->fix, &tx->fix_cap, sizeof(*f), tx->nfix + 1);
	if (!f)
		return refs_wtx_fail(tx, -ENOMEM);
	/* the array moved: from here on the handle owns the new one */
	tx->fix = f;
	if (fix_index_room(tx, tx->nfix + 1))
		return refs_wtx_fail(tx, -ENOMEM);
	k = refs_zalloc(klen ? klen : 1);
	if (!k)
		return refs_wtx_fail(tx, -ENOMEM);
	memcpy(k, key, klen);
	tx->fix[tx->nfix].e = e;
	tx->fix[tx->nfix].table_id = e->node.table_id;
	tx->fix[tx->nfix].real = e->real;
	tx->fix[tx->nfix].level = e->node.level;
	tx->fix[tx->nfix].key = k;
	tx->fix[tx->nfix].klen = klen;
	tx->fix[tx->nfix].voff = voff;
	tx->fix[tx->nfix].target_lcn = target->lcn[0];
	tx->fix[tx->nfix].target_real = target_real || refs_wtx_1x(tx);
	fix_link(tx, tx->nfix);
	tx->nfix++;
	return 0;
}

/**
 * refs_wtx_slotted() - whether a row holds a registered slot
 * @tx: the transaction
 * @table_id: the table of the page that holds the row
 * @key: the row's key
 * @klen: its length
 *
 * Return: true when refs_wtx_slot() registered a slot for the row and no
 * refs_wtx_unslot() forgot it since.
 */
bool refs_wtx_slotted(const struct refs_wtx *tx, u64 table_id, const u8 *key,
		      u16 klen)
{
	u32 i;

	if (!tx || !tx->fix_head || !key)
		return false;
	i = tx->fix_head[fix_hash(table_id, key, klen) & (tx->fix_buckets - 1)];
	for (; i; i = tx->fix[i - 1].hnext)
		if (fix_match(&tx->fix[i - 1], table_id, key, klen))
			return true;
	return false;
}

/**
 * refs_wtx_unslot() - forget the slots of a row
 * @tx: the transaction
 * @table_id: the table of the page that holds the row
 * @key: the row's key
 * @klen: its length
 *
 * For a caller that rewrites a row whose value holds references and
 * registers its slots again (the log replay, spec 041): the references
 * moved inside the value, the old offsets name other bytes. O(1) on
 * average (the hash index), whatever the number of slots.
 */
void refs_wtx_unslot(struct refs_wtx *tx, u64 table_id, const u8 *key,
		     u16 klen)
{
	u32 *link, i;

	if (!tx || !tx->fix_head || !key)
		return;
	link = &tx->fix_head[fix_hash(table_id, key, klen) &
			     (tx->fix_buckets - 1)];
	while ((i = *link)) {
		struct refs_wfix *f = &tx->fix[i - 1];

		if (fix_match(f, table_id, key, klen)) {
			*link = f->hnext;
			refs_free(f->key);
			f->key = NULL;
			f->hnext = 0;
			tx->nfix_dead++;
			continue;
		}
		link = &f->hnext;
	}
	if (tx->nfix_dead && (tx->nfix_dead == tx->nfix ||
			      (tx->nfix_dead >= 64 &&
			       tx->nfix_dead > tx->nfix / 2)))
		fix_compact(tx);
}

/**
 * refs_wtx_unslot_page() - forget the slots of the rows of a dirty page
 * @tx: the transaction
 * @table_id: the table of the page
 * @page: its reference (old or provisional)
 *
 * For a caller that drops the page together with every row on it (the log
 * replay's delete of a row whose table had pages below, spec 041): no
 * other page takes the rows over, so fix_follow() would find no home for
 * their slots. Matched by the page, not by the key: another page of the
 * same table may hold a row with the same key (the rows of two records).
 * A page that is not dirty holds no slots.
 */
void refs_wtx_unslot_page(struct refs_wtx *tx, u64 table_id,
			  const struct refs_pageref *page)
{
	struct refs_wdirty *e;
	u32 i;

	if (!tx || !tx->fix_head || !page)
		return;
	e = find_ref(tx, refs_wtx_real(tx, table_id), page);
	if (!e)
		return;
	for (i = 0; i < tx->nfix; i++) {
		struct refs_wfix *f = &tx->fix[i];
		u32 *link;

		if (f->e != e || !f->key)
			continue;
		link = &tx->fix_head[fix_hash(f->table_id, f->key, f->klen) &
				     (tx->fix_buckets - 1)];
		while (*link && *link != i + 1)
			link = &tx->fix[*link - 1].hnext;
		if (*link)
			*link = f->hnext;
		refs_free(f->key);
		f->key = NULL;
		f->hnext = 0;
		tx->nfix_dead++;
	}
	if (tx->nfix_dead && (tx->nfix_dead == tx->nfix ||
			      (tx->nfix_dead >= 64 &&
			       tx->nfix_dead > tx->nfix / 2)))
		fix_compact(tx);
}

/**
 * refs_wtx_path() - the path to a key as the transaction sees the tree
 * @tx: the transaction
 * @tbl: the table of the tree
 * @root: the reference of the root page (old, or provisional for a root
 *	set in this transaction, see refs_wtx_root())
 * @key: the key
 * @klen: its length
 * @steps: one entry per level, root first, as refs_tree_path() fills them
 * @max: entries in @steps
 * @depth: set to the levels walked
 * @found: set to whether the leaf holds a row with exactly this key
 *
 * refs_tree_path() reads the device and so cannot see a page this
 * transaction changed; this walk takes dirty pages from the dirty set and
 * the others from the device, so a second edit of a tree, or an edit under
 * a root already set, goes through the pages of the first. The references
 * in @steps are what the parent rows hold (provisional for a dirty page),
 * which refs_wtx_cow() takes. The key order is the table's (@tbl->cmp).
 *
 * Return: 0, -EINVAL for a missing comparator or argument, -ENOSPC when
 * @max levels are too few, -REFS_EFSCORRUPTED for a tree that is not one,
 * or the reader's error.
 */
int refs_wtx_path(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		  const struct refs_pageref *root, const u8 *key, u16 klen,
		  struct refs_tree_step *steps, u32 max, u32 *depth, bool *found)
{
	bool real;
	struct refs_pageref ref;
	u32 d, expect = 0;
	int ret;

	if (!tx || !tbl || !tbl->cmp || !root || !key || !steps || !depth ||
	    !found)
		return -EINVAL;
	if (tx->state != REFS_WTX_OPEN && tx->state != REFS_WTX_COMMITTED)
		return not_open(tx);
	real = refs_wtx_real(tx, tbl->table_id);
	ref = *root;
	for (d = 0; d < max; d++) {
		struct refs_wdirty *e = find_ref(tx, real, &ref);
		struct refs_wnode loaded;
		const struct refs_wnode *n;
		struct refs_pageref child;
		bool exact = false;
		u32 pos, nb;

		if (e) {
			n = &e->node;
		} else {
			ret = refs_wtx_load(tx, tbl, &ref, !d, &loaded);
			if (ret)
				return ret;
			n = &loaded;
		}
		ret = 0;
		if (d && n->level != expect)
			ret = -REFS_EFSCORRUPTED;
		if (!ret)
			ret = refs_wnode_search(n, key, klen, &pos, &exact);
		if (!ret && n->level && !n->nrows)
			ret = -REFS_EFSCORRUPTED;
		if (!ret) {
			steps[d].ref = ref;
			steps[d].nrows = n->nrows;
			steps[d].level = n->level;
		}
		if (!ret && !n->level) {
			steps[d].pos = pos;
			*found = exact;
			*depth = d + 1;
			if (!e)
				refs_wnode_release(&loaded);
			return 0;
		}
		if (!ret) {
			/* the last row takes every key above the others' */
			nb = (n->rows[n->nrows - 1].flags & REFS_ROW_FLAG_LAST) ?
			     n->nrows - 1 : n->nrows;
			if (pos >= nb)
				pos = n->nrows - 1;
			steps[d].pos = pos;
			expect = n->level - 1;
			if (n->rows[pos].val_len != refs_wtx_ref_len(tx))
				ret = -REFS_EFSCORRUPTED;
			else
				ret = refs_wtx_ref_get(tx, n->rows[pos].val,
						       &child);
		}
		if (!e)
			refs_wnode_release(&loaded);
		if (ret)
			return ret;
		ref = child;
	}
	return -ENOSPC;
}

/* refs_wtx_lookup_range(): what is looked for, and a level of the walk */
struct range_walk {
	const struct refs_wtx_tbl *tbl;
	refs_key_cmp scmp;
	const u8 *key;
	u16 klen;
	bool seek;	/* the way down to the first equal row */
	refs_wtx_row_fn fn;
	void *ctx;
};

struct range_step {
	struct refs_pageref ref;
	u32 pos;	/* the row taken */
	u32 nrows;
	u8 level;
	bool more;	/* the separator above the child taken equals the key */
};

/* 0 in @c when @r equals the key looked for */
static int range_cmp(const struct range_walk *w, const struct refs_wrow *r,
		     int *c)
{
	return w->scmp(w->tbl->cmp_ctx, r->key, r->key_len, w->key, w->klen, c);
}

/*
 * One page of the walk, @st[@d]: its pos is the row to take, or on the way
 * down the first that can equal the key. An inner page gives the @child to
 * go to; the equal rows of a leaf go to the caller.
 */
static int range_page(struct refs_wtx *tx, const struct range_walk *w,
		      struct range_step *st, u32 d, struct refs_pageref *child)
{
	struct refs_wdirty *e = find_ref(tx, refs_wtx_real(tx, w->tbl->table_id),
					 &st[d].ref);
	struct refs_wnode loaded;
	const struct refs_wnode *n = e ? &e->node : &loaded;
	struct range_step *s = &st[d];
	int c, ret = 0;
	u32 nb;

	if (!e)
		ret = refs_wtx_load(tx, w->tbl, &s->ref, !d, &loaded);
	if (ret)
		return ret;
	if ((d && n->level != s->level) || (n->level && !n->nrows)) {
		ret = -REFS_EFSCORRUPTED;
		goto out;
	}
	s->level = n->level;
	s->nrows = n->nrows;
	if (w->seek)
		ret = refs_wnode_search_by(n, w->scmp, w->key, w->klen, &s->pos,
					   NULL);
	if (ret)
		goto out;
	if (!n->level) {
		for (; s->pos < n->nrows; s->pos++) {
			ret = range_cmp(w, &n->rows[s->pos], &c);
			if (!ret && !c)
				ret = w->fn(w->ctx, &n->rows[s->pos], !!e);
			if (ret || c)
				break;
		}
		goto out;
	}
	/* the last row takes every key above the others' */
	nb = (n->rows[n->nrows - 1].flags & REFS_ROW_FLAG_LAST) ?
	     n->nrows - 1 : n->nrows;
	if (s->pos < nb) {
		ret = range_cmp(w, &n->rows[s->pos], &c);
		if (ret)
			goto out;
		s->more = !c;
	} else {
		s->pos = n->nrows - 1;
		s->more = d && st[d - 1].more;
	}
	if (n->rows[s->pos].val_len != refs_wtx_ref_len(tx))
		ret = -REFS_EFSCORRUPTED;
	else
		ret = refs_wtx_ref_get(tx, n->rows[s->pos].val, child);
out:
	if (!e)
		refs_wnode_release(&loaded);
	return ret;
}

/**
 * refs_wtx_lookup_range() - every row equal to a key in a coarser order, as
 *	the transaction sees the tree
 * @tx: the transaction
 * @tbl: the table of the tree, with the order the tree is kept in
 * @root: as for refs_wtx_path()
 * @scmp: the order of the search, with the context of @tbl's comparator: it
 *	must agree with @tbl's, but may call different keys equal (names that
 *	differ only in case)
 * @key: the key
 * @klen: its length
 * @fn: called for each row equal to @key by @scmp, in the tree's order
 * @ctx: passed to @fn
 *
 * The counterpart of refs_tree_lookup_range() for an open transaction. A
 * page of the dirty set keeps the comparator of its table, so handing
 * refs_wtx_path() a table with another one would search the changed pages
 * and the others in different orders. And equal rows can lie on both sides
 * of an equal separator (F-BTREE-061): the walk goes on into the next leaf
 * while the separator at the leaf's end is equal, and no further.
 *
 * Return: 0 (also when no row is equal, or @fn stopped the walk), @fn's
 * negative return, -EINVAL for a missing argument, or as refs_wtx_path().
 */
int refs_wtx_lookup_range(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
			  const struct refs_pageref *root, refs_key_cmp scmp,
			  const u8 *key, u16 klen, refs_wtx_row_fn fn, void *ctx)
{
	struct range_walk w = { tbl, scmp, key, klen, true, fn, ctx };
	struct refs_pageref child;
	struct range_step *st;
	u32 d = 0;
	int ret;

	if (!tx || !tbl || !tbl->cmp || !root || !scmp || !key || !fn)
		return -EINVAL;
	if (tx->state != REFS_WTX_OPEN && tx->state != REFS_WTX_COMMITTED)
		return not_open(tx);
	st = refs_zalloc(REFS_MAX_DEPTH * sizeof(*st));
	if (!st)
		return -ENOMEM;
	st[0].ref = *root;
	for (;;) {
		ret = range_page(tx, &w, st, d, &child);
		if (ret)
			break;
		if (st[d].level) {
			if (d + 1 == REFS_MAX_DEPTH) {
				ret = -REFS_EFSCORRUPTED;
				break;
			}
			d++;
			memset(&st[d], 0, sizeof(st[d]));
			st[d].ref = child;
			st[d].level = st[d - 1].level - 1;
			continue;
		}
		if (st[d].pos < st[d].nrows || !d || !st[d - 1].more)
			break;
		/* up to the nearest page with a child to the right */
		do {
			d--;
		} while (d && st[d].pos + 1 >= st[d].nrows);
		if (st[d].pos + 1 >= st[d].nrows)
			break;
		st[d].pos++;
		w.seek = false;
	}
	refs_free(st);
	return ret == REFS_ITER_STOP ? 0 : ret;
}

/*
 * One copy of the object table: the row of @obj_id gets @root as its root
 * reference, the path above it is copied (F-OBJ-010, F-WR-023)
 */
static int obj_copy(struct refs_wtx *tx, unsigned int idx, u64 obj_id,
		    const struct refs_pageref *root)
{
	u8 key[REFS_OBJ_KEY_LEN] = {};
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_wnode leaf;
	struct refs_pageref new_root;
	struct refs_pageref page;
	u32 depth, pos, voff;
	u64 pages, rows = 0;
	bool found, clean;
	int ret;

	ret = refs_wtx_tbl(tx, idx, &tbl);
	if (ret)
		return ret;
	/* the root's real row count first: an error of the walk changes nothing */
	clean = refs_wtx_1x(tx) &&
		!refs_wtx_peek(tx, tbl.table_id, refs_wtx_root(tx, idx));
	if (clean)
		ret = refs_wtx_obj_count(tx, refs_wtx_root(tx, idx), &pages, &rows);
	if (ret)
		return ret;
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return refs_wtx_fail(tx, -ENOMEM);
	refs_put_le64(key + REFS_OBJ_KEY_ID_OFF, obj_id);
	/* from the root as this transaction has it, through its dirty pages */
	ret = refs_wtx_path(tx, &tbl, refs_wtx_root(tx, idx), key, sizeof(key),
			    steps, REFS_MAX_DEPTH, &depth, &found);
	if (ret)
		goto out;
	if (!found) {
		ret = -ENOENT;
		goto out;
	}
	ret = refs_wtx_load(tx, &tbl, &steps[depth - 1].ref, depth == 1, &leaf);
	if (ret)
		goto out;
	if (clean && depth == 1)
		leaf.tree_rows = rows;
	ret = refs_wnode_search(&leaf, key, sizeof(key), &pos, &found);
	if (ret || !found) {
		refs_wnode_release(&leaf);
		ret = ret ? ret : -ENOENT;
		goto out;
	}
	/*
	 * the root reference sits at value + A + 8 (F-OBJ-005, F-OBJ-010), on
	 * 1.x at its start (F-V1X-047 (a))
	 */
	if (!refs_wtx_1x(tx) &&
	    (leaf.rows[pos].val_len < REFS_OBJ_POS_A_OFF + 4 ||
	     refs_le32(leaf.rows[pos].val + REFS_OBJ_POS_A_OFF) !=
	     REFS_OBJ_POS_A)) {
		refs_wnode_release(&leaf);
		ret = -REFS_EFSCORRUPTED;
		goto out;
	}
	voff = refs_wtx_1x(tx) ? 0 : REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A;
	if (leaf.rows[pos].val_len < voff + refs_wtx_ref_len(tx)) {
		refs_wnode_release(&leaf);
		ret = -REFS_EFSCORRUPTED;
		goto out;
	}
	ret = refs_wtx_ref_put(tx, leaf.rows[pos].val + voff, root);
	if (ret) {
		refs_wnode_release(&leaf);
		goto out;
	}
	ret = refs_wtx_cow(tx, &tbl, steps, depth, &leaf, &new_root);
	if (ret) {
		refs_wnode_release(&leaf);
		goto out;
	}
	/* the leaf is now in the dirty set: find it by its old reference */
	page = steps[depth - 1].ref;
	ret = refs_wtx_slot(tx, tbl.table_id, &page, key, sizeof(key), voff, root,
			    false);
	if (!ret)
		ret = refs_wtx_set_root(tx, idx, &new_root);
out:
	refs_free(steps);
	return ret;
}

/**
 * refs_wtx_obj_root() - an object's own table has a new root
 * @tx: the transaction
 * @obj_id: the object ID (F-OBJ-002)
 * @root: the new root reference of the object's table: provisional or
 *	final, virtual LCNs, CRC-64 (F-OBJ-010)
 *
 * Replaces the root reference inside the object's row in both copies of
 * the object table, roots 0 and 5 together, copying the path above each
 * row (F-WR-023, F-WR-022, F-CKPT-043). The new digest is patched into the
 * rows at the commit, after the object's own pages are sealed. Value
 * offsets: the row's position field must be 0x18 (the verified value,
 * F-OBJ-005); another value is refused.
 *
 * Return: 0; -ENOENT for an object that is not in the table and
 * -REFS_EFSCORRUPTED for a row of another layout, both before anything was
 * changed (the handle stays open); -EINVAL for a refused argument; -EIO on
 * a failed handle; any other error fails the handle.
 */
int refs_wtx_obj_root(struct refs_wtx *tx, u64 obj_id,
		      const struct refs_pageref *root)
{
	u32 ndirty, nfix;
	int ret;

	if (!tx || tx->state != REFS_WTX_OPEN)
		return tx ? not_open(tx) : -EINVAL;
	if (!root || ref_ok(tx, root))
		return -EINVAL;
	ndirty = tx->ndirty;
	nfix = tx->nfix;
	ret = obj_copy(tx, refs_wtx_role(tx, REFS_ROOT_OBJECT), obj_id, root);
	/* an object or a row that is not there changes nothing: refused */
	if ((ret == -ENOENT || ret == -REFS_EFSCORRUPTED) &&
	    ndirty == tx->ndirty && nfix == tx->nfix)
		return ret;
	/* 1.x has one object table (F-V1X-010) */
	if (!ret && !refs_wtx_1x(tx))
		ret = obj_copy(tx, REFS_ROOT_OBJECT2, obj_id, root);
	/* a half-made change (one copy only) is never committed */
	return ret ? refs_wtx_fail(tx, ret) : 0;
}
