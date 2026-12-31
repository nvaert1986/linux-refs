// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wsnap.c - writing files that have stream snapshots (spec 052 T003
 * to T010): the layers of one file's unnamed data in memory, the layer
 * walk on them, and the write, extend, truncate and punch of the live
 * element. Every change goes into the live element (0x1000); no other
 * element, no snapshot row and no set header is ever changed.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed (docs/format):
 *  - F-FEAT-012, F-FEAT-014, F-FEAT-016 (V): elements, parents, element 8
 *    as "no parent", the chain from the live element to the base;
 *  - F-FEAT-060 (V): a covering row decides, whatever its flags; data only
 *    with 0x10 and neither 0x20 nor 0x08;
 *  - F-FEAT-061 (V forms): tombstones 0x48 (3.14, start VCN in the LCN
 *    field) and 0x58 (3.7, the lower clusters), weak copies 0x450;
 *  - F-WR-076 (V): writes after a snapshot go to new clusters in the live
 *    element, lower elements untouched; truncates leave tombstones;
 *  - F-WR-035 (V): which rows own clusters, the union rule; a 0x58 row
 *    names another layer's clusters or, after F-FEAT-073's truncates,
 *    freed own ones, so here it keeps none (refs_wsnap_owns());
 *  - Q-117 S-2 (V): an extend over lower rows gets 0x40 rows of new
 *    clusters in the live element, cut at the lower rows' bounds;
 *  - Q-117 S-6 (V): a write into an integrity file gives a checksummed
 *    row of new clusters in the live element;
 *  - F-FEAT-073 (V, EXP-875 to EXP-878, 3.7 and 3.14, 4 and 64 KiB):
 *    S-3 a truncate leaves one tombstone per row piece of the cut range
 *    (none where no element has a row), own rows keep their bounds and
 *    their clusters are freed, 3.14 0x48 with the start VCN, 3.7 0x58
 *    with the replaced row's address (0x48 over an extended range), a cut
 *    inside a cluster copies it; S-4 zeroing: tombstones per piece in a
 *    sparse file, own rows kept as 0x40 in one that is not, one weak copy
 *    (0x450) of the rest of the last lower row, nothing before the range,
 *    a cluster covered in part copied; S-5 a second write to an own 0x50
 *    row goes in place, shared, checksummed and aliasing rows get new
 *    clusters; S-8 a write into a live 0x60 row: 3.14 cuts it (each
 *    part's LCN field its own start VCN), 3.7 turns the whole row into
 *    0x40 rows of new clusters.
 *
 * Writer choices, not format facts (spec 052, each with its gap):
 *  - past the lower rows an extend of a file that is not sparse is one
 *    0x40 run of new clusters (Windows writes a 0x60 row for a large
 *    extension, F-FEAT-073; both read zeros); a sparse file gets none,
 *    and is refused (-EOPNOTSUPP) where a lower layer would then show data
 *    in the new range (S-2 covers files that are not sparse);
 *  - 3.14 writes no 0x40 run next to a write into a 0x60 row (F-FEAT-073
 *    writer rule: not needed);
 *  - zeroing a file that is not sparse gives lower data 0x40 rows of new
 *    clusters, not Windows' 0x40 rows aliasing the lower clusters: those
 *    are counted names in root 6 (F-WR-046), whose increment the writer
 *    does not make (plan_zero()); a write over Windows' aliasing rows
 *    lowers their count (S-5);
 *  - the old last cluster is copied on write when a growth starts inside
 *    it and a data row decides it, so the bytes after the old end read as
 *    zeros (F-REC-086);
 *  - 3.7 tombstones over a lower 0x40 row are 0x48 like those over own
 *    0x40 rows (the lab cut no lower 0x40 row); any tombstone of an
 *    integrity file on 3.7 refuses (gap S-6); zeroing an integrity file
 *    refuses (not in the lab);
 *  - the reads of carried bytes (the partial clusters) are made before
 *    anything is taken or freed, through the caller's reader of the file
 *    as it was (FR-004), which checks integrity digests (F-WR-052);
 *  - a released live row gives back the clusters no other element's
 *    owning row names (FR-006); weak copies and tombstones give nothing.
 */
#include "refs_cont.h"
#include "refs_util.h"
#include "refs_walloc.h"
#include "refs_wdata.h"
#include "refs_wfeat.h"
#include "refs_wintg.h"
#include "refs_wrc.h"
#include "refs_wsnap.h"

/* Bytes of new content a write copies at a time */
#define WS_CHUNK_BYTES		0x100000u

/* Invented addresses of a dry run: far from every real one, never merged */
#define WS_FAKE_BASE		REFS_WSNAP_FAKE

/* Row flag bits (F-REC-064, F-FEAT-060) */
#define WS_F_WRITTEN		0x10
#define WS_F_NODATA		0x20
#define WS_F_TOMB		0x08

/**
 * refs_wsnap_init() - an empty set of layers
 * @s: the set
 * @live: the live element's map (stays the caller's)
 * @live_parent: the live element's parent
 * @pol: the version's feature policy
 */
void refs_wsnap_init(struct refs_wsnap *s, struct refs_wext_map *live,
		     u64 live_parent, const struct refs_wpolicy_feat *pol)
{
	memset(s, 0, sizeof(*s));
	s->live = live;
	s->live_parent = live_parent;
	s->pol = pol;
}

/**
 * refs_wsnap_add() - add an element other than the live one
 * @s: the set
 * @elem: its element ID
 * @parent: its parent
 * @m: its rows; the set takes them over and @m is left empty
 *
 * Return: 0, -REFS_EFSCORRUPTED for element 8 or the live element's ID,
 * -ENOMEM.
 */
int refs_wsnap_add(struct refs_wsnap *s, u64 elem, u64 parent,
		   struct refs_wext_map *m)
{
	struct refs_wsnap_layer *n;

	if (elem == REFS_WSNAP_NONE || elem == REFS_WSNAP_LIVE)
		return -REFS_EFSCORRUPTED;
	if (s->nlay == s->cap) {
		u32 cap = s->cap ? 2 * s->cap : 4;

		if (cap < s->cap)
			return -ENOMEM;
		n = refs_zalloc((size_t)cap * sizeof(*n));
		if (!n)
			return -ENOMEM;
		if (s->lay)
			memcpy(n, s->lay, (size_t)s->nlay * sizeof(*n));
		refs_free(s->lay);
		s->lay = n;
		s->cap = cap;
	}
	n = &s->lay[s->nlay++];
	n->elem = elem;
	n->parent = parent;
	n->m = *m;
	m->r = NULL;
	m->n = 0;
	m->cap = 0;
	return 0;
}

/**
 * refs_wsnap_owns() - does a row keep clusters allocated (F-WR-035,
 *	F-FEAT-073)
 * @flags: the row's flags
 *
 * A 3.7 tombstone (0x58) keeps the address of the row it replaced: a
 * lower layer's clusters, which that layer's row keeps, or own clusters
 * the truncate or zeroing freed (F-FEAT-073 S-3 (b)), so it keeps none.
 *
 * Return: false for tombstones and 0x60 rows, true for every other.
 */
bool refs_wsnap_owns(u16 flags)
{
	return flags != REFS_WEXT_TOMB314 && flags != REFS_WEXT_TOMB37 &&
	       flags != REFS_WEXT_NODATA;
}

/**
 * refs_wsnap_own_row() - does a row name clusters of its own element
 * @flags: the row's flags
 *
 * Return: true for 0x50, checksummed and 0x40 rows; false for weak
 * copies (they name another layer's clusters, F-WR-035, F-FEAT-061) and
 * for rows that keep nothing.
 */
bool refs_wsnap_own_row(u16 flags)
{
	return refs_wsnap_owns(flags) && flags != REFS_WEXT_WEAK;
}

/**
 * refs_wsnap_bytes() - the live element's bytes actually allocated
 * @live: its map
 * @cs: the cluster size
 *
 * Return: the bytes of its own rows and of its 0x60 rows, not of weak
 * copies or tombstones (FR-010, F-WR-128, F-FEAT-064; F-FEAT-073 S-8: the
 * 0x60, 0x40 and 0x50 rows of an extension all count).
 */
u64 refs_wsnap_bytes(const struct refs_wext_map *live, u32 cs)
{
	u64 b = 0;
	u32 i;

	for (i = 0; i < live->n; i++)
		if (refs_wsnap_own_row(live->r[i].flags) ||
		    live->r[i].flags == REFS_WEXT_NODATA)
			b += (u64)live->r[i].n * cs;
	return b;
}

static int iv_cmp(const struct refs_wsnap_iv *a, const struct refs_wsnap_iv *b)
{
	return a->start < b->start ? -1 : a->start > b->start;
}

/* Heap sort by start: no recursion, no allocation */
static void iv_sift(struct refs_wsnap_iv *a, u32 root, u32 end)
{
	while (2 * root + 1 < end) {
		u32 c = 2 * root + 1;
		struct refs_wsnap_iv t;

		if (c + 1 < end && iv_cmp(&a[c], &a[c + 1]) < 0)
			c++;
		if (iv_cmp(&a[root], &a[c]) >= 0)
			return;
		t = a[root];
		a[root] = a[c];
		a[c] = t;
		root = c;
	}
}

/**
 * refs_wsnap_union() - add the clusters of a map's owning rows
 * @iv: the ranges (grown as needed; refs_free() them)
 * @n: their number
 * @cap: room in @iv
 * @m: the map
 *
 * Return: 0, or -ENOMEM.
 */
int refs_wsnap_union(struct refs_wsnap_iv **iv, u32 *n, u32 *cap,
		     const struct refs_wext_map *m)
{
	u32 i;

	for (i = 0; i < m->n; i++) {
		if (!refs_wsnap_owns(m->r[i].flags))
			continue;
		if (*n == *cap) {
			u32 nc = *cap ? 2 * *cap : 16;
			struct refs_wsnap_iv *x;

			if (nc < *cap)
				return -ENOMEM;
			x = refs_alloc((size_t)nc * sizeof(*x));
			if (!x)
				return -ENOMEM;
			if (*iv)
				memcpy(x, *iv, (size_t)*n * sizeof(*x));
			refs_free(*iv);
			*iv = x;
			*cap = nc;
		}
		(*iv)[*n].start = m->r[i].vlcn;
		(*iv)[*n].n = m->r[i].n;
		(*n)++;
	}
	return 0;
}

/**
 * refs_wsnap_union_done() - sort the ranges and merge overlapping and
 *	adjacent ones, so that each cluster is named once (F-WR-035)
 * @iv: the ranges
 * @n: their number, set to the merged number
 *
 * Return: 0, or -REFS_EFSCORRUPTED for a range past the end of the LCN
 * space.
 */
int refs_wsnap_union_done(struct refs_wsnap_iv *iv, u32 *n)
{
	u32 i, k = 0;

	if (!*n)
		return 0;
	for (i = *n / 2; i-- > 0;)
		iv_sift(iv, i, *n);
	for (i = *n - 1; i > 0; i--) {
		struct refs_wsnap_iv t = iv[0];

		iv[0] = iv[i];
		iv[i] = t;
		iv_sift(iv, 0, i);
	}
	for (i = 0; i < *n; i++) {
		if (iv[i].start + iv[i].n < iv[i].start)
			return -REFS_EFSCORRUPTED;
		if (k && iv[i].start <= iv[k - 1].start + iv[k - 1].n) {
			u64 e = iv[i].start + iv[i].n;

			if (e > iv[k - 1].start + iv[k - 1].n)
				iv[k - 1].n = e - iv[k - 1].start;
			continue;
		}
		iv[k++] = iv[i];
	}
	*n = k;
	return 0;
}

/**
 * refs_wsnap_finish() - the chain and the other elements' clusters
 * @s: the set, every element added
 *
 * The chain runs from the live element's parent through existing elements
 * to one whose parent is 8, without a loop (F-FEAT-016); anything else is
 * corrupt and refuses the file.
 *
 * Return: 0, -REFS_EFSCORRUPTED, -ENOMEM.
 */
int refs_wsnap_finish(struct refs_wsnap *s)
{
	u32 cap = 0, i;
	u64 e;
	int ret;

	if (s->nlay) {
		s->chain = refs_alloc((size_t)s->nlay * sizeof(*s->chain));
		if (!s->chain)
			return -ENOMEM;
	}
	for (e = s->live_parent; e != REFS_WSNAP_NONE;
	     e = s->lay[s->chain[s->nchain++]].parent) {
		for (i = 0; i < s->nlay && s->lay[i].elem != e; i++)
			;
		if (i == s->nlay || s->nchain == s->nlay)
			return -REFS_EFSCORRUPTED;
		s->chain[s->nchain] = i;
	}
	for (i = 0; i < s->nlay; i++) {
		ret = refs_wsnap_union(&s->others, &s->nothers, &cap,
				       &s->lay[i].m);
		if (ret)
			return ret;
	}
	return refs_wsnap_union_done(s->others, &s->nothers);
}

/**
 * refs_wsnap_free() - free the other elements' maps and the lists
 * @s: the set (the live map stays the caller's)
 */
void refs_wsnap_free(struct refs_wsnap *s)
{
	u32 i;

	for (i = 0; i < s->nlay; i++)
		refs_wext_free(&s->lay[i].m);
	refs_free(s->lay);
	refs_free(s->chain);
	refs_free(s->others);
	memset(s, 0, sizeof(*s));
}

/**
 * refs_wsnap_shared() - does another element own a cluster
 * @s: the set
 * @vlcn: the cluster
 * @n: gets how many clusters from @vlcn have the same answer
 *
 * Return: true when an owning row of another element names @vlcn.
 */
bool refs_wsnap_shared(const struct refs_wsnap *s, u64 vlcn, u64 *n)
{
	u32 lo = 0, hi = s->nothers;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (s->others[mid].start + s->others[mid].n <= vlcn)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < s->nothers && s->others[lo].start <= vlcn) {
		*n = s->others[lo].start + s->others[lo].n - vlcn;
		return true;
	}
	*n = lo < s->nothers ? s->others[lo].start - vlcn : U64_MAX - vlcn;
	return false;
}

/* The first run of @m that ends after @vcn (its index, or @m->n) */
static u32 run_from(const struct refs_wext_map *m, u64 vcn)
{
	u32 lo = 0, hi = m->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (m->r[mid].vcn + m->r[mid].n <= vcn)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* One layer's part of refs_wsnap_find(): true when it covers @vcn */
static bool layer_hit(const struct refs_wext_map *m, u64 vcn, u64 *limit,
		      struct refs_wsnap_hit *h)
{
	u32 i = run_from(m, vcn);

	if (i == m->n)
		return false;
	if (m->r[i].vcn > vcn) {
		if (m->r[i].vcn < *limit)
			*limit = m->r[i].vcn;
		return false;
	}
	h->found = true;
	h->run = m->r[i];
	h->run.dig = NULL;
	h->end = m->r[i].vcn + m->r[i].n < *limit ?
		 m->r[i].vcn + m->r[i].n : *limit;
	return true;
}

/**
 * refs_wsnap_find() - the row that decides a cluster (F-FEAT-014,
 *	F-FEAT-060)
 * @s: the set
 * @vcn: the cluster
 * @live: start at the live element (true) or at its parent (false)
 * @h: the result
 *
 * Return: 0.
 */
int refs_wsnap_find(const struct refs_wsnap *s, u64 vcn, bool live,
		    struct refs_wsnap_hit *h)
{
	u64 limit = U64_MAX;
	u32 i;

	memset(h, 0, sizeof(*h));
	if (live && layer_hit(s->live, vcn, &limit, h)) {
		h->live = true;
		return 0;
	}
	for (i = 0; i < s->nchain; i++)
		if (layer_hit(&s->lay[s->chain[i]].m, vcn, &limit, h))
			return 0;
	h->end = limit;
	return 0;
}

/* A row that gives data (F-FEAT-060) */
static bool data_row(u16 flags)
{
	return (flags & WS_F_WRITTEN) && !(flags & WS_F_NODATA) &&
	       !(flags & WS_F_TOMB);
}

static u32 cs_of(const struct refs_wsnap_op *x)
{
	return x->c->v->cluster_size;
}

/*
 * One released cluster of an own live row (FR-006): root 6 counts the
 * live element's rows, not those of snapshot layers (F-WR-046 count
 * rule), so a cluster it counts as shared loses one reference instead
 * (spec 055, the rows @c->rc the dry run loaded); else a cluster another
 * element's owning row names (@other) stays, any other is freed, held
 * until durable (F-WR-051)
 */
static int release_one(struct refs_wsnap_op *x, u64 vlcn, bool other)
{
	struct refs_wdata_ctx *c = x->c;
	u16 e = refs_wrc_entry(c->rc, vlcn);
	u64 lcn;
	int ret;

	if (refs_wrc_class(e) == REFS_WRC_FLAGGED)
		return -EOPNOTSUPP;	/* refused before any change (FR-005) */
	if (refs_wrc_class(e) == REFS_WRC_SHARED)
		return refs_wrc_dec(c->rc, vlcn);
	if (other)
		return 0;
	ret = refs_vlcn_to_lcn(c->cmap, vlcn, &lcn);
	return ret ? ret : c->al->free_at(c->al_ctx, REFS_WA_DATA, lcn,
						1, NULL);
}

/*
 * The released live runs (FR-006): a weak copy, a tombstone or a 0x60 row
 * gives nothing back; an own row gives back its clusters (release_one())
 */
static int release(struct refs_wsnap_op *x, struct refs_wext *d, u32 nd)
{
	int ret = 0;
	u32 i;

	for (i = 0; i < nd && !ret; i++) {
		u64 k = 0;

		if (!refs_wsnap_own_row(d[i].flags))
			continue;
		/* a dry run's own new clusters are invented */
		if (x->dry && d[i].vlcn >= WS_FAKE_BASE)
			continue;
		while (k < d[i].n && !ret) {
			u64 vl = d[i].vlcn + k, same, j;
			bool sh = refs_wsnap_shared(x->s, vl, &same);

			if (same > d[i].n - k)
				same = d[i].n - k;
			/*
			 * a dry run asks whether the release may be made; a
			 * 0x40 row that aliases another element's clusters is
			 * one counted name of them (F-WR-046 count rule), and
			 * a write over it lowers their count (F-FEAT-073 S-5)
			 */
			if (x->dry && x->check)
				ret = x->check(x->cctx, vl, same,
					       sh && d[i].flags ==
					       REFS_WEXT_UNWRITTEN ?
					       REFS_WEXT_WRITTEN : d[i].flags);
			for (j = 0; !x->dry && j < same && !ret; j++)
				ret = release_one(x, vl + j, sh);
			k += same;
		}
	}
	refs_wext_free_runs(d, nd);
	return ret;
}

/* Replace [@vcn, @vcn + @n) of the live element by @nr and release */
static int put_rows(struct refs_wsnap_op *x, u64 vcn, u64 n,
		    const struct refs_wext *nr, u32 nn)
{
	struct refs_wext *d = NULL;
	u32 nd = 0;
	int ret = refs_wext_replace(x->s->live, vcn, n, nr, nn, &d, &nd);

	if (ret)
		return ret;
	return release(x, d, nd);
}

/*
 * New clusters for [@vcn, @vcn + @n) as runs with @flags: @data holds the
 * @n clusters (written, with digests for checksummed runs), or NULL for
 * 0x40 runs; the replaced live runs are released
 */
static int cow(struct refs_wsnap_op *x, u64 vcn, u64 n, const u8 *data,
	       u16 flags)
{
	struct refs_wdata_ctx *c = x->c;
	const struct refs_wext_geom *g = &x->s->live->g;
	bool csum = flags == g->csum_flag;
	u32 cs = cs_of(x);
	int ret = 0;

	while (n && !ret) {
		struct refs_walloc_place pl = {};
		struct refs_wext e = {};
		u32 want = n > U32_MAX ? U32_MAX : (u32)n;
		u8 *dig = NULL;

		if (x->dry) {
			pl.vlcn = x->fake;
			x->fake += (u64)want + 1;
		} else {
			for (;;) {
				ret = c->al->take(c->al_ctx, REFS_WA_DATA, want,
						  NULL, &pl);
				if (ret != -ENOSPC || want == 1)
					break;
				want /= 2;
			}
			if (ret)
				return ret;
			if (data)
				ret = refs_dev_write_clusters(c->dev, c->v,
							      pl.lcn, data,
							      want);
		}
		if (!ret && csum) {
			dig = refs_zalloc((size_t)want * g->units_per_cluster *
					  g->dsize);
			if (!dig)
				ret = -ENOMEM;
			else if (data)
				ret = refs_wintg_digests(g, data, want, dig);
		}
		e.vcn = vcn;
		e.vlcn = pl.vlcn;
		e.n = want;
		e.flags = flags;
		e.dig = dig;
		e.cut = x->cut;
		x->cut = false;
		if (!ret)
			ret = put_rows(x, vcn, want, &e, 1);
		refs_free(dig);
		vcn += want;
		n -= want;
		if (data)
			data += (u64)want * cs;
	}
	return ret;
}

/* The flags of new written clusters */
static u16 data_flags(const struct refs_wsnap_op *x)
{
	return x->c->integrity ? x->s->live->g.csum_flag : REFS_WEXT_WRITTEN;
}

/* Bytes [@from, @to) of the file as it was, into @buf (nothing when dry) */
static int read_old(struct refs_wsnap_op *x, u64 from, u64 to, u8 *buf)
{
	if (x->dry || to <= from)
		return 0;
	if (!x->read || to - from > U32_MAX)
		return -EINVAL;
	return x->read(x->rctx, from, buf, (u32)(to - from));
}

/*
 * The old last cluster, whose bytes after @size must read as zeros once
 * the file grows: copied on write when a data row decides it. @cl gets
 * the cluster's new content when @copy is set, the copy is the caller's
 */
static int tail_read(struct refs_wsnap_op *x, u64 size, u8 *cl, bool *need)
{
	struct refs_wsnap_hit h;
	u32 cs = cs_of(x);
	u64 vcn = size / cs;

	*need = false;
	if (!(size % cs))
		return 0;
	refs_wsnap_find(x->s, vcn, true, &h);
	if (!h.found || !data_row(h.run.flags))
		return 0;
	*need = true;
	memset(cl, 0, cs);
	return read_old(x, vcn * cs, size, cl);
}

/*
 * A sparse file gets no run over an extension: the range must then read
 * zeros through the layers (FR-007, gap S-2)
 */
static int sparse_gap_ok(struct refs_wsnap_op *x, u64 from, u64 to)
{
	struct refs_wsnap_hit h;
	u64 vcn = from;

	while (vcn < to) {
		refs_wsnap_find(x->s, vcn, true, &h);
		if (h.found && data_row(h.run.flags))
			return -EOPNOTSUPP;
		if (h.end <= vcn)
			return -REFS_EFSCORRUPTED;
		vcn = h.end;
	}
	return 0;
}

/*
 * Grow to @size: the old last cluster (unless @skip_tail: the caller
 * rewrites it), then new clusters up to cluster @gap_end at most (the
 * caller writes from there)
 */
static int grow(struct refs_wsnap_op *x, u64 size, bool skip_tail,
		u64 gap_end)
{
	struct refs_wdata_ctx *c = x->c;
	u32 cs = cs_of(x);
	u64 have = (c->size + cs - 1) / cs, want = (size + cs - 1) / cs, v, e;
	bool need = false;
	u8 *cl = NULL;
	int ret = 0;

	if (size <= c->size)
		return 0;
	if (want > gap_end)
		want = gap_end;
	/* every refusal before the first change */
	if (c->sparse && want > have) {
		ret = sparse_gap_ok(x, have, want);
		if (ret)
			return ret;
	}
	if (!skip_tail) {
		cl = refs_alloc(cs);
		if (!cl)
			return -ENOMEM;
		ret = tail_read(x, c->size, cl, &need);
		if (!ret && need)
			ret = cow(x, c->size / cs, 1, cl, data_flags(x));
		refs_free(cl);
		if (ret)
			return ret;
	}
	/*
	 * 0x40 rows of new clusters, cut at the lower elements' row bounds
	 * (Q-117 S-2, V); past them one run (Windows' 64 KiB 0x60 row there
	 * is not written: a later write into it cuts it, S-8)
	 */
	for (v = have; !ret && !c->sparse && v < want; v = e) {
		struct refs_wsnap_hit h;

		refs_wsnap_find(x->s, v, false, &h);
		if (h.end <= v)
			return -REFS_EFSCORRUPTED;
		e = h.end < want ? h.end : want;
		x->cut = true;
		ret = cow(x, v, e - v, NULL, REFS_WEXT_UNWRITTEN);
	}
	x->cut = false;
	if (!ret)
		c->size = size;
	return ret;
}

/**
 * refs_wsnap_extend() - grow a layered file without writing (FR-007)
 * @x: the operation
 * @size: the new size, at least the current one
 *
 * Return: 0, -EINVAL for a smaller size, -EOPNOTSUPP where a sparse
 * extension would show a lower layer's data (gap S-2), the reader's,
 * allocator's or device's error.
 */
int refs_wsnap_extend(struct refs_wsnap_op *x, u64 size)
{
	if (size < x->c->size)
		return -EINVAL;
	return grow(x, size, false, U64_MAX);
}

/*
 * How many clusters from @vlcn (at most @n, of an own 0x50 row) have one
 * answer to "written in place" (@yes): no other element's owning row
 * names them and root 6 does not count them as shared (F-FEAT-073 S-5);
 * a dry run loads their root 6 rows first (@x->check)
 */
static int inplace_run(struct refs_wsnap_op *x, u64 vlcn, u64 n, bool *yes,
		       u64 *k)
{
	u64 same, i;
	bool sh = refs_wsnap_shared(x->s, vlcn, &same);
	int ret;

	if (same < n)
		n = same;
	/* a dry run's own new clusters are invented: written in place */
	if (x->dry && vlcn >= WS_FAKE_BASE) {
		*yes = true;
		*k = n;
		return 0;
	}
	if (x->dry && x->check && !sh) {
		ret = x->check(x->cctx, vlcn, n, REFS_WEXT_WRITTEN);
		if (ret)
			return ret;
	}
	for (i = 0; i < n; i++) {
		bool ok = !sh && refs_wrc_class(refs_wrc_entry(x->c->rc,
							       vlcn + i)) ==
				 REFS_WRC_PLAIN;

		if (!i)
			*yes = ok;
		else if (ok != *yes)
			break;
	}
	*k = i;
	return 0;
}

/* @n clusters of @data into the clusters from @vlcn (nothing when dry) */
static int in_place(struct refs_wsnap_op *x, u64 vlcn, u64 n, const u8 *data)
{
	struct refs_wdata_ctx *c = x->c;
	u64 lcn, got;
	u32 ci;
	int ret;

	while (!x->dry && n) {
		ret = refs_vlcn_map(c->cmap, vlcn, n, &lcn, &got, &ci);
		if (ret > 0)
			return -EOPNOTSUPP;	/* compressed: refused (FR-002) */
		if (!ret)
			ret = refs_dev_write_clusters(c->dev, c->v, lcn, data,
						      (u32)got);
		if (ret)
			return ret;
		data += got * cs_of(x);
		vlcn += got;
		n -= got;
	}
	return 0;
}

/*
 * The clusters [@vcn, @vcn + @n) get @data: in place where the live
 * element's own 0x50 row holds them alone (F-FEAT-073 S-5: Windows'
 * second write to such a row), else in new clusters (copy on write:
 * clusters a lower layer or a block clone shares, checksummed rows, 0x40
 * rows that alias lower clusters, weak copies, holes); runs of new
 * clusters are taken as one where the allocator has one
 */
static int put_data(struct refs_wsnap_op *x, u64 vcn, u64 n, const u8 *data)
{
	u32 cs = cs_of(x);
	u64 cw = vcn, k;
	int ret = 0;

	while (n && !ret) {
		struct refs_wsnap_hit h;
		bool yes = false;
		u64 vl = 0;

		refs_wsnap_find(x->s, vcn, true, &h);
		if (h.end <= vcn)
			return -REFS_EFSCORRUPTED;
		k = h.end - vcn < n ? h.end - vcn : n;
		if (h.found && h.live && h.run.flags == REFS_WEXT_WRITTEN) {
			vl = h.run.vlcn + (vcn - h.run.vcn);
			ret = inplace_run(x, vl, k, &yes, &k);
		}
		if (!ret && yes) {
			/* the copy-on-write clusters before these first */
			if (cw < vcn)
				ret = cow(x, cw, vcn - cw,
					  data - (vcn - cw) * cs, data_flags(x));
			if (!ret)
				ret = in_place(x, vl, k, data);
			cw = vcn + k;
		}
		vcn += k;
		n -= k;
		data += k * cs;
	}
	if (!ret && cw < vcn)
		ret = cow(x, cw, vcn - cw, data - (vcn - cw) * cs,
			  data_flags(x));
	return ret;
}

/*
 * 3.7 turns a live 0x60 row a write touches into 0x40 rows of new
 * clusters around the written ones, which the write then replaces
 * (F-FEAT-073 S-8); 3.14 cuts the 0x60 row around the written clusters,
 * every part keeping its own start VCN (refs_wext_replace()), without the
 * 0x40 rows Windows also puts next to them (not needed: both read zeros)
 */
static int nodata_open(struct refs_wsnap_op *x, u64 v0, u64 v1)
{
	struct refs_wext_map *m = x->s->live;
	u32 i;
	int ret = 0;

	if (x->s->pol->tomb_lcn == REFS_WFEAT_TOMB_START_VCN)
		return 0;
	/* the row holding the last written cluster: its part after them */
	i = run_from(m, v1 - 1);
	if (i < m->n && m->r[i].vcn < v1 && m->r[i].flags == REFS_WEXT_NODATA &&
	    m->r[i].vcn + m->r[i].n > v1)
		ret = cow(x, v1, m->r[i].vcn + m->r[i].n - v1, NULL,
			  REFS_WEXT_UNWRITTEN);
	/* the row holding the first one: its part before them */
	i = run_from(m, v0);
	if (!ret && i < m->n && m->r[i].vcn < v0 &&
	    m->r[i].flags == REFS_WEXT_NODATA)
		ret = cow(x, m->r[i].vcn, v0 - m->r[i].vcn, NULL,
			  REFS_WEXT_UNWRITTEN);
	return ret;
}

/**
 * refs_wsnap_write() - write bytes into a layered file (FR-004 to FR-006)
 * @x: the operation
 * @off: the first byte
 * @buf: the bytes
 * @len: their number
 *
 * Every cluster the bytes touch goes to a new cluster in the live element
 * with the old bytes around them (read through the layers first), as one
 * run where the allocator has one (a 64 KiB write is one 16-cluster row,
 * F-WR-076); integrity files get checksummed runs with their digests
 * (F-WR-048). A write past the end first grows the file (FR-007).
 *
 * Return: 0, -EFBIG past the VCN space, -EOPNOTSUPP as refs_wsnap_extend(),
 * the reader's (-EIO for a digest mismatch, nothing changed), allocator's
 * or device's error.
 */
int refs_wsnap_write(struct refs_wsnap_op *x, u64 off, const u8 *buf,
		     u32 len)
{
	struct refs_wdata_ctx *c = x->c;
	u32 cs = cs_of(x), ch;
	u64 end, v0, v1, s0 = c->size, a;
	u8 *hb = NULL, *tb = NULL, *cb = NULL;
	int ret = 0;

	if (!len)
		return 0;
	if (!buf)
		return -EINVAL;
	if (off + len < off || off + len > U64_MAX - cs)
		return -EFBIG;
	end = off + len;
	v0 = off / cs;
	v1 = (end + cs - 1) / cs;
	ch = WS_CHUNK_BYTES / cs ? WS_CHUNK_BYTES / cs : 1;
	hb = refs_zalloc(cs);
	cb = refs_alloc((size_t)ch * cs);
	if (!hb || !cb) {
		ret = -ENOMEM;
		goto out;
	}
	tb = v1 - 1 == v0 ? hb : refs_zalloc(cs);
	if (!tb) {
		ret = -ENOMEM;
		goto out;
	}
	/* the carried bytes first, before anything is taken or freed */
	if (off % cs && v0 * cs < s0)
		ret = read_old(x, v0 * cs, off < s0 ? off : s0, hb);
	if (!ret && end % cs && end < s0)
		ret = read_old(x, end, v1 * cs < s0 ? v1 * cs : s0,
			       tb + end % cs);
	if (!ret && off > s0)
		ret = grow(x, off, v0 == s0 / cs, v0);
	if (!ret)
		ret = nodata_open(x, v0, v1);
	for (a = v0; !ret && a < v1;) {
		u64 b = v1 - a > ch ? a + ch : v1;
		u64 from = off > a * cs ? off : a * cs;
		u64 to = end < b * cs ? end : b * cs;

		memset(cb, 0, (size_t)(b - a) * cs);
		if (a == v0)
			memcpy(cb, hb, cs);
		if (b == v1 && tb != hb)
			memcpy(cb + (b - 1 - a) * cs, tb, cs);
		memcpy(cb + (from - a * cs), buf + (from - off), to - from);
		ret = put_data(x, a, b - a, cb);
		a = b;
	}
	if (!ret && end > c->size)
		c->size = end;
out:
	if (tb != hb)
		refs_free(tb);
	refs_free(hb);
	refs_free(cb);
	return ret;
}

/*
 * The kinds of a range made to read zeros (F-FEAT-073): a truncate's cut
 * range, a zeroing of a sparse file, a zeroing of a file that is not
 * sparse
 */
enum wz_mode {
	WZ_TRUNC,
	WZ_SPARSE,
	WZ_PLAIN,
};

/*
 * One planned piece of a truncate or a zeroing: the new row over its
 * clusters; @keep: the live clusters it replaces stay allocated (an own
 * row kept in place as 0x40), else they are released; @fresh: 0x40 rows
 * of new clusters instead of @r
 */
struct zpiece {
	struct refs_wext r;
	bool keep;
	bool fresh;
};

/* The pieces, planned before anything changes */
struct zplan {
	struct zpiece *p;
	u32 n;
	u32 cap;
};

static int zplan_add(struct zplan *p, u64 vcn, u64 vlcn, u64 n, u16 flags,
		     bool keep, bool fresh)
{
	while (n) {
		u32 k = n > U32_MAX ? U32_MAX : (u32)n;

		if (p->n == p->cap) {
			u32 nc = p->cap ? 2 * p->cap : 8;
			struct zpiece *r;

			if (nc < p->cap)
				return -ENOMEM;
			r = refs_zalloc((size_t)nc * sizeof(*r));
			if (!r)
				return -ENOMEM;
			if (p->p)
				memcpy(r, p->p, (size_t)p->n * sizeof(*r));
			refs_free(p->p);
			p->p = r;
			p->cap = nc;
		}
		memset(&p->p[p->n], 0, sizeof(p->p[p->n]));
		p->p[p->n].r.vcn = vcn;
		p->p[p->n].r.vlcn = flags == REFS_WEXT_TOMB314 ? vcn : vlcn;
		p->p[p->n].r.n = k;
		p->p[p->n].r.flags = flags;
		/* one row per piece, never merged with the one before */
		p->p[p->n].r.cut = 1;
		p->p[p->n].keep = keep;
		p->p[p->n].fresh = fresh;
		p->n++;
		vcn += k;
		vlcn += k;
		n -= k;
	}
	return 0;
}

/* The end of the lower elements' rows: no tombstone is needed past it */
static u64 lower_top(const struct refs_wsnap *s)
{
	u64 top = 0;
	u32 i;

	for (i = 0; i < s->nchain; i++) {
		const struct refs_wext_map *m = &s->lay[s->chain[i]].m;

		if (m->n && m->r[m->n - 1].vcn + m->r[m->n - 1].n > top)
			top = m->r[m->n - 1].vcn + m->r[m->n - 1].n;
	}
	return top;
}

/*
 * The tombstone over cluster @vcn of row @r (F-FEAT-061, F-FEAT-073): on
 * 3.14 always 0x48 with the start VCN in the LCN field; on 3.7 0x58
 * keeping the address of a row with data (a lower or own 0x50 row, a weak
 * copy, another 0x58), 0x48 with the start VCN over a row without one
 * (0x40, 0x48, 0x60: the cut of an extended range); an integrity file on
 * 3.7 has no stated form (gap S-6)
 */
static int tomb_of(const struct refs_wsnap_op *x, const struct refs_wext *r,
		   u64 vcn, u16 *flags, u64 *vlcn)
{
	if (x->s->pol->tomb_lcn == REFS_WFEAT_TOMB_START_VCN) {
		*flags = REFS_WEXT_TOMB314;
		*vlcn = vcn;
		return 0;
	}
	if (x->c->integrity)
		return -EOPNOTSUPP;
	if (r->flags & WS_F_WRITTEN) {
		*flags = REFS_WEXT_TOMB37;
		*vlcn = r->vlcn + (vcn - r->vcn);
	} else {
		*flags = REFS_WEXT_TOMB314;
		*vlcn = vcn;
	}
	return 0;
}

static bool tomb_row(u16 flags)
{
	return flags == REFS_WEXT_TOMB314 || flags == REFS_WEXT_TOMB37;
}

/*
 * The pieces of [@p0, @p1) as F-FEAT-073 says, one per row that decides
 * a part (a live row keeps its bounds, a lower row is cut where a nearer
 * layer maps): where no element has a row, nothing; a live tombstone
 * stays. A truncate or a zeroing of a sparse file puts a tombstone over
 * every other piece (S-3, S-4) and releases the own clusters it covers. A
 * zeroing of a file that is not sparse keeps an own data row in place as
 * 0x40 (S-4) and gives a lower data piece and a live weak copy 0x40 rows
 * of new clusters: Windows' 0x40 rows there alias the lower clusters,
 * which makes them one more counted name in root 6 (F-WR-046 count rule:
 * only rows with 0x08 or 0x400 are not counted), an increment the writer
 * does not make; new clusters read the same (F-FEAT-060) and need none.
 * Rows that read zeros stay.
 */
static int plan_zero(struct refs_wsnap_op *x, u64 p0, u64 p1,
		     enum wz_mode mode, struct zplan *p)
{
	struct refs_wsnap_hit h;
	u64 vcn = p0, e, vl;
	int ret = 0;
	u16 fl;

	while (vcn < p1 && !ret) {
		refs_wsnap_find(x->s, vcn, true, &h);
		if (h.end <= vcn)
			return -REFS_EFSCORRUPTED;
		e = h.end < p1 ? h.end : p1;
		vl = h.run.vlcn + (vcn - h.run.vcn);
		if (!h.found || (h.live && tomb_row(h.run.flags))) {
			/* nothing to write */
		} else if (mode != WZ_PLAIN) {
			ret = tomb_of(x, &h.run, vcn, &fl, &vl);
			if (!ret)
				ret = zplan_add(p, vcn, vl, e - vcn, fl, false,
						false);
		} else if (h.live && refs_wsnap_own_row(h.run.flags) &&
			   data_row(h.run.flags)) {
			/* an own data row stays where it is, as 0x40 */
			if (x->dry && x->check && vl < WS_FAKE_BASE)
				ret = x->check(x->cctx, vl, e - vcn,
					       REFS_WEXT_UNWRITTEN);
			if (!ret)
				ret = zplan_add(p, vcn, vl, e - vcn,
						REFS_WEXT_UNWRITTEN, true, false);
		} else if (data_row(h.run.flags) &&
			   (!h.live || h.run.flags == REFS_WEXT_WEAK)) {
			/* 0x40 of new clusters over lower data */
			ret = zplan_add(p, vcn, 0, e - vcn, REFS_WEXT_UNWRITTEN,
					false, true);
		}
		vcn = e;
	}
	return ret;
}

/* Put the planned pieces, in VCN order */
static int zplan_put(struct refs_wsnap_op *x, const struct zplan *p)
{
	int ret = 0;
	u32 i;

	for (i = 0; !ret && i < p->n; i++) {
		const struct refs_wext *r = &p->p[i].r;

		if (p->p[i].keep) {
			ret = refs_wext_replace(x->s->live, r->vcn, r->n, r, 1,
						NULL, NULL);
		} else if (p->p[i].fresh) {
			x->cut = true;
			ret = cow(x, r->vcn, r->n, NULL, REFS_WEXT_UNWRITTEN);
		} else {
			ret = put_rows(x, r->vcn, r->n, r, 1);
		}
	}
	x->cut = false;
	return ret;
}

/*
 * Cluster @vcn, whose bytes [@from, @to) become zeros: when a data row
 * decides it, @cl gets its new content and @need is set (the caller
 * copies it on write)
 */
static int part_read(struct refs_wsnap_op *x, u64 vcn, u32 from, u32 to,
		     u8 *cl, bool *need)
{
	struct refs_wsnap_hit h;
	u32 cs = cs_of(x);
	u64 end = (vcn + 1) * cs < x->c->size ? (vcn + 1) * cs : x->c->size;
	int ret;

	*need = false;
	refs_wsnap_find(x->s, vcn, true, &h);
	if (!h.found || !data_row(h.run.flags))
		return 0;
	*need = true;
	memset(cl, 0, cs);
	ret = read_old(x, vcn * cs, end, cl);
	if (!ret && to > from)
		memset(cl + from, 0, to - from);
	return ret;
}

/**
 * refs_wsnap_truncate() - shrink a layered file (FR-008, F-FEAT-073 S-3)
 * @x: the operation
 * @size: the new size, at most the current one
 *
 * The cut range gets one tombstone in the version's form (tomb_of()) per
 * row that decides a piece of it, a live or a lower one; where no element
 * has a row nothing is written, a live tombstone stays. The own clusters
 * in the range are freed (FR-006). A cut inside a cluster that a data row
 * decides copies that cluster with zeros after the new end (F-FEAT-073 at
 * 64 KiB; F-WR-048 (4) for integrity files).
 *
 * Return: 0, -EINVAL for a larger size, -EOPNOTSUPP (an integrity file on
 * 3.7 that needs a tombstone, gap S-6), the reader's, allocator's or
 * device's error.
 */
int refs_wsnap_truncate(struct refs_wsnap_op *x, u64 size)
{
	struct refs_wdata_ctx *c = x->c;
	struct refs_wext_map *live = x->s->live;
	u32 cs = cs_of(x);
	u64 keep, top;
	struct zplan p = {};
	bool need = false;
	u8 *cl = NULL;
	int ret;

	if (size > c->size)
		return -EINVAL;
	if (size == c->size)
		return 0;
	if (!x->s->pol || !x->s->pol->tomb_flags)
		return -EOPNOTSUPP;
	keep = (size + cs - 1) / cs;
	top = live->n ? live->r[live->n - 1].vcn + live->r[live->n - 1].n : 0;
	if (lower_top(x->s) > top)
		top = lower_top(x->s);
	ret = plan_zero(x, keep, top, WZ_TRUNC, &p);
	if (!ret && size % cs) {
		cl = refs_alloc(cs);
		ret = cl ? part_read(x, size / cs, size % cs, cs, cl, &need) :
		      -ENOMEM;
		if (!ret && need)
			ret = cow(x, size / cs, 1, cl, data_flags(x));
		refs_free(cl);
	}
	if (!ret)
		ret = zplan_put(x, &p);
	refs_free(p.p);
	if (!ret)
		c->size = size;
	return ret;
}

/**
 * refs_wsnap_punch() - make a range of a layered file read zeros (FR-009,
 *	F-FEAT-073 S-4)
 * @x: the operation
 * @off: the first byte
 * @len: bytes, the range ends at most at the end of the last cluster
 *
 * A cluster the range covers only in part and a data row decides is
 * copied with its kept bytes (a new 0x50). The whole clusters get
 * plan_zero()'s pieces: tombstones in a sparse file, 0x40 rows in one that
 * is not. A lower data row the range ends inside gets a weak copy (0x450)
 * of its rest behind the range, with its LCNs; nothing is written before
 * the range.
 *
 * Return: 0, -EINVAL for a zero length, -EOPNOTSUPP for an integrity file
 * (not covered by the lab) or a range past the last cluster, as
 * refs_wsnap_truncate() otherwise.
 */
int refs_wsnap_punch(struct refs_wsnap_op *x, u64 off, u64 len)
{
	struct refs_wdata_ctx *c = x->c;
	const struct refs_wpolicy_feat *pol = x->s->pol;
	struct refs_wext w = {};
	struct refs_wsnap_hit h;
	struct zplan p = {};
	u32 cs = cs_of(x);
	u64 end, c0, c1, w0, w1;
	bool n0 = false, n1 = false;
	u8 *b0 = NULL, *b1 = NULL;
	int ret;

	if (!len)
		return -EINVAL;
	if (!pol || !pol->tomb_flags || c->integrity || off + len < off ||
	    off + len > (c->size + cs - 1) / cs * cs)
		return -EOPNOTSUPP;
	end = off + len;
	c0 = off / cs;
	c1 = (end - 1) / cs;
	w0 = off % cs ? c0 + 1 : c0;
	w1 = end % cs ? c1 : c1 + 1;
	b0 = refs_zalloc(cs);
	b1 = refs_zalloc(cs);
	if (!b0 || !b1) {
		ret = -ENOMEM;
		goto out;
	}
	/* the kept bytes of the clusters the range covers in part, first */
	ret = 0;
	if (c0 == c1 && (off % cs || end % cs)) {
		ret = part_read(x, c0, off % cs, end - c0 * cs, b0, &n0);
	} else {
		if (off % cs)
			ret = part_read(x, c0, off % cs, cs, b0, &n0);
		if (!ret && end % cs)
			ret = part_read(x, c1, 0, end % cs, b1, &n1);
	}
	/* the rest of the lower data row the range ends inside */
	refs_wsnap_find(x->s, c1, true, &h);
	if (!ret && h.found && !h.live && h.end > c1 + 1 &&
	    (h.run.flags == REFS_WEXT_WRITTEN ||
	     h.run.flags == REFS_WEXT_WEAK)) {
		w.vcn = c1 + 1;
		w.vlcn = h.run.vlcn + (w.vcn - h.run.vcn);
		w.n = (u32)(h.end - w.vcn);
		w.flags = REFS_WEXT_WEAK;
	}
	if (!ret && w0 < w1)
		ret = plan_zero(x, w0, w1, c->sparse ? WZ_SPARSE : WZ_PLAIN,
				&p);
	if (!ret && n0)
		ret = cow(x, c0, 1, b0, data_flags(x));
	if (!ret && n1)
		ret = cow(x, c1, 1, b1, data_flags(x));
	if (!ret)
		ret = zplan_put(x, &p);
	if (!ret && w.n)
		ret = put_rows(x, w.vcn, w.n, &w, 1);
out:
	refs_free(p.p);
	refs_free(b0);
	refs_free(b1);
	return ret;
}
