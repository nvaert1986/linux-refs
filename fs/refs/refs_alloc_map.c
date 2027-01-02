// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_map.c - bit operations on allocator rows and the three tables
 * as sorted row arrays (spec 031 T007 to T010).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Writer choices, not format facts:
 *  - the rows of a data container on 3.7 and 3.14 (one row that covers
 *    exactly one container of class DATA, table 0x21) take the forms of
 *    F-WR-100: a row that becomes full turns into a row without bitmap
 *    (flags 0x2, +0x14 0, free 0, +0x16 0xFFFF as on every used row without
 *    bitmap, F-WR-016); a free into such a used row first makes it a bitmap
 *    row again with every bit set (flags 0x1, +0x14 0x18, +0x16 0: a full
 *    data container holds data only, state 0x4000 "data, full", F-WR-042,
 *    and data clusters are compactible, F-WR-016); a bitmap row whose last
 *    bit clears turns into an all-free row without bitmap (free the length,
 *    +0x16 0, F-WR-016: 0 on every row without set bits). Rows of other
 *    containers and other versions stay bitmap rows once they have one;
 *  - a free into any other row without bitmap that is marked used (a 3.14
 *    row merged over several containers, a metadata container), or into a
 *    3.4 range with no 0x21 row, is refused with -EOPNOTSUPP and the
 *    question named in refs_alloc.why (+0x16 of the bitmap row it would
 *    become is not stated for those);
 *  - the first allocation in an all-free row turns it into a bitmap row
 *    with flags 0x1, +0x14 0x18 and a zeroed bitmap (F-WR-016, F-WR-100);
 *    +0x16 stays as found, the take path of the allocator keeps it
 *    (spec 031 Part C);
 *  - an all-free row without bitmap longer than a bitmap row (the rest of
 *    the volume) is split on its first allocation: the container-sized piece
 *    that holds the clusters becomes its own row, the rest stays one all-free
 *    row on each side, every piece keeping flags, +0x15 and +0x16 as found
 *    (F-WR-100 says such a row "is split into per-container rows as data
 *    arrives", not the exact row bytes); a row not aligned to the container
 *    size is not split (-EOPNOTSUPP, REFS_AQ_LONG_ROW).
 */
#include "refs_alloc.h"
#include "refs_cont.h"
#include "refs_crc.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wver.h"

static inline bool bit_test(const u8 *bm, u64 b)
{
	return bm[b >> 3] & (1u << (b & 7));
}

static u32 pop8(u8 v)
{
	u32 n = 0;

	while (v) {
		v &= v - 1;
		n++;
	}
	return n;
}

/* Set bits among [b0, b0 + n) */
static u64 count_bits(const u8 *bm, u64 b0, u64 n)
{
	u64 c = 0;

	while (n && (b0 & 7)) {
		c += bit_test(bm, b0);
		b0++;
		n--;
	}
	while (n >= 8) {
		c += pop8(bm[b0 >> 3]);
		b0 += 8;
		n -= 8;
	}
	while (n) {
		c += bit_test(bm, b0);
		b0++;
		n--;
	}
	return c;
}

static void fill_bits(u8 *bm, u64 b0, u64 n, bool set)
{
	while (n && (b0 & 7)) {
		if (set)
			bm[b0 >> 3] |= 1u << (b0 & 7);
		else
			bm[b0 >> 3] &= ~(1u << (b0 & 7));
		b0++;
		n--;
	}
	while (n >= 8) {
		bm[b0 >> 3] = set ? 0xFF : 0;
		b0 += 8;
		n -= 8;
	}
	while (n) {
		if (set)
			bm[b0 >> 3] |= 1u << (b0 & 7);
		else
			bm[b0 >> 3] &= ~(1u << (b0 & 7));
		b0++;
		n--;
	}
}

static int row_range(const struct refs_arow *r, u64 lcn, u32 n)
{
	u64 end;

	if (lcn < r->start || check_add_overflow(lcn, (u64)n, &end) ||
	    end > r->start + r->len)
		return -ERANGE;
	return 0;
}

/**
 * refs_arow_count() - count the allocated clusters of a run in a row
 * @r: the row
 * @lcn: first cluster of the run
 * @n: clusters; 0 counts nothing
 * @set: the number of allocated clusters among them
 *
 * Return: 0, -ERANGE when the run is not inside the row.
 */
int refs_arow_count(const struct refs_arow *r, u64 lcn, u32 n, u64 *set)
{
	int ret = row_range(r, lcn, n);

	if (ret)
		return ret;
	if (r->bm)
		*set = count_bits(r->bm, lcn - r->start, n);
	else
		*set = r->free ? 0 : n;
	return 0;
}

/* +0x16 follows the allocated metadata clusters of a row of format 2 (D) */
static bool nc_tracked(const struct refs_arow *r, bool meta)
{
	return meta && r->fmt == 2;
}

/**
 * refs_arow_set() - allocate a run of clusters in a row
 * @r: the row
 * @lcn: first cluster
 * @n: clusters, at least 1
 * @meta: the clusters are metadata (B+ tree pages), not file data: on a row
 *	of format 2 (table 0x21 on 3.7 and 3.14) +0x16 counts them (D,
 *	F-WR-016: "keep it equal to the row's allocated metadata clusters")
 * @tx: the undo log, or NULL for none; only an open one records
 *
 * Every cluster of the run must be free. An all-free row without bitmap
 * becomes a bitmap row first (flags 0x1, +0x14 0x18, zero bitmap, free count
 * the length). The free count follows the bits in the same call. A failed
 * call changes nothing.
 *
 * Return: 0; -EINVAL when a cluster is already allocated; -ERANGE; -EPERM
 * for a pinned row; -EOPNOTSUPP for an all-free row longer than a bitmap
 * row can be; -ENOMEM; -REFS_EFSCORRUPTED when the free count is below @n
 * or +0x16 cannot take @n more.
 */
int refs_arow_set(struct refs_arow *r, u64 lcn, u32 n, bool meta,
		  struct refs_atxn *tx)
{
	bool log = tx && tx->active;
	int ret;

	if (!n)
		return -EINVAL;
	ret = row_range(r, lcn, n);
	if (ret)
		return ret;
	if (r->pinned)
		return -EPERM;
	if (nc_tracked(r, meta) &&
	    (r->nc == REFS_AROW_NC_USED || (u32)r->nc + n >= REFS_AROW_NC_USED))
		return -REFS_EFSCORRUPTED;
	if (!r->bm) {
		struct refs_arow old = *r;

		if (!r->free)
			return -EINVAL;
		if (r->len > refs_arow_bmax(r))
			return -EOPNOTSUPP;
		if (log) {
			ret = refs_atxn_reserve(tx, 2);
			if (ret)
				return ret;
		}
		ret = refs_arow_make_bitmap(r);
		if (ret)
			return ret;
		r->flags = REFS_AF_BITMAP;
		r->bmoff = REFS_AROW_BMOFF_BITMAP;
		r->free = refs_arow_free_of(r->len, 0, true, false);
		if (log)
			refs_atxn_push_row(tx, REFS_AU_TOUCH, &old);
	} else {
		if (count_bits(r->bm, lcn - r->start, n))
			return -EINVAL;
		if (r->free < n)
			return -REFS_EFSCORRUPTED;
		if (log) {
			ret = refs_atxn_reserve(tx, 1);
			if (ret)
				return ret;
		}
	}
	fill_bits(r->bm, lcn - r->start, n, true);
	r->free -= n;
	if (nc_tracked(r, meta))
		r->nc += n;
	if (log)
		refs_atxn_push_bits(tx, r->table, lcn, n, true, meta);
	return 0;
}

/**
 * refs_arow_clear() - free a run of clusters in a row
 * @r: the row
 * @lcn: first cluster
 * @n: clusters, at least 1
 * @meta: the clusters were metadata: +0x16 of a row of format 2 counts down
 *	(see refs_arow_set()); the caller says what the clusters were, the
 *	bits do not
 * @tx: the undo log, or NULL for none
 *
 * Every cluster of the run must be allocated. A bitmap row stays a bitmap
 * row. A failed call changes nothing.
 *
 * Return: 0; -EINVAL when a cluster is already free (double free) or the
 * row is all free; -EOPNOTSUPP for a row without bitmap that is marked used
 * (REFS_AQ_FREE_USED); -ERANGE; -EPERM for a pinned row; -ENOMEM;
 * -REFS_EFSCORRUPTED when the free count would pass the length or +0x16 is
 * below @n (a sign the row is damaged).
 */
int refs_arow_clear(struct refs_arow *r, u64 lcn, u32 n, bool meta,
		    struct refs_atxn *tx)
{
	bool log = tx && tx->active;
	u16 cut = 0;
	u64 set;
	int ret;

	if (!n)
		return -EINVAL;
	ret = row_range(r, lcn, n);
	if (ret)
		return ret;
	if (r->pinned)
		return -EPERM;
	if (!r->bm)
		return r->free ? -EINVAL : -EOPNOTSUPP;
	if (count_bits(r->bm, lcn - r->start, n) != n)
		return -EINVAL;
	if (r->free > r->len - n)
		return -REFS_EFSCORRUPTED;
	if (nc_tracked(r, meta) && (r->nc == REFS_AROW_NC_USED || r->nc < n))
		return -REFS_EFSCORRUPTED;
	if (log) {
		ret = refs_atxn_reserve(tx, 1);
		if (ret)
			return ret;
	}
	fill_bits(r->bm, lcn - r->start, n, false);
	r->free += n;
	if (nc_tracked(r, meta))
		r->nc -= n;
	/*
	 * File data that +0x16 counts: 2.0.0-beta2 to beta9 wrote 0xFFFF on full
	 * rows with data, and Windows goes on from that when it frees a part
	 * (F-WR-139). +0x16 is never above the set bits (V, F-WR-016).
	 */
	set = r->len - r->free;
	if (!meta && r->fmt == 2 && r->nc > set) {
		cut = (u16)(r->nc - set);
		r->nc = (u16)set;
	}
	if (log) {
		refs_atxn_push_bits(tx, r->table, lcn, n, false, meta);
		tx->log[tx->n - 1].nc_cut = cut;
	}
	return 0;
}

/**
 * refs_arow_find_run() - first fit of @n clear clusters in a row
 * @r: the row
 * @n: clusters wanted, at least 1
 * @from: first cluster to look at; below the row start means the start
 * @at: the first cluster of the run found
 *
 * The run lies inside the row: it never crosses the row end (a row is one
 * container). A row without bitmap that is all free but longer than a
 * container offers no run, as refs_arow_set() would refuse it.
 *
 * Return: 0, -ENOSPC when the row has no such run, -EPERM for a pinned row,
 * -EINVAL for @n of 0.
 */
int refs_arow_find_run(const struct refs_arow *r, u32 n, u64 from, u64 *at)
{
	u64 b, run = 0, rs = 0;

	if (!n)
		return -EINVAL;
	if (r->pinned)
		return -EPERM;
	if (from < r->start)
		from = r->start;
	if (from >= r->start + r->len)
		return -ENOSPC;
	/* a bitmap row's free count is exact below the 16-bit cap */
	if (r->bm && r->free < REFS_AROW_FREE_MAX && r->free < n)
		return -ENOSPC;
	if (!r->bm) {
		/*
		 * A long all-free row has no first allocation here
		 * (refs_arow_set() refuses it), so it offers no run either
		 */
		if (!r->free || r->len > refs_arow_bmax(r) ||
		    r->start + r->len - from < n)
			return -ENOSPC;
		*at = from;
		return 0;
	}
	for (b = from - r->start; b < r->len;) {
		if (!(b & 7) && r->len - b >= 8 && r->bm[b >> 3] == 0xFF) {
			run = 0;
			b += 8;
			continue;
		}
		if (bit_test(r->bm, b)) {
			run = 0;
		} else {
			if (!run)
				rs = b;
			if (++run == n) {
				*at = r->start + rs;
				return 0;
			}
		}
		b++;
	}
	return -ENOSPC;
}

/**
 * refs_alloc_init() - start an allocator for a volume
 * @al: the allocator, overwritten
 * @vkey: version key (refs_wver_key())
 * @clusters: the volume's clusters
 * @cont_clusters: clusters per container (F-CONT-011)
 *
 * Return: 0, -EOPNOTSUPP for a version without allocator rules
 * (refs_ver_rules()).
 */
int refs_alloc_init(struct refs_alloc *al, unsigned int vkey, u64 clusters,
		    u64 cont_clusters)
{
	memset(al, 0, sizeof(*al));
	if (!refs_ver_rules(vkey))
		return -EOPNOTSUPP;
	al->vkey = vkey;
	al->clusters = clusters;
	al->cont_clusters = cont_clusters;
	return 0;
}

/**
 * refs_alloc_release() - free everything an allocator holds
 * @al: the allocator; zeroed afterwards
 */
void refs_alloc_release(struct refs_alloc *al)
{
	u32 t, i;

	for (t = 0; t < REFS_AT_COUNT; t++) {
		for (i = 0; i < al->t[t].n; i++)
			refs_free(al->t[t].rows[i].bm);
		refs_free(al->t[t].rows);
	}
	for (i = 0; i < al->txn.n; i++)
		refs_free(al->txn.log[i].old.bm);
	refs_free(al->txn.log);
	refs_free(al->txn.cont);
	refs_atxn_release(&al->txn);
	refs_free(al->cont);
	refs_free(al->hold.runs);
	refs_free(al->deny.runs);
	refs_free(al->nc.r);
	refs_free(al->sep.r);
	memset(al, 0, sizeof(*al));
}

/* Sift entry @i of the heap @a of @n entries down (max-heap by start) */
static void cont_sift(struct refs_acont *a, u32 i, u32 n)
{
	for (;;) {
		u32 big = i, l = 2 * i + 1, r = l + 1;
		struct refs_acont t;

		if (l < n && a[l].start > a[big].start)
			big = l;
		if (r < n && a[r].start > a[big].start)
			big = r;
		if (big == i)
			return;
		t = a[i];
		a[i] = a[big];
		a[big] = t;
		i = big;
	}
}

/* Heap sort by real start: n log n, no recursion, no extra memory */
static void cont_sort(struct refs_acont *a, u32 n)
{
	u32 i;

	if (n < 2)
		return;
	for (i = n / 2; i > 0; i--)
		cont_sift(a, i - 1, n);
	for (i = n - 1; i > 0; i--) {
		struct refs_acont t = a[0];

		a[0] = a[i];
		a[i] = t;
		cont_sift(a, 0, i);
	}
}

/**
 * refs_alloc_set_conts() - take a copy of the container counters
 * @al: the allocator
 * @c: the counters
 * @n: entries
 *
 * The copy is sorted by real start.
 *
 * Return: 0, -EBUSY while a transaction is open, -EINVAL for an empty
 * container, one whose end overflows or lies past the volume's clusters
 * (when they are known) or two that overlap, -ENOMEM.
 */
int refs_alloc_set_conts(struct refs_alloc *al, const struct refs_acont *c,
			 u32 n)
{
	struct refs_acont *cp = NULL;
	size_t bytes;
	u32 i;

	if (al->txn.active)
		return -EBUSY;
	if (n) {
		if (check_mul_overflow((size_t)n, sizeof(*cp), &bytes))
			return -ENOMEM;
		cp = refs_alloc(bytes);
		if (!cp)
			return -ENOMEM;
		memcpy(cp, c, bytes);
		/* by real start (the placement looks containers up by it) */
		cont_sort(cp, n);
		for (i = 0; i < n; i++) {
			u64 end;

			if (!cp[i].len ||
			    check_add_overflow(cp[i].start, cp[i].len, &end) ||
			    (al->clusters && end > al->clusters) ||
			    (i && cp[i].start <
			     cp[i - 1].start + cp[i - 1].len)) {
				refs_free(cp);
				return -EINVAL;
			}
		}
	}
	refs_free(al->cont);
	al->cont = cp;
	al->ncont = n;
	al->reserved = 0;
	for (i = 0; i < n; i++)
		if (cp[i].flags & (REFS_CF_RESERVE40 | REFS_CF_RESERVE400))
			al->reserved += cp[i].len;
	return 0;
}

/**
 * refs_atable_lower() - first row that ends above a cluster
 * @t: the table
 * @lcn: a cluster
 *
 * Return: the index; @t->n when no row ends above @lcn.
 */
u32 refs_atable_lower(const struct refs_atable *t, u64 lcn)
{
	u32 lo = 0, hi = t->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (t->rows[mid].start + t->rows[mid].len > lcn)
			hi = mid;
		else
			lo = mid + 1;
	}
	return lo;
}

/**
 * refs_atable_lookup() - the row that holds a cluster
 * @t: the table
 * @lcn: a cluster
 *
 * Return: the row's index, -ENOENT in a gap (3.4 has gaps in table 0x21,
 * F-WR-034) or outside the rows.
 */
int refs_atable_lookup(const struct refs_atable *t, u64 lcn)
{
	u32 i = refs_atable_lower(t, lcn);

	if (i < t->n && t->rows[i].start <= lcn)
		return i;
	return -ENOENT;
}

/**
 * refs_alloc_sum_row() - a row enters or leaves a table: the summary follows
 * @al: the allocator
 * @tbl: the table
 * @r: the row
 * @add: the row enters (true) or leaves (false)
 *
 * Table 0x21 and 0x20 only, and only when the summary is known (V). Table
 * 0x20 also counts the covered clusters.
 *
 * Return: 0, -REFS_EFSCORRUPTED when a leaving row's clusters are above
 * what the summary holds.
 */
int refs_alloc_sum_row(struct refs_alloc *al, enum refs_atab tbl,
		       const struct refs_arow *r, bool add)
{
	struct refs_asum *s = &al->sum[tbl];
	u64 f = refs_arow_free_clusters(r);

	if (tbl == REFS_AT_SMALL || !s->have)
		return 0;
	if (add) {
		s->free += f;
		if (tbl == REFS_AT_CONTAINER)
			s->total += r->len;
		return 0;
	}
	if (s->free < f || (tbl == REFS_AT_CONTAINER && s->total < r->len))
		return -REFS_EFSCORRUPTED;
	s->free -= f;
	if (tbl == REFS_AT_CONTAINER)
		s->total -= r->len;
	return 0;
}

/**
 * refs_atable_insert() - add a row to a table
 * @al: the allocator
 * @tbl: the table
 * @row: the row; on success the table owns its bitmap and @row is zeroed
 *
 * The row keeps the table sorted and does not overlap its neighbours. A
 * known summary follows (the free count, and for table 0x20 the covered
 * clusters); a rollback of the insert leaves the summary to the caller.
 *
 * Return: 0; -EEXIST when it overlaps a row; -EINVAL for a row of another
 * table, an empty or overflowing range or a bitmap that does not match its
 * offset; -ENOMEM.
 */
int refs_atable_insert(struct refs_alloc *al, enum refs_atab tbl,
		       struct refs_arow *row)
{
	struct refs_atable *t;
	u64 end;
	u32 i;
	void *n;
	int ret;

	if ((unsigned int)tbl >= REFS_AT_COUNT || row->table != tbl ||
	    !row->len || check_add_overflow(row->start, row->len, &end) ||
	    row->bmoff != (row->bm ? REFS_AROW_BMOFF_BITMAP : 0) ||
	    (row->bm && (!refs_arow_bm_ok(row) ||
		     row->len > (al->cont_clusters ? al->cont_clusters :
				 REFS_AROW_BM_MAX))))
		return -EINVAL;
	row->vkey = al->vkey;
	row->bmax = al->cont_clusters > U32_MAX ? 0 : (u32)al->cont_clusters;
	t = &al->t[tbl];
	i = refs_atable_lower(t, row->start);
	if (i < t->n && t->rows[i].start < end)
		return -EEXIST;
	if (al->txn.active) {
		ret = refs_atxn_reserve(&al->txn, 1);
		if (ret)
			return ret;
	}
	n = refs_alloc_grow(t->rows, &t->cap, sizeof(*t->rows), t->n + 1);
	if (!n)
		return -ENOMEM;
	t->rows = n;
	memmove(&t->rows[i + 1], &t->rows[i],
		(size_t)(t->n - i) * sizeof(*t->rows));
	t->rows[i] = *row;
	t->n++;
	refs_alloc_sum_row(al, tbl, row, true);
	if (al->txn.active)
		refs_atxn_push_row(&al->txn, REFS_AU_INSERT, row);
	memset(row, 0, sizeof(*row));
	return 0;
}

/**
 * refs_atable_replace() - replace the row with the same key
 * @al: the allocator
 * @tbl: the table
 * @row: the new row, same start and length as the old one; on success the
 *	table owns its bitmap and @row is zeroed
 *
 * The old row goes to the undo log when a transaction is open, else it is
 * released. A known summary follows the change of the free count.
 *
 * Return: 0; -ENOENT when no row has that start; -EINVAL when the length or
 * table differs or the bitmap does not match its offset; -ENOMEM.
 */
int refs_atable_replace(struct refs_alloc *al, enum refs_atab tbl,
			struct refs_arow *row)
{
	struct refs_atable *t;
	struct refs_arow old;
	int i, ret;

	if ((unsigned int)tbl >= REFS_AT_COUNT || row->table != tbl ||
	    row->bmoff != (row->bm ? REFS_AROW_BMOFF_BITMAP : 0) ||
	    (row->bm && (!refs_arow_bm_ok(row) ||
		     row->len > (al->cont_clusters ? al->cont_clusters :
				 REFS_AROW_BM_MAX))))
		return -EINVAL;
	row->vkey = al->vkey;
	row->bmax = al->cont_clusters > U32_MAX ? 0 : (u32)al->cont_clusters;
	t = &al->t[tbl];
	i = refs_atable_lookup(t, row->start);
	if (i < 0 || t->rows[i].start != row->start)
		return -ENOENT;
	if (t->rows[i].len != row->len)
		return -EINVAL;
	if (al->txn.active) {
		ret = refs_atxn_reserve(&al->txn, 1);
		if (ret)
			return ret;
	}
	ret = refs_alloc_sum_row(al, tbl, &t->rows[i], false);
	if (ret)
		return ret;
	refs_alloc_sum_row(al, tbl, row, true);
	old = t->rows[i];
	t->rows[i] = *row;
	if (al->txn.active)
		refs_atxn_push_row(&al->txn, REFS_AU_REPLACE, &old);
	else
		refs_free(old.bm);
	memset(row, 0, sizeof(*row));
	return 0;
}

/**
 * refs_alloc_cont_alloc() - the allocated clusters of a container (3.4)
 * @al: the allocator
 * @start: real first cluster of the container
 * @len: its clusters
 *
 * V, F-WR-078: the container's clusters minus the free clusters table 0x21
 * has in its range. A range without any 0x21 row counts as used, a row
 * without bitmap by its free count, a bitmap row by its zero bits; so the
 * ranges handed to tables 0x20 and 0x22 count as fully used.
 *
 * Return: the clusters counted as allocated.
 */
u64 refs_alloc_cont_alloc(const struct refs_alloc *al, u64 start, u64 len)
{
	return len - refs_alloc_free_in(al, start, len);
}

/**
 * refs_alloc_free_in() - the free clusters table 0x21 has in a range
 * @al: the allocator
 * @start: first cluster
 * @len: clusters
 *
 * A row without bitmap counts by its free count (all free or all used), a
 * bitmap row by its zero bits; a bitmap row that lies inside the range
 * whole takes its free count, which is exact below the 16-bit cap, instead
 * of counting bits. Clusters no row covers are not free.
 *
 * Return: the free clusters.
 */
u64 refs_alloc_free_in(const struct refs_alloc *al, u64 start, u64 len)
{
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u64 end = start + len, free = 0;
	u32 i;

	for (i = refs_atable_lower(t, start); i < t->n && t->rows[i].start < end;
	     i++) {
		const struct refs_arow *r = &t->rows[i];
		u64 lo = r->start > start ? r->start : start;
		u64 hi = r->start + r->len < end ? r->start + r->len : end;

		if (r->bm && lo == r->start && hi == r->start + r->len &&
		    r->free < REFS_AROW_FREE_MAX)
			free += r->free;
		else if (r->bm)
			free += (hi - lo) - count_bits(r->bm, lo - r->start,
						       hi - lo);
		else if (r->free)
			free += hi - lo;
	}
	return free;
}

/* Is cluster @lcn of row @r allocated (bitmap bit, or a used row) */
static bool row_used(const struct refs_arow *r, u64 lcn)
{
	if (r->bm)
		return bit_test(r->bm, lcn - r->start);
	return refs_arow_is_used(r);
}

/* Clusters read at a time by refs_alloc_cslot() */
#define CSLOT_RUN	16

/**
 * refs_alloc_cslot() - the checksum slots of a container from its clusters
 * @al: the allocator, with the rows as the commit writes them
 * @dev: the volume
 * @v: its geometry
 * @k: index of the container in @al->cont
 * @p: the REFS_CSLOT_WORDS parity words, set here
 *
 * F-CONT-010, 3.1 at 4 KiB (V on three Server 2016 captures): every cluster
 * of the container that table 0x21 marks allocated (a bitmap bit, or a
 * used row without bitmap) adds its CRC32C at its index in the container
 * (refs_cslot_add()). The bytes are read from @dev, so the commit calls
 * this after the pages it writes are on the device.
 *
 * Return: 0, -EINVAL for a bad @k, -ENOMEM, read errors.
 */
int refs_alloc_cslot(const struct refs_alloc *al, struct refs_dev *dev,
		     const struct refs_vbr *v, u32 k, u32 *p)
{
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	const struct refs_acont *c;
	u32 cs = v->cluster_size, i;
	u64 end;
	u8 *buf;
	int ret = 0;

	if (k >= al->ncont)
		return -EINVAL;
	c = &al->cont[k];
	end = c->start + c->len;
	memset(p, 0, REFS_CSLOT_BYTES);
	buf = refs_alloc((size_t)CSLOT_RUN * cs);
	if (!buf)
		return -ENOMEM;
	for (i = refs_atable_lower(t, c->start);
	     !ret && i < t->n && t->rows[i].start < end; i++) {
		const struct refs_arow *r = &t->rows[i];
		u64 lo = r->start > c->start ? r->start : c->start;
		u64 hi = r->start + r->len < end ? r->start + r->len : end;

		while (!ret && lo < hi) {
			u32 n = 0, j;

			if (!row_used(r, lo)) {
				lo++;
				continue;
			}
			while (n < CSLOT_RUN && lo + n < hi &&
			       row_used(r, lo + n))
				n++;
			ret = refs_dev_read(dev, lo * cs, buf, (size_t)n * cs);
			for (j = 0; !ret && j < n; j++)
				refs_cslot_add(p, refs_crc32c(buf + (size_t)j * cs,
							      cs),
					       (u32)(lo + j - c->start));
			lo += n;
			refs_cond_resched();
		}
	}
	refs_free(buf);
	return ret;
}

/**
 * refs_acont_lower() - first container that ends above a cluster
 * @al: the allocator; its containers are sorted by start and disjoint
 *	(refs_alloc_set_conts())
 * @lcn: a cluster
 *
 * Return: the index; @al->ncont when no container ends above @lcn.
 */
u32 refs_acont_lower(const struct refs_alloc *al, u64 lcn)
{
	u32 lo = 0, hi = al->ncont;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (al->cont[mid].start + al->cont[mid].len <= lcn)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/**
 * refs_alloc_cont_refresh() - bring the live container counters in line with
 *	the bits
 * @al: the allocator
 * @lcn: first cluster of the changed run
 * @n: clusters of the run
 *
 * 3.1 to 3.4 (F-WR-019, F-WR-078; F-WR-130 for 3.1 to 3.3): +0x20 of a
 * container follows refs_alloc_cont_alloc(). Only the containers that
 * overlap the run are looked at. +0x28 (H) is not derived from the bits
 * (cont_meta()).
 */
void refs_alloc_cont_refresh(struct refs_alloc *al, u64 lcn, u64 n)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	u32 i;

	if (!vr || vr->cmode != REFS_CM_LIVE)
		return;
	for (i = refs_acont_lower(al, lcn);
	     i < al->ncont && al->cont[i].start < lcn + n; i++) {
		struct refs_acont *c = &al->cont[i];

		if (c->live)
			c->alloc = refs_alloc_cont_alloc(al, c->start, c->len);
	}
}

/*
 * 3.4: +0x28 of a container grows with the metadata clusters taken in it and
 * shrinks with the ones freed (H, F-WR-019: "grows with metadata pages
 * only"); 3.2 and 3.3 the same (F-WR-130: the container's metadata page
 * clusters, data adds nothing), 3.1 keeps it as found. Checked for every
 * container first, applied after, so that a refusal changes nothing.
 */
static int cont_meta(struct refs_alloc *al, u64 lcn, u64 n, bool set)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	u32 i;
	int pass;

	if (!vr || !vr->meta_live)
		return 0;
	for (pass = 0; pass < 2; pass++) {
		for (i = refs_acont_lower(al, lcn);
		     i < al->ncont && al->cont[i].start < lcn + n; i++) {
			struct refs_acont *c = &al->cont[i];
			u64 lo = lcn > c->start ? lcn : c->start;
			u64 hi = lcn + n < c->start + c->len ? lcn + n :
				 c->start + c->len;

			if (!c->live || lo >= hi)
				continue;
			if (pass == 0 && !set && c->meta < hi - lo)
				return -REFS_EFSCORRUPTED;
			if (pass == 1 && set)
				c->meta += hi - lo;
			else if (pass == 1)
				c->meta -= hi - lo;
		}
	}
	return 0;
}

/* The summary free count (and 0x21's metadata count) follow a change */
static int sum_adjust(struct refs_alloc *al, enum refs_atab tbl, u32 piece,
		      bool set, bool meta)
{
	struct refs_asum *s = &al->sum[tbl];

	if (tbl == REFS_AT_SMALL || !s->have)
		return 0;
	if (set) {
		if (s->free < piece)
			return -REFS_EFSCORRUPTED;
		s->free -= piece;
		if (tbl == REFS_AT_MEDIUM && meta)
			s->meta += piece;
	} else {
		if (tbl == REFS_AT_MEDIUM && meta && s->meta < piece)
			return -REFS_EFSCORRUPTED;
		s->free += piece;
		if (tbl == REFS_AT_MEDIUM && meta)
			s->meta -= piece;
	}
	return 0;
}

/* Put back what sum_adjust() did for @delta clusters */
static void sum_unadjust(struct refs_alloc *al, enum refs_atab tbl, u64 delta,
			 bool set, bool meta)
{
	struct refs_asum *s = &al->sum[tbl];

	if (tbl == REFS_AT_SMALL || !s->have)
		return;
	if (set) {
		s->free += delta;
		if (tbl == REFS_AT_MEDIUM && meta)
			s->meta -= delta;
	} else {
		s->free -= delta;
		if (tbl == REFS_AT_MEDIUM && meta)
			s->meta += delta;
	}
}

/*
 * An all-free row without bitmap that is longer than a bitmap row (the
 * rest of the volume, F-WR-034) is split on its first allocation: the
 * container-sized piece that holds @lcn stays an all-free row without
 * bitmap, ready for the bitmap the allocation makes, and the rest of the
 * range stays one all-free row on each side (F-WR-100: "split into
 * per-container rows as data arrives"). Every piece keeps the row's
 * flags, +0x15 and +0x16 as found. The summary is unchanged (every piece
 * is all free). Rows not aligned to the container size are not split:
 * -EOPNOTSUPP, the caller reports REFS_AQ_LONG_ROW.
 *
 * The same for a free into a used row without bitmap over several
 * containers, as Windows merges them on 3.14 (F-WR-139): only with a +0x16
 * that holds for every piece, 0 (data) or 0xFFFF (a piece's own length).
 */
static int split_long_row(struct refs_alloc *al, enum refs_atab tbl, int i,
			  u64 lcn)
{
	struct refs_atable *t = &al->t[tbl];
	struct refs_arow old = t->rows[i], pieces[3], *r;
	u64 bmax = refs_arow_bmax(&old), end = old.start + old.len;
	u64 ps, pe, start[3], len[3];
	u32 np = 0, k;
	void *n;
	int ret;

	if (old.start % bmax || old.len % bmax ||
	    (refs_arow_is_used(&old) && old.nc && old.nc != REFS_AROW_NC_USED))
		return -EOPNOTSUPP;
	ps = lcn - lcn % bmax;
	pe = ps + bmax;
	if (ps > old.start) {
		start[np] = old.start;
		len[np++] = ps - old.start;
	}
	start[np] = ps;
	len[np++] = bmax;
	if (pe < end) {
		start[np] = pe;
		len[np++] = end - pe;
	}
	ret = refs_atxn_reserve(&al->txn, np);
	if (ret)
		return ret;
	n = refs_alloc_grow(t->rows, &t->cap, sizeof(*t->rows), t->n + np - 1);
	if (!n)
		return -ENOMEM;
	t->rows = n;
	r = &t->rows[i];
	ret = refs_alloc_sum_row(al, tbl, &old, false);
	if (ret)
		return ret;
	for (k = 0; k < np; k++) {
		pieces[k] = old;
		pieces[k].start = start[k];
		pieces[k].len = len[k];
		pieces[k].free = refs_arow_free_of(len[k], 0, false,
						   refs_arow_is_used(&old));
	}
	refs_atxn_push_row(&al->txn, REFS_AU_REPLACE, &old);
	memmove(&t->rows[i + np], &t->rows[i + 1],
		(size_t)(t->n - i - 1) * sizeof(*t->rows));
	*r = pieces[0];
	refs_alloc_sum_row(al, tbl, r, true);
	for (k = 1; k < np; k++) {
		t->rows[i + k] = pieces[k];
		refs_alloc_sum_row(al, tbl, &pieces[k], true);
		refs_atxn_push_row(&al->txn, REFS_AU_INSERT, &pieces[k]);
	}
	t->n += np - 1;
	return 0;
}

/*
 * Does row @r of table @tbl take the forms of a data container (F-WR-100):
 * 3.7 or 3.14, table 0x21, the row covers exactly one container and that
 * container is of class DATA
 */
static bool data_row(const struct refs_alloc *al, enum refs_atab tbl,
		     const struct refs_arow *r)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	u32 k;

	if (!vr || !vr->data_states || tbl != REFS_AT_MEDIUM || r->pinned)
		return false;
	k = refs_acont_lower(al, r->start);
	return k < al->ncont && al->cont[k].start == r->start &&
	       al->cont[k].len == r->len &&
	       refs_alloc_class(al, &al->cont[k]) == REFS_ACLS_DATA;
}

/* Replace row @r by @nr with an undo entry; the log takes over r->bm */
static int row_replace(struct refs_alloc *al, enum refs_atab tbl,
		       struct refs_arow *r, const struct refs_arow *nr)
{
	int ret = refs_atxn_reserve(&al->txn, 1);

	if (ret)
		return ret;
	ret = refs_alloc_sum_row(al, tbl, r, false);
	if (ret)
		return ret;
	refs_atxn_push_row(&al->txn, REFS_AU_REPLACE, r);
	*r = *nr;
	return refs_alloc_sum_row(al, tbl, r, true);
}

/*
 * A free into a used row without bitmap of table 0x21 (F-WR-100, Q-115
 * G-25, V): the same row (key and length) becomes a bitmap row with every
 * bit set before the clear, flags 0x1, +0x14 0x18; +0x16 is kept (V: 0x7C
 * on the 3.7 row of the format-time container), except 0xFFFF, "the whole
 * length" (F-WR-143, V): a free of pages starts from the length, as only a
 * container full of pages has them under that count (F-WR-139, V); a free of
 * file data (@meta false) makes it 0, the count of a row with only data
 * (F-WR-139, V): such a row has 0xFFFF from an older version of ours
 */
static int used_row_expand(struct refs_alloc *al, enum refs_atab tbl,
			   struct refs_arow *r, bool meta)
{
	struct refs_arow nr = *r;
	int ret;

	nr.bm = NULL;
	nr.bm_len = 0;
	ret = refs_arow_make_bitmap(&nr);
	if (ret)
		return ret;
	fill_bits(nr.bm, 0, nr.len, true);
	nr.flags = (r->flags & ~(REFS_AF_BITMAP | REFS_AF_WHOLE)) |
		   REFS_AF_BITMAP;
	nr.bmoff = REFS_AROW_BMOFF_BITMAP;
	nr.free = 0;
	if (nr.nc == REFS_AROW_NC_USED)
		nr.nc = meta && nr.fmt == 2 && nr.len < REFS_AROW_NC_USED ?
			(u16)nr.len : 0;
	ret = row_replace(al, tbl, r, &nr);
	if (ret)
		refs_free(nr.bm);
	return ret;
}

/*
 * A free into a 3.4 range with no table 0x21 row (a full container,
 * F-WR-100; Q-115 G-25, V): a new bitmap row for the container, key its
 * start and its length, every bit set before the clear, flags 0x1, +0x14
 * 0x18, +0x15 1, +0x16 the low bits of the clock of the checkpoint the
 * commit writes (H, F-WR-016). The container comes from the container
 * table; without one the range of @al->cont_clusters around @lcn. A range
 * another row overlaps refuses (-EOPNOTSUPP). 3.1 to 3.3 take the same
 * row: F-WR-131 W-10 (V on 3.1, 3.2 and 3.3): an ordinary bitmap row
 * for the whole container (flags 0x1, +0x14 0x18, +0x15 1, a full 2,048
 * or 128-byte bitmap without padding bits), +0x16 the clock of the commit
 * that writes it: @al->clock + @al->seq + 1 here, and the transaction's
 * own clock at the settle (@stamp, refs_alloc_settle()), so that a clock
 * that moved apart from the allocator's count (a session reopened on a
 * later checkpoint) still gives the commit's value.
 */
static int rowless_row(struct refs_alloc *al, enum refs_atab tbl, u64 lcn)
{
	struct refs_arow nr = {};
	u32 k = refs_acont_lower(al, lcn);
	int ret;

	if (k < al->ncont && al->cont[k].start <= lcn) {
		nr.start = al->cont[k].start;
		nr.len = al->cont[k].len;
	} else if (!al->ncont && al->cont_clusters) {
		nr.start = lcn - lcn % al->cont_clusters;
		nr.len = al->cont_clusters;
	} else {
		return -EOPNOTSUPP;
	}
	if (nr.len > (al->cont_clusters ? al->cont_clusters :
		      REFS_AROW_BM_MAX) ||
	    (al->clusters && nr.start + nr.len > al->clusters))
		return -EOPNOTSUPP;
	nr.table = tbl;
	nr.vkey = al->vkey;
	nr.fmt = refs_arow_fmt(al->vkey, tbl);
	nr.flags = REFS_AF_BITMAP;
	nr.bmoff = REFS_AROW_BMOFF_BITMAP;
	nr.nc = (u16)(al->clock + al->seq + 1);
	nr.stamp = true;
	ret = refs_arow_make_bitmap(&nr);
	if (ret)
		return ret;
	fill_bits(nr.bm, 0, nr.len, true);
	ret = refs_atable_insert(al, tbl, &nr);
	if (ret == -EEXIST)
		ret = -EOPNOTSUPP;
	if (ret)
		refs_free(nr.bm);
	return ret;
}

/**
 * refs_alloc_stamp() - the commit's clock in the rows a free made
 * @al: the allocator
 * @clock: the clock of the checkpoint the commit writes
 *
 * F-WR-131 W-10 (3.1 to 3.3, V) and Q-115 G-25 (3.4): +0x16 of a table 0x21
 * row that a free of the open transaction made in a range without a row
 * is the clock of the commit that writes it (Windows' rows lie 7 to 28
 * below the capture's checkpoint clock and never above it). Called by
 * refs_alloc_settle() before the rows are written; the end of the
 * allocator's transaction fixes the value.
 */
void refs_alloc_stamp(struct refs_alloc *al, u64 clock)
{
	struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u32 i;

	for (i = 0; i < t->n; i++)
		if (t->rows[i].stamp)
			t->rows[i].nc = (u16)clock;
}

/*
 * F-WR-100: a full bitmap row of a data container becomes a used row
 * without bitmap, an all-free one an all-free row without bitmap (+0x16
 * 0); any other row stays as it is. +0x16 of the full row (F-WR-139, V):
 * the pages' clusters in it (F-WR-117: pages go on into data containers),
 * so 0 with file data only, and 0xFFFF when they are all of it. Up to
 * 2.0.0-beta9 a row with only data got 0xFFFF, and one with pages kept its
 * bitmap; Windows reads both (F-WR-140).
 */
static int data_row_settle(struct refs_alloc *al, enum refs_atab tbl,
			   struct refs_arow *r)
{
	struct refs_arow nr;
	bool full, empty;

	if (!r->bm || !data_row(al, tbl, r))
		return 0;
	full = r->free == 0;
	empty = r->free < REFS_AROW_FREE_MAX && r->free == r->len;
	if (!full && !empty)
		return 0;
	nr = *r;
	nr.bm = NULL;
	nr.bm_len = 0;
	nr.flags = (r->flags & ~(REFS_AF_BITMAP | REFS_AF_WHOLE)) |
		   REFS_AF_WHOLE;
	nr.bmoff = 0;
	nr.free = refs_arow_free_of(r->len, full ? r->len : 0, false, full);
	if (nr.fmt == 2)
		nr.nc = empty ? 0 : r->nc < r->len ? r->nc : REFS_AROW_NC_USED;
	return row_replace(al, tbl, r, &nr);
}

static int table_bits(struct refs_alloc *al, enum refs_atab tbl, u64 lcn,
		      u32 n, bool set, bool meta)
{
	bool own = !al->txn.active;
	u64 lcn0 = lcn, delta = 0;
	u32 n0 = n, mark;
	struct refs_atable *t;
	u64 end;
	int ret = 0;

	al->why = REFS_AQ_NONE;
	if ((unsigned int)tbl >= REFS_AT_COUNT || !n ||
	    check_add_overflow(lcn, (u64)n, &end) ||
	    (al->clusters && end > al->clusters))
		return -ERANGE;
	t = &al->t[tbl];
	if (own) {
		/* a call that is its own transaction needs no snapshot */
		ret = refs_atxn_open(al, false);
		if (ret)
			return ret;
	}
	mark = refs_atxn_mark(al);
	while (n) {
		int i = refs_atable_lookup(t, lcn);
		struct refs_arow *r;
		u32 piece;

		if (i < 0) {
			/*
			 * 3.1 to 3.4: no 0x21 row = allocated (F-WR-100,
			 * F-WR-034, F-WR-130)
			 */
			bool rowless = !refs_ver_rules(al->vkey)->whole_rows &&
				       tbl == REFS_AT_MEDIUM;

			if (rowless && set) {
				ret = -EINVAL;
			} else if (rowless) {
				ret = rowless_row(al, tbl, lcn);
				if (ret == -EOPNOTSUPP)
					al->why = REFS_AQ_FREE_ROWLESS;
				if (!ret) {
					i = refs_atable_lookup(t, lcn);
					if (i < 0)
						ret = -REFS_EFSCORRUPTED;
				}
			} else {
				ret = -ENOENT;
			}
			if (ret)
				break;
		}
		r = &t->rows[i];
		if (set && !r->bm && r->free && r->len > refs_arow_bmax(r)) {
			ret = split_long_row(al, tbl, i, lcn);
			if (ret && ret != -EOPNOTSUPP)
				break;
			if (!ret) {
				i = refs_atable_lookup(t, lcn);
				r = &t->rows[i];
			}
		}
		if (!set && refs_arow_is_used(r) && tbl == REFS_AT_MEDIUM &&
		    !r->pinned && r->len > refs_arow_bmax(r)) {
			ret = split_long_row(al, tbl, i, lcn);
			if (ret == -EOPNOTSUPP)
				al->why = REFS_AQ_FREE_USED;
			if (ret)
				break;
			i = refs_atable_lookup(t, lcn);
			r = &t->rows[i];
		}
		piece = (u64)n < r->start + r->len - lcn ?
			n : (u32)(r->start + r->len - lcn);
		if (!set && refs_arow_is_used(r) && tbl == REFS_AT_MEDIUM &&
		    !r->pinned) {
			ret = used_row_expand(al, tbl, r, meta);
			if (ret)
				break;
		}
		if (set)
			ret = refs_arow_set(r, lcn, piece, meta, &al->txn);
		else
			ret = refs_arow_clear(r, lcn, piece, meta, &al->txn);
		if (ret == -EOPNOTSUPP)
			al->why = set ? REFS_AQ_LONG_ROW : REFS_AQ_FREE_USED;
		if (ret)
			break;
		ret = sum_adjust(al, tbl, piece, set, meta);
		if (ret)
			break;
		ret = data_row_settle(al, tbl, r);
		if (ret) {
			/* the bits of this piece are logged: undo them */
			delta += piece;
			break;
		}
		delta += piece;
		lcn += piece;
		n -= piece;
	}
	if (!ret && meta && tbl == REFS_AT_MEDIUM)
		ret = cont_meta(al, lcn0, n0, set);
	if (ret) {
		/*
		 * newest first: the bit changes' summary, then the rows (a
		 * split's rows leave the summary as they entered it); a summary
		 * that cannot follow poisons the allocator
		 */
		sum_unadjust(al, tbl, delta, set, meta);
		if (refs_atxn_rollback(al, mark))
			al->poisoned = true;
	}
	/* the container counters are derived from the bits */
	if (tbl == REFS_AT_MEDIUM)
		refs_alloc_cont_refresh(al, lcn0, n0);
#ifdef REFS_ALLOC_DEBUG
	if (!ret && refs_alloc_check(al, NULL)) {
		ret = -REFS_EFSCORRUPTED;
		/* the call is taken back whole */
		sum_unadjust(al, tbl, delta, set, meta);
		if (refs_atxn_rollback(al, mark))
			al->poisoned = true;
		if (meta && tbl == REFS_AT_MEDIUM)
			cont_meta(al, lcn0, n0, !set);
		if (tbl == REFS_AT_MEDIUM)
			refs_alloc_cont_refresh(al, lcn0, n0);
	}
#endif
	if (own)
		refs_alloc_commit(al);
	return ret;
}

/**
 * refs_atable_set() - allocate a run in a table, across rows when needed
 * @al: the allocator
 * @tbl: the table
 * @lcn: first cluster
 * @n: clusters
 * @meta: the clusters are metadata pages, not file data: +0x16 of the rows
 *	of format 2, the 0x21 summary's metadata count and (3.4) the
 *	container's +0x28 follow
 *
 * Without an open transaction the call is its own transaction. Either way
 * a failed call changes nothing, the summary free count included.
 *
 * Return: 0; -ERANGE outside the volume; -ENOENT in a gap; -EINVAL when a
 * cluster is already allocated (also a 3.4 range with no 0x21 row); the
 * errors of refs_arow_set().
 */
int refs_atable_set(struct refs_alloc *al, enum refs_atab tbl, u64 lcn, u32 n,
		    bool meta)
{
	return table_bits(al, tbl, lcn, n, true, meta);
}

/**
 * refs_atable_clear() - free a run in a table, across rows when needed
 * @al: the allocator
 * @tbl: the table
 * @lcn: first cluster
 * @n: clusters
 * @meta: the clusters were metadata pages, see refs_atable_set()
 *
 * Return: 0; -ERANGE; -ENOENT in a gap; -EOPNOTSUPP with refs_alloc.why set
 * for a used row without bitmap and for a 3.4 range with no 0x21 row; the
 * errors of refs_arow_clear().
 */
int refs_atable_clear(struct refs_alloc *al, enum refs_atab tbl, u64 lcn,
		      u32 n, bool meta)
{
	return table_bits(al, tbl, lcn, n, false, meta);
}

/*
 * spec 043: the all-free row without bitmap @i, a whole number of
 * containers long and aligned to them, becomes one all-free row per
 * container: flags kept (0x2), free = the container's clusters, +0x15 2,
 * +0x16 0 (F-WR-016: 0 on a row of format 2 without set bits)
 */
static int upg_cut(struct refs_alloc *al, u32 i, u64 cc)
{
	struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	struct refs_arow old = t->rows[i], piece;
	u32 np = (u32)(old.len / cc), k;
	void *n;
	int ret;

	ret = refs_atxn_reserve(&al->txn, np);
	if (ret)
		return ret;
	n = refs_alloc_grow(t->rows, &t->cap, sizeof(*t->rows), t->n + np - 1);
	if (!n)
		return -ENOMEM;
	t->rows = n;
	ret = refs_alloc_sum_row(al, REFS_AT_MEDIUM, &old, false);
	if (ret)
		return ret;
	refs_atxn_push_row(&al->txn, REFS_AU_REPLACE, &old);
	memmove(&t->rows[i + np], &t->rows[i + 1],
		(size_t)(t->n - i - 1) * sizeof(*t->rows));
	t->n += np - 1;
	for (k = 0; k < np; k++) {
		piece = old;
		piece.start = old.start + k * cc;
		piece.len = cc;
		piece.free = refs_arow_free_of(cc, 0, false, false);
		piece.fmt = 2;
		piece.nc = 0;
		t->rows[i + k] = piece;
		refs_alloc_sum_row(al, REFS_AT_MEDIUM, &piece, true);
		if (k)
			refs_atxn_push_row(&al->txn, REFS_AU_INSERT, &piece);
	}
	return 0;
}

/*
 * spec 043: container @c has no row in table 0x21 (3.4 counts it as used:
 * the log area, the ranges of tables 0x20 and 0x22): it gets an all-used
 * row without bitmap, free 0, flags 0x2, +0x15 2, +0x16 0xFFFF (F-WR-016:
 * the value of a row of format 2 without bitmap that is all used); spec
 * 048: 0 from a 3.1 source (F-WR-126, al->upg.fill_nc)
 */
static int upg_fill(struct refs_alloc *al, const struct refs_acont *c)
{
	struct refs_arow r = {
		.start = c->start, .len = c->len,
		.free = refs_arow_free_of(c->len, c->len, false, true),
		.flags = REFS_AF_WHOLE, .fmt = 2, .nc = al->upg.fill_nc,
		.table = REFS_AT_MEDIUM, .vkey = al->vkey,
	};

	return refs_atable_insert(al, REFS_AT_MEDIUM, &r);
}

/*
 * spec 043: the rows of table 0x21 inside container @c tile it exactly
 * (true), or no row touches it (*none); anything else is a layout the
 * fact does not describe
 */
static bool upg_tiles(const struct refs_alloc *al, const struct refs_acont *c,
		      bool *none)
{
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u64 end = c->start + c->len, cur = c->start;
	u32 i = refs_atable_lower(t, c->start);

	*none = i >= t->n || t->rows[i].start >= end;
	if (*none)
		return true;
	for (; i < t->n && t->rows[i].start < end; i++) {
		if (t->rows[i].start != cur ||
		    t->rows[i].start + t->rows[i].len > end)
			return false;
		cur += t->rows[i].len;
	}
	return cur == end;
}

/*
 * spec 048: a reserved row of a 3.1 to 3.3 table 0x21 (flags 0x6, all free,
 * no bitmap, F-WR-130) becomes what F-WR-126 "Table 0x21" shows for these
 * sources on Server 2022 and 2025: the same range with an all-free bitmap
 * and flags 0x5 (the reserve bit kept), format 2, +0x16 0
 */
static int upg_reserve_row(struct refs_alloc *al, struct refs_arow *nr)
{
	int ret;

	if (nr->bm || nr->len > al->cont_clusters ||
	    nr->free != refs_arow_free_of(nr->len, 0, false, false))
		return -EOPNOTSUPP;
	nr->pinned = false;
	ret = refs_arow_make_bitmap(nr);
	if (ret)
		return ret;
	nr->flags = REFS_AF_BITMAP | REFS_AF_RESERVE4;
	nr->bmoff = REFS_AROW_BMOFF_BITMAP;
	nr->free = refs_arow_free_of(nr->len, 0, true, false);
	nr->nc = 0;
	return 0;
}

bool refs_alloc_test_upg_clock;

/*
 * The metadata clusters among the @set used ones of row @r: +0x28 of its
 * container, which 3.2 to 3.4 keep and 3.1 has as 0 (F-WR-126 "Table 0x21").
 * A row that is not a whole container has no count of its own there.
 */
static u16 upg_meta(const struct refs_alloc *al, const struct refs_arow *r,
		    u64 set)
{
	u64 n = r->nc;
	u32 k;

	for (k = 0; k < al->ncont && !refs_alloc_test_upg_clock; k++)
		if (al->cont[k].start == r->start && al->cont[k].len == r->len)
			n = al->cont[k].meta;
	if (n > set)
		n = set;
	return n < REFS_AROW_NC_USED ? (u16)n : REFS_AROW_NC_USED - 1;
}

/**
 * refs_alloc_upg_rows() - table 0x21 of a 3.1 to 3.4 volume as Windows'
 *	upgrade leaves it (spec 043 G-2, G-3; spec 048 U-2, U-3)
 * @al: the allocator of a 3.1 to 3.4 volume with a transaction open, its
 *	rows as the step's other changes left them
 *
 * F-WR-126 "Table 0x21" (Server 2022 and Server 2025 from 3.4, V; the same
 * at 64 KiB): the 6 rows of 3.4 become one per container: the bitmap rows
 * and the all-free reserve rows are kept, the all-free tail row without
 * bitmap is cut into one row per container (flags 0x2, free = the
 * container's clusters), every container without a row gets an all-used
 * row (flags 0x2, free 0), and every row gets +0x15 = 2 (3.4: 1). The
 * summary does not change (no cluster changes state). Choices, not facts:
 * +0x16 of the cut rows 0 and of the added rows 0xFFFF, F-WR-016's values
 * for rows of format 2 without set bits and all used. +0x16 of a kept row is
 * its metadata clusters, as F-WR-016 asks of a writer, from the container's
 * +0x28 (upg_meta()); 3.4's own value there is no count (a clock, H), and
 * with it our writer stops as soon as more old pages are freed. From the
 * 3.1 to 3.3 layout (F-WR-126 "From 3.1, 3.2 and 3.3 sources", V on the
 * 2 GiB 4 KiB seeds): the same, the reserved rows of flags 0x6 become bitmap
 * rows 0x5 (upg_reserve_row()) and the added rows get +0x16 =
 * al->upg.fill_nc (0 from 3.1). Call it after the last bit change of table
 * 0x21 in the transaction (the settle does, refs_aupg): +0x16 of a kept row
 * counts metadata clusters from then on.
 *
 * Return: 0; -EINVAL without an open transaction, on another version or
 * without the container size; -EOPNOTSUPP for a layout the fact does not
 * describe (a long row that is used or not aligned to the containers, a
 * container its rows cover in part, a row outside every container);
 * -ENOMEM. On an error the transaction must be aborted.
 */
int refs_alloc_upg_rows(struct refs_alloc *al)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u64 cc = al->cont_clusters, covered = 0, rows = 0;
	u32 i, k;
	bool none;
	int ret;

	if (!al->txn.active || !cc || !al->ncont || !vr ||
	    (al->vkey != 4 && !vr->old))
		return -EINVAL;
	for (i = 0; i < t->n;) {
		struct refs_arow *r = &t->rows[i];

		if (r->bm || r->len <= cc ||
		    (r->flags & REFS_AF_RESERVE4)) {
			i++;
			continue;
		}
		if (!r->free || r->start % cc || r->len % cc)
			return -EOPNOTSUPP;
		k = (u32)(r->len / cc);
		ret = upg_cut(al, i, cc);
		if (ret)
			return ret;
		i += k;
	}
	for (k = 0; k < al->ncont; k++) {
		if (!upg_tiles(al, &al->cont[k], &none))
			return -EOPNOTSUPP;
		if (none) {
			ret = upg_fill(al, &al->cont[k]);
			if (ret)
				return ret;
		}
		covered += al->cont[k].len;
	}
	for (i = 0; i < t->n; i++) {
		struct refs_arow nr = t->rows[i];
		u64 set;

		rows += nr.len;
		if (nr.fmt == 2)
			continue;
		nr.fmt = 2;
		if (!nr.bm && (nr.flags & REFS_AF_RESERVE4)) {
			ret = upg_reserve_row(al, &nr);
			if (!ret)
				ret = row_replace(al, REFS_AT_MEDIUM, &t->rows[i], &nr);
			if (ret) {
				refs_free(nr.bm);
				return ret;
			}
			continue;
		}
		set = nr.bm ? nr.len - nr.free : nr.free ? 0 : nr.len;
		if (!nr.bm && !nr.free)
			nr.nc = REFS_AROW_NC_USED;
		else
			nr.nc = upg_meta(al, &nr, set);
		if (nr.bm) {
			nr.bm = refs_alloc(nr.bm_len);
			if (!nr.bm)
				return -ENOMEM;
			memcpy(nr.bm, t->rows[i].bm, nr.bm_len);
		}
		ret = row_replace(al, REFS_AT_MEDIUM, &t->rows[i], &nr);
		if (ret) {
			refs_free(nr.bm);
			return ret;
		}
	}
	/* every row lies in a container: the rows cover what the containers do */
	if (rows != covered)
		return -EOPNOTSUPP;
#ifdef REFS_ALLOC_DEBUG
	if (refs_alloc_check(al, NULL))
		return -REFS_EFSCORRUPTED;
#endif
	return 0;
}

/* Table 0x21's summary of 3.1 to 3.3 (F-WR-103, F-WR-126 U-9) */
#define UPG_SUM_WORD_OLD	0	/* 3.1, 3.2: range pairs from +0x38 */
#define UPG_SUM_WORD_33		1	/* 3.3: the zone list already there */
#define UPG_SUM_WORD_NEW	2
#define UPG_SUM_PAIRS		8	/* "up to 8 range pairs" */
#define UPG_SUM_PAIR		16	/* u64 start, u64 length in clusters */
#define UPG_ZONE_META		0x011	/* class 1, range type 2, kind 0 */
#define UPG_ZONE_DATA		0x012	/* class 2 */

/**
 * refs_alloc_upg_zones() - table 0x21's summary of a 3.1 to 3.3 volume as
 *	the upgrade leaves it (spec 048 U-9)
 * @al: the allocator of a 3.1 to 3.3 volume, its areas as loaded
 *
 * F-WR-126 "Container table and table 0x21's summary from 3.1 to 3.3",
 * "Table 0x21's summary (U-9)" (V on every pair, D for the rule; every
 * target): with word +0x00 = 0 (3.1, 3.2) the range pairs from +0x38 (u64
 * start, u64 length, up to 8) become a zone list in F-WR-096's 18-byte
 * form: per pair whose length is a non-zero multiple of the container size
 * the zone [start, start + length) of class 1 (packed 0x011), then a zone
 * of class 2 (0x012) from its end to the next pair's start (to the
 * volume's end after the last); word +0x00 becomes 2. With word 1 (3.3)
 * the list is kept and the word becomes 2. Every other byte stays (the
 * mount's own allocations change +0x10 and +0x20, which the settle writes
 * from the summary).
 *
 * Choices, not facts: the pairs end at the first all-zero pair; a pair the
 * rule does not name (a length that is no multiple of the container size,
 * a class 2 zone of length 0 or pairs out of order) refuses.
 *
 * Return: 0; -EINVAL without the area or on another version;
 * -EOPNOTSUPP for a summary the fact does not describe.
 */
int refs_alloc_upg_zones(struct refs_alloc *al)
{
	struct refs_aarea *ar = &al->area[REFS_AT_MEDIUM];
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	u64 cc = al->cont_clusters, st[UPG_SUM_PAIRS], ln[UPG_SUM_PAIRS];
	u32 n, i;
	u64 word;

	if (!vr || !vr->old || !cc || !ar->len)
		return -EINVAL;
	if (ar->len < REFS_AAREA_ZONES + UPG_SUM_PAIRS * UPG_SUM_PAIR)
		return -EOPNOTSUPP;
	word = refs_le64(ar->b);
	if (word == UPG_SUM_WORD_33 && al->vkey == 3) {
		refs_put_le64(ar->b, UPG_SUM_WORD_NEW);
		return 0;
	}
	if (word != UPG_SUM_WORD_OLD || al->vkey == 3)
		return -EOPNOTSUPP;
	for (n = 0; n < UPG_SUM_PAIRS; n++) {
		const u8 *p = ar->b + REFS_AAREA_ZONES + n * UPG_SUM_PAIR;

		st[n] = refs_le64(p);
		ln[n] = refs_le64(p + 8);
		if (!st[n] && !ln[n])
			break;
	}
	if (!n)
		return -EOPNOTSUPP;
	for (i = 0; i < n; i++) {
		u64 end = st[i] + ln[i];
		u64 next = i + 1 < n ? st[i + 1] : al->clusters;

		if (!ln[i] || ln[i] % cc || end < st[i] || next <= end)
			return -EOPNOTSUPP;
	}
	if (REFS_AAREA_ZONES + 2 * n * REFS_AZONE_SIZE > ar->len)
		return -EOPNOTSUPP;
	/* the list replaces the pairs (both read into st[] and ln[] above) */
	memset(ar->b + REFS_AAREA_ZONES, 0, n * UPG_SUM_PAIR);
	for (i = 0; i < n; i++) {
		u64 end = st[i] + ln[i];
		u64 next = i + 1 < n ? st[i + 1] : al->clusters;
		u8 *e = ar->b + REFS_AAREA_ZONES + 2 * i * REFS_AZONE_SIZE;

		refs_put_le64(e, st[i]);
		refs_put_le64(e + 8, ln[i]);
		refs_put_le16(e + 16, UPG_ZONE_META);
		refs_put_le64(e + REFS_AZONE_SIZE, end);
		refs_put_le64(e + REFS_AZONE_SIZE + 8, next - end);
		refs_put_le16(e + REFS_AZONE_SIZE + 16, UPG_ZONE_DATA);
	}
	refs_put_le64(ar->b, UPG_SUM_WORD_NEW);
	return 0;
}
