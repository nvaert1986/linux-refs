// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_hold.c - the hold list of the allocator (spec 031 T020): runs
 * of clusters that are free in the bitmap but stay unavailable for
 * allocation until the checkpoint after the one that freed them is durable
 * (F-WR-021, F-WR-051). The list lives in memory only; nothing on disk
 * records it (H, inferred from what Windows does).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. Pure: no I/O, no allocation beyond the list itself.
 *
 * Choices that are not format facts:
 *  - runs of the same sequence that touch are merged, runs of different
 *    sequences never are, so a release by sequence needs no splitting;
 *  - an insert that overlaps a held run is refused: a held cluster has its
 *    bit clear, so a second free of it cannot happen on a sound volume;
 *  - a removal that would need a slot the list does not have keeps the run
 *    whole (more held, never less).
 */
#include "refs_alloc.h"
#include "refs_shim.h"
#include "refs_util.h"

/* First run that ends above @lcn; @h->n when none does */
static u32 hold_lower(const struct refs_hold *h, u64 lcn)
{
	u32 lo = 0, hi = h->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (h->runs[mid].start + h->runs[mid].len > lcn)
			hi = mid;
		else
			lo = mid + 1;
	}
	return lo;
}

/**
 * refs_hold_reserve() - make room for more runs
 * @h: the list
 * @more: runs about to be added
 *
 * A caller reserves before it changes anything, so that the insert after
 * its other steps cannot fail.
 *
 * Return: 0 or -ENOMEM.
 */
int refs_hold_reserve(struct refs_hold *h, u32 more)
{
	void *n;

	if (more > U32_MAX - h->n)
		return -ENOMEM;
	n = refs_alloc_grow(h->runs, &h->cap, sizeof(*h->runs), h->n + more);
	if (!n)
		return -ENOMEM;
	h->runs = n;
	return 0;
}

/**
 * refs_hold_count() - the held clusters inside a range
 * @h: the list
 * @start: first cluster of the range
 * @len: its clusters
 *
 * Return: how many clusters of [@start, @start + @len) are held.
 */
u64 refs_hold_count(const struct refs_hold *h, u64 start, u64 len)
{
	u64 end = start + len, held = 0;
	u32 i;

	for (i = hold_lower(h, start); i < h->n && h->runs[i].start < end; i++) {
		u64 lo = h->runs[i].start > start ? h->runs[i].start : start;
		u64 hi = h->runs[i].start + h->runs[i].len < end ?
			 h->runs[i].start + h->runs[i].len : end;

		held += hi - lo;
	}
	return held;
}

/**
 * refs_hold_insert() - hold a run
 * @h: the list
 * @start: first cluster
 * @len: clusters, at least 1
 * @seq: the tag: the checkpoint whose transaction freed them (released
 *	once the checkpoint after it is durable)
 *
 * Merges with a neighbour of the same @seq that touches the run. With room
 * reserved by refs_hold_reserve() this cannot fail for -ENOMEM.
 *
 * Return: 0; -EINVAL for an empty or overflowing run; -EEXIST when it
 * overlaps a held run; -ENOMEM.
 */
int refs_hold_insert(struct refs_hold *h, u64 start, u64 len, u64 seq)
{
	struct refs_hold_run *prev = NULL, *next = NULL;
	u64 end;
	u32 i;
	int ret;

	if (!len || check_add_overflow(start, len, &end))
		return -EINVAL;
	i = hold_lower(h, start);
	if (i < h->n && h->runs[i].start < end)
		return -EEXIST;
	if (i && h->runs[i - 1].start + h->runs[i - 1].len == start &&
	    h->runs[i - 1].seq == seq)
		prev = &h->runs[i - 1];
	if (i < h->n && h->runs[i].start == end && h->runs[i].seq == seq)
		next = &h->runs[i];
	if (prev && next) {
		prev->len += len + next->len;
		memmove(next, next + 1, (size_t)(h->n - i - 1) * sizeof(*next));
		h->n--;
		memset(&h->runs[h->n], 0, sizeof(*h->runs));
		h->total += len;
		return 0;
	}
	if (prev) {
		prev->len += len;
		h->total += len;
		return 0;
	}
	if (next) {
		next->start = start;
		next->len += len;
		h->total += len;
		return 0;
	}
	ret = refs_hold_reserve(h, 1);
	if (ret)
		return ret;
	memmove(&h->runs[i + 1], &h->runs[i],
		(size_t)(h->n - i) * sizeof(*h->runs));
	h->runs[i].start = start;
	h->runs[i].len = len;
	h->runs[i].seq = seq;
	h->n++;
	h->total += len;
	return 0;
}

/**
 * refs_hold_remove() - take a range off the hold list
 * @h: the list
 * @start: first cluster
 * @len: clusters
 *
 * Trims or splits the runs the range touches; clusters of the range that
 * are not held are ignored. Undoing an insert (newest first) always has the
 * slot a split needs; a split that finds none leaves the run held.
 */
void refs_hold_remove(struct refs_hold *h, u64 start, u64 len)
{
	u64 end = start + len;
	u32 i = hold_lower(h, start);

	while (i < h->n && h->runs[i].start < end) {
		struct refs_hold_run *r = &h->runs[i];
		u64 rend = r->start + r->len;

		if (r->start >= start && rend <= end) {
			/* the run lies inside the range: gone */
			h->total -= r->len;
			memmove(r, r + 1, (size_t)(h->n - i - 1) * sizeof(*r));
			h->n--;
			memset(&h->runs[h->n], 0, sizeof(*h->runs));
			continue;
		}
		if (r->start < start && rend > end) {
			/* the range lies inside the run: split it */
			if (h->n == h->cap)
				return;
			memmove(r + 2, r + 1,
				(size_t)(h->n - i - 1) * sizeof(*r));
			r[1].start = end;
			r[1].len = rend - end;
			r[1].seq = r->seq;
			h->total -= len;
			r->len = start - r->start;
			h->n++;
			return;
		}
		if (r->start < start) {
			h->total -= rend - start;
			r->len = start - r->start;
		} else {
			h->total -= end - r->start;
			r->len = rend - end;
			r->start = end;
		}
		i++;
	}
}

/**
 * refs_hold_overlaps() - does a run touch the hold list
 * @h: the list
 * @lcn: first cluster
 * @n: clusters
 * @end: the first held run's end cluster when there is an overlap, or NULL
 *
 * Return: true when any cluster of the run is held.
 */
bool refs_hold_overlaps(const struct refs_hold *h, u64 lcn, u64 n, u64 *end)
{
	u32 i = hold_lower(h, lcn);

	if (i < h->n && h->runs[i].start < lcn + n) {
		if (end)
			*end = h->runs[i].start + h->runs[i].len;
		return true;
	}
	return false;
}

/**
 * refs_hold_release() - drop the runs of a sequence and the earlier ones
 * @h: the list
 * @seq: the highest sequence to release
 *
 * Return: the clusters released.
 */
u64 refs_hold_release(struct refs_hold *h, u64 seq)
{
	u64 freed = 0;
	u32 i, o = 0;

	for (i = 0; i < h->n; i++) {
		if (h->runs[i].seq <= seq) {
			freed += h->runs[i].len;
			continue;
		}
		if (o != i)
			h->runs[o] = h->runs[i];
		o++;
	}
	if (o != h->n)
		memset(&h->runs[o], 0, (size_t)(h->n - o) * sizeof(*h->runs));
	h->n = o;
	h->total -= freed;
	return freed;
}

/**
 * refs_hold_clusters() - the clusters on the hold list
 * @h: the list
 *
 * Kept as a running sum, so it costs nothing per call.
 *
 * Return: their number.
 */
u64 refs_hold_clusters(const struct refs_hold *h)
{
	return h->total;
}
