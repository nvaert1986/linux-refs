// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_fixed.c - the fixed set of a clean volume (spec 031 T026):
 * the clusters that are allocated besides pages and file data (F-WR-033,
 * F-WR-034, F-WR-008): clusters 0 to 0x23, the 0x22 row at 0x24, the two
 * checkpoint pages, the log control blocks and the last four clusters.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. Pure: the caller reads the volume, this file only computes.
 *
 * Choices that are not format facts:
 *  - the control block run is REFS_FIXED_CTL_BYTES / cluster size clusters,
 *    at least 1, from the first control block, and one cluster at the
 *    second (H beyond 4 KiB and 64 KiB, F-WR-033); the union of the parts
 *    is what counts, so a run that covers the second block adds nothing;
 *  - a part that is not wholly inside the volume refuses the volume;
 *  - "dual" is read from the bits of the 0x22 row at 0x24, never from the
 *    version (F-WR-033: the 3.7 pages can leave the area later).
 */
#include "refs_alloc.h"
#include "refs_shim.h"
#include "refs_util.h"

static bool part_ok(u64 start, u64 len, u64 clusters)
{
	return len && start < clusters && len <= clusters - start;
}

/**
 * refs_fixed_build() - compute the fixed set
 * @f: the result, overwritten
 * @in: the volume's fields
 *
 * Return: 0; -EINVAL for a volume too small or fields of 0;
 * -REFS_EFSCORRUPTED when a part lies outside the volume.
 */
int refs_fixed_build(struct refs_fixed *f, const struct refs_fixed_in *in)
{
	struct refs_arun tmp[REFS_FP_COUNT];
	u32 n = 0, i, k;
	u64 run;

	memset(f, 0, sizeof(*f));
	if (!in->cluster_size || !in->cpp ||
	    in->clusters < REFS_FIXED_LOW + REFS_FIXED_TAIL)
		return -EINVAL;
	f->part[REFS_FP_LOW].len = REFS_FIXED_LOW;
	if (in->t22) {
		int r = refs_atable_lookup(in->t22, REFS_FIXED_LOW);

		if (r >= 0 && in->t22->rows[r].start == REFS_FIXED_LOW) {
			const struct refs_arow *row = &in->t22->rows[r];

			f->part[REFS_FP_AREA24].start = REFS_FIXED_LOW;
			f->part[REFS_FP_AREA24].len = row->len;
			f->dual = refs_arow_set_bits(row) != 0;
		}
	}
	for (i = 0; i < 2; i++) {
		f->part[REFS_FP_CKPT0 + i].start = in->ckpt[i];
		f->part[REFS_FP_CKPT0 + i].len = in->cpp;
	}
	if (in->have_log) {
		if (in->log_start >= in->log_end || in->log_end > in->clusters)
			return -REFS_EFSCORRUPTED;
		f->have_log = true;
		f->log_start = in->log_start;
		f->log_end = in->log_end;
		run = REFS_FIXED_CTL_BYTES / in->cluster_size;
		if (!run)
			run = 1;
		f->part[REFS_FP_CTL0].start = in->ctl[0];
		f->part[REFS_FP_CTL0].len = run;
		f->part[REFS_FP_CTL1].start = in->ctl[1];
		f->part[REFS_FP_CTL1].len = 1;
	}
	f->part[REFS_FP_TAIL].start = in->clusters - REFS_FIXED_TAIL;
	f->part[REFS_FP_TAIL].len = REFS_FIXED_TAIL;

	for (i = 0; i < REFS_FP_COUNT; i++) {
		struct refs_arun p = f->part[i];

		if (!p.len)
			continue;
		if (!part_ok(p.start, p.len, in->clusters))
			return -REFS_EFSCORRUPTED;
		/* insertion sort by start */
		for (k = n; k && tmp[k - 1].start > p.start; k--)
			tmp[k] = tmp[k - 1];
		tmp[k] = p;
		n++;
	}
	for (i = 0; i < n; i++) {
		struct refs_arun *last = f->nrun ? &f->run[f->nrun - 1] : NULL;

		if (last && tmp[i].start <= last->start + last->len) {
			u64 e = tmp[i].start + tmp[i].len;

			if (e > last->start + last->len)
				last->len = e - last->start;
			continue;
		}
		f->run[f->nrun++] = tmp[i];
	}
	return 0;
}

/**
 * refs_fixed_clusters() - the clusters of the fixed set
 * @f: from refs_fixed_build()
 *
 * The union of the parts, without the 0x24 area when it holds live pages of
 * the container table (@dual): the totals of F-WR-033 (64, 52, 47, 44).
 *
 * Return: clusters.
 */
u64 refs_fixed_clusters(const struct refs_fixed *f)
{
	u64 c = 0;
	u32 i;

	for (i = 0; i < f->nrun; i++)
		c += f->run[i].len;
	if (f->dual)
		c -= f->part[REFS_FP_AREA24].len;
	return c;
}

/**
 * refs_fixed_overlaps() - does a run touch the fixed set
 * @f: the fixed set
 * @lcn: first cluster
 * @n: clusters
 * @end: the first overlapping run's end cluster, or NULL
 *
 * Return: true when any cluster of the run is in the fixed set.
 */
bool refs_fixed_overlaps(const struct refs_fixed *f, u64 lcn, u64 n, u64 *end)
{
	u32 i;

	for (i = 0; i < f->nrun; i++) {
		if (f->run[i].start < lcn + n &&
		    lcn < f->run[i].start + f->run[i].len) {
			if (end)
				*end = f->run[i].start + f->run[i].len;
			return true;
		}
	}
	return false;
}

/**
 * refs_fixed_marked() - the clusters of the fixed set that have a bit set
 * @al: the allocator with its fixed set and tables
 *
 * A part that lies in a range table 0x21 has no bitmap for (a used row, or
 * on 3.4 no row) has no bit to count (F-WR-034): the totals of F-WR-033
 * (64, 52, 47, 44) drop to 60 and 56 on the 10 GiB images. The 0x24 area
 * is left out when it holds live pages of the container table (dual).
 *
 * Return: clusters.
 */
u64 refs_fixed_marked(const struct refs_alloc *al)
{
	const struct refs_fixed *f = &al->fixed;
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u64 marked = 0, c;
	u32 i;

	for (i = 0; i < f->nrun; i++) {
		for (c = f->run[i].start; c < f->run[i].start + f->run[i].len;
		     c++) {
			int r = refs_atable_lookup(t, c);
			u64 b;

			if (r < 0 || !t->rows[r].bm)
				continue;
			if (f->dual &&
			    c >= f->part[REFS_FP_AREA24].start &&
			    c < f->part[REFS_FP_AREA24].start +
				f->part[REFS_FP_AREA24].len)
				continue;
			b = c - t->rows[r].start;
			if (t->rows[r].bm[b >> 3] & (1u << (b & 7)))
				marked++;
		}
	}
	return marked;
}
