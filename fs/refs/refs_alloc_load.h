/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_alloc_load.h - opening the allocator on a volume (spec 031 T023,
 * T028, T029). Separate from refs_alloc.h because it needs the open volume.
 */
#ifndef REFS_ALLOC_LOAD_H
#define REFS_ALLOC_LOAD_H

#include "refs_alloc.h"
#include "refs_volume.h"

/*
 * Rows one table may hold beyond the volume's containers; more is -EFBIG.
 * Table 0x21 has at most one row per container (a long all-free row only
 * lowers the count, its split gives one row per container, F-WR-034,
 * F-WR-100); the largest volumes measured have 61439 containers (F-WR-111
 * table) and a larger volume has more: the bound is the container count
 * plus this slack, which covers tables 0x20 and 0x22, whose rows are finer
 * but lie in the few containers those tables own. A corrupt table cannot
 * make the walk hold more rows than that.
 */
#define REFS_AOPEN_MAX_ROWS	65536

/*
 * A volume without a Logfile Information table (synthetic test images):
 * the log parts of the fixed set and the log class are left out. The
 * caller must not write to such a volume.
 */
#define REFS_AOPEN_NO_LOG	0x1

/**
 * struct refs_aopen_opts - options of refs_alloc_open()
 * @flags: REFS_AOPEN_*
 * @max_rows: rows one table may hold before -EFBIG; 0 for the volume's
 *	container count plus REFS_AOPEN_MAX_ROWS (a lower value is for tests)
 * @nc: the wrong +0x16 rows an earlier open of this mount found and no
 *	commit has written yet; the allocator takes the list over
 *	(refs_alloc_release() frees it), or NULL
 * @row: fsck.refs only: called for every row before it is decoded, may put
 *	a corrected copy of the value in its place; the summaries are then
 *	counted from the rows instead of read. NULL: rows and summaries as
 *	they are on disk
 * @row_ctx: for @row
 * @skip: fsck.refs only: IDs of bad tables it builds again; their pages in
 *	the older checkpoint are not held (as bad there, F-WR-021)
 * @nskip: their number
 */
struct refs_aopen_opts {
	unsigned int flags;
	u32 max_rows;
	struct refs_ancfix *nc;
	int (*row)(void *ctx, enum refs_atab tbl, struct refs_row *row);
	void *row_ctx;
	const u64 *skip;
	u32 nskip;
};

int refs_alloc_open(struct refs_volume *vol, const struct refs_aopen_opts *o,
		    struct refs_alloc *al);

/*
 * Test build only (spec 056 FR-012 test): take the older checkpoint as
 * if it were the newest's copy, so that the hold is empty. This writer
 * never leaves a clean volume whose older checkpoint misses a directory
 * page the newest one has; the per-operation refusals are tested on such
 * a volume through this switch. Never set in the kernel or in the tools
 * that are installed.
 */
extern bool refs_alloc_test_no_hold;

#endif /* REFS_ALLOC_LOAD_H */
