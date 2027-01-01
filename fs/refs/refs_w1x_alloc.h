/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_w1x_alloc.h - the allocator of the writer on ReFS 1.1 and 1.2 (spec
 * 057 FR-019 to FR-023, FR-051; F-WR-092, F-V1X-044, F-V1X-051).
 *
 * Three bitmap tables say what is in use: 0x0E one bit per 64 MiB range that
 * has a row in 0x0D, 0x0D one bit per 64 KiB cluster, 0x0C one bit per 16 KiB
 * block in a few short runs that format laid down. The pages of these three
 * tables lie in the runs and nowhere else; the pages of every other table lie
 * in clusters that table owns (refs_w1x_own.h).
 *
 * Units: blocks of 16 KiB for pages, clusters of 64 KiB for file data, as
 * struct refs_walloc_place has them on 1.x. Everything that converts between
 * the two is in this file's code.
 */
#ifndef REFS_W1X_ALLOC_H
#define REFS_W1X_ALLOC_H

#include "refs_alloc.h"
#include "refs_w1x_own.h"
#include "refs_walloc.h"

/*
 * Clusters that stay clear of file data, and are not free for statfs. Windows
 * holds back 2,128 to 2,137 and 6,627 to 6,630 of them (F-V1X-058); the fact
 * gives these two rounded figures (H). Which one a size between the two seen
 * on 1.2 has is not known: our choice is the larger one for every volume of
 * 1.2 above the smaller size, and the smaller one below it
 */
#define REFS_W1X_KEEP		2140
#define REFS_W1X_KEEP_LARGE	6640
#define REFS_W1X_KEEP_SMALL_MAX	11264	/* clusters: 704 MiB */
/*
 * Clear clusters a new name must find (our choice): the 64 pages the drivers
 * allow a change (037 FR-015), counted from zero, so out of what Windows
 * holds back when nothing else is left
 */
#define REFS_W1X_NAME_ROOM	64

/**
 * enum refs_w1x_tab - the three tables, in the order of global roots 1 to 3
 * @REFS_W1X_0E: table 0x0E, a bit per 64 MiB range (F-V1X-010)
 * @REFS_W1X_0D: table 0x0D, a bit per cluster
 * @REFS_W1X_0C: table 0x0C, a bit per block of the runs
 * @REFS_W1X_TABS: their number
 */
enum refs_w1x_tab {
	REFS_W1X_0E,
	REFS_W1X_0D,
	REFS_W1X_0C,
	REFS_W1X_TABS
};

/**
 * struct refs_w1x_arow - one row of an allocator table
 * @start: first block
 * @bits: bits of the bitmap; the row covers @bits << the table's shift blocks
 * @clear: clear bits (+0x1C)
 * @w28: +0x28, who asked for the row (F-V1X-044): 0 in the rows of format,
 *	0xFFFD in the rows added to table 0x0D later; any value is taken and
 *	kept
 * @dirty: the bitmap differs from the row on disk
 * @added: not on disk yet
 * @bm: the bitmap, owned: bit k of byte i is bit 8i + k, set for in use
 */
struct refs_w1x_arow {
	u64 start;
	u32 bits;
	u32 clear;
	u64 w28;
	bool dirty;
	bool added;
	u8 *bm;
};

/**
 * struct refs_w1x_atab - one allocator table
 * @rows: its rows, by start
 * @n: rows
 * @cap: room in @rows
 */
struct refs_w1x_atab {
	struct refs_w1x_arow *rows;
	u32 n;
	u32 cap;
};

struct refs_w1x_undo;
struct refs_volume;
struct refs_wtx;

/**
 * struct refs_w1x_alloc - the allocator of one 1.x volume
 * @nblocks: blocks of the volume, a multiple of 4096 (F-V1X-030)
 * @tab: the three tables
 * @free: free clusters: clear bits of table 0x0D and the ranges without a
 *	row, held ones included (FR-023)
 * @hold: blocks that were freed and may not be used yet, tagged with @seq
 * @seq: the checkpoint the changes made now go into; starts at 1
 * @dseq: the newest checkpoint that is flushed
 * @log: the changes since the last checkpoint, for refs_w1x_alloc_undo()
 * @nlog: entries used
 * @logcap: entries allocated
 * @pages: pages of the three tables: what a commit can need of the runs
 * @keep: clusters file data leaves clear: what Windows holds back or the
 *	writer's margin, the larger one
 * @keep_open: the running change may use them (it gives space back)
 * @dev: flushed before the first take, then NULL: the checkpoint that was
 *	found newest may not be on the medium yet, and what it freed is still
 *	used by the older one (FR-020)
 * @twin: of a volume that was not shut down cleanly: the checkpoint found
 *	newest as a block for the other slot, written right after that flush,
 *	then NULL (refs_w1x_alloc_twin())
 * @twin_at: that slot, in bytes
 * @nadded: rows of table 0x0D that are not on disk yet
 * @damaged: the allocator marks a used cluster free (FR-051): no change may
 *	begin any more; those made before can be committed
 * @poisoned: the state cannot be trusted; every change fails
 */
struct refs_w1x_alloc {
	u64 nblocks;
	struct refs_w1x_atab tab[REFS_W1X_TABS];
	u64 free;
	struct refs_hold hold;
	u64 seq;
	u64 dseq;
	struct refs_w1x_undo *log;
	u32 nlog;
	u32 logcap;
	u32 pages;
	u64 keep;
	bool keep_open;
	struct refs_dev *dev;
	u8 *twin;
	u64 twin_at;
	u32 nadded;
	bool damaged;
	bool poisoned;
};

/**
 * struct refs_w1x_mend - loading damaged tables for a repair (spec 058)
 * @fix: called with all rows read and nothing compared yet; may change the
 *	bitmaps, with the row's @clear and @dirty
 * @ctx: for @fix
 * @words: a row whose words do not fit its bitmap is written again; without
 *	it the row is taken as its bitmap says and stays as it is
 */
struct refs_w1x_mend {
	int (*fix)(void *ctx, struct refs_w1x_alloc *a);
	void *ctx;
	bool words;
};

int refs_w1x_alloc_load(struct refs_w1x_alloc *a, const struct refs_volume *vol);
int refs_w1x_alloc_load_mend(struct refs_w1x_alloc *a,
			     const struct refs_volume *vol,
			     const struct refs_w1x_mend *m);
int refs_w1x_alloc_twin(struct refs_w1x_alloc *a, const struct refs_volume *vol);
void refs_w1x_alloc_release(struct refs_w1x_alloc *a);
u32 refs_w1x_arow_size(const struct refs_w1x_arow *r);
int refs_w1x_arow_encode(enum refs_w1x_tab t, const struct refs_w1x_arow *r,
			 u8 *out, u32 outmax);
void refs_w1x_run_room(const struct refs_w1x_alloc *a, u32 *now, u32 *held);

int refs_w1x_data_check(const struct refs_w1x_alloc *a, u64 cluster, u64 n);
int refs_w1x_data_take(struct refs_w1x_alloc *a, u32 min, u32 want,
		       u64 *cluster, u32 *got);
int refs_w1x_data_free(struct refs_w1x_alloc *a, u64 cluster, u32 n);
int refs_w1x_run_take(struct refs_w1x_alloc *a, u64 *block);
int refs_w1x_run_free(struct refs_w1x_alloc *a, u64 block);
bool refs_w1x_held(const struct refs_w1x_alloc *a, u64 block, u32 n);
int refs_w1x_hold(struct refs_w1x_alloc *a, u64 block, u32 n);

void refs_w1x_set_keep(struct refs_w1x_alloc *a, u8 vkey, u64 margin);
u64 refs_w1x_free_data(const struct refs_w1x_alloc *a);
u64 refs_w1x_free_pages(const struct refs_w1x_alloc *a);
int refs_w1x_commit_room(const struct refs_w1x_alloc *a);
int refs_w1x_range_room(const struct refs_w1x_alloc *a, u64 n);

/* The transaction's view; its context is the struct refs_w1x_alloc */
extern const struct refs_walloc_ops refs_w1x_walloc_ops;
int refs_w1x_settle(struct refs_w1x_alloc *a, struct refs_wtx *tx);

u32 refs_w1x_alloc_mark(const struct refs_w1x_alloc *a);
void refs_w1x_alloc_undo(struct refs_w1x_alloc *a, u32 mark);
void refs_w1x_alloc_checkpointed(struct refs_w1x_alloc *a);
void refs_w1x_alloc_durable(struct refs_w1x_alloc *a);

#endif /* REFS_W1X_ALLOC_H */
