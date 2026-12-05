/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wfix.h - test-only fixture of the write core tests (spec 030 parts D
 * to F): a writable synthetic volume of the builder (all 13 global roots,
 * three objects, clean checkpoints with a log position), an allocator that
 * implements the interface of refs_walloc.h with the hold rule of spec 031
 * on a few free ranges, and the standard test transactions. Invented data.
 */
#ifndef REFS_TEST_WFIX_H
#define REFS_TEST_WFIX_H

#include <kunit/test.h>

#include "../refs_obj.h"
#include "../refs_wtx.h"
#include "refs_build.h"

#define WFX_MAXC	256
#define WFX_HOLDS	128
#define WFX_LOG_POS	0x1000	/* log position of both builder checkpoints */

/**
 * struct wfx_state - what abort restores
 * @used: one byte per real cluster: handed out
 * @held: runs freed and not yet reusable
 * @nheld: their number
 * @seq: durable() calls so far (031: its own sequence, not the clock)
 */
struct wfx_state {
	u8 used[WFX_MAXC];
	struct {
		u64 lcn;
		u32 n;
		u64 seq;
	} held[WFX_HOLDS];
	u32 nheld;
	u64 seq;
};

/**
 * struct wfx_alloc - the fixture's allocator
 * @start: first real LCN of each free range
 * @end: first LCN past it
 * @vdelta: virtual = real + @vdelta inside it
 * @nar: ranges
 * @cur: the state now
 * @snap: the state when the open transaction started (wfx_alloc_mark())
 * @mine: handed out in the open transaction (goes back at once when freed)
 * @ntake: take calls
 * @nfree: free_at calls
 * @nsettle: settle calls
 * @ndurable: durable calls
 * @naborts: abort calls
 * @nckpted: checkpointed calls
 * @npoison: poison calls; status refuses (-EIO) once there was one
 * @fail_take: take fails with -ENOSPC from this call on (0 = never)
 * @durable_clock: the clock of the last durable call
 */
struct wfx_alloc {
	u64 start[3];
	u64 end[3];
	u64 vdelta[3];
	u32 nar;
	struct wfx_state cur;
	struct wfx_state snap;
	u8 mine[WFX_MAXC];
	u32 ntake;
	u32 nfree;
	u32 nsettle;
	u32 ndurable;
	u32 naborts;
	u32 nckpted;
	u32 npoison;
	u32 fail_take;
	u64 durable_clock;
};

/**
 * struct wfx - a volume under test
 * @test: the running case
 * @bp: the builder layout
 * @img: the image as built, kept for replays
 * @isz: its size
 * @mem: the writable memory device
 * @dev: what the core writes through (@mem, or a wrapper set by the test)
 * @vol: the volume opened on @dev
 * @al: the allocator
 * @tx: the transaction handle
 * @opts: options passed to refs_wtx_begin()
 * @nosync: wfx_tx_standard() commits without the flush after the checkpoint
 */
struct wfx {
	struct kunit *test;
	struct refs_bparams bp;
	u8 *img;
	size_t isz;
	struct refs_dev *mem;
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct wfx_alloc al;
	struct refs_wtx tx;
	struct refs_wtx_opts opts;
	bool nosync;
};

extern const struct refs_walloc_ops wfx_alloc_ops;

struct wfx *wfx_make(struct kunit *test, int layout);
void wfx_mem(struct wfx *w);
void wfx_open(struct wfx *w);
void wfx_close(struct wfx *w);
void wfx_free(struct wfx *w);
void wfx_alloc_init(struct wfx *w);
void wfx_alloc_mark(struct wfx_alloc *al);
int wfx_next(struct wfx *w);
bool wfx_free_at(const struct wfx *w, u64 lcn);

int wfx_begin(struct wfx *w);
void wfx_touch_root(struct wfx *w, unsigned int idx);
void wfx_touch_required(struct wfx *w);
void wfx_tbl_of_obj(u64 id, struct refs_wtx_tbl *tbl);
void wfx_obj_path(struct wfx *w, u64 id, u64 key_id, struct refs_object *o,
		  struct refs_tree_step *steps, u32 *depth);
void wfx_add_rows(struct wfx *w, u64 obj_id, const u64 *ids, u32 n);
void wfx_split(struct wfx *w, const struct refs_wtx_tbl *tbl,
	       const struct refs_pageref *root, struct refs_pageref *nroot);
void wfx_split_obj(struct wfx *w, u64 obj_id);
void wfx_tx_standard(struct wfx *w, int variant);
int wfx_tx_standard_ret(struct wfx *w, int variant);
u32 wfx_obj_rows(struct wfx *w, u64 obj_id);
void wfx_check_trees(struct wfx *w, u32 strict_roots, u64 obj_a, u64 obj_b);
void wfx_read_all(struct wfx *w, u8 *out);
int wfx_walk(struct refs_volume *vol, u64 obj, u32 *rows);

/* The standard transactions (variants of wfx_tx_standard()) */
#define WFX_TX_ROWS	0	/* rows into a leaf */
#define WFX_TX_SPLIT	1	/* a root leaf split to two levels */
#define WFX_TX_OBJ	2	/* an object table row only */

#endif /* REFS_TEST_WFIX_H */
