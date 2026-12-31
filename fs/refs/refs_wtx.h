/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wtx.h - the write transaction (spec 030 block D): the pages a change
 * rewrites, kept in memory until the commit (refs_wcommit.c), the new root
 * references, the places taken and freed, and the state of the handle.
 *
 * How a caller (the tree writer of spec 032, the object code of 033, the
 * allocator's settle of 031) uses it:
 *  - a changed page is a refs_wnode handed to refs_wtx_put() with the
 *    reference of the page it replaces (NULL for a new page); the call
 *    takes a place from the allocator and returns a provisional reference:
 *    the new LCNs with a zero digest, which goes into the parent's row (or
 *    refs_wtx_set_root(), or an object table row) like a real one;
 *  - the digests are filled in at the commit, bottom up, when the pages are
 *    sealed: every inner row, every registered row slot and every root that
 *    names a page of the transaction gets the final reference;
 *  - a page put twice (key: the old reference) is one entry, one place and
 *    one write (FR-007);
 *  - an error that is more than a refused argument (no space, no memory, a
 *    device error) makes the handle TX_FAILED, which is final: a half-made
 *    change must never commit; only refs_wtx_abort() and refs_wtx_release()
 *    work after it;
 *  - the writer of 2.1 (specs 034 to 038) poisons the handle with
 *    refs_wtx_poison() on any error after an operation's first change: the
 *    open transaction is dropped, the handle and the allocator refuse every
 *    later change with -EIO, and no clean checkpoint is written any more;
 *  - at a clean unmount (and a freeze) refs_wtx_dismount() writes the two
 *    checkpoints with the clean payload, each flushed (F-WR-010).
 */
#ifndef REFS_WTX_H
#define REFS_WTX_H

#include "refs_cont.h"
#include "refs_wckpt.h"
#include "refs_wnode.h"
#include "refs_walloc.h"

/* The caller formats a new volume (mkfs): 64 KiB on 3.4 and 3.7 is allowed */
#define REFS_WTX_FORMAT		0x1
/*
 * The caller goes on with its own read-write session after reopening the
 * volume (specs 037, 038): the newest checkpoint may be the payload-less
 * one this session committed (see struct refs_wtx_opts @session_clock)
 */
#define REFS_WTX_SESSION	0x2
/*
 * A log replay (spec 041 FR-030, FR-034): the base may be the volume's
 * payload-less newest checkpoint, whatever its clock; the commit writes
 * the discard checkpoint into the base's own slot (the step 1 copy of the
 * base is in the other one, F-WR-062), with @log_pos of struct
 * refs_wtx_opts and the base's allocator clock (F-WR-062 step 4), also
 * when nothing changed (an empty window, FR-038). The device is the
 * replay's overlay (refs_rovl.c), never the volume
 */
#define REFS_WTX_REPLAY		0x4

/**
 * enum refs_wtx_state - state of a transaction handle
 * @REFS_WTX_NONE: not begun, begin failed, or released: no call but
 *	refs_wtx_begin() and refs_wtx_release() works (the zero value, so a
 *	zeroed handle is never open)
 * @REFS_WTX_OPEN: changes may be put; the commit may run
 * @REFS_WTX_COMMITTED: the checkpoint was written; refs_wtx_next() starts
 *	the next transaction
 * @REFS_WTX_FAILED: final (see above)
 * @REFS_WTX_ABORTED: the dirty set was dropped and the allocator told
 */
enum refs_wtx_state {
	REFS_WTX_NONE,
	REFS_WTX_OPEN,
	REFS_WTX_COMMITTED,
	REFS_WTX_FAILED,
	REFS_WTX_ABORTED,
};

/**
 * struct refs_wtx_tbl - a table as the transaction needs to know it
 * @table_id: table ID (F-BTREE-008)
 * @schema: schema ID (F-BTREE-020)
 * @cmp: key order, NULL when no row is searched by key
 * @cmp_ctx: its context
 */
struct refs_wtx_tbl {
	u64 table_id;
	u32 schema;
	refs_key_cmp cmp;
	const void *cmp_ctx;
};

/**
 * struct refs_wtx_opts - what the caller chooses
 * @flags: REFS_WTX_*
 * @payload: payload of the checkpoints this handle writes
 * @log_floor: the log control area's LSN, 0 when not read (F-WR-003)
 * @ctl: called between the flush and the checkpoint write, with the
 *	previous checkpoint's log position: the slot for the log control
 *	block of the interval (F-WR-040 rule 2); NULL in 2.0 on existing
 *	volumes; an error fails the commit before the checkpoint is written
 * @ctl_ctx: its context
 * @roots_extra: roots outside F-WR-022's table this handle may set: the
 *	schema table pair (roots 3 and 9) for refs-upgrade's schema rows
 *	(spec 043 block E), root 6 for the log replay's block clone counts
 *	(spec 041, F-WR-046); 0 for every other writer
 * @ckpt: builds the commit's checkpoint instead of refs_wckpt_build(), for
 *	refs-upgrade's form change (refs_wckpt_convert()); NULL for every other
 *	writer. A commit with it must be @sync; the handle is done afterwards
 *	(its base is not advanced; refs_wtx_next() refuses): release it
 * @ckpt_ctx: its context
 * @session_clock: with REFS_WTX_SESSION, the clock of the last checkpoint
 *	this session committed. Every checkpoint written while a volume is
 *	mounted carries no payload (F-CKPT-048, F-WR-007), so after the
 *	session's first commit the newest checkpoint reads as not clean; it
 *	is accepted only when its clock is exactly this one (the session's
 *	own, needing no replay: F-WR-002, F-WR-010). Any other unclean
 *	volume stays refused.
 * @log_pos: with REFS_WTX_REPLAY, the log position of the checkpoint (the
 *	discard position, FR-034): above the base's. Without it, 0 (the
 *	position is kept, F-WR-003), or for the test tools only the position
 *	of a new log whose control blocks @ctl writes (struct refs_wsess
 *	@test_ctl, Q-119): above the base's, written by the handle's first
 *	checkpoint and kept from then on
 */
struct refs_wtx_opts {
	unsigned int flags;
	enum refs_wckpt_payload payload;
	u64 log_floor;
	int (*ctl)(void *ctx, u64 lsn);
	void *ctl_ctx;
	u32 roots_extra;
	int (*ckpt)(void *ctx, const struct refs_wtx *tx, u8 *out);
	void *ckpt_ctx;
	u64 session_clock;
	u64 log_pos;
};

/**
 * struct refs_wfreed - an old place the transaction handed to the allocator
 * @kind: what it was for
 * @lcn: real start cluster
 * @n: clusters
 */
struct refs_wfreed {
	enum refs_walloc_kind kind;
	u64 lcn;
	u32 n;
};

struct refs_wdirty;
struct refs_wfix;
struct refs_wtx_own;

/**
 * struct refs_wtx - a write transaction
 * @pc: readers' context: device, geometry, volume value, cache; not owned
 * @cmap: container map, virtual to real; not owned
 * @sb: the chosen superblock (checkpoint slots)
 * @al: the allocator (031) and its context
 * @al_ctx: context of @al
 * @opts: the caller's choices
 * @base: the newest valid checkpoint as read
 * @base_buf: its cluster (1.x: its block), kept to make the next checkpoint from
 * @target_lcn: the slot of the older checkpoint
 * @new_clock: @base clock + 1
 * @roots: the new root references (provisional until the commit)
 * @changed: bit per root set (REFS_WCKPT_ROOT())
 * @dirty: the entries
 * @ndirty: their number
 * @dirty_cap: room in @dirty
 * @fix: registered row slots
 * @nfix: their number
 * @fix_cap: room in @fix
 * @nfix_dead: slots in @fix that were forgotten (their key is NULL); @nfix
 *	is 0 exactly when no live slot is left
 * @fix_head: hash index of @fix by table and key: per bucket the index + 1
 *	of its newest live slot, 0 for none
 * @fix_buckets: buckets in @fix_head, a power of two, at least @fix_cap
 * @freed: places given back to the allocator in this transaction
 * @nfreed: their number
 * @freed_cap: room in @freed
 * @state: see enum refs_wtx_state
 * @err: the error that failed the handle
 * @ckpt_unflushed: a checkpoint was written and no flush followed yet
 * @pending_clock: the clock of that checkpoint, for the allocator's
 *	durable() call after the flush
 * @flushes: flushes the handle issued (counts rule 5 of F-WR-040)
 * @ctl_calls: times @opts.ctl ran (recorded for the tests)
 * @page_writes: pages written by the last commit
 * @own: 1.x: the tables and files opened for a change, whose clusters their
 *	pages lie in (refs_wtx_own_table(), refs_wtx_own_file())
 * @nown: their number
 * @own_cap: room in @own
 * @obj_counted: 1.x: the next two are set
 * @obj_pages: pages below the root of the object table of @base
 * @obj_rows: its rows, counted: Windows leaves the count of its root page too
 *	low (F-V1X-045 (b)). The walk is made once, before the first change of
 *	that root (refs_wtx_obj_count())
 * @cont_late: the commit seals the container table pages last, after the
 *	allocator's sealed() call (&struct refs_walloc_ops): until then a
 *	seal of one fails with -EIO
 */
struct refs_wtx {
	struct refs_pctx *pc;
	const struct refs_cmap *cmap;
	struct refs_supb sb;
	const struct refs_walloc_ops *al;
	void *al_ctx;
	struct refs_wtx_opts opts;
	struct refs_ckpt base;
	u8 *base_buf;
	u64 target_lcn;
	u64 new_clock;
	struct refs_pageref roots[REFS_CKPT_ROOT_COUNT];
	u32 changed;
	struct refs_wdirty **dirty;
	u32 ndirty;
	u32 dirty_cap;
	struct refs_wfix *fix;
	u32 nfix;
	u32 fix_cap;
	u32 nfix_dead;
	u32 *fix_head;
	u32 fix_buckets;
	struct refs_wfreed *freed;
	u32 nfreed;
	u32 freed_cap;
	enum refs_wtx_state state;
	int err;
	bool ckpt_unflushed;
	u64 pending_clock;
	u32 flushes;
	u32 ctl_calls;
	u32 page_writes;
	struct refs_wtx_own **own;
	u32 nown;
	u32 own_cap;
	bool cont_late;
	bool obj_counted;
	u64 obj_pages;
	u64 obj_rows;
};

int refs_wtx_begin(struct refs_wtx *tx, struct refs_pctx *pc,
		   const struct refs_cmap *cmap, const struct refs_supb *sb,
		   const struct refs_walloc_ops *al, void *al_ctx,
		   const struct refs_wtx_opts *opts);
int refs_wtx_next(struct refs_wtx *tx);
void refs_wtx_abort(struct refs_wtx *tx);
void refs_wtx_release(struct refs_wtx *tx);

/* Tables */
int refs_wtx_global_tbl(unsigned int idx, struct refs_wtx_tbl *tbl);
enum refs_walloc_kind refs_wtx_kind(u64 table_id);
int refs_wtx_role(const struct refs_wtx *tx, unsigned int role);
int refs_wtx_tbl(const struct refs_wtx *tx, unsigned int idx,
		 struct refs_wtx_tbl *tbl);

/* 1.x: the owner of a table's pages (refs_wtx_own.c) */
int refs_wtx_own_table(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		       const struct refs_pageref *root,
		       struct refs_wtx_own **out);
int refs_wtx_own_read(struct refs_w1x_own *o, const u8 *val, u32 vlen,
		      u64 nblocks);
int refs_wtx_own_file(struct refs_wtx *tx, u64 table_id, const u8 *key,
		      u16 klen, const u8 *val, u32 vlen,
		      struct refs_wtx_own **out);
void refs_wtx_own_forget(struct refs_wtx *tx, struct refs_wtx_own *own);
u64 refs_wtx_own_owed(const struct refs_wtx *tx,
		      const struct refs_wtx_own *own);
int refs_wtx_own_settle(struct refs_wtx *tx, struct refs_w1x_alloc *a);
struct refs_w1x_own *refs_wtx_own_next(struct refs_wtx *tx, u32 *i);

/* Pages */
int refs_wtx_put(struct refs_wtx *tx, struct refs_wnode *node,
		 const struct refs_pageref *old, struct refs_pageref *out);
int refs_wtx_put_own(struct refs_wtx *tx, struct refs_wnode *node,
		     const struct refs_pageref *old, struct refs_wtx_own *own,
		     struct refs_pageref *out);
int refs_wtx_drop(struct refs_wtx *tx, u64 table_id,
		  const struct refs_pageref *old);
int refs_wtx_drop_own(struct refs_wtx *tx, u64 table_id,
		      const struct refs_pageref *old, struct refs_wtx_own *own);
int refs_wtx_obj_count(struct refs_wtx *tx, const struct refs_pageref *root,
		       u64 *pages, u64 *rows);
const struct refs_wnode *refs_wtx_peek(const struct refs_wtx *tx, u64 table_id,
				       const struct refs_pageref *ref);
struct refs_wnode *refs_wtx_dirty_node(struct refs_wtx *tx, u64 table_id,
				       const struct refs_pageref *ref);
int refs_wtx_path(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		  const struct refs_pageref *root, const u8 *key, u16 klen,
		  struct refs_tree_step *steps, u32 max, u32 *depth, bool *found);
/*
 * A row refs_wtx_lookup_range() found; @dirty: on a page changed in the
 * transaction. The row is only valid during the call. Returns 0 to go on,
 * REFS_ITER_STOP or a negative errno.
 */
typedef int (*refs_wtx_row_fn)(void *ctx, const struct refs_wrow *row,
			       bool dirty);
int refs_wtx_lookup_range(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
			  const struct refs_pageref *root, refs_key_cmp scmp,
			  const u8 *key, u16 klen, refs_wtx_row_fn fn, void *ctx);
int refs_wtx_load(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		  const struct refs_pageref *ref, bool root,
		  struct refs_wnode *out);
int refs_wtx_cow(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		 const struct refs_tree_step *steps, u32 depth,
		 struct refs_wnode *leaf, struct refs_pageref *root_out);

/* Roots */
int refs_wtx_set_root(struct refs_wtx *tx, unsigned int idx,
		      const struct refs_pageref *ref);
int refs_wtx_touch_required(struct refs_wtx *tx, u32 skip);
const struct refs_pageref *refs_wtx_root(const struct refs_wtx *tx,
					 unsigned int idx);
bool refs_wtx_slotted(const struct refs_wtx *tx, u64 table_id, const u8 *key,
		      u16 klen);
void refs_wtx_unslot(struct refs_wtx *tx, u64 table_id, const u8 *key,
		     u16 klen);
void refs_wtx_unslot_page(struct refs_wtx *tx, u64 table_id,
			  const struct refs_pageref *page);
int refs_wtx_slot(struct refs_wtx *tx, u64 table_id,
		  const struct refs_pageref *page, const u8 *key, u16 klen, u32 voff,
		  const struct refs_pageref *target, bool target_real);
int refs_wtx_obj_root(struct refs_wtx *tx, u64 obj_id,
		      const struct refs_pageref *root);

/* The commit (refs_wcommit.c) */
int refs_wtx_commit(struct refs_wtx *tx, bool sync);
int refs_wtx_flush(struct refs_wtx *tx);
int refs_wtx_dismount(struct refs_wtx *tx, const u64 *usn);
int refs_wtx_poison(struct refs_wtx *tx, int err);
u32 refs_wtx_data_written(const struct refs_wtx *tx);
u16 refs_wtx_data_flags(const struct refs_wtx *tx, u32 token, u16 written);

/* Introspection */
static inline enum refs_wtx_state refs_wtx_state(const struct refs_wtx *tx)
{
	return tx->state;
}

/* The base checkpoint's references, until a root is set */
static inline const struct refs_ckpt *refs_wtx_base(const struct refs_wtx *tx)
{
	return &tx->base;
}

#endif /* REFS_WTX_H */
