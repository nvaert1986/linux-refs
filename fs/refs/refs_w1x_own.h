/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_w1x_own.h - the clusters a ReFS 1.x table owns for its pages (spec
 * 057 FR-011b, FR-021; F-V1X-051). A table of 1.1 or 1.2 has a second index
 * root behind the first one, in its root page or, for a file, in its record:
 * one row per 64 KiB cluster with a bit per 16 KiB page. A page of the table
 * may lie only in those clusters, and Windows takes a clear bit there as
 * free space without asking anybody else.
 *
 * The rows are held decoded with the node of the root (refs_wnode.h). Taking
 * and freeing a page changes them here and, a whole cluster at a time, the
 * allocator behind struct refs_w1x_space.
 *
 * More rows than the root holds go into leaves, pages of the same table: the
 * second root is of level 1 then and stays so (FR-018). Which row is in which
 * leaf is decided once per transaction, when every other page has its place
 * (refs_wtx_own_settle()).
 */
#ifndef REFS_W1X_OWN_H
#define REFS_W1X_OWN_H

#include "refs_env.h"
#include "refs_ref.h"

/* Blocks of a cluster (F-V1X-004) */
#define REFS_W1X_CLUSTER	4
/* Bytes of the second index root and its index header, before the rows */
#define REFS_W1X_OWN_HEAD	(0x38 + 0x20)
/* Bytes of one row with its key index entry */
#define REFS_W1X_OWN_ROW	(0x50 + 4)
/* Most rows at level 0: those of an object's or a global root page */
#define REFS_W1X_OWN_MAX	27
/* Most rows of a leaf, and those that stay left when one splits (90 %) */
#define REFS_W1X_OWN_LEAF	194
#define REFS_W1X_OWN_LEFT	174
/* Schema of the rows (F-V1X-051) */
#define REFS_W1X_OWN_SCHEMA	6
/* A row's value, which starts with its key */
#define REFS_W1X_OWN_KEY	0x10
#define REFS_W1X_OWN_VAL	0x40

/**
 * struct refs_w1x_orow - one cluster a table owns
 * @start: its first block, a multiple of 4
 * @set: the blocks with a page of the table: bit k is block @start + k
 * @gone: its last page went since the row was read: the row and the cluster
 *	leave the table at refs_w1x_own_trim(). A row without a page that was
 *	found on disk stays (F-V1X-051, both were seen on Windows)
 */
struct refs_w1x_orow {
	u64 start;
	u8 set;
	bool gone;
};

/**
 * struct refs_w1x_oleaf - a page with rows of a second root of level 1
 * @hi: the separator above it, the last block it covers (F-V1X-061); U64_MAX
 *	for the last leaf
 * @ref: its page, once it has one
 * @placed: it has a page
 * @dirty: its rows are not those of the page
 * @moved: the page was put in this transaction
 */
struct refs_w1x_oleaf {
	u64 hi;
	struct refs_pageref ref;
	bool placed;
	bool dirty;
	bool moved;
};

/**
 * struct refs_w1x_own - the clusters of one table
 * @len: bytes of the second root, up to the end of the page or record
 * @cap: rows it holds at level 0
 * @n: rows
 * @room: rows @rows has memory for
 * @rows: the rows, ascending, owned
 * @leaf: the leaves of a second root of level 1, ascending, owned
 * @nleaf: their number, 0 at level 0
 * @raw: a second root of level 1 as found, @len bytes, owned, else NULL: its
 *	leaves were not read and @rows is empty; it is written back as it is
 *	and takes no change until refs_w1x_own_open()
 */
struct refs_w1x_own {
	u32 len;
	u32 cap;
	u32 n;
	u32 room;
	struct refs_w1x_orow *rows;
	struct refs_w1x_oleaf *leaf;
	u32 nleaf;
	u8 *raw;
};

struct refs_pctx;
struct refs_vbr;
struct refs_w1x_alloc;
struct refs_wnode;

void refs_w1x_bm_words(const u8 *bm, u32 bits, u32 *clear, u32 *from,
		       u32 *run);
int refs_w1x_own_init(struct refs_w1x_own *o, u32 len);
void refs_w1x_own_release(struct refs_w1x_own *o);
int refs_w1x_own_copy(struct refs_w1x_own *dst, const struct refs_w1x_own *src);
int refs_w1x_own_decode(struct refs_w1x_own *o, const u8 *p, u32 len,
			u64 nblocks, bool uncounted);
int refs_w1x_own_encode(const struct refs_w1x_own *o, u8 *p, u32 len,
			bool uncounted);
int refs_w1x_own_open(struct refs_w1x_own *o, struct refs_pctx *pc,
		      u64 table_id, bool file);
u32 refs_w1x_own_ref_off(const struct refs_w1x_own *o, u32 i);
int refs_w1x_own_plan(struct refs_w1x_own *o);
bool refs_w1x_own_leaf_void(const struct refs_w1x_own *o, u32 i);
int refs_w1x_own_leaf_node(const struct refs_w1x_own *o, u32 i,
			   const struct refs_vbr *v, u64 table_id,
			   struct refs_wnode *n);
void refs_w1x_own_prune(struct refs_w1x_own *o);
int refs_w1x_own_check(const struct refs_w1x_own *o,
		       const struct refs_w1x_alloc *a);
int refs_w1x_own_room(const struct refs_w1x_own *o,
		      const struct refs_w1x_alloc *a, u32 need, u64 owed,
		      bool stay);
u32 refs_w1x_own_owed(const struct refs_w1x_own *o,
		      const struct refs_w1x_alloc *a);
int refs_w1x_own_take(struct refs_w1x_own *o, struct refs_w1x_alloc *a,
		      u64 *block);
int refs_w1x_own_free(struct refs_w1x_own *o, struct refs_w1x_alloc *a,
		      u64 block);
int refs_w1x_own_trim(struct refs_w1x_own *o, struct refs_w1x_alloc *a);
int refs_w1x_own_drop(struct refs_w1x_own *o, struct refs_w1x_alloc *a);

#endif /* REFS_W1X_OWN_H */
