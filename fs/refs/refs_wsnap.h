/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wsnap.h - writing files that have stream snapshots (spec 052): the
 * live element (0x1000) of a stream set is edited, every other element is
 * read only (F-WR-076, F-FEAT-060, F-FEAT-061, F-WR-035, F-WR-128).
 */
#ifndef REFS_WSNAP_H
#define REFS_WSNAP_H

#include "refs_env.h"
#include "refs_wext.h"

struct refs_wdata_ctx;
struct refs_wpolicy_feat;

/* Element IDs (F-FEAT-012) */
#define REFS_WSNAP_LIVE		0x1000
#define REFS_WSNAP_NONE		8
/* The first invented address of a dry run */
#define REFS_WSNAP_FAKE		0x4000000000000000ULL

/**
 * struct refs_wsnap_layer - one element other than the live one
 * @elem: its element ID
 * @parent: its parent's element ID, REFS_WSNAP_NONE for the base
 * @m: its rows (read only)
 */
struct refs_wsnap_layer {
	u64 elem;
	u64 parent;
	struct refs_wext_map m;
};

/**
 * struct refs_wsnap_iv - a range of virtual LCNs
 * @start: first
 * @n: clusters
 */
struct refs_wsnap_iv {
	u64 start;
	u64 n;
};

/**
 * struct refs_wsnap - the layers of one file's unnamed data
 * @live: the live element's map, edited by the operations below
 * @live_parent: the live element's parent
 * @lay: the other elements
 * @nlay: their number
 * @cap: room in @lay
 * @chain: indexes into @lay from the live element's parent to the base
 * @nchain: their number
 * @others: the virtual LCNs the owning rows of the other elements name,
 *	sorted and merged (F-WR-035)
 * @nothers: their number
 * @pol: the version's feature policy
 */
struct refs_wsnap {
	struct refs_wext_map *live;
	u64 live_parent;
	struct refs_wsnap_layer *lay;
	u32 nlay;
	u32 cap;
	u32 *chain;
	u32 nchain;
	struct refs_wsnap_iv *others;
	u32 nothers;
	const struct refs_wpolicy_feat *pol;
};

/**
 * struct refs_wsnap_hit - the row that decides a cluster (F-FEAT-060)
 * @found: a row covers the cluster
 * @live: that row is the live element's
 * @run: the row (its digests not set)
 * @end: the first cluster after the decided range: the row's end, or
 *	where a nearer layer maps next; without a row, the first cluster any
 *	layer maps after it (U64_MAX for none)
 */
struct refs_wsnap_hit {
	bool found;
	bool live;
	struct refs_wext run;
	u64 end;
};

/**
 * typedef refs_wsnap_read_fn - read the file's bytes as before the change
 * @ctx: the caller's context
 * @off: first byte, below the size
 * @buf: gets the bytes
 * @len: their number, inside the size
 *
 * Return: 0, or a negative errno (-EIO for a digest mismatch).
 */
typedef int (*refs_wsnap_read_fn)(void *ctx, u64 off, u8 *buf, u32 len);

/**
 * struct refs_wsnap_op - one change of a layered file
 * @c: the stream: device, geometry, container map, allocator, @c->m is
 *	@s->live, @c->size the size, sparse and integrity
 * @s: the layers
 * @read: the file's bytes before the change (the reader's layer walk)
 * @rctx: passed to @read
 * @dry: plan only: no device access, no reads, nothing taken or freed;
 *	new clusters get invented addresses (the refusals before any change,
 *	the record size check)
 * @fake: the next invented address of a dry run (from REFS_WSNAP_FAKE)
 * @check: a dry run calls it for every range of clusters the change would
 *	release, with the kind of the row that names them (root 6 rows to
 *	load, spec 055); a negative errno refuses the change
 * @cctx: passed to @check
 * @cut: the next run put starts a row of its own, never merged into the
 *	run before it (an extend's rows cut at lower rows' bounds, Q-117 S-2)
 */
struct refs_wsnap_op {
	struct refs_wdata_ctx *c;
	struct refs_wsnap *s;
	refs_wsnap_read_fn read;
	void *rctx;
	bool dry;
	u64 fake;
	int (*check)(void *cctx, u64 vlcn, u64 n, u16 flags);
	void *cctx;
	bool cut;
};

void refs_wsnap_init(struct refs_wsnap *s, struct refs_wext_map *live,
		     u64 live_parent, const struct refs_wpolicy_feat *pol);
int refs_wsnap_add(struct refs_wsnap *s, u64 elem, u64 parent,
		   struct refs_wext_map *m);
int refs_wsnap_finish(struct refs_wsnap *s);
void refs_wsnap_free(struct refs_wsnap *s);

bool refs_wsnap_owns(u16 flags);
bool refs_wsnap_own_row(u16 flags);
u64 refs_wsnap_bytes(const struct refs_wext_map *live, u32 cs);
int refs_wsnap_find(const struct refs_wsnap *s, u64 vcn, bool live,
		    struct refs_wsnap_hit *h);
bool refs_wsnap_shared(const struct refs_wsnap *s, u64 vlcn, u64 *n);

int refs_wsnap_write(struct refs_wsnap_op *x, u64 off, const u8 *buf,
		     u32 len);
int refs_wsnap_extend(struct refs_wsnap_op *x, u64 size);
int refs_wsnap_truncate(struct refs_wsnap_op *x, u64 size);
int refs_wsnap_punch(struct refs_wsnap_op *x, u64 off, u64 len);

int refs_wsnap_union(struct refs_wsnap_iv **iv, u32 *n, u32 *cap,
		     const struct refs_wext_map *m);
int refs_wsnap_union_done(struct refs_wsnap_iv *iv, u32 *n);

#endif /* REFS_WSNAP_H */
