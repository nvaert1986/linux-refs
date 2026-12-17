/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_mkfs_fmt.h - the page store of a format (spec 040 part G): pages are
 * built, sealed and written when the tree builder hands them over, with
 * their final digests (a format has no base checkpoint to be copy-on-write
 * against, so no transaction is needed), at places from the allocator in
 * format mode or from a queue of places reserved earlier. Userspace only.
 */
#ifndef REFS_MKFS_FMT_H
#define REFS_MKFS_FMT_H

#include "refs_alloc.h"
#include "refs_mkfs.h"
#include "refs_wbulk.h"

/**
 * struct refs_mkfs_q - places reserved for the pages of a table
 * @pl: the places
 * @n: how many
 * @next: the next one to hand out
 */
struct refs_mkfs_q {
	struct refs_walloc_place *pl;
	u32 n;
	u32 next;
};

/**
 * struct refs_mkfs_pend - a sealed page waiting for the first write
 * @lcn: its real first cluster
 * @data: the page
 */
struct refs_mkfs_pend {
	u64 lcn;
	u8 *data;
};

/**
 * struct refs_mkfs_fmt - the state of one format
 * @dev: the target, writable
 * @v: the geometry as our own VBR parser sees the volume
 * @al: the allocator in format mode
 * @volsig: the per-page value (F-BTREE-004)
 * @page_clock: header +0x10 of every page: below the checkpoints' clocks
 * @upcase: the 65,536 entries of the upcase table (host order)
 * @cur: the queue the next pages come from, NULL to take from @al
 * @count_only: count the pages a build needs, write nothing
 * @counted: pages counted
 * @defer: keep the sealed pages in memory (@pend) until refs_mkfs_fmt_flush(),
 *	so that every failure of the build comes before the first write
 * @delta_keys: the next leaves are written with delta keys (F-BTREE-060;
 *	root 11 on 3.14, F-WR-112)
 * @pend: the sealed pages
 * @npend: their number
 * @cap: room in @pend
 * @pages: pages written
 * @oa: 3.1 to 3.3: the places come from this allocator, not from @al
 */
struct refs_mkfs_fmt {
	struct refs_dev *dev;
	struct refs_vbr v;
	struct refs_alloc al;
	u32 volsig;
	u64 page_clock;
	u16 *upcase;
	struct refs_mkfs_q *cur;
	bool count_only;
	u32 counted;
	bool defer;
	bool delta_keys;
	struct refs_mkfs_pend *pend;
	u32 npend;
	u32 cap;
	u64 pages;
	struct refs_mkfs_oalloc *oa;
};

extern const struct refs_wtree_ops refs_mkfs_fmt_ops;

int refs_mkfs_fmt_table(struct refs_mkfs_fmt *f, u64 table_id, u32 schema,
			refs_key_cmp cmp, const void *cmp_ctx,
			const struct refs_row *rows, u32 n, const u8 *tsa,
			u32 tsa_len, u16 root16, struct refs_pageref *root);
int refs_mkfs_fmt_reserve(struct refs_mkfs_fmt *f, struct refs_mkfs_q *q,
			  enum refs_walloc_kind k, u32 pages);
void refs_mkfs_fmt_q_free(struct refs_mkfs_q *q);
int refs_mkfs_fmt_leaf(struct refs_mkfs_fmt *f,
		       const struct refs_walloc_place *pl, u64 table_id,
		       u32 schema, const struct refs_row *rows, u32 n,
		       struct refs_pageref *ref);
int refs_mkfs_fmt_flush(struct refs_mkfs_fmt *f);
void refs_mkfs_fmt_free(struct refs_mkfs_fmt *f);
int refs_mkfs_fmt_cont_rows(struct refs_mkfs_fmt *f, struct refs_row **rows,
			    u8 **blob);
int refs_mkfs_cmp_words(const void *ctx, const u8 *a, u16 alen, const u8 *b,
			u16 blen, int *res);

#endif /* REFS_MKFS_FMT_H */
