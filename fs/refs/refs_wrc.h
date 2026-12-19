/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wrc.h - the block reference count table (root 6) on the write side
 * (spec 055, spec 035 T030 to T033): the count rule, the row checks, the
 * rows an operation touches held in memory, decrements and their store.
 */
#ifndef REFS_WRC_H
#define REFS_WRC_H

#include "refs_env.h"

struct refs_wtx;
struct refs_wext_map;
struct refs_volume;
struct refs_hold;

/* Row layout (F-WR-046, V) */
#define REFS_WRC_RANGE		0x400	/* clusters per row */
#define REFS_WRC_KEY_LEN	16	/* u64 start, u64 0x400 */
#define REFS_WRC_VAL_LEN	2080	/* 0x1C + 0x400 x 2 + 4 */
#define REFS_WRC_HDR_OFF	0x10	/* u32, bit 0 required */
#define REFS_WRC_ONE_OFF	0x14	/* u32 1 */
#define REFS_WRC_SUM_OFF	0x18	/* u32 sum of the counts */
#define REFS_WRC_ENT_OFF	0x1C	/* u16 per cluster */
/* An entry (F-WR-046 "Reference counts, checked", V) */
#define REFS_WRC_COUNT		0x3FFF	/* references - 1 */
#define REFS_WRC_FLAGS		0xC000	/* 0x8000 and 0x4000 (dedup) */

/**
 * enum refs_wrc_cls - what an entry says of its cluster (055 FR-001)
 * @REFS_WRC_PLAIN: no flags, count 0: one name or none
 * @REFS_WRC_SHARED: no flags, count above 0: shared by clones
 * @REFS_WRC_FLAGGED: 0x8000 or 0x4000 set: touched by deduplication
 */
enum refs_wrc_cls {
	REFS_WRC_PLAIN,
	REFS_WRC_SHARED,
	REFS_WRC_FLAGGED,
};

/**
 * struct refs_wrc_row - one root 6 row held for an operation
 * @start: its first virtual LCN (the key)
 * @flags: its row flags
 * @dirty: a decrement changed it
 * @val: its value (REFS_WRC_VAL_LEN bytes, owned)
 */
struct refs_wrc_row {
	u64 start;
	u16 flags;
	bool dirty;
	u8 *val;
};

/**
 * struct refs_wrc - the root 6 rows one operation touches
 * @minor: minor version of the volume
 * @marks_void: a deduplicated volume whose weak marks no longer count
 *	(F-CKPT-055): entries are classed by their count alone
 * @n: rows held
 * @cap: room in @r
 * @r: the rows, sorted by start
 */
struct refs_wrc {
	u8 minor;
	bool marks_void;
	u32 n;
	u32 cap;
	struct refs_wrc_row *r;
};

enum refs_wrc_cls refs_wrc_class(u16 e);
enum refs_wrc_cls refs_wrc_cls_of(const struct refs_wrc *rc, u16 e);
bool refs_wrc_marks_void(u8 minor, u32 ckpt_flags);
bool refs_wrc_row_ok(u8 minor, const u8 *key, u16 klen, const u8 *val,
		     u32 len);
int refs_wrc_row_dec(u8 *val, u32 idx, bool marks_void);
bool refs_wrc_old_rule(u8 minor, const struct refs_wext_map *m, u64 vcn,
		       u64 end);
int refs_wrc_load(struct refs_wrc *rc, struct refs_wtx *tx,
		  const struct refs_wext_map *m, u64 vcn, u64 end);
u16 refs_wrc_entry(const struct refs_wrc *rc, u64 vlcn);
int refs_wrc_check(const struct refs_wrc *rc, const struct refs_wext_map *m,
		   u64 vcn, u64 end);
int refs_wrc_dec(struct refs_wrc *rc, u64 vlcn);
bool refs_wrc_dirty(const struct refs_wrc *rc);
int refs_wrc_store(struct refs_wrc *rc, struct refs_wtx *tx);
void refs_wrc_free(struct refs_wrc *rc);
int refs_wrc_deny(struct refs_volume *vol, struct refs_hold *deny,
		  u64 *clusters);

#endif /* REFS_WRC_H */
