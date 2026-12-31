/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_ckpt.h - checkpoint and the global table roots
 * (docs/format/checkpoint.md).
 */
#ifndef REFS_CKPT_H
#define REFS_CKPT_H

#include "refs_ref.h"
#include "refs_supb.h"

/**
 * struct refs_ckpt - a checked checkpoint copy
 * @copy: 0 or 1, the index in the superblock's list (F-SUPB-014)
 * @lcn: real LCN of the copy
 * @clock: checkpoint clock (F-CKPT-008)
 * @log_lsn: 3.x: the redo log position (F-CKPT-010): the LSN up to which
 *	the checkpoint holds the log's changes (F-LOG-007)
 * @other_valid: the other copy is valid too
 * @other_clock: its clock, when valid
 * @fmt_major: format version, major (F-CKPT-004)
 * @fmt_minor: format version, minor
 * @major: current version, major (F-CKPT-005)
 * @minor: current version, minor
 * @flags: checkpoint flags (F-CKPT-011)
 * @ref_size: size of the page references in this checkpoint (F-CKPT-007)
 * @roots: the 13 global table roots, by index (F-CKPT-029 to F-CKPT-041);
 *	on 1.x the first six, in the 1.x order (F-V1X-010)
 * @nroots: the roots used: 13, or 6 on 1.x
 * @groots: what each of them is: refs_global_roots, or
 *	refs_global_roots_v1x on 1.x
 * @unclean: the volume was not shut down cleanly: no checkpoint payload
 *	(F-V1X-028 on 1.x, F-CKPT-048 on 3.x; with the older checkpoint
 *	chosen, the newest one's state); reported only
 * @usn: the change journal state of the payload (F-CKPT-048, F-USN-004,
 *	F-USN-005; 1.x: F-V1X-048 (c)): first USN, next USN, W, E; all
 *	zero without a journal
 * @have_usn: the payload was there (a clean dismount, F-CKPT-048)
 * @pl_off: 3.x: payload offset as stored (F-CKPT-013)
 * @pl_len: 3.x: payload length as stored (F-CKPT-014); the strict checker
 *	tells offset 0 and length 0 from a stray offset (F-WR-006)
 *
 * On ReFS 1.x @lcn is a block number.
 */
struct refs_ckpt {
	int copy;
	u64 lcn;
	u64 clock;
	u64 log_lsn;
	bool other_valid;
	u64 other_clock;
	u16 fmt_major;
	u16 fmt_minor;
	u16 major;
	u16 minor;
	u32 flags;
	u32 ref_size;
	struct refs_pageref roots[REFS_CKPT_ROOT_COUNT];
	u32 nroots;
	const struct refs_global_root *groots;
	bool unclean;
	u64 usn[4];
	bool have_usn;
	u32 pl_off;
	u32 pl_len;
};

/**
 * struct refs_global_root - what each global table root is (F-CKPT-029 to
 *	F-CKPT-041, all verified)
 * @table_id: table ID in every page of the table (F-BTREE-008)
 * @schema: schema ID of its root (F-BTREE-020)
 * @real: addressed with real LCNs (F-CKPT-042)
 */
struct refs_global_root {
	u64 table_id;
	u32 schema;
	bool real;
};

extern const struct refs_global_root refs_global_roots[REFS_CKPT_ROOT_COUNT];
extern const struct refs_global_root refs_global_roots_v1x[REFS_V1X_ROOT_COUNT];

/* The 1.x global roots by position (F-V1X-010, F-V1X-033) */
#define REFS_V1X_ROOT_OBJ	0
#define REFS_V1X_ROOT_SCHEMA	4
#define REFS_V1X_ROOT_PARENT	5

int refs_ckpt_parse(const u8 *buf, const struct refs_vbr *v, u64 lcn,
		    struct refs_ckpt *ck);
int refs_ckpt_read_which(struct refs_dev *dev, const struct refs_vbr *v,
			 const struct refs_supb *sb, bool older,
			 struct refs_ckpt *ck);
int refs_ckpt_read(struct refs_dev *dev, const struct refs_vbr *v,
		   const struct refs_supb *sb, struct refs_ckpt *ck);

#endif /* REFS_CKPT_H */
