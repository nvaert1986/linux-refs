/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_log.h - the redo log (MLog) as a timeline (release 1.5 F3, spec
 * 026; docs/format/redolog.md, F-LOG-001 to F-LOG-007). Userspace only.
 * The records are reported, never applied (F-LOG-007's rule for F3).
 */
#ifndef REFS_LOG_H
#define REFS_LOG_H

#include "refs_volume.h"

/*
 * The record header forms of F-LOG-004: payload offset 0x38 with +0x34 = 0
 * (Server 2016 to 2022, Windows 11 24H2 also on 3.14), 0x40 with +0x34 = 1
 * or 3 (Server 2025), and any other pair
 */
enum refs_log_form {
	REFS_LOG_FORM_38,
	REFS_LOG_FORM_40,
	REFS_LOG_FORM_OTHER,
};

/**
 * struct refs_log_info - where the log is (F-LOG-001) and where the
 *	checkpoint stands in it (F-LOG-007)
 * @start: first cluster of the log area (real)
 * @end: cluster after it
 * @clusters: its size in clusters
 * @blocks: its size in 4 KiB blocks (F-LOG-002)
 * @control: the clusters of the two control blocks
 * @ckpt_lsn: the newest checkpoint's log position (F-CKPT-010)
 * @guid: the log's GUID (F-LOG-003): the control area's (F-WR-036), or
 *	without one the first valid entry's
 * @have_guid: @guid is set
 * @have_ctl: the control area was read (F-WR-036)
 * @ctl_lsn: its two LSNs (from the newer control block)
 * @volsig: the volume signature (F-BTREE-004), +0x04 of every log block
 *	(F-LOG-003)
 * @sig_bad: entries refs_log_walk() listed with another value at +0x04,
 *	each counted once (not refused: the reader's rules stay those of
 *	F-LOG-010)
 * @generation: the control area's generation (F-LOG-009 +0x38), with
 *	@have_ctl
 * @gen_form: entries of that generation by their record header form
 *	(enum refs_log_form, F-LOG-004): those refs_log_walk() listed, or
 *	with refs_log_gen_scan() every one in the log area
 */
struct refs_log_info {
	u64 start;
	u64 end;
	u64 clusters;
	u64 blocks;
	u64 control[2];
	u64 ckpt_lsn;
	u8 guid[16];
	bool have_guid;
	bool have_ctl;
	u64 ctl_lsn[2];
	u32 volsig;
	u64 sig_bad;
	u32 generation;
	u64 gen_form[3];
};

/**
 * struct refs_log_rec - one redo record (F-LOG-004)
 * @lsn: the LSN of the entry that holds it (F-LOG-003)
 * @after: the record is in the replay window: after the newest
 *	checkpoint's position (F-LOG-007); false for older entries (--all)
 * @batch: the batch's number in its entry, from 0
 * @index: the record's number in its batch, from 0
 * @op: the operation code (F-LOG-006)
 * @flags: the record's flags (+0x2C)
 * @rec: the record's bytes
 * @len: their number
 * @npath: path elements (F-LOG-005)
 * @nval: values
 */
struct refs_log_rec {
	u64 lsn;
	bool after;
	u32 batch;
	u32 index;
	u32 op;
	u32 flags;
	const u8 *rec;
	u32 len;
	u32 npath;
	u32 nval;
};

typedef int (*refs_log_fn)(void *ctx, const struct refs_log_rec *r);

int refs_log_find(struct refs_volume *vol, struct refs_log_info *li);
int refs_log_gen_scan(struct refs_volume *vol, struct refs_log_info *li);
int refs_log_walk(struct refs_volume *vol, struct refs_log_info *li,
		  bool before_too, refs_log_fn fn, void *ctx);
int refs_log_path(const struct refs_log_rec *r, u32 i, u32 *holder,
		  u32 *schema, const u8 **key, u32 *klen);
int refs_log_value(const struct refs_log_rec *r, u32 i, const u8 **val,
		   u32 *len);
const char *refs_log_op_name(u32 op);
int refs_log_entry_records(const u8 *buf, u32 nblk, u64 lsn, bool after,
			   refs_log_fn fn, void *ctx);

#endif /* REFS_LOG_H */
