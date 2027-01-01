/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_mlog.h - the redo log (MLog) reader of the shared core (spec 041
 * part A; docs/format/redolog.md F-LOG-001 to F-LOG-018): placement, the
 * control blocks, the replay window with wrap and damage, the batches and
 * records of an entry, and the control block builder mkfs.refs and the
 * replay share. Reads only; used by the kernel, refs-fuse and the tools.
 */
#ifndef REFS_MLOG_H
#define REFS_MLOG_H

#include "refs_volume.h"

#define REFS_MLOG_BLOCK		4096	/* F-LOG-002 */
#define REFS_MLOG_HDR_LEN	0x78	/* F-LOG-003 */
#define REFS_MLOG_REC_FIXED	0x38	/* F-LOG-004 */
#define REFS_MLOG_CTL_PAYLOAD	0xE48	/* F-LOG-003 control-block note */
#define REFS_MLOG_POFF_34	0x38	/* F-LOG-004: 3.4 and 3.7 */
#define REFS_MLOG_POFF_314	0x40	/* F-LOG-004: 3.14 */
#define REFS_MLOG_OBJ_INFO	0x09	/* F-LOG-001, copy 0x0A */

/* Control area flags (F-LOG-009) */
#define REFS_MLOG_CF_CSUM	0x1
#define REFS_MLOG_CF_NEW	0x2
#define REFS_MLOG_CF_MAC	0x20

/* Record flags (F-LOG-011) */
#define REFS_MLOG_RF_START	0x1
#define REFS_MLOG_RF_COMMIT	0x2

/* Record types (F-LOG-004) */
#define REFS_MLOG_TYPE_CTL	1
#define REFS_MLOG_TYPE_REDO	2

/* Room for a refusal text, the terminating zero included */
#define REFS_RWHY_LEN		128

/**
 * enum refs_rwhy - why a replay is refused (spec 041 FR-043); the reader's
 *	reasons and those of the analysis (refs_rplan.c) in one list, so one
 *	table of texts serves the kernel, refs-fuse and the tools
 * @REFS_RWHY_OK: no refusal
 * @REFS_RWHY_NOMEM: out of memory
 * @REFS_RWHY_IO: a read error in the log (F-LOG-010)
 * @REFS_RWHY_VERSION: FR-021: version, cluster size, form
 * @REFS_RWHY_UPGRADED: FR-021: upgraded or upgrade pending
 * @REFS_RWHY_LOG_ROW: FR-008: the logfile row
 * @REFS_RWHY_LOG_ROWS_DIFFER: FR-008: objects 0x9 and 0xA differ
 * @REFS_RWHY_CTL_NONE: FR-009: no control block validates
 * @REFS_RWHY_CTL_MAC: FR-009: control flag 0x20 (a MAC)
 * @REFS_RWHY_CTL_FIELD: FR-009: a control area field not seen
 * @REFS_RWHY_CTL_START: the log start above the position
 * @REFS_RWHY_LOG_FORM: an entry or record form not seen
 * @REFS_RWHY_MALFORMED: FR-014: a batch or record
 * @REFS_RWHY_WRAP: FR-034: the wrap count would overflow
 * @REFS_RWHY_WRAP_GAP: FR-034: a window across a wrap, G-12
 * @REFS_RWHY_FLAGS: FR-015: record flags not seen (F-LOG-019)
 * @REFS_RWHY_NESTED: FR-015: a second start before a commit
 * @REFS_RWHY_OUTSIDE: a record between transactions (never seen)
 * @REFS_RWHY_NO_PATH: FR-017: a transaction starting without a path
 *	(never seen, F-LOG-019)
 * @REFS_RWHY_OBJ_100: FR-018
 * @REFS_RWHY_OP_SELECT: an 0x12 record of a form not seen, or a second
 *	counted 0x12 of an object with another value (F-LOG-011, H)
 * @REFS_RWHY_OP_UNSEEN: FR-019
 * @REFS_RWHY_OP_ERROR: FR-019: 0x17, above 0x2B
 * @REFS_RWHY_OP_GAP: FR-019: a seen code whose facts are open
 * @REFS_RWHY_VALUES: FR-020
 * @REFS_RWHY_UNVERIFIED: FR-007
 * @REFS_RWHY_SIZE: FR-022
 * @REFS_RWHY_APPLY: FR-023
 * @REFS_RWHY_TABLE: a table form the apply pass does not edit
 * @REFS_RWHY_RECHECK: the replayed view fails a reader check
 * @REFS_RWHY_JOURNAL: FR-040, G-15
 * @REFS_RWHY_WRITE: FR-032: the control blocks cannot be written
 * @REFS_RWHY_REMOUNT: FR-005
 * @REFS_RWHY_NOWRITER: built without the writer
 * @REFS_RWHY_FORM_GAP: a seen code in a value form whose rule is open
 *	(detail: gap << 8 | code)
 * @REFS_RWHY_ALLOC: an allocator change the writer does not make (a free
 *	the allocator refuses, a run not free before 0x06)
 * @REFS_RWHY_RC_PAGE: a block clone whose reference count page (root 6)
 *	lies outside table 0x20's range (F-WR-017; detail: its real LCN)
 * @REFS_RWHY_UPG_FORM: a record of an upgraded volume that names a table
 *	form F-LOG-019's third pass did not see there (detail: the schema)
 * @REFS_RWHY_LOG_W11: a log in the 0x38 form (Windows 11's, F-LOG-004) on a
 *	3.14 volume other than the one Windows 11's replay was seen on (Q-119)
 * @REFS_RWHY_CK_FORM: a 3.14 volume in its own boot sector form (not
 *	upgraded) whose checkpoint flags no replay was seen on (detail: the
 *	flags)
 * @REFS_RWHY_META_CONT0: 3.1 to 3.3: the replay's pages do not fit the
 *	format-time metadata container, and the writer puts none in another
 *	container (refs_alloc_open())
 * @REFS_RWHY_COUNT: the number of reasons
 */
enum refs_rwhy {
	REFS_RWHY_OK,
	REFS_RWHY_NOMEM,
	REFS_RWHY_IO,
	REFS_RWHY_VERSION,
	REFS_RWHY_UPGRADED,
	REFS_RWHY_LOG_ROW,
	REFS_RWHY_LOG_ROWS_DIFFER,
	REFS_RWHY_CTL_NONE,
	REFS_RWHY_CTL_MAC,
	REFS_RWHY_CTL_FIELD,
	REFS_RWHY_CTL_START,
	REFS_RWHY_LOG_FORM,
	REFS_RWHY_MALFORMED,
	REFS_RWHY_WRAP,
	REFS_RWHY_WRAP_GAP,
	REFS_RWHY_FLAGS,
	REFS_RWHY_NESTED,
	REFS_RWHY_OUTSIDE,
	REFS_RWHY_NO_PATH,
	REFS_RWHY_OBJ_100,
	REFS_RWHY_OP_SELECT,
	REFS_RWHY_OP_UNSEEN,
	REFS_RWHY_OP_ERROR,
	REFS_RWHY_OP_GAP,
	REFS_RWHY_VALUES,
	REFS_RWHY_UNVERIFIED,
	REFS_RWHY_SIZE,
	REFS_RWHY_APPLY,
	REFS_RWHY_TABLE,
	REFS_RWHY_RECHECK,
	REFS_RWHY_JOURNAL,
	REFS_RWHY_WRITE,
	REFS_RWHY_REMOUNT,
	REFS_RWHY_NOWRITER,
	REFS_RWHY_FORM_GAP,
	REFS_RWHY_ALLOC,
	REFS_RWHY_RC_PAGE,
	REFS_RWHY_UPG_FORM,
	REFS_RWHY_LOG_W11,
	REFS_RWHY_CK_FORM,
	REFS_RWHY_META_CONT0,
	REFS_RWHY_COUNT,
};

/**
 * struct refs_mlog_ctl - the content of one control block
 *	(F-LOG-003, F-LOG-009, F-WR-036)
 * @seq: write sequence (+0x00)
 * @w44: area +0x44 (F-LOG-009)
 * @log_start: area +0x08, the log area's start in 4 KiB blocks
 * @log_end: area +0x10, its end in 4 KiB blocks
 * @lsn: area +0x18 (log start) and +0x20 (end)
 * @guid: the log GUID (+0x28; also entry header +0x10)
 * @generation: area +0x38, entry header +0x20
 * @volsig: entry header +0x04 (F-BTREE-004)
 * @flags: area +0x3C (F-LOG-009); 0 writes 0x1 (checksums), the value of
 *	every format and of a settled log; a new log's first control write
 *	carries 0x3 (F-WR-126)
 */
struct refs_mlog_ctl {
	u64 seq;
	u32 w44;
	u64 log_start;
	u64 log_end;
	u64 lsn;
	u8 guid[16];
	u32 generation;
	u32 volsig;
	u32 flags;
};

/**
 * struct refs_mlog - an opened log (FR-008, FR-009)
 * @area_lcn: first cluster of the log area (F-LOG-001, real)
 * @area_clusters: its size in clusters
 * @blocks: its size in 4 KiB blocks (F-LOG-002)
 * @ctl_lcn: the clusters of the two control blocks
 * @ctl: both control blocks as read, 2 x 4096 bytes (owned)
 * @ctl_ok: which of them validate
 * @kept: the control block the reader keeps (F-LOG-009), 0 or 1
 * @seq: the write sequence of each block (+0x00)
 * @start_lsn: the kept area's log start (+0x18)
 * @end_lsn: the kept area's end (+0x20)
 * @guid: the log GUID (+0x28)
 * @generation: the kept area's generation (+0x38)
 * @flags: the kept area's flags (+0x3C)
 * @volsig: the volume signature (+0x04 of every block, F-LOG-003)
 * @poff: the kept control record's payload offset (0x38 or 0x40)
 * @form: its record header form (+0x34, F-LOG-004)
 * @ckpt_lsn: the newest checkpoint's log position (F-CKPT-010)
 */
struct refs_mlog {
	u64 area_lcn;
	u64 area_clusters;
	u64 blocks;
	u64 ctl_lcn[2];
	u8 *ctl;
	bool ctl_ok[2];
	int kept;
	u64 seq[2];
	u64 start_lsn;
	u64 end_lsn;
	u8 guid[16];
	u32 generation;
	u32 flags;
	u32 volsig;
	u32 poff;
	u32 form;
	u64 ckpt_lsn;
};

/**
 * enum refs_mlog_end - why the window ended (FR-012)
 * @REFS_MLOG_END_HEADER: signature, volume signature, block or header size
 * @REFS_MLOG_END_GUID: another log GUID
 * @REFS_MLOG_END_LSN: an LSN other than the expected one (an older pass)
 * @REFS_MLOG_END_PREV: a previous LSN that does not name the entry before
 * @REFS_MLOG_END_GEN: a generation below the highest seen
 * @REFS_MLOG_END_CSUM: the block checksum fails (F-LOG-018)
 * @REFS_MLOG_END_BOUND: the walk visited every block of the area
 * @REFS_MLOG_END_READ: a read error
 */
enum refs_mlog_end {
	REFS_MLOG_END_HEADER,
	REFS_MLOG_END_GUID,
	REFS_MLOG_END_LSN,
	REFS_MLOG_END_PREV,
	REFS_MLOG_END_GEN,
	REFS_MLOG_END_CSUM,
	REFS_MLOG_END_BOUND,
	REFS_MLOG_END_READ,
};

/**
 * struct refs_mlog_win - the replay window (FR-011 to FR-013)
 * @lsn: the entries in LSN order (owned)
 * @n: their number
 * @cap: room in @lsn
 * @end: why the scan stopped
 * @end_lsn: the LSN where it stopped (the next one expected)
 * @dropped: FR-013: valid entries after a damaged one, ignored as Windows
 *	does; 0 for a torn last entry
 * @ctl_skipped: control records met in the scan (F-LOG-010)
 */
struct refs_mlog_win {
	u64 *lsn;
	u32 n;
	u32 cap;
	enum refs_mlog_end end;
	u64 end_lsn;
	u32 dropped;
	u32 ctl_skipped;
};

/**
 * struct refs_mlog_rec - one redo record (F-LOG-004), valid during the call
 * @lsn: the LSN of the entry that holds it
 * @batch: the batch's number in its entry, from 0
 * @index: the record's number in its batch, from 0
 * @op: the operation code (F-LOG-006)
 * @flags: the record's flags (+0x2C)
 * @clock: the volume clock (+0x18, F-LOG-011)
 * @aclock: the allocator clock (+0x20, F-LOG-011)
 * @rec: the record's bytes
 * @len: their number
 * @npath: path elements (F-LOG-005)
 * @nval: values
 */
struct refs_mlog_rec {
	u64 lsn;
	u32 batch;
	u32 index;
	u32 op;
	u32 flags;
	u64 clock;
	u64 aclock;
	const u8 *rec;
	u32 len;
	u32 npath;
	u32 nval;
};

typedef int (*refs_mlog_fn)(void *ctx, const struct refs_mlog_rec *r);

/* The records of an entry: lenient (F3) or strict (the replay) */
#define REFS_MLOG_STRICT	0x1

u32 refs_mlog_csum(const u8 *blk, size_t len);
bool refs_mlog_csum_ok(const u8 *blk);
int refs_mlog_ctl_build(u32 minor, const struct refs_mlog_ctl *c, u8 *blk);
int refs_mlog_ctl_next(const struct refs_mlog *log, u64 seq, u64 start,
		       u64 end, u32 generation, u32 w44, u8 *blk);
u32 refs_mlog_ctl_w44(const struct refs_mlog *log, int i);
int refs_mlog_find(struct refs_volume *vol, u64 *start, u64 *end,
		   u64 *clusters, u64 ctl[2]);
int refs_mlog_open(struct refs_volume *vol, struct refs_mlog *log,
		   enum refs_rwhy *why, u64 *detail);
void refs_mlog_close(struct refs_mlog *log);
int refs_mlog_read(struct refs_volume *vol, const struct refs_mlog *log,
		   u64 lsn, u8 *buf);
int refs_mlog_scan(struct refs_volume *vol, const struct refs_mlog *log,
		   u64 pos, struct refs_mlog_win *win, enum refs_rwhy *why,
		   u64 *detail);
void refs_mlog_win_free(struct refs_mlog_win *win);
#if defined(REFS_FS_WRITE) || !defined(__KERNEL__)
int refs_mlog_pending(struct refs_volume *vol, u32 *n);
#else
/* the driver without the writer has no log code: such a volume counts as clean */
static inline int refs_mlog_pending(struct refs_volume *vol, u32 *n)
{
	*n = 0;
	return 0;
}
#endif
int refs_mlog_records(const u8 *buf, u32 len, u64 lsn, u32 poff,
		      unsigned int flags, refs_mlog_fn fn, void *ctx);
int refs_mlog_path(const struct refs_mlog_rec *r, u32 i, u32 *holder,
		   u32 *schema, const u8 **key, u32 *klen);
int refs_mlog_value(const struct refs_mlog_rec *r, u32 i, const u8 **val,
		    u32 *len);
int refs_mlog_discard_pos(u64 start, u64 *pos);
const char *refs_rwhy_text(enum refs_rwhy why);
const char *refs_mlog_end_text(enum refs_mlog_end end);

#endif /* REFS_MLOG_H */
