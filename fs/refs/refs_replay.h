/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_replay.h - redo-log replay and R1 (spec 041): the analysis of the
 * window (refs_rplan.c), the overlay device (refs_rovl.c), the apply pass
 * (refs_rapply.c) and the entry point with the write sequence
 * (refs_rwrite.c). One engine for the kernel, refs-fuse and the tools:
 * R1 is the replay with the overlay as its device; a read-write replay is
 * R1 followed by writing the overlay to the volume in Windows' order.
 *
 * The mount paths call one function, refs_replay_prepare(); see
 * specs/041-redo-replay/IMPL-NOTES.md.
 */
#ifndef REFS_REPLAY_H
#define REFS_REPLAY_H

#include "refs_mlog.h"

/* FR-022, Open 4 (owner 2026-12-10): staged pages held in memory */
#define REFS_REPLAY_MAX_BYTES	(64ULL << 20)

/* Flags of refs_rplan_build() and refs_replay_prepare() */
#define REFS_REPLAY_UNVERIFIED	0x1	/* unverified=replay (FR-007) */
#define REFS_REPLAY_OWN_BASE	0x2	/* the overlay owns the device */

/* The option's value for -o unverified= and --unverified (FR-007) */
#define REFS_REPLAY_UNVERIFIED_NAME	"replay"

/**
 * enum refs_rtx_fate - what the analysis decided for a transaction
 *	(FR-015, FR-017, FR-045)
 * @REFS_RTX_APPLY: applied
 * @REFS_RTX_SKIP_OBJTAB: skipped: object 0x2, the object table
 * @REFS_RTX_SKIP_FLUSHED: skipped: the object was flushed after the entry
 * @REFS_RTX_SKIP_ACLOCK: skipped: an allocator record older than the
 *	checkpoint's allocator clock
 * @REFS_RTX_SKIP_NOROW: skipped: the object has no object-table row
 * @REFS_RTX_SKIP_NOCOMMIT: skipped: no commit before the end of the window
 * @REFS_RTX_REFUSE: the transaction refuses the replay
 */
enum refs_rtx_fate {
	REFS_RTX_APPLY,
	REFS_RTX_SKIP_OBJTAB,
	REFS_RTX_SKIP_FLUSHED,
	REFS_RTX_SKIP_ACLOCK,
	REFS_RTX_SKIP_NOROW,
	REFS_RTX_SKIP_NOCOMMIT,
	REFS_RTX_REFUSE,
};

/**
 * struct refs_rtx - one transaction of the window
 * @lsn: the entry that holds its first record
 * @first: the index of its first record in window order
 * @last: the index of its last record (its commit)
 * @obj: the object of its first path element
 * @flushed: that object's last flushed LSN (F-OBJ-009 +0x18), when read
 * @ops: bit per operation code below 64 that its records use
 * @maxid: the highest object ID its records name at path level 0
 * @aclock: its first record's allocator clock (+0x20)
 * @create: it starts with an OpenTable of a one-element path (FR-017)
 * @need: the ledger rows below V its records rely on (bit per enum refs_rled)
 * @fate: what the analysis decided
 * @why: with REFS_RTX_REFUSE, the reason
 * @detail: the value the reason names
 */
struct refs_rtx {
	u64 lsn;
	u32 first;
	u32 last;
	u64 obj;
	u64 flushed;
	u64 ops;
	u64 maxid;
	u64 aclock;
	bool create;
	u32 need;
	enum refs_rtx_fate fate;
	enum refs_rwhy why;
	u64 detail;
};

/**
 * struct refs_rhold - a cluster run the replay must not place a page on
 *	(FR-024)
 * @lcn: first cluster
 * @n: clusters
 */
struct refs_rhold {
	u64 lcn;
	u64 n;
};

/**
 * struct refs_rmark - an object and its flushed LSN for the skip rule
 *	(F-LOG-011 "Exact rule"): a collected 0x12 record's, or 0 for an
 *	object a creation decided
 * @obj: the object ID
 * @lsn: the flushed LSN
 */
struct refs_rmark {
	u64 obj;
	u64 lsn;
};

/**
 * struct refs_rplan - the analysis of a window (FR-008 to FR-024)
 * @log: the opened log
 * @win: the window
 * @tx: its transactions in order
 * @ntx: their number
 * @txcap: room in @tx
 * @hold: the runs of FR-024, sorted and merged
 * @nhold: their number
 * @holdcap: room in @hold
 * @nrec: records in the window
 * @applied: transactions to apply
 * @skipped: transactions skipped
 * @max_obj: the highest object ID named in an applied transaction (FR-027)
 * @est_bytes: the estimate of the staged pages (FR-022)
 * @discard: the discard position (FR-034)
 * @need_unverified: ledger entries below V the replay relies on (FR-007)
 * @why: the first refusal, REFS_RWHY_OK when the window may be replayed
 * @detail: the value it names
 * @text: the refusal line's reason (FR-043), "" without one
 * @aclock: the newest checkpoint's allocator clock (+0x68)
 * @flags: the flags the plan was built with (REFS_REPLAY_UNVERIFIED)
 * @cluster_size: the volume's cluster size
 * @upgraded: a 3.4 volume Server 2025 upgraded to 3.14 (FR-021): its
 *	records may name only the forms F-LOG-019's third pass saw there
 * @w11: a 3.14 volume Windows 11 formatted (checkpoint flags 0x682,
 *	F-CKPT-028, F-VBR-034): replayed only with its own log in the 0x38
 *	form at 4 KiB clusters (redolog.md "Replay of a 0x38 log on 3.14")
 * @complete: the newest checkpoint is the discard checkpoint of a replay
 *	cut before its last control write: the replay is part of it
 *	(F-WR-062 step 4 and "A cut right after the discard checkpoint")
 * @memory: the replay is built for R1 only (REFS_REPLAY_MEMORY), never
 *	written: set by refs_replay_prepare() before the apply pass
 * @fl: the collected 0x12 records of the window, by object (F-LOG-011)
 * @nfl: their number
 * @flcap: room in @fl
 * @ex: objects created by the transactions decided so far (flushed LSN 0)
 * @nex: their number
 * @excap: room in @ex
 */
struct refs_rplan {
	struct refs_mlog log;
	struct refs_mlog_win win;
	struct refs_rtx *tx;
	u32 ntx;
	u32 txcap;
	struct refs_rhold *hold;
	u32 nhold;
	u32 holdcap;
	u32 nrec;
	u32 applied;
	u32 skipped;
	u64 max_obj;
	u64 est_bytes;
	u64 discard;
	u32 need_unverified;
	enum refs_rwhy why;
	u64 detail;
	char text[REFS_RWHY_LEN];
	u64 aclock;
	unsigned int flags;
	u32 cluster_size;
	bool upgraded;
	bool w11;
	bool complete;
	bool memory;
	struct refs_rmark *fl;
	u32 nfl;
	u32 flcap;
	struct refs_rmark *ex;
	u32 nex;
	u32 excap;
};

/**
 * enum refs_rconf - the confidence of a fact (constitution V)
 * @REFS_RCONF_V: verified
 * @REFS_RCONF_D: from the driver (decompiled), not verified black-box
 * @REFS_RCONF_H: a hypothesis
 */
enum refs_rconf {
	REFS_RCONF_V,
	REFS_RCONF_D,
	REFS_RCONF_H,
};

/**
 * struct refs_rledger - one row of the replay's ledger (FR-007): a fact the
 *	replay relies on, what for, and its confidence. A row below V makes
 *	the replay need unverified=replay. tests/format/facts-used.py reads
 *	this table.
 * @fact: the fact's ID
 * @use: what the replay uses it for
 * @conf: its confidence for that use
 */
struct refs_rledger {
	const char *fact;
	const char *use;
	enum refs_rconf conf;
};

/* Ledger rows the analysis and the apply pass refer to by index */
enum refs_rled {
	REFS_RLED_PLACE,	/* F-LOG-001, F-LOG-002 */
	REFS_RLED_RECORD,	/* F-LOG-004 */
	REFS_RLED_PATH,		/* F-LOG-005: paths, the pathless record */
	REFS_RLED_CSUM,		/* F-LOG-008 */
	REFS_RLED_KEPT,		/* F-WR-062: the kept control block's start */
	REFS_RLED_WINDOW,	/* F-LOG-019: window, transactions, skip, order */
	REFS_RLED_END,		/* F-LOG-010: the D reasons that end a window */
	REFS_RLED_NOCOMMIT,	/* F-LOG-011: no commit at the end */
	REFS_RLED_HANDLER,	/* F-LOG-019: the handlers checked black-box */
	REFS_RLED_UPDOFF,	/* F-LOG-019: 0x03 value 2 as an offset (H) */
	REFS_RLED_DISCARD,	/* F-LOG-014, F-WR-062 */
	REFS_RLED_WRAP,		/* F-LOG-017 */
	REFS_RLED_DAMAGE,	/* F-LOG-018 */
	REFS_RLED_JOURNAL,	/* F-WR-047: the journal ID at a replay mount */
	REFS_RLED_CLONE,	/* F-LOG-012: 0x0A values 1 to 3 (H) */
	REFS_RLED_INTEG,	/* F-LOG-012: 0x0D integrity information (D) */
	REFS_RLED_SFLAGS,	/* F-LOG-012: 0x1F stream flags (D) */
	REFS_RLED_ROWFLAGS,	/* F-LOG-019: 0x01 row flags AND 0x3 */
	REFS_RLED_RCPAGE,	/* F-WR-017: root 6 and 11 pages in 0x20's range */
	REFS_RLED_ATTRLEN,	/* F-REC-027: an attribute's prefix total */
	REFS_RLED_UPGRADED,	/* F-LOG-019: 3.4 upgraded to 3.14, new forms */
	REFS_RLED_COUNT,
};

extern const struct refs_rledger refs_rledger[REFS_RLED_COUNT];

/**
 * struct refs_rcode - an operation code of the allow-list (FR-019, FR-025)
 * @op: the code
 * @seen: written by Windows in the lab (F-LOG-006)
 * @gap: the open gap of its handler (QUESTIONS-DRAFT.md), 0 when none
 * @led: the ledger row of its handler
 * @nval_min: fewest values (FR-020)
 * @nval_max: most values
 */
struct refs_rcode {
	u8 op;
	bool seen;
	u8 gap;
	u8 led;
	u8 nval_min;
	u8 nval_max;
};

const struct refs_rcode *refs_rplan_code(u32 op);
bool refs_rplan_native_form(u8 minor, u32 vbr, u32 ck);
bool refs_replay_needed(const struct refs_volume *vol);
int refs_rplan_build(struct refs_volume *vol, unsigned int flags,
		     struct refs_rplan *p);
void refs_rplan_free(struct refs_rplan *p);
const char *refs_rtx_fate_text(enum refs_rtx_fate fate);
int refs_rplan_value_form(const struct refs_mlog_rec *r);
u32 refs_rplan_run_flags(const struct refs_mlog_rec *r);
int refs_rplan_embedded_path(const u8 *v, u32 len, u32 i, u32 *holder,
			     u32 *schema, const u8 **key, u32 *klen);
const char *refs_rplan_ledger_text(u32 mask);
int refs_rplan_flushed(struct refs_volume *vol, u64 id, u64 *lsn);
void refs_rplan_text(struct refs_rplan *p);
void refs_rwhy_format(enum refs_rwhy why, u64 detail, char *buf, size_t len);

/* The overlay device (refs_rovl.c) */
int refs_rovl_create(struct refs_dev *base, bool own_base, u64 limit,
		     struct refs_dev **out);
u64 refs_rovl_bytes(const struct refs_dev *dev);
u32 refs_rovl_flushes(const struct refs_dev *dev);
void refs_rovl_freeze(struct refs_dev *dev);
void refs_rovl_own_base(struct refs_dev *dev);
int refs_rovl_each(const struct refs_dev *dev,
		   int (*fn)(void *ctx, u64 off, const u8 *data), void *ctx);

/* The apply pass (refs_rapply.c) */
int refs_rapply_run(struct refs_volume *vol, struct refs_rplan *p,
		    const u16 *upcase);
int refs_rapply_journal(struct refs_volume *vol, const u16 *upcase, u64 clock,
			u64 now);

/**
 * enum refs_replay_mode - what refs_replay_prepare() does
 * @REFS_REPLAY_MEMORY: R1: the replay into an overlay that the caller
 *	opens the volume on; nothing is written to the device
 * @REFS_REPLAY_WRITE: a read-write mount: the replay is written to the
 *	device in Windows' order (FR-031 to FR-035)
 */
enum refs_replay_mode {
	REFS_REPLAY_MEMORY,
	REFS_REPLAY_WRITE,
};

/**
 * struct refs_replay - the result of refs_replay_prepare()
 * @dev: REFS_REPLAY_MEMORY: the overlay to open the volume on (the
 *	caller's; release with refs_dev_put(); it owns the device with
 *	REFS_REPLAY_OWN_BASE)
 * @first_lsn: the window's first entry (FR-042)
 * @last_lsn: its last entry
 * @entries: entries in the window
 * @applied: transactions applied
 * @skipped: transactions skipped
 * @dropped: FR-013: valid entries after a damaged one
 * @bad_lsn: the damaged entry
 * @clock: the discard checkpoint's clock
 * @complete: the replay was already in the newest checkpoint: nothing was
 *	applied; R1 reads the device as it is (@dev NULL)
 * @journal: a read-write replay of a volume whose change journal is on:
 *	the caller recreates it with refs_replay_journal() (FR-040)
 * @discard: its log position
 * @why: the refusal, REFS_RWHY_OK on success
 * @detail: the value it names
 * @msg: the refusal line's reason (FR-043)
 */
struct refs_replay {
	struct refs_dev *dev;
	u64 first_lsn;
	u64 last_lsn;
	u32 entries;
	u32 applied;
	u32 skipped;
	u32 dropped;
	u64 bad_lsn;
	u64 clock;
	u64 discard;
	bool complete;
	bool journal;
	enum refs_rwhy why;
	u64 detail;
	char msg[REFS_RWHY_LEN];
};

/**
 * struct refs_rwrite_ctl - writes the control blocks of steps 2 and 5
 *	(FR-032, FR-035, F-WR-062)
 * @write: write the blocks of step @step (2 or 5) of the plan @p; @clock
 *	is the discard checkpoint's clock
 * @ctx: passed to @write
 *
 * refs_rwrite_run() takes refs_rwrite_ctl_std when given NULL; the tests
 * wrap it to cut the sequence at any write.
 */
struct refs_rwrite_ctl {
	int (*write)(void *ctx, struct refs_dev *dev,
		     const struct refs_rplan *p, int step, u64 clock);
	void *ctx;
};

extern const struct refs_rwrite_ctl refs_rwrite_ctl_std;

int refs_replay_prepare(struct refs_dev *dev, const struct refs_open_opts *oo,
			enum refs_replay_mode mode, unsigned int flags,
			struct refs_replay *out);
void refs_replay_log(const struct refs_replay *r);
int refs_replay_journal(struct refs_dev *dev, const struct refs_open_opts *oo,
			struct refs_replay *r, u64 now);
int refs_rwrite_run(struct refs_dev *dev, struct refs_dev *ovl,
		    const struct refs_rplan *p, const struct refs_volume *vol,
		    const struct refs_rwrite_ctl *ctl);
int refs_rwrite_step1(struct refs_dev *dev, const struct refs_volume *vol,
		      u8 *out);

#endif /* REFS_REPLAY_H */
