/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wusn.h - the change journal writer (spec 036): USN_RECORD_V3
 * records per operation while the journal is on, their place in the
 * journal stream (page skips, wrap), the per-handle reason sets and the
 * clean-dismount payload.
 *
 * Facts: F-USN-001 to F-USN-006, F-USN-008, F-USN-009 (usn.md); F-WR-032,
 * F-WR-047, F-WR-055, F-WR-060 (write-side.md);
 * F-REC-019 (records.md).
 *
 * A NULL journal is the journal-off null object: every call returns 0 at
 * once and changes nothing, so 034 and 035 call the hooks unconditionally.
 * Not locked: the caller serialises (the namespace lock of 037/038).
 */
#ifndef REFS_WUSN_H
#define REFS_WUSN_H

#include "refs_env.h"
#include "refs_wver.h"

/* Reason values (F-USN-008; the same on 3.4, 3.7, 3.14) */
#define REFS_USN_DATA_OVERWRITE		0x00000001u
#define REFS_USN_DATA_EXTEND		0x00000002u
#define REFS_USN_DATA_TRUNC		0x00000004u
#define REFS_USN_NAMED_DATA_OVERWRITE	0x00000010u
#define REFS_USN_NAMED_DATA_EXTEND	0x00000020u
#define REFS_USN_NAMED_DATA_TRUNC	0x00000040u
#define REFS_USN_FILE_CREATE		0x00000100u
#define REFS_USN_FILE_DELETE		0x00000200u
#define REFS_USN_EA_CHANGE		0x00000400u	/* F-USN-007 */
#define REFS_USN_SECURITY		0x00000800u
#define REFS_USN_RENAME_OLD		0x00001000u
#define REFS_USN_RENAME_NEW		0x00002000u
#define REFS_USN_BASIC_INFO		0x00008000u
#define REFS_USN_HARD_LINK		0x00010000u
#define REFS_USN_ENCRYPTION		0x00040000u	/* F-FEAT-072 F-2 */
#define REFS_USN_REPARSE		0x00100000u
#define REFS_USN_STREAM_CHANGE		0x00200000u
#define REFS_USN_INTEGRITY		0x00800000u
#define REFS_USN_CLOSE			0x80000000u

/*
 * The reasons whose values F-USN-008 states (Data truncation, Named data
 * overwrite and Security change added by Q-103 part 8 (1); EA change by
 * F-USN-007, spec 050 FR-017; Encryption change by F-FEAT-072 F-2,
 * spec 054); any other reason is refused.
 */
#define REFS_USN_STATED	(REFS_USN_DATA_OVERWRITE | REFS_USN_DATA_EXTEND | \
			 REFS_USN_DATA_TRUNC | REFS_USN_NAMED_DATA_OVERWRITE | \
			 REFS_USN_NAMED_DATA_EXTEND | REFS_USN_NAMED_DATA_TRUNC | \
			 REFS_USN_FILE_CREATE | REFS_USN_FILE_DELETE | \
			 REFS_USN_EA_CHANGE | REFS_USN_SECURITY | \
			 REFS_USN_RENAME_OLD | REFS_USN_RENAME_NEW | \
			 REFS_USN_BASIC_INFO | REFS_USN_HARD_LINK | \
			 REFS_USN_REPARSE | REFS_USN_STREAM_CHANGE | \
			 REFS_USN_INTEGRITY | REFS_USN_ENCRYPTION | \
			 REFS_USN_CLOSE)

/* Record layout (F-USN-003; length rule F-WR-060 part 3) */
#define REFS_WUSN_HDR		76u
#define REFS_WUSN_PAGE		4096u
#define REFS_WUSN_NAME_MAX	255u
/* Most queued records between two commits (a bound of ours, III) */
#define REFS_WUSN_QUEUE_MAX	65536u

/* The one maximum size of a 1.x journal the facts state (F-V1X-054) */
#define REFS_WUSN_MAX_V1X	0x2000000u

/**
 * refs_wusn_ref() - a file or parent reference of a record
 * @vkey: version key (refs_wver_key())
 * @dir: object ID of the folder that holds the file, or the folder's own
 * @number: the file number, 0 for a folder
 * @ref: gets the two halves: the number first (F-USN-006), on 1.x the
 *	object ID first (F-V1X-019, F-V1X-048 (b))
 */
static inline void refs_wusn_ref(u8 vkey, u64 dir, u64 number, u64 ref[2])
{
	bool v1x = refs_wver_rf1x(vkey);

	ref[0] = v1x ? dir : number;
	ref[1] = v1x ? number : dir;
}

/**
 * struct refs_wusn_ent - what a record says about its entry
 * @file: file reference (refs_wusn_ref()): file number, directory object
 *	ID; a directory's own reference is (0, its object ID)
 * @parent: the parent directory's own reference (F-USN-006)
 * @time: the operation time, FILETIME (F-WR-060)
 * @attributes: the attributes as Windows reports them (F-WR-032)
 * @name: the name, UTF-16LE
 * @name_units: its length in code units (at most 255; 0 only for the
 *	deferred delete of a file whose last name is gone, F-USN-009)
 */
struct refs_wusn_ent {
	u64 file[2];
	u64 parent[2];
	u64 time;
	u32 attributes;
	const u8 *name;
	u16 name_units;
};

/**
 * struct refs_wusn_hctx - the reason set of one open handle (F-WR-060
 *	part 2); zero-initialised by the caller at open
 * @reasons: the reasons gathered so far
 */
struct refs_wusn_hctx {
	u32 reasons;
};

/**
 * struct refs_wusn_q - one queued record (no USN yet)
 * @next: the next queued record
 * @ent: its entry fields; @ent.name points into @name
 * @reason: its reason set
 * @usn: its USN, given when it was queued
 * @off: its stream offset
 * @name: a copy of the name
 */
struct refs_wusn_q {
	struct refs_wusn_q *next;
	struct refs_wusn_ent ent;
	u32 reason;
	u64 usn;
	u64 off;
	u8 name[2 * REFS_WUSN_NAME_MAX];
};

/**
 * struct refs_wusn - the change journal of one mount
 * @vkey: version key (refs_wver_key())
 * @journal_id: the journal ID (the journal file's times, F-USN-001)
 * @max_size: the maximum size (0xF0, F-USN-002), equal to @size
 * @size: the stream length (a multiple of 4 KiB)
 * @first: First USN (payload, F-USN-004/005)
 * @next: Next USN
 * @w: W, the USN at stream offset 0 since the last wrap (0 before one)
 * @e: E, the stream offset where the part below W ends (F-USN-005)
 *	(@first to @e include the queued records)
 * @disk: First, Next, W, E as of the last commit (or the mount)
 * @last_usn: the USN of the last record queued (for +0x40, F-REC-019)
 * @head: the queued records, oldest first
 * @tail: the last queued record
 * @queued: their number
 * @queued_bytes: their encoded length
 * @unw: 3.1/3.2: the stream is written from VCN 0 up to @written clusters
 *	and unwritten (0x40) after it, in one contiguous run (F-WR-132 W-13);
 *	a commit converts the clusters its records reach
 * @vlcn0: with @unw, the virtual LCN of VCN 0
 * @clusters: with @unw, the clusters of the stream
 * @written: with @unw, the written clusters from VCN 0
 * @cluster_size: with @unw, bytes per cluster
 */
struct refs_wusn {
	u8 vkey;
	u64 journal_id;
	u64 max_size;
	u64 size;
	u64 first, next, w, e;
	u64 disk[4];
	u64 last_usn;
	struct refs_wusn_q *head, *tail;
	u32 queued;
	u32 queued_bytes;
	bool unw;
	u64 vlcn0;
	u64 clusters;
	u64 written;
	u32 cluster_size;
};

/**
 * struct refs_wusn_sink - where a commit puts its results
 * @ctx: passed back
 * @read_page: read the 4 KiB at stream offset @off (the page that holds
 *	Next USN, to keep the records below it)
 * @write_page: write the 4 KiB at stream offset @off in place (F-WR-047
 *	(1): the writer never allocates)
 * @patch_si: set +0x40 = @usn and +0x48 = @journal_id in the standard
 *	information of the entry with file reference @file (F-REC-019,
 *	F-WR-047 (4)); -ENOENT for an entry the operation deleted is ignored;
 *	NULL when the operations patch their entries themselves (with
 *	@last_usn after their hooks)
 */
struct refs_wusn_sink {
	void *ctx;
	int (*read_page)(void *ctx, u64 off, u8 *page);
	int (*write_page)(void *ctx, u64 off, const u8 *page);
	int (*patch_si)(void *ctx, const u64 file[2], u64 usn, u64 journal_id);
};

/**
 * struct refs_wusn_mark - the journal state before an operation, to undo
 *	its records when the operation fails (refs_wusn_rollback())
 * @st: First, Next, W, E
 * @tail: the last queued record
 * @queued: the number of queued records
 * @queued_bytes: their length
 * @last_usn: the last record's USN
 */
struct refs_wusn_mark {
	u64 st[4];
	struct refs_wusn_q *tail;
	u32 queued;
	u32 queued_bytes;
	u64 last_usn;
};

/* records */
u32 refs_wusn_rec_len(u16 name_units);
int refs_wusn_rec_encode(const struct refs_wusn_ent *ent, u64 usn, u32 reason,
			 u8 *out, u32 size);
int refs_wusn_place(struct refs_wusn *j, u32 len, u64 *usn, u64 *off,
		    bool *wrapped);
u64 refs_wusn_offset(const struct refs_wusn *j, u64 usn);
u64 refs_wusn_first_usn(u64 next, u64 max_size);

/* state */
struct refs_ns;
struct refs_wext_map;
int refs_wusn_info_row(const u8 *key, u32 klen, const u8 *val, u32 vlen,
		       bool simple, u64 *max_size, u64 *journal_id);
int refs_wusn_open(struct refs_ns *ns, struct refs_wusn **out);
int refs_wusn_open_recreated(struct refs_ns *ns, struct refs_wusn **out);
void refs_wusn_close(struct refs_wusn *j);
int refs_wusn_init(struct refs_wusn *j, u8 vkey, u64 journal_id,
		   u64 max_size, u64 size, const u64 payload[4]);
void refs_wusn_release(struct refs_wusn *j);
void refs_wusn_payload(const struct refs_wusn *j, u64 out[4]);
void refs_wusn_mark(const struct refs_wusn *j, struct refs_wusn_mark *m);
void refs_wusn_rollback(struct refs_wusn *j, const struct refs_wusn_mark *m);

/* hooks of 034 and 035 */
int refs_wusn_queue(struct refs_wusn *j, const struct refs_wusn_ent *ent,
		    u32 reason);
int refs_wusn_check(const struct refs_wusn *j, u32 reasons);
int refs_wusn_note(struct refs_wusn *j, struct refs_wusn_hctx *h,
		   const struct refs_wusn_ent *ent, u32 reason);
int refs_wusn_close_handle(struct refs_wusn *j, struct refs_wusn_hctx *h,
			   const struct refs_wusn_ent *ent);
int refs_wusn_rename(struct refs_wusn *j, const struct refs_wusn_ent *old,
		     const struct refs_wusn_ent *new,
		     const struct refs_wusn_ent *target);
int refs_wusn_link(struct refs_wusn *j, const struct refs_wusn_ent *ent);

/**
 * enum refs_wusn_unlink - which kind of name removal (FR-013, FR-014)
 * @REFS_WUSN_UL_LAST: the last name of a file whose record is a 0x30 row,
 *	rmdir, a junction or symlink delete
 * @REFS_WUSN_UL_LAST_LINKED: the last name of a file whose record is a
 *	0x40 row (once linked or moved)
 * @REFS_WUSN_UL_ONE_OF: one name of a file that keeps others
 * @REFS_WUSN_UL_OPEN_HIDE: the delete of a file another handle keeps
 *	open: on 3.14 its name goes at once (F-USN-009); nothing on 3.4, 3.7
 * @REFS_WUSN_UL_OPEN: the last close of such a file (F-USN-009)
 * @REFS_WUSN_UL_HOLD_GO: 3.7, the first name of a file that goes while
 *	the file is open (F-USN-010)
 * @REFS_WUSN_UL_HOLD_CLOSE: 3.7, the file's last close after a name went
 *	while it was open, names remaining (F-USN-010)
 * @REFS_WUSN_UL_OPEN_GONE: 3.7, the delete of the last name of a file at
 *	its last close after another name went while it was open (F-USN-010)
 * @REFS_WUSN_UL_REPLACED: one name of a file that keeps others, replaced
 *	by a rename or move over it: one "Hard link change | Close" with the
 *	replaced name on 3.7 and 3.14 (F-WR-124)
 */
enum refs_wusn_unlink {
	REFS_WUSN_UL_LAST,
	REFS_WUSN_UL_LAST_LINKED,
	REFS_WUSN_UL_ONE_OF,
	REFS_WUSN_UL_OPEN_HIDE,
	REFS_WUSN_UL_OPEN,
	REFS_WUSN_UL_HOLD_GO,
	REFS_WUSN_UL_HOLD_CLOSE,
	REFS_WUSN_UL_OPEN_GONE,
	REFS_WUSN_UL_REPLACED,
};

int refs_wusn_unlink(struct refs_wusn *j, enum refs_wusn_unlink kind,
		     const struct refs_wusn_ent *removed,
		     const struct refs_wusn_ent *remaining);

int refs_wusn_commit(struct refs_wusn *j, const struct refs_wusn_sink *s);
u64 refs_wusn_written_need(const struct refs_wusn *j);
int refs_wusn_split31(struct refs_wext_map *m, u64 need);
bool refs_wusn_want_commit(const struct refs_wusn *j);

struct refs_cmap;
struct refs_dev;
struct refs_stream;
struct refs_vbr;

/**
 * struct refs_wusn_io - the journal stream of a mounted volume as a sink
 * @s: the journal stream (reader)
 * @dev: the writable device
 * @v: the volume geometry
 * @cmap: the container map (3.1/3.2: the stream's clusters by VCN)
 * @j: the journal (3.1/3.2: where the stream lies, @j->unw)
 * @buf: one cluster
 * @buf_cl: the stream cluster @buf holds, U64_MAX for none (read, patch, write of a 64 KiB cluster)
 */
struct refs_wusn_io {
	struct refs_stream *s;
	struct refs_dev *dev;
	const struct refs_vbr *v;
	const struct refs_cmap *cmap;
	const struct refs_wusn *j;
	u8 *buf;
	u64 buf_cl;
};

int refs_wusn_io_open(struct refs_ns *ns, struct refs_dev *dev,
		      struct refs_wusn_io *io, struct refs_wusn_sink *sink);
void refs_wusn_io_close(struct refs_wusn_io *io);

#endif /* REFS_WUSN_H */
