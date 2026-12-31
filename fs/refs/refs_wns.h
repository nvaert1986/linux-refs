/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wns.h - the namespace operations of the writer (spec 034): the
 * per-version policy table (refs_wpolicy_ns.c) and, as the operations are
 * added, their public interface for refs-fuse (037) and the kernel (038).
 */
#ifndef REFS_WNS_H
#define REFS_WNS_H

#include "refs_env.h"

struct refs_volume;
struct refs_entry;

/* How a moved file is kept (F-WR-026) */
enum refs_wns_move {
	REFS_WNS_MOVE_RECORD,	/* 3.4: the record moves, form-1 0x20 row */
	REFS_WNS_MOVE_0X40,	/* 3.7, 3.14: a 0x40 row stays, form-2 row */
};

/* What rmdir keeps of a folder that moved records out (F-WR-114 part 2) */
enum refs_wns_rmdir {
	REFS_WNS_KEEP_OBJ_PC,	/* 3.4: object and parent-child row stay */
	REFS_WNS_KEEP_OBJ,	/* 3.7, 3.14: object stays, parent-child row goes */
};

/**
 * struct refs_wns_policy - what the namespace writer knows of one version;
 *	constants only, every one with its fact in refs_wpolicy_ns.c
 * @minor: version key (refs_wver_key())
 * @file_schema: schema of a file record (F-REC-003)
 * @dir_schema: schema of a directory record (F-REC-004)
 * @stream_schema: schema of a data stream table (F-REC-005)
 * @file_rec_len: length of a new file record; 0 = fit to size (F-WR-095)
 * @dir_rec_len: length of a new directory record; 0 = fit to size
 * @ref_row_len: length of a directory reference row (F-NS-017)
 * @i30_len: stored length of the $I30 row of a directory (F-WR-043)
 * @name_attr: key type of a directory's own name row, 0x38 or 0x39
 *	(F-WR-043)
 * @hard_links: hard links can be made (F-WR-055)
 * @move_form: see enum refs_wns_move
 * @rmdir_keep: see enum refs_wns_rmdir
 * @rec_counter: the file number counter is also at +0x58 of the
 *	directory's own record (F-WR-026)
 * @first_file: number of the first file of a new directory (F-WR-026)
 * @resident_empty: a new empty file holds a resident data row (F-WR-095)
 * @case_sensitive: directories can be case-sensitive, +0x24 bit 0x2
 *	(F-NS-024)
 * @reparse_create: a new file can get a reparse point (F-WR-134)
 * @rp_two_level: a file's record with a reparse point of any tag is
 *	two-level, a root over one leaf in the parent folder's table, for a
 *	new file and a set on an empty one (F-WR-134 R-10, R-11)
 * @rp_dir_two_level: a folder's own record whose reparse row does not fit
 *	its root becomes a root over one leaf in the folder's own table
 *	(F-WR-134 R-12); without it such a folder is refused (-ENOSPC)
 * @dir_two_level: the same for a folder whose name row does not fit
 *	(F-REC-008, F-WR-095); without it such a name is refused
 *	(-ENAMETOOLONG)
 */
struct refs_wns_policy {
	u8 minor;
	u16 file_schema;
	u16 dir_schema;
	u16 stream_schema;
	u32 file_rec_len;
	u32 dir_rec_len;
	u32 ref_row_len;
	u32 i30_len;
	u8 name_attr;
	bool hard_links;
	enum refs_wns_move move_form;
	enum refs_wns_rmdir rmdir_keep;
	bool rec_counter;
	u8 first_file;
	bool resident_empty;
	bool case_sensitive;
	bool reparse_create;
	bool rp_two_level;
	bool rp_dir_two_level;
	bool dir_two_level;
};

int refs_wns_policy_get(u8 vkey, const struct refs_wns_policy **out);
struct refs_vbr;
bool refs_wns_rules34(const struct refs_vbr *v);
bool refs_wns_new_name_1x(u8 vkey);
bool refs_wns_pc_1x(u8 vkey);
bool refs_wns_up37(const struct refs_vbr *v);
bool refs_wns_old_forms(const struct refs_vbr *v);
int refs_wns_policy_vbr(const struct refs_vbr *v,
			const struct refs_wns_policy **out);

struct refs_wtx;
struct refs_wpend;
struct refs_wids;
struct refs_wusn;
struct refs_wusn_hctx;

/**
 * struct refs_wns_ctx - what the namespace operations of one mount share
 * @upcase: the volume's upcase table (key order and name equality)
 * @pend: the pending deletes (FR-027), NULL when none are kept
 * @vol: the volume, for reading the streams of a file whose data a delete
 *	frees; NULL refuses such deletes
 * @is_open: tells whether file @number of directory @dir is open (a
 *	rename over an open file is EBUSY, owner 2026-12-06); NULL: none is
 * @open_ctx: passed to @is_open
 * @usn: the change journal (036), NULL when the volume has none; with a
 *	journal every operation writes its records (F-WR-032, F-WR-060,
 *	F-USN-008) or, where the facts do not state them, is refused with
 *	-EOPNOTSUPP. After a failed transaction the caller calls
 *	refs_wusn_release(), after a commit refs_wusn_commit() first.
 * @usn_h: the reason set of the open handle the operation runs through
 *	(F-WR-060 part 2; 037 sets it per call in a copy of the context and
 *	writes the Close record with refs_wns_usn_close()); NULL for a path
 *	operation (open, change, close: the reason, then with Close)
 * @usn_open_delete: refs_wns_unlink() is the last close of a file
 *	unlinked while open (FR-027): its journal record follows F-USN-009
 *	and, on 3.7 with open periods, F-USN-010 (refs_wns_hclose())
 * @check_only: refs_wns_unlink() runs every check it makes before its
 *	first change and returns, changing nothing and queueing no journal
 *	record (the unlink of an open file refuses at once what its delete
 *	at the last close would refuse, spec 038)
 */
struct refs_wns_ctx {
	const u16 *upcase;
	struct refs_wpend *pend;
	struct refs_volume *vol;
	bool (*is_open)(void *open_ctx, u64 dir, u64 number);
	void *open_ctx;
	struct refs_wusn *usn;
	struct refs_wusn_hctx *usn_h;
	bool usn_open_delete;
	bool check_only;
};

/**
 * struct refs_wns_new - what a create made
 * @number: the file number in its directory (F-WR-026)
 * @counter: the directory's counter after it
 */
struct refs_wns_new {
	u64 number;
	u64 counter;
};

int refs_wns_rec_key_cmp(const void *ctx, const u8 *a, u16 alen,
			 const u8 *b, u16 blen, int *res);
int refs_wns_sd_pick(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 parent, bool dir, u32 *hash, u32 *index);
int refs_wns_unlink(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units, u64 time);
int refs_wns_lookup(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units,
		    struct refs_entry *out, u8 *namebuf, bool *changed);
struct refs_record;
int refs_wns_stat_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, struct refs_record *r);
int refs_wns_other_name(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 number, u64 holder, u64 skip_dir, const u8 *skip,
			u16 skip_units, u64 *dir, u8 *name, u16 *units);
int refs_wns_rmdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 time);
int refs_wns_move(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		  u64 from, const u8 *name, u16 units, u64 to,
		  const u8 *nname, u16 nunits, u64 time);
int refs_wns_create(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units, u64 time,
		    struct refs_wns_new *out);
int refs_wns_create_rp(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, u64 time,
		       const u8 *rp, u32 rplen, struct refs_wns_new *out);
struct refs_row;

/**
 * struct refs_wns_extra - what refs_wns_create_ex() puts into a new file
 * @attr: the attributes of its standard information
 * @ea_size: the packed EA size at +0x50 of its standard information
 *	(3.14, F-REC-020; 0 without EA rows)
 * @rows: rows for its record, in key order
 * @nrows: their number (at most 8)
 * @rp: a reparse buffer set in the same step (as refs_wns_create_rp()),
 *	or NULL
 * @rplen: its length
 * @efs_restore: a raw EFS restore (spec 054): allowed into an encrypted
 *	folder (F-FEAT-072 F-12)
 */
struct refs_wns_extra {
	u32 attr;
	u32 ea_size;
	const struct refs_row *rows;
	u32 nrows;
	const u8 *rp;
	u32 rplen;
	bool efs_restore;
};

int refs_wns_create_ex(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, u64 time,
		       const struct refs_wns_extra *x, struct refs_wns_new *out);

/**
 * struct refs_wns_dev - a WSL device node (refs_wns_create_dev())
 * @tag: REFS_TAG_LX_CHR or REFS_TAG_LX_BLK
 * @uid: $LXUID
 * @gid: $LXGID
 * @mode: $LXMOD, the full st_mode (its type must match @tag)
 * @major: $LXDEV, first u32
 * @minor: $LXDEV, second u32
 */
struct refs_wns_dev {
	u32 tag;
	u32 uid;
	u32 gid;
	u32 mode;
	u32 major;
	u32 minor;
};

int refs_wns_create_dev(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 dir_id, const u8 *name, u16 units, u64 time,
			const struct refs_wns_dev *d, struct refs_wns_new *out);
struct refs_efsraw;
int refs_wns_efs_restore(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const u8 *name, u16 units, u64 time,
			 const struct refs_efsraw *r, struct refs_wns_new *out);
int refs_wns_rename(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *old, u16 old_units, const u8 *name,
		    u16 units, u64 time);
int refs_wns_link(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		  u64 dir_id, const u8 *name, u16 units, u64 to,
		  const u8 *nname, u16 nunits, u64 time);
int refs_wns_usn_close(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, u64 time);
int refs_wns_usn_note(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u32 reason,
		      u64 time);
int refs_wns_usn_hide(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time);
/**
 * struct refs_wns_hgone - what a close left for the driver to follow
 *	(refs_wns_hclose())
 * @removed: a hidden name went from the volume
 * @final: the file's last name goes with the file: the driver deletes it
 *	(refs-fuse now, the kernel at the eviction)
 * @dir_id: @removed: the directory of the name
 * @units: its length
 * @name: the name, UTF-16LE
 */
struct refs_wns_hgone {
	bool removed;
	bool final;
	u64 dir_id;
	u16 units;
	u8 name[2 * 255];
};

struct refs_whandle;
bool refs_wns_hperiods(const struct refs_wns_ctx *ns);
int refs_wns_hopen(const struct refs_wns_ctx *ns, u64 file_dir,
		   u64 file_number, u64 dir_id, const u8 *name, u16 units,
		   struct refs_whandle *wh);
bool refs_wns_hheld(const struct refs_wns_ctx *ns, u64 file_dir,
		    u64 file_number, u64 dir_id, const u8 *name, u16 units);
int refs_wns_hhide(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 file_dir, u64 file_number, u64 dir_id, const u8 *name,
		   u16 units, u64 time);
int refs_wns_hclose(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    struct refs_whandle *wh, u64 time,
		    struct refs_wns_hgone *out);
int refs_wns_settimes(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, const u64 *ctime,
		      const u64 *wtime, const u64 *atime, u64 time);
int refs_wns_setattr(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u32 attr, u64 time);
int refs_wns_chmod_attr(bool dir, u32 attr, u16 shown, u16 mode, u32 *out);
int refs_wns_chown_ok(u32 uid, u32 gid, u32 nuid, u32 ngid);

/**
 * refs_wns_ro_file() - is an entry a file the drivers keep unchanged
 * @dir: the entry is a directory
 * @attr: its attributes
 *
 * Owner decision of 2026-12-07 (specs 037, 038), refined 2026-12-08 to
 * follow Windows (F-WR-120): a file with the read-only attribute 0x1 is
 * not writable by anyone, root included, as a file with the immutable
 * flag on Linux: data writes, size changes, time changes and named stream
 * changes fail with EPERM until a chmod u+w (or an attribute xattr)
 * clears the attribute. Its rename and move are allowed (the attribute
 * stays); its delete and a rename over it: refs_wns_ro_del().
 *
 * Return: true for such a file.
 */
static inline bool refs_wns_ro_file(bool dir, u32 attr)
{
	return !dir && (attr & 0x1u);
}

/**
 * refs_wns_ro_del() - may an entry not be deleted or replaced
 * @attr: its attributes
 *
 * F-WR-120: Windows refuses the delete (and delete-on-close) of a file
 * with the read-only attribute 0x1, the rmdir of a folder with it, and a
 * rename that would replace a target with it, writing nothing. The
 * drivers answer EPERM (owner decision 2026-12-07, "like Windows").
 *
 * Return: true when unlink, rmdir or a replace of the entry is refused.
 */
static inline bool refs_wns_ro_del(u32 attr)
{
	return attr & 0x1u;
}

int refs_wns_stream_write(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 dir_id, const u8 *name, u16 units,
			  const u8 *sname, u16 sunits, const u8 *data,
			  u32 size, u64 time);
int refs_wns_stream_delete(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			   u64 dir_id, const u8 *name, u16 units,
			   const u8 *sname, u16 sunits, u64 time);
struct refs_wea_op;
int refs_wns_ea_set(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units,
		    const struct refs_wea_op *ops, u32 nops, u64 time);
int refs_wns_reparse_set(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const u8 *name, u16 units, const u8 *buf,
			 u32 len, u64 time);
int refs_wns_write(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 off,
		   const u8 *data, u32 len, u64 time);
int refs_wns_setsize(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u64 size, u64 time);
int refs_wns_sparse(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units, bool on, u64 time);
int refs_wns_integrity(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, bool on, u64 time);
int refs_wns_punch(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 off, u64 len,
		   u64 time);
int refs_wns_journal_written(struct refs_wtx *tx,
			     const struct refs_wns_ctx *ns, u64 need);
int refs_wns_mkdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   struct refs_wids *ids, u64 dir_id, const u8 *name,
		   u16 units, u64 time, u64 *new_id);
int refs_wns_efs_restore_dir(struct refs_wtx *tx,
			     const struct refs_wns_ctx *ns,
			     struct refs_wids *ids, u64 dir_id,
			     const u8 *name, u16 units, u64 time,
			     const struct refs_efsraw *r, u64 *new_id);

#endif /* REFS_WNS_H */
