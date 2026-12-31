/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wobj.h - objects and IDs of the writer (spec 033): the rules that
 * hand out object IDs and file numbers per version, the object table rows
 * of both copies (tables 0x2 and 0x4), the parent-child rows (root 4,
 * table 0x03), the fields of the object table's root page (+0x70, +0x78,
 * +0x88) and the format set of a new volume for mkfs.refs (spec 040).
 *
 * One version table (refs_wpolicy_obj.c) holds every rule that differs per
 * version; the other files never test the version.
 */
#ifndef REFS_WOBJ_H
#define REFS_WOBJ_H

#include "refs_obj.h"
#include "refs_wbulk.h"
#include "refs_wtree.h"
#include "refs_wtx.h"

/* Object IDs below this are system IDs; the first directory gets 0x701 (F-WR-025) */
#define REFS_WOBJ_ID_FLOOR	0x700
/* Most objects a format set holds (F-WR-068: 12, 3.14: 14) */
#define REFS_WFMT_MAX_OBJ	16
/* The system directory and the root directory of a new volume (F-WR-069) */
#define REFS_WFMT_SYSDIR	0x520
#define REFS_WFMT_ROOTDIR	0x600
/* System files of 0x520 on 3.4 and 3.7 (F-WR-069) */
#define REFS_WFMT_MAX_SYSFILES	3

/**
 * enum refs_wobj_id_rule - where the next directory ID comes from
 * @REFS_WID_STORED: the last ID given is kept at +0x88 of both root pages
 *	(3.7, 3.14; V, F-WR-039)
 * @REFS_WID_FROM_TABLE: derived at open from the highest ID of 0x700 and
 *	above, at least 0x700 (3.4; H, F-WR-039)
 */
enum refs_wobj_id_rule {
	REFS_WID_STORED,
	REFS_WID_FROM_TABLE,
};

/**
 * enum refs_wobj_ctr_rule - what a directory's file number counter means
 * @REFS_WCTR_NEXT: the next number to give (3.4; V, F-WR-026)
 * @REFS_WCTR_LAST: the last number given (3.7, 3.14; V, F-WR-026)
 */
enum refs_wobj_ctr_rule {
	REFS_WCTR_NEXT,
	REFS_WCTR_LAST,
};

/**
 * enum refs_wobj_lsn - where +0x18 of an object table row comes from
 * @REFS_WLSN_KEEP: the value found in the row stays (changes of an existing
 *	row; D, F-OBJ-009)
 * @REFS_WLSN_CKPT: the log position of the checkpoint the transaction is
 *	based on (a new row; H, F-WR-025)
 */
enum refs_wobj_lsn {
	REFS_WLSN_KEEP,
	REFS_WLSN_CKPT,
};

/**
 * struct refs_wfmt_val - a format-time value, or the marker that no fact
 *	states it (Q-094 (4); the owner's rule of 2026-12-02: refuse early)
 * @known: a fact states the value
 * @val: the value
 */
struct refs_wfmt_val {
	bool known;
	u64 val;
};

/**
 * struct refs_wobj_policy - the object rules of one version (constants only)
 * @minor: version key (refs_wver_key())
 * @id_rule: see enum refs_wobj_id_rule
 * @ctr_rule: see enum refs_wobj_ctr_rule
 * @id_floor: the least last ID: 0x700 (V, F-WR-039)
 * @val_len_payload: value length of a row with a payload: 248, 88 on 3.14
 *	(V, F-OBJ-012)
 * @val_len_plain: value length of a row without: 240, 80 on 3.14
 * @payload_off: payload offset: 0xC8, 0x50 on 3.14 (V, F-OBJ-007)
 * @rec_counter: the counter is also at +0x58 of the directory's own record:
 *	3.4 and 3.7 (V, F-WR-026); 0 on 3.14
 * @root_fields: +0x78 and +0x88 of the root pages hold 1 and the last ID
 *	(3.7, 3.14; V, F-WR-039); 0 and 0 on 3.4
 * @fmt_ids: the object IDs of a new volume, in order (V, F-WR-068)
 * @nfmt: their number
 * @fmt_sysfiles: file numbers of the system files of 0x520 (V, F-WR-069),
 *	@nsysfiles of them
 * @nsysfiles: 3 on 3.4 and 3.7, 0 on 3.14
 * @fmt_last_id: +0x88 at format: 0x700, 0 on 3.4 (V, Q-094 (4))
 * @fmt_one: +0x78 at format: 1, 0 on 3.4 (V, Q-094 (4))
 * @fmt_off70: +0x70 at format: the object count, 0xC (3.4, 3.7) or 0xE
 *	(3.14) (V, Q-094 (4))
 * @fmt_ctr_520: file number counter of 0x520 at format (V, Q-094 (4))
 * @fmt_ctr_600: file number counter of 0x600 at format (V, Q-094 (4))
 */
struct refs_wobj_policy {
	u8 minor;
	enum refs_wobj_id_rule id_rule;
	enum refs_wobj_ctr_rule ctr_rule;
	u64 id_floor;
	u32 val_len_payload;
	u32 val_len_plain;
	u32 payload_off;
	bool rec_counter;
	bool root_fields;
	const u64 *fmt_ids;
	u32 nfmt;
	const u64 *fmt_sysfiles;
	u32 nsysfiles;
	u64 fmt_last_id;
	u64 fmt_one;
	struct refs_wfmt_val fmt_off70;
	struct refs_wfmt_val fmt_ctr_520;
	struct refs_wfmt_val fmt_ctr_600;
};

int refs_wobj_policy_get(u8 vkey, const struct refs_wobj_policy **out);
u32 refs_wobj_len_1x(u8 vkey);

/**
 * struct refs_wids - the ID source of one mount
 * @pol: the version's rules
 * @last_id: the last object ID given, in memory (taken IDs included)
 * @committed: the value as of the last open or commit
 * @from_disk: the value was read from both root pages (3.7, 3.14)
 */
struct refs_wids {
	const struct refs_wobj_policy *pol;
	u64 last_id;
	u64 committed;
	bool from_disk;
};

int refs_wids_init(struct refs_wids *ids, const struct refs_wobj_policy *pol,
		   u64 stored0, u64 stored5, u64 highest);
int refs_wids_open(struct refs_wids *ids, const struct refs_pctx *pc,
		   const struct refs_cmap *cmap, const struct refs_pageref *root0,
		   const struct refs_pageref *root5);
int refs_wids_next_dir(struct refs_wids *ids, u64 *id);
void refs_wids_commit(struct refs_wids *ids);
void refs_wids_abort(struct refs_wids *ids);
int refs_wids_next_file(const struct refs_wobj_policy *pol, u64 counter_in,
			u64 *number, u64 *counter_out);
int refs_wids_above(const struct refs_wobj_policy *pol, u64 max_key,
		    u64 *number, u64 *counter_out);

/**
 * struct refs_wobjrow - an object table row to build (F-OBJ-003 to F-OBJ-011)
 * @id: object ID
 * @lsn: +0x18 (F-OBJ-009)
 * @root: reference to the root page of the object's own table (F-OBJ-010)
 * @has_payload: the row has the 8-byte payload
 * @payload: the directory's file number counter (F-OBJ-011)
 */
struct refs_wobjrow {
	u64 id;
	u64 lsn;
	struct refs_pageref root;
	bool has_payload;
	u64 payload;
};

u32 refs_wobj_val_len(const struct refs_wobj_policy *pol, bool payload);
void refs_wobj_key(u8 *key, u64 id);
int refs_wobj_build(const struct refs_wobj_policy *pol,
		    const struct refs_wobjrow *r, u8 *val, u32 max, u32 *len);
int refs_wobj_fields(const u8 *val, u32 len, u64 *lsn, bool *has_payload,
		     u64 *payload);
int refs_wobj_patch_root(u8 *val, u32 len, const struct refs_pageref *root);
int refs_wobj_patch_counter(u8 *val, u32 len, u64 counter);
int refs_wobj_patch_lsn(u8 *val, u32 len, u64 lsn);
int refs_wobj_gain_payload(const struct refs_wobj_policy *pol, const u8 *val,
			   u32 len, u64 counter, u8 *out, u32 max, u32 *outlen);
int refs_wobj_lsn(enum refs_wobj_lsn how, const u8 *old_val, u32 old_len,
		  const struct refs_ckpt *base, u64 *lsn);
int refs_wobj_lsn_check(const struct refs_ckpt *base, u64 lsn);

/**
 * enum refs_wobj_op - an edit of the object table pair
 * @REFS_WOBJ_INSERT: a new row
 * @REFS_WOBJ_UPDATE: replace the value of a row
 * @REFS_WOBJ_DELETE: remove a row (2.1 rmdir; used by the model tests)
 */
enum refs_wobj_op {
	REFS_WOBJ_INSERT,
	REFS_WOBJ_UPDATE,
	REFS_WOBJ_DELETE,
};

/**
 * struct refs_wobj_hook - wraps the page back end of one object table copy
 *	so that its root page carries the table-specific area fields
 * @inner: the transaction's back end
 * @inner_ctx: its context
 * @set_last: write @last_id at +0x88 of the root pages written
 * @last_id: the value
 * @set_one: write @one at +0x78 (seeding a volume the way Windows has it;
 *	the writer keeps the field as found otherwise)
 * @one: the value
 */
struct refs_wobj_hook {
	const struct refs_wtree_ops *inner;
	void *inner_ctx;
	bool set_last;
	u64 last_id;
	bool set_one;
	u64 one;
};

/**
 * struct refs_wobj_tx - the object table pair open for edits in a transaction
 * @tx: the transaction
 * @wp: the version's object rules
 * @pol: the tree writer's rules
 * @c: the two copies: root index 0 (table 0x2) and 5 (table 0x4)
 * @copies: 2; 1 on 1.x, which has no second one
 * @open: the editor is open: refs_wobj_open() succeeded and no close or cancel
 *	followed
 *
 * Open it with refs_wobj_open() for one operation and close it with
 * refs_wobj_close(), which stores the new roots in the transaction. Any
 * call that changes the roots of the pair itself (refs_wobj_set_root(),
 * refs_wtx_obj_root()) goes between a close and the next open.
 */
struct refs_wobj_tx {
	struct refs_wtx *tx;
	const struct refs_wobj_policy *wp;
	const struct refs_wpolicy *pol;
	struct {
		struct refs_wtx_tbl tbl;
		struct refs_tree t;
		struct refs_wtree wt;
		struct refs_wtree_tx ctx;
		struct refs_wobj_hook hook;
	} c[2];
	int copies;
	bool open;
};

extern const struct refs_wtree_ops refs_wobj_hook_ops;

int refs_wobj_tree_open(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
			const struct refs_cmap *cmap,
			const struct refs_pageref *root,
			const struct refs_wpolicy *pol, struct refs_tree *t,
			struct refs_wtree *wt, struct refs_wtree_tx *ctx,
			const u16 *upcase);
int refs_wobj_open(struct refs_wobj_tx *o, struct refs_wtx *tx);
int refs_wobj_apply(struct refs_wobj_tx *o, enum refs_wobj_op op, u64 id,
		    const u8 *val, u32 vlen, u16 flags);
int refs_wobj_close(struct refs_wobj_tx *o);
void refs_wobj_cancel(struct refs_wobj_tx *o);
int refs_wobj_get(struct refs_wtx *tx, u64 id, u8 *val, u32 max, u32 *len,
		  u16 *flags);
int refs_wobj_verify_pair(const struct refs_pctx *pc,
			  const struct refs_cmap *cmap,
			  const struct refs_pageref *root0,
			  const struct refs_pageref *root5);
int refs_wobj_add(struct refs_wtx *tx, const struct refs_wobjrow *r,
		  u64 last_id);
int refs_wobj_remove(struct refs_wtx *tx, u64 id);
void refs_wobj_unfix(struct refs_wtx *tx, u64 id);
int refs_wobj_set_root(struct refs_wtx *tx, u64 id,
		       const struct refs_pageref *root);
int refs_wobj_counter_1x(struct refs_wtx *tx, u64 id, u64 counter);
int refs_wobj_set_counter(struct refs_wtx *tx, u64 dir_id, u64 counter,
			  const u16 *upcase);

/**
 * struct refs_wobjroot - the fields of an object table root page
 * @rows: +0x70 (the row count of the tree, F-BTREE-024)
 * @one: +0x78
 * @last_id: +0x88
 * @highest: the highest object ID of the table (the rightmost row)
 */
struct refs_wobjroot {
	u64 rows;
	u64 one;
	u64 last_id;
	u64 highest;
};

int refs_wobj_highest(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		      const struct refs_pageref *root, u64 table_id, u64 *id);
int refs_wobjroot_read(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		       const struct refs_pageref *root, u64 table_id,
		       struct refs_wobjroot *out);
int refs_wobjroot_get(struct refs_wtx *tx, unsigned int idx,
		      struct refs_wobjroot *out);
int refs_wobjroot_set_last_id(struct refs_wobj_tx *o, u64 last_id);
void refs_wobjroot_fields(u8 *tsa, u32 tsa_len, u64 one, u64 last_id);

/* Parent-child rows, root 4 (spec 033 part D) */
int refs_pc_add(struct refs_wtx *tx, u64 parent, u64 child);
int refs_pc_remove(struct refs_wtx *tx, u64 parent, u64 child);
int refs_pc_has(struct refs_wtx *tx, u64 parent, u64 child, bool *has);
int refs_pc_next(struct refs_wtx *tx, u64 parent, u64 after, u64 *child);
void refs_pc_key(u8 *key, u64 parent, u64 child);
int refs_pc_verify(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		   const struct refs_pageref *obj_root,
		   const struct refs_pageref *pc_root, u32 *missing,
		   u32 *extra);

/**
 * struct refs_wfmt_over - format values a test passes in place of a fact
 * @has_520: @ctr_520 replaces the policy value
 * @has_600: @ctr_600 replaces it
 * @has_70: @off70 replaces it
 * @ctr_520: file number counter of 0x520
 * @ctr_600: file number counter of 0x600
 * @off70: +0x70 of the object table root
 *
 * Shipped callers pass NULL: a value the facts do not state then makes
 * refs_wfmt_set() return -ENODATA (never a silent default).
 */
struct refs_wfmt_over {
	bool has_520;
	bool has_600;
	bool has_70;
	u64 ctr_520;
	u64 ctr_600;
	u64 off70;
};

/**
 * struct refs_wfmt_row - one object of the format set
 * @id: object ID
 * @val_len: value length of its object table row (F-OBJ-012)
 * @has_payload: the row has the file number counter
 * @payload: the counter (0x520 and 0x600 only)
 * @rec_counter: what goes at +0x58 of the directory's own record: the
 *	counter on 3.4 and 3.7, 0 on 3.14 and for objects that are no directory
 */
struct refs_wfmt_row {
	u64 id;
	u32 val_len;
	bool has_payload;
	u64 payload;
	u64 rec_counter;
};

/**
 * struct refs_wfmt_set - what a new volume's object tables hold
 * @nobj: objects
 * @obj: their rows, in ID order
 * @pc: the parent-child row: 0x600 to 0x520 (F-WR-025)
 * @sysfiles: file numbers of the system files of 0x520, @nsysfiles of them
 * @nsysfiles: 3 on 3.4 and 3.7, 0 on 3.14
 * @root_one: +0x78 of both object table roots
 * @last_id: +0x88 of both roots
 * @off70: +0x70 of both roots
 */
struct refs_wfmt_set {
	u32 nobj;
	struct refs_wfmt_row obj[REFS_WFMT_MAX_OBJ];
	struct refs_pc pc;
	u64 sysfiles[REFS_WFMT_MAX_SYSFILES];
	u32 nsysfiles;
	u64 root_one;
	u64 last_id;
	u64 off70;
};

/**
 * struct refs_wfmt_root - the root page of one object's own table
 * @id: object ID of the format set
 * @root: its reference, from the caller's bulk build of the table
 * @has_lsn: @lsn is this row's +0x18 instead of the default of the call
 * @lsn: the value (Windows' format gives a row the log position of the
 *	entry that made the object: 0, 1, 2 or a position of the format's
 *	log, never above the checkpoint's; the facts state no rule, H)
 */
struct refs_wfmt_root {
	u64 id;
	struct refs_pageref root;
	bool has_lsn;
	u64 lsn;
};

/**
 * struct refs_wfmt_args - what refs_wfmt_objects() needs
 * @v: geometry of the volume being made
 * @ops: how pages are written (refs_wtree_tx_ops, or a page store in tests)
 * @ops_ctx: its context
 * @lsn: +0x18 of every row that has no value of its own: the log position of
 *	the checkpoint being built (H, F-WR-025); never above it
 * @roots: the root of every object's table, each ID of the set once
 * @nroots: their number
 * @fill_pct: fill share of the bulk build, 0 for REFS_WBULK_FILL_DEFAULT
 * @over: values for tests, NULL in shipped code
 * @pol: tests only: another policy than the version's, NULL otherwise
 */
struct refs_wfmt_args {
	const struct refs_vbr *v;
	const struct refs_wtree_ops *ops;
	void *ops_ctx;
	u64 lsn;
	const struct refs_wfmt_root *roots;
	u32 nroots;
	u8 fill_pct;
	const struct refs_wfmt_over *over;
	const struct refs_wobj_policy *pol;
};

/**
 * struct refs_wfmt_tree - a table built by refs_wfmt_objects()
 * @root: reference of its root page, for the checkpoint
 * @pages_below: pages below the root
 * @rows: leaf rows
 */
struct refs_wfmt_tree {
	struct refs_pageref root;
	u64 pages_below;
	u64 rows;
};

/**
 * struct refs_wfmt_result - what refs_wfmt_objects() hands back
 * @set: the format set that was built
 * @obj: the object table (checkpoint root 0) and its copy (root 5)
 * @pc: the parent-child table (root 4)
 */
struct refs_wfmt_result {
	struct refs_wfmt_set set;
	struct refs_wfmt_tree obj[2];
	struct refs_wfmt_tree pc;
};

int refs_wfmt_set(const struct refs_wobj_policy *pol,
		  const struct refs_wfmt_over *over, struct refs_wfmt_set *out);
int refs_wfmt_objects(const struct refs_wfmt_args *a,
		      struct refs_wfmt_result *res);

#endif /* REFS_WOBJ_H */
