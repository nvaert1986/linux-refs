// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wns.c - the namespace operations of the writer (spec 034 parts E
 * to H). Each operation is one function on a transaction (spec 030); it
 * reads and checks everything before its first change, so a refusal
 * leaves the transaction untouched; after the first change an error fails
 * the transaction (the caller aborts it).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Built so far: create (T017, FR-011, FR-013, FR-016, FR-018), mkdir
 * (T018, FR-014 to FR-016; 033 T038), rename in a directory (T020, T025,
 * FR-019, FR-020), rename over a file (T021), unlink and rmdir (T026,
 * T028), moves of directories (T024) and of files (T023,
 * 3.7 and 3.14), hard links (T029) and the names of files kept as 0x40
 * records: rename, move, unlink (T030).
 *
 * Facts followed, all V:
 *  - a create adds the sub-type 1 name row whose value is the record and
 *    the named 0x20 row (F-WR-043, F-NS-003, F-NS-004); the record is
 *    refs_wrec_new_file()'s (F-WR-095);
 *  - the file number comes from the directory's counter, kept in its
 *    object row and on 3.4 and 3.7 at +0x58 of its own record (F-WR-026,
 *    033's refs_wids_next_file() and refs_wobj_set_counter()), never a
 *    number a 0x20 row of the directory holds, form-1 rows included
 *    (F-WR-125 Q-109: then the next number above every key, dir_number());
 *  - the parent's own record takes the operation time as last write,
 *    change and last access time, and the reference row naming the parent
 *    in its own parent the same times (F-WR-043 parent bullet, F-WR-045,
 *    F-WR-063, F-NS-012);
 *  - the parent of a directory is the parent in its own name row: 0x39
 *    key +0x08 on 3.7 and 3.14, 0x38 data +0x08 on 3.4 (F-WR-043,
 *    F-WR-110); the root directory (0x600) names itself and has no
 *    reference row;
 *  - name equality through the upcase table, or raw in a 3.14
 *    case-sensitive directory (F-NS-024, F-NS-027, F-NS-028);
 *  - row flag 0x1 on the rows whose value is an embedded table on 3.7 and
 *    3.14, as format writes them (F-BTREE-047, F-WR-110);
 *  - the security reference of a new file or directory: that of an
 *    object of the same kind whose parent has the parent's reference, a
 *    sibling first (owner rule of 2026-12-06, F-WR-044 note, FR-017 step
 *    1; refs_wns_sd_pick());
 *  - rename (F-WR-045): a file's name row is deleted and inserted under
 *    the new key with its record, only the change time set; its named
 *    0x20 row gets the new name; a directory's reference row is re-keyed
 *    (the change time set on 3.14 only, F-WR-113), its own name row
 *    rewritten and its own record's times kept (F-WR-114, F-WR-084,
 *    F-WR-113; on 3.4 the 0x38 row with the record's times, F-WR-045 s6)
 *    but on 3.14 the same change time as the row (F-WR-129);
 *  - a directory's standard information written again on 3.14 gets 0 at
 *    +0x58, the 3.7 counter an upgrade left (F-WR-129, F-REC-022);
 *    the record's +0x58 is the number of its 0x20 row on every volume
 *    Windows wrote (F-NS-042; checked against the row's name);
 *  - a directory move rewrites only the moved folder's name row in its
 *    record (F-WR-045 s6 corrected 2026-12-06);
 *  - mkdir (F-WR-043, F-WR-025, F-WR-101): the next object ID, its object
 *    table row in both copies with counter payload 1 and +0x18 the log
 *    position of the checkpoint (our checkpoints keep the base's log
 *    position, F-WR-101), +0x88 the new last ID on 3.7 and 3.14, the
 *    parent-child row, the new table (schema 0x130) holding the own
 *    record, the sub-type 2 reference row in the parent (F-NS-010 to
 *    F-NS-017: number 0, the object ID, the four times, sizes 0, the
 *    attributes with 0x10000000), no 0x20 row (F-NS-004); the own record
 *    with 0x10000000 on 3.4 and 3.7 (F-WR-043 corrected 2026-12-06),
 *    dropped when the writer rewrites a folder's record for its times;
 *    the new table's root +0x16 copies the parent's (F-BTREE-065: 1 at
 *    4 KiB and 2 at 64 KiB under integrity, else 0; a parent with 0x8000
 *    and +0x16 0 gives 1 at 4 KiB); on 3.4 the 0x38 row of F-WR-043;
 *  - with no matching object to copy from, the descriptor is computed
 *    from the parent's (F-WR-116, refs_wsd_inherit_ex()) and an equal row
 *    of object 0x530 is reused, else a row added in the order of
 *    F-BTREE-071 with the index of F-WR-044;
 *  - the rows of a record sort by attribute type first (F-BTREE-070): a
 *    directory rename replaces its one name row in place; 0x39 name rows
 *    compare by parent, u64, then the name as little-endian u32 words;
 *  - a file moved on 3.7 and 3.14 keeps its record in the old directory
 *    as a 0x40 row (key: number, directory), its 0x20 row becomes (2,
 *    number, directory), the new directory gets a sub-type 2 reference
 *    row (F-WR-026, F-WR-045 s5); hard links (F-WR-029, F-WR-055): every
 *    name a reference row, the record's 0x39 rows list exactly the
 *    current names, the link count their number, adding a name sets the
 *    change time and the archive bit, removing one the change time; the
 *    folder that gained or lost a name gets its times; the last name of a
 *    0x40 record takes the 0x40 row and its 0x20 row with it (F-WR-114);
 *    every reference row carries the record's times, sizes and attributes
 *    (F-NS-012 to F-NS-015, F-NS-018);
 *  - a record that no longer fits its fixed size on 3.4 and 3.7 becomes an
 *    inner root over one page (032's embedded-root path, F-WR-095,
 *    F-WR-114 part 2), whose reference digest the transaction patches
 *    into the directory row at the commit.
 *
 * Refused (not supported yet), changing nothing:
 *  - a new object whose computed descriptor (F-WR-116) shares its hash
 *    with a row of other bytes (index 2 and up, H in F-BTREE-071); parents
 *    F-WR-116 marks H (a SACL, object entries, nothing inheritable, a
 *    parent without 0x0400 other than the root);
 *  - mkdir under a parent with +0x16 but no 0x8000, with 0x8000 and +0x16
 *    0 at 64 KiB (H), or +0x16 above 2 (F-BTREE-065);
 *  - 3.4 moves of files (the pages below the record's stream tables keep
 *    the old directory's table ID, F-REC-008; rewriting them is not
 *    built);
 *  - rename over an entry other than a plain file of the same name form,
 *    rename of a directory whose record holds two name rows (open point of
 *    034) or more than one level;
 *  - links and moves of files with a reparse point or extended attributes
 *    (their reference fields are stated for directories only), records
 *    with keys of other forms (non-compact keys, F-STRM-014), a
 *    multi-level 0x40 record whose pages changed earlier in the same
 *    transaction, more than WN_NAMES_MAX names;
 *  - the change journal hook (036, FR-031) is not built: an operation on a
 *    volume whose journal is on is refused by 037/038 until it is.
 *
 * -EAGAIN (with the transaction untouched) asks the caller to commit and
 * run the operation again: it would read a multi-level record or stream
 * table whose pages changed earlier in the same transaction.
 */
#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_ns.h"
#include "refs_page.h"
#include "refs_shim.h"
#include "refs_wext.h"
#include "refs_wgate.h"
#include "refs_wdata.h"
#include "refs_stream.h"
#include "refs_record.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wbulk.h"
#include "refs_wconv.h"
#include "refs_wdirrow.h"
#include "refs_wname.h"
#include "refs_wnode.h"
#include "refs_wns.h"
#include "refs_wobj.h"
#include "refs_wusn.h"
#include "refs_wpend.h"
#include "refs_wpolicy.h"
#include "refs_wrec.h"
#include "refs_wsd.h"
#include "refs_wres.h"
#include "refs_wtree.h"
#include "refs_wtx_int.h"
#include "refs_wver.h"

/* The 8-byte prefix of a record row's key (F-REC-028 to F-REC-034) */
#define WN_PREFIX	8
/* 0x39 key part: sub-key 2/0x8000/0x39/0x0D, parent, u64 0, name */
#define WN_N39_PARENT	8
#define WN_N39_NAME	24
/* 3.4 0x38 value: header, then data +0x08 parent, +0x48 length, +0x52 */
#define WN_N38_HDR	12
#define WN_N38_PARENT	0x08
#define WN_N38_NLEN	0x48
#define WN_N38_NAME	0x52
/* Reference value: the four times at +0x10 (F-NS-012) */
#define WN_REF_TIMES	0x10
#define WN_OBJ_VAL_MAX	256

/* A row found in a directory table: copies of key and value */
struct wn_row {
	u8 *key;
	u16 klen;
	u8 *val;
	u32 vlen;
	u16 flags;
};

static int entry_gate(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		      bool dir, unsigned int allow);
static int conv_prep(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units);

static void row_free(struct wn_row *r)
{
	refs_free(r->key);
	refs_free(r->val);
	memset(r, 0, sizeof(*r));
}

/* The root of a directory's table as the transaction sees it */
static int dir_root(struct refs_wtx *tx, u64 dir_id, struct refs_pageref *root)
{
	struct refs_object ob;
	struct refs_row row = {};
	u8 key[REFS_OBJ_KEY_LEN];
	u8 *val = refs_alloc(WN_OBJ_VAL_MAX);
	u32 len;
	u16 flags;
	int ret;

	if (!val)
		return -ENOMEM;
	ret = refs_wobj_get(tx, dir_id, val, WN_OBJ_VAL_MAX, &len, &flags);
	if (!ret) {
		refs_wobj_key(key, dir_id);
		row.key = key;
		row.key_len = sizeof(key);
		row.val = val;
		row.val_len = len;
		row.flags = flags;
		ret = refs_obj_parse(&row, tx->pc->v->clusters_per_page, &ob);
	}
	if (!ret)
		*root = ob.root;
	refs_free(val);
	return ret;
}

static void dir_tbl(struct refs_wtx_tbl *tbl, u64 dir_id, refs_key_cmp cmp,
		    const u16 *upcase);

/* Index root +0x16 of a directory's table as the transaction sees it */
static int dir_root16(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, u16 *root16)
{
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_wnode n;
	int ret = dir_root(tx, dir_id, &root);

	if (ret)
		return ret;
	dir_tbl(&tbl, dir_id, refs_ns_key_cmp, ns->upcase);
	ret = refs_wtx_load(tx, &tbl, &root, true, &n);
	if (ret)
		return ret;
	*root16 = n.root16;
	refs_wnode_release(&n);
	return 0;
}

static void dir_tbl(struct refs_wtx_tbl *tbl, u64 dir_id, refs_key_cmp cmp,
		    const u16 *upcase)
{
	*tbl = (struct refs_wtx_tbl){ .table_id = dir_id,
				      .schema = REFS_SCHEMA_DIRECTORY,
				      .cmp = cmp, .cmp_ctx = upcase };
}

/*
 * Look a key up in a directory table as the transaction sees it, with the
 * order @cmp (refs_ns_key_cmp_nocase() finds a name equal after upcasing).
 * @first: instead, the first row at or after @key in its leaf.
 * Return: 0 with @out filled, -ENOENT, or an error.
 */
static int dir_find_ex(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, refs_key_cmp cmp, const u8 *key, u16 klen,
		       bool first, struct wn_row *out, bool *dirty)
{
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_wnode leaf;
	const struct refs_wrow *r;
	u32 depth, pos;
	bool found;
	int ret;

	memset(out, 0, sizeof(*out));
	ret = dir_root(tx, dir_id, &root);
	if (ret)
		return ret;
	dir_tbl(&tbl, dir_id, cmp, ns->upcase);
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, &tbl, &root, key, klen, steps, REFS_MAX_DEPTH,
			    &depth, &found);
	if (ret)
		goto out;
	if (dirty)
		*dirty = !!refs_wtx_peek(tx, tbl.table_id,
					 &steps[depth - 1].ref);
	ret = refs_wtx_load(tx, &tbl, &steps[depth - 1].ref, depth == 1, &leaf);
	if (ret)
		goto out;
	ret = refs_wnode_search(&leaf, key, klen, &pos, &found);
	if (!ret && !found && (!first || pos >= leaf.nrows))
		ret = -ENOENT;
	if (!ret) {
		r = &leaf.rows[pos];
		out->key = refs_alloc(r->key_len);
		out->val = refs_alloc(r->val_len ? r->val_len : 1);
		if (out->key && out->val) {
			memcpy(out->key, r->key, r->key_len);
			memcpy(out->val, r->val, r->val_len);
			out->klen = r->key_len;
			out->vlen = r->val_len;
			out->flags = r->flags;
		} else {
			row_free(out);
			ret = -ENOMEM;
		}
	}
	refs_wnode_release(&leaf);
out:
	refs_free(steps);
	return ret;
}

static int dir_find(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, refs_key_cmp cmp, const u8 *key, u16 klen,
		    bool first, struct wn_row *out)
{
	return dir_find_ex(tx, ns, dir_id, cmp, key, klen, first, out, NULL);
}

/* An open edit of a directory table (the handles are large: heap) */
struct wn_edit {
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wtree_tx ctx;
	u64 dir_id;
};

static int edit_open(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, struct wn_edit *ed)
{
	const struct refs_wpolicy *pol;
	int ret = refs_wpolicy_get(tx->pc->v->minor, &pol);

	if (!ret)
		ret = dir_root(tx, dir_id, &ed->root);
	if (ret)
		return ret;
	ed->dir_id = dir_id;
	dir_tbl(&ed->tbl, dir_id, refs_ns_key_cmp, ns->upcase);
	return refs_wobj_tree_open(tx, &ed->tbl, tx->cmap, &ed->root, pol,
				   &ed->t, &ed->wt, &ed->ctx, ns->upcase);
}

static int edit_close(struct wn_edit *ed)
{
	int ret = refs_wtree_store_obj(&ed->wt, ed->dir_id);

	refs_wtree_close(&ed->wt);
	return ret;
}

/* Rows of a record: the first one whose key part starts with @type */
struct rec_find {
	u16 type;
	struct wn_row *out;
	int err;
};

static int rec_row_cb(void *ctx, const struct refs_row *row)
{
	struct rec_find *f = ctx;
	const u8 *lk = row->key + WN_PREFIX;
	u16 t;

	if (row->key_len < WN_PREFIX + 6)
		return 0;
	/*
	 * Simple keys start with the type, composite ones with 1 or 2 and
	 * 0x8000 (the 0x38 row of an upgraded 3.4 volume has 1, F-WR-125)
	 */
	t = (refs_le16(lk) == 1 || refs_le16(lk) == 2) &&
	    refs_le16(lk + 2) == 0x8000 ? refs_le16(lk + 4) : refs_le16(lk);
	if (t != f->type || f->out->key)
		return 0;
	f->out->key = refs_alloc(row->key_len);
	f->out->val = refs_alloc(row->val_len ? row->val_len : 1);
	if (!f->out->key || !f->out->val) {
		f->err = -ENOMEM;
		return -ENOMEM;
	}
	memcpy(f->out->key, row->key, row->key_len);
	memcpy(f->out->val, row->val, row->val_len);
	f->out->klen = row->key_len;
	f->out->vlen = row->val_len;
	return 0;
}

static int rec_find_type(struct refs_wtx *tx, u64 holder, const u8 *rec,
			 u32 len, u16 type, struct wn_row *out)
{
	struct refs_tree t = {};
	struct rec_find f = { .type = type, .out = out };
	int ret;

	memset(out, 0, sizeof(*out));
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, rec_row_cb, &f, NULL);
	if (!ret)
		ret = f.err;
	if (!ret && !out->key)
		ret = -ENOENT;
	if (ret)
		row_free(out);
	return ret;
}

/*
 * The parent and own name of a directory from the name row of its record
 * (F-WR-043, F-WR-110). @name gets the units (2 x 255 bytes). On 3.4 and
 * on a 3.4 volume upgraded to 3.7 or 3.14 (flag 0x20 clear) the row is the
 * 0x38 one, its value in 3.4's form (F-WR-125 Q-107 (1), F-REC-035).
 */
static int dir_parent(struct refs_wtx *tx, u64 dir_id, const u8 *rec, u32 len,
		      u64 *parent, u8 *name, u16 *units)
{
	struct wn_row r;
	u32 nb;
	int ret;

	if (refs_wns_rules34(tx->pc->v)) {
		ret = rec_find_type(tx, dir_id, rec, len, 0x38, &r);
		if (ret)
			return ret;
		ret = -REFS_EFSCORRUPTED;
		if (r.vlen >= WN_N38_HDR + WN_N38_NAME) {
			const u8 *d = r.val + WN_N38_HDR;

			nb = 2u * refs_le16(d + WN_N38_NLEN);
			if (nb && nb <= 510 &&
			    WN_N38_HDR + WN_N38_NAME + nb <= r.vlen) {
				*parent = refs_le64(d + WN_N38_PARENT);
				memcpy(name, d + WN_N38_NAME, nb);
				*units = nb / 2;
				ret = 0;
			}
		}
	} else {
		ret = rec_find_type(tx, dir_id, rec, len, 0x39, &r);
		if (ret)
			return ret;
		ret = -REFS_EFSCORRUPTED;
		nb = r.klen - WN_PREFIX - WN_N39_NAME;
		if (r.klen > WN_PREFIX + WN_N39_NAME && nb <= 510 && !(nb & 1)) {
			*parent = refs_le64(r.key + WN_PREFIX + WN_N39_PARENT);
			memcpy(name, r.key + WN_PREFIX + WN_N39_NAME, nb);
			*units = nb / 2;
			ret = 0;
		}
	}
	row_free(&r);
	return ret;
}

/*
 * A directory's standard information written again on 3.14: +0x58 becomes
 * 0. A 3.7 volume upgraded to 3.14 keeps the 3.7 file number counter there
 * (F-REC-022, F-V3X-008); Windows writes 0 whenever it rewrites a folder's
 * standard information on 3.14 and leaves the counter in the folders it
 * does not touch (F-WR-129, "Windows on a converted volume another writer
 * changed"). On 3.4 and 3.7 the field is the counter and stays.
 */
static bool dir_si_zero58(const struct refs_wtx *tx)
{
	return tx->pc->v->minor == 14;
}

static int dir_si_rewritten(const struct refs_wtx *tx, u8 *rec, u32 len)
{
	if (!dir_si_zero58(tx))
		return 0;
	return refs_wrec_patch_si(rec, len, REFS_WREC_F_NUMBER, 0);
}

/* Everything the parent-times step needs, off the stack */
struct wn_ptimes {
	struct wn_row own;
	struct wn_row ref;
	struct wn_edit ed;
	u8 name[510];
	u8 key[REFS_WDIR_NAME_KEY_MAX];
};

/*
 * FR-006: the directory's own record gets @time as last write, change and
 * last access time; the reference row naming it in its parent the same
 * (FR-005, F-NS-012). The root directory has no reference row. The own
 * record is written again without 0x10000000 (F-WR-043 corrected
 * 2026-12-06: Windows drops it when it rewrites the record, a writer may)
 * and on 3.14 with 0 at +0x58 (dir_si_rewritten()).
 */
static int dir_times(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, u64 time)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_ptimes *p = refs_zalloc(sizeof(*p));
	u64 parent = 0, attr = 0;
	u16 units = 0, kl = 0;
	int ret, i;

	if (!p)
		return -ENOMEM;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &p->own);
	if (ret)
		goto out;
	ret = refs_wrec_patch_si(p->own.val, p->own.vlen, REFS_WREC_F_WTIME,
				 time);
	if (!ret)
		ret = refs_wrec_patch_si(p->own.val, p->own.vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = refs_wrec_patch_si(p->own.val, p->own.vlen,
					 REFS_WREC_F_ATIME, time);
	if (!ret)
		ret = refs_wrec_get_si(p->own.val, p->own.vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = refs_wrec_patch_si(p->own.val, p->own.vlen,
					 REFS_WREC_F_ATTR,
					 attr & ~(u64)REFS_WREC_ATTR_DIR_FORM);
	if (!ret)
		ret = dir_si_rewritten(tx, p->own.val, p->own.vlen);
	if (!ret)
		ret = dir_parent(tx, dir_id, p->own.val, p->own.vlen, &parent,
				 p->name, &units);
	if (ret)
		goto out;
	if (parent != dir_id) {
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, p->name, units,
					 p->key, &kl);
		if (!ret)
			ret = dir_find(tx, ns, parent, refs_ns_key_cmp, p->key,
				       kl, false, &p->ref);
		if (!ret && (p->ref.vlen < WN_REF_TIMES + 32 ||
			     refs_le64(p->ref.val + 8) != dir_id))
			ret = -REFS_EFSCORRUPTED;
		if (ret)
			goto out;
		for (i = 1; i < 4; i++)
			refs_put_le64(p->ref.val + WN_REF_TIMES + 8 * i, time);
	}
	ret = edit_open(tx, ns, dir_id, &p->ed);
	if (!ret)
		ret = refs_wtree_update(&p->ed.wt, okey, sizeof(okey), p->own.val,
					p->own.vlen, p->own.flags);
	if (!ret)
		ret = edit_close(&p->ed);
	if (!ret && parent != dir_id) {
		ret = edit_open(tx, ns, parent, &p->ed);
		if (!ret)
			ret = refs_wtree_update(&p->ed.wt, p->key, kl, p->ref.val,
						p->ref.vlen, p->ref.flags);
		if (!ret)
			ret = edit_close(&p->ed);
	}
out:
	row_free(&p->own);
	row_free(&p->ref);
	refs_free(p);
	return ret;
}

/*
 * FR-017 step 1 (owner rule of 2026-12-06): the security reference of a
 * new object is that of an object of the same kind whose parent has the
 * same reference as the new object's parent: a sibling first, otherwise
 * any such object on the volume. The search reads the base checkpoint
 * (objects made earlier in the same transaction are not candidates).
 * Choices of ours, not facts: an object with the hidden or system
 * attribute is never a source (System Volume Information carries a
 * descriptor of its own, not an inherited one); the root directory is
 * never a source of a directory's reference (its own descriptor is not
 * inherited from itself); the volume is walked through the parent-child
 * table (F-WR-025) without an index (T014's index is 037's).
 */
#define WN_ATTR_HIDDEN_SYSTEM	0x6

struct wn_sd {
	struct refs_wtx *tx;
	const struct refs_wns_ctx *ns;
	bool dir;		/* looking for a directory's reference */
	u64 parent;		/* the new object's parent */
	u64 want;		/* the parent's reference: hash | index << 32 */
	u64 got;		/* the reference found, 0 for none */
	u64 cur;		/* the directory scanned */
	int err;
};

static u64 sd_ref_of(const u8 *rec, u32 len)
{
	u64 attr;

	if (len < REFS_REC_IHDR_OFF ||
	    refs_wrec_get_si(rec, len, REFS_WREC_F_ATTR, &attr) ||
	    (attr & WN_ATTR_HIDDEN_SYSTEM))
		return 0;
	if (!refs_le32(rec + REFS_WREC_SI0 + REFS_WREC_SI_SEC))
		return 0;
	return refs_le64(rec + REFS_WREC_SI0 + REFS_WREC_SI_SEC);
}

/* A global tree as the base checkpoint has it */
static int base_tree(struct refs_wtx *tx, unsigned int idx,
		     struct refs_wtx_tbl *tbl, struct refs_tree *t)
{
	int ret = refs_wtx_global_tbl(idx, tbl);

	if (ret)
		return ret;
	memset(t, 0, sizeof(*t));
	t->pc = tx->pc;
	t->cmap = refs_global_roots[idx].real ? NULL : tx->cmap;
	t->root = &tx->base.roots[idx];
	t->table_id = tbl->table_id;
	t->cmp = tbl->cmp;
	t->cmp_ctx = tbl->cmp_ctx;
	return 0;
}

struct wn_objfind {
	unsigned int nlcns;
	struct refs_object *o;
	int err;
};

static int obj_cb(void *ctx, const struct refs_row *row)
{
	struct wn_objfind *f = ctx;

	f->err = refs_obj_parse(row, f->nlcns, f->o);
	return f->err ? f->err : REFS_ITER_STOP;
}

/* A directory's table as the base checkpoint has it */
static int base_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 id, struct refs_object *o, struct refs_tree *t)
{
	struct refs_wtx_tbl tbl;
	struct refs_tree ot;
	struct wn_objfind f = { tx->pc->v->clusters_per_page, o, -ENOENT };
	u8 key[REFS_OBJ_KEY_LEN];
	int ret = base_tree(tx, REFS_ROOT_OBJECT, &tbl, &ot);

	if (ret)
		return ret;
	refs_wobj_key(key, id);
	ret = refs_tree_lookup(&ot, key, sizeof(key), obj_cb, &f, NULL);
	if (!ret)
		ret = f.err;
	/*
	 * the callers found the directory in the transaction: missing in the
	 * base, it was made in this transaction, which the reader cannot
	 * see; the caller commits first and runs the operation again (037,
	 * 038)
	 */
	if (ret == -ENOENT)
		ret = -EAGAIN;
	if (ret)
		return ret;
	memset(t, 0, sizeof(*t));
	t->pc = tx->pc;
	t->cmap = tx->cmap;
	t->root = &o->root;
	t->table_id = id;
	t->cmp = refs_ns_key_cmp;
	t->cmp_ctx = ns->upcase;
	return 0;
}

static int rows_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

/*
 * On a 3.4 volume upgraded to 3.7 or 3.14 Server 2025's failed renames
 * and moves of a stuck file (Q-109) leave a folder's row count above or
 * below its rows; Windows never repairs it (F-WR-125 Q-111, F-BTREE-024).
 * A writer keeps refusing to add or remove names in such a folder (the
 * Q-109 rule): -EOPNOTSUPP, before the first change. Its table as the
 * base checkpoint has it: the writer changes a count only by its own rows,
 * so a count off there stays off, and one exact there stays exact. A
 * folder made in this transaction is the writer's own.
 */
static int rec_root_clean(struct refs_wtx *tx, u64 holder, const u8 *rec,
			  u32 len);

static int count_refused(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_tree_info ti;
	struct refs_object o;
	struct refs_tree t;
	int ret;

	/*
	 * 3.1/3.2: a folder's own record keeps its rows in a leaf page
	 * (F-WR-087); the operation reads them through the reader when it
	 * sets the folder's times (dir_times(), dir_parent()), so a leaf this
	 * transaction rewrote (a rename or move of the folder) is committed
	 * first (-EAGAIN, as rec_clean(); fuzz seed 31002 on EXP-841 s1)
	 */
	if (refs_wver_rf31(v->minor)) {
		u8 okey[REFS_WDIR_OWN_KEY_LEN];
		struct wn_row own = {};

		refs_wdir_own_key(okey);
		ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey,
			       sizeof(okey), false, &own);
		if (!ret)
			ret = rec_root_clean(tx, dir_id, own.val, own.vlen);
		row_free(&own);
		return ret;
	}
	if (refs_wver_rf34(v->minor) || !refs_wns_rules34(v))
		return 0;
	ret = base_dir(tx, ns, dir_id, &o, &t);
	if (ret == -EAGAIN)
		return 0;
	if (!ret)
		ret = refs_tree_iter(&t, rows_none, NULL, &ti);
	if (!ret && ti.rows != ti.root_rows)
		ret = -EOPNOTSUPP;
	return ret;
}

static int own_cb(void *ctx, const struct refs_row *row)
{
	u64 *ref = ctx;

	*ref = sd_ref_of(row->val, row->val_len);
	return REFS_ITER_STOP;
}

/* The reference of a directory's own record (0 for none or not usable) */
static int sd_of_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 id, u64 *ref)
{
	struct refs_object o;
	struct refs_tree t;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	int ret = base_dir(tx, ns, id, &o, &t);

	*ref = 0;
	if (ret)
		return ret;
	refs_wdir_own_key(okey);
	ret = refs_tree_lookup(&t, okey, sizeof(okey), own_cb, ref, NULL);
	return ret == -ENOENT ? 0 : ret;
}

/* One row of a directory: an object of the kind looked for */
static int sd_row_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sd *c = ctx;
	u64 ref = 0;

	if (row->key_len <= 4 || refs_le16(row->key) != REFS_WDIR_KEY_NAME)
		return 0;
	if (!c->dir && refs_le16(row->key + 2) == REFS_WDIR_SUB_RECORD) {
		ref = sd_ref_of(row->val, row->val_len);
	} else if (c->dir && refs_le16(row->key + 2) == REFS_WDIR_SUB_REF &&
		   row->val_len >= 0x48 && !refs_le64(row->val) &&
		   !(refs_le32(row->val + 0x40) & WN_ATTR_HIDDEN_SYSTEM)) {
		c->err = sd_of_dir(c->tx, c->ns, refs_le64(row->val + 8), &ref);
		if (c->err)
			return c->err;
	}
	if (!ref)
		return 0;
	c->got = ref;
	return REFS_ITER_STOP;
}

/* Scan directory @id for an object of the kind; c->got set when found */
static int sd_scan_dir(struct wn_sd *c, u64 id)
{
	struct refs_object o;
	struct refs_tree t;
	int ret = base_dir(c->tx, c->ns, id, &o, &t);

	if (ret)
		return ret;
	ret = refs_tree_iter(&t, sd_row_cb, c, NULL);
	return ret ? ret : c->err;
}

/*
 * A directory @d whose reference is the one wanted: scanned once. @d comes
 * from the base's parent-child table, so a directory the base's object
 * table does not hold (base_dir()'s -EAGAIN) is not new in this
 * transaction: it is gone, and its row stays (3.1 and 3.2: rmdir of a
 * folder that holds a moved-out file's forwarding row keeps the folder's
 * object and parent-child rows, F-WR-131 W-4b; a later rmdir of its
 * parent leaves that row naming a parent that no longer exists); it is
 * skipped, else every create after it would ask for a commit forever
 */
static int sd_try_parent(struct wn_sd *c, u64 d)
{
	u64 ref;
	int ret;

	if (d == c->parent || d < REFS_NS_ROOT)
		return 0;
	ret = sd_of_dir(c->tx, c->ns, d, &ref);
	if (ret == -EAGAIN)
		return 0;
	if (ret || ref != c->want)
		return ret;
	return sd_scan_dir(c, d);
}

static int sd_pc_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sd *c = ctx;
	struct refs_pc pc;
	int ret = refs_pc_parse(row, &pc);

	if (ret)
		return ret;
	/* each parent is scanned at its first row (rows sort by parent) */
	if (pc.parent == c->cur)
		return 0;
	c->cur = pc.parent;
	ret = sd_try_parent(c, pc.parent);
	if (ret)
		return ret;
	return c->got ? REFS_ITER_STOP : 0;
}

/**
 * refs_wns_sd_pick() - the security reference of a new object (FR-017
 *	step 1)
 * @tx: the transaction
 * @ns: upcase table
 * @parent: the new object's parent directory
 * @dir: the new object is a directory
 * @hash: set to the reference's hash
 * @index: set to its index
 *
 * Return: 0; -EOPNOTSUPP when no object qualifies (the callers then
 * compute the descriptor, FR-017 step 2, sd_computed()); the reader's
 * errors.
 */
int refs_wns_sd_pick(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 parent, bool dir, u32 *hash, u32 *index)
{
	struct wn_sd c = { .tx = tx, .ns = ns, .dir = dir, .parent = parent };
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	int ret;

	ret = sd_of_dir(tx, ns, parent, &c.want);
	if (!ret && !c.want)
		ret = -EOPNOTSUPP;
	/* a sibling first */
	if (!ret)
		ret = sd_scan_dir(&c, parent);
	/* then the root directory's children, then every other directory */
	if (!ret && !c.got && parent != REFS_NS_ROOT)
		ret = sd_try_parent(&c, REFS_NS_ROOT);
	if (!ret && !c.got)
		ret = base_tree(tx, REFS_ROOT_PARENT_CHILD, &tbl, &t);
	if (!ret && !c.got)
		ret = refs_tree_iter(&t, sd_pc_cb, &c, NULL);
	if (!ret && !c.got)
		ret = -EOPNOTSUPP;
	if (ret)
		return ret;
	*hash = (u32)c.got;
	*index = (u32)(c.got >> 32);
	return 0;
}

/*
 * FR-017 step 2 (T014a): the descriptor Windows would inherit, computed
 * from the parent's (F-WR-116, refs_wsd_inherit_ex(); any parent without
 * control 0x0400 too, Q-104 part 2 (1)), hashed as the version's Windows
 * does (F-WR-044 with its 3.7 exception, refs_wsd_hash_ver()), and the
 * reference of an equal row of object 0x530 (F-WR-044's writer rule:
 * reuse the first row with that hash and the same bytes), else a new row
 * with index 1 + the rows with that hash (F-WR-044, V since lab q104c) at
 * its place in the order of F-BTREE-071 (refs_wsd_key_cmp()), added by
 * sd_add() once the transaction may change. A 0x530 table over pages is
 * not supported yet.
 */
#define WN_SD_OBJ	0x530	/* F-OBJ-020, schema 0x140 */
#define WN_SD_SCHEMA	0x140

/* A descriptor row to add, built before the transaction changes */
struct wn_sdrow {
	u8 key[REFS_WSD_KEY_LEN];
	u8 val[REFS_WSD_ROW_HDR + REFS_WSD_MAX];
	u32 vlen;	/* 0: nothing to add */
};

/* A 0x530 row: its descriptor (F-WR-044: u32 hash, u32 index, u32 length) */
static const u8 *sd_row_sd(const struct refs_wrow *r, u32 *len)
{
	u32 rl;

	if (r->val_len < REFS_WSD_ROW_HDR + 20)
		return NULL;
	rl = refs_le32(r->val + 8);
	if (rl < REFS_WSD_ROW_HDR + 20 || rl > r->val_len)
		return NULL;
	*len = rl - REFS_WSD_ROW_HDR;
	return r->val + REFS_WSD_ROW_HDR;
}

/* The rows of a 0x530 leaf are in F-BTREE-071's order */
static bool sd_sorted(const struct refs_wnode *n)
{
	u32 i;
	int c;

	for (i = 1; i < n->nrows; i++)
		if (refs_wsd_key_cmp(NULL, n->rows[i - 1].key,
				     n->rows[i - 1].key_len, n->rows[i].key,
				     n->rows[i].key_len, &c) || c >= 0)
			return false;
	return true;
}

static int sd_computed(struct refs_wtx *tx, u64 dir_id, const u8 *prec,
		       u32 plen, bool dir, u32 *hash, u32 *index,
		       struct wn_sdrow *add)
{
	struct refs_wtx_tbl tbl = { .table_id = WN_SD_OBJ,
				    .schema = WN_SD_SCHEMA,
				    .cmp = refs_wsd_key_cmp };
	struct refs_pageref root;
	struct refs_wnode n;
	const u8 *psd = NULL, *group, *rs, *g;
	u32 ph, pi, h, i, sl = 0, len, rl, same = 0, match = 0;
	unsigned int fl = 0;
	u8 *sd;
	int ret;

	add->vlen = 0;
	if (plen < REFS_WREC_SI0 + REFS_WREC_SI_SEC + 8)
		return -REFS_EFSCORRUPTED;
	ph = refs_le32(prec + REFS_WREC_SI0 + REFS_WREC_SI_SEC);
	pi = refs_le32(prec + REFS_WREC_SI0 + REFS_WREC_SI_SEC + 4);
	sd = refs_alloc(REFS_WSD_MAX);
	if (!sd)
		return -ENOMEM;
	ret = dir_root(tx, WN_SD_OBJ, &root);
	if (!ret)
		ret = refs_wtx_load(tx, &tbl, &root, true, &n);
	if (ret)
		goto out;
	ret = -EOPNOTSUPP;
	if (n.level || !sd_sorted(&n))
		goto rel;
	for (i = 0; i < n.nrows && !psd; i++)
		if (n.rows[i].val_len >= REFS_WSD_ROW_HDR &&
		    refs_le32(n.rows[i].val) == ph &&
		    refs_le32(n.rows[i].val + 4) == pi)
			psd = sd_row_sd(&n.rows[i], &sl);
	ret = -REFS_EFSCORRUPTED;
	if (!psd)
		goto rel;	/* the parent names no row */
	ret = refs_wsd_group(psd, sl, &group);
	if (ret)
		goto rel;
	/*
	 * Our choice of group (no token, F-WR-116): the parent's None-form
	 * group, else that of the first row with one, else Administrators.
	 */
	for (i = 0; i < n.nrows && group == refs_wsd_sid_admins; i++) {
		rs = sd_row_sd(&n.rows[i], &rl);
		g = rs ? refs_wsd_group_none(rs, rl) : NULL;
		if (g)
			group = g;
	}
	if (tx->pc->v->minor >= 14)
		fl |= REFS_WSD_DROP_DUP;
	ret = refs_wsd_inherit_ex(psd, sl, dir, fl, refs_wsd_sid_admins, group,
				  sd, REFS_WSD_MAX, &len);
	if (ret)
		goto rel;
	h = refs_wsd_hash_ver(sd, len, tx->pc->v->minor);
	/*
	 * F-WR-044: the rows with this hash, in index order (the leaf is in
	 * F-BTREE-071 order: hash, then index); the first equal one is reused
	 */
	for (i = 0; i < n.nrows; i++) {
		if (n.rows[i].val_len < REFS_WSD_ROW_HDR ||
		    refs_le32(n.rows[i].val) != h)
			continue;
		same++;
		rs = sd_row_sd(&n.rows[i], &rl);
		if (!match && rs && rl == len && !memcmp(rs, sd, len))
			match = refs_le32(n.rows[i].val + 4);
	}
	*hash = h;
	*index = refs_wsd_index(same, match);
	ret = 0;
	if (match)
		goto rel;
	/*
	 * A 3.4 volume upgraded to 3.7 keeps the rows 3.4 wrote, hashed over
	 * the stored bytes where 3.7 leaves a repeated entry out (F-WR-044
	 * "3.7 exception"): a row of those bytes under the 3.4 hash is reused
	 * (any row a record names is its descriptor, F-WR-044), so the volume
	 * does not hold the descriptor twice (spec 045, found by its round
	 * trips)
	 */
	if (tx->pc->v->minor == 7 && refs_wns_rules34(tx->pc->v) &&
	    refs_wsd_hash(sd, len) != h) {
		u32 h34 = refs_wsd_hash(sd, len);

		for (i = 0; i < n.nrows; i++) {
			if (n.rows[i].val_len < REFS_WSD_ROW_HDR ||
			    refs_le32(n.rows[i].val) != h34)
				continue;
			rs = sd_row_sd(&n.rows[i], &rl);
			if (rs && rl == len && !memcmp(rs, sd, len)) {
				*hash = h34;
				*index = refs_le32(n.rows[i].val + 4);
				goto rel;
			}
		}
	}
	add->vlen = refs_wsd_row(sd, len, h, *index, add->key, add->val,
				 sizeof(add->val));
	ret = add->vlen ? 0 : -ENOSPC;
rel:
	refs_wnode_release(&n);
out:
	refs_free(sd);
	return ret;
}

/* Add the row sd_computed() built (F-WR-044, F-BTREE-071 order) */
static int sd_add(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		  const struct wn_sdrow *add, struct wn_edit *ed)
{
	const struct refs_wpolicy *pol;
	int ret;

	if (!add->vlen)
		return 0;
	ret = refs_wpolicy_get(tx->pc->v->minor, &pol);
	if (!ret)
		ret = dir_root(tx, WN_SD_OBJ, &ed->root);
	if (ret)
		return ret;
	ed->dir_id = WN_SD_OBJ;
	ed->tbl = (struct refs_wtx_tbl){ .table_id = WN_SD_OBJ,
					 .schema = WN_SD_SCHEMA,
					 .cmp = refs_wsd_key_cmp };
	ret = refs_wobj_tree_open(tx, &ed->tbl, tx->cmap, &ed->root, pol,
				  &ed->t, &ed->wt, &ed->ctx, ns->upcase);
	if (ret)
		return ret;
	ret = refs_wtree_insert(&ed->wt, add->key, REFS_WSD_KEY_LEN, add->val,
				add->vlen, 0);
	if (!ret)
		return edit_close(ed);
	refs_wtree_close(&ed->wt);
	return ret;
}

/* The attributes a USN record carries: Windows' reported form (F-NS-039) */
#define WN_USN_ATTR_MASK	0x5AFFB7

/*
 * +0x40 = the USN of the last record queued and +0x48 = the journal ID in
 * the standard information of @rec (F-REC-019, F-WR-047 (4))
 */
static int usn_patch(const struct refs_wns_ctx *ns, u8 *rec, u32 len)
{
	int ret;

	if (!ns->usn || !ns->usn->queued)
		return 0;
	ret = refs_wrec_patch_si(rec, len, REFS_WREC_F_USN, ns->usn->last_usn);
	if (!ret)
		ret = refs_wrec_patch_si(rec, len, REFS_WREC_F_JOURNAL,
					 ns->usn->journal_id);
	return ret;
}

/*
 * The fields of a change journal record for a file whose record is its
 * name row @rec (036 FR-004): the file reference is the record's file ID
 * (F-USN-006; F-REC-023: the original pair of a moved file), the parent
 * the directory's own reference (0, @dir_id), the attributes in Windows'
 * reported form (F-NS-039).
 */
static int usn_ent(u64 dir_id, const u8 *name, u16 units, const u8 *rec,
		   u32 len, u64 time, struct refs_wusn_ent *ent)
{
	u64 num, onum, odir, attr;
	int ret;

	ret = refs_wrec_get_si(rec, len, REFS_WREC_F_NUMBER, &num);
	if (!ret)
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ORIG_NUMBER, &onum);
	if (!ret)
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ORIG_DIR, &odir);
	if (!ret)
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	memset(ent, 0, sizeof(*ent));
	ent->file[0] = onum && odir ? onum : num;
	ent->file[1] = onum && odir ? odir : dir_id;
	ent->parent[1] = dir_id;
	ent->time = time;
	ent->attributes = (u32)attr & WN_USN_ATTR_MASK;
	ent->name = name;
	ent->name_units = units;
	return 0;
}

/*
 * The same for a directory (F-USN-006): its own reference (0, @sub), the
 * parent's (0, @dir_id), the attributes of its own record @rec as
 * Windows reports them (F-NS-039).
 */
static int usn_dir_ent(u64 dir_id, u64 sub, const u8 *name, u16 units,
		       const u8 *rec, u32 len, u64 time,
		       struct refs_wusn_ent *ent)
{
	u64 attr;
	int ret;

	ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	memset(ent, 0, sizeof(*ent));
	ent->file[1] = sub;
	ent->parent[1] = dir_id;
	ent->time = time;
	/* the reader rule adds 0x10 for directories (F-NS-039) */
	ent->attributes = ((u32)attr & WN_USN_ATTR_MASK) | 0x10;
	ent->name = name;
	ent->name_units = units;
	return 0;
}

/*
 * Queue @reason for @ent (036 FR-009 to FR-016): through the handle
 * @ns->usn_h (a new reason only, no Close), or for a path operation the
 * reason then the same with Close; then +0x40 = the last record's USN and
 * +0x48 = the journal ID in the standard information of @rec when given
 * (F-REC-019, F-WR-047 (4)). On an error the records are dropped again.
 */
static int usn_rec_op(const struct refs_wns_ctx *ns,
		      const struct refs_wusn_ent *ent, u8 *rec, u32 len,
		      u32 reason)
{
	struct refs_wusn_mark m;
	int ret;

	if (!ns->usn)
		return 0;
	refs_wusn_mark(ns->usn, &m);
	ret = refs_wusn_note(ns->usn, ns->usn_h, ent, reason);
	if (!ret && rec)
		ret = usn_patch(ns, rec, len);
	if (ret)
		refs_wusn_rollback(ns->usn, &m);
	return ret;
}

/*
 * A rename or move (036 FR-012; F-WR-032, F-WR-060, F-USN-008): the
 * records of refs_wusn_rename(), then +0x40/+0x48 in @rec, the record
 * under its new name; on an error the records are dropped again.
 */
static int usn_rename(const struct refs_wns_ctx *ns,
		      const struct refs_wusn_ent *old,
		      const struct refs_wusn_ent *new,
		      const struct refs_wusn_ent *target, u8 *rec, u32 len)
{
	struct refs_wusn_mark m;
	int ret;

	if (!ns->usn)
		return 0;
	refs_wusn_mark(ns->usn, &m);
	ret = refs_wusn_rename(ns->usn, old, new, target);
	if (!ret)
		ret = usn_patch(ns, rec, len);
	if (ret)
		refs_wusn_rollback(ns->usn, &m);
	return ret;
}

/* the records of a file's rename from @from to @to (both name rows) */
static int usn_rename_file(const struct refs_wns_ctx *ns, u64 from,
			   const struct wn_row *src, u64 to, const u8 *name,
			   u16 units, const struct wn_row *target, u64 time)
{
	struct refs_wusn_ent o, n, t;
	int ret;

	if (!ns->usn)
		return 0;
	ret = usn_ent(from, src->key + 4, (src->klen - 4) / 2, src->val,
		      src->vlen, time, &o);
	if (!ret)
		ret = usn_ent(to, name, units, src->val, src->vlen, time, &n);
	if (!ret && target)
		ret = usn_ent(to, target->key + 4, (target->klen - 4) / 2,
			      target->val, target->vlen, time, &t);
	return ret ? ret : usn_rename(ns, &o, &n, target ? &t : NULL,
				      src->val, src->vlen);
}

/* Everything a create needs, off the stack */
struct wn_create {
	struct wn_row own;
	struct wn_row hit;
	struct wn_edit ed;
	struct wn_sdrow sd;
	struct refs_wrec_new in;
	u8 nkey[REFS_WDIR_NAME_KEY_MAX];
	u8 ikey[REFS_WDIR_ID_KEY_LEN];
	u8 ival[REFS_WDIR_NAMED_MAX];
	u8 obj[WN_OBJ_VAL_MAX];
	u8 rec[REFS_WREC_MAX];
	u8 *nrec;		/* 3.1/3.2: the record over its leaf page */
	u32 nrlen;
};

/* Room for a new file's empty data rows (refs_wdata_empty_rows()) */
#define WN_DATA_ROWBUF	1024

static int rec31_fill(struct refs_wtx *tx, u64 holder, const u8 *rec,
		      u32 len, u16 rklen, u8 **out, u32 *olen);
static int mkdir31_rows(struct refs_wtx *tx, const struct refs_vbr *v,
			const struct refs_wrec_new *in, u64 id, const u8 *rec,
			u32 len, u8 **out, u32 *olen);
static int rec_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, u64 holder, const u8 *key, u16 klen,
		     const u8 *rec, u32 len);

/* The highest key of a directory's 0x20 rows (F-NS-004) */
static int maxid_cb(void *ctx, const struct refs_row *row)
{
	u64 *max = ctx;

	if (row->key_len == REFS_WDIR_ID_KEY_LEN &&
	    refs_le16(row->key) == REFS_WDIR_KEY_ID &&
	    refs_le64(row->key + 8) > *max)
		*max = refs_le64(row->key + 8);
	return 0;
}

/*
 * The number a file created in or moved into @dir gets, from the counter
 * @counter of its object row (F-WR-026), and the counter to store. Never
 * the key of a 0x20 row of @dir, form-1 rows included (F-WR-125, Q-109):
 * Server 2022 steps the counter back when the newest number leaves the
 * folder, so the counter's number can be a moved-out file's form-1 row;
 * then the next number above every key. Those keys come from the base
 * (refs_tree_iter()): changed in this transaction, -EAGAIN, the caller
 * commits first.
 */
static int dir_number(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir, const struct refs_wobj_policy *wp, u64 counter,
		      u64 *number, u64 *counter_out)
{
	u8 key[REFS_WDIR_ID_KEY_LEN];
	struct refs_pageref root;
	struct refs_object o;
	struct wn_row r = {};
	struct refs_tree t;
	u64 max = 0;
	int ret = refs_wids_next_file(wp, counter, number, counter_out);

	if (ret)
		return ret;
	refs_wdir_id_key(*number, key);
	ret = dir_find(tx, ns, dir, refs_ns_key_cmp, key, sizeof(key), false,
		       &r);
	row_free(&r);
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	/* taken: above every 0x20 key of the folder */
	ret = dir_root(tx, dir, &root);
	if (!ret)
		ret = base_dir(tx, ns, dir, &o, &t);
	if (!ret && root.lcn[0] != o.root.lcn[0])
		ret = -EAGAIN;
	if (!ret)
		ret = refs_tree_iter(&t, maxid_cb, &max, NULL);
	if (ret > 0)
		ret = 0;
	if (!ret)
		ret = refs_wids_above(wp, max, number, counter_out);
	return ret;
}

/**
 * refs_wns_create() - create an empty file (FR-011, FR-013, FR-016,
 *	FR-018)
 * @tx: the transaction
 * @ns: upcase table and pending deletes
 * @dir_id: the directory's object ID
 * @name: the new name, UTF-16LE (refs_wname_from_utf8())
 * @units: its length
 * @time: the operation time (FILETIME, FR-004)
 * @out: gets the file number and the directory's new counter
 *
 * Return: 0; with the transaction untouched: -EINVAL for a name Win32
 * cannot open (FR-010), -EEXIST for a name the directory has (FR-009),
 * -EBUSY for a name held by a pending delete, -EOPNOTSUPP for what is not
 * supported yet (see the file comment), -ENOENT, -REFS_EFSCORRUPTED or the
 * reader's errors; after the first change any error, with the transaction
 * failed.
 */
int refs_wns_create(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units, u64 time,
		    struct refs_wns_new *out)
{
	const struct refs_wns_policy *pol;
	const struct refs_wobj_policy *wp;
	const struct refs_vbr *v = tx->pc->v;
	struct wn_create *c;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 attr = 0, flags = 0, counter = 0;
	bool has_payload = false, cs;
	u32 olen, rlen, ilen;
	u16 nkl;
	int ret;

	if (!tx || !ns || !name || !out)
		return -EINVAL;
	ret = refs_wns_policy_vbr(v, &pol);
	if (!ret)
		ret = refs_wobj_policy_get(v->minor, &wp);
	if (!ret)
		ret = refs_wname_check(name, units);
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, NULL, 0);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	/* the parent's own record: attributes, flags (FR-016, FR-009) */
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &c->own);
	if (!ret)
		ret = count_refused(tx, ns, dir_id);
	if (!ret)
		ret = refs_wrec_get_si(c->own.val, c->own.vlen, REFS_WREC_F_ATTR,
				       &attr);
	if (!ret)
		flags = refs_le32(c->own.val + REFS_WREC_SI0 +
				  REFS_WREC_SI_FLAGS);
	if (ret)
		goto out;
	cs = pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE);
	/* FR-009, FR-018: a name the directory has, or a pending one */
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units, c->nkey,
				 &nkl);
	/* a hidden name of an open file comes first: EBUSY (FR-027) */
	if (!ret)
		ret = refs_wpend_check_new(ns->pend, ns->upcase, cs, dir_id,
					   name, units);
	if (ret)
		goto out;
	ret = dir_find(tx, ns, dir_id, cs ? refs_ns_key_cmp :
		       refs_ns_key_cmp_nocase, c->nkey, nkl, false, &c->hit);
	if (!ret) {
		ret = -EEXIST;
		goto out;
	}
	if (ret != -ENOENT)
		goto out;
	/*
	 * 3.1/3.2: a new file's record carries its own integrity type at
	 * +0x16 (F-WR-132 W-14, refs_wrec_new_file()), also in a folder
	 * whose table has +0x16 set
	 */
	/* FR-017: a matching object's reference, else the computed one */
	ret = refs_wns_sd_pick(tx, ns, dir_id, false, &c->in.sd_hash,
			       &c->in.sd_index);
	if (ret == -EOPNOTSUPP)
		ret = sd_computed(tx, dir_id, c->own.val, c->own.vlen, false,
				  &c->in.sd_hash, &c->in.sd_index, &c->sd);
	if (ret)
		goto out;
	/* the counter (F-WR-026): the payload of the directory's object row */
	ret = refs_wobj_get(tx, dir_id, c->obj, sizeof(c->obj), &olen, NULL);
	if (!ret)
		ret = refs_wobj_fields(c->obj, olen, NULL, &has_payload,
				       &counter);
	if (!ret && !has_payload)
		counter = 0;
	if (!ret)
		ret = dir_number(tx, ns, dir_id, wp, counter, &out->number,
				 &out->counter);
	if (ret)
		goto out;
	c->in.holder = dir_id;
	c->in.time = time;
	c->in.parent_attr = (u32)attr;
	c->in.parent_flags = (u32)flags;
	c->in.number = out->number;
	ret = refs_wrec_new_file(v, &c->in, c->rec, sizeof(c->rec), &rlen);
	if (!ret)
		ret = refs_wdir_id_named(name, units, c->ival, &ilen);
	/* "File create" (F-WR-032), through the handle or as a path op */
	if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_ent(dir_id, name, units, c->rec, rlen, time, &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, c->rec, rlen,
					 REFS_USN_FILE_CREATE);
	}
	if (ret)
		goto out;
	refs_wdir_id_key(out->number, c->ikey);

	/* from here on an error fails the transaction */
	ret = refs_wobj_set_counter(tx, dir_id, out->counter, ns->upcase);
	if (ret)
		goto out;
	ret = sd_add(tx, ns, &c->sd, &c->ed);
	/* 3.1/3.2: the rows into a leaf page below the record (F-WR-087) */
	if (!ret && refs_wver_rf31(v->minor))
		ret = rec31_fill(tx, dir_id, c->rec, rlen, nkl, &c->nrec,
				 &c->nrlen);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->ikey, sizeof(c->ikey),
					c->ival, ilen, 0);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->nkey, nkl,
					c->nrec ? c->nrec : c->rec,
					c->nrec ? c->nrlen : rlen,
					refs_wver_rf34(v->minor) ? 0 :
					REFS_ROW_FLAG_EMBEDDED);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret && c->nrec)
		ret = rec_slots(tx, ns, dir_id, dir_id, c->nkey, nkl, c->nrec,
				c->nrlen);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	row_free(&c->own);
	row_free(&c->hit);
	refs_free(c->nrec);
	refs_free(c);
	return ret;
}

/* Everything a mkdir needs, off the stack */
struct wn_mkdir {
	struct wn_row own;
	struct wn_row hit;
	u8 *nrec;		/* 3.1/3.2: the record over its leaf page */
	u32 nrlen;
	struct wn_edit ed;
	struct wn_sdrow sd;
	struct refs_wrec_new in;
	struct refs_wtree_tx wtc;
	struct refs_wbulk wb;
	struct refs_wobjrow orow;
	struct refs_wdir_ref ref;
	u8 nkey[REFS_WDIR_NAME_KEY_MAX];
	u8 rkey[REFS_WDIR_NAME_KEY_MAX];
	u8 rval[REFS_WDIR_REF_MAX];
	u8 rec[REFS_WREC_MAX];
};

/**
 * refs_wns_mkdir() - create a directory (FR-014 to FR-016, FR-018; 033
 *	T038)
 * @tx: the transaction
 * @ns: upcase table and pending deletes
 * @ids: the mount's object ID source (033); the caller commits it with the
 *	transaction (refs_wids_commit()) or takes the ID back on an abort
 * @dir_id: the parent's object ID
 * @name: the new name, UTF-16LE
 * @units: its length
 * @time: the operation time (FILETIME)
 * @new_id: set to the new directory's object ID
 *
 * Return: as refs_wns_create().
 */
int refs_wns_mkdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   struct refs_wids *ids, u64 dir_id, const u8 *name,
		   u16 units, u64 time, u64 *new_id)
{
	const struct refs_wns_policy *pol;
	const struct refs_wobj_policy *wp;
	const struct refs_vbr *v = tx->pc->v;
	struct wn_mkdir *c;
	struct refs_pageref root;
	struct refs_row own;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 attr = 0, flags = 0, id, pages, rows;
	u32 rlen;
	u16 nkl, rkl, root16 = 0;
	bool cs;
	int ret;

	if (!tx || !ns || !ids || !name || !new_id)
		return -EINVAL;
	ret = refs_wns_policy_vbr(v, &pol);
	if (!ret)
		ret = refs_wobj_policy_get(v->minor, &wp);
	if (!ret)
		ret = refs_wname_check(name, units);
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, NULL, 0);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &c->own);
	if (!ret)
		ret = count_refused(tx, ns, dir_id);
	if (!ret)
		ret = refs_wrec_get_si(c->own.val, c->own.vlen, REFS_WREC_F_ATTR,
				       &attr);
	if (ret)
		goto out;
	flags = refs_le32(c->own.val + REFS_WREC_SI0 + REFS_WREC_SI_FLAGS);
	cs = pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE);
	/* F-BTREE-065: a new folder's table copies the parent's +0x16 */
	ret = dir_root16(tx, ns, dir_id, &root16);
	if (ret)
		goto out;
	/*
	 * A parent with 0x8000 but +0x16 0 (the root directory can be so):
	 * the child gets integrity as under 1 (F-BTREE-065 corrected,
	 * Q-103 part 6 (5)), 1 at 4 KiB; at 64 KiB the value is H (2, not
	 * run). A value other than 0, 1, 2, or one without 0x8000: not
	 * stated.
	 */
	ret = -EOPNOTSUPP;
	if ((attr & REFS_WREC_ATTR_INTEGRITY) && !root16) {
		if (v->cluster_size != 4096)
			goto out;
		root16 = 1;
	}
	if (root16 > 2 || !(attr & REFS_WREC_ATTR_INTEGRITY) != !root16)
		goto out;
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units, c->nkey,
				 &nkl);
	if (!ret)
		ret = refs_wpend_check_new(ns->pend, ns->upcase, cs, dir_id,
					   name, units);
	if (ret)
		goto out;
	ret = dir_find(tx, ns, dir_id, cs ? refs_ns_key_cmp :
		       refs_ns_key_cmp_nocase, c->nkey, nkl, false, &c->hit);
	if (!ret) {
		ret = -EEXIST;
		goto out;
	}
	if (ret != -ENOENT)
		goto out;
	/*
	 * 3.1/3.2: the folder's table copies the parent's +0x16, its own
	 * record root keeps 0 (F-WR-132 W-14, refs_wrec_new_dir())
	 */
	ret = refs_wns_sd_pick(tx, ns, dir_id, true, &c->in.sd_hash,
			       &c->in.sd_index);
	if (ret == -EOPNOTSUPP)
		ret = sd_computed(tx, dir_id, c->own.val, c->own.vlen, true,
				  &c->in.sd_hash, &c->in.sd_index, &c->sd);
	if (ret)
		goto out;
	ret = refs_wids_next_dir(ids, &id);
	if (ret)
		goto out;
	c->in.holder = id;
	c->in.parent = dir_id;
	c->in.time = time;
	c->in.parent_attr = (u32)attr;
	c->in.parent_flags = (u32)flags;
	c->in.name = name;
	c->in.name_units = units;
	ret = refs_wrec_new_dir(v, &c->in, c->rec, sizeof(c->rec), &rlen);
	if (ret)
		goto out;
	/* the reference row in the parent (F-NS-010 to F-NS-017) */
	c->ref.dir = id;
#if defined(REFS_TEST_FAULT) && REFS_TEST_FAULT == 1
	c->ref.dir = id + 1;	/* spec 039 T012: a wrong reference row */
#endif
	c->ref.times[0] = time;
	c->ref.times[1] = time;
	c->ref.times[2] = time;
	c->ref.times[3] = time;
	c->ref.attr = refs_wrec_inherit((u32)attr, true) |
		      REFS_WREC_ATTR_DIR_FORM;
	ret = refs_wdir_ref_val(pol->ref_row_len, &c->ref, c->rval);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, name, units, c->rkey,
					 &rkl);
	if (!ret)
		ret = refs_wobj_lsn(REFS_WLSN_CKPT, NULL, 0, &tx->base,
				    &c->orow.lsn);
	/* "File create" and with Close (F-WR-032 "create a directory") */
	if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_dir_ent(dir_id, id, name, units, c->rec, rlen, time,
				  &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, c->rec, rlen,
					 REFS_USN_FILE_CREATE);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	c->wtc.tx = tx;
	c->wtc.table_id = id;
	c->wb.v = v;
	c->wb.ops = &refs_wtree_tx_ops;
	c->wb.ops_ctx = &c->wtc;
	c->wb.table_id = id;
	c->wb.schema = REFS_SCHEMA_DIRECTORY;
	c->wb.cmp = refs_ns_key_cmp;
	c->wb.cmp_ctx = ns->upcase;
	c->wb.upcase = ns->upcase;
	c->wb.root16 = root16;
	ret = sd_add(tx, ns, &c->sd, &c->ed);
	/*
	 * 3.1/3.2 (F-WR-131 W-2b): the name and `$I30` rows go to a leaf page
	 * of the folder's own table below its record
	 */
	if (!ret && refs_wver_rf31(v->minor))
		ret = mkdir31_rows(tx, v, &c->in, id, c->rec, rlen, &c->nrec,
				   &c->nrlen);
	if (ret)
		goto fail;
	own = (struct refs_row){ .key = okey, .key_len = sizeof(okey),
				 .val = c->nrec ? c->nrec : c->rec,
				 .val_len = c->nrec ? c->nrlen : rlen,
				 .flags = refs_wver_rf34(v->minor) ? 0 :
					  REFS_ROW_FLAG_EMBEDDED };
	ret = refs_wtree_bulk(&c->wb, &own, 1, &root, &pages, &rows);
	if (ret)
		goto fail;
	c->orow.id = id;
	c->orow.root = root;
	c->orow.has_payload = true;
	c->orow.payload = 1;
	ret = refs_wobj_add(tx, &c->orow, wp->root_fields ? id : 0);
	if (!ret)
		ret = refs_wobj_set_root(tx, id, &root);
	if (!ret && c->nrec)
		ret = rec_slots(tx, ns, id, id, okey, sizeof(okey), c->nrec,
				c->nrlen);
	if (!ret)
		ret = refs_pc_add(tx, dir_id, id);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->rkey, rkl, c->rval,
					pol->ref_row_len, 0);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	if (!ret) {
		*new_id = id;
		goto out;
	}
fail:
	ret = refs_wtx_fail(tx, ret);
out:
	row_free(&c->own);
	row_free(&c->hit);
	refs_free(c->nrec);
	refs_free(c);
	return ret;
}

/*
 * Freeing a file's data (F-WR-045 delete: the clusters go back to the
 * allocator, F-WR-019): read before the first change, freed after it.
 * Refused (not supported yet): shared clusters on the volume (block
 * clones: the reference counts of F-WR-046 are not kept), a named stream
 * that is not resident or a stream snapshot, a multi-level stream table
 * (its child pages), and a delete without the volume to read from.
 */
#define WN_DSTREAMS	16	/* non-resident named streams freed with a file */

struct wn_dstream {
	u8 name[510];
	u16 units;
};

struct wn_data {
	struct refs_recval rv;
	struct refs_stream *s;
	struct refs_wext_map m;
	struct refs_stream_info info;
	bool loaded;
	struct wn_dstream *ds;	/* the 3.14 non-resident named streams */
	u32 nds;
	u8 *tval;		/* the data's stream table, when it has pages */
	u32 tvlen;
};

/* Snapshots refuse; non-resident named streams are noted to be freed */
static int data_stream_chk(void *ctx, const struct refs_stream_ent *se)
{
	struct wn_data *d = ctx;

	if (se->snapshot)
		return -EOPNOTSUPP;
	if (se->resident)
		return 0;
	if (d->nds >= WN_DSTREAMS || !se->name_len || se->name_len > 255)
		return -EOPNOTSUPP;
	if (!d->ds) {
		d->ds = refs_zalloc(WN_DSTREAMS * sizeof(*d->ds));
		if (!d->ds)
			return -ENOMEM;
	}
	memcpy(d->ds[d->nds].name, se->name, 2u * se->name_len);
	d->ds[d->nds++].units = se->name_len;
	return 0;
}

static int data_ext_row(void *ctx, const struct refs_row *row);

/* A named stream's extent map; -EOPNOTSUPP for a multi-level table */
static int dstream_map(struct refs_wns_ctx const *ns, struct wn_data *d,
		       const struct wn_dstream *ds, struct refs_wext_map *m,
		       struct refs_stream_info *si)
{
	struct refs_stream *st = NULL;
	struct refs_tree_info ti;
	int ret = refs_stream_open_rec(ns->vol, &d->rv, REFS_S_NAMED, ds->name,
				       ds->units, &st);

	if (ret)
		return ret;
	refs_stream_stat(st, si);
	ret = refs_stream_rows_info(st, data_ext_row, m, &ti);
	refs_stream_close(st);
	if (!ret && ti.root_level)
		ret = -EOPNOTSUPP;
	return ret;
}

static int data_ext_row(void *ctx, const struct refs_row *row)
{
	return refs_wext_load_row(ctx, row->val, row->val_len);
}

static int any_row_cb(void *ctx, const struct refs_row *row)
{
	*(bool *)ctx = true;
	return REFS_ITER_STOP;
}

/* The root 6 index of the global roots (F-CKPT-035, F-WR-046) */
#define WN_ROOT_BLOCKREF	6

static void data_release(struct wn_data *d)
{
	if (d->s)
		refs_stream_close(d->s);
	if (d->loaded)
		refs_wext_free(&d->m);
	refs_free(d->ds);
	refs_free(d->tval);
	memset(d, 0, sizeof(*d));
}

static int rec_clean_any(struct refs_wtx *tx, u64 holder, const u8 *val,
			 u32 len);
static int rec_clean(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len);
static u16 rec_row_type(const struct refs_row *row);

/* The stream table row's value of the unnamed data (3.4: the 0x80 row) */
struct wn_tv {
	struct wn_data *d;
	int err;
};

static int tval_cb(void *ctx, const struct refs_row *row)
{
	struct wn_tv *t = ctx;
	const u8 *lk = row->key + WN_PREFIX;

	if (t->d->tval || rec_row_type(row) != 0x80)
		return 0;
	if (!(refs_le16(lk) == 0x80 || (row->key_len == WN_PREFIX + 32 &&
					refs_le64(lk + 8) == 0x1000)))
		return 0;
	t->d->tval = refs_alloc(row->val_len ? row->val_len : 1);
	if (!t->d->tval) {
		t->err = -ENOMEM;
		return t->err;
	}
	memcpy(t->d->tval, row->val, row->val_len);
	t->d->tvlen = row->val_len;
	return 0;
}

static int data_tval(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		     struct wn_data *d)
{
	struct refs_tree t = {};
	struct wn_tv c = { .d = d };
	int ret;

	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, tval_cb, &c, NULL);
	if (ret > 0)
		ret = 0;
	if (!ret)
		ret = c.err;
	if (!ret && !d->tval)
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		ret = rec_clean_any(tx, holder, d->tval, d->tvlen);
	return ret;
}

/*
 * Every page below @pg (at its level) of the table @t, which the
 * transaction has not changed, goes back to the allocator (F-WR-119: an
 * rmdir frees every page of the folder's table, walked from the root);
 * the root page itself is the caller's. Depth and page count bounded as
 * the reader bounds them.
 */
static int drop_tree(struct refs_wtx *tx, const struct refs_tree *t,
		     const struct refs_page *pg, u32 depth, u64 *pages)
{
	u32 i, cpp = t->pc->v->clusters_per_page;
	u64 max = t->pc->v->clusters / cpp;
	int ret = 0;

	if (!pg->level)
		return 0;
	if (depth >= REFS_MAX_DEPTH)
		return -REFS_EFSCORRUPTED;
	for (i = 0; i < pg->nrows && !ret; i++) {
		struct refs_pageref ref;
		struct refs_page *child;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		ret = refs_pageref_parse(row.val, row.val_len, REFS_REF_ROW_SIZE,
					 cpp, &ref);
		if (ret)
			return ret;
		if (++*pages > max)
			return -REFS_EFSCORRUPTED;
		/* a leaf is not read: its rows may be compact (stream tables) */
		if (pg->level > 1) {
			ret = refs_page_read(t->pc, t->cmap, &ref, t->table_id,
					     refs_tree_page_flags(t), &child);
			if (ret)
				return ret;
			if (child->level != pg->level - 1)
				ret = -REFS_EFSCORRUPTED;
			else
				ret = drop_tree(tx, t, child, depth + 1, pages);
			refs_page_put(child);
		}
		if (!ret)
			ret = refs_wtx_drop(tx, t->table_id, &ref);
	}
	return ret;
}

/*
 * Give back every page below an embedded root (a record or a stream table
 * of the file or folder being deleted; their table ID is @holder's,
 * F-REC-008), at any depth (F-WR-045: the pages go with the file;
 * F-WR-119): the root itself goes with its row
 */
static int drop_below(struct refs_wtx *tx, u64 holder, const u8 *val,
		      u32 len)
{
	struct refs_tree t = {};
	struct refs_page *rp = NULL;
	struct refs_iroot ir;
	u64 pages = 0;
	int ret;

	if (refs_iroot_parse(val, len, &ir))
		return -REFS_EFSCORRUPTED;
	if (ir.ihdr_off + REFS_IHDR_SIZE > len ||
	    !val[ir.ihdr_off + REFS_IHDR_LEVEL_OFF])
		return 0;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = val;
	t.emb_len = len;
	ret = refs_tree_root(&t, &rp);
	if (!ret)
		ret = drop_tree(tx, &t, rp, 0, &pages);
	refs_page_put(rp);
	return ret;
}

static int data_prepare(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 holder, u8 *rec, u32 len, struct wn_data *d)
{
	struct refs_tree_info ti;
	struct refs_wext_geom g;
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	bool shared = false;
	u32 i, runs;
	int ret;

	memset(d, 0, sizeof(*d));
	if (!ns->vol)
		return -EOPNOTSUPP;
	d->rv.val = rec;
	d->rv.len = len;
	d->rv.holder = holder;
	ret = refs_record_parse(rec, len, REFS_REC_FILE, &d->rv.rec);
	if (!ret)
		ret = refs_stream_list_rec(ns->vol, &d->rv, data_stream_chk, d);
	if (!ret)
		ret = refs_stream_open_rec(ns->vol, &d->rv, REFS_S_DATA_RAW, NULL,
					   0, &d->s);
	if (!ret)
		ret = refs_wext_geom_ck(tx->pc->v, tx->base.flags, &g);
	if (ret)
		goto fail;
	refs_stream_stat(d->s, &d->info);
	refs_wext_init(&d->m, &g);
	d->loaded = true;
	ret = refs_stream_rows_info(d->s, data_ext_row, &d->m, &ti);
	/*
	 * pages below the record's or the table's root go with the file, at
	 * any depth (data_free(), drop_below(); F-WR-045)
	 */
	if (!ret)
		ret = rec_clean(tx, holder, rec, len);
	if (!ret && ti.root_level)
		ret = data_tval(tx, holder, d->rv.val, d->rv.len, d);
	/* the named streams' maps load (and count) as the data's does */
	runs = d->m.n;
	for (i = 0; !ret && i < d->nds; i++) {
		struct refs_wext_map sm;
		struct refs_stream_info si;

		refs_wext_init(&sm, &g);
		ret = dstream_map(ns, d, &d->ds[i], &sm, &si);
		runs += sm.n;
		refs_wext_free(&sm);
	}
	/*
	 * clusters to free while the volume has shared ones (root 6 not
	 * empty, F-WR-046): which of them are shared is not looked up yet
	 */
	if (!ret && runs) {
		ret = base_tree(tx, WN_ROOT_BLOCKREF, &tbl, &t);
		if (!ret)
			ret = refs_tree_iter(&t, any_row_cb, &shared, NULL);
		if (ret > 0)
			ret = 0;
		if (!ret && shared)
			ret = -EOPNOTSUPP;
	}
	if (!ret)
		return 0;
fail:
	d->rv.val = NULL;
	data_release(d);
	return ret;
}

static int data_free(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     struct wn_data *d)
{
	struct refs_wdata_ctx c = {
		.v = tx->pc->v, .cmap = tx->cmap, .al = tx->al,
		.al_ctx = tx->al_ctx, .m = &d->m, .size = d->info.size,
		.sparse = d->info.sparse,
		.integrity = d->rv.rec.attributes_raw & REFS_WREC_ATTR_INTEGRITY,
	};
	struct refs_wext_geom g;
	u32 i;
	int ret = 0;

	if (!d->info.resident && d->m.n)
		ret = refs_wdata_truncate(&c, 0);
	/* the pages below the table's and the record's roots (F-WR-045) */
	if (!ret && d->tval)
		ret = drop_below(tx, d->rv.holder, d->tval, d->tvlen);
	if (!ret)
		ret = drop_below(tx, d->rv.holder, d->rv.val, d->rv.len);
	/* the named streams' clusters go too (F-WR-045, F-WR-035) */
	if (!ret && d->nds)
		ret = refs_wext_geom_ck(tx->pc->v, tx->base.flags, &g);
	for (i = 0; !ret && i < d->nds; i++) {
		struct refs_wext_map sm;
		struct refs_stream_info si;

		refs_wext_init(&sm, &g);
		ret = dstream_map(ns, d, &d->ds[i], &sm, &si);
		if (!ret && sm.n) {
			c.m = &sm;
			c.size = si.size;
			c.sparse = si.sparse;
			ret = refs_wdata_truncate(&c, 0);
		}
		refs_wext_free(&sm);
	}
	return ret;
}

static u16 rec_row_type(const struct refs_row *row);
static bool rec_key_nc(const struct refs_row *row);
/* The non-compact key of a stream set row (F-STRM-014), rec_key_nc() */
#define WN_NC_TYPE	0x20
#define WN_NC_ID	0x28
#define WN_NC_ELEM	0x30
#define WN_NC_LEN	0x48

/*
 * A moved 3.4 file's form-1 row in its original folder (F-WR-026), which
 * a delete of the file takes with it (F-WR-114): @dir 0 for none
 */
struct wn_fwd {
	u64 dir;
	u64 parent;		/* its parent, when it goes (@release) */
	bool release;
	struct refs_pageref root;
	struct wn_row own;
	u8 key[REFS_WDIR_ID_KEY_LEN];
};

struct wn_count {
	u32 names;
	u32 other;
	u32 moved;	/* 0x40 records and their form-2 0x20 rows */
	bool fwd1;	/* 3.4: form-1 rows count as moved (F-WR-114) */
};

static int count_cb(void *ctx, const struct refs_row *row);
static int idrow_refused(struct refs_wtx *tx);
static int rec_number(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *rec, u32 len, u64 *number);

/*
 * Does directory @dir still have its name in its parent? rmdir of a 3.4
 * folder that holds a moved-out file's form-1 row keeps its object
 * without a name (F-WR-114)
 */
static int dir_named(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir, bool *named, u64 *parent, struct wn_row *own)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_row ref = {};
	u8 *buf;
	u16 units = 0, kl;
	int ret;

	*named = true;
	*parent = 0;
	if (dir == REFS_NS_ROOT)
		return 0;
	buf = refs_zalloc(2 * REFS_NS_NAME_MAX + REFS_WDIR_NAME_KEY_MAX);
	if (!buf)
		return -ENOMEM;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir, refs_ns_key_cmp, okey, sizeof(okey), false,
		       own);
	if (!ret)
		ret = dir_parent(tx, dir, own->val, own->vlen, parent, buf,
				 &units);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, buf, units,
					 buf + 2 * REFS_NS_NAME_MAX, &kl);
	if (!ret)
		ret = dir_find(tx, ns, *parent, refs_ns_key_cmp,
			       buf + 2 * REFS_NS_NAME_MAX, kl, false, &ref);
	if (ret == -ENOENT) {
		*named = false;
		ret = 0;
	}
	row_free(&ref);
	refs_free(buf);
	return ret;
}

/*
 * Before a delete of the file whose record @rec is in @dir_id: on 3.4 a
 * moved file (+0x60/+0x68 set, F-REC-023) has a form-1 row in its
 * original folder naming its place (1, number, @dir_id; F-WR-026,
 * F-WR-114), found here and removed by fwd_drop(). An original folder
 * rmdir removed (no name, its object and parent-child row kept) whose
 * last row this is goes with it: object, parent-child row, table
 * (F-WR-114 part 2). Release with fwd_free().
 */
static int fwd_find(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *rec, u32 len, struct wn_fwd *fw)
{
	struct wn_row r = {};
	u64 number, onum = 0, odir = 0;
	bool named;
	int ret;

	fw->dir = 0;
	if (!refs_wns_rules34(tx->pc->v))
		return 0;	/* 3.4 and upgraded 3.4 only (F-WR-125) */
	ret = rec_number(tx, ns, dir_id, rec, len, &number);
	if (!ret)
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ORIG_NUMBER, &onum);
	if (!ret)
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ORIG_DIR, &odir);
	if (ret || (!onum && !odir))
		return ret;
	if (!onum != !odir)
		return -REFS_EFSCORRUPTED;
	refs_wdir_id_key(onum, fw->key);
	ret = dir_find(tx, ns, odir, refs_ns_key_cmp, fw->key, sizeof(fw->key),
		       false, &r);
	/* gone or another file's: Windows' own state on an upgrade (Q-109) */
	if (ret == -ENOENT)
		ret = idrow_refused(tx);
	if (!ret && (r.vlen != REFS_WDIR_FWD_LEN ||
		     refs_le64(r.val) != REFS_WDIR_FWD_MOVED ||
		     refs_le64(r.val + 8) != number ||
		     refs_le64(r.val + 16) != dir_id))
		ret = idrow_refused(tx);
	row_free(&r);
	/*
	 * its form-1 row goes: a folder whose count is off stays (Q-111);
	 * first, as dir_named() reads the folder's own record (on 3.1/3.2
	 * a leaf this transaction may have rewritten: a folder rename, then
	 * commit first)
	 */
	if (!ret)
		ret = count_refused(tx, ns, odir);
	if (!ret)
		ret = dir_named(tx, ns, odir, &named, &fw->parent, &fw->own);
	if (!ret && !named) {
		struct wn_count cnt = { .fwd1 = true };
		struct refs_tree_info ti;
		struct refs_object o;
		struct refs_tree t;

		ret = dir_root(tx, odir, &fw->root);
		if (!ret)
			ret = base_dir(tx, ns, odir, &o, &t);
		if (!ret && fw->root.lcn[0] != o.root.lcn[0])
			ret = -EAGAIN;	/* changed in this transaction */
		if (!ret)
			ret = refs_tree_iter(&t, count_cb, &cnt, &ti);
		if (ret > 0)
			ret = 0;
		if (!ret && (fw->own.vlen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
			     fw->own.val[REFS_REC_IHDR_OFF +
					 REFS_IHDR_LEVEL_OFF] > 1))
			ret = -EOPNOTSUPP;
		if (!ret)
			fw->release = !cnt.names && !cnt.other &&
				      cnt.moved == 1 && !ti.root_level;
	}
	if (!ret)
		fw->dir = odir;
	return ret;
}

static void fwd_free(struct wn_fwd *fw)
{
	row_free(&fw->own);
}

/* The form-1 row fwd_find() found goes (after the first change) */
static int fwd_drop(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    const struct wn_fwd *fw, struct wn_edit *ed)
{
	int ret;

	if (!fw->dir)
		return 0;
	if (fw->release) {
		/* the removed folder goes with its last row (F-WR-114) */
		ret = refs_wobj_remove(tx, fw->dir);
		if (!ret)
			ret = refs_pc_remove(tx, fw->parent, fw->dir);
		if (!ret)
			ret = drop_below(tx, fw->dir, fw->own.val, fw->own.vlen);
		if (!ret)
			ret = refs_wtx_drop(tx, fw->dir, &fw->root);
		return ret;
	}
	ret = edit_open(tx, ns, fw->dir, ed);
	if (!ret)
		ret = refs_wtree_delete(&ed->wt, fw->key, sizeof(fw->key));
	if (!ret)
		ret = edit_close(ed);
	return ret;
}

/* Everything an unlink or rmdir needs, off the stack */
struct wn_del {
	struct wn_row own;
	struct wn_row src;
	struct wn_row idr;
	struct wn_row drec;
	struct wn_edit ed;
	struct wn_data data;
	struct wn_fwd fwd;
	u8 key[REFS_WDIR_NAME_KEY_MAX];
	u8 ikey[REFS_WDIR_ID_KEY_LEN];
};

/*
 * On a 3.4 volume upgraded to 3.7 or 3.14 Windows itself leaves records
 * whose +0x58 row is missing or names another record, and named 0x20 rows
 * without a record (F-WR-125 Q-109): a change of such a record is refused
 * as not supported (-EOPNOTSUPP), not as damage. Elsewhere it is damage.
 */
static int idrow_refused(struct refs_wtx *tx)
{
	const struct refs_vbr *v = tx->pc->v;

	return !refs_wver_rf34(v->minor) && refs_wns_rules34(v) ? -EOPNOTSUPP :
	       -REFS_EFSCORRUPTED;
}

/*
 * The number of the file whose record @rec is in @dir_id: +0x58, the key
 * of its 0x20 row (F-NS-036, F-NS-042), which id_row_check() requires to
 * name the file. A file Server 2025 moved after the upgrade of a 3.4
 * volume keeps its original number there (F-NS-043): its +0x58 row is
 * missing or another file's, so it is refused (F-WR-125 Q-109: Windows
 * itself can no longer rename or move it, and its delete leaves its named
 * row behind).
 */
static int rec_number(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *rec, u32 len, u64 *number)
{
	return refs_wrec_get_si(rec, len, REFS_WREC_F_NUMBER, number);
}

struct wn_taken {
	u64 number;
	bool taken;
};

static int taken_cb(void *ctx, const struct refs_row *row)
{
	struct wn_taken *c = ctx;
	u64 n;

	if (row->key_len < 4 || refs_le16(row->key) != REFS_WDIR_KEY_NAME ||
	    refs_le16(row->key + 2) != REFS_WDIR_SUB_RECORD)
		return 0;
	if (refs_wrec_get_si(row->val, row->val_len, REFS_WREC_F_NUMBER, &n))
		return 0;
	if (n != c->number)
		return 0;
	c->taken = true;
	return REFS_ITER_STOP;
}

/*
 * A moved file on a 3.4 volume upgraded to 3.7 or 3.14 whose original
 * number @number in its original folder @odir (+0x60/+0x68) another record
 * there has at +0x58 (F-WR-125 Q-109: Server 2022 hands a file moved in
 * the number of the file that last left, whose form-1 row still holds
 * it; lab q106u A\big3 and B\n1, both 12 in A): -EOPNOTSUPP. Windows
 * damages the file IDs on every change of either record but a rename, so
 * neither is renamed, moved (a move home would give the number twice) or
 * deleted (the form-1 row would go and free the number for a new file).
 * @odir as the base has it: changed in this transaction, -EAGAIN, the
 * caller commits first.
 */
static int orig_taken(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 odir, u64 number)
{
	struct wn_taken c = { .number = number };
	struct refs_pageref root;
	struct refs_object o;
	struct refs_tree t;
	int ret;

	ret = dir_root(tx, odir, &root);
	if (!ret)
		ret = base_dir(tx, ns, odir, &o, &t);
	if (ret)
		return ret;
	if (root.lcn[0] != o.root.lcn[0])
		return -EAGAIN;
	ret = refs_tree_iter(&t, taken_cb, &c, NULL);
	if (ret < 0)
		return ret;
	return c.taken ? -EOPNOTSUPP : 0;
}

/*
 * Before a rename, move or delete of the file whose name row is @src in
 * @dir_id: its 0x20 row, keyed by +0x58, must name it (F-NS-036,
 * F-NS-042), and on an upgraded 3.4 volume a moved file's original number
 * must not be another record's (orig_taken()). Return: 0 with the row in
 * @idr and its key in @ikey, or idrow_refused()'s code.
 */
static int id_row_check_ex(struct refs_wtx *tx,
			   const struct refs_wns_ctx *ns, u64 dir_id,
			   const struct wn_row *src, u8 *ikey,
			   struct wn_row *idr, bool orig)
{
	const struct refs_vbr *v = tx->pc->v;
	u64 number, onum = 0, odir = 0;
	int ret = rec_number(tx, ns, dir_id, src->val, src->vlen, &number);

	if (ret)
		return ret;
	refs_wdir_id_key(number, ikey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, ikey,
		       REFS_WDIR_ID_KEY_LEN, false, idr);
	if (ret == -ENOENT)
		return idrow_refused(tx);
	if (ret)
		return ret;
	if (idr->vlen < 12 || refs_le64(idr->val) ||
	    refs_le16(idr->val + 10) != src->klen - 4 ||
	    12u + refs_le16(idr->val + 10) > idr->vlen ||
	    memcmp(idr->val + 12, src->key + 4, src->klen - 4))
		return idrow_refused(tx);
	if (refs_wver_rf34(v->minor) || !refs_wns_rules34(v))
		return 0;
	ret = refs_wrec_get_si(src->val, src->vlen, REFS_WREC_F_ORIG_NUMBER,
			       &onum);
	if (!ret)
		ret = refs_wrec_get_si(src->val, src->vlen,
				       REFS_WREC_F_ORIG_DIR, &odir);
	if (!ret && onum && odir && orig)
		ret = orig_taken(tx, ns, odir, onum);
	return ret;
}

static int id_row_check(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 dir_id, const struct wn_row *src, u8 *ikey,
			struct wn_row *idr)
{
	return id_row_check_ex(tx, ns, dir_id, src, ikey, idr, true);
}

/* The entry @name of @dir_id as the directory compares names */
static int entry_find(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, struct wn_del *c)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	const struct refs_wns_policy *pol;
	refs_key_cmp cmp;
	u64 flags = 0;
	u16 kl;
	int ret = refs_wns_policy_vbr(tx->pc->v, &pol);

	if (ret)
		return ret;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &c->own);
	if (ret)
		return ret;
	if (c->own.vlen >= REFS_REC_IHDR_OFF)
		flags = refs_le32(c->own.val + REFS_WREC_SI0 +
				  REFS_WREC_SI_FLAGS);
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units, c->key, &kl);
	if (ret)
		return ret;
	cmp = refs_ns_key_cmp_nocase;
	if (pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE))
		cmp = refs_ns_key_cmp;
	return dir_find(tx, ns, dir_id, cmp, c->key, kl, false, &c->src);
}

static void del_free(struct wn_del *c)
{
	row_free(&c->own);
	row_free(&c->src);
	row_free(&c->idr);
	row_free(&c->drec);
	fwd_free(&c->fwd);
	c->data.rv.val = NULL;
	data_release(&c->data);
	refs_free(c);
}

/* ---- old-form records (spec 045) ------------------------------------- */

static int rec_root_clean(struct refs_wtx *tx, u64 holder, const u8 *rec,
			  u32 len);

/*
 * Convert the record in the found row @r of @holder's table (a file's 0x30
 * sub-type 1 row, or a directory's own 0x10 row with @dir) when it has an
 * older form than the volume's (F-WR-129), as Windows does when it opens
 * it (F-REC-083, F-WR-126): the converted value and its row flags replace
 * the row, and pages below a record whose rows the conversion embedded go
 * back to the allocator (drop_below()). A record the conversion does not
 * cover is refused (-EOPNOTSUPP, logged) before any change; one whose
 * pages changed earlier in the transaction asks for a commit (-EAGAIN).
 * After the first change an error fails the transaction.
 */
static int conv_row(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 holder, const struct wn_row *r, bool dir)
{
	enum refs_wconv_from from;
	struct wn_edit *ed;
	const char *why = NULL;
	u16 flags = r->flags;
	u32 olen = 0;
	u8 *out;
	int ret;

	if (r->vlen < REFS_REC_IHDR_OFF)
		return 0;	/* the operation's own checks report it */
	from = refs_wconv_kind(tx->pc->v->minor,
			       refs_le32(r->val + REFS_IROOT_SCHEMA_OFF), dir);
	if (from == REFS_WCONV_NONE)
		return 0;
	ret = from == REFS_WCONV_OTHER ? -EOPNOTSUPP :
	      rec_root_clean(tx, holder, r->val, r->vlen);
	if (ret == -EOPNOTSUPP)
		why = "a record of another version";
	if (ret)
		goto refused;
	out = refs_alloc(REFS_WCONV_MAX);
	ed = refs_zalloc(sizeof(*ed));
	if (!out || !ed) {
		refs_free(out);
		refs_free(ed);
		return -ENOMEM;
	}
	ret = refs_wconv_record(tx->pc->v, tx->pc, tx->cmap, r->val, r->vlen,
				dir, holder, out, REFS_WCONV_MAX, &olen, &flags,
				&why);
	/*
	 * 3.14 lays a converted record out at its length, up to 3,856 bytes
	 * (F-WR-129 "Spilled records"); the record writer edits an embedded
	 * root up to the size rule of F-WR-114 part 2 for the row's key
	 * (refs_wtree_emb_cap(): 4,096 less the key at 16 KiB pages) and
	 * would refuse the operation's own edit of a longer one after its
	 * first change
	 */
	if (!ret && tx->pc->v->minor == 14 &&
	    olen > refs_wtree_emb_cap(tx->pc->v,
				      refs_le32(out + REFS_IROOT_SCHEMA_OFF),
				      r->klen)) {
		why = "a converted record larger than the writer edits";
		ret = -EOPNOTSUPP;
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = edit_open(tx, ns, holder, ed);
	if (!ret)
		ret = refs_wtree_update(&ed->wt, r->key, r->klen, out, olen,
					flags);
	if (!ret)
		ret = edit_close(ed);
	if (!ret && refs_le64(r->val + REFS_IROOT_PAGES_BELOW_OFF) &&
	    !refs_le64(out + REFS_IROOT_PAGES_BELOW_OFF))
		ret = drop_below(tx, holder, r->val, r->vlen);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(out);
	refs_free(ed);
refused:
	if (ret == -EOPNOTSUPP && why)
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: an older-form record with %s",
				     why);
	return ret;
}

/* A directory's own record, converted when old (conv_row()) */
static int conv_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_row own = {};
	int ret;

	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &own);
	if (ret == -ENOENT)
		return 0;	/* the operation reports it */
	if (!ret)
		ret = conv_row(tx, ns, dir_id, &own, true);
	row_free(&own);
	return ret;
}

/*
 * The record a reference row (0x30 sub-type 2) of @dir_id names: a
 * subdirectory's own record, or on 3.7 and 3.14 a hard-linked or moved
 * file's 0x40 row (key: number, holding directory; F-NS-005, F-NS-019),
 * converted when old, the holding directory's own record with it (the
 * operation may change both). F-WR-129's 3.7 to 3.14 pair converts a
 * record in a 0x40 row as one in a 0x30 row (nos37-314: the schema words,
 * the row flags kept). A reference whose target is not there is left to
 * the operation.
 */
static int conv_ref(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const struct wn_row *src)
{
	struct refs_row row = { .key = src->key, .key_len = src->klen,
				.val = src->val, .val_len = src->vlen,
				.flags = src->flags };
	u8 rkey[REFS_WDIR_REC40_KEY_LEN];
	struct wn_row r = {};
	struct refs_entry e;
	int ret;

	if (refs_ns_row_entry(&row, dir_id, &e))
		return 0;	/* the operation reports it */
	if (e.is_dir)
		return conv_dir(tx, ns, e.dir_id);
	if (tx->pc->v->minor < 7)
		return 0;	/* no 0x40 rows before 3.7 */
	ret = conv_dir(tx, ns, e.dir_id);
	if (ret)
		return ret;
	refs_wdir_rec40_key(e.file_number, e.dir_id, rkey);
	ret = dir_find(tx, ns, e.dir_id, refs_ns_key_cmp, rkey, sizeof(rkey),
		       false, &r);
	if (ret == -ENOENT)
		ret = 0;
	else if (!ret)
		ret = conv_row(tx, ns, e.dir_id, &r, false);
	row_free(&r);
	return ret;
}

/*
 * Spec 045 FR-002: before an operation changes anything in directory
 * @dir_id or the entry @name in it, the records it may change are brought
 * to the volume's form: the directory's own record, the entry's record (a
 * file's row, a hard-linked file's 0x40 row, or a subdirectory's own
 * record, conv_ref()). Only on a 3.4 volume
 * upgraded to 3.7 or 3.14 (boot sector flag 0x20 clear, F-WR-125) and a
 * 3.7 volume upgraded to 3.14 (flags word 0x26, F-WR-126;
 * refs_wns_old_forms()): the writer takes no other volume with old-form
 * records (refs_wgate_volume()).
 * A name that is not there is left to the operation. Runs in
 * @ns->check_only mode too: the entry is open, and Windows converts a
 * record when it opens it (F-REC-083).
 */
static int conv_prep(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units)
{
	const struct refs_vbr *v = tx->pc->v;
	struct wn_del *c;
	int ret;

	if (!refs_wns_old_forms(v))
		return 0;
	ret = conv_dir(tx, ns, dir_id);
	if (ret || !name)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (ret == -ENOENT || ret == -EINVAL)
		ret = 0;
	else if (!ret && refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD)
		ret = conv_row(tx, ns, dir_id, &c->src, false);
	else if (!ret)
		ret = conv_ref(tx, ns, dir_id, &c->src);
	del_free(c);
	return ret;
}

/**
 * refs_wns_lookup() - a name of a directory as the open transaction has it
 * @tx: the transaction
 * @ns: upcase table
 * @dir_id: the directory
 * @name: the name, UTF-16LE
 * @units: its length
 * @out: the entry, as refs_ns_lookup() gives it (rec_err tells whether the
 *	record could be read)
 * @namebuf: room for the stored name (REFS_NS_NAME_MAX code units);
 *	@out->name points into it
 * @changed: set when the entry may differ from the last commit's: the
 *	leaf page holding a file's row, or a directory's table, was changed
 *	in this transaction (a stream read through the reader must commit
 *	first, spec 038)
 *
 * The writer's own view (dir_find(), the names compared as the directory
 * does, entry_find()), so a name created, renamed or deleted in the open
 * transaction is found as it is there without a commit (037 FR-006). A
 * file's record is its row, a hard-link name's the 0x40 row it refers to
 * (as refs_ns_link_record()); a directory's is its own record.
 *
 * Return: 0, -ENOENT, -EAGAIN for a reference on a version without hard
 * links (commit, then the reader's lookup refuses it), or an error.
 */
int refs_wns_lookup(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units,
		    struct refs_entry *out, u8 *namebuf, bool *changed)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	const struct refs_wns_policy *pol;
	struct refs_pageref root;
	struct refs_row row = {};
	struct wn_row own = {};
	struct wn_del *c;
	refs_key_cmp cmp;
	u64 flags = 0;
	bool dirty = false;
	u16 kl;
	int ret;

	if (!tx || !ns || !name || !out || !namebuf || !changed)
		return -EINVAL;
	*changed = false;
	if (!units || units > REFS_NS_NAME_MAX)
		return -ENOENT;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &c->own);
	if (ret == -ENOENT)
		ret = -ENOTDIR;	/* no own record: not a directory's table */
	if (ret)
		goto out;
	if (c->own.vlen >= REFS_REC_IHDR_OFF)
		flags = refs_le32(c->own.val + REFS_WREC_SI0 +
				  REFS_WREC_SI_FLAGS);
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units, c->key, &kl);
	if (ret)
		goto out;
	cmp = refs_ns_key_cmp_nocase;
	if (pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE))
		cmp = refs_ns_key_cmp;
	ret = dir_find_ex(tx, ns, dir_id, cmp, c->key, kl, false, &c->src,
			  &dirty);
	if (ret)
		goto out;
	row.key = c->src.key;
	row.key_len = c->src.klen;
	row.val = c->src.val;
	row.val_len = c->src.vlen;
	row.flags = c->src.flags;
	ret = refs_ns_row_entry(&row, dir_id, out);
	if (ret)
		goto out;
	memcpy(namebuf, out->name, 2 * (size_t)out->name_len);
	out->name = namebuf;
	*changed = dirty;
	if (out->subtype == REFS_WDIR_SUB_RECORD)
		goto out;
	if (!out->is_dir) {
		/*
		 * a hard link's name: the record is the 0x40 row (number,
		 * holder) in the holding folder (F-NS-005, F-NS-019), as
		 * refs_ns_link_record() reads it; 3.4 has none
		 */
		u8 rkey[REFS_WDIR_REC40_KEY_LEN];

		if (tx->pc->v->minor < 7) {
			ret = -EAGAIN;	/* the reader refuses it */
			goto out;
		}
		refs_wdir_rec40_key(out->file_number, out->dir_id, rkey);
		ret = dir_find_ex(tx, ns, out->dir_id, refs_ns_key_cmp, rkey,
				  sizeof(rkey), false, &own, &dirty);
		if (!ret) {
			out->rec_err = refs_record_parse(own.val, own.vlen,
							 REFS_REC_FILE,
							 &out->rec);
			if (!out->rec_err &&
			    out->rec.file_number != out->file_number)
				out->rec_err = -REFS_EFSCORRUPTED;
			*changed = *changed || dirty;
		} else if (ret != -ENOMEM) {
			out->rec_err = ret == -ENOENT ? -REFS_EFSCORRUPTED : ret;
			ret = 0;
		}
		row_free(&own);
		goto out;
	}
	/* a directory: its own record, its table as this transaction has it */
	ret = dir_find(tx, ns, out->dir_id, refs_ns_key_cmp, okey,
		       sizeof(okey), false, &own);
	if (!ret)
		out->rec_err = refs_record_parse(own.val, own.vlen,
						 REFS_REC_DIR, &out->rec);
	else if (ret != -ENOMEM)
		out->rec_err = ret == -ENOENT ? -REFS_EFSCORRUPTED : ret;
	row_free(&own);
	if (ret == -ENOMEM)
		goto out;
	ret = dir_root(tx, out->dir_id, &root);
	if (!ret)
		*changed = !!refs_wtx_peek(tx, out->dir_id, &root);
	else if (ret != -ENOMEM)
		ret = 0;	/* the record's error says it */
out:
	del_free(c);
	return ret;
}

/**
 * refs_wns_stat_dir() - a directory's own record as the open transaction
 *	has it (refs_ns_stat_dir() of the writer's view)
 * @tx: the transaction
 * @ns: upcase table
 * @dir_id: the directory
 * @r: result
 *
 * Return: 0, -ENOTDIR (no own record), or an error.
 */
int refs_wns_stat_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, struct refs_record *r)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_row own = {};
	int ret;

	if (!tx || !ns || !r)
		return -EINVAL;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &own);
	if (ret == -ENOENT)
		ret = -ENOTDIR;
	if (!ret)
		ret = refs_record_parse(own.val, own.vlen, REFS_REC_DIR, r);
	row_free(&own);
	return ret;
}

/* Reparse tags whose delete F-WR-114 states (F-REC-021) */
#define WN_TAG_SYMLINK	0xA000000C
#define WN_TAG_JUNCTION	0xA0000003

/*
 * May an entry with this record be deleted: no reparse point, a symlink
 * file (an ordinary delete, F-WR-114 part q103b) or a junction folder
 * (rmdir, F-WR-114); every other tag (folder symlinks, the WSL tags) is
 * not stated: -EOPNOTSUPP
 */
static int reparse_del_ok(const u8 *rec, u32 len, bool dir)
{
	u32 tag;

	if (len < REFS_REC_IHDR_OFF)
		return -REFS_EFSCORRUPTED;
	tag = refs_le32(rec + REFS_WREC_SI0 + REFS_WREC_SI_REPARSE);
	if (!tag || tag == (dir ? WN_TAG_JUNCTION : WN_TAG_SYMLINK))
		return 0;
	return -EOPNOTSUPP;
}

struct wn_del;

/*
 * Which delete of a name an unlink is (F-USN-010, 3.7 with the journal;
 * refs_wns_hhide(), refs_wns_hclose()): the unlink of the user
 * (WN_HC_NONE), the check of the later delete of a name hidden while a
 * handle opened through it is open (WN_HC_CHECK), and that delete at the
 * close of the last such handle (WN_HC_GOES), when it is the file's last
 * close (WN_HC_LAST). WN_HC_REPLACE: the target of a rename or move over
 * an existing name in another folder (F-WR-124), journaled as such.
 * WN_FINAL: the name is the file's last; it goes with the file, in the
 * delete of a file unlinked while open.
 */
enum { WN_HC_NONE, WN_HC_CHECK, WN_HC_GOES, WN_HC_LAST, WN_HC_REPLACE };
#define WN_FINAL	1

static int unlink_ref(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, struct wn_del *c, u64 time, int hc);
static int wns_unlink(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time, int hc);

/**
 * refs_wns_unlink() - remove the only name of a file (FR-024)
 * @tx: the transaction
 * @ns: upcase table, the volume (to free the data)
 * @dir_id: the directory
 * @name: the name, UTF-16LE
 * @units: its length
 * @time: the operation time
 *
 * F-WR-045 (s7, s8): the name row with the record and all its inner rows
 * and the 0x20 row are removed, the data clusters go back to the
 * allocator, the parent's times change. An open file is 037's: it hides
 * the name and calls this at the last close (FR-027).
 *
 * Return: 0; with the transaction untouched: -ENOENT, -EISDIR for a
 * directory, -EOPNOTSUPP for what is not supported yet (a file kept as a
 * 0x40 record: hard links and moved files; see data_prepare()),
 * -REFS_EFSCORRUPTED; after the first change any error, with the
 * transaction failed.
 */
int refs_wns_unlink(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units, u64 time)
{
	return wns_unlink(tx, ns, dir_id, name, units, time, WN_HC_NONE);
}

static int wns_unlink(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time, int hc)
{
	struct refs_wpend_file *f = NULL;
	struct refs_wusn_mark m;
	struct refs_wusn_ent ent;
	struct wn_del *c;
	u64 number = 0;
	int ret;

	if (!tx || !ns || !name)
		return -EINVAL;
	ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (!ret)
		ret = count_refused(tx, ns, dir_id);
	if (ret)
		goto out;
	if (refs_le16(c->src.key + 2) != REFS_WDIR_SUB_RECORD) {
		/* a directory, or a reference to a 0x40 record */
		if (c->src.vlen >= 0x48 && !refs_le64(c->src.val))
			ret = -EISDIR;
		else if (refs_wver_rf34(tx->pc->v->minor))
			ret = -REFS_EFSCORRUPTED;	/* no 0x40 rows on 3.4 */
		else
			ret = unlink_ref(tx, ns, dir_id, c, time, hc);
		goto out;
	}
	/* a file with one name: it goes with the file (F-USN-009) */
	if (hc == WN_HC_GOES || hc == WN_HC_LAST) {
		ret = WN_FINAL;
		goto out;
	}
	ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
			 REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = reparse_del_ok(c->src.val, c->src.vlen, false);
	if (!ret)
		ret = id_row_check(tx, ns, dir_id, &c->src, c->ikey, &c->idr);
	if (!ret)
		ret = fwd_find(tx, ns, dir_id, c->src.val, c->src.vlen, &c->fwd);
	if (!ret)
		ret = data_prepare(tx, ns, dir_id, c->src.val, c->src.vlen,
				   &c->data);
	/*
	 * The journal (036 FR-013): one "File delete | Close", or for an
	 * unlink of an open file at its last close the version's record
	 * (F-USN-009); the record goes, so no +0x40 to set
	 */
	if (!ret && ns->usn) {
		ret = refs_wrec_get_si(c->src.val, c->src.vlen,
				       REFS_WREC_F_NUMBER, &number);
		if (!ret && tx->pc->v->minor == 7)
			f = refs_wpend_file_find(ns->pend, dir_id, number);
		/*
		 * 3.7, an open file: its only name is the one every handle
		 * was opened through, which stays until the last close
		 * (F-USN-010; refs_wns_hhide())
		 */
		if (!ret && f && f->handles && !ns->usn_open_delete)
			ret = hc == WN_HC_REPLACE ? -EBUSY : -EOPNOTSUPP;
		if (!ret)
			ret = usn_ent(dir_id, c->src.key + 4,
				      (c->src.klen - 4) / 2, c->src.val,
				      c->src.vlen, time, &ent);
		refs_wusn_mark(ns->usn, &m);
		if (!ret && !ns->check_only)
			ret = refs_wusn_unlink(ns->usn, ns->usn_open_delete ?
					       REFS_WUSN_UL_OPEN :
					       REFS_WUSN_UL_LAST, &ent, NULL);
	}
	if (ret || ns->check_only)
		goto out;

	/* from here on an error fails the transaction */
	ret = data_free(tx, ns, &c->data);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->ikey, sizeof(c->ikey));
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = fwd_drop(tx, ns, &c->fwd, &c->ed);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
	/* the delete at the last close ends the file's open period */
	else if (ns->usn_open_delete && f && !f->handles)
		refs_wpend_fdone(ns->pend, f);
out:
	del_free(c);
	return ret;
}

static int count_cb(void *ctx, const struct refs_row *row)
{
	struct wn_count *n = ctx;
	u16 t = row->key_len >= 2 ? refs_le16(row->key) : 0;
	bool fwd = t == REFS_WDIR_KEY_ID && row->val_len == REFS_WDIR_FWD_LEN;

	if (t == REFS_WDIR_KEY_NAME)
		n->names++;
	else if (t == REFS_WDIR_KEY_REC40 ||
		 (fwd && refs_le64(row->val) == REFS_WDIR_FWD_REC40) ||
		 (fwd && n->fwd1 && refs_le64(row->val) == REFS_WDIR_FWD_MOVED))
		n->moved++;
	else if (t != REFS_WDIR_KEY_OWN)
		n->other++;
	return n->names ? REFS_ITER_STOP : 0;
}

/**
 * refs_wns_rmdir() - remove an empty directory (FR-026; 033 T041)
 * @tx: the transaction
 * @ns: upcase table
 * @dir_id: the parent
 * @name: the directory's name, UTF-16LE
 * @units: its length
 * @time: the operation time
 *
 * F-WR-045 (s9): the reference row in the parent, the directory's object
 * in both object table copies (its own record goes with its table) and
 * its parent-child row are removed; every page of its table is given
 * back, walked from the root (F-WR-119).
 *
 * A folder that still holds moved-out records (0x40 rows and their
 * form-2 0x20 rows, 3.7 and 3.14) keeps its object: only its name row
 * and parent-child row go (F-WR-114).
 *
 * Return: 0; with the transaction untouched: -ENOENT, -ENOTDIR,
 * -ENOTEMPTY for a directory with a name (s10: nothing changes),
 * -EOPNOTSUPP for a directory that holds other rows besides its own
 * record, -EAGAIN when its table changed
 * in this transaction (commit, then again); after the first change any
 * error, with the transaction failed.
 */
int refs_wns_rmdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 time)
{
	const struct refs_wns_policy *pol;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_count cnt = {};
	struct refs_object o;
	struct refs_tree t;
	struct refs_tree_info ti;
	struct refs_pageref root;
	struct wn_del *c;
	u64 sub;
	int ret;

	if (!tx || !ns || !name)
		return -EINVAL;
	ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (ret)
		goto out;
	ret = -ENOTDIR;
	if (refs_le16(c->src.key + 2) != REFS_WDIR_SUB_REF ||
	    c->src.vlen < 0x48 || refs_le64(c->src.val))
		goto out;
	sub = refs_le64(c->src.val + 8);
	ret = count_refused(tx, ns, dir_id);
	if (!ret)
		ret = count_refused(tx, ns, sub);
	if (ret)
		goto out;
	/* a junction goes as a folder does (F-WR-114); other tags: refused */
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, sub, refs_ns_key_cmp, okey, sizeof(okey), false,
		       &c->drec);
	if (!ret)
		ret = entry_gate(tx, sub, c->drec.val, c->drec.vlen, true,
				 REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = reparse_del_ok(c->drec.val, c->drec.vlen, true);
	/*
	 * a multi-level own record: its pages (the directory's ID, F-REC-008)
	 * go with the table (drop_below())
	 */
	if (!ret && c->drec.vlen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE)
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		ret = rec_clean(tx, sub, c->drec.val, c->drec.vlen);
	if (ret)
		goto out;
	/* the table as the transaction sees it must be the base's */
	ret = dir_root(tx, sub, &root);
	if (!ret)
		ret = base_dir(tx, ns, sub, &o, &t);
	if (ret)
		goto out;
	/*
	 * changed in this transaction (its names deleted a moment ago): the
	 * reader would count the old rows; the caller commits first (037)
	 */
	ret = -EAGAIN;
	if (root.lcn[0] != o.root.lcn[0])
		goto out;
	cnt.fwd1 = refs_wns_rules34(tx->pc->v);
	ret = refs_tree_iter(&t, count_cb, &cnt, &ti);
	if (ret < 0)
		goto out;
	if (cnt.names) {
		ret = -ENOTEMPTY;
		goto out;
	}
	ret = -EOPNOTSUPP;
	if (cnt.other)
		goto out;
	/*
	 * moved-out records (F-WR-114): the folder's name row goes, its object
	 * stays with the 0x40 records and their form-2 0x20 rows (3.7, 3.14:
	 * the parent-child row goes) or with the form-1 rows of the files
	 * moved out (3.1 to 3.4: the parent-child row stays, F-WR-131 W-4b);
	 * the last delete of such a file releases it (fwd_drop(),
	 * holder_release()). A plain rmdir removes the object row, the
	 * parent-child row and the name row and frees the pages, the parent's
	 * counter kept (F-WR-131 W-4b on 3.1 and 3.2, as 3.4)
	 */
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret && cnt.moved && pol->rmdir_keep != REFS_WNS_KEEP_OBJ &&
	    pol->rmdir_keep != REFS_WNS_KEEP_OBJ_PC)
		ret = -EOPNOTSUPP;
	/*
	 * One "File delete | Close" (F-WR-032; a junction as well, F-USN-008);
	 * the record goes, so no +0x40 to set
	 */
	if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		/* the name as stored (a lookup may differ in case) */
		ret = usn_dir_ent(dir_id, sub, c->src.key + 4,
				  (c->src.klen - 4) / 2, c->drec.val,
				  c->drec.vlen, time, &ent);
		if (!ret)
			ret = refs_wusn_unlink(ns->usn, REFS_WUSN_UL_LAST, &ent,
					       NULL);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	if (cnt.moved) {
		if (pol->rmdir_keep == REFS_WNS_KEEP_OBJ)
			ret = refs_pc_remove(tx, dir_id, sub);
	} else {
		ret = refs_wobj_remove(tx, sub);
		if (!ret)
			ret = refs_pc_remove(tx, dir_id, sub);
		if (!ret)
			ret = drop_below(tx, sub, c->drec.val, c->drec.vlen);
		/* every page of a table of more levels (F-WR-119) */
		if (!ret && ti.root_level) {
			struct refs_page *rp = NULL;
			u64 pages = 0;

			ret = refs_tree_root(&t, &rp);
			if (!ret)
				ret = drop_tree(tx, &t, rp, 0, &pages);
			refs_page_put(rp);
		}
		if (!ret)
			ret = refs_wtx_drop(tx, sub, &root);
	}
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	del_free(c);
	return ret;
}

/*
 * Is @dir @sub or below it: walk up through the parent-child table of the
 * base checkpoint (F-WR-025); depth bounded
 */
struct wn_up {
	u64 child;
	u64 parent;
	bool found;
};

static int up_cb(void *ctx, const struct refs_row *row)
{
	struct wn_up *u = ctx;
	struct refs_pc pc;

	if (refs_pc_parse(row, &pc))
		return 0;
	if (pc.child != u->child)
		return 0;
	u->parent = pc.parent;
	u->found = true;
	return REFS_ITER_STOP;
}

/* below(): a directory the base's parent-child table does not have */
static int below_new(struct refs_wtx *tx, u64 dir)
{
	u8 *val = refs_alloc(WN_OBJ_VAL_MAX);
	u32 len;
	int ret;

	if (!val)
		return -ENOMEM;
	ret = refs_wobj_get(tx, dir, val, WN_OBJ_VAL_MAX, &len, NULL);
	refs_free(val);
	if (ret == -ENOENT)
		return -REFS_EFSCORRUPTED;
	return ret ? ret : -EAGAIN;
}

static int below(struct refs_wtx *tx, u64 dir, u64 sub, bool *is_below)
{
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	u32 depth;
	int ret = base_tree(tx, REFS_ROOT_PARENT_CHILD, &tbl, &t);

	*is_below = false;
	for (depth = 0; !ret && depth < 4096; depth++) {
		struct wn_up u = { .child = dir };

		if (dir == sub) {
			*is_below = true;
			return 0;
		}
		if (dir == REFS_NS_ROOT)
			return 0;
		ret = refs_tree_iter(&t, up_cb, &u, NULL);
		if (ret < 0)
			return ret;
		/*
		 * not in the base: made in this transaction (it is in the
		 * transaction's object table), so commit first and again
		 */
		if (!u.found)
			return below_new(tx, dir);
		dir = u.parent;
		ret = 0;
	}
	return ret ? ret : -ELOOP;
}

/**
 * refs_wns_rec_key_cmp() - the order of a record's rows (F-BTREE-070,
 *	corrected 2026-12-06) for the keys the writer edits
 * @ctx: unused
 * @a: first key (with its 8-byte prefix)
 * @alen: its length
 * @b: second key
 * @blen: its length
 * @res: receives negative, zero or positive
 *
 * The 8-byte prefix does not count; attribute type first (a simple key's
 * u16, or the type sub-key of a compact composite key); two 0x39 name
 * rows (sub-key 0x0D) by parent ID, u64, then the name as little-endian
 * u32 words (two units per word, the second the more significant, an odd
 * last unit with 0 above it, a word-prefix first; exact case); 0x200
 * stream sets by stream ID; the 24-byte element as three u64 numbers; a
 * name (sub-key 0x05 or a simple key's name, e.g. named streams) as
 * UTF-16 code units, a prefix first; then the part offset.
 * rec_keys_known() keeps records with keys of other forms out.
 *
 * Return: 0 or -REFS_EFSCORRUPTED for a key too short to hold a type.
 */
int refs_wns_rec_key_cmp(const void *ctx, const u8 *a, u16 alen,
			 const u8 *b, u16 blen, int *res)
{
	struct refs_row ra = { .key = a, .key_len = alen };
	struct refs_row rb = { .key = b, .key_len = blen };
	u16 ta, tb;
	u32 i, la, lb;

	if (alen < WN_PREFIX + 6 || blen < WN_PREFIX + 6)
		return -REFS_EFSCORRUPTED;
	ta = rec_row_type(&ra);
	tb = rec_row_type(&rb);
	if (ta != tb) {
		*res = ta < tb ? -1 : 1;
		return 0;
	}
	if (rec_key_nc(&ra) && rec_key_nc(&rb)) {
		/* 0x200 stream sets: by stream ID, then the element */
		for (i = WN_NC_ID; i < WN_NC_LEN; i += 8) {
			u64 x = refs_le64(a + WN_PREFIX + i);
			u64 y = refs_le64(b + WN_PREFIX + i);

			if (x != y) {
				*res = x < y ? -1 : 1;
				return 0;
			}
		}
	} else if (ta == 0x39 && alen >= WN_PREFIX + WN_N39_NAME &&
		   blen >= WN_PREFIX + WN_N39_NAME) {
		const u8 *ka = a + WN_PREFIX, *kb = b + WN_PREFIX;

		for (i = WN_N39_PARENT; i < WN_N39_NAME; i += 8) {
			u64 x = refs_le64(ka + i), y = refs_le64(kb + i);

			if (x != y) {
				*res = x < y ? -1 : 1;
				return 0;
			}
		}
		la = alen - WN_PREFIX - WN_N39_NAME;
		lb = blen - WN_PREFIX - WN_N39_NAME;
		for (i = 0; i + 2 <= la && i + 2 <= lb; i += 4) {
			u32 x = refs_le16(ka + WN_N39_NAME + i), y;

			y = refs_le16(kb + WN_N39_NAME + i);
			if (i + 4 <= la)
				x |= (u32)refs_le16(ka + WN_N39_NAME + i + 2) << 16;
			if (i + 4 <= lb)
				y |= (u32)refs_le16(kb + WN_N39_NAME + i + 2) << 16;
			if (x != y) {
				*res = x < y ? -1 : 1;
				return 0;
			}
		}
		if (la != lb) {
			*res = la < lb ? -1 : 1;
			return 0;
		}
	} else {
		/*
		 * the 24-byte element (sub-key 0x0E) as three u64 numbers, a
		 * name (sub-key 0x05, or a simple key's name) as UTF-16 code
		 * units, a prefix first
		 */
		const u8 *ka = a + WN_PREFIX, *kb = b + WN_PREFIX;
		bool comp = refs_le16(ka) == 2 && refs_le16(ka + 2) == 0x8000;
		u32 at = comp ? 8 : 4, step = comp && refs_le16(ka + 6) == 0x0E ?
					     8 : 2;

		la = alen - WN_PREFIX;
		lb = blen - WN_PREFIX;
		for (i = at; i + step <= la && i + step <= lb; i += step) {
			u64 x = step == 8 ? refs_le64(ka + i) : refs_le16(ka + i);
			u64 y = step == 8 ? refs_le64(kb + i) : refs_le16(kb + i);

			if (x != y) {
				*res = x < y ? -1 : 1;
				return 0;
			}
		}
		if (la != lb) {
			*res = la < lb ? -1 : 1;
			return 0;
		}
	}
	la = refs_le32(a + 4);
	lb = refs_le32(b + 4);
	*res = la == lb ? 0 : (la < lb ? -1 : 1);
	return 0;
}

/* Every key of a one-level record in a form refs_wns_rec_key_cmp() orders */
struct rec_kchk {
	bool bad;
	u16 low;	/* the lowest attribute type seen */
};

static int rec_kchk_cb(void *ctx, const struct refs_row *row)
{
	struct rec_kchk *k = ctx;
	const u8 *lk = row->key + WN_PREFIX;
	u16 t;

	if (row->key_len < WN_PREFIX + 6) {
		k->bad = true;
		return REFS_ITER_STOP;
	}
	/*
	 * simple keys (u16 type, u16 0, a name), compact composite ones of
	 * the type alone and with one sub-key: 0x0D (parent and name), 0x0E
	 * (the element), 0x05 (a name) only (F-REC-029 to F-REC-034)
	 */
	if (rec_key_nc(row)) {
		/* the 0x200 stream set rows (F-STRM-014) */
		if (refs_le16(lk + WN_NC_TYPE) != 0x200)
			k->bad = true;
	} else if (refs_le16(lk) == 1 && refs_le16(lk + 2) == 0x8000) {
		/* the type alone (resident 3.14 data, F-REC-034) */
		if (row->key_len != WN_PREFIX + 8 || refs_le16(lk + 6))
			k->bad = true;
	} else if (refs_le16(lk) == 2 && refs_le16(lk + 2) == 0x8000) {
		u16 sub = refs_le16(lk + 6);

		if (sub != 0x0D && sub != 0x0E && sub != 0x05)
			k->bad = true;
	} else if (refs_le16(lk + 2)) {
		k->bad = true;
	}
	if (k->bad)
		return REFS_ITER_STOP;
	t = rec_row_type(row);
	if (!k->low || t < k->low)
		k->low = t;
	return 0;
}

/*
 * A record is read through the reader (its child pages from the device):
 * a multi-level record whose pages changed earlier in the same
 * transaction is refused with -EAGAIN, the reader would not see those
 * pages: the caller (037, 038) commits the transaction and runs the
 * operation again in the next one
 */
static int rec_root_clean(struct refs_wtx *tx, u64 holder, const u8 *rec,
			  u32 len)
{
	u32 ih = REFS_REC_IHDR_OFF, kidx, n, i;

	if (len < ih + REFS_IHDR_SIZE || refs_le32(rec) != ih)
		return -REFS_EFSCORRUPTED;
	if (!rec[ih + REFS_IHDR_LEVEL_OFF])
		return 0;
	kidx = ih + refs_le32(rec + ih + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(rec + ih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; i < n; i++) {
		struct refs_pageref ref;
		u32 ro, vo;

		if (kidx < ih || kidx + 4 * i + 4 > len)
			return -REFS_EFSCORRUPTED;
		ro = ih + refs_le16(rec + kidx + 4 * i);
		if (ro + REFS_ROW_VAL_OFF_OFF + 2 > len)
			return -REFS_EFSCORRUPTED;
		vo = ro + refs_le16(rec + ro + REFS_ROW_VAL_OFF_OFF);
		if (vo + REFS_REF_ROW_SIZE > len ||
		    refs_pageref_parse(rec + vo, REFS_REF_ROW_SIZE,
				       REFS_REF_ROW_SIZE,
				       tx->pc->v->clusters_per_page, &ref))
			return -REFS_EFSCORRUPTED;
		if (refs_wtx_peek(tx, holder, &ref))
			return -EAGAIN;	/* commit first (FR-001, 037) */
	}
	return 0;
}

/*
 * rec_root_clean(), then the same for the unnamed data's stream table when
 * it has pages (data_tval()). The commit patches the references to a
 * table page of this transaction at the table's offset inside the record
 * row (table_slots()); an operation that rewrites the record (a named
 * stream added before the data row, a record grown into pages) would
 * move them and leave the patch at a stale offset (fuzz seed 60141 on
 * 3.7: -EINVAL at the commit): it commits first.
 */
static int rec_clean(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len)
{
	struct wn_data *dt;
	int ret = rec_root_clean(tx, holder, rec, len);

	if (ret)
		return ret;
	dt = refs_zalloc(sizeof(*dt));
	if (!dt)
		return -ENOMEM;
	ret = data_tval(tx, holder, rec, len, dt);
	refs_free(dt->tval);
	refs_free(dt);
	/* no data row, no table pages: nothing to move */
	return ret == -EAGAIN || ret == -ENOMEM ? ret : 0;
}

/* rec_clean() for any embedded root (a stream table in a record) */
static int rec_clean_any(struct refs_wtx *tx, u64 holder, const u8 *val,
			 u32 len)
{
	struct refs_iroot ir;
	u32 ih, kidx, n, i;

	if (refs_iroot_parse(val, len, &ir))
		return -REFS_EFSCORRUPTED;
	ih = ir.ihdr_off;
	if (ih + REFS_IHDR_SIZE > len || !val[ih + REFS_IHDR_LEVEL_OFF])
		return 0;
	kidx = ih + refs_le32(val + ih + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(val + ih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; i < n; i++) {
		struct refs_pageref ref;
		u32 ro, vo;

		if (kidx < ih || kidx + 4 * i + 4 > len)
			return -REFS_EFSCORRUPTED;
		ro = ih + refs_le16(val + kidx + 4 * i);
		if (ro + REFS_ROW_VAL_OFF_OFF + 2 > len)
			return -REFS_EFSCORRUPTED;
		vo = ro + refs_le16(val + ro + REFS_ROW_VAL_OFF_OFF);
		if (vo + REFS_REF_ROW_SIZE > len ||
		    refs_pageref_parse(val + vo, REFS_REF_ROW_SIZE,
				       REFS_REF_ROW_SIZE,
				       tx->pc->v->clusters_per_page, &ref))
			return -REFS_EFSCORRUPTED;
		if (refs_wtx_peek(tx, holder, &ref))
			return -EAGAIN;	/* commit first (FR-001, 037) */
	}
	return 0;
}

static int rec_keys_known(struct refs_wtx *tx, u64 holder, const u8 *rec,
			  u32 len, u16 *low)
{
	struct refs_tree t = {};
	struct rec_kchk k = {};
	int ret = rec_clean(tx, holder, rec, len);

	if (ret)
		return ret;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, rec_kchk_cb, &k, NULL);
	if (ret < 0)
		return ret;
	*low = k.low;
	return k.bad ? -EOPNOTSUPP : 0;
}

/* One edit of a record's rows: a delete (@row.val NULL) or an insert */
struct wn_redit {
	struct refs_row row;
};

/*
 * F-WR-129 "After the conversion, a write": a write to a 3.14 record whose
 * rows lie in a leaf page brings them back into the record when they fit
 * (fit to size, level 0, the page freed; Windows does so at 4 KiB and
 * 64 KiB clusters, a writer that keeps the page is H). @flat gets that
 * record (NULL: keep @rec as it is) when its rows fit the size rule of
 * F-WR-114 part 2 for the row's key (refs_wtree_emb_cap()). A record whose
 * pages changed earlier in this transaction keeps them (a valid two-level
 * tree, F-REC-008): its rows on disk are not the current ones.
 */
static int rec_unspill(struct refs_wtx *tx, u64 holder, const u8 *rec,
		       u32 len, u16 rklen, u8 **flat, u32 *flen)
{
	u32 cap;
	u8 *buf;
	int ret;

	*flat = NULL;
	if (tx->pc->v->minor != 14 || len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
	    refs_le32(rec) != REFS_REC_IHDR_OFF ||
	    !rec[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF])
		return 0;
	cap = refs_wtree_emb_cap(tx->pc->v,
				 refs_le32(rec + REFS_IROOT_SCHEMA_OFF), rklen);
	if (!cap)
		return 0;
	ret = rec_root_clean(tx, holder, rec, len);
	if (ret)
		return ret == -EAGAIN ? 0 : ret;
	buf = refs_alloc(cap);
	if (!buf)
		return -ENOMEM;
	ret = refs_wconv_unspill(tx->pc->v, tx->pc, tx->cmap, rec, len, holder,
				 buf, cap, flen);
	if (ret == -E2BIG || ret == -EINVAL) {
		refs_free(buf);
		return 0;
	}
	if (ret) {
		refs_free(buf);
		return ret;
	}
	*flat = buf;
	return 0;
}

/*
 * Edit the rows of the record @rec held by @holder through the tree
 * writer's embedded-root path (032): deletes and inserts in the order
 * given; the record grows in place on 3.14 and turns into an inner root
 * over one page on 3.4 and 3.7 when it no longer fits its fixed size
 * (F-WR-095, F-WR-114 part 2); its pages go through the transaction with
 * @holder's ID (F-REC-008). @out gets the new value (owned by the caller,
 * refs_free()). Only rows refs_wns_rec_key_cmp() orders may be named.
 *
 * A 3.14 record whose rows lie in pages below it takes them back first
 * when they fit (rec_unspill(), F-WR-129 "After the conversion, a
 * write"); its old pages go back to the allocator once the edit is done.
 */
/*
 * Flag of rec_edit_flags(): a trial through refs_wtree_attach_dry() that
 * reads through the transaction and changes nothing (3.1/3.2 records)
 */
#define WN_EDIT_DRY	0x100

static int rec_edit_flags(struct refs_wtx *tx, u64 holder, const u8 *rec,
			  u32 len, u16 rklen, const struct wn_redit *ed, u32 n,
			  u8 **out, u32 *olen, unsigned int flags)
{
	const struct refs_wpolicy *pol;
	struct refs_wtree_dry *dry = NULL;
	struct refs_wtree_tx ctx;
	struct refs_wtree *wt;
	struct refs_tree t = {};
	u8 *flat = NULL, *res = NULL;
	u32 i, flen = 0;
	int ret = refs_wpolicy_get(tx->pc->v->minor, &pol);

	if (ret)
		return ret;
	if (!(flags & (REFS_WTREE_EMB_TRY | WN_EDIT_DRY))) {
		ret = rec_unspill(tx, holder, rec, len, rklen, &flat, &flen);
		if (ret)
			return ret;
	}
	wt = refs_zalloc(sizeof(*wt));
	if (!wt) {
		refs_free(flat);
		return -ENOMEM;
	}
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = flat ? flat : rec;
	t.emb_len = flat ? flen : len;
	t.cmp = refs_wns_rec_key_cmp;
	ret = refs_wtree_open(wt, &t, pol);
	if (ret)
		goto out;
	wt->flags |= flags & ~WN_EDIT_DRY;
	refs_wtree_emb_key(wt, rklen);
	if (flags & WN_EDIT_DRY) {
		dry = refs_zalloc(sizeof(*dry));
		ret = dry ? refs_wtree_attach_dry(wt, dry, tx) : -ENOMEM;
	} else {
		ret = refs_wtree_attach(wt, &ctx, tx);
	}
	for (i = 0; !ret && i < n; i++) {
		const struct refs_row *r = &ed[i].row;

		if (r->val)
			ret = refs_wtree_insert(wt, r->key, r->key_len, r->val,
						r->val_len, r->flags);
		else
			ret = refs_wtree_delete(wt, r->key, r->key_len);
	}
	if (!ret && !wt->emb)
		ret = -EIO;
	if (!ret) {
		res = refs_alloc(wt->emb_len);
		if (res) {
			memcpy(res, wt->emb, wt->emb_len);
			*olen = wt->emb_len;
		} else {
			ret = -ENOMEM;
		}
	}
	refs_wtree_close(wt);
	if (dry) {
		refs_wtree_dry_release(dry);
		refs_free(dry);
	}
	/* the pages the rows came back from (F-WR-129, F-WR-045) */
	if (!ret && flat)
		ret = drop_below(tx, holder, rec, len);
	if (!ret)
		*out = res;
	else
		refs_free(res);
out:
	refs_free(wt);
	refs_free(flat);
	return ret;
}

static int rec_edit(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		    u16 rklen, const struct wn_redit *ed, u32 n, u8 **out,
		    u32 *olen)
{
	return rec_edit_flags(tx, holder, rec, len, rklen, ed, n, out, olen,
			      0);
}

/*
 * A 3.14 record grows in place up to the tree writer's limit (032) and
 * then moves its rows to a page (F-WR-122); an edit the record cannot take
 * for another reason is refused there, after the operation's first change.
 * With the record's new rows known up front, the same edit is tried on a
 * copy before any change: a trial (REFS_WTREE_EMB_TRY) of a record that is
 * its own root (level 0) on 3.14 never puts a page, so the try touches
 * nothing, and the move to a page counts as fitting (fuzz seeds 60042 and
 * 60082 on 3.14: a named stream added to a large record).
 */
static int rec_fits(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		    u16 rklen, const struct wn_redit *ed, u32 n)
{
	u8 *out = NULL;
	u32 olen = 0;
	int ret;

	/*
	 * 3.1/3.2: the rows live in a leaf page; the trial reads it and puts
	 * nothing, so the refusals of the tree writer (a record tree past
	 * level 3, W-3a; a 0x120 index page that would split, W-3b) come
	 * before any change
	 */
	if (refs_wver_rf31(tx->pc->v->minor)) {
		ret = rec_edit_flags(tx, holder, rec, len, rklen, ed, n, &out,
				     &olen, WN_EDIT_DRY);
		refs_free(out);
		return ret;
	}
	if (tx->pc->v->minor != 14 || len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
	    rec[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF])
		return 0;
	ret = rec_edit_flags(tx, holder, rec, len, rklen, ed, n, &out, &olen,
			     REFS_WTREE_EMB_TRY);
	refs_free(out);
	return ret == -EFBIG ? 0 : ret;
}

/*
 * 3.1/3.2: a new file's record (refs_wrec_new_file(), no rows) gets its
 * empty data rows in a leaf page of @holder's table below a one-row root
 * (F-WR-087 byte map: +0x18 1, +0x20 the rows, the page reference row
 * with an empty key and flag 0x2), through the tree writer: the rows no
 * root of these records holds move to a page (REFS_WTREE_EMB_LEAF)
 */
static int rec31_fill(struct refs_wtx *tx, u64 holder, const u8 *rec,
		      u32 len, u16 rklen, u8 **out, u32 *olen)
{
	const struct refs_vbr *v = tx->pc->v;
	struct wn_redit ed[2] = {};
	struct refs_row rows[2];
	u64 attr = 0;
	u8 *buf;
	u32 n = 0, i;
	int ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ATTR, &attr);

	if (ret)
		return ret;
	buf = refs_alloc(WN_DATA_ROWBUF);
	if (!buf)
		return -ENOMEM;
	ret = refs_wdata_empty_rows(v, attr & REFS_WREC_ATTR_INTEGRITY, rows,
				    ARRAY_SIZE(rows), &n, buf, WN_DATA_ROWBUF);
	for (i = 0; !ret && i < n; i++)
		ed[i].row = rows[i];
	if (!ret)
		ret = rec_edit(tx, holder, rec, len, rklen, ed, n, out, olen);
	refs_free(buf);
	return ret;
}

/*
 * 3.1/3.2: a new folder's own record (refs_wrec_new_dir(), no rows) gets
 * the 0x38 name row and the `$I30` row in a leaf page of the folder's own
 * table @id below a one-row root (F-WR-131 W-2b: +0x18 1, +0x20 2, the
 * leaf's table ID the folder's own object ID), through the tree writer as
 * a file's data rows (rec31_fill())
 */
static int mkdir31_rows(struct refs_wtx *tx, const struct refs_vbr *v,
			const struct refs_wrec_new *in, u64 id, const u8 *rec,
			u32 len, u8 **out, u32 *olen)
{
	struct wn_redit ed[2] = {};
	struct refs_row rows[2];
	u8 *buf = refs_alloc(2 * REFS_WREC_ROWBUF);
	int ret;

	if (!buf)
		return -ENOMEM;
	ret = refs_wrec_dir_rows(v, in, rows, buf);
	if (!ret) {
		ed[0].row = rows[0];
		ed[1].row = rows[1];
		ret = rec_edit(tx, id, rec, len, REFS_WDIR_OWN_KEY_LEN, ed, 2,
			       out, olen);
	}
	refs_free(buf);
	return ret;
}

static int rec_insert(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		      u16 rklen, const struct refs_row *row, u8 **out,
		      u32 *olen)
{
	struct wn_redit e = { .row = *row };

	return rec_edit(tx, holder, rec, len, rklen, &e, 1, out, olen);
}

/*
 * A record @rec stored as the value of row @key in directory @dir_id whose
 * embedded root became an inner node (rec_insert() on 3.4 and 3.7): each of
 * its rows names a page of this transaction, whose digest is not known
 * before the commit; the transaction patches it into the directory row at
 * the commit (refs_wtx_slot(), the object-table pattern of spec 030). The
 * pages carry @holder's table ID (F-REC-008).
 */
static int rec_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, u64 holder, const u8 *key, u16 klen,
		     const u8 *rec, u32 len)
{
	u32 ih, kidx, n, i, cpp = tx->pc->v->clusters_per_page;
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	u32 depth;
	bool found;
	int ret;

	if (len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
	    refs_le32(rec) != REFS_REC_IHDR_OFF)
		return -EIO;
	ih = REFS_REC_IHDR_OFF;
	if (!rec[ih + REFS_IHDR_LEVEL_OFF])
		return 0;
	ret = dir_root(tx, dir_id, &root);
	if (ret)
		return ret;
	dir_tbl(&tbl, dir_id, refs_ns_key_cmp, ns->upcase);
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, &tbl, &root, key, klen, steps, REFS_MAX_DEPTH,
			    &depth, &found);
	if (!ret && !found)
		ret = -EIO;
	kidx = ih + refs_le32(rec + ih + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(rec + ih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; !ret && i < n; i++) {
		struct refs_pageref ref;
		u32 ro, vo;

		if (kidx + 4 * i + 4 > len) {
			ret = -EIO;
			break;
		}
		ro = ih + refs_le16(rec + kidx + 4 * i);
		if (ro + REFS_ROW_VAL_OFF_OFF + 2 > len) {
			ret = -EIO;
			break;
		}
		vo = ro + refs_le16(rec + ro + REFS_ROW_VAL_OFF_OFF);
		if (vo + REFS_REF_ROW_SIZE > len) {
			ret = -EIO;
			break;
		}
		ret = refs_pageref_parse(rec + vo, REFS_REF_ROW_SIZE,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (ret || !refs_wtx_peek(tx, holder, &ref))
			continue;
		ret = refs_wtx_slot(tx, dir_id, &steps[depth - 1].ref, key, klen,
				    vo, &ref, false);
	}
	refs_free(steps);
	return ret;
}

/*
 * Hard links and files kept as 0x40 records (3.7, 3.14; F-WR-029,
 * F-WR-055, F-WR-026, F-WR-114, F-NS-019): the record lives in a 0x40 row
 * of its holding directory, every name is a sub-type 2 reference row, and
 * the record's 0x39 rows list exactly the current names. The copies of
 * the times, sizes and attributes in every reference row equal the
 * record's (F-NS-012 to F-NS-015, F-NS-018, F-WR-045 "every copy").
 */
/*
 * F-WR-122: 8,192 names per file on 3.7 and 3.14; a link that would make
 * the 8,193rd is refused with EMLINK, writing nothing. The list grows as
 * the record's names are read (names_room()).
 */
#define WN_NAMES_MAX	8192

static int fmove_rec_check(const u8 *rec, u32 len);

struct wn_name {
	u64 parent;
	u16 units;
	u8 name[510];
};

struct wn_names {
	struct wn_name *n;	/* names_room(), names_free() */
	u32 count;
	u32 cap;
	int err;
};

/* Room for @want names in @nm (at most WN_NAMES_MAX) */
static int names_room(struct wn_names *nm, u32 want)
{
	struct wn_name *n;
	u32 cap = nm->cap ? nm->cap : 8;

	if (want <= nm->cap)
		return 0;
	if (want > WN_NAMES_MAX)
		return -EMLINK;
	while (cap < want)
		cap *= 2;
	if (cap > WN_NAMES_MAX)
		cap = WN_NAMES_MAX;
	n = refs_alloc((size_t)cap * sizeof(*n));
	if (!n)
		return -ENOMEM;
	if (nm->count)
		memcpy(n, nm->n, (size_t)nm->count * sizeof(*n));
	refs_free(nm->n);
	nm->n = n;
	nm->cap = cap;
	return 0;
}

static void names_free(struct wn_names *nm)
{
	refs_free(nm->n);
	nm->n = NULL;
	nm->count = 0;
	nm->cap = 0;
}

static int names_cb(void *ctx, const struct refs_row *row)
{
	struct wn_names *nm = ctx;
	u32 nb;

	if (rec_row_type(row) != 0x39)
		return 0;
	nb = row->key_len - WN_PREFIX - WN_N39_NAME;
	if (row->key_len <= WN_PREFIX + WN_N39_NAME || nb > 510 || (nb & 1)) {
		nm->err = -REFS_EFSCORRUPTED;
		return nm->err;
	}
	nm->err = names_room(nm, nm->count + 1);
	if (nm->err)
		return nm->err;
	nm->n[nm->count].parent = refs_le64(row->key + WN_PREFIX +
					    WN_N39_PARENT);
	nm->n[nm->count].units = nb / 2;
	memcpy(nm->n[nm->count].name, row->key + WN_PREFIX + WN_N39_NAME, nb);
	nm->count++;
	return 0;
}

/*
 * The names a 0x40 record lists in its 0x39 rows, read through the
 * reader (rec_clean() first)
 */
static int rec_names(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		     struct wn_names *nm)
{
	struct refs_tree t = {};
	int ret;

	nm->count = 0;
	nm->err = 0;
	ret = rec_clean(tx, holder, rec, len);
	if (ret)
		return ret;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, names_cb, nm, NULL);
	if (ret >= 0 && nm->err)
		ret = nm->err;
	return ret < 0 ? ret : 0;
}

/**
 * refs_wns_other_name() - a name of a linked file other than one, as the
 *	open transaction has it
 * @tx: the transaction
 * @ns: upcase table
 * @number: the file's number
 * @holder: the directory holding its 0x40 record (F-NS-019)
 * @skip_dir: the directory of the name not wanted
 * @skip: that name, UTF-16LE
 * @skip_units: its length
 * @dir: gets the directory of the name found
 * @name: gets that name (room for REFS_NS_NAME_MAX code units)
 * @units: gets its length
 *
 * For the drivers after a rename or move over a name of a linked file
 * (F-WR-124): the inode they addressed by the replaced name, which names
 * the moved file now, is addressed by a name the record still lists (its
 * 0x39 rows, F-WR-055), the first in their order.
 *
 * Return: 0, -ENOENT when the record lists no other name, -EAGAIN when
 * the record's pages changed in this transaction (commit, then again),
 * or an error.
 */
int refs_wns_other_name(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 number, u64 holder, u64 skip_dir, const u8 *skip,
			u16 skip_units, u64 *dir, u8 *name, u16 *units)
{
	u8 rkey[REFS_WDIR_REC40_KEY_LEN];
	struct wn_names nm = {};
	struct wn_row r = {};
	u32 i;
	int ret;

	if (!tx || !ns || !skip || !dir || !name || !units)
		return -EINVAL;
	refs_wdir_rec40_key(number, holder, rkey);
	ret = dir_find(tx, ns, holder, refs_ns_key_cmp, rkey, sizeof(rkey),
		       false, &r);
	if (!ret)
		ret = rec_names(tx, holder, r.val, r.vlen, &nm);
	for (i = 0; !ret && i < nm.count; i++) {
		const struct wn_name *n = &nm.n[i];

		if (n->parent == skip_dir && n->units == skip_units &&
		    !memcmp(n->name, skip, 2u * skip_units))
			continue;
		*dir = n->parent;
		*units = n->units;
		memcpy(name, n->name, 2u * n->units);
		break;
	}
	if (!ret && i == nm.count)
		ret = -ENOENT;
	names_free(&nm);
	row_free(&r);
	return ret;
}

/* The index of (@parent, @name) in @nm, or -1 (names compare exactly) */
static int names_find(const struct wn_names *nm, u64 parent, const u8 *name,
		      u16 units)
{
	u32 i;

	for (i = 0; i < nm->count; i++)
		if (nm->n[i].parent == parent && nm->n[i].units == units &&
		    !memcmp(nm->n[i].name, name, 2u * units))
			return i;
	return -1;
}

/*
 * The name the record of a change names when the file keeps several
 * (F-USN-010): of @nm without @skip (-1: none), the first in name-row
 * order, by parent ID, then the name as F-BTREE-070 orders the 0x39 rows
 * (the reader returns them in that order). Where that order and the
 * order by code units pick different names, which one Windows names is H:
 * -EOPNOTSUPP.
 */
static int names_unit_cmp(const struct wn_name *a, const struct wn_name *b)
{
	u16 i, n = a->units < b->units ? a->units : b->units;

	if (a->parent != b->parent)
		return a->parent < b->parent ? -1 : 1;
	for (i = 0; i < n; i++) {
		u16 x = refs_le16(a->name + 2 * i), y = refs_le16(b->name + 2 * i);

		if (x != y)
			return x < y ? -1 : 1;
	}
	return a->units == b->units ? 0 : (a->units < b->units ? -1 : 1);
}

static int names_first(const struct refs_wns_ctx *ns,
		       const struct wn_names *nm, int skip)
{
	int first = -1, by_unit = -1;
	u32 i;

	for (i = 0; i < nm->count; i++) {
		/* a name hidden while open has gone for the journal (037) */
		if ((int)i == skip ||
		    (ns && ns->pend &&
		     refs_wpend_lookup(ns->pend, ns->upcase, false,
				       nm->n[i].parent, nm->n[i].name,
				       nm->n[i].units)))
			continue;
		if (first < 0)
			first = i;
		if (by_unit < 0 || names_unit_cmp(&nm->n[i],
						  &nm->n[by_unit]) < 0)
			by_unit = i;
	}
	if (first < 0)
		return -ENOENT;
	return first == by_unit ? first : -EOPNOTSUPP;
}

/* A reference value naming (@number, @holder) from the record's fields */
static int ref_of_rec(const struct refs_wns_policy *pol, const u8 *rec,
		      u32 len, u64 number, u64 holder, u8 *val)
{
	struct refs_wdir_ref r = { .number = number, .dir = holder };
	u64 v64;
	int ret, i;

	for (i = 0; i < 4; i++) {
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_CTIME + i,
				       &r.times[i]);
		if (ret)
			return ret;
	}
	ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ALLOC, &r.alloc);
	if (!ret)
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_SIZE, &r.size);
	if (!ret)
		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ATTR, &v64);
	if (ret)
		return ret;
	r.attr = (u32)v64;
	return refs_wdir_ref_val(pol->ref_row_len, &r, val);
}

/* Everything a 0x40-record operation needs, off the stack */
struct wn_link {
	struct wn_names names;
	struct wn_row r40;
	struct wn_row idr;
	struct wn_row hit;
	struct wn_row ref;
	struct wn_row hrec;	/* a removed holding folder's own record */
	u8 hname[510];		/* its name in its parent */
	struct wn_edit ed;
	struct wn_data data;
	struct wn_redit re[2];
	struct refs_row nrow[2];
	u8 nbuf[2][REFS_WREC_ROWBUF];
	u8 okey[REFS_WDIR_NAME_KEY_MAX];
	u8 nkey[REFS_WDIR_NAME_KEY_MAX];
	u8 rkey[REFS_WDIR_REC40_KEY_LEN];
	u8 ikey[REFS_WDIR_ID_KEY_LEN];
	u8 fwd[REFS_WDIR_FWD_LEN];
	u8 rval[REFS_WDIR_REF_MAX];
	u8 *rec;	/* the working copy of the record */
	u32 rlen;
	u8 *nrec;	/* the record after the row edits */
	u32 nrlen;
};

/* Another name of @nm than @skip is held by a pending delete (037) */
static bool names_pending(const struct refs_wns_ctx *ns,
			  const struct wn_names *nm, int skip)
{
	u32 i;

	for (i = 0; ns->pend && i < nm->count; i++)
		if ((int)i != skip &&
		    refs_wpend_lookup(ns->pend, ns->upcase, false,
				      nm->n[i].parent, nm->n[i].name,
				      nm->n[i].units))
			return true;
	return false;
}

/*
 * The entry of a record of a change through any name of a 0x40 record
 * (3.7, 3.14; F-USN-010): Windows names the file by the name it was
 * created under or the target of its latest rename, an in-memory choice
 * the volume does not hold (H as a rule); a writer may use any current
 * name with its parent. Taken: the first name in the holding folder (the
 * folder of the file's name when it got its second one), else the first
 * name, in name-row order. The file ID is the first folder's with the
 * number (F-WR-055); the attributes are the record's.
 */
static int usn_link_ent(const struct wn_link *l, u64 number, u64 holder,
			const u8 *rec, u32 len, u64 time,
			struct refs_wusn_ent *ent)
{
	const struct wn_name *n = NULL;
	u32 i;
	int ret;

	for (i = 0; i < l->names.count && !n; i++)
		if (l->names.n[i].parent == holder)
			n = &l->names.n[i];
	if (!n && l->names.count)
		n = &l->names.n[0];
	if (!n)
		return -REFS_EFSCORRUPTED;
	ret = usn_ent(n->parent, n->name, n->units, rec, len, time, ent);
	ent->file[0] = number;
	ent->file[1] = holder;
	return ret;
}

static void link_free(struct wn_link *l)
{
	row_free(&l->hrec);
	row_free(&l->r40);
	row_free(&l->idr);
	row_free(&l->hit);
	row_free(&l->ref);
	l->data.rv.val = NULL;
	data_release(&l->data);
	refs_free(l->rec);
	refs_free(l->nrec);
	names_free(&l->names);
	refs_free(l);
}

static int link_load_id(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 holder, u64 number, struct wn_link *l);

/*
 * The 0x40 record a reference row (@src, in @dir_id) names: its row in
 * the holding directory, a working copy, its names; the reference must
 * be one of them. @holder and @number get the file's ID.
 */
static int link_load(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const struct wn_row *src, struct wn_link *l,
		     u64 *holder, u64 *number)
{
	int ret;

	if (src->vlen < 0x48 || !refs_le64(src->val))
		return -REFS_EFSCORRUPTED;
	*number = refs_le64(src->val);
	*holder = refs_le64(src->val + 8);
	ret = link_load_id(tx, ns, *holder, *number, l);
	if (!ret && names_find(&l->names, dir_id, src->key + 4,
			       (src->klen - 4) / 2) < 0)
		ret = -REFS_EFSCORRUPTED;
	return ret;
}

/* The 0x40 record of file (@number, @holder): as link_load() */
static int link_load_id(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 holder, u64 number, struct wn_link *l)
{
	u16 low = 0;
	int ret;

	refs_wdir_rec40_key(number, holder, l->rkey);
	ret = dir_find(tx, ns, holder, refs_ns_key_cmp, l->rkey,
		       sizeof(l->rkey), false, &l->r40);
	if (ret == -ENOENT)
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		ret = entry_gate(tx, holder, l->r40.val, l->r40.vlen, false, 0);
	if (!ret)
		ret = rec_keys_known(tx, holder, l->r40.val, l->r40.vlen, &low);
	if (!ret)
		ret = rec_names(tx, holder, l->r40.val, l->r40.vlen, &l->names);
	if (ret)
		return ret;
	l->rec = refs_alloc(l->r40.vlen);
	if (!l->rec)
		return -ENOMEM;
	memcpy(l->rec, l->r40.val, l->r40.vlen);
	l->rlen = l->r40.vlen;
	return 0;
}

/*
 * A stored reference row's length: the version's (F-NS-017), or on a
 * volume that may hold its source version's rows (refs_wns_old_forms())
 * the 72 bytes of 3.4 and 3.7: an upgrade, and Windows' conversion of a
 * child, leave the parent's reference rows as they were (F-WR-126,
 * F-WR-129 "Parent folder"). Rewritten, a row takes the version's length.
 */
#define WN_REF_LEN_OLD		72

static bool ref_len_ok(const struct refs_vbr *v,
		       const struct refs_wns_policy *pol, u32 vlen)
{
	return vlen == pol->ref_row_len ||
	       (refs_wns_old_forms(v) && vlen == WN_REF_LEN_OLD);
}

/*
 * The flags of a reference row written at the version's length from a
 * stored row's: 3.7 sets row flag 0x1 on its 72-byte reference rows, 3.14
 * none on its 84-byte ones (F-BTREE-047, F-NS-017: an 84-byte value is no
 * embedded root), so a 3.7 row rewritten on a 3.7 volume upgraded to 3.14
 * loses the flag (Windows' own new rows there: 84 bytes, no flag).
 */
static u16 ref_flags(const struct refs_wns_policy *pol, u16 flags)
{
	return pol->ref_row_len == WN_REF_LEN_OLD ? flags :
	       flags & ~REFS_ROW_FLAG_EMBEDDED;
}

/*
 * Every listed name but @skip (-1 for none) gets its reference row in its
 * parent rewritten from the record @rec (the copies of F-NS-012 to
 * F-NS-015); a reference row that does not name (@number, @holder) is
 * corruption. After the first change: errors fail the transaction.
 */
static int names_sync(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      const struct refs_wns_policy *pol, struct wn_link *l,
		      int skip, u64 number, u64 holder)
{
	u32 i;
	u16 kl;
	int ret = 0;

	for (i = 0; !ret && i < l->names.count; i++) {
		const struct wn_name *n = &l->names.n[i];

		if ((int)i == skip)
			continue;
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, n->name, n->units,
					 l->okey, &kl);
		if (!ret)
			ret = dir_find(tx, ns, n->parent, refs_ns_key_cmp, l->okey,
				       kl, false, &l->ref);
		if (!ret && (!ref_len_ok(tx->pc->v, pol, l->ref.vlen) ||
			     refs_le64(l->ref.val) != number ||
			     refs_le64(l->ref.val + 8) != holder))
			ret = -REFS_EFSCORRUPTED;
		if (!ret)
			ret = ref_of_rec(pol, l->nrec, l->nrlen, number, holder,
					 l->rval);
		if (!ret)
			ret = edit_open(tx, ns, n->parent, &l->ed);
		if (!ret)
			ret = refs_wtree_update(&l->ed.wt, l->okey, kl, l->rval,
						pol->ref_row_len,
						ref_flags(pol, l->ref.flags));
		if (!ret)
			ret = edit_close(&l->ed);
		row_free(&l->ref);
	}
	return ret;
}

/* The name row of (@parent, @name) for a record, in slot @k */
static int link_name_row(struct refs_wtx *tx, struct wn_link *l, int k,
			 u64 parent, const u8 *name, u16 units, bool del)
{
	int ret = refs_wrec_name_row(tx->pc->v->minor, parent, name, units,
				     NULL, &l->nrow[k], l->nbuf[k],
				     sizeof(l->nbuf[k]));

	if (ret)
		return ret;
	l->re[k].row = l->nrow[k];
	if (del) {
		l->re[k].row.val = NULL;
		l->re[k].row.val_len = 0;
	}
	return 0;
}

/**
 * refs_wns_link() - give a file one more name (FR-028; 3.7, 3.14)
 * @tx: the transaction
 * @ns: upcase table and pending deletes
 * @dir_id: the directory of an existing name
 * @name: that name, UTF-16LE
 * @units: its length
 * @to: the directory of the new name
 * @nname: the new name
 * @nunits: its length
 * @time: the operation time
 *
 * F-WR-029, F-WR-055: on the first link the record leaves its 0x30 row
 * for a 0x40 row in the same directory (key: number, directory), its
 * name becomes a sub-type 2 reference row and its 0x20 row the 24-byte
 * form (2, number, directory); the record's 0x39 rows list every name;
 * the link count is the number of names; adding a name sets the change
 * time and the archive bit, and the last write, last access and change
 * time of the folder that gained the name. Every reference row carries
 * the record's times, sizes and attributes.
 *
 * Return: 0; with the transaction untouched: -EPERM on 3.4 (no hard
 * links, F-NS-019) and for a directory, -EEXIST for a name @to has,
 * -EBUSY for a pending one, -EINVAL for a bad name, -EMLINK past
 * WN_NAMES_MAX names, -ENOENT, -EOPNOTSUPP for what is not supported yet
 * (reparse points, extended attributes, records with keys of other forms,
 * a multi-level record changed earlier in the transaction),
 * -REFS_EFSCORRUPTED; after the first change any error, with the
 * transaction failed.
 */
int refs_wns_link(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		  u64 dir_id, const u8 *name, u16 units, u64 to,
		  const u8 *nname, u16 nunits, u64 time)
{
	const struct refs_wns_policy *pol;
	struct wn_del *c = NULL, *t = NULL;
	struct wn_link *l = NULL;
	u64 holder, number, links, attr;
	bool first;
	u16 nkl, okl = 0, low = 0;
	u32 ne = 0;
	int ret;

	if (!tx || !ns || !name || !nname)
		return -EINVAL;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (ret)
		return ret;
	if (!pol->hard_links)
		return -EPERM;
	ret = refs_wname_check(nname, nunits);
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, name, units);
	if (!ret)
		ret = conv_prep(tx, ns, to, nname, nunits);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	t = refs_zalloc(sizeof(*t));
	l = refs_zalloc(sizeof(*l));
	if (!c || !t || !l) {
		ret = -ENOMEM;
		goto out;
	}
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (!ret)
		ret = count_refused(tx, ns, to);
	if (ret)
		goto out;
	first = refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD;
	if (first) {
		holder = dir_id;
		ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false, 0);
		if (!ret)
			ret = fmove_rec_check(c->src.val, c->src.vlen);
		if (!ret)
			ret = rec_keys_known(tx, dir_id, c->src.val, c->src.vlen,
					     &low);
		if (!ret && low && low <= 0x39)
			ret = -EOPNOTSUPP;
		if (!ret)
			ret = id_row_check(tx, ns, dir_id, &c->src, l->ikey,
					   &l->idr);
		if (!ret)
			ret = refs_wrec_get_si(c->src.val, c->src.vlen,
					       REFS_WREC_F_NUMBER, &number);
		if (ret)
			goto out;
		l->rec = refs_alloc(c->src.vlen);
		ret = l->rec ? 0 : -ENOMEM;
		if (ret)
			goto out;
		memcpy(l->rec, c->src.val, c->src.vlen);
		l->rlen = c->src.vlen;
		ret = names_room(&l->names, 1);
		if (ret)
			goto out;
		l->names.count = 1;
		l->names.n[0].parent = dir_id;
		l->names.n[0].units = (c->src.klen - 4) / 2;
		memcpy(l->names.n[0].name, c->src.key + 4, c->src.klen - 4);
	} else {
		if (c->src.vlen < 0x48 || !refs_le64(c->src.val)) {
			ret = -EPERM;	/* a directory */
			goto out;
		}
		ret = link_load(tx, ns, dir_id, &c->src, l, &holder, &number);
		if (ret)
			goto out;
	}
	if (l->names.count >= WN_NAMES_MAX) {
		ret = -EMLINK;
		goto out;
	}
	ret = refs_wpend_check_new(ns->pend, ns->upcase, false, to, nname,
				   nunits);
	if (ret)
		goto out;
	ret = entry_find(tx, ns, to, nname, nunits, t);
	if (!ret)
		ret = -EEXIST;
	if (ret != -ENOENT)
		goto out;
	/* the record: change time, archive bit, link count (F-WR-055) */
	ret = refs_wrec_get_si(l->rec, l->rlen, REFS_WREC_F_LINKS, &links);
	if (!ret)
		ret = refs_wrec_get_si(l->rec, l->rlen, REFS_WREC_F_ATTR, &attr);
	if (!ret && links != l->names.count)
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		ret = refs_wrec_patch_si(l->rec, l->rlen, REFS_WREC_F_LINKS,
					 links + 1);
	if (!ret)
		ret = refs_wrec_patch_si(l->rec, l->rlen, REFS_WREC_F_ATTR,
					 attr | REFS_WREC_ATTR_ARCHIVE);
	if (!ret)
		ret = refs_wrec_patch_si(l->rec, l->rlen, REFS_WREC_F_CHTIME,
					 time);
	if (!ret && first)
		ret = link_name_row(tx, l, ne++, dir_id, c->src.key + 4,
				    (c->src.klen - 4) / 2, false);
	if (!ret)
		ret = link_name_row(tx, l, ne++, to, nname, nunits, false);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, nname, nunits,
					 l->nkey, &nkl);
	if (!ret && first)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, c->src.key + 4,
					 (c->src.klen - 4) / 2, l->okey, &okl);
	/* the record must hold its new name rows (3.14, rec_fits()) */
	if (!ret)
		ret = rec_fits(tx, holder, l->rec, l->rlen, sizeof(l->rkey),
			       l->re, ne);
	/*
	 * One "Hard link change | Close" with the new name and its folder as
	 * parent; the file ID is the first folder's object ID with the file
	 * number (F-WR-055, F-USN-008)
	 */
	if (!ret && ns->usn) {
		struct refs_wusn_ent ent;
		struct refs_wusn_mark m;

		ret = usn_ent(to, nname, nunits, l->rec, l->rlen, time, &ent);
		ent.file[0] = number;
		ent.file[1] = holder;
		refs_wusn_mark(ns->usn, &m);
		if (!ret)
			ret = refs_wusn_link(ns->usn, &ent);
		if (!ret)
			ret = usn_patch(ns, l->rec, l->rlen);
		if (ret)
			refs_wusn_rollback(ns->usn, &m);
	}
	if (ret)
		goto out;
	refs_wdir_rec40_key(number, holder, l->rkey);
	refs_wdir_id_fwd(REFS_WDIR_FWD_REC40, number, holder, l->fwd);

	/* from here on an error fails the transaction */
	ret = rec_edit(tx, holder, l->rec, l->rlen, sizeof(l->rkey), l->re, ne,
		       &l->nrec,
		       &l->nrlen);
	if (!ret)
		ret = ref_of_rec(pol, l->nrec, l->nrlen, number, holder, l->rval);
	if (!ret)
		ret = edit_open(tx, ns, holder, &l->ed);
	if (!ret && first) {
		ret = refs_wtree_delete(&l->ed.wt, c->src.key, c->src.klen);
		if (!ret)
			ret = refs_wtree_insert(&l->ed.wt, l->okey, okl, l->rval,
						pol->ref_row_len, 0);
		if (!ret)
			ret = refs_wtree_insert(&l->ed.wt, l->rkey,
						sizeof(l->rkey), l->nrec,
						l->nrlen, c->src.flags);
		if (!ret)
			ret = refs_wtree_update(&l->ed.wt, l->ikey,
						sizeof(l->ikey), l->fwd,
						sizeof(l->fwd), l->idr.flags);
	} else if (!ret) {
		ret = refs_wtree_update(&l->ed.wt, l->rkey, sizeof(l->rkey),
					l->nrec, l->nrlen, l->r40.flags);
	}
	if (!ret)
		ret = edit_close(&l->ed);
	if (!ret && !first)
		ret = names_sync(tx, ns, pol, l, -1, number, holder);
	if (!ret)
		ret = edit_open(tx, ns, to, &l->ed);
	if (!ret)
		ret = refs_wtree_insert(&l->ed.wt, l->nkey, nkl, l->rval,
					pol->ref_row_len, 0);
	if (!ret)
		ret = edit_close(&l->ed);
	if (!ret)
		ret = dir_times(tx, ns, to, time);
	if (!ret)
		ret = rec_slots(tx, ns, holder, holder, l->rkey, sizeof(l->rkey),
				l->nrec, l->nrlen);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	if (c)
		del_free(c);
	if (t)
		del_free(t);
	if (l)
		link_free(l);
	return ret;
}

/*
 * The last name of a 0x40 record goes: is its holding folder one rmdir
 * removed (no name in its parent, F-WR-114) that holds nothing else? On
 * 3.7 its object is then released with the file; 3.14 keeps an empty
 * object (F-WR-114 part 2). @release and @root (its table root) say so.
 */
static int holder_release(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 holder, bool *release, struct refs_pageref *root,
			  struct wn_link *l)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_count cnt = {};
	struct refs_tree_info ti;
	struct refs_object o;
	struct refs_tree t;
	struct wn_row ref = {};
	u64 parent = 0;
	u16 units = 0, kl;
	int ret;

	*release = false;
	if (tx->pc->v->minor != 7 || holder == REFS_NS_ROOT)
		return 0;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, holder, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &l->hrec);
	if (!ret)
		ret = dir_parent(tx, holder, l->hrec.val, l->hrec.vlen, &parent,
				 l->hname, &units);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, l->hname, units,
					 l->okey, &kl);
	if (ret)
		return ret;
	ret = dir_find(tx, ns, parent, refs_ns_key_cmp, l->okey, kl, false,
		       &ref);
	row_free(&ref);
	if (ret != -ENOENT)
		return ret;	/* named: it stays */
	/* only this file's two rows besides the own record, one page */
	ret = dir_root(tx, holder, root);
	if (!ret)
		ret = base_dir(tx, ns, holder, &o, &t);
	if (ret)
		return ret;
	if (root->lcn[0] != o.root.lcn[0])
		return -EAGAIN;	/* changed in this transaction: commit first */
	ret = refs_tree_iter(&t, count_cb, &cnt, &ti);
	if (ret < 0)
		return ret;
	if (l->hrec.vlen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
	    l->hrec.val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF] > 1)
		return -EOPNOTSUPP;
	*release = !cnt.names && !cnt.other && cnt.moved == 2 &&
		   !ti.root_level;
	return 0;
}

/* What an unlink's journal records change in the file's open period */
struct wn_uctx {
	struct refs_wpend_file *f;
	bool set_hl;	/* the period's "Hard link change" is written */
	bool done;	/* the delete of its last name ends the period */
};

static void ref_usn_done(const struct refs_wns_ctx *ns, struct wn_uctx *uc)
{
	if (uc->f && uc->set_hl)
		uc->f->hl = true;
	if (uc->f && uc->done)
		refs_wpend_fdone(ns->pend, uc->f);
}

/*
 * 3.7, a name of an open file (@uc->f, F-USN-010): a name goes when the
 * last handle opened through it closes (@hc WN_HC_GOES, WN_HC_LAST), or
 * at the unlink when no handle was opened through it (WN_HC_NONE); the
 * first that goes in the open period writes "Hard link change" with it,
 * later ones nothing. The file's last close (WN_HC_LAST) adds "Hard link
 * change | Close" with the first remaining name; the delete of its last
 * name at the last close (@ns->usn_open_delete) writes "File delete |
 * Hard link change | Close" with it after another name went, else "File
 * delete | Close". The last name otherwise goes with the file: WN_FINAL.
 */
static int ref_usn_open(const struct refs_wns_ctx *ns, struct wn_uctx *uc,
			u64 links, int other, int hc,
			const struct refs_wusn_ent *rm,
			const struct refs_wusn_ent *rest, const u8 *name,
			u16 units, u64 dir_id)
{
	struct refs_wpend_file *f = uc->f;
	int ret = 0;

	if (hc == WN_HC_CHECK)
		return other == -EOPNOTSUPP ? other : 0;
	if (ns->usn_open_delete) {
		if (links != 1 || f->handles)
			return -EOPNOTSUPP;
		if (ns->check_only)
			return 0;
		uc->done = true;
		return refs_wusn_unlink(ns->usn, f->hl ? REFS_WUSN_UL_OPEN_GONE :
					REFS_WUSN_UL_OPEN, rm, NULL);
	}
	if (hc == WN_HC_NONE) {
		/* the delete of a name no handle was opened through */
		if (f->unknown || links == 1 ||
		    refs_wpend_hold_find(f, ns->upcase, dir_id, name, units))
			return -EOPNOTSUPP;
	} else if (links == 1) {
		return WN_FINAL;
	}
	if (hc == WN_HC_LAST && other < 0)
		return -EOPNOTSUPP;
	if (ns->check_only)
		return 0;
	if (!f->hl)
		ret = refs_wusn_unlink(ns->usn, REFS_WUSN_UL_HOLD_GO, rm, NULL);
	uc->set_hl = true;
	if (!ret && hc == WN_HC_LAST)
		ret = refs_wusn_unlink(ns->usn, REFS_WUSN_UL_HOLD_CLOSE, NULL,
				       rest);
	return ret;
}

/*
 * The journal of an unlink of a 0x40 record's name (F-WR-055, F-USN-008):
 * the last name "File delete | Close" on 3.7 and 3.14, for a moved file
 * and a linked file cut to one name alike (F-USN-008 Q-111 (2)); one
 * name of two on 3.7 "Hard link change" (removed name) then
 * with Close under the remaining one, on 3.14 one "Hard link change |
 * Close". The file ID is the first folder's (holder) with the number.
 * With two or more names left, 3.7 names the first remaining one in
 * name-row order (F-USN-010, names_first()).
 *
 * An open file: on 3.7 ref_usn_open(); on 3.14 the name's "Hard link
 * change | Close" came at the unlink (refs_wns_usn_hide()), the delete at
 * the last close (@ns->usn_open_delete) writes only the nameless "File
 * delete | Close" after the last name (F-USN-009, F-USN-010). Without an
 * open period (a caller that does not report opens) the 3.7 delete at
 * the last close is refused for the last name or a name whose other names
 * are hidden too (Windows names the held name).
 */
static int ref_usn(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, struct wn_del *c, struct wn_link *l, int k,
		   u64 links, u64 holder, u64 number, int hc, u64 time,
		   struct wn_uctx *uc)
{
	const u8 *name = c->src.key + 4;
	u16 units = (c->src.klen - 4) / 2;
	struct refs_wusn_ent rm, rest;
	bool v7 = tx->pc->v->minor == 7;
	u32 q0 = ns->usn->queued;
	int other = 0, ret;

	if (k < 0)
		return -EOPNOTSUPP;
	uc->f = v7 ? refs_wpend_file_find(ns->pend, holder, number) : NULL;
	ret = usn_ent(dir_id, name, units, l->rec, l->rlen, time, &rm);
	if (ret)
		return ret;
	rm.file[0] = number;
	rm.file[1] = holder;
	/*
	 * the name a rename or move over it replaces (F-WR-124): the last one
	 * "File delete | Close", one of several one "Hard link change |
	 * Close" with it; a file in an open period (F-USN-010) is busy
	 */
	if (hc == WN_HC_REPLACE) {
		if (uc->f)
			return -EBUSY;
		if (ns->check_only)
			return 0;
		ret = refs_wusn_unlink(ns->usn, links > 1 ?
				       REFS_WUSN_UL_REPLACED : REFS_WUSN_UL_LAST,
				       &rm, NULL);
		if (!ret && links > 1 && ns->usn->queued != q0)
			ret = usn_patch(ns, l->rec, l->rlen);
		return ret;
	}
	rest = rm;
	if (links > 1)
		other = names_first(ns, &l->names, k);
	if (links > 1 && other >= 0) {
		rest.parent[1] = l->names.n[other].parent;
		rest.name = l->names.n[other].name;
		rest.name_units = l->names.n[other].units;
	}
	if (uc->f && (hc != WN_HC_NONE || uc->f->handles ||
		      ns->usn_open_delete)) {
		ret = ref_usn_open(ns, uc, links, other, hc, &rm, &rest, name,
				   units, dir_id);
	} else if (hc != WN_HC_NONE) {
		ret = -EINVAL;	/* only for a file the open periods know */
	} else if (ns->usn_open_delete && v7 &&
		   (links == 1 || names_pending(ns, &l->names, k))) {
		ret = -EOPNOTSUPP;
	} else if (links > 1 && other < 0 && v7) {
		ret = other;
	} else if (ns->check_only) {
		ret = 0;
	} else if (ns->usn_open_delete && tx->pc->v->minor == 14) {
		if (links == 1)
			ret = refs_wusn_unlink(ns->usn, REFS_WUSN_UL_OPEN, &rm,
					       NULL);
	} else {
		ret = refs_wusn_unlink(ns->usn, links > 1 ?
				       REFS_WUSN_UL_ONE_OF :
				       ns->usn_open_delete ?
				       REFS_WUSN_UL_OPEN :
				       REFS_WUSN_UL_LAST_LINKED, &rm, &rest);
	}
	/* with names left the record stays: +0x40/+0x48 of its last record */
	if (!ret && !ns->check_only && links > 1 && ns->usn->queued != q0)
		ret = usn_patch(ns, l->rec, l->rlen);
	return ret;
}

/*
 * Unlink of a reference to a 0x40 record (FR-024, FR-025): with names
 * left, the name's reference row and its 0x39 row in the record go, the
 * link count drops, the change time is set (no archive bit, F-WR-055),
 * every other reference row takes the record's copies, and the folder
 * that lost the name gets its times. The last name: the 0x40 row and the
 * form-2 0x20 row in the holding folder go too and the data is freed
 * (F-WR-114).
 */
static int unlink_ref(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, struct wn_del *c, u64 time, int hc)
{
	const struct refs_wns_policy *pol;
	struct wn_link *l = refs_zalloc(sizeof(*l));
	struct refs_pageref hroot;
	u64 holder, number, links;
	struct refs_wusn_mark um;
	struct wn_uctx uc = {};
	bool release = false;
	int ret, k;

	if (!l)
		return -ENOMEM;
	if (ns->usn)
		refs_wusn_mark(ns->usn, &um);
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = link_load(tx, ns, dir_id, &c->src, l, &holder, &number);
	if (!ret)
		ret = refs_wrec_get_si(l->rec, l->rlen, REFS_WREC_F_LINKS, &links);
	if (!ret && (links != l->names.count || !links))
		ret = -REFS_EFSCORRUPTED;
	if (ret)
		goto out;
	k = names_find(&l->names, dir_id, c->src.key + 4, (c->src.klen - 4) / 2);
	if (ns->usn) {
		ret = ref_usn(tx, ns, dir_id, c, l, k, links, holder, number,
			      hc, time, &uc);
		if (ret)
			goto out;
	}
	if (links == 1) {
		/*
		 * the last name: the file goes (F-WR-114); an open file's
		 * delete waits for its last close (FR-027, usn_open_delete:
		 * the hide's check and the close itself)
		 */
		if (ns->is_open && !ns->usn_open_delete &&
		    ns->is_open(ns->open_ctx, holder, number)) {
			ret = -EBUSY;
			goto out;
		}
		refs_wdir_id_key(number, l->ikey);
		ret = dir_find(tx, ns, holder, refs_ns_key_cmp, l->ikey,
			       sizeof(l->ikey), false, &l->idr);
		if (ret == -ENOENT)
			ret = -REFS_EFSCORRUPTED;
		if (!ret && (l->idr.vlen != REFS_WDIR_FWD_LEN ||
			     refs_le64(l->idr.val) != REFS_WDIR_FWD_REC40 ||
			     refs_le64(l->idr.val + 8) != number ||
			     refs_le64(l->idr.val + 16) != holder))
			ret = -REFS_EFSCORRUPTED;
		if (!ret)
			ret = data_prepare(tx, ns, holder, l->r40.val, l->r40.vlen,
					   &l->data);
		if (!ret)
			ret = holder_release(tx, ns, holder, &release, &hroot,
					     l);
		if (ret || ns->check_only)
			goto out;

		/* from here on an error fails the transaction */
		ret = data_free(tx, ns, &l->data);
		if (!ret && release) {
			/*
			 * the removed folder's object goes with the last file
			 * that pointed back at it (3.7, F-WR-114 part 2)
			 */
			ret = refs_wobj_remove(tx, holder);
			if (!ret)
				ret = drop_below(tx, holder, l->hrec.val,
						 l->hrec.vlen);
			if (!ret)
				ret = refs_wtx_drop(tx, holder, &hroot);
		} else if (!ret) {
			ret = edit_open(tx, ns, holder, &l->ed);
			if (!ret)
				ret = refs_wtree_delete(&l->ed.wt, l->rkey,
							sizeof(l->rkey));
			if (!ret)
				ret = refs_wtree_delete(&l->ed.wt, l->ikey,
							sizeof(l->ikey));
			if (!ret)
				ret = edit_close(&l->ed);
		}
	} else {
		ret = refs_wrec_patch_si(l->rec, l->rlen, REFS_WREC_F_LINKS,
					 links - 1);
		if (!ret)
			ret = refs_wrec_patch_si(l->rec, l->rlen,
						 REFS_WREC_F_CHTIME, time);
		if (!ret)
			ret = link_name_row(tx, l, 0, dir_id, c->src.key + 4,
					    (c->src.klen - 4) / 2, true);
		if (ret || ns->check_only)
			goto out;

		/* from here on an error fails the transaction */
		ret = rec_edit(tx, holder, l->rec, l->rlen, sizeof(l->rkey),
			       l->re, 1, &l->nrec,
			       &l->nrlen);
		if (!ret)
			ret = edit_open(tx, ns, holder, &l->ed);
		if (!ret)
			ret = refs_wtree_update(&l->ed.wt, l->rkey,
						sizeof(l->rkey), l->nrec,
						l->nrlen, l->r40.flags);
		if (!ret)
			ret = edit_close(&l->ed);
		if (!ret)
			ret = names_sync(tx, ns, pol, l, k, number, holder);
	}
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &l->ed);
	if (!ret)
		ret = refs_wtree_delete(&l->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = edit_close(&l->ed);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	if (!ret && links > 1)
		ret = rec_slots(tx, ns, holder, holder, l->rkey, sizeof(l->rkey),
				l->nrec, l->nrlen);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
	else if (!ns->check_only)
		ref_usn_done(ns, &uc);
out:
	/* a refusal after the hook drops its records again */
	if (ret && ns->usn)
		refs_wusn_rollback(ns->usn, &um);
	link_free(l);
	return ret;
}

/*
 * Rename or move of a reference to a 0x40 record (FR-019, FR-022;
 * F-WR-045): the reference row goes from (@from, its name) to (@to,
 * @nname), the record's 0x39 row with it, the change time is set in the
 * record and every copy; the folders' times change.
 */
static int rename_ref(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 from, const struct wn_row *src, u64 to,
		      const u8 *nname, u16 nunits, u64 time)
{
	const struct refs_wns_policy *pol;
	struct wn_link *l = refs_zalloc(sizeof(*l));
	u64 holder, number;
	u16 nkl;
	int ret, k;

	if (!l)
		return -ENOMEM;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = link_load(tx, ns, from, src, l, &holder, &number);
	if (ret)
		goto out;
	k = names_find(&l->names, from, src->key + 4, (src->klen - 4) / 2);
	ret = refs_wrec_patch_si(l->rec, l->rlen, REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = link_name_row(tx, l, 0, from, src->key + 4,
				    (src->klen - 4) / 2, true);
	if (!ret)
		ret = link_name_row(tx, l, 1, to, nname, nunits, false);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, nname, nunits,
					 l->nkey, &nkl);
	/*
	 * The journal: as for a file with one name (F-USN-010), "Rename: old
	 * name" with the old name and parent, "Rename: new name" and with
	 * Close with the new ones; the file ID is the first folder's with
	 * the number (F-WR-055)
	 */
	if (!ret && ns->usn) {
		struct refs_wusn_ent o, n;

		ret = usn_ent(from, src->key + 4, (src->klen - 4) / 2, l->rec,
			      l->rlen, time, &o);
		if (!ret)
			ret = usn_ent(to, nname, nunits, l->rec, l->rlen, time,
				      &n);
		o.file[0] = number;
		o.file[1] = holder;
		n.file[0] = number;
		n.file[1] = holder;
		if (!ret)
			ret = usn_rename(ns, &o, &n, NULL, l->rec, l->rlen);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = rec_edit(tx, holder, l->rec, l->rlen, sizeof(l->rkey), l->re, 2,
		       &l->nrec,
		       &l->nrlen);
	if (!ret)
		ret = ref_of_rec(pol, l->nrec, l->nrlen, number, holder, l->rval);
	if (!ret)
		ret = edit_open(tx, ns, holder, &l->ed);
	if (!ret)
		ret = refs_wtree_update(&l->ed.wt, l->rkey, sizeof(l->rkey),
					l->nrec, l->nrlen, l->r40.flags);
	if (!ret)
		ret = edit_close(&l->ed);
	if (!ret)
		ret = names_sync(tx, ns, pol, l, k, number, holder);
	if (!ret)
		ret = edit_open(tx, ns, from, &l->ed);
	if (!ret)
		ret = refs_wtree_delete(&l->ed.wt, src->key, src->klen);
	if (!ret && to == from)
		ret = refs_wtree_insert(&l->ed.wt, l->nkey, nkl, l->rval,
					pol->ref_row_len,
					ref_flags(pol, src->flags));
	if (!ret)
		ret = edit_close(&l->ed);
	if (!ret && to != from) {
		ret = edit_open(tx, ns, to, &l->ed);
		if (!ret)
			ret = refs_wtree_insert(&l->ed.wt, l->nkey, nkl, l->rval,
						pol->ref_row_len,
						ref_flags(pol, src->flags));
		if (!ret)
			ret = edit_close(&l->ed);
	}
	if (!ret)
		ret = dir_times(tx, ns, from, time);
	if (!ret && to != from)
		ret = dir_times(tx, ns, to, time);
	if (!ret)
		ret = rec_slots(tx, ns, holder, holder, l->rkey, sizeof(l->rkey),
				l->nrec, l->nrlen);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	link_free(l);
	return ret;
}

/*
 * Times and attributes (T031, T032; FR-029; F-WR-056, F-WR-063): only the
 * named fields and the change time change, in the record and in every
 * copy (the reference rows of a 0x40 record's names, a directory's
 * reference row in its parent; F-NS-012, F-NS-015); the folder's own
 * times stay (F-WR-056).
 */
/* Attribute bits SetFileAttributesW keeps (F-WR-063) */
#define WN_ATTR_KEEP	(0x1 | 0x2 | 0x4 | 0x20 | 0x1000 | 0x2000 | \
			 0x20000 | 0x80000 | 0x100000)
#define WN_ATTR_TEMP	0x100	/* kept on files only */
/* bits it reports success for and does not set (F-WR-063), normal 0x80 */
#define WN_ATTR_IGNORED	(0x80 | 0x200 | 0x400 | 0x800 | 0x4000 | 0x8000 | \
			 0x10000 | 0x40000 | 0x400000)

/* Which fields refs_wns_setinfo() changes */
struct wn_setinfo {
	const u64 *times[4];	/* creation, write, (unused), access */
	bool set_attr;
	u32 attr;
};

/*
 * Apply @si to the record @rec: the given times, the filtered attributes
 * (@dir: a directory record), the change time @time
 */
static int setinfo_rec(u8 *rec, u32 len, const struct wn_setinfo *si,
		       bool dir, u64 time)
{
	u64 old;
	int ret = 0, i;

	for (i = 0; !ret && i < 4; i++)
		if (si->times[i])
			ret = refs_wrec_patch_si(rec, len, REFS_WREC_F_CTIME + i,
						 *si->times[i]);
	if (!ret && si->set_attr) {
		u32 keep = WN_ATTR_KEEP | (dir ? 0 : WN_ATTR_TEMP);

		ret = refs_wrec_get_si(rec, len, REFS_WREC_F_ATTR, &old);
		if (!ret)
			ret = refs_wrec_patch_si(rec, len, REFS_WREC_F_ATTR,
						 ((u32)old & ~keep) |
						 (si->attr & keep));
	}
	if (!ret)
		ret = refs_wrec_patch_si(rec, len, REFS_WREC_F_CHTIME, time);
	return ret;
}

/*
 * The records of a path operation on such a file (FR-008): open,
 * @reason, close, so @reason and @reason | Close; then +0x40 = the last
 * record's USN and +0x48 = the journal ID in @rec (F-REC-019, F-WR-047
 * (4)). On an error the records are dropped again.
 */
static int usn_file_op(const struct refs_wns_ctx *ns, u64 dir_id,
		       const u8 *name, u16 units, u8 *rec, u32 len, u32 reason,
		       u64 time)
{
	struct refs_wusn_ent ent;
	int ret;

	if (!ns->usn)
		return 0;
	ret = usn_ent(dir_id, name, units, rec, len, time, &ent);
	return ret ? ret : usn_rec_op(ns, &ent, rec, len, reason);
}

static int setinfo(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units,
		   const struct wn_setinfo *si, u64 time)
{
	const struct refs_wns_policy *pol;
	const struct refs_wdata_policy *dpol = NULL;
	struct wn_del *c;
	struct wn_link *l = NULL;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 holder, number, attr;
	int ret;

	if (!tx || !ns || !name)
		return -EINVAL;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = refs_wdata_policy_get(tx->pc->v->minor, &dpol);
	/*
	 * 3.1: the pinned and unpinned bits are refused on files and folders,
	 * nothing written, no USN record (F-WR-087 "3.1 only", V)
	 */
	if (!ret && si->set_attr && (si->attr & dpol->attr_refused))
		ret = -EINVAL;
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (ret)
		goto out;
	if (refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD) {
		/* a file whose record is its name row */
		ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false, 0);
		if (!ret && si->set_attr && (si->attr & ~(WN_ATTR_KEEP |
						WN_ATTR_TEMP | WN_ATTR_IGNORED)))
			ret = -EINVAL;
		if (!ret)
			ret = setinfo_rec(c->src.val, c->src.vlen, si, false, time);
		/* "Basic info change" (F-WR-060: times, attributes) */
		if (!ret)
			ret = usn_file_op(ns, dir_id, c->src.key + 4,
					  (c->src.klen - 4) / 2, c->src.val,
					  c->src.vlen, REFS_USN_BASIC_INFO, time);
		if (ret)
			goto out;

		/* from here on an error fails the transaction */
		ret = edit_open(tx, ns, dir_id, &c->ed);
		if (!ret)
			ret = refs_wtree_update(&c->ed.wt, c->src.key, c->src.klen,
						c->src.val, c->src.vlen,
						c->src.flags);
		if (!ret)
			ret = edit_close(&c->ed);
		goto done;
	}
	if (c->src.vlen < 0x48) {
		ret = -REFS_EFSCORRUPTED;
		goto out;
	}
	if (!refs_le64(c->src.val)) {
		/* a directory: its own record, then its reference row */
		u64 sub = refs_le64(c->src.val + 8);

		ret = -EINVAL;
		if (si->set_attr && (si->attr & ~(WN_ATTR_KEEP | WN_ATTR_IGNORED)))
			goto out;
		refs_wdir_own_key(okey);
		ret = dir_find(tx, ns, sub, refs_ns_key_cmp, okey, sizeof(okey),
			       false, &c->drec);
		if (!ret)
			ret = entry_gate(tx, sub, c->drec.val, c->drec.vlen, true,
					 0);
		if (!ret)
			ret = setinfo_rec(c->drec.val, c->drec.vlen, si, true, time);
		if (!ret)
			ret = dir_si_rewritten(tx, c->drec.val, c->drec.vlen);
		if (!ret)
			ret = refs_wrec_get_si(c->drec.val, c->drec.vlen,
					       REFS_WREC_F_ATTR, &attr);
		/* "Basic info change" (F-WR-060); +0x40 in its own record */
		if (!ret && ns->usn) {
			struct refs_wusn_ent ent;

			ret = usn_dir_ent(dir_id, sub, c->src.key + 4,
					  (c->src.klen - 4) / 2, c->drec.val,
					  c->drec.vlen, time, &ent);
			if (!ret)
				ret = usn_rec_op(ns, &ent, c->drec.val,
						 c->drec.vlen,
						 REFS_USN_BASIC_INFO);
		}
		if (ret)
			goto out;
		/* the copies; the directory property as 0x10000000 (F-NS-015) */
		memcpy(c->src.val + WN_REF_TIMES, c->drec.val + REFS_WREC_SI0,
		       32);
		refs_put_le32(c->src.val + 0x40,
			      (u32)attr | REFS_WREC_ATTR_DIR_FORM);

		/* from here on an error fails the transaction */
		ret = edit_open(tx, ns, sub, &c->ed);
		if (!ret)
			ret = refs_wtree_update(&c->ed.wt, okey, sizeof(okey),
						c->drec.val, c->drec.vlen,
						c->drec.flags);
		if (!ret)
			ret = edit_close(&c->ed);
		if (!ret)
			ret = edit_open(tx, ns, dir_id, &c->ed);
		if (!ret)
			ret = refs_wtree_update(&c->ed.wt, c->src.key, c->src.klen,
						c->src.val, c->src.vlen,
						c->src.flags);
		if (!ret)
			ret = edit_close(&c->ed);
		goto done;
	}
	/*
	 * a name of a 0x40 record (3.7, 3.14); the journal's "Basic info
	 * change" names the file as usn_link_ent() says (F-USN-010)
	 */
	ret = refs_wver_rf34(tx->pc->v->minor) ? -REFS_EFSCORRUPTED : 0;
	if (!ret && si->set_attr && (si->attr & ~(WN_ATTR_KEEP | WN_ATTR_TEMP |
						  WN_ATTR_IGNORED)))
		ret = -EINVAL;
	l = ret ? NULL : refs_zalloc(sizeof(*l));
	if (!ret && !l)
		ret = -ENOMEM;
	if (!ret)
		ret = link_load(tx, ns, dir_id, &c->src, l, &holder, &number);
	if (!ret)
		ret = setinfo_rec(l->rec, l->rlen, si, false, time);
	if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_link_ent(l, number, holder, l->rec, l->rlen, time,
				   &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, l->rec, l->rlen,
					 REFS_USN_BASIC_INFO);
	}
	if (ret)
		goto out;
	l->nrec = l->rec;	/* no row edits: the copies come from it */
	l->nrlen = l->rlen;
	l->rec = NULL;

	/* from here on an error fails the transaction */
	ret = edit_open(tx, ns, holder, &l->ed);
	if (!ret)
		ret = refs_wtree_update(&l->ed.wt, l->rkey, sizeof(l->rkey),
					l->nrec, l->nrlen, l->r40.flags);
	if (!ret)
		ret = edit_close(&l->ed);
	if (!ret)
		ret = names_sync(tx, ns, pol, l, -1, number, holder);
done:
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	if (l)
		link_free(l);
	del_free(c);
	return ret;
}

/*
 * The working copy of a 0x40 record whose only change is +0x40/+0x48 goes
 * back: its row in the holding folder and every name's copies. An error
 * fails the transaction.
 */
static int rec40_store(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       const struct refs_wns_policy *pol, struct wn_link *l,
		       u64 holder, u64 number)
{
	int ret;

	l->nrec = l->rec;	/* no row edits: the copies come from it */
	l->nrlen = l->rlen;
	l->rec = NULL;
	ret = edit_open(tx, ns, holder, &l->ed);
	if (!ret)
		ret = refs_wtree_update(&l->ed.wt, l->rkey, sizeof(l->rkey),
					l->nrec, l->nrlen, l->r40.flags);
	if (!ret)
		ret = edit_close(&l->ed);
	if (!ret)
		ret = names_sync(tx, ns, pol, l, -1, number, holder);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
	return ret;
}

/*
 * 3.7, the last close of a file of which a name went while it was open
 * and none goes now (F-USN-010): "Hard link change | Close" with the
 * first remaining name in name-row order.
 */
static int usn_close_id(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 holder, u64 number, u64 time)
{
	const struct refs_wns_policy *pol;
	struct wn_link *l = refs_zalloc(sizeof(*l));
	struct refs_wusn_ent ent;
	struct refs_wusn_mark m;
	const struct wn_name *n;
	int ret, first;

	if (!l)
		return -ENOMEM;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = link_load_id(tx, ns, holder, number, l);
	if (ret)
		goto out;
	first = names_first(ns, &l->names, -1);
	ret = first < 0 ? -EOPNOTSUPP : 0;
	if (ret)
		goto out;
	n = &l->names.n[first];
	ret = usn_ent(n->parent, n->name, n->units, l->rec, l->rlen, time,
		      &ent);
	if (ret)
		goto out;
	ent.file[0] = number;
	ent.file[1] = holder;
	refs_wusn_mark(ns->usn, &m);
	ret = refs_wusn_unlink(ns->usn, REFS_WUSN_UL_HOLD_CLOSE, NULL, &ent);
	if (!ret)
		ret = usn_patch(ns, l->rec, l->rlen);
	if (ret) {
		refs_wusn_rollback(ns->usn, &m);
		goto out;
	}
	ret = rec40_store(tx, ns, pol, l, holder, number);
out:
	link_free(l);
	return ret;
}

/*
 * A record whose reasons hold a change of the unnamed data carries the
 * archive bit as after that change (F-WR-063, as data_op() writes it): the
 * kernel queues a write's record at write(2), before writeback sets the
 * bit in the file's record (refs_wns_usn_note())
 */
static void usn_data_attr(struct refs_wusn_ent *ent, u32 reasons)
{
	if (reasons & (REFS_USN_DATA_OVERWRITE | REFS_USN_DATA_EXTEND |
		       REFS_USN_DATA_TRUNC))
		ent->attributes |= REFS_WREC_ATTR_ARCHIVE & WN_USN_ATTR_MASK;
}

/*
 * usn_entry() for a name of a 0x40 record (3.7, 3.14). The Close record
 * and a handle's new reason (@note) name the file as usn_link_ent() says;
 * +0x40/+0x48 go into the record and every copy (names_sync()). A delete
 * while the file is open: on 3.14 "Hard link change | Close" with the
 * name now (F-USN-010), on 3.7 nothing yet (unlink_ref() writes the
 * records at the last close; the cases it refuses are refused here
 * already, before the driver hides the name; with open periods the
 * drivers use refs_wns_hhide() instead).
 */
static int usn_entry40(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, struct wn_del *c, u64 time, bool hide,
		       u32 note)
{
	const struct refs_wns_policy *pol;
	struct wn_link *l = refs_zalloc(sizeof(*l));
	struct refs_wusn_ent ent;
	struct refs_wusn_mark m = {};
	u64 holder, number, links = 0;
	u32 r = ns->usn_h ? ns->usn_h->reasons : 0;
	u8 minor = tx->pc->v->minor;
	int ret, k;

	if (!l)
		return -ENOMEM;
	ret = refs_wns_policy_get(minor, &pol);
	if (!ret)
		ret = link_load(tx, ns, dir_id, &c->src, l, &holder, &number);
	if (!ret)
		ret = refs_wrec_get_si(l->rec, l->rlen, REFS_WREC_F_LINKS, &links);
	if (!ret && (links != l->names.count || !links))
		ret = -REFS_EFSCORRUPTED;
	if (ret)
		goto out;
	if (hide) {
		k = names_find(&l->names, dir_id, c->src.key + 4,
			       (c->src.klen - 4) / 2);
		if (k < 0 || (minor == 7 &&
			      (links == 1 || names_pending(ns, &l->names, k))))
			ret = -EOPNOTSUPP;
		if (ret || minor != 14)
			goto out;
		/*
		 * 3.14: the unlink is a POSIX delete, "Hard link change |
		 * Close" with the name now (F-USN-009, F-USN-010)
		 */
		ret = usn_ent(dir_id, c->src.key + 4, (c->src.klen - 4) / 2,
			      l->rec, l->rlen, time, &ent);
		ent.file[0] = number;
		ent.file[1] = holder;
	} else {
		ret = usn_link_ent(l, number, holder, l->rec, l->rlen, time,
				   &ent);
		usn_data_attr(&ent, note | r);
	}
	if (ret)
		goto out;
	refs_wusn_mark(ns->usn, &m);
	if (hide)
		ret = refs_wusn_unlink(ns->usn, REFS_WUSN_UL_OPEN_HIDE, &ent,
				       NULL);
	else if (note)
		ret = refs_wusn_note(ns->usn, ns->usn_h, &ent, note);
	else
		ret = refs_wusn_close_handle(ns->usn, ns->usn_h, &ent);
	if (!ret)
		ret = usn_patch(ns, l->rec, l->rlen);
	if (ret) {
		refs_wusn_rollback(ns->usn, &m);
		if (!hide && ns->usn_h)
			ns->usn_h->reasons = r;
		goto out;
	}
	ret = rec40_store(tx, ns, pol, l, holder, number);
out:
	link_free(l);
	return ret;
}

/*
 * A journal record of a file whose record is its name row, written with
 * nothing else changed but +0x40/+0x48 (F-REC-019): a new reason @note of
 * a handle (refs_wns_usn_note()), the Close record of a handle (@hide
 * false, @note 0), or the delete of a file another handle keeps open
 * (@hide true, F-USN-009: 3.14 only; 3.4 and 3.7 keep the name until the
 * last close and write nothing here). A name of a 0x40 record:
 * usn_entry40().
 */
static int usn_entry(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u64 time, bool hide,
		     u32 note)
{
	struct refs_wusn_ent ent;
	struct refs_wusn_mark m = {};
	struct wn_del *c;
	u32 r = ns && ns->usn_h ? ns->usn_h->reasons : 0;
	int ret;

	if (!tx || !ns || !name || (note & REFS_USN_CLOSE))
		return -EINVAL;
	if (!ns->usn || (!hide && !note && !r))
		return 0;
	/* a reason the handle has already: nothing (F-WR-060 part 2) */
	if (note && ns->usn_h && (r & note) == note)
		return 0;
	if (note) {
		ret = refs_wusn_check(ns->usn, note);
		if (ret)
			return ret;
	}
	ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (!ret && refs_le16(c->src.key + 2) != REFS_WDIR_SUB_RECORD) {
		/* a 0x40 record's name (3.7, 3.14), or a directory */
		ret = !refs_wver_rf34(tx->pc->v->minor) &&
		      c->src.vlen >= 0x48 && refs_le64(c->src.val) ?
		      usn_entry40(tx, ns, dir_id, c, time, hide, note) :
		      -EOPNOTSUPP;
		goto out;
	}
	if (!ret && hide && tx->pc->v->minor != 14)
		goto out;
	if (!ret)
		ret = usn_ent(dir_id, c->src.key + 4, (c->src.klen - 4) / 2,
			      c->src.val, c->src.vlen, time, &ent);
	if (ret)
		goto out;
	if (!hide)
		usn_data_attr(&ent, note | r);
	refs_wusn_mark(ns->usn, &m);
	if (hide)
		ret = refs_wusn_unlink(ns->usn, REFS_WUSN_UL_OPEN_HIDE, &ent,
				       NULL);
	else if (note)
		ret = refs_wusn_note(ns->usn, ns->usn_h, &ent, note);
	else
		ret = refs_wusn_close_handle(ns->usn, ns->usn_h, &ent);
	if (!ret)
		ret = usn_patch(ns, c->src.val, c->src.vlen);
	if (ret) {
		refs_wusn_rollback(ns->usn, &m);
		if (!hide && ns->usn_h)
			ns->usn_h->reasons = r;
		goto out;
	}

	/* from here on an error fails the transaction */
	ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_update(&c->ed.wt, c->src.key, c->src.klen,
					c->src.val, c->src.vlen, c->src.flags);
	if (!ret)
		ret = edit_close(&c->ed);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	del_free(c);
	return ret;
}

/**
 * refs_wns_usn_close() - the last record of an open handle: its reasons
 *	plus Close (036 FR-009 to FR-016; F-WR-032, F-WR-060 part 2)
 * @tx: the transaction
 * @ns: the mount's context with @ns->usn_h the handle's reason set (it is
 *	cleared)
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @time: the close time
 *
 * Nothing without a journal or for a handle without reasons. A name of a
 * 0x40 record: the record names the file as F-USN-010 allows
 * (usn_link_ent()).
 *
 * Return: 0; with the transaction untouched: -ENOENT, -EOPNOTSUPP (a
 * directory), -ENOSPC (commit first); after the first change any error,
 * with the transaction failed.
 */
int refs_wns_usn_close(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, u64 time)
{
	return usn_entry(tx, ns, dir_id, name, units, time, false, 0);
}

/**
 * refs_wns_usn_note() - a reason of an open handle without the change
 *	itself (036 FR-009 to FR-016; F-WR-032, F-WR-060 part 2)
 * @tx: the transaction
 * @ns: the mount's context with @ns->usn_h the handle's reason set, or
 *	NULL for a path operation (the reason, then with Close)
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @reason: the reason(s) the handle's change adds (no Close)
 * @time: the operation time
 *
 * The kernel's page cache hands file data to the core at writeback, long
 * after the write(2) and maybe after the close; the reasons of a write
 * belong to the handle that wrote, at the write (Windows records them at
 * the write call). The kernel queues them here at write(2) and passes no
 * journal to the writeback's refs_wns_write(). A reason the handle has
 * already queues nothing; a new one queues a record with every reason
 * gathered so far and sets +0x40/+0x48 in the file's record (F-REC-019);
 * a change of the unnamed data names the attributes with the archive bit
 * (F-WR-063). A name of a 0x40 record: as refs_wns_usn_close().
 *
 * Return: 0 (also without a journal); -EINVAL for a Close reason;
 * -EOPNOTSUPP for a reason without a stated value and for a directory;
 * with the transaction untouched: -ENOENT, -ENOSPC (commit first); after
 * the first change any error, with the transaction failed.
 */
int refs_wns_usn_note(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u32 reason,
		      u64 time)
{
	if (!reason)
		return 0;
	return usn_entry(tx, ns, dir_id, name, units, time, false, reason);
}

/**
 * refs_wns_usn_hide() - the record of deleting a file another handle
 *	keeps open (F-USN-009): 037 hides the name (FR-027) and calls this;
 *	refs_wns_unlink() with @usn_open_delete set writes the last record
 *	at the last close
 * @tx: the transaction
 * @ns: the mount's context
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @time: the operation time
 *
 * On 3.4 and 3.7 (the name stays until the last close) and for a name of
 * a 0x40 record nothing is written here: the records come at the last
 * close (F-USN-009).
 *
 * Return: 0 (also without a journal); -EOPNOTSUPP for a directory (H on
 * 3.14) and for a 3.7 name whose delete at the last close is refused
 * (unlink_ref()); the errors of refs_wns_usn_close().
 */
int refs_wns_usn_hide(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time)
{
	return usn_entry(tx, ns, dir_id, name, units, time, true, 0);
}

/**
 * refs_wns_hperiods() - does the mount keep open periods (F-USN-010)
 * @ns: the mount's context
 *
 * A 3.7 volume with the change journal on: the records of a name deleted
 * while the file is open follow the handles opened through that name, so
 * the drivers report every open and close of a file (refs_wns_hopen(),
 * refs_wns_hclose()) and hide a name a handle was opened through at its
 * unlink (refs_wns_hheld(), refs_wns_hhide()).
 *
 * Return: true when they must.
 */
bool refs_wns_hperiods(const struct refs_wns_ctx *ns)
{
	return ns && ns->usn && ns->usn->minor == 7 && ns->pend;
}

/**
 * refs_wns_hopen() - a handle of a file opened (F-USN-010)
 * @ns: the mount's context
 * @file_dir: the file's identity (refs_entry_id()): holding directory
 * @file_number: and its number there
 * @dir_id: the directory of the name the handle was opened through
 * @name: that name, UTF-16LE; NULL when the driver does not know it (an
 *	unlink of a name of the file is then refused while it is open)
 * @units: its length
 * @wh: the handle's entries, kept by the driver until refs_wns_hclose();
 *	all zero when the mount keeps no open periods
 *
 * Memory only. Context: the namespace lock.
 *
 * Return: 0, -ENOSPC (too many open files), -ENOMEM.
 */
int refs_wns_hopen(const struct refs_wns_ctx *ns, u64 file_dir,
		   u64 file_number, u64 dir_id, const u8 *name, u16 units,
		   struct refs_whandle *wh)
{
	memset(wh, 0, sizeof(*wh));
	if (!refs_wns_hperiods(ns))
		return 0;
	return refs_wpend_hopen(ns->pend, ns->upcase, file_dir, file_number,
				dir_id, name, units, wh);
}

/**
 * refs_wns_hheld() - is a name one an open handle was opened through
 * @ns: the mount's context
 * @file_dir: the file's identity: holding directory
 * @file_number: and its number there
 * @dir_id: the directory of the name
 * @name: the name, UTF-16LE
 * @units: its length
 *
 * F-USN-010 (3.7): such a name stays until the last of those handles
 * closes; the driver hides it at the unlink (refs_wns_hhide()) instead of
 * deleting it.
 *
 * Return: true for such a name.
 */
bool refs_wns_hheld(const struct refs_wns_ctx *ns, u64 file_dir,
		    u64 file_number, u64 dir_id, const u8 *name, u16 units)
{
	struct refs_wpend_hold *h;

	if (!refs_wns_hperiods(ns))
		return false;
	h = refs_wpend_hold_find(refs_wpend_file_find(ns->pend, file_dir,
						      file_number),
				 ns->upcase, dir_id, name, units);
	return h && h->count && !h->deleted;
}

/**
 * refs_wns_hhide() - the unlink of a name an open handle was opened
 *	through (F-USN-010, 3.7): the name is hidden (lookups, listings and
 *	new names of the driver see it gone) and stays on the volume until
 *	the last of those handles closes; nothing is written now
 * @tx: the transaction
 * @ns: the mount's context
 * @file_dir: the file's identity: holding directory
 * @file_number: and its number there
 * @dir_id: the directory of the name
 * @name: the name, UTF-16LE
 * @units: its length
 * @time: the operation time
 *
 * The delete that follows at that close is checked now, before anything
 * changes (spec 038: what it would refuse is refused here).
 *
 * Return: 0; -EINVAL for a name no open handle holds; the refusals of
 * refs_wns_unlink() (-EOPNOTSUPP, -ENOENT, -EISDIR, -EAGAIN, ...); -ENOSPC
 * past REFS_WPEND_MAX; -ENOMEM.
 */
int refs_wns_hhide(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 file_dir, u64 file_number, u64 dir_id, const u8 *name,
		   u16 units, u64 time)
{
	struct refs_wpend_hold *h;
	struct refs_wns_ctx c;
	int ret;

	if (!tx || !refs_wns_hperiods(ns) || !name)
		return -EINVAL;
	h = refs_wpend_hold_find(refs_wpend_file_find(ns->pend, file_dir,
						      file_number),
				 ns->upcase, dir_id, name, units);
	if (!h || !h->count || h->deleted)
		return -EINVAL;
	c = *ns;
	c.check_only = true;
	c.usn_open_delete = true;
	c.is_open = NULL;	/* it is: the delete comes at the close */
	ret = wns_unlink(tx, &c, dir_id, name, units, time, WN_HC_CHECK);
	if (ret)
		return ret < 0 ? ret : -EINVAL;
	ret = refs_wpend_add_name(ns->pend, dir_id, name, units, file_dir,
				  file_number);
	if (!ret)
		h->deleted = true;
	return ret;
}

/**
 * refs_wns_hclose() - a handle of a file closed (F-USN-010, 3.7)
 * @tx: the transaction
 * @ns: the mount's context
 * @wh: the handle's entries from refs_wns_hopen(); cleared unless the
 *	call answers -EAGAIN (the driver commits and calls again; a driver
 *	that gives up calls refs_wpend_hput())
 * @time: the close time
 * @out: what the driver must follow: a name that went from the volume
 *	(@out->removed), or the delete of the file's last name that the
 *	driver runs now or at the eviction (@out->final: the name stays
 *	hidden; refs_wns_unlink() with @usn_open_delete set)
 *
 * When the handle was the last one opened through a name hidden by
 * refs_wns_hhide(), that name goes now: the first name that goes in the
 * file's open period writes "Hard link change" with it; at the file's
 * last close "Hard link change | Close" with the first remaining name
 * follows when a name went in the period. Nothing for a handle without
 * an open period.
 *
 * Return: 0; -EAGAIN (commit first); after the handle's counts dropped:
 * -EOPNOTSUPP or another error of the delete or the record (the name
 * stays hidden until the unmount, the file is back then as after a
 * crash, F-WR-082).
 */
int refs_wns_hclose(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    struct refs_whandle *wh, u64 time,
		    struct refs_wns_hgone *out)
{
	struct refs_wpend_file *f = wh->f;
	struct refs_wpend_hold *h = wh->h;
	struct refs_wns_ctx c;
	bool last;
	int ret = 0;

	memset(out, 0, sizeof(*out));
	if (!f)
		return 0;
	if (!tx || !ns || !ns->pend)
		return -EINVAL;
	last = f->handles == 1;
	if (h && h->deleted && h->count == 1) {
		refs_wpend_drop_name(ns->pend, ns->upcase, h->dir_id, h->name,
				     h->units);
		c = *ns;
		c.is_open = NULL;
		ret = wns_unlink(tx, &c, h->dir_id, h->name, h->units, time,
				 last ? WN_HC_LAST : WN_HC_GOES);
		if (ret == 0) {
			out->removed = true;
			out->dir_id = h->dir_id;
			out->units = h->units;
			memcpy(out->name, h->name, 2u * h->units);
		} else if (refs_wpend_add_name(ns->pend, h->dir_id, h->name,
					       h->units, f->file_dir,
					       f->file_number)) {
			ret = -ENOMEM;
		} else if (ret == WN_FINAL && last) {
			/* the last name: it goes with the file */
			f->final = true;
			out->final = true;
			ret = 0;
		} else if (ret == WN_FINAL) {
			ret = -EOPNOTSUPP;	/* another handle's name unknown */
		}
	} else if (last && f->hl) {
		ret = usn_close_id(tx, ns, f->file_dir, f->file_number, time);
	}
	if (ret == -EAGAIN)
		return ret;
	refs_wpend_hput(ns->pend, wh);
	return ret;
}

/**
 * refs_wns_settimes() - set the times of an entry (FR-029, T031)
 * @tx: the transaction
 * @ns: upcase table
 * @dir_id: the directory
 * @name: the entry's name, UTF-16LE
 * @units: its length
 * @ctime: the new creation time, or NULL to keep it
 * @wtime: the new last write time, or NULL
 * @atime: the new last access time, or NULL
 * @time: the operation time: the change time (F-WR-063)
 *
 * The given times are stored exactly, to the 100 ns (F-WR-056); nothing
 * else changes but the change time, the archive bit stays (F-WR-063);
 * every copy follows (F-NS-012).
 *
 * Return: 0; with the transaction untouched: -ENOENT, -EOPNOTSUPP (a
 * junction or a file with a reparse point or extended attributes),
 * -REFS_EFSCORRUPTED; after the first change any error, with the
 * transaction failed.
 */
int refs_wns_settimes(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, const u64 *ctime,
		      const u64 *wtime, const u64 *atime, u64 time)
{
	struct wn_setinfo si = { .times = { ctime, wtime, NULL, atime } };

	return setinfo(tx, ns, dir_id, name, units, &si, time);
}

/**
 * refs_wns_setattr() - set the attributes of an entry (FR-029, T032)
 * @tx: the transaction
 * @ns: upcase table
 * @dir_id: the directory
 * @name: the entry's name, UTF-16LE
 * @units: its length
 * @attr: the attributes as Windows takes them (FILE_ATTRIBUTE_*)
 * @time: the operation time: the change time (F-WR-063)
 *
 * F-WR-063: read-only 0x1, hidden 0x2, system 0x4, archive 0x20, offline
 * 0x1000, not-content-indexed 0x2000, no-scrub 0x20000, pinned 0x80000 and
 * unpinned 0x100000 are kept as given, temporary 0x100 on files only; the
 * bits Windows reports success for but does not set (0x80, 0x200, 0x400,
 * 0x800, 0x4000, 0x8000, 0x10000, 0x40000, 0x400000) are ignored, the
 * stored ones of them kept; only the attributes and the change time
 * change, in the record and every copy (a directory's reference row
 * carries the directory property as 0x10000000, F-NS-015).
 *
 * Return: 0; with the transaction untouched: -EINVAL for 0x100 on a
 * directory or a bit F-WR-063 does not name, -ENOENT, -EOPNOTSUPP,
 * -REFS_EFSCORRUPTED; after the first change any error, with the
 * transaction failed.
 */
int refs_wns_setattr(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u32 attr, u64 time)
{
	struct wn_setinfo si = { .set_attr = true, .attr = attr };

	return setinfo(tx, ns, dir_id, name, units, &si, time);
}

/**
 * refs_wns_chmod_attr() - the attributes a chmod of a file gives (owner
 *	decision of 2026-12-06, specs 037 and 038)
 * @dir: the entry is a directory
 * @attr: its attributes now
 * @shown: the mode the driver shows for it now
 * @mode: the mode asked for (permission bits)
 * @out: gets the attributes to store (unchanged when nothing changes)
 *
 * On a file a change of the write bits alone maps to the read-only
 * attribute 0x1: the owner's write bit cleared sets it, set clears it;
 * the mode shown already succeeds without a change; every other change
 * (other bits, any change on a directory) is EPERM.
 *
 * Return: 0, or -EPERM.
 */
int refs_wns_chmod_attr(bool dir, u32 attr, u16 shown, u16 mode, u32 *out)
{
	const u16 perm = 07777, wbits = 0222, owner_w = 0200;

	*out = attr;
	if ((shown & perm) == (mode & perm))
		return 0;
	if (dir || ((shown ^ mode) & perm & ~wbits))
		return -EPERM;
	*out = mode & owner_w ? attr & ~1u : attr | 1u;
	return 0;
}

/**
 * refs_wns_chown_ok() - is a chown allowed (owner decision of 2026-12-06)
 * @uid: the owner shown now
 * @gid: the group shown now
 * @nuid: the owner asked for
 * @ngid: the group asked for
 *
 * Return: 0 when nothing changes, else -EPERM (owners and ACLs are not
 * written by 2.1).
 */
int refs_wns_chown_ok(u32 uid, u32 gid, u32 nuid, u32 ngid)
{
	return uid == nuid && gid == ngid ? 0 : -EPERM;
}

/*
 * Named streams, the record side (035 T026, T027, T029 with 034): the rows
 * of a resident stream (refs_wres_stream_rows(), F-STRM-018, the chunk
 * rule of F-WR-030) or of a 3.14 reference and its 0x200 pair
 * (refs_wres_stream_ref()) go into the file's record through rec_edit();
 * the file's size stays (it counts the unnamed data only, F-WR-064).
 */
#define WN_SPARTS	40	/* parts of a 131,072-byte stream at 4 KiB: 33 */
#define WN_SI_STREAM_ID	0x74	/* the last stream ID given (F-REC-025) */

struct wn_sfind {
	const u8 *name;
	u16 units;
	u32 n;
	bool ref;		/* a 3.14 reference (non-resident) */
	u32 id;			/* its stream ID (F-STRM-017) */
	u8 refval[0x74];	/* its reference value */
	bool bad;
	u8 *keys[WN_SPARTS];
	u16 klen[WN_SPARTS];
};

/* The name of a stream row (F-STRM-003, F-STRM-004), or NULL */
static const u8 *srow_name(const struct refs_row *row, u16 *units)
{
	const u8 *lk = row->key + WN_PREFIX;
	u32 at;

	if (rec_row_type(row) != 0xB0)
		return NULL;
	at = refs_le16(lk) == 2 && refs_le16(lk + 2) == 0x8000 ? 8 : 4;
	if (row->key_len < WN_PREFIX + at + 2 ||
	    ((row->key_len - WN_PREFIX - at) & 1))
		return NULL;
	*units = (row->key_len - WN_PREFIX - at) / 2;
	return lk + at;
}

static int sfind_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sfind *f = ctx;
	const u8 *nm;
	u16 units;

	nm = srow_name(row, &units);
	if (!nm || units != f->units || memcmp(nm, f->name, 2u * units))
		return 0;
	if (f->n >= WN_SPARTS) {
		f->bad = true;
		return REFS_ITER_STOP;
	}
	if (row->val_len >= 0x40 && refs_le32(row->val) == 0x10000000) {
		f->ref = true;	/* flag 0x10000000 (F-STRM-011) */
		f->id = refs_le32(row->val + 0x3C);
		if (row->val_len == sizeof(f->refval))
			memcpy(f->refval, row->val, sizeof(f->refval));
	}
	f->keys[f->n] = refs_alloc(row->key_len);
	if (!f->keys[f->n]) {
		f->bad = true;
		return -ENOMEM;
	}
	memcpy(f->keys[f->n], row->key, row->key_len);
	f->klen[f->n++] = row->key_len;
	return 0;
}

/* The two 0x200 rows of stream set @f->id (F-STRM-012, F-STRM-014) */
static int sset_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sfind *f = ctx;

	if (!rec_key_nc(row) || rec_row_type(row) != 0x200 ||
	    refs_le64(row->key + WN_PREFIX + WN_NC_ID) != f->id)
		return 0;
	if (f->n >= WN_SPARTS) {
		f->bad = true;
		return REFS_ITER_STOP;
	}
	f->keys[f->n] = refs_alloc(row->key_len);
	if (!f->keys[f->n]) {
		f->bad = true;
		return -ENOMEM;
	}
	memcpy(f->keys[f->n], row->key, row->key_len);
	f->klen[f->n++] = row->key_len;
	return 0;
}

static void sfind_free(struct wn_sfind *f)
{
	u32 i;

	for (i = 0; i < f->n; i++)
		refs_free(f->keys[i]);
	f->n = 0;
}

/*
 * The rows of stream @name in record @rec (held by @holder), read through
 * the reader: a multi-level record changed earlier in the transaction is
 * refused as in rec_names()
 */
static int rec_stream_find(struct refs_wtx *tx, u64 holder, const u8 *rec,
			   u32 len, struct wn_sfind *f)
{
	struct wn_names *nm = refs_zalloc(sizeof(*nm));
	struct refs_tree t = {};
	int ret;

	if (!nm)
		return -ENOMEM;
	/* the dirty-page check of rec_names() (the names are not needed) */
	ret = rec_names(tx, holder, rec, len, nm);
	names_free(nm);
	refs_free(nm);
	if (ret)
		return ret;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, sfind_cb, f, NULL);
	if (ret > 0)
		ret = 0;
	if (!ret && f->ref) {
		u32 before = f->n;

		ret = refs_tree_iter(&t, sset_cb, f, NULL);
		if (ret > 0)
			ret = 0;
		if (!ret && f->n != before + 2)
			ret = -REFS_EFSCORRUPTED;
	}
	if (!ret && f->bad)
		ret = -EOPNOTSUPP;
	return ret;
}

/* Everything a stream operation needs, off the stack */
struct wn_sop {
	struct wn_del *c;
	struct wn_link *l;
	struct wn_sfind f;
	struct wn_redit re[2 * WN_SPARTS];
	struct refs_row rows[WN_SPARTS];
	struct refs_recval rv;
	struct refs_wext_map m;
	bool loaded;
	u8 tbl[REFS_WREC_MAX];
	u8 *buf;
};

/*
 * rec_fits() for a new 3.14 reference (F-STRM-018): its rows as they are
 * for data in one run of new clusters (a run's row has a fixed length,
 * refs_wext_row_build()). More runs (a fragmented volume) give a longer
 * table: such a record may still fail after the first change. The rows
 * are built in @o's buffers, which the change builds again.
 */
static int sref_fits(struct refs_wtx *tx, u64 holder, const u8 *rec,
		     u32 rlen, u16 rklen, struct wn_sop *o, u32 ne,
		     const u8 *sname, u16 sunits, u32 sid, u32 size)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wext e = { .vlcn = 1, .flags = REFS_WEXT_WRITTEN };
	struct refs_wext_geom g;
	struct refs_wext_map m;
	u32 tlen = 0, i;
	int ret;

	if (v->minor != 14 || !size || ne + 3 > ARRAY_SIZE(o->re))
		return 0;
	ret = refs_wext_geom_ck(v, tx->base.flags, &g);
	if (ret)
		return ret;
	refs_wext_init(&m, &g);
	e.n = (size + v->cluster_size - 1) / v->cluster_size;
	ret = refs_wext_add(&m, &e);
	if (!ret)
		ret = refs_wres_table(v, &m, size, false, false, o->tbl,
				      sizeof(o->tbl), &tlen);
	refs_wext_free(&m);
	if (!ret)
		ret = refs_wres_stream_ref(v, sname, sunits, sid, size, false,
					   o->tbl, tlen, o->rows, o->buf,
					   160 * 1024);
	for (i = 0; !ret && i < 3; i++)
		o->re[ne + i].row = o->rows[i];
	return ret ? ret : rec_fits(tx, holder, rec, rlen, rklen, o->re,
				    ne + 3);
}

/*
 * The edits of a 3.14 reference whose content was rewritten: its 0xB0 row
 * with the new sizes (refs_wres_stream_ref_patch()) and its 0x200 table
 * row with the new table under its key (the prefix's total the new
 * length); the header row stays
 */
static int rewrite_rows(const struct refs_vbr *v, struct wn_sop *o, u32 size,
			u32 tlen, u32 *ne)
{
	u32 i, tk = o->f.n;
	int ret;

	for (i = 0; i < o->f.n; i++) {
		struct refs_row r = { .key = o->f.keys[i],
				      .key_len = o->f.klen[i] };

		if (rec_key_nc(&r) &&
		    refs_le64(r.key + WN_PREFIX + WN_NC_ELEM) == 0x1000)
			tk = i;
	}
	if (tk == o->f.n || !o->f.n || o->f.klen[0] > 600 ||
	    o->f.klen[tk] > 600)
		return -REFS_EFSCORRUPTED;
	ret = refs_wres_stream_ref_patch(v, o->f.refval, sizeof(o->f.refval),
					 size, o->buf);
	if (ret)
		return ret;
	/* the 0xB0 row is the first found (sfind_cb), then the pair */
	memcpy(o->buf + 0x80, o->f.keys[0], o->f.klen[0]);
	memcpy(o->buf + 0x300, o->f.keys[tk], o->f.klen[tk]);
	refs_put_le32(o->buf + 0x300, tlen);
	o->re[(*ne)++].row = (struct refs_row){ .key = o->f.keys[0],
						.key_len = o->f.klen[0] };
	o->re[(*ne)++].row = (struct refs_row){ .key = o->buf + 0x80,
						.key_len = o->f.klen[0],
						.val = o->buf,
						.val_len = sizeof(o->f.refval) };
	o->re[(*ne)++].row = (struct refs_row){ .key = o->f.keys[tk],
						.key_len = o->f.klen[tk] };
	o->re[(*ne)++].row = (struct refs_row){ .key = o->buf + 0x300,
						.key_len = o->f.klen[tk],
						.val = o->tbl, .val_len = tlen,
						.flags = REFS_ROW_FLAG_EMBEDDED };
	return 0;
}

/*
 * The journal records of a named stream change (036; F-WR-060,
 * F-USN-008, F-USN-010), each a path operation (the reason, then with
 * Close): a new stream "Stream change" then "Named data extend", a new
 * empty one only "Stream change"; a rewrite of one with data "Named data
 * truncation" then "Named data extend", to no data only "Named data
 * truncation" (SetLength 0); a delete, with data or empty, "Stream
 * change". Every record names the file (F-USN-010; a 0x40 record as
 * usn_link_ent() says). The attributes as after the change (the archive
 * bit on a write, F-WR-114), then +0x40/+0x48 in @rec. Not stated, so
 * refused (Q-104): a rewrite of an empty stream.
 */
static int usn_stream(const struct refs_wns_ctx *ns, u64 dir_id,
		      const struct wn_row *src, u8 *rec, u32 rlen, u64 holder,
		      const struct wn_link *l, u64 number, u32 found, bool del,
		      u32 size, const u8 *sname, u16 sunits, u64 time)
{
	struct refs_wusn_ent ent;
	struct refs_wusn_mark m;
	struct refs_stream_info si = {};
	u32 r1, r2 = 0;
	int ret;

	if (!ns->vol)
		return -EOPNOTSUPP;
	if (del) {
		r1 = REFS_USN_STREAM_CHANGE;
	} else if (!found) {
		r1 = REFS_USN_STREAM_CHANGE;
		r2 = size ? REFS_USN_NAMED_DATA_EXTEND : 0;
	} else {
		/* the old size, through the reader's view of the record */
		struct refs_recval rv = { .val = rec, .len = rlen,
					  .holder = holder };
		struct refs_stream *st = NULL;

		ret = refs_record_parse(rec, rlen, REFS_REC_FILE, &rv.rec);
		if (!ret)
			ret = refs_stream_open_rec(ns->vol, &rv, REFS_S_NAMED,
						   sname, sunits, &st);
		if (ret)
			return ret;
		refs_stream_stat(st, &si);
		refs_stream_close(st);
		if (!si.size)
			return -EOPNOTSUPP;
		r1 = REFS_USN_NAMED_DATA_TRUNC;
		r2 = size ? REFS_USN_NAMED_DATA_EXTEND : 0;
	}
	if (l)
		ret = usn_link_ent(l, number, holder, rec, rlen, time, &ent);
	else
		ret = usn_ent(dir_id, src->key + 4, (src->klen - 4) / 2, rec,
			      rlen, time, &ent);
	if (ret)
		return ret;
	refs_wusn_mark(ns->usn, &m);
	ret = refs_wusn_note(ns->usn, NULL, &ent, r1);
	if (!ret && r2)
		ret = refs_wusn_note(ns->usn, NULL, &ent, r2);
	if (!ret)
		ret = usn_patch(ns, rec, rlen);
	if (ret)
		refs_wusn_rollback(ns->usn, &m);
	return ret;
}

/*
 * Write the whole of named stream @sname of the file @name (create or
 * replace) or, with @data NULL and @size U32_MAX, delete it. File records
 * in their name row and names of 0x40 records (3.7, 3.14); directories
 * are refused (035 T028).
 */
static int stream_op(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, const u8 *sname,
		     u16 sunits, const u8 *data, u32 size, u64 time)
{
	const struct refs_wdata_policy *dp;
	const struct refs_wns_policy *pol;
	bool del = size == U32_MAX, file40, nonres = false, rewrite = false;
	struct wn_sop *o;
	u64 holder, number = 0, attr;
	u32 sid = 0;
	u8 *rec, *nrec = NULL;
	u32 rlen, nrlen = 0, n = 0, ne = 0, i;
	u16 rklen;
	int ret;

	if (!tx || !ns || !name || !sname || !sunits || sunits > 255 ||
	    (!del && size && !data))
		return -EINVAL;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = refs_wdata_policy_get(tx->pc->v->minor, &dp);
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	o->c = refs_zalloc(sizeof(*o->c));
	o->buf = refs_alloc(160 * 1024);
	if (!o->c || !o->buf) {
		ret = -ENOMEM;
		goto out;
	}
	ret = entry_find(tx, ns, dir_id, name, units, o->c);
	if (ret)
		goto out;
	file40 = refs_le16(o->c->src.key + 2) != REFS_WDIR_SUB_RECORD;
	if (file40) {
		ret = -EOPNOTSUPP;	/* a directory: 035 T028 */
		if (o->c->src.vlen < 0x48 || !refs_le64(o->c->src.val) ||
		    refs_wver_rf34(tx->pc->v->minor))
			goto out;
		o->l = refs_zalloc(sizeof(*o->l));
		ret = o->l ? link_load(tx, ns, dir_id, &o->c->src, o->l, &holder,
				       &number) : -ENOMEM;
		if (ret)
			goto out;
		rec = o->l->rec;
		rlen = o->l->rlen;
		rklen = o->l->r40.klen;
	} else {
		holder = dir_id;
		rec = o->c->src.val;
		rlen = o->c->src.vlen;
		rklen = o->c->src.klen;
		ret = entry_gate(tx, dir_id, rec, rlen, false, 0);
		if (ret)
			goto out;
	}
	{
		u16 low = 0;

		ret = rec_keys_known(tx, holder, rec, rlen, &low);
	}
	if (ret)
		goto out;
	o->f.name = sname;
	o->f.units = sunits;
	ret = rec_stream_find(tx, holder, rec, rlen, &o->f);
	if (ret)
		goto out;
	ret = -ENOENT;
	if (del && !o->f.n)
		goto out;
	ret = refs_wrec_get_si(rec, rlen, REFS_WREC_F_ATTR, &attr);
	if (ret)
		goto out;
	if (!del) {
		/*
		 * The archive bit comes with a new stream (F-WR-114); a
		 * rewrite of an existing one with the bit clear is not stated
		 */
		ret = -EOPNOTSUPP;
		if (o->f.n && !(attr & REFS_WREC_ATTR_ARCHIVE))
			goto out;
		/* a reference stays one at any size (F-STRM-018) */
		ret = o->f.ref ? -E2BIG :
		      refs_wres_stream_rows(tx->pc->v, sname, sunits, data, size,
					    attr & REFS_WREC_ATTR_INTEGRITY,
					    o->rows, WN_SPARTS, &n, o->buf,
					    160 * 1024);
		if (ret == -E2BIG && o->f.ref) {
			n = 0;
			rewrite = true;
			ret = 0;
		} else if (ret == -E2BIG) {
			/* 3.14 from 2,048 bytes: a reference (below) */
			n = 0;
			nonres = true;
			ret = refs_wres_next_stream_id(refs_le32(rec +
						REFS_WREC_SI0 + WN_SI_STREAM_ID),
						&sid);
		}
		if (ret)
			goto out;
	}
	if (o->f.ref) {
		/* the stream's clusters, through the reader's view of it */
		struct refs_wext_geom g;
		struct refs_stream *st = NULL;
		struct refs_tree_info ti;

		o->rv.val = rec;
		o->rv.len = rlen;
		o->rv.holder = holder;
		ret = refs_record_parse(rec, rlen, REFS_REC_FILE, &o->rv.rec);
		if (!ret)
			ret = refs_wext_geom_ck(tx->pc->v, tx->base.flags, &g);
		if (!ret)
			ret = refs_stream_open_rec(ns->vol, &o->rv, REFS_S_NAMED,
						   sname, sunits, &st);
		if (ret)
			goto out;
		refs_wext_init(&o->m, &g);
		o->loaded = true;
		ret = refs_stream_rows_info(st, data_ext_row, &o->m, &ti);
		refs_stream_close(st);
		if (!ret && ti.root_level)
			ret = -EOPNOTSUPP;
		if (!ret && o->m.n) {
			/* shared clusters on the volume (F-WR-046) */
			struct refs_wtx_tbl tbl;
			struct refs_tree t;
			bool shared = false;

			ret = base_tree(tx, WN_ROOT_BLOCKREF, &tbl, &t);
			if (!ret)
				ret = refs_tree_iter(&t, any_row_cb, &shared, NULL);
			if (ret > 0)
				ret = 0;
			if (!ret && shared)
				ret = -EOPNOTSUPP;
		}
		if (ret)
			goto out;
	}
	for (i = 0; !rewrite && i < o->f.n; i++)
		o->re[ne++].row = (struct refs_row){ .key = o->f.keys[i],
						     .key_len = o->f.klen[i] };
	for (i = 0; i < n; i++)
		o->re[ne++].row = o->rows[i];
	if (!ns->vol && (nonres || o->f.ref)) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	/* a resident stream's rows are known: the record must hold them */
	if (!nonres && !o->f.ref)
		ret = rec_fits(tx, holder, rec, rlen, rklen, o->re, ne);
	else if (nonres && !(attr & REFS_WREC_ATTR_INTEGRITY))
		ret = sref_fits(tx, holder, rec, rlen, rklen, o, ne, sname,
				sunits, sid, size);
	if (ret)
		goto out;
	/*
	 * Times (F-WR-063: adding and deleting a named stream set the change
	 * time; F-WR-056: a write sets the last write time, on 3.14 also the
	 * last access time, a delete no other time); the archive bit on a
	 * write (F-WR-114)
	 */
	ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_CHTIME, time);
	if (!ret && !del)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_WTIME, time);
	if (!ret && !del && dp->last_access_on_write)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_ATIME, time);
	if (!ret && !del)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_ATTR,
					 attr | REFS_WREC_ATTR_ARCHIVE);
	if (!ret && ns->usn)
		ret = usn_stream(ns, dir_id, &o->c->src, rec, rlen, holder,
				 file40 ? o->l : NULL, number, o->f.n, del,
				 size, sname, sunits, time);
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	if (nonres || o->f.ref) {
		struct refs_wext_geom g;
		struct refs_wdata_ctx dc = {
			.dev = tx->pc->dev, .v = tx->pc->v, .cmap = tx->cmap,
			.al = tx->al, .al_ctx = tx->al_ctx,
			.integrity = attr & REFS_WREC_ATTR_INTEGRITY,
		};
		u32 tlen = 0;

		ret = refs_wext_geom_ck(tx->pc->v, tx->base.flags, &g);
		if (!ret && !o->loaded) {
			refs_wext_init(&o->m, &g);
			o->loaded = true;
		}
		dc.m = &o->m;
		if (!ret && nonres) {
			/*
			 * a new reference: the data into new clusters, the
			 * stream table, the reference and its 0x200 pair, the
			 * stream ID at +0x74 (F-STRM-017, F-STRM-018, F-REC-025)
			 */
			ret = refs_wres_convert(&dc, data, size, size, o->tbl,
						sizeof(o->tbl), &tlen);
			if (!ret)
				ret = refs_wres_stream_ref(tx->pc->v, sname, sunits,
							   sid, size,
							   dc.integrity, o->tbl,
							   tlen, o->rows, o->buf,
							   160 * 1024);
			for (i = 0; !ret && i < 3; i++)
				o->re[ne++].row = o->rows[i];
			if (!ret)
				refs_put_le32(rec + REFS_WREC_SI0 + WN_SI_STREAM_ID,
					      sid);
		} else if (!ret && rewrite) {
			/*
			 * the reference's new content: written over the old
			 * (in place for plain data, copy on write with
			 * integrity, F-WR-027 (3), F-WR-048), cut to the new
			 * size; the reference takes the size (F-STRM-018), the
			 * table row its new table, the header row stays
			 */
			dc.size = refs_le64(o->f.refval + 0x20);
			if (size)
				ret = refs_wdata_write(&dc, 0, data, size);
			if (!ret && dc.size > size)
				ret = refs_wdata_truncate(&dc, size);
			if (!ret)
				ret = refs_wres_table(tx->pc->v, &o->m, dc.size,
						      dc.integrity, false, o->tbl,
						      sizeof(o->tbl), &tlen);
			if (!ret)
				ret = rewrite_rows(tx->pc->v, o, size, tlen, &ne);
		} else if (!ret && o->m.n) {
			/* the deleted stream's clusters go back (F-WR-035) */
			struct refs_stream *st = NULL;
			struct refs_stream_info si;

			ret = refs_stream_open_rec(ns->vol, &o->rv, REFS_S_NAMED,
						   sname, sunits, &st);
			if (!ret) {
				refs_stream_stat(st, &si);
				refs_stream_close(st);
				dc.size = si.size;
				dc.sparse = si.sparse;
				ret = refs_wdata_truncate(&dc, 0);
			}
		}
		if (ret)
			goto fail;
	}
	ret = rec_edit(tx, holder, rec, rlen, rklen, o->re, ne, &nrec, &nrlen);
	if (ret)
		goto fail;
	if (file40) {
		struct wn_link *l = o->l;

		ret = edit_open(tx, ns, holder, &l->ed);
		if (!ret)
			ret = refs_wtree_update(&l->ed.wt, l->rkey, sizeof(l->rkey),
						nrec, nrlen, l->r40.flags);
		if (!ret)
			ret = edit_close(&l->ed);
		l->nrec = nrec;
		l->nrlen = nrlen;
		nrec = NULL;
		if (!ret)
			ret = names_sync(tx, ns, pol, l, -1, number, holder);
		if (!ret)
			ret = rec_slots(tx, ns, holder, holder, l->rkey,
					sizeof(l->rkey), l->nrec, l->nrlen);
	} else {
		ret = edit_open(tx, ns, dir_id, &o->c->ed);
		if (!ret)
			ret = refs_wtree_update(&o->c->ed.wt, o->c->src.key,
						o->c->src.klen, nrec, nrlen,
						o->c->src.flags);
		if (!ret)
			ret = edit_close(&o->c->ed);
		if (!ret)
			ret = rec_slots(tx, ns, dir_id, dir_id, o->c->src.key,
					o->c->src.klen, nrec, nrlen);
	}
fail:
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(nrec);
	if (o->loaded)
		refs_wext_free(&o->m);
	sfind_free(&o->f);
	if (o->l)
		link_free(o->l);
	if (o->c)
		del_free(o->c);
	refs_free(o->buf);
	refs_free(o);
	return ret;
}

/**
 * refs_wns_stream_write() - create or replace a resident named stream
 *	(035 T024 to T026 rows, T029; FR-025 to FR-028)
 * @tx: the transaction
 * @ns: upcase table
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @sname: the stream's name, UTF-16LE (1 to 255 units, F-WR-064)
 * @sunits: its length
 * @data: the stream's whole content
 * @size: its length (at most 131,072 bytes on 3.4 and 3.7, F-STRM-015)
 * @time: the operation time
 *
 * The stream's rows are written as F-STRM-018 and the chunk rule state;
 * on 3.14 a stream of 2,048 bytes or more is a reference (F-STRM-018):
 * the data in new clusters, its stream table in the 0x200 pair, the next
 * stream ID (refs_wres_next_stream_id()) stored at +0x74 (F-STRM-017,
 * F-REC-025); a resident stream that grows to it converts. The change and
 * last write time are set (3.14: also the last access time), and the
 * archive bit (F-WR-063, F-WR-056, F-WR-114); the file's size stays
 * (F-WR-064); a name of a 0x40 record updates every copy.
 *
 * An existing 3.14 reference stays one at any size: its clusters are
 * written over (in place, or copy on write with integrity), cut to the
 * new size, its 0xB0 row and table row take the new sizes and table.
 *
 * Return: 0; with the transaction untouched: -EINVAL, -ENOENT, -EFBIG
 * above 131,072 bytes on 3.4 and 3.7, -EOPNOTSUPP for what is not built
 * (a directory, the rewrite of a stream while the archive bit is clear, a
 * reference's clusters while the volume shares some, a reparse point or
 * extended attributes), -REFS_EFSCORRUPTED; after the first change any
 * error, with the transaction failed.
 */
int refs_wns_stream_write(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 dir_id, const u8 *name, u16 units,
			  const u8 *sname, u16 sunits, const u8 *data,
			  u32 size, u64 time)
{
	if (size == U32_MAX)
		return -EFBIG;
	return stream_op(tx, ns, dir_id, name, units, sname, sunits, data,
			 size, time);
}

/**
 * refs_wns_stream_delete() - delete a resident named stream (035 T027)
 * @tx: the transaction
 * @ns: upcase table
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @sname: the stream's name, UTF-16LE
 * @sunits: its length
 * @time: the operation time
 *
 * Every row of the stream goes, for a 3.14 reference also its 0x200 pair,
 * and its clusters go back (F-WR-045, F-WR-035); only the change time is
 * set (F-WR-063, F-WR-056); the file's size stays (F-WR-064); +0x74 keeps
 * the last ID given (IDs are not reused, F-WR-064).
 *
 * Return: 0; with the transaction untouched: -ENOENT for no such stream,
 * -EOPNOTSUPP (a directory, a multi-level stream table, clusters to free
 * while the volume shares some), the errors of refs_wns_stream_write();
 * after the first change any error, with the transaction failed.
 */
int refs_wns_stream_delete(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			   u64 dir_id, const u8 *name, u16 units,
			   const u8 *sname, u16 sunits, u64 time)
{
	return stream_op(tx, ns, dir_id, name, units, sname, sunits, NULL,
			 U32_MAX, time);
}

/*
 * The unnamed data, the record side (035 T016 with 034): 035's write paths
 * change the clusters and the extent map; the record gets the new stream
 * table (one embedded level, refs_wres_table()) or the resident value on
 * 3.14, its size, allocated size, times and archive bit, and every copy.
 */
#define WN_RES_MAX	2048	/* the bytes a 3.14 resident value holds + 1 */

struct wn_dfind {
	u32 n;
	bool bad;
	u8 *keys[2];
	u16 klen[2];
	bool table[2];		/* the row whose value is the stream table */
	bool exact;		/* the first row's value: allocated = size */
	u8 *tval;		/* that table's value, as stored */
	u32 tvlen;
	u16 tklen;		/* its row's key length (F-WR-114 part 2) */
};

static int dfind_cb(void *ctx, const struct refs_row *row)
{
	struct wn_dfind *f = ctx;
	const u8 *lk = row->key + WN_PREFIX;

	if (rec_row_type(row) != 0x80)
		return 0;
	if (f->n >= 2) {
		f->bad = true;
		return REFS_ITER_STOP;
	}
	f->keys[f->n] = refs_alloc(row->key_len);
	if (!f->keys[f->n]) {
		f->bad = true;
		return -ENOMEM;
	}
	memcpy(f->keys[f->n], row->key, row->key_len);
	f->klen[f->n] = row->key_len;
	if (!f->n)
		f->exact = refs_wres_value_exact(row->val, row->val_len);
	/* 3.4: the one simple-key row; 3.7, 3.14: element (0x1000, 8, 0) */
	f->table[f->n] = refs_le16(lk) == 0x80 ||
			 (row->key_len == WN_PREFIX + 32 &&
			  refs_le64(lk + 8) == 0x1000);
	if (f->table[f->n] && !f->tval) {
		f->tval = refs_alloc(row->val_len ? row->val_len : 1);
		if (!f->tval) {
			f->bad = true;
			return -ENOMEM;
		}
		memcpy(f->tval, row->val, row->val_len);
		f->tvlen = row->val_len;
		f->tklen = row->key_len;
	}
	f->n++;
	return 0;
}

/* Everything a data operation needs, off the stack */
struct wn_dop {
	struct wn_del *c;
	struct wn_link *l;
	struct wn_dfind f;
	struct wn_redit re[4];
	struct refs_row rows[2];
	struct refs_recval rv;
	struct refs_stream *s;
	struct refs_stream_info info;
	struct refs_wext_map m;
	struct refs_wext_map om;	/* the map as loaded, for refs_wext_store() */
	bool loaded, om_loaded, ml;
	u32 tlen;		/* the stream table in @tbl (non-resident data) */
	u8 res[WN_RES_MAX + 0x40];
	u8 rbuf[WN_RES_MAX + 0x80];
	u8 key34[WN_PREFIX + 16];
	u8 tbl[REFS_WREC_MAX];
	u8 sbuf[256];
};

/*
 * The stream table edited as a tree: the stored table value as the
 * embedded root, refs_wext_store() writes the changed runs (its pages
 * through the transaction with @holder's ID, F-REC-008), the summary is
 * put into the new root; the value goes to @o->tbl
 */
static int table_tree(struct refs_wtx *tx, u64 holder, struct wn_dop *o,
		      u64 size, bool sparse, u32 *tlen)
{
	const struct refs_wpolicy *pol;
	struct refs_wtree_tx ctx;
	struct refs_wtree *wt;
	struct refs_tree t = {};
	int ret = refs_wpolicy_get(tx->pc->v->minor, &pol);

	if (ret)
		return ret;
	wt = refs_zalloc(sizeof(*wt));
	if (!wt)
		return -ENOMEM;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = o->f.tval;
	t.emb_len = o->f.tvlen;
	t.cmp = refs_cmp_extent_key;
	t.compact = true;
	ret = refs_wtree_open(wt, &t, pol);
	if (ret)
		goto out;
	refs_wtree_emb_key(wt, o->f.tklen);
	ret = refs_wtree_attach(wt, &ctx, tx);
	if (!ret)
		ret = refs_wext_store(wt, &o->om, &o->m);
	/*
	 * Runs equal in both maps (an overwrite in place, a size change
	 * inside the allocated clusters) edit no row: the root stays the
	 * stored value. An edit below the root rewrites the path up to it
	 * (copy on write), so a root that did not change names no page of
	 * this transaction (rec_clean_any() saw none at the start).
	 */
	if (!ret && !wt->emb && !wt->root_changed) {
		if (o->f.tvlen > sizeof(o->tbl))
			ret = -EIO;
		else
			memcpy(o->tbl, o->f.tval, o->f.tvlen);
		*tlen = o->f.tvlen;
	} else if (!ret && (!wt->emb || wt->emb_len > sizeof(o->tbl))) {
		ret = -EIO;
	} else if (!ret) {
		memcpy(o->tbl, wt->emb, wt->emb_len);
		*tlen = wt->emb_len;
	}
	if (!ret)
		ret = refs_wres_table_summary(tx->pc->v, &o->m, size, sparse,
					      o->tbl, *tlen);
	refs_wtree_close(wt);
out:
	refs_free(wt);
	return ret;
}

/*
 * The leaf page of a multi-level record, changed in this transaction, that
 * holds the row @key: a walk of the record's dirty pages from its root
 * (depth bounded); the updated row is in a dirty page
 */
static int rec_dirty_leaf(struct refs_wtx *tx, u64 holder,
			  const struct refs_pageref *ref, const u8 *key,
			  u16 klen, u32 depth, struct refs_pageref *leaf,
			  const struct refs_wrow **row)
{
	const struct refs_wnode *n = refs_wtx_peek(tx, holder, ref);
	u32 cpp = tx->pc->v->clusters_per_page, i;
	int ret;

	if (!n || depth > REFS_MAX_DEPTH)
		return -ENOENT;
	for (i = 0; i < n->nrows; i++) {
		const struct refs_wrow *r = &n->rows[i];
		struct refs_pageref child;

		if (!n->level) {
			if (r->key_len == klen && !memcmp(r->key, key, klen)) {
				*leaf = *ref;
				*row = r;
				return 0;
			}
			continue;
		}
		if (r->val_len < REFS_REF_ROW_SIZE ||
		    refs_pageref_parse(r->val, r->val_len, REFS_REF_ROW_SIZE, cpp,
				       &child))
			continue;
		ret = rec_dirty_leaf(tx, holder, &child, key, klen, depth + 1,
				     leaf, row);
		if (ret != -ENOENT)
			return ret;
	}
	return -ENOENT;
}

/*
 * table_slots() for a record that is itself multi-level: the data row is
 * in one of the record's (dirty) pages; the references in its value are
 * patched into that page's row at the commit
 */
static int table_slots_ml(struct refs_wtx *tx, u64 holder, const u8 *rec,
			  u32 rlen, struct wn_dop *o, const struct refs_iroot *ir)
{
	u32 ih = REFS_REC_IHDR_OFF, kidx, n, i, cpp = tx->pc->v->clusters_per_page;
	u32 tih = ir->ihdr_off, tkidx, tn;
	const struct refs_wrow *row = NULL;
	struct refs_pageref leaf;
	int ret = -ENOENT;

	kidx = ih + refs_le32(rec + ih + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(rec + ih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; i < n && ret == -ENOENT; i++) {
		struct refs_pageref child;
		u32 ro, vo;

		if (kidx + 4 * i + 4 > rlen)
			return -EIO;
		ro = ih + refs_le16(rec + kidx + 4 * i);
		if (ro + REFS_ROW_VAL_OFF_OFF + 2 > rlen)
			return -EIO;
		vo = ro + refs_le16(rec + ro + REFS_ROW_VAL_OFF_OFF);
		if (vo + REFS_REF_ROW_SIZE > rlen ||
		    refs_pageref_parse(rec + vo, REFS_REF_ROW_SIZE,
				       REFS_REF_ROW_SIZE, cpp, &child))
			return -EIO;
		ret = rec_dirty_leaf(tx, holder, &child, o->rows[0].key,
				     o->rows[0].key_len, 1, &leaf, &row);
	}
	if (ret)
		return ret == -ENOENT ? -EIO : ret;
	if (row->val_len != o->tlen || memcmp(row->val, o->tbl, o->tlen))
		return -EIO;
	tkidx = tih + refs_le32(o->tbl + tih + REFS_IHDR_KIDX_START_OFF);
	tn = refs_le32(o->tbl + tih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0, ret = 0; !ret && i < tn; i++) {
		struct refs_pageref ref;
		u32 ro, vo;

		ro = tih + refs_le16(o->tbl + tkidx + 4 * i);
		vo = ro + refs_le16(o->tbl + ro + REFS_ROW_VAL_OFF_OFF);
		if (vo + REFS_REF_ROW_SIZE > o->tlen)
			return -EIO;
		ret = refs_pageref_parse(o->tbl + vo, REFS_REF_ROW_SIZE,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (ret || !refs_wtx_peek(tx, holder, &ref))
			continue;
		ret = refs_wtx_slot(tx, holder, &leaf, row->key, row->key_len, vo,
				    &ref, false);
	}
	return ret;
}

/*
 * A stream table that grew into pages (table_tree()) sits as the value of
 * the data row inside the record stored under @key in @dir_id: each of
 * its root's rows names a page of this transaction, whose digest the
 * commit patches into the directory row (refs_wtx_slot(), at the offset
 * of the reference inside the record). A record that is itself
 * multi-level holds the data row in one of its pages: not supported yet.
 */
static int table_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *key, u16 klen, const u8 *rec,
		       u32 rlen, struct wn_dop *o)
{
	u32 ih = REFS_REC_IHDR_OFF, kidx, n, i, tbase = 0;
	u32 tih, tkidx, tn, cpp = tx->pc->v->clusters_per_page;
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_iroot ir;
	u32 depth;
	bool found;
	int ret;

	if (!o->tlen || refs_iroot_parse(o->tbl, o->tlen, &ir) ||
	    !o->tbl[ir.ihdr_off + REFS_IHDR_LEVEL_OFF])
		return 0;
	if (rec[ih + REFS_IHDR_LEVEL_OFF])
		return table_slots_ml(tx, o->rv.holder, rec, rlen, o, &ir);
	/* the data row in the record: its value is the table */
	kidx = ih + refs_le32(rec + ih + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(rec + ih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; i < n && !tbase; i++) {
		u32 ro, ko, vo, kl;

		if (kidx + 4 * i + 4 > rlen)
			return -EIO;
		ro = ih + refs_le16(rec + kidx + 4 * i);
		if (ro + REFS_ROW_VAL_OFF_OFF + 6 > rlen)
			return -EIO;
		ko = ro + refs_le16(rec + ro + REFS_ROW_KEY_OFF_OFF);
		kl = refs_le16(rec + ro + REFS_ROW_KEY_OFF_OFF + 2);
		vo = ro + refs_le16(rec + ro + REFS_ROW_VAL_OFF_OFF);
		if (ko + kl > rlen || vo > rlen)
			return -EIO;
		/* the row stored with the table: its key */
		if (kl == o->rows[0].key_len &&
		    !memcmp(rec + ko, o->rows[0].key, kl))
			tbase = vo;
	}
	if (!tbase)
		return -EIO;
	ret = dir_root(tx, dir_id, &root);
	if (ret)
		return ret;
	dir_tbl(&tbl, dir_id, refs_ns_key_cmp, ns->upcase);
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, &tbl, &root, key, klen, steps, REFS_MAX_DEPTH,
			    &depth, &found);
	if (!ret && !found)
		ret = -EIO;
	tih = ir.ihdr_off;
	tkidx = tih + refs_le32(o->tbl + tih + REFS_IHDR_KIDX_START_OFF);
	tn = refs_le32(o->tbl + tih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; !ret && i < tn; i++) {
		struct refs_pageref ref;
		u32 ro, vo;

		ro = tih + refs_le16(o->tbl + tkidx + 4 * i);
		vo = ro + refs_le16(o->tbl + ro + REFS_ROW_VAL_OFF_OFF);
		if (vo + REFS_REF_ROW_SIZE > o->tlen ||
		    tbase + vo + REFS_REF_ROW_SIZE > rlen) {
			ret = -EIO;
			break;
		}
		ret = refs_pageref_parse(o->tbl + vo, REFS_REF_ROW_SIZE,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (ret || !refs_wtx_peek(tx, o->rv.holder, &ref))
			continue;
		ret = refs_wtx_slot(tx, dir_id, &steps[depth - 1].ref, key, klen,
				    tbase + vo, &ref, false);
	}
	refs_free(steps);
	return ret;
}

/*
 * A 3.7 volume upgraded to 3.14 holds 0x1E0 records whose data stream
 * table kept 3.7's schema 0x1A0: Windows converts the record and leaves
 * the table (F-REC-083, F-REC-007, F-WR-129 "From 3.7 to 3.14"), and so
 * does refs_wconv_record(). How Windows changes such a table on 3.14 is
 * not stated, so the writer never writes one: a change that rebuilds the
 * table as one level writes it in the volume's form (refs_wres_table():
 * 0x200, the 3.7 summary form, F-REC-005, F-WR-095), and one that edits
 * the stored table as a tree first takes it into that form the way
 * F-WR-129 takes a 3.4 table to 3.14 once its summary is in the 3.7 form:
 * the two schema words 0x200, the rest of the root as it was
 * (table37_to_314()). A table that is already multi-level is refused
 * (-EOPNOTSUPP, logged) before any change: F-WR-129 covers no multi-level
 * stream table in an old form.
 */
#define WN_IR_SCHEMA2		0x10	/* the second schema word, F-WR-129 */

static bool table37(const struct refs_vbr *v, const struct wn_dop *o)
{
	return v->minor == 14 && o->f.tval && o->f.tvlen >= WN_IR_SCHEMA2 + 4 &&
	       refs_le32(o->f.tval + REFS_IROOT_SCHEMA_OFF) ==
	       REFS_SCHEMA_STREAM_1A0;
}

static int table37_ok(const struct refs_vbr *v, const struct wn_dop *o)
{
	if (!o->ml || !table37(v, o))
		return 0;
	refs_log_ratelimited(REFS_LOG_WARN,
			     "refs: write refused: an older-form record with %s",
			     "a multi-level 3.7-form stream table");
	return -EOPNOTSUPP;
}

static void table37_to_314(const struct refs_vbr *v, struct wn_dop *o)
{
	if (!table37(v, o))
		return;
	refs_put_le32(o->f.tval + REFS_IROOT_SCHEMA_OFF, REFS_SCHEMA_STREAM_200);
	refs_put_le32(o->f.tval + WN_IR_SCHEMA2, REFS_SCHEMA_STREAM_200);
}

/*
 * The map @m as a change leaves it, as far as it does not depend on where
 * new clusters go (table_fits()): a plain write turns unwritten clusters
 * into written ones in place (refs_wdata_write(), F-WR-058; neighbours
 * merge as refs_wext_replace() merges them) and writes written ones in
 * place; *@extra gets the most runs the rest adds when new clusters come
 * in one piece: one for a hole inside the file, one for a write past the
 * allocated end (two when it leaves a gap), one for an extend; with
 * integrity every cluster written may be a run of its own.
 */
static int runs_after(struct refs_wext_map *m, u32 cs, bool integ,
		      const u8 *data, u64 off, u32 len, bool grows, u32 *extra)
{
	u64 v0 = off / cs, v1 = (off + len + cs - 1) / cs, end = 0, at;
	u32 i;
	int ret = 0;

	*extra = 0;
	if (!data) {
		*extra = grows ? 1 : 0;
		return 0;
	}
	if (integ) {
		*extra = len / cs < 14 ? 2 + (len + cs - 1) / cs : 16;
		return 0;
	}
	if (m->n)
		end = m->r[m->n - 1].vcn + m->r[m->n - 1].n;
	for (at = v0; !ret && at < v1 && at < end;) {
		struct refs_wext e = {};

		for (i = 0; i < m->n; i++)
			if (m->r[i].vcn + m->r[i].n > at)
				break;
		if (i == m->n || m->r[i].vcn > at) {
			/* a hole: new clusters */
			(*extra)++;
			at = i == m->n ? end : m->r[i].vcn;
			continue;
		}
		e = m->r[i];
		e.dig = NULL;
		e.n = (u32)((e.vcn + e.n < v1 ? e.vcn + e.n : v1) - at);
		e.vlcn += at - e.vcn;
		e.vcn = at;
		at += e.n;
		if (e.flags == REFS_WEXT_UNWRITTEN) {
			e.flags = REFS_WEXT_WRITTEN;
			ret = refs_wext_replace(m, e.vcn, e.n, &e, 1, NULL, NULL);
		} else if (e.flags != REFS_WEXT_WRITTEN) {
			*extra += 2;
		}
	}
	if (v1 > end)
		*extra += v0 > end ? 2 : 1;
	return ret;
}

/*
 * rec_fits() for a 3.14 stream table embedded in the record (one level):
 * the change may add runs to it, and the record grows by their rows. The
 * table is built from the map as runs_after() leaves it, with its extra
 * runs added as runs of one cluster each (a run's row has a fixed
 * length), and tried: a write whose new clusters come in more pieces
 * than that may still fail after the first change, one whose new
 * clusters merge with a neighbour is refused although it would fit.
 * Fuzz seed 60082 on 3.14: a write to a file whose record was near its
 * limit.
 */
static int table_fits(struct refs_wtx *tx, u64 holder, const u8 *rec,
		      u32 rlen, u16 rklen, struct wn_dop *o, u64 size,
		      bool integ, const u8 *data, u64 off, u32 len)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wext_map m;
	struct wn_redit re[2] = {};
	struct refs_row rows[2] = {};
	u64 end = 0, last;
	u32 tlen = 0, i, k, extra = 0;
	u8 *dig = NULL;
	int ret;

	if (v->minor != 14 || o->ml || o->info.resident || o->f.n > 2)
		return 0;
	for (k = 0; k < o->f.n && !o->f.table[k]; k++)
		;
	if (k == o->f.n)
		return 0;
	ret = refs_wext_clone(&m, &o->m);
	if (ret)
		return ret;
	ret = runs_after(&m, v->cluster_size, integ, data, off, len,
			 size > o->info.size, &extra);
	if (!ret && !extra && m.n <= o->m.n) {
		/* no more runs: the record does not grow */
		refs_wext_free(&m);
		return 0;
	}
	if (m.n)
		end = m.r[m.n - 1].vcn + m.r[m.n - 1].n;
	if (data && off + len > end * v->cluster_size)
		end = (off + len + v->cluster_size - 1) / v->cluster_size;
	if (!ret && integ) {
		dig = refs_zalloc(m.g.units_per_cluster * m.g.dsize + 8);
		if (!dig)
			ret = -ENOMEM;
	}
	/* apart from each other in both spaces: no two merge */
	for (i = 0; !ret && i < extra; i++) {
		struct refs_wext e = {
			.vcn = end + 1 + 2 * i, .vlcn = 1 + 4 * i, .n = 1,
			.flags = integ ? m.g.csum_flag : REFS_WEXT_WRITTEN,
			.dig = dig,
		};

		ret = refs_wext_add(&m, &e);
	}
	last = (end + 2 + 2 * extra) * v->cluster_size;
	if (!ret)
		ret = refs_wres_table(v, &m, size > last ? size : last, integ,
				      o->info.sparse, o->tbl, sizeof(o->tbl),
				      &tlen);
	refs_wext_free(&m);
	refs_free(dig);
	/* a table past one level becomes a tree: not this check */
	if (ret == -E2BIG)
		return 0;
	if (!ret)
		ret = refs_wres_data_set(o->tbl, tlen, rows, o->sbuf,
					 sizeof(o->sbuf));
	if (ret)
		return ret;
	re[0].row = (struct refs_row){ .key = o->f.keys[k],
				       .key_len = o->f.klen[k] };
	re[1].row = rows[1];
	return rec_fits(tx, holder, rec, rlen, rklen, re, 2);
}

/*
 * @data with @len at @off (a write), or the size @size (@data NULL: a
 * SetLength, up or down) for the file @name; see refs_wns_write(). @jrn:
 * the 3.1/3.2 change journal's stream gets @size written clusters from
 * VCN 0 (refs_wns_journal_written()), nothing else of the record changes
 */
static int data_op(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 off,
		   const u8 *data, u32 len, u64 size, u64 time, bool jrn)
{
	const struct refs_wdata_policy *dp;
	const struct refs_wns_policy *pol;
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wdata_ctx c = {};
	struct refs_wext_geom g;
	struct refs_tree_info ti;
	struct wn_dop *o;
	bool file40, integ, exact = true, shared = false, same = false;
	u64 holder, number = 0, attr, nsize, alloc = 0;
	u8 *rec, *nrec = NULL;
	u32 rlen, nrlen = 0, ne = 0, i, tlen = 0;
	u16 rklen;
	int ret;

	if (!tx || !ns || !name || (data && !len))
		return -EINVAL;
	if (data && off > U64_MAX - len)
		return -EFBIG;
	ret = refs_wns_policy_vbr(v, &pol);
	if (!ret)
		ret = refs_wdata_policy_get(v->minor, &dp);
	if (!ret)
		ret = refs_wext_geom_ck(v, tx->base.flags, &g);
	if (ret)
		return ret;
	if (!ns->vol)
		return -EOPNOTSUPP;
	ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	o->c = refs_zalloc(sizeof(*o->c));
	ret = o->c ? entry_find(tx, ns, dir_id, name, units, o->c) : -ENOMEM;
	if (ret)
		goto out;
	file40 = refs_le16(o->c->src.key + 2) != REFS_WDIR_SUB_RECORD;
	if (file40) {
		ret = -EISDIR;
		if (o->c->src.vlen < 0x48 || !refs_le64(o->c->src.val))
			goto out;
		ret = -REFS_EFSCORRUPTED;
		if (refs_wver_rf34(v->minor))
			goto out;
		o->l = refs_zalloc(sizeof(*o->l));
		ret = o->l ? link_load(tx, ns, dir_id, &o->c->src, o->l, &holder,
				       &number) : -ENOMEM;
		if (ret)
			goto out;
		rec = o->l->rec;
		rlen = o->l->rlen;
		rklen = o->l->r40.klen;
	} else {
		holder = dir_id;
		rec = o->c->src.val;
		rlen = o->c->src.vlen;
		rklen = o->c->src.klen;
		ret = entry_gate(tx, dir_id, rec, rlen, false, 0);
		if (ret)
			goto out;
	}
	{
		u16 low = 0;

		ret = rec_keys_known(tx, holder, rec, rlen, &low);
	}
	if (!ret)
		ret = refs_wrec_get_si(rec, rlen, REFS_WREC_F_ATTR, &attr);
	if (ret)
		goto out;
	integ = attr & REFS_WREC_ATTR_INTEGRITY;
	/*
	 * A data table whose pages changed earlier in this transaction (the
	 * reader would read them from the device with provisional
	 * references: a sparse 3.4 file extended, then written twice in one
	 * transaction) was refused with -EAGAIN by rec_keys_known() above
	 */
	/* the data as the reader sees it in this value */
	o->rv.val = rec;
	o->rv.len = rlen;
	o->rv.holder = holder;
	ret = refs_record_parse(rec, rlen, REFS_REC_FILE, &o->rv.rec);
	if (!ret)
		ret = refs_stream_open_rec(ns->vol, &o->rv, REFS_S_DATA_RAW, NULL,
					   0, &o->s);
	if (ret)
		goto out;
	refs_stream_stat(o->s, &o->info);
	ret = -EOPNOTSUPP;	/* stream snapshots: 2.4 */
	if (o->info.layers > 1)
		goto out;
	refs_wext_init(&o->m, &g);
	o->loaded = true;
	if (!o->info.resident) {
		ret = refs_stream_rows_info(o->s, data_ext_row, &o->m, &ti);
		if (ret)
			goto out;
		/* a multi-level table stays a tree (table_tree()) */
		o->ml = ti.root_level;
	}
	/* a cluster written in place may be shared (F-WR-046): not looked up */
	if (o->m.n) {
		struct refs_wtx_tbl tbl;
		struct refs_tree t;

		ret = base_tree(tx, WN_ROOT_BLOCKREF, &tbl, &t);
		if (!ret)
			ret = refs_tree_iter(&t, any_row_cb, &shared, NULL);
		if (ret > 0)
			ret = 0;
		if (!ret && shared)
			ret = -EOPNOTSUPP;
		if (ret)
			goto out;
	}
	nsize = data ? (off + len > o->info.size ? off + len : o->info.size) :
		size;
	o->f.n = 0;
	{
		struct refs_tree t = {};

		t.pc = tx->pc;
		t.cmap = tx->cmap;
		t.table_id = holder;
		t.emb = rec;
		t.emb_len = rlen;
		ret = refs_tree_iter(&t, dfind_cb, &o->f, NULL);
		if (ret > 0)
			ret = 0;
		if (!ret && o->f.bad)
			ret = -EOPNOTSUPP;
		/* a multi-level table read through the reader: rec_clean() */
		if (!ret && o->ml)
			ret = o->f.tval ? rec_clean_any(tx, holder, o->f.tval,
							o->f.tvlen) : -EIO;
		if (!ret)
			ret = table37_ok(v, o);
		if (ret)
			goto out;
	}
	c.dev = tx->pc->dev;
	c.v = v;
	c.cmap = tx->cmap;
	c.al = tx->al;
	c.al_ctx = tx->al_ctx;
	c.m = &o->m;
	c.size = o->info.size;
	c.sparse = o->info.sparse;
	c.integrity = integ;
	if (jrn && (o->info.resident || o->ml)) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	if (o->info.resident &&
	    refs_wres_stays_resident(v, false, integ, false, nsize)) {
		/* 3.14 resident data stays resident: the new value */
		u32 done = 0;

		ret = -REFS_EFSCORRUPTED;
		if (o->info.size > WN_RES_MAX - 1 || o->f.n != 1)
			goto out;
		memset(o->res, 0, sizeof(o->res));
		ret = o->info.size ? refs_stream_read(o->s, 0, o->res,
						      (u32)o->info.size,
						      &done) : 0;
		if (ret)
			goto out;
		if (data)
			memcpy(o->res + off, data, len);
		/*
		 * F-REC-049: a value created by one write is rounded up to 8,
		 * a size change makes it exact, an overwrite keeps its form
		 */
		if (data && !o->info.size)
			exact = false;
		else if (nsize == o->info.size)
			exact = o->f.exact;
		ret = 0;
	}
	if (ret)
		goto out;
	/*
	 * 3.14 resident data that stays resident: its new row, built before
	 * any change, and the record must hold it (rec_fits())
	 */
	if (o->info.resident &&
	    refs_wres_stays_resident(v, false, integ, false, nsize)) {
		ret = refs_wres_data_row(v, o->res, (u32)nsize, exact, &o->rows[0],
					 o->rbuf, sizeof(o->rbuf));
		if (!ret) {
			alloc = refs_le64(o->rows[0].val + 0x18);
			o->re[ne++].row = (struct refs_row){
				.key = o->f.keys[0], .key_len = o->f.klen[0] };
			o->re[ne++].row = o->rows[0];
			ret = rec_fits(tx, holder, rec, rlen, rklen, o->re, ne);
		}
		if (ret)
			goto out;
	} else if (!o->info.resident && v->minor == 14) {
		ret = table_fits(tx, holder, rec, rlen, rklen, o, nsize, integ,
				 data, off, len);
		if (ret)
			goto out;
	}
	/*
	 * The journal (036): "Data overwrite" for bytes below the old size,
	 * "Data extend" for bytes past it, both at once 0x3 (F-WR-060,
	 * F-USN-008); SetLength down "Data truncation", up "Data extend"
	 * (F-USN-008 Q-103 part 8 (1), F-WR-060). The attributes as after the
	 * change (the archive bit, F-WR-063). A write that starts past the
	 * end is only "Data extend" (F-USN-010); a SetLength to the same size
	 * writes no record (F-USN-010); a file kept as a 0x40 record is named
	 * as usn_link_ent() says (F-USN-010).
	 */
	if (ns->usn && !jrn) {
		struct refs_wusn_ent ent;
		u32 r = 0;

		if (data) {
			if (off < o->info.size)
				r |= REFS_USN_DATA_OVERWRITE;
			if (off + len > o->info.size)
				r |= REFS_USN_DATA_EXTEND;
		} else if (nsize > o->info.size) {
			r = REFS_USN_DATA_EXTEND;
		} else if (nsize < o->info.size) {
			r = REFS_USN_DATA_TRUNC;
		}
		if (!r)
			ret = 0;
		else if (file40)
			ret = usn_link_ent(o->l, number, holder, rec, rlen, time,
					   &ent);
		else
			ret = usn_ent(dir_id, o->c->src.key + 4,
				      (o->c->src.klen - 4) / 2, rec, rlen, time,
				      &ent);
		ent.attributes = (u32)(attr | REFS_WREC_ATTR_ARCHIVE) &
				 WN_USN_ATTR_MASK;
		if (!ret && r)
			ret = usn_rec_op(ns, &ent, NULL, 0, r);
		if (ret)
			goto out;
		same = !r;
	}
	/* from here on 035 writes clusters: an error fails the transaction */
	if (o->info.resident &&
	    refs_wres_stays_resident(v, false, integ, false, nsize)) {
		/* its rows are in o->re already */
	} else if (o->info.resident) {
		/* the conversion (F-WR-057, F-WR-053): the bytes so far, then */
		u32 done = 0, have = (u32)o->info.size;
		u8 *buf = refs_zalloc(WN_RES_MAX + (data ? len : 0) + 8);
		u64 wend;

		ret = -ENOMEM;
		if (!buf)
			goto fail;
		ret = have ? refs_stream_read(o->s, 0, buf, have, &done) : 0;
		wend = have;
		if (!ret && data && off <= have) {
			memcpy(buf + off, data, len);
			wend = off + len > have ? off + len : have;
		}
		if (!ret && !data && nsize < have)
			wend = nsize;
		c.size = 0;
		/* the bytes kept, then a write past them, or a SetLength up */
		if (!ret && wend)
			ret = refs_wres_convert(&c, buf, (u32)wend,
						!data && nsize > wend ? nsize :
						wend, o->tbl, sizeof(o->tbl),
						&tlen);
		else if (!ret && !data && nsize)
			ret = refs_wdata_extend(&c, nsize);
		refs_free(buf);
		if (!ret && data && off > have)
			ret = refs_wdata_write(&c, off, data, len);
		if (!ret && c.size != nsize)
			ret = -EIO;
		if (!ret)
			ret = refs_wres_table(v, &o->m, c.size, integ, c.sparse,
					      o->tbl, sizeof(o->tbl), &tlen);
		if (!ret)
			ret = refs_wres_data_set(o->tbl, tlen, o->rows, o->sbuf,
						 sizeof(o->sbuf));
		o->re[ne++].row = (struct refs_row){ .key = o->f.keys[0],
						     .key_len = o->f.klen[0] };
		o->re[ne++].row = o->rows[0];
		o->re[ne++].row = o->rows[1];
	} else {
		ret = refs_wext_clone(&o->om, &o->m);
		o->om_loaded = !ret;
		if (!ret && jrn)
			ret = refs_wusn_split31(&o->m, size);
		else if (!ret && data)
			ret = refs_wdata_write(&c, off, data, len);
		else if (!ret && size > c.size)
			ret = refs_wdata_extend(&c, size);
		else if (!ret && size < c.size)
			ret = refs_wdata_truncate(&c, size);
		if (!ret && !o->ml)
			ret = refs_wres_table(v, &o->m, c.size, integ, c.sparse,
					      o->tbl, sizeof(o->tbl), &tlen);
		/*
		 * the runs no longer fit one embedded level, or the table has
		 * pages already: the table is edited as a tree (032,
		 * refs_wext_store()), its root grows into pages (3.4, 3.7) or
		 * in place (3.14, up to 032's limit)
		 */
		if (((!ret && o->ml) || ret == -E2BIG) && o->f.tval) {
			table37_to_314(v, o);
			ret = table_tree(tx, holder, o, c.size, c.sparse, &tlen);
		}
		o->tlen = tlen;
		for (i = 0; !ret && i < o->f.n; i++)
			if (o->f.table[i])
				break;
		if (!ret && i == o->f.n)
			ret = -REFS_EFSCORRUPTED;
		if (!ret && refs_wver_rf34(v->minor)) {
			/*
			 * the one row: its key as stored, the prefix's total
			 * length the new table's (F-REC-028, F-STRM-007)
			 */
			ret = o->f.klen[i] <= sizeof(o->key34) ? 0 :
			      -REFS_EFSCORRUPTED;
			if (!ret) {
				memcpy(o->key34, o->f.keys[i], o->f.klen[i]);
				refs_put_le32(o->key34, tlen);
			}
			o->rows[0] = (struct refs_row){ .key = o->key34,
							.key_len = o->f.klen[i],
							.val = o->tbl,
							.val_len = tlen };
		} else if (!ret) {
			ret = refs_wres_data_set(o->tbl, tlen, o->rows + 0,
						 o->sbuf, sizeof(o->sbuf));
			o->rows[0] = o->rows[1];
		}
		if (!ret) {
			o->re[ne++].row = (struct refs_row){
				.key = o->f.keys[i], .key_len = o->f.klen[i] };
			o->re[ne++].row = o->rows[0];
		}
	}
	if (ret)
		goto fail;
	if (!o->info.resident || !refs_wres_stays_resident(v, false, integ,
							   false, nsize))
		for (i = 0, alloc = 0; i < o->m.n; i++)
			alloc += (u64)o->m.r[i].n * v->cluster_size;
	/*
	 * The record: size and allocated size (F-REC-017, F-REC-018: on a
	 * sparse file the bytes actually allocated, the mapped clusters),
	 * last write and change time (3.14 also last access, F-WR-028), the
	 * archive bit (F-WR-063)
	 */
	if (!jrn)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_SIZE, nsize);
	if (!ret && !jrn)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_ALLOC, alloc);
	if (!ret && !jrn)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_WTIME, time);
	if (!ret && !jrn)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_CHTIME, time);
	if (!ret && !jrn && dp->last_access_on_write)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_ATIME, time);
	if (!ret && !jrn)
		ret = refs_wrec_patch_si(rec, rlen, REFS_WREC_F_ATTR,
					 attr | REFS_WREC_ATTR_ARCHIVE);
	/* +0x40/+0x48: the record queued above (F-REC-019) */
	if (!ret && !same && !jrn)
		ret = usn_patch(ns, rec, rlen);
	/* 3.14: flag 0x8 marks a file with resident data (F-REC-015) */
	if (!ret && o->info.resident &&
	    !refs_wres_stays_resident(v, false, integ, false, nsize)) {
		u8 *fl = rec + REFS_WREC_SI0 + REFS_WREC_SI_FLAGS;

		refs_put_le32(fl, refs_le32(fl) & ~REFS_WREC_FLAG_RESIDENT);
	}
	if (!ret)
		ret = rec_edit(tx, holder, rec, rlen, rklen, o->re, ne, &nrec,
			       &nrlen);
	if (ret)
		goto fail;
	if (file40) {
		struct wn_link *l = o->l;

		ret = edit_open(tx, ns, holder, &l->ed);
		if (!ret)
			ret = refs_wtree_update(&l->ed.wt, l->rkey, sizeof(l->rkey),
						nrec, nrlen, l->r40.flags);
		if (!ret)
			ret = edit_close(&l->ed);
		l->nrec = nrec;
		l->nrlen = nrlen;
		nrec = NULL;
		if (!ret)
			ret = names_sync(tx, ns, pol, l, -1, number, holder);
		if (!ret)
			ret = rec_slots(tx, ns, holder, holder, l->rkey,
					sizeof(l->rkey), l->nrec, l->nrlen);
		if (!ret)
			ret = table_slots(tx, ns, holder, l->rkey, sizeof(l->rkey),
					  l->nrec, l->nrlen, o);
	} else {
		ret = edit_open(tx, ns, dir_id, &o->c->ed);
		if (!ret)
			ret = refs_wtree_update(&o->c->ed.wt, o->c->src.key,
						o->c->src.klen, nrec, nrlen,
						o->c->src.flags);
		if (!ret)
			ret = edit_close(&o->c->ed);
		if (!ret)
			ret = rec_slots(tx, ns, dir_id, dir_id, o->c->src.key,
					o->c->src.klen, nrec, nrlen);
		if (!ret)
			ret = table_slots(tx, ns, dir_id, o->c->src.key,
					  o->c->src.klen, nrec, nrlen, o);
	}
fail:
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(nrec);
	for (i = 0; i < o->f.n; i++)
		refs_free(o->f.keys[i]);
	refs_free(o->f.tval);
	if (o->s)
		refs_stream_close(o->s);
	if (o->loaded)
		refs_wext_free(&o->m);
	if (o->om_loaded)
		refs_wext_free(&o->om);
	if (o->l)
		link_free(o->l);
	if (o->c)
		del_free(o->c);
	refs_free(o);
	return ret;
}

/**
 * refs_wns_write() - write into a file's unnamed data (035 T010 to T014
 *	with the record side, T016)
 * @tx: the transaction
 * @ns: upcase table, the volume
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @off: where the bytes go
 * @data: the bytes
 * @len: their number (not 0)
 * @time: the operation time
 *
 * 035's write path places the bytes (in place for plain data, copy on
 * write for integrity files, F-WR-027 (3), F-WR-048); on 3.14 resident data
 * stays resident below 2,048 bytes in the form of F-REC-049 and converts
 * at 2,048 (F-WR-057; integrity files at their first byte, F-WR-053). The
 * record gets the new stream table or value, size, allocated size, last
 * write and change time (3.14 also last access, F-WR-028) and the archive
 * bit (F-WR-063); the folder's times stay (F-WR-063); every copy follows.
 *
 * Return: 0; with the transaction untouched: -ENOENT, -EISDIR, -EINVAL,
 * -EFBIG, -EOPNOTSUPP for what is not built (a multi-level stream table,
 * shared clusters on the volume, stream snapshots, a reparse point or
 * extended attributes, keys of other forms), -REFS_EFSCORRUPTED; after the
 * first change any error, with the transaction failed.
 */
int refs_wns_write(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 off,
		   const u8 *data, u32 len, u64 time)
{
	if (!data)
		return -EINVAL;
	return data_op(tx, ns, dir_id, name, units, off, data, len, 0, time,
		       false);
}

/**
 * refs_wns_setsize() - truncate or extend a file (SetLength; 035 T013,
 *	T014 with the record side, T016)
 * @tx: the transaction
 * @ns: upcase table, the volume
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @size: the new size
 * @time: the operation time
 *
 * An extend adds an unwritten range (F-WR-058), a truncate frees the
 * clusters past the end (F-WR-019); the record as refs_wns_write() says
 * (an extend and a truncate set the last write and change time and the
 * archive bit, F-WR-063).
 *
 * Return: as refs_wns_write().
 */
int refs_wns_setsize(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u64 size, u64 time)
{
	return data_op(tx, ns, dir_id, name, units, 0, NULL, 0, size, time,
		       false);
}

/**
 * refs_wns_journal_written() - the 3.1/3.2 change journal's stream gets
 *	@need written clusters from VCN 0 (F-WR-132 W-13)
 * @tx: the transaction
 * @ns: upcase table, the volume
 * @need: the written clusters (refs_wusn_written_need())
 *
 * Windows turns the clusters a commit's records reach from unwritten to
 * written by splitting the front off the unwritten run; the stream table
 * gets one written row from VCN 0 plus the unwritten rest
 * (refs_wusn_split31()). The record's sizes, times and attributes stay
 * (the file's size stays 0).
 *
 * Return: as refs_wns_write(); -EOPNOTSUPP for a stream of another form.
 */
int refs_wns_journal_written(struct refs_wtx *tx,
			     const struct refs_wns_ctx *ns, u64 need)
{
	static const char cj[] = "Change Journal";
	u8 uname[2 * (sizeof(cj) - 1)];
	u32 i;

	if (!tx || !refs_wver_rf31(tx->pc->v->minor))
		return -EOPNOTSUPP;
	for (i = 0; i < sizeof(cj) - 1; i++) {
		uname[2 * i] = (u8)cj[i];
		uname[2 * i + 1] = 0;
	}
	/* the journal file is in object 0x520 (F-USN-001) */
	return data_op(tx, ns, 0x520, uname, sizeof(cj) - 1, 0, NULL, 0,
		       need, 0, true);
}

/* Everything a file move needs, off the stack */
struct wn_fmove {
	struct wn_row idr;
	struct wn_row odir;
	struct wn_edit ed;
	struct refs_wdir_ref ref;
	u8 ikey[REFS_WDIR_ID_KEY_LEN];
	u8 okey[REFS_WDIR_ID_KEY_LEN];
	u8 rkey[REFS_WDIR_REC40_KEY_LEN];
	u8 nkey[REFS_WDIR_NAME_KEY_MAX];
	u8 fwd[REFS_WDIR_FWD_LEN];
	u8 ival[REFS_WDIR_NAMED_MAX];
	u8 rval[REFS_WDIR_REF_MAX];
	u8 obj[WN_OBJ_VAL_MAX];
	struct refs_row nrow;
	u8 nbuf[REFS_WREC_ROWBUF];
};

/*
 * The checks every file move and first link makes of the record (FR-022,
 * FR-028): no reparse point and no extended attributes (their reference
 * fields, F-NS-016 and F-NS-017, are stated for directories only), one
 * name. A multi-level record may stay where it is (3.7, 3.14: its child
 * pages keep the holding directory's ID, F-REC-008); a 3.4 move, which
 * takes the record to another directory, checks the level itself.
 */
/*
 * The per-entry gate (T015, FR-030, refs_wgate_entry()): a feature the
 * operation may not meet refuses it with one rate-limited log line naming
 * the feature (constitution II)
 */
static int entry_gate(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		      bool dir, unsigned int allow)
{
	const char *feat = NULL;
	int ret = rec_clean(tx, holder, rec, len);

	if (ret)
		return ret;
	ret = refs_wgate_entry(tx->pc, tx->cmap, holder, rec, len, dir, allow,
			       &feat);

	if (ret == -EOPNOTSUPP && feat)
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: the entry has %s",
				     feat);
	return ret;
}

static int fmove_rec_check(const u8 *rec, u32 len)
{
	u64 links;
	int ret;

	if (len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
	    refs_le32(rec) != REFS_REC_IHDR_OFF)
		return -REFS_EFSCORRUPTED;
	ret = refs_wrec_get_si(rec, len, REFS_WREC_F_LINKS, &links);
	if (ret)
		return ret;
	/* +0x50: the EA size on 3.14, part of the reparse tag on 3.4/3.7 */
	if (links != 1 ||
	    refs_le32(rec + REFS_WREC_SI0 + REFS_WREC_SI_REPARSE) ||
	    refs_le32(rec + REFS_WREC_SI0 + REFS_WREC_SI_EA))
		return -EOPNOTSUPP;
	return 0;
}

/*
 * A file moves on 3.7 and 3.14 (F-WR-026, F-WR-045 s5, F-NS-019): its
 * record stays in @from as a 0x40 row (key: the file number, @from), with
 * the change time set; the 0x20 row becomes the forwarding form (2, number,
 * @from); @to gets a sub-type 2 reference row naming (number, @from) with
 * the record's four times, sizes and attributes (F-NS-010 to F-NS-017);
 * both directories' times change (FR-006).
 */
static int move_file_40(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			const struct refs_wns_policy *pol, u64 from,
			struct wn_del *c, u64 to, const u8 *nname, u16 nunits,
			u64 time)
{
	struct wn_fmove *f = refs_zalloc(sizeof(*f));
	u64 number, v64;
	u8 *rec = NULL;
	u32 rlen = 0;
	u16 nkl, low = 0;
	int ret, i;

	if (!f)
		return -ENOMEM;
	/*
	 * The record in the hard-link form lists its names in 0x39 rows
	 * (F-WR-026, F-WR-055): the moved file's one name, under its new
	 * parent, goes in front of every other row (F-BTREE-070)
	 */
	ret = rec_keys_known(tx, from, c->src.val, c->src.vlen, &low);
	if (!ret && low && low <= 0x39)
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = id_row_check(tx, ns, from, &c->src, f->ikey, &f->idr);
	if (!ret)
		ret = refs_wrec_get_si(c->src.val, c->src.vlen,
				       REFS_WREC_F_NUMBER, &number);
	if (!ret)
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, nname, nunits, f->nkey,
					 &nkl);
	if (ret)
		goto out;
	f->ref.number = number;
	f->ref.dir = from;
	for (i = 0; i < 4; i++) {
		ret = refs_wrec_get_si(c->src.val, c->src.vlen,
				       REFS_WREC_F_CTIME + i, &f->ref.times[i]);
		if (ret)
			goto out;
	}
	ret = refs_wrec_get_si(c->src.val, c->src.vlen, REFS_WREC_F_ALLOC,
			       &f->ref.alloc);
	if (!ret)
		ret = refs_wrec_get_si(c->src.val, c->src.vlen, REFS_WREC_F_SIZE,
				       &f->ref.size);
	if (!ret)
		ret = refs_wrec_get_si(c->src.val, c->src.vlen, REFS_WREC_F_ATTR,
				       &v64);
	if (!ret) {
		f->ref.attr = (u32)v64;
		ret = refs_wdir_ref_val(pol->ref_row_len, &f->ref, f->rval);
	}
	if (ret)
		goto out;
	ret = refs_wrec_name_row(tx->pc->v->minor, to, nname, nunits, NULL,
				 &f->nrow, f->nbuf, sizeof(f->nbuf));
	/* the file keeps its ID (number, @from) as reference (F-USN-006) */
	if (!ret)
		ret = usn_rename_file(ns, from, &c->src, to, nname, nunits,
				      NULL, time);
	if (ret)
		goto out;
	refs_wdir_rec40_key(number, from, f->rkey);
	refs_wdir_id_fwd(REFS_WDIR_FWD_REC40, number, from, f->fwd);

	/* from here on an error fails the transaction */
	ret = rec_insert(tx, from, c->src.val, c->src.vlen, sizeof(f->rkey),
			 &f->nrow, &rec, &rlen);
	if (!ret)
		ret = edit_open(tx, ns, from, &f->ed);
	if (!ret)
		ret = refs_wtree_delete(&f->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = refs_wtree_insert(&f->ed.wt, f->rkey, sizeof(f->rkey),
					rec, rlen, c->src.flags);
	if (!ret)
		ret = refs_wtree_update(&f->ed.wt, f->ikey, sizeof(f->ikey),
					f->fwd, sizeof(f->fwd), f->idr.flags);
	if (!ret)
		ret = edit_close(&f->ed);
	if (!ret)
		ret = edit_open(tx, ns, to, &f->ed);
	if (!ret)
		ret = refs_wtree_insert(&f->ed.wt, f->nkey, nkl, f->rval,
					pol->ref_row_len, 0);
	if (!ret)
		ret = edit_close(&f->ed);
	if (!ret)
		ret = dir_times(tx, ns, from, time);
	if (!ret)
		ret = dir_times(tx, ns, to, time);
	/* after the last edit of @from: the row stays where it is now */
	if (!ret)
		ret = rec_slots(tx, ns, from, from, f->rkey, sizeof(f->rkey),
				rec, rlen);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(rec);
	row_free(&f->idr);
	refs_free(f);
	return ret;
}

/*
 * A 3.4 file move takes the record to another directory's table, and the
 * pages below it (a multi-level record's own pages and the pages of its
 * data stream table, at any depth) carry as table ID the directory whose
 * table holds the record's row (F-REC-008, Q-008): each is written again
 * with the new directory's ID, copy-on-write (F-WR-002, F-WR-023: a new
 * place, the old one freed), and the reference to it in the record or in
 * the page above names the new place. The record is clean in the
 * transaction (rec_clean()), so every page is read from the device.
 */
struct wn_retag {
	u64 from;
	u64 to;
	u32 schema;
	refs_key_cmp cmp;
	unsigned int flags;
	bool rec;
	u64 *pages;
};

/*
 * A 3.4 record row that holds the data's stream table: the unnamed data
 * row (simple key: u16 0x80, u16 0, two zero bytes; F-REC-078, F-REC-037);
 * 3.4 has no resident data (F-REC-055), its value is the table
 * (F-REC-056)
 */
static bool retag_table_row(const u8 *key, u16 klen)
{
	return klen == WN_PREFIX + 6 && refs_le16(key + WN_PREFIX) == 0x80 &&
	       !refs_le16(key + WN_PREFIX + 2) && !refs_le16(key + WN_PREFIX + 4);
}

/*
 * The references in the embedded root @val, stored at @base inside the
 * row @key of the dirty page @page of table @table_id, that name pages of
 * this transaction (table @holder) get their digest at the commit
 * (refs_wtx_slot(), as rec_slots() does)
 */
static int emb_slots(struct refs_wtx *tx, u64 table_id, u64 holder,
		     const struct refs_pageref *page, const u8 *key, u16 klen,
		     u32 base, const u8 *val, u32 len, unsigned int flags)
{
	u32 cpp = tx->pc->v->clusters_per_page, i;
	struct refs_page *pg = refs_zalloc(sizeof(*pg));
	int ret;

	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, val, len, holder, flags);
	for (i = 0; !ret && pg->level && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		ret = refs_pageref_parse(row.val, row.val_len,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (ret || !refs_wtx_peek(tx, holder, &ref))
			continue;
		ret = refs_wtx_slot(tx, table_id, page, key, klen,
				    base + (u32)(row.val - val), &ref, false);
	}
	refs_page_put(pg);
	return ret;
}

/*
 * emb_slots() for a 3.4 record @rec in row @key of @page: the record's
 * own root when it has pages, else the stream table in its data row
 */
static int rec_ref_slots(struct refs_wtx *tx, u64 table_id, u64 holder,
			 const struct refs_pageref *page, const u8 *key,
			 u16 klen, const u8 *rec, u32 len)
{
	struct refs_page *pg = refs_zalloc(sizeof(*pg));
	u32 i;
	int ret;

	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, rec, len, holder, 0);
	if (!ret && pg->level)
		ret = emb_slots(tx, table_id, holder, page, key, klen, 0, rec,
				len, 0);
	for (i = 0; !ret && !pg->level && i < pg->nrows; i++) {
		struct refs_row row;

		refs_page_row(pg, i, &row);
		if (retag_table_row(row.key, row.key_len))
			ret = emb_slots(tx, table_id, holder, page, key, klen,
					(u32)(row.val - rec), row.val,
					row.val_len, REFS_PAGE_COMPACT);
	}
	refs_page_put(pg);
	return ret;
}

static int retag_emb(struct refs_wtx *tx, u64 from, u64 to, u8 *val, u32 len,
		     bool rec, u64 *pages);

/*
 * The page @ref (level @level of the tree @rt) and every page below it
 * written again with @rt->to's ID; @out gets the new page's provisional
 * reference. A record's leaf takes the pages of the stream table in its
 * data row along (retag_emb()), whose references the commit patches into
 * the leaf's row.
 */
static int retag_page(struct refs_wtx *tx, const struct wn_retag *rt,
		      const struct refs_pageref *ref, u32 level, u32 depth,
		      struct refs_pageref *out)
{
	u32 cpp = tx->pc->v->clusters_per_page, i;
	const struct refs_wnode *dn;
	struct refs_wnode *n;
	struct refs_page *pg;
	bool tables = false;
	int ret;

	if (depth >= REFS_MAX_DEPTH ||
	    ++*rt->pages > tx->pc->v->clusters / cpp)
		return -REFS_EFSCORRUPTED;
	if (refs_wtx_peek(tx, rt->from, ref))
		return -EIO;	/* rec_clean() saw none */
	n = refs_zalloc(sizeof(*n));
	if (!n)
		return -ENOMEM;
	ret = refs_page_read(tx->pc, tx->cmap, ref, rt->from, rt->flags, &pg);
	if (!ret) {
		if (pg->level != level)
			ret = -REFS_EFSCORRUPTED;
		else
			ret = refs_wnode_load(n, tx->pc->v, pg, rt->schema,
					      rt->cmp, NULL);
		/* a copy: delta keys stay (F-WR-118's stream table leaves) */
		if (!ret)
			refs_wnode_keep_form(n, pg);
		refs_page_put(pg);
	}
	if (ret) {
		refs_free(n);
		return ret;
	}
	for (i = 0; !ret && i < n->nrows; i++) {
		struct refs_wrow *r = &n->rows[i];
		struct refs_pageref cref, nref;

		if (!n->level) {
			if (rt->rec && retag_table_row(r->key, r->key_len)) {
				ret = retag_emb(tx, rt->from, rt->to, r->val,
						r->val_len, false, rt->pages);
				tables = true;
			}
			continue;
		}
		ret = refs_pageref_parse(r->val, r->val_len, REFS_REF_ROW_SIZE,
					 cpp, &cref);
		if (!ret)
			ret = retag_page(tx, rt, &cref, level - 1, depth + 1,
					 &nref);
		if (!ret)
			ret = refs_pageref_put(r->val, REFS_REF_ROW_SIZE, &nref);
	}
	n->table_id = rt->to;
	if (!ret)
		ret = refs_wtx_put(tx, n, NULL, out);
	if (ret)
		refs_wnode_release(n);
	refs_free(n);
	if (!ret)
		ret = refs_wtx_drop(tx, rt->from, ref);
	if (ret || !tables)
		return ret;
	dn = refs_wtx_peek(tx, rt->to, out);
	if (!dn)
		return -EIO;
	for (i = 0; !ret && i < dn->nrows; i++) {
		const struct refs_wrow *r = &dn->rows[i];

		if (retag_table_row(r->key, r->key_len))
			ret = emb_slots(tx, rt->to, rt->to, out, r->key,
					r->key_len, 0, r->val, r->val_len,
					REFS_PAGE_COMPACT);
	}
	return ret;
}

/*
 * Every page below the embedded root @val (a record when @rec, else a
 * stream table) written again with @to's ID; the references in @val
 * name the new pages (provisional: the caller registers them with
 * rec_ref_slots() or emb_slots() once the row is in its page)
 */
static int retag_emb(struct refs_wtx *tx, u64 from, u64 to, u8 *val, u32 len,
		     bool rec, u64 *pages)
{
	struct wn_retag rt = {
		.from = from, .to = to, .rec = rec, .pages = pages,
		.flags = rec ? 0 : REFS_PAGE_COMPACT,
		.cmp = rec ? refs_wns_rec_key_cmp : refs_cmp_extent_key,
	};
	u32 cpp = tx->pc->v->clusters_per_page, i;
	struct refs_page *pg = refs_zalloc(sizeof(*pg));
	int ret;

	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, val, len, from, rt.flags);
	rt.schema = pg->schema;
	for (i = 0; !ret && i < pg->nrows; i++) {
		struct refs_pageref ref, nref;
		struct refs_row row;
		u32 off;

		refs_page_row(pg, i, &row);
		off = (u32)(row.val - val);
		if (!pg->level) {
			if (rec && retag_table_row(row.key, row.key_len))
				ret = retag_emb(tx, from, to, val + off,
						row.val_len, false, pages);
			continue;
		}
		ret = refs_pageref_parse(row.val, row.val_len,
					 REFS_REF_ROW_SIZE, cpp, &ref);
		if (!ret)
			ret = retag_page(tx, &rt, &ref, pg->level - 1, 1, &nref);
		if (!ret)
			ret = refs_pageref_put(val + off, REFS_REF_ROW_SIZE,
					       &nref);
	}
	refs_page_put(pg);
	return ret;
}

/*
 * The moved record @rec, now the row @key of @to: its pages below as
 * retag_emb() made them get their digests into the row at the commit
 */
static int move_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 to, const u8 *key, u16 klen, const u8 *rec, u32 len)
{
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	u32 depth;
	bool found;
	int ret = dir_root(tx, to, &root);

	if (ret)
		return ret;
	dir_tbl(&tbl, to, refs_ns_key_cmp, ns->upcase);
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, &tbl, &root, key, klen, steps, REFS_MAX_DEPTH,
			    &depth, &found);
	if (!ret && !found)
		ret = -EIO;
	if (!ret)
		ret = rec_ref_slots(tx, to, to, &steps[depth - 1].ref, key,
				    klen, rec, len);
	refs_free(steps);
	return ret;
}

/*
 * A file moves on 3.4 (F-WR-026, F-WR-045 s5, F-WR-114, F-NS-042): the
 * name row with the record goes to @to under @to's next file number (its
 * named 0x20 row, the counter as a create takes it); the record's +0x58
 * becomes that number and +0x60/+0x68 keep the original file ID (set on
 * the first move to (old number, @from)); the change time is set. On the
 * first move @from keeps a forwarding 0x20 row (1, new number, @to); on a
 * later move the original directory's forwarding row is updated to the
 * new place and @from's 0x20 row goes (one hop). On 3.4 the pages below
 * the record (a multi-level record's own, its data stream table's) are
 * written again with @to's table ID (F-REC-008, retag_emb()); on a 3.4
 * volume upgraded to 3.7 or 3.14 they stay as they are, as Windows leaves
 * them there (F-WR-125, Q-106: the reader takes any folder's ID below a
 * record on such a volume). Both directories' last write, change and
 * access times take the move moment (F-WR-121).
 *
 * A move back into the original directory (@to is +0x68, F-WR-123): the
 * record returns to the name form it had before the first move: its
 * form-1 row there becomes the named 0x20 row again under the original
 * number (+0x60), +0x58 takes that number, +0x60/+0x68 become 0; the
 * directory's counter stays as it is. The journal records carry the
 * original file ID, as for every move of the file.
 */
static int move_file_34(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 from, struct wn_del *c, u64 to, const u8 *nname,
			u16 nunits, u64 time, bool checked)
{
	const struct refs_wobj_policy *wp;
	struct wn_fmove *f = refs_zalloc(sizeof(*f));
	struct refs_wns_new nw = {};
	u64 number, onum = 0, odir = 0, counter = 0, pages = 0;
	bool has_payload = false, back = false;
	u32 olen, ilen;
	u16 nkl;
	int ret;

	if (!f)
		return -ENOMEM;
	ret = refs_wobj_policy_get(tx->pc->v->minor, &wp);
	/*
	 * the pages below the record name @from (F-REC-008) and are written
	 * again from the device (retag_emb()), and the commit puts the
	 * digests of changed ones into the row in @from: changed earlier in
	 * this transaction, the caller commits first (-EAGAIN)
	 */
	if (!ret && !checked)
		ret = rec_clean(tx, from, c->src.val, c->src.vlen);
	/* @checked: made before a target was replaced (move_file()) */
	if (!ret)
		ret = id_row_check_ex(tx, ns, from, &c->src, f->ikey, &f->idr,
				      !checked);
	if (!ret)
		ret = rec_number(tx, ns, from, c->src.val, c->src.vlen,
				 &number);
	if (!ret)
		ret = refs_wrec_get_si(c->src.val, c->src.vlen,
				       REFS_WREC_F_ORIG_NUMBER, &onum);
	if (!ret)
		ret = refs_wrec_get_si(c->src.val, c->src.vlen,
				       REFS_WREC_F_ORIG_DIR, &odir);
	if (ret)
		goto out;
	ret = -REFS_EFSCORRUPTED;
	if (!onum != !odir)
		goto out;
	if (onum) {
		/* moved before: the original directory's forwarding row */
		refs_wdir_id_key(onum, f->okey);
		ret = dir_find(tx, ns, odir, refs_ns_key_cmp, f->okey,
			       sizeof(f->okey), false, &f->odir);
		if (ret == -ENOENT)
			ret = idrow_refused(tx);
		if (ret)
			goto out;
		ret = idrow_refused(tx);
		if (f->odir.vlen != REFS_WDIR_FWD_LEN ||
		    refs_le64(f->odir.val) != REFS_WDIR_FWD_MOVED ||
		    refs_le64(f->odir.val + 8) != number ||
		    refs_le64(f->odir.val + 16) != from)
			goto out;
		/* back home: the original number again (F-WR-123) */
		back = odir == to;
		if (back)
			nw.number = onum;
		/* another record with it there: id_row_check() refused it */
	}
	/* @to's counter (F-WR-026), as a create takes it */
	ret = 0;
	if (!back) {
		ret = refs_wobj_get(tx, to, f->obj, sizeof(f->obj), &olen,
				    NULL);
		if (!ret)
			ret = refs_wobj_fields(f->obj, olen, NULL, &has_payload,
					       &counter);
		if (!ret && !has_payload)
			counter = 0;
		if (!ret)
			ret = dir_number(tx, ns, to, wp, counter, &nw.number,
					 &nw.counter);
	}
	if (!ret && !onum) {
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_ORIG_NUMBER, number);
		if (!ret)
			ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
						 REFS_WREC_F_ORIG_DIR, from);
	}
	if (!ret)
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_NUMBER, nw.number);
	if (!ret)
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, nname, nunits,
					 f->nkey, &nkl);
	if (!ret)
		ret = refs_wdir_id_named(nname, nunits, f->ival, &ilen);
	/* the original file ID stays the reference (F-REC-023, F-USN-006) */
	if (!ret)
		ret = usn_rename_file(ns, from, &c->src, to, nname, nunits,
				      NULL, time);
	/* back home: no original ID any more (F-WR-123) */
	if (!ret && back)
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_ORIG_NUMBER, 0);
	if (!ret && back)
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_ORIG_DIR, 0);
	if (ret)
		goto out;
	refs_wdir_id_fwd(REFS_WDIR_FWD_MOVED, nw.number, to, f->fwd);

	/* from here on an error fails the transaction */
	if (!back)
		ret = refs_wobj_set_counter(tx, to, nw.counter, ns->upcase);
	if (!ret)
		ret = edit_open(tx, ns, from, &f->ed);
	if (!ret)
		ret = refs_wtree_delete(&f->ed.wt, c->src.key, c->src.klen);
	if (!ret && !onum)
		ret = refs_wtree_update(&f->ed.wt, f->ikey, sizeof(f->ikey),
					f->fwd, sizeof(f->fwd), f->idr.flags);
	else if (!ret)
		ret = refs_wtree_delete(&f->ed.wt, f->ikey, sizeof(f->ikey));
	if (!ret)
		ret = edit_close(&f->ed);
	if (!ret && onum && !back) {
		ret = edit_open(tx, ns, odir, &f->ed);
		if (!ret)
			ret = refs_wtree_update(&f->ed.wt, f->okey,
						sizeof(f->okey), f->fwd,
						sizeof(f->fwd), f->odir.flags);
		if (!ret)
			ret = edit_close(&f->ed);
	}
	/*
	 * 3.3 and 3.4: the pages below the record take @to's ID (F-REC-008);
	 * 3.1 and 3.2 leave them as they are, a move does not write the
	 * record's leaf page (F-WR-131 W-4c: a page keeps the ID of the
	 * folder it was last written in, also after a move back)
	 */
	if (!ret && refs_wver_rf34(tx->pc->v->minor) &&
	    !refs_wver_rf31(tx->pc->v->minor))
		ret = retag_emb(tx, from, to, c->src.val, c->src.vlen, true,
				&pages);
	refs_wdir_id_key(nw.number, f->ikey);
	if (!ret)
		ret = edit_open(tx, ns, to, &f->ed);
	/* back home: the form-1 row is the named 0x20 row again */
	if (!ret && back)
		ret = refs_wtree_update(&f->ed.wt, f->ikey, sizeof(f->ikey),
					f->ival, ilen, 0);
	else if (!ret)
		ret = refs_wtree_insert(&f->ed.wt, f->ikey, sizeof(f->ikey),
					f->ival, ilen, 0);
	if (!ret)
		ret = refs_wtree_insert(&f->ed.wt, f->nkey, nkl, c->src.val,
					c->src.vlen, c->src.flags);
	if (!ret)
		ret = edit_close(&f->ed);
	if (!ret && pages)
		ret = move_slots(tx, ns, to, f->nkey, nkl, c->src.val,
				 c->src.vlen);
	/* both folders: write, change and access = the move (F-WR-121) */
	if (!ret)
		ret = dir_times(tx, ns, from, time);
	if (!ret)
		ret = dir_times(tx, ns, to, time);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	row_free(&f->idr);
	row_free(&f->odir);
	refs_free(f);
	return ret;
}

struct wn_rename;
static int dir_rec_renamed(struct refs_wtx *tx, u64 sub, u64 parent,
			   struct wn_rename *c, const u8 *name, u16 units,
			   const u64 *chtime, u32 *len);
static struct wn_row *wn_rename_drec(struct wn_rename *c);
static u8 *wn_rename_rec(struct wn_rename *c);
static size_t wn_rename_size(void);
static int dir_rec31_apply(struct refs_wtx *tx, u64 sub, struct wn_rename *c,
			   u32 *len);

/*
 * The name @nname of @to that a move from another folder replaces
 * (F-WR-124: the target name's file is removed as by a delete of that
 * name, then the source moves as an ordinary move): @t is the entry
 * found. A directory is -EISDIR; a stored name that differs from @nname
 * (in case) is refused, as in a same-folder replace; an open file is
 * -EBUSY (owner 2026-12-06, as rename_over()); a name of the source's own
 * file (@number, @holder of a reference, 0 for none) is refused. The
 * delete is checked first without a change (@ns->check_only), then done;
 * its journal record is the replaced target's (WN_HC_REPLACE). Return: 0
 * with the target gone, or an error with the transaction untouched (or
 * failed, after the first change).
 */
static int replace_target(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 to, const struct wn_del *t, const u8 *nname,
			  u16 nunits, u64 number, u64 holder, u64 time)
{
	struct refs_wns_ctx cns = *ns;
	u64 tnum, tdir = to;
	int ret;

	if (refs_le16(t->src.key + 2) != REFS_WDIR_SUB_RECORD) {
		if (t->src.vlen < 0x48)
			return -REFS_EFSCORRUPTED;
		if (!refs_le64(t->src.val))
			return -EISDIR;
		/* a name of a 0x40 record (3.7, 3.14): (number, holder) */
		tnum = refs_le64(t->src.val);
		tdir = refs_le64(t->src.val + 8);
		if (tnum == number && tdir == holder)
			return -EOPNOTSUPP;	/* the same file: not stated */
	} else {
		ret = refs_wrec_get_si(t->src.val, t->src.vlen,
				       REFS_WREC_F_NUMBER, &tnum);
		if (ret)
			return ret;
	}
	if (t->src.klen != 4 + 2u * nunits ||
	    memcmp(t->src.key + 4, nname, 2u * nunits))
		return -EOPNOTSUPP;
	if (ns->is_open && ns->is_open(ns->open_ctx, tdir, tnum))
		return -EBUSY;
	cns.check_only = true;
	ret = wns_unlink(tx, &cns, to, nname, nunits, time, WN_HC_REPLACE);
	if (!ret)
		ret = wns_unlink(tx, ns, to, nname, nunits, time,
				 WN_HC_REPLACE);
	return ret == WN_FINAL ? -EINVAL : ret;
}

/* The checks rename_ref() makes of the 0x40 record before a change */
static int move_ref_check(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 from, const struct wn_row *src)
{
	struct wn_link *l = refs_zalloc(sizeof(*l));
	u64 holder, number;
	int ret;

	if (!l)
		return -ENOMEM;
	ret = link_load(tx, ns, from, src, l, &holder, &number);
	link_free(l);
	return ret;
}

/*
 * A name of a 0x40 record (3.7, 3.14) moves to @to under @nname: not a
 * pending name; an existing one is replaced (F-WR-124, replace_target(),
 * after the record passed rename_ref()'s checks: a refusal after the
 * delete fails the transaction); then rename_ref()
 */
static int move_ref(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 from, struct wn_del *c, struct wn_del *t, u64 to,
		    const u8 *nname, u16 nunits, u64 time)
{
	bool replaced = false;
	int ret;

	if (refs_wver_rf34(tx->pc->v->minor))
		return -REFS_EFSCORRUPTED;	/* no 0x40 rows on 3.4 */
	ret = refs_wpend_check_new(ns->pend, ns->upcase, false, to, nname,
				   nunits);
	if (ret)
		return ret;
	ret = entry_find(tx, ns, to, nname, nunits, t);
	if (!ret) {
		ret = move_ref_check(tx, ns, from, &c->src);
		if (!ret)
			ret = replace_target(tx, ns, to, t, nname, nunits,
					     refs_le64(c->src.val),
					     refs_le64(c->src.val + 8), time);
		if (ret)
			return ret;
		replaced = true;
	} else if (ret != -ENOENT) {
		return ret;
	}
	ret = rename_ref(tx, ns, from, &c->src, to, nname, nunits, time);
	return ret && replaced ? refs_wtx_fail(tx, ret) : ret;
}

/*
 * A file (sub-type 1 record in @from) moves to @to under @nname: not a
 * pending name; an existing one is replaced (F-WR-124, replace_target(),
 * after the source's own checks); then the version's form (F-WR-026)
 */
static int move_file(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 from, struct wn_del *c, struct wn_del *t, u64 to,
		     const u8 *nname, u16 nunits, u64 time)
{
	const struct refs_wns_policy *pol;
	bool replaced = false;
	int ret = refs_wns_policy_vbr(tx->pc->v, &pol);

	if (!ret)
		ret = entry_gate(tx, from, c->src.val, c->src.vlen, false, 0);
	if (!ret)
		ret = fmove_rec_check(c->src.val, c->src.vlen);
	if (ret)
		return ret;
	/*
	 * 3.1/3.2: the first move of a file is V (F-WR-087 W-4), so are a
	 * move back into the folder +0x68 names, a replace across folders
	 * (F-WR-131 W-4c: 3.4's rows, F-WR-123, F-WR-124) and a move on into
	 * a third folder (F-WR-132 (a): the origin's forwarding row names the
	 * new folder, the middle one keeps nothing, the origin fields stay);
	 * a moved record keeps its +0x16 (F-WR-132 W-14)
	 */
	ret = refs_wpend_check_new(ns->pend, ns->upcase, false, to, nname,
				   nunits);
	if (ret)
		return ret;
	ret = entry_find(tx, ns, to, nname, nunits, t);
	if (!ret) {
		/*
		 * the target exists: it goes first (F-WR-124); the move's own
		 * refusals come before (the record keys of move_file_40())
		 */
		u16 low = 0;

		if (pol->move_form == REFS_WNS_MOVE_0X40)
			ret = rec_keys_known(tx, from, c->src.val, c->src.vlen,
					     &low);
		/*
		 * the 3.4 form's checks that ask for a commit first (pages of
		 * the record, or the original folder's table, changed in this
		 * transaction, move_file_34()) or refuse: made here as well,
		 * before the target goes, which may change that folder (spec
		 * 045 fuzz finding: -EAGAIN after the replace failed the
		 * transaction)
		 */
		else
			ret = rec_clean(tx, from, c->src.val, c->src.vlen);
		if (!ret && pol->move_form != REFS_WNS_MOVE_0X40) {
			ret = id_row_check(tx, ns, from, &c->src, c->ikey,
					   &c->idr);
			row_free(&c->idr);
		}
		if (!ret && low && low <= 0x39)
			ret = -EOPNOTSUPP;	/* as move_file_40() */
		if (!ret)
			ret = replace_target(tx, ns, to, t, nname, nunits, 0, 0,
					     time);
		if (ret)
			return ret;
		replaced = true;
	} else if (ret != -ENOENT) {
		return ret;
	}
	if (pol->move_form == REFS_WNS_MOVE_0X40)
		ret = move_file_40(tx, ns, pol, from, c, to, nname, nunits,
				   time);
	/*
	 * 3.4: the record goes to @to with the pages below it, which take
	 * @to's table ID (F-REC-008, retag_emb())
	 */
	else
		ret = move_file_34(tx, ns, from, c, to, nname, nunits, time,
				   replaced);
	/* the target is gone: the move cannot be refused any more */
	return ret && replaced ? refs_wtx_fail(tx, ret) : ret;
}

/**
 * refs_wns_move() - move an entry to another directory (FR-022, FR-023)
 * @tx: the transaction
 * @ns: upcase table and pending deletes
 * @from: the directory it is in
 * @name: its name, UTF-16LE
 * @units: its length
 * @to: the directory it moves to
 * @nname: its name there
 * @nunits: that name's length
 * @time: the operation time
 *
 * A move within one directory is refs_wns_rename(). A directory moves as
 * F-WR-045 s6 states: its reference row goes from the old parent to the
 * new one, the parent-child row is replaced (new parent, same child);
 * both parents' times change (FR-006). Its own name row names the parent
 * (F-WR-043) and is the only part of its record written again (F-WR-045
 * s6 corrected 2026-12-06): 0x39 under the new parent's key on 3.7 and
 * 3.14, 0x38 with the new parent and the record's times on 3.4; on 3.14
 * +0x58 of its standard information becomes 0 (dir_si_rewritten()).
 *
 * Return: 0; with the transaction untouched: -ENOENT, -EINVAL for a move
 * below itself or a bad name, -EBUSY for a pending name, -EOPNOTSUPP for
 * what is not supported yet (files: T022, T023; a target that exists; a
 * directory moved under another name); after the first change any error,
 * with the transaction failed.
 */
int refs_wns_move(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		  u64 from, const u8 *name, u16 units, u64 to,
		  const u8 *nname, u16 nunits, u64 time)
{
	struct wn_del *c, *t;
	struct wn_rename *r = NULL;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	bool is_below;
	u32 rlen = 0;
	u64 sub;
	int ret;

	if (!tx || !ns || !name || !nname)
		return -EINVAL;
	if (from == to)
		return refs_wns_rename(tx, ns, from, name, units, nname, nunits,
				       time);
	ret = refs_wname_check(nname, nunits);
	if (!ret)
		ret = conv_prep(tx, ns, from, name, units);
	if (!ret)
		ret = conv_prep(tx, ns, to, nname, nunits);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	t = refs_zalloc(sizeof(*t));
	if (!c || !t) {
		refs_free(c);
		refs_free(t);
		return -ENOMEM;
	}
	ret = entry_find(tx, ns, from, name, units, c);
	if (!ret)
		ret = count_refused(tx, ns, from);
	if (!ret)
		ret = count_refused(tx, ns, to);
	if (ret)
		goto out;
	if (refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD) {
		ret = move_file(tx, ns, from, c, t, to, nname, nunits, time);
		goto out;
	}
	ret = -REFS_EFSCORRUPTED;
	if (c->src.vlen < 0x48)
		goto out;
	if (refs_le64(c->src.val)) {
		/* a reference to a 0x40 record (3.7, 3.14) */
		ret = move_ref(tx, ns, from, c, t, to, nname, nunits, time);
		goto out;
	}
	ret = -EOPNOTSUPP;
	if (c->src.klen != 4 + 2u * nunits ||
	    memcmp(c->src.key + 4, nname, 2u * nunits))
		goto out;	/* a move with a new name */
	sub = refs_le64(c->src.val + 8);
	ret = below(tx, to, sub, &is_below);
	if (!ret && is_below)
		ret = -EINVAL;
	if (ret)
		goto out;
	ret = refs_wpend_check_new(ns->pend, ns->upcase, false, to, nname,
				   nunits);
	if (ret)
		goto out;
	ret = entry_find(tx, ns, to, nname, nunits, t);
	if (!ret)
		ret = -EOPNOTSUPP;	/* the target exists */
	if (ret != -ENOENT)
		goto out;
	/*
	 * The directory's own name row names its parent (F-WR-043): written
	 * again for the new parent (F-WR-045 s6)
	 */
	r = refs_zalloc(wn_rename_size());
	if (!r) {
		ret = -ENOMEM;
		goto out;
	}
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, sub, refs_ns_key_cmp, okey, sizeof(okey), false,
		       wn_rename_drec(r));
	if (!ret)
		ret = entry_gate(tx, sub, wn_rename_drec(r)->val,
				 wn_rename_drec(r)->vlen, true,
				 REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = dir_rec_renamed(tx, sub, to, r, nname, nunits, NULL,
				      &rlen);
	if (!ret && ns->usn) {
		struct refs_wusn_ent o, n;

		ret = usn_dir_ent(from, sub, c->src.key + 4,
				  (c->src.klen - 4) / 2, wn_rename_drec(r)->val,
				  wn_rename_drec(r)->vlen, time, &o);
		if (!ret)
			ret = usn_dir_ent(to, sub, nname, nunits,
					  wn_rename_rec(r), rlen, time, &n);
		if (!ret)
			ret = usn_rename(ns, &o, &n, NULL, wn_rename_rec(r),
					 rlen);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = dir_rec31_apply(tx, sub, r, &rlen);
	if (!ret)
		ret = edit_open(tx, ns, sub, &c->ed);
	if (!ret)
		ret = refs_wtree_update(&c->ed.wt, okey, sizeof(okey),
					wn_rename_rec(r), rlen,
					wn_rename_drec(r)->flags);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret && refs_wver_rf31(tx->pc->v->minor))
		ret = rec_slots(tx, ns, sub, sub, okey, sizeof(okey),
				wn_rename_rec(r), rlen);
	if (!ret)
		ret = edit_open(tx, ns, to, &c->ed);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->src.key, c->src.klen,
					c->src.val, c->src.vlen, c->src.flags);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = edit_open(tx, ns, from, &c->ed);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = refs_pc_remove(tx, from, sub);
	if (!ret)
		ret = refs_pc_add(tx, to, sub);
	if (!ret)
		ret = dir_times(tx, ns, from, time);
	if (!ret)
		ret = dir_times(tx, ns, to, time);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	/* handles opened through the name follow it (F-USN-010) */
	if (!ret)
		refs_wpend_hrename(ns->pend, ns->upcase, from, name, units, to,
				   nname, nunits);
	if (r) {
		row_free(wn_rename_drec(r));
		refs_free(r);
	}
	del_free(c);
	del_free(t);
	return ret;
}

/* Everything a rename needs, off the stack */
struct wn_rename {
	struct wn_row own;
	struct wn_row src;
	struct wn_row hit;
	struct wn_row idr;
	struct wn_row tidr;
	struct wn_row drec;
	struct wn_edit ed;
	struct wn_data data;
	struct wn_fwd fwd;
	u8 tikey[REFS_WDIR_ID_KEY_LEN];
	struct refs_row rows[2];
	u8 okey[REFS_WDIR_NAME_KEY_MAX];
	u8 nkey[REFS_WDIR_NAME_KEY_MAX];
	u8 ikey[REFS_WDIR_ID_KEY_LEN];
	u8 ival[REFS_WDIR_NAMED_MAX];
	u8 rbuf[2 * REFS_WREC_ROWBUF];
	u8 rec[REFS_WREC_MAX];
	/* 3.1/3.2: the old name row's key, replaced by dir_rec31_apply() */
	u8 r31key[REFS_WREC_ROWBUF];
	u16 r31klen;
};

static struct wn_row *wn_rename_drec(struct wn_rename *c)
{
	return &c->drec;
}

static u8 *wn_rename_rec(struct wn_rename *c)
{
	return c->rec;
}

static size_t wn_rename_size(void)
{
	return sizeof(struct wn_rename);
}

/* Every row of a one-level record, copied in key order */
#define WN_REC_ROWS	32
struct rec_rows {
	struct refs_row r[WN_REC_ROWS];
	u8 *buf;
	u32 n, used, cap;
	int err;
};

static int rec_rows_cb(void *ctx, const struct refs_row *row)
{
	struct rec_rows *c = ctx;
	u32 need = row->key_len + row->val_len;

	if (c->n >= WN_REC_ROWS || need > c->cap - c->used) {
		c->err = -EOPNOTSUPP;
		return c->err;
	}
	memcpy(c->buf + c->used, row->key, row->key_len);
	memcpy(c->buf + c->used + row->key_len, row->val, row->val_len);
	c->r[c->n] = (struct refs_row){ .key = c->buf + c->used,
					.key_len = row->key_len,
					.val = c->buf + c->used + row->key_len,
					.val_len = row->val_len,
					.flags = row->flags };
	c->used += need;
	c->n++;
	return 0;
}

/*
 * Is this the non-compact key of a 3.14 stream set row (F-STRM-014): three
 * sub-keys, the 16-bit type (0x0C) at +0x20, the stream ID (0x01) at
 * +0x28, the 24-byte element (0x0E) at +0x30, 0x48 bytes in all
 */
static bool rec_key_nc(const struct refs_row *row)
{
	static const u16 ent[3][3] = { { 0x0C, 2, WN_NC_TYPE },
				       { 0x01, 8, WN_NC_ID },
				       { 0x0E, 24, WN_NC_ELEM } };
	const u8 *lk = row->key + WN_PREFIX;
	int i;

	if (row->key_len != WN_PREFIX + WN_NC_LEN || refs_le16(lk) != 3 ||
	    refs_le16(lk + 2) || refs_le32(lk + 4))
		return false;
	for (i = 0; i < 3; i++) {
		const u8 *e = lk + 8 + 8 * i;

		if (refs_le16(e) || refs_le16(e + 2) != ent[i][0] ||
		    refs_le16(e + 4) != ent[i][1] ||
		    refs_le16(e + 6) != ent[i][2])
			return false;
	}
	return true;
}

/* The attribute type of a record row (simple or composite key) */
static u16 rec_row_type(const struct refs_row *row)
{
	const u8 *lk = row->key + WN_PREFIX;

	if (row->key_len < WN_PREFIX + 6)
		return 0;
	/* composite keys: u16 sub-key count 1 or 2, 0x8000, the type */
	if ((refs_le16(lk) == 1 || refs_le16(lk) == 2) &&
	    refs_le16(lk + 2) == 0x8000)
		return refs_le16(lk + 4);
	/* the non-compact 0x200 key of F-STRM-014: the type at +0x20 */
	if (rec_key_nc(row))
		return refs_le16(lk + WN_NC_TYPE);
	return refs_le16(lk);
}

/*
 * A directory's own record with a new name or parent (a rename, a move):
 * its rows and standard information as they are, the one name row (0x38
 * on 3.4, 0x39 on 3.7 and 3.14) replaced in its place (F-WR-045 s6,
 * F-WR-114: the folder's own record keeps its times on a move, and on a
 * rename on 3.4 and 3.7, F-WR-113). @chtime, given for a rename on 3.14,
 * is the change time the record takes, the same its reference row in the
 * parent takes: Windows rewrote such a row with the record's times where
 * the two differed (F-WR-129, "Windows on a converted volume another
 * writer changed"), so one time in both places matches it. On 3.14 +0x58
 * is written as 0 (dir_si_rewritten()). The rows of a record sort by
 * attribute type first (F-BTREE-070), and the new name row is the only
 * row of its type, so its place is the old one's. A record with two name
 * rows, more than one level or more rows than WN_REC_ROWS is refused. On
 * 3.4 the 0x38 row is written again in its form (F-WR-043: the stored
 * length 12 + the data rounded up to 8, +0x4A to +0x4D 0) with the
 * record's current creation, last-write, change and access times at +0x10
 * to +0x28 (F-WR-045 s6, Q-103 part 6 (3): the writer rule; +0x28 is one
 * of the two values Windows writes there) and the old row's +0x30 to
 * +0x47 (attributes).
 */
static int dir_rec_renamed(struct refs_wtx *tx, u64 sub, u64 parent,
			   struct wn_rename *c, const u8 *name, u16 units,
			   const u64 *chtime, u32 *len)
{
	const struct refs_vbr *v = tx->pc->v;
	const struct refs_wns_policy *pol;
	const u8 *r = c->drec.val;
	u32 ih = REFS_REC_IHDR_OFF, i, slot = 0, found = 0;
	struct refs_tree t = {};
	struct rec_rows *rr;
	u8 si[REFS_WREC_SI_LEN];
	int ret = refs_wns_policy_vbr(v, &pol);

	if (ret)
		return ret;
	if (c->drec.vlen < ih + REFS_IHDR_SIZE || refs_le32(r) != ih ||
	    refs_le32(r + 0x0C) != pol->dir_schema)
		return -REFS_EFSCORRUPTED;
	/* 3.1/3.2 keep the rows in a leaf page (F-WR-087): dir_rec31_apply() */
	if (r[ih + REFS_IHDR_LEVEL_OFF] && !refs_wver_rf31(v->minor))
		return -EOPNOTSUPP;
	rr = refs_zalloc(sizeof(*rr));
	if (!rr)
		return -ENOMEM;
	rr->cap = c->drec.vlen + REFS_WREC_ROWBUF;
	rr->buf = refs_alloc(rr->cap);
	ret = rr->buf ? 0 : -ENOMEM;
	if (!ret) {
		t.pc = tx->pc;
		t.cmap = tx->cmap;
		t.table_id = sub;
		t.emb = c->drec.val;
		t.emb_len = c->drec.vlen;
		ret = refs_tree_iter(&t, rec_rows_cb, rr, NULL);
		if (rr->err)
			ret = rr->err;
	}
	for (i = 0; !ret && i < rr->n; i++)
		if (rec_row_type(&rr->r[i]) == pol->name_attr) {
			slot = i;
			found++;
		}
	if (!ret && found != 1)
		ret = found ? -EOPNOTSUPP : -REFS_EFSCORRUPTED;
	if (ret)
		goto out;
	memcpy(si, r + REFS_WREC_SI0, sizeof(si));
	if (chtime)
		refs_put_le64(si + REFS_WREC_SI_CHTIME, *chtime);
	if (dir_si_zero58(tx))
		refs_put_le64(si + REFS_WREC_SI_NUMBER, 0);
	if (refs_wrec_n38_word3(v)) {
		/* upgraded 3.4: the 0x38 row, times zero (F-WR-125 Q-107) */
		struct refs_wrec_n38 n38 = {
			.val_len = refs_wrec_n38_len(units),
			.word3 = refs_wrec_n38_word3(v) };

		ret = refs_wrec_name_row(v->minor, parent, name, units, &n38,
					 &c->rows[0], c->rbuf, REFS_WREC_ROWBUF);
		if (ret)
			goto out;
	} else if (refs_wver_rf34(v->minor)) {
		const struct refs_row *o = &rr->r[slot];
		struct refs_wrec_n38 n38 = {
			.val_len = refs_wrec_n38_len(units) };
		u8 *d;

		if (o->val_len < WN_N38_HDR + WN_N38_NLEN) {
			ret = -REFS_EFSCORRUPTED;
			goto out;
		}
		ret = refs_wrec_name_row(v->minor, parent, name, units, &n38,
					 &c->rows[0], c->rbuf, REFS_WREC_ROWBUF);
		if (ret)
			goto out;
		/* the record's four times; +0x30 to +0x47 as the row had them */
		d = (u8 *)c->rows[0].val + WN_N38_HDR;
		memcpy(d + 0x10, si, 32);
		memcpy(d + 0x30, o->val + WN_N38_HDR + 0x30, WN_N38_NLEN - 0x30);
	} else {
		ret = refs_wrec_name_row(v->minor, parent, name, units, NULL,
					 &c->rows[0], c->rbuf, REFS_WREC_ROWBUF);
		if (ret)
			goto out;
	}
	c->rows[0].flags = rr->r[slot].flags;
	if (refs_wver_rf31(v->minor)) {
		/*
		 * the record as it is with the new standard information; the
		 * name row is replaced in its leaf page once the operation
		 * changes the volume (dir_rec31_apply())
		 */
		ret = -EOPNOTSUPP;
		if (c->drec.vlen > sizeof(c->rec) ||
		    rr->r[slot].key_len > sizeof(c->r31key))
			goto out;
		memcpy(c->rec, r, c->drec.vlen);
		memcpy(c->rec + REFS_WREC_SI0, si, sizeof(si));
		memcpy(c->r31key, rr->r[slot].key, rr->r[slot].key_len);
		c->r31klen = rr->r[slot].key_len;
		*len = c->drec.vlen;
		ret = 0;
		goto out;
	}
	rr->r[slot] = c->rows[0];
	ret = refs_wrec_build(v, sub, pol->dir_schema, refs_le16(r + 0x16), si,
			      rr->r, rr->n, c->rec, sizeof(c->rec), len);
out:
	refs_free(rr->buf);
	refs_free(rr);
	return ret;
}

/*
 * 3.1/3.2 (F-WR-087): the folder's own record keeps its rows in a leaf
 * page of its own table; dir_rec_renamed() left the record in @c->rec with
 * the new standard information and the new name row in @c->rows[0]: the
 * old row goes and the new one comes through the tree writer (the leaf
 * written again copy-on-write with the folder's table ID), @len gets the
 * new length. Called after the operation's first change; a record of
 * another version is left as it is.
 */
static int dir_rec31_apply(struct refs_wtx *tx, u64 sub, struct wn_rename *c,
			   u32 *len)
{
	struct wn_redit ed[2] = {};
	u8 *out = NULL;
	u32 olen = 0;
	int ret;

	if (!c->r31klen)
		return 0;
	ed[0].row = (struct refs_row){ .key = c->r31key,
				       .key_len = c->r31klen };
	ed[1].row = c->rows[0];
	ret = rec_edit(tx, sub, c->rec, *len, REFS_WDIR_OWN_KEY_LEN, ed, 2,
		       &out, &olen);
	if (!ret && olen > sizeof(c->rec))
		ret = -EIO;
	if (!ret) {
		memcpy(c->rec, out, olen);
		*len = olen;
	}
	refs_free(out);
	return ret;
}

static int rename_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, struct wn_rename *c, const u8 *name,
		      u16 units, u64 time, u16 nkl)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 sub = refs_le64(c->src.val + 8);
	bool ch14 = tx->pc->v->minor == 14;
	u32 rlen;
	int ret;

	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, sub, refs_ns_key_cmp, okey, sizeof(okey), false,
		       &c->drec);
	if (!ret)
		ret = entry_gate(tx, sub, c->drec.val, c->drec.vlen, true,
				 REFS_WGATE_F_REPARSE);
	/*
	 * On 3.14 the change time goes into the folder's own record and its
	 * reference row alike (F-WR-113, F-WR-129); on 3.4 and 3.7 neither
	 * changes (Q-103 part 6)
	 */
	if (!ret)
		ret = dir_rec_renamed(tx, sub, dir_id, c, name, units,
				      ch14 ? &time : NULL, &rlen);
	if (!ret && ns->usn) {
		struct refs_wusn_ent o, n;

		ret = usn_dir_ent(dir_id, sub, c->src.key + 4,
				  (c->src.klen - 4) / 2, c->drec.val,
				  c->drec.vlen, time, &o);
		if (!ret)
			ret = usn_dir_ent(dir_id, sub, name, units, c->rec, rlen,
					  time, &n);
		if (!ret)
			ret = usn_rename(ns, &o, &n, NULL, c->rec, rlen);
	}
	if (ret)
		return ret;
	/* the reference row: the record's change time (above) */
	if (ch14)
		refs_put_le64(c->src.val + WN_REF_TIMES + 16, time);
	refs_put_le16(c->nkey + 2, REFS_WDIR_SUB_REF);

	/* from here on an error fails the transaction */
	ret = dir_rec31_apply(tx, sub, c, &rlen);
	if (!ret)
		ret = edit_open(tx, ns, sub, &c->ed);
	if (!ret)
		ret = refs_wtree_update(&c->ed.wt, okey, sizeof(okey), c->rec,
					rlen, c->drec.flags);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret && c->r31klen)
		ret = rec_slots(tx, ns, sub, sub, okey, sizeof(okey), c->rec,
				rlen);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->nkey, nkl, c->src.val,
					c->src.vlen, c->src.flags);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	return ret ? refs_wtx_fail(tx, ret) : 0;
}

static int rename_file(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, struct wn_rename *c, const u8 *name,
		       u16 units, u64 time, u16 nkl)
{
	u32 ilen;
	int ret;

	ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
			 REFS_WGATE_F_REPARSE);
	/* the file's 0x20 row must name it (F-NS-036, F-NS-042, Q-109) */
	if (!ret)
		ret = id_row_check(tx, ns, dir_id, &c->src, c->ikey, &c->idr);
	if (ret)
		return ret;
	ret = refs_wdir_id_named(name, units, c->ival, &ilen);
	if (!ret)
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = usn_rename_file(ns, dir_id, &c->src, dir_id, name, units,
				      NULL, time);
	if (ret)
		return ret;

	/* from here on an error fails the transaction */
	ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->nkey, nkl, c->src.val,
					c->src.vlen, c->src.flags);
	if (!ret)
		ret = refs_wtree_update(&c->ed.wt, c->ikey, sizeof(c->ikey),
					c->ival, ilen, c->idr.flags);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	return ret ? refs_wtx_fail(tx, ret) : 0;
}

/*
 * Rename of a file over another file of the same directory (FR-021,
 * F-WR-045 s4): the target's name row gets the source's record (change
 * time set), the source's name row goes, the source's 0x20 row takes the
 * target's name, the target's 0x20 row goes and its data is freed. The
 * target's key stays as stored; a new name that differs from it (in
 * case) is refused, the key Windows keeps then is not stated.
 */
static int rename_over(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, struct wn_rename *c, const u8 *name,
		       u16 units, u64 time)
{
	u64 number;
	u32 ilen;
	int ret;

	if (refs_le16(c->hit.key + 2) != REFS_WDIR_SUB_RECORD)
		return c->hit.vlen >= 0x48 && !refs_le64(c->hit.val) ?
		       -EISDIR : -EOPNOTSUPP;
	if (c->hit.klen != 4 + 2u * units ||
	    memcmp(c->hit.key + 4, name, 2u * units))
		return -EOPNOTSUPP;
	ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
			 REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = entry_gate(tx, dir_id, c->hit.val, c->hit.vlen, false,
				 REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = reparse_del_ok(c->hit.val, c->hit.vlen, false);
	if (!ret)
		ret = id_row_check(tx, ns, dir_id, &c->src, c->ikey, &c->idr);
	if (!ret)
		ret = id_row_check(tx, ns, dir_id, &c->hit, c->tikey, &c->tidr);
	/* a replaced moved 3.4 file takes its form-1 row too (F-WR-114) */
	if (!ret)
		ret = fwd_find(tx, ns, dir_id, c->hit.val, c->hit.vlen, &c->fwd);
	if (!ret)
		ret = refs_wrec_get_si(c->hit.val, c->hit.vlen,
				       REFS_WREC_F_NUMBER, &number);
	if (ret)
		return ret;
	if (ns->is_open && ns->is_open(ns->open_ctx, dir_id, number))
		return -EBUSY;
	ret = refs_wdir_id_named(name, units, c->ival, &ilen);
	if (!ret)
		ret = data_prepare(tx, ns, dir_id, c->hit.val, c->hit.vlen,
				   &c->data);
	if (!ret)
		ret = refs_wrec_patch_si(c->src.val, c->src.vlen,
					 REFS_WREC_F_CHTIME, time);
	/* the target's "File delete | Close" first (F-WR-124, Q-106 (1)) */
	if (!ret)
		ret = usn_rename_file(ns, dir_id, &c->src, dir_id, name, units,
				      &c->hit, time);
	if (ret)
		return ret;

	/* from here on an error fails the transaction */
	ret = data_free(tx, ns, &c->data);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_update(&c->ed.wt, c->hit.key, c->hit.klen,
					c->src.val, c->src.vlen, c->src.flags);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->src.key, c->src.klen);
	if (!ret)
		ret = refs_wtree_update(&c->ed.wt, c->ikey, sizeof(c->ikey),
					c->ival, ilen, c->idr.flags);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->tikey, sizeof(c->tikey));
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret)
		ret = fwd_drop(tx, ns, &c->fwd, &c->ed);
	if (!ret)
		ret = dir_times(tx, ns, dir_id, time);
	return ret ? refs_wtx_fail(tx, ret) : 0;
}

/**
 * refs_wns_rename() - rename an entry within its directory, also a
 *	case-only rename (FR-019, FR-020)
 * @tx: the transaction
 * @ns: upcase table and pending deletes
 * @dir_id: the directory
 * @old: the entry's name (found as the directory compares names)
 * @old_units: its length
 * @name: the new name, UTF-16LE
 * @units: its length
 * @time: the operation time
 *
 * Return: 0; with the transaction untouched: -ENOENT for no such entry,
 * -EINVAL for a new name Win32 cannot open, -EBUSY for a pending name,
 * -EOPNOTSUPP for what is not supported yet (an existing target among
 * them), -REFS_EFSCORRUPTED; after the first change any error, with the
 * transaction failed.
 */
int refs_wns_rename(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *old, u16 old_units, const u8 *name,
		    u16 units, u64 time)
{
	const struct refs_wns_policy *pol;
	struct wn_rename *c;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 flags = 0;
	u16 okl, nkl;
	bool cs;
	int ret;

	if (!tx || !ns || !old || !name)
		return -EINVAL;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = refs_wname_check(name, units);
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, old, old_units);
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, refs_ns_key_cmp, okey, sizeof(okey),
		       false, &c->own);
	if (!ret)
		ret = count_refused(tx, ns, dir_id);
	if (ret)
		goto out;
	if (c->own.vlen >= REFS_REC_IHDR_OFF)
		flags = refs_le32(c->own.val + REFS_WREC_SI0 +
				  REFS_WREC_SI_FLAGS);
	cs = pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE);
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, old, old_units,
				 c->okey, &okl);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->nkey, &nkl);
	if (!ret)
		ret = dir_find(tx, ns, dir_id, cs ? refs_ns_key_cmp :
			       refs_ns_key_cmp_nocase, c->okey, okl, false,
			       &c->src);
	if (ret)
		goto out;
	/* the same name: nothing to do */
	if (c->src.klen == nkl && !memcmp(c->src.key + 4, name, 2u * units))
		goto out;
	/* a hidden name of an open file (also as a target): EBUSY (FR-027) */
	ret = refs_wpend_check_new(ns->pend, ns->upcase, cs, dir_id, name,
				   units);
	if (ret)
		goto out;
	ret = dir_find(tx, ns, dir_id, cs ? refs_ns_key_cmp :
		       refs_ns_key_cmp_nocase, c->nkey, nkl, false, &c->hit);
	if (!ret && (c->hit.klen != c->src.klen ||
		     memcmp(c->hit.key, c->src.key, c->src.klen))) {
		/* rename over an entry (T021): a file over a file */
		ret = refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD ?
		      rename_over(tx, ns, dir_id, c, name, units, time) :
		      -EOPNOTSUPP;
		goto out;
	}
	if (ret && ret != -ENOENT)
		goto out;
	if (refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD)
		ret = rename_file(tx, ns, dir_id, c, name, units, time, nkl);
	else if (c->src.vlen >= 0x48 && !refs_le64(c->src.val))
		ret = rename_dir(tx, ns, dir_id, c, name, units, time, nkl);
	else if (c->src.vlen >= 0x48 && !refs_wver_rf34(tx->pc->v->minor))
		/* a name of a 0x40 record */
		ret = rename_ref(tx, ns, dir_id, &c->src, dir_id, name, units,
				 time);
	else
		ret = -REFS_EFSCORRUPTED;
out:
	/* handles opened through the name follow it (F-USN-010) */
	if (!ret)
		refs_wpend_hrename(ns->pend, ns->upcase, dir_id, old, old_units,
				   dir_id, name, units);
	row_free(&c->own);
	row_free(&c->src);
	row_free(&c->hit);
	row_free(&c->idr);
	row_free(&c->tidr);
	row_free(&c->drec);
	fwd_free(&c->fwd);
	c->data.rv.val = NULL;
	data_release(&c->data);
	refs_free(c);
	return ret;
}
