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
#include "refs_compress.h"
#include "refs_cont.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_ns.h"
#include "refs_page.h"
#include "refs_shim.h"
#include "refs_wext.h"
#include "refs_wintg.h"
#include "refs_wfeat.h"
#include "refs_wgate.h"
#include "refs_wdata.h"
#include "refs_ea.h"
#include "refs_efsraw.h"
#include "refs_wea.h"
#include "refs_wpolicy_feat.h"
#include "refs_wrc.h"
#include "refs_stream.h"
#include "refs_record.h"
#include "refs_reparse.h"
#include "refs_upcase.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_w1x_ext.h"
#include "refs_w1x_rec.h"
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
#include "refs_wrp.h"
#include "refs_wsd.h"
#include "refs_wsess.h"
#include "refs_wsnap.h"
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
/* Reference value: the EA size at +0x48 on 3.14 (F-NS-017) */
#define WN_REF_EA	0x48
#define WN_REF_EA_PAD	0x4A
#define WN_OBJ_VAL_MAX	256
/* Extent row flags at +0x08 (F-REC-064); EFS marks (F-FEAT-039, F-FEAT-072) */
#define WN_EXT_FLAGS		0x08
#define WN_EXT_EFS		0x850
#define WN_EXT_EFS_INTEG	0x8D0
#define WN_EXT_EFS_UNWR		0x840	/* F-FEAT-072 F-13 */
#define WN_EXT_EFS_MARK		0x800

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
static int v1x_create(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time,
		      struct refs_wns_new *out);
static int v1x_unlink(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time);
static int v1x_rmdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u64 time);
static int v1x_move(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 from, const u8 *name, u16 units, u64 to,
		    const u8 *nname, u16 nunits, u64 time);
static int v1x_mkdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     struct refs_wids *ids, u64 dir_id, const u8 *name,
		     u16 units, u64 time, u64 *new_id);
static int v1x_usn_entry(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const u8 *name, u16 units, u64 time,
			 u32 note);

/* The version key the record fields are asked with */
static u8 wn_key(const struct refs_wtx *tx)
{
	return refs_wver_key(tx->pc->v);
}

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

static void dir_tbl(struct refs_wtx_tbl *tbl, const struct refs_wtx *tx,
		    u64 dir_id, const u16 *upcase);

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
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
	ret = refs_wtx_load(tx, &tbl, &root, true, &n);
	if (ret)
		return ret;
	*root16 = n.root16;
	refs_wnode_release(&n);
	return 0;
}

/* The key order of the volume's directory tables (spec 057 FR-015) */
static refs_key_cmp dir_cmp(const struct refs_wtx *tx)
{
	return refs_ns_cmp_of(refs_wver_key(tx->pc->v), false);
}

static void dir_tbl(struct refs_wtx_tbl *tbl, const struct refs_wtx *tx,
		    u64 dir_id, const u16 *upcase)
{
	*tbl = (struct refs_wtx_tbl){ .table_id = dir_id,
				      .schema = REFS_SCHEMA_DIRECTORY,
				      .cmp = dir_cmp(tx),
				      .cmp_ctx = upcase };
}

/* A copy of @r in @out, which holds nothing yet */
static int row_copy(struct wn_row *out, const struct refs_wrow *r)
{
	out->key = refs_alloc(r->key_len);
	out->val = refs_alloc(r->val_len ? r->val_len : 1);
	if (!out->key || !out->val) {
		row_free(out);
		return -ENOMEM;
	}
	memcpy(out->key, r->key, r->key_len);
	memcpy(out->val, r->val, r->val_len);
	out->klen = r->key_len;
	out->vlen = r->val_len;
	out->flags = r->flags;
	return 0;
}

/*
 * Look a key up in a directory table as the transaction sees it, exactly
 * (a name as the directory compares names: name_find()).
 * @first: instead, the first row at or after @key in its leaf.
 * Return: 0 with @out filled, -ENOENT, or an error.
 */
static int dir_find_ex(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *key, u16 klen, bool first,
		       struct wn_row *out, bool *dirty)
{
	struct refs_tree_step *steps;
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	struct refs_wnode leaf;
	u32 depth, pos;
	bool found;
	int ret;

	memset(out, 0, sizeof(*out));
	ret = dir_root(tx, dir_id, &root);
	if (ret)
		return ret;
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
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
	if (!ret)
		ret = row_copy(out, &leaf.rows[pos]);
	refs_wnode_release(&leaf);
out:
	refs_free(steps);
	return ret;
}

static int dir_find(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *key, u16 klen, bool first,
		    struct wn_row *out)
{
	return dir_find_ex(tx, ns, dir_id, key, klen, first, out, NULL);
}

/* name_find(): the names equal to @key without case */
struct name_hits {
	const u8 *key;
	u16 klen;
	struct wn_row *out;	/* the exact one, or else the first */
	bool dirty;
	bool exact;
	u32 n;
};

static int name_hit(void *ctx, const struct refs_wrow *r, bool dirty)
{
	struct name_hits *h = ctx;

	/* the sub-type at +0x02 takes no part (F-NS-027) */
	h->exact = r->key_len == h->klen &&
		   !memcmp(r->key + 4, h->key + 4, h->klen - 4);
	if (h->n++ && !h->exact)
		return 0;
	row_free(h->out);
	h->dirty = dirty;
	return row_copy(h->out, r) ?: h->exact ? REFS_ITER_STOP : 0;
}

/*
 * Look a name up in a directory table as the transaction sees it and as
 * the directory compares names: exactly, or (@cs false) also a name equal
 * after upcasing; the exact name comes first, as in refs_ns_lookup().
 * Return: 0 with @out filled, -ENOENT, -ENOTUNIQ for a name that is none of
 * several equal ones (F-V1X-057, a directory that was case-sensitive
 * before), or an error.
 */
static int name_find(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, bool cs, const u8 *key, u16 klen,
		     struct wn_row *out, bool *dirty)
{
	struct name_hits h = { .key = key, .klen = klen, .out = out };
	struct refs_wtx_tbl tbl;
	struct refs_pageref root;
	int ret;

	if (cs)
		return dir_find_ex(tx, ns, dir_id, key, klen, false, out, dirty);
	memset(out, 0, sizeof(*out));
	ret = dir_root(tx, dir_id, &root);
	if (ret)
		return ret;
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
	ret = refs_wtx_lookup_range(tx, &tbl, &root,
				    refs_ns_cmp_of(refs_wver_key(tx->pc->v),
						   true),
				    key, klen, name_hit, &h);
	if (!ret && !h.n)
		ret = -ENOENT;
	if (!ret && h.n > 1 && !h.exact)
		ret = -ENOTUNIQ;
	if (ret)
		row_free(out);
	else if (dirty)
		*dirty = h.dirty;
	return ret;
}

/* As name_find(), for a name about to be made: any equal one exists */
static int name_new(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, bool cs, const u8 *key, u16 klen,
		    struct wn_row *out)
{
	int ret = name_find(tx, ns, dir_id, cs, key, klen, out, NULL);

	return ret == -ENOTUNIQ ? -EEXIST : ret;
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
	int ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);

	if (!ret)
		ret = dir_root(tx, dir_id, &ed->root);
	if (ret)
		return ret;
	ed->dir_id = dir_id;
	dir_tbl(&ed->tbl, tx, dir_id, ns->upcase);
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
	f->out->flags = row->flags;
	return 0;
}

/*
 * Pages with rows of the 1.x record @rec that this transaction wrote: the
 * record names them without a digest until the commit, so it comes first
 * (-EAGAIN). Records of 3.x: rec_root_clean()
 */
static int v1x_rec_clean(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len)
{
	struct refs_page *pg;
	u32 i;
	int ret;

	if (!refs_wver_rf1x(wn_key(tx)) || len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
	    !rec[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF])
		return 0;
	pg = refs_zalloc(sizeof(*pg));
	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, rec, len, holder, REFS_PAGE_V1X);
	for (i = 0; !ret && pg->level && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		ret = refs_wtx_ref_get(tx, row.val, &ref);
		if (!ret && refs_wtx_peek(tx, holder, &ref))
			ret = -EAGAIN;
	}
	refs_page_put(pg);
	return ret;
}

static int rec_find_type(struct refs_wtx *tx, u64 holder, const u8 *rec,
			 u32 len, u16 type, struct wn_row *out)
{
	struct refs_tree t = {};
	struct rec_find f = { .type = type, .out = out };
	int ret = v1x_rec_clean(tx, holder, rec, len);

	memset(out, 0, sizeof(*out));
	if (ret)
		return ret;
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
	return refs_wver_key(tx->pc->v) == 14;
}

static int dir_si_rewritten(const struct refs_wtx *tx, u8 *rec, u32 len)
{
	if (!dir_si_zero58(tx))
		return 0;
	return refs_wrec_patch_si(wn_key(tx), rec, len, REFS_WREC_F_COUNTER, 0);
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
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
		       false, &p->own);
	if (ret)
		goto out;
	ret = refs_wrec_patch_si(wn_key(tx), p->own.val, p->own.vlen,
				 REFS_WREC_F_WTIME, time);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), p->own.val, p->own.vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), p->own.val, p->own.vlen,
					 REFS_WREC_F_ATIME, time);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), p->own.val, p->own.vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), p->own.val, p->own.vlen,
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
			ret = dir_find(tx, ns, parent, p->key,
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
#define WN_SD_OBJ	0x530	/* F-OBJ-020, schema 0x140 */
#define WN_SD_SCHEMA	0x140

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

static u64 sd_ref_of(u8 vkey, const u8 *rec, u32 len)
{
	u64 attr;

	if (len < REFS_REC_IHDR_OFF ||
	    refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &attr) ||
	    (attr & WN_ATTR_HIDDEN_SYSTEM))
		return 0;
	attr = refs_wrec_peek_si(vkey, rec, REFS_WREC_F_SEC);
	return (u32)attr ? attr : 0;
}

/* A global tree as the base checkpoint has it */
static int base_tree(struct refs_wtx *tx, unsigned int idx,
		     struct refs_wtx_tbl *tbl, struct refs_tree *t)
{
	bool real = refs_global_roots[idx].real;
	int ret;

	/* 1.x has its own order of roots; tx->cmap serves them all */
	if (refs_wver_rf1x(wn_key(tx))) {
		ret = refs_wtx_role(tx, idx);
		if (ret < 0)
			return ret;
		idx = ret;
		real = false;
	}
	ret = refs_wtx_tbl(tx, idx, tbl);
	if (ret)
		return ret;
	memset(t, 0, sizeof(*t));
	t->pc = tx->pc;
	t->cmap = real ? NULL : tx->cmap;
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
	t->cmp = dir_cmp(tx);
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

/*
 * Does a folder whose name row does not fit its own record get a root over
 * one leaf (F-REC-008, F-WR-134 R-12, F-WR-138)? A 3.14 record grows instead
 */
static bool dir_two(const struct refs_vbr *v)
{
	const struct refs_wns_policy *pol;

	return !refs_wns_policy_vbr(v, &pol) &&
	       !refs_wver_rf31(refs_wver_key(v)) &&
	       pol->dir_two_level;
}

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
	 * (F-WR-087), later ones do with a long name (dir_two()); the operation
	 * reads them through the reader when it sets the folder's times
	 * (dir_times(), dir_parent()), so a leaf this transaction rewrote (a
	 * rename or move of the folder) is committed first (-EAGAIN, as
	 * rec_clean(); fuzz seed 31002 on EXP-841 s1)
	 */
	if (refs_wver_rf31(refs_wver_key(v)) || dir_two(v)) {
		u8 okey[REFS_WDIR_OWN_KEY_LEN];
		struct wn_row own = {};

		refs_wdir_own_key(okey);
		ret = dir_find(tx, ns, dir_id, okey,
			       sizeof(okey), false, &own);
		if (!ret)
			ret = rec_root_clean(tx, dir_id, own.val, own.vlen);
		row_free(&own);
		if (ret || refs_wver_rf34(refs_wver_key(v)))
			return ret;
	}
	if (refs_wver_rf34(refs_wver_key(v)) || !refs_wns_rules34(v))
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

struct wn_own_sd {
	u8 vkey;
	u64 ref;
};

static int own_cb(void *ctx, const struct refs_row *row)
{
	struct wn_own_sd *c = ctx;

	c->ref = sd_ref_of(c->vkey, row->val, row->val_len);
	return REFS_ITER_STOP;
}

/* The reference of a directory's own record (0 for none or not usable) */
static int sd_of_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 id, u64 *ref)
{
	struct wn_own_sd own = { .vkey = wn_key(tx) };
	struct refs_object o;
	struct refs_tree t;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	int ret;

	*ref = 0;
	/* spec 056 FR-012: a refused directory is no candidate */
	if (refs_dmg_blocked(tx->pc, id))
		return 0;
	ret = base_dir(tx, ns, id, &o, &t);
	if (ret)
		return ret;
	refs_wdir_own_key(okey);
	ret = refs_tree_lookup(&t, okey, sizeof(okey), own_cb, &own, NULL);
	*ref = own.ref;
	return ret == -ENOENT ? 0 : ret;
}

struct wn_sdref {
	u64 ref;		/* hash | index << 32 */
	bool hit;
};

static int v1x_sd_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sdref *f = ctx;

	/* the value starts with the hash and the index (F-V1X-054 (c)) */
	f->hit = row->val_len >= REFS_WSD_ROW_HDR && refs_le64(row->val) == f->ref;
	return f->hit ? REFS_ITER_STOP : 0;
}

/*
 * Has object 0x530 the row of security reference @ref: 0, or -ENOENT. Rows
 * added in this transaction are not on the device: -EAGAIN when they could
 * matter, the caller commits first
 */
static int v1x_sd_row(struct refs_wtx *tx, u64 ref)
{
	struct wn_sdref f = { .ref = ref };
	struct refs_tree t = { .pc = tx->pc, .cmap = tx->cmap,
			       .table_id = WN_SD_OBJ };
	struct refs_pageref root;
	const struct refs_wnode *n;
	int ret = dir_root(tx, WN_SD_OBJ, &root);
	u32 i;

	if (ret)
		return ret;
	n = refs_wtx_peek(tx, WN_SD_OBJ, &root);
	if (n && !n->level) {
		for (i = 0; i < n->nrows && !f.hit; i++) {
			struct refs_row r = { .val = n->rows[i].val,
					      .val_len = n->rows[i].val_len };

			v1x_sd_cb(&f, &r);
		}
		return f.hit ? 0 : -ENOENT;
	}
	if (n)
		return -EAGAIN;
	t.root = &root;
	ret = refs_tree_iter(&t, v1x_sd_cb, &f, NULL);
	return ret < 0 ? ret : f.hit ? 0 : -ENOENT;
}

/* One row of a directory: an object of the kind looked for */
static int sd_row_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sd *c = ctx;
	u64 ref = 0;

	if (row->key_len <= 4 || refs_le16(row->key) != REFS_WDIR_KEY_NAME)
		return 0;
	if (!c->dir && refs_le16(row->key + 2) == REFS_WDIR_SUB_RECORD) {
		ref = sd_ref_of(wn_key(c->tx), row->val, row->val_len);
	} else if (refs_wver_rf1x(wn_key(c->tx))) {
		/* the reference row starts with the folder's ID (F-V1X-046) */
		if (c->dir && refs_le16(row->key + 2) == REFS_WDIR_SUB_REF &&
		    row->val_len >= 0x48 &&
		    !(refs_le32(row->val + 0x40) & WN_ATTR_HIDDEN_SYSTEM))
			c->err = sd_of_dir(c->tx, c->ns, refs_le64(row->val), &ref);
		if (c->err)
			return c->err;
	} else if (c->dir && refs_le16(row->key + 2) == REFS_WDIR_SUB_REF &&
		   row->val_len >= 0x48 && !refs_le64(row->val) &&
		   !(refs_le32(row->val + 0x40) & WN_ATTR_HIDDEN_SYSTEM)) {
		c->err = sd_of_dir(c->tx, c->ns, refs_le64(row->val + 8), &ref);
		if (c->err)
			return c->err;
	}
	if (ref && refs_wver_rf1x(wn_key(c->tx))) {
		/* never one that names no descriptor (057 FR-045) */
		int ret = v1x_sd_row(c->tx, ref);

		if (ret)
			return ret == -ENOENT ? 0 : ret;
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
	int ret;

	/* spec 056 FR-012: a refused directory's rows are not scanned */
	if (refs_dmg_blocked(c->tx->pc, id))
		return 0;
	ret = base_dir(c->tx, c->ns, id, &o, &t);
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

/* sd_pc_cb() on 1.x: a folder of the object table, the root among them */
static int v1x_sd_obj_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sd *c = ctx;
	struct refs_object o;
	int ret = refs_obj_parse(row, c->tx->pc->v->clusters_per_page, &o);

	if (!ret)
		ret = sd_try_parent(c, o.id);
	if (ret)
		return ret;
	return c->got ? REFS_ITER_STOP : 0;
}

/*
 * refs_wns_sd_pick() on 1.x (057 FR-045): Windows' default descriptor when
 * the parent has that of folders and the volume the row of the new object's;
 * else as on 3.x. 1.1 has no rows of parents and children, so the folders
 * come from the object table on both versions
 */
static int v1x_sd_pick(struct wn_sd *c)
{
	u8 vkey = wn_key(c->tx);
	struct refs_wtx_tbl tbl;
	struct refs_tree t;
	u64 ref;
	int ret;

	if (c->want == (1ULL << 32 | refs_wsd_default_1x(vkey, true))) {
		ref = 1ULL << 32 | refs_wsd_default_1x(vkey, c->dir);
		ret = v1x_sd_row(c->tx, ref);
		if (!ret)
			c->got = ref;
		if (ret != -ENOENT)
			return ret;
	}
	ret = sd_scan_dir(c, c->parent);
	if (!ret && !c->got)
		ret = base_tree(c->tx, REFS_ROOT_OBJECT, &tbl, &t);
	if (!ret && !c->got)
		ret = refs_tree_iter(&t, v1x_sd_obj_cb, c, NULL);
	return ret < 0 ? ret : 0;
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
	if (!ret && refs_wver_rf1x(wn_key(tx))) {
		ret = v1x_sd_pick(&c);
		goto out;
	}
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
out:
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
	u64 psec;
	unsigned int fl = 0;
	u8 *sd;
	int ret;

	add->vlen = 0;
	if (plen < REFS_REC_IHDR_OFF)
		return -REFS_EFSCORRUPTED;
	psec = refs_wrec_peek_si(wn_key(tx), prec, REFS_WREC_F_SEC);
	ph = (u32)psec;
	pi = (u32)(psec >> 32);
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
	if (refs_wver_recform(refs_wver_key(tx->pc->v)) == REFS_RF_314)
		fl |= REFS_WSD_DROP_DUP;
	ret = refs_wsd_inherit_ex(psd, sl, dir, fl, refs_wsd_sid_admins, group,
				  sd, REFS_WSD_MAX, &len);
	if (ret)
		goto rel;
	h = refs_wsd_hash_ver(sd, len, refs_wver_key(tx->pc->v));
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
	if (refs_wver_key(tx->pc->v) == 7 && refs_wns_rules34(tx->pc->v) &&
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
	ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);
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
	ret = refs_wrec_patch_si(ns->usn->vkey, rec, len, REFS_WREC_F_USN,
				 ns->usn->last_usn);
	if (!ret)
		ret = refs_wrec_patch_si(ns->usn->vkey, rec, len,
					 REFS_WREC_F_JOURNAL,
					 ns->usn->journal_id);
	return ret;
}

/*
 * The fields of a change journal record for a file whose record is its
 * name row @rec (036 FR-004): the file reference is the record's file ID
 * (F-USN-006; F-REC-023, on 1.x F-V1X-053: the original pair of a moved
 * file), the parent the directory's own reference (number 0, @dir_id), the
 * attributes in Windows' reported form (F-NS-039).
 */
static int usn_ent(u8 vkey, u64 dir_id, const u8 *name, u16 units,
		   const u8 *rec, u32 len, u64 time, struct refs_wusn_ent *ent)
{
	bool v1x = refs_wver_rf1x(vkey);
	u64 num, onum, odir, attr;
	int ret;

	ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_NUMBER, &num);
	onum = ret ? 0 : num;
	if (!ret && !v1x)
		ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ORIG_NUMBER,
				       &onum);
	if (!ret)
		ret = refs_wrec_get_si(vkey, rec, len, v1x ? REFS_WREC_F_HOME :
				       REFS_WREC_F_ORIG_DIR, &odir);
	if (!ret)
		ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	memset(ent, 0, sizeof(*ent));
	if (onum && odir)
		refs_wusn_ref(vkey, odir, onum, ent->file);
	else
		refs_wusn_ref(vkey, dir_id, num, ent->file);
	refs_wusn_ref(vkey, dir_id, 0, ent->parent);
	ent->time = time;
	ent->attributes = (u32)attr & WN_USN_ATTR_MASK;
	ent->name = name;
	ent->name_units = units;
	return 0;
}

/*
 * The same for a directory (F-USN-006): its own reference (number 0, @sub),
 * the parent's (0, @dir_id), the attributes of its own record @rec as
 * Windows reports them (F-NS-039).
 */
static int usn_dir_ent(u8 vkey, u64 dir_id, u64 sub, const u8 *name, u16 units,
		       const u8 *rec, u32 len, u64 time,
		       struct refs_wusn_ent *ent)
{
	u64 attr;
	int ret;

	ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	memset(ent, 0, sizeof(*ent));
	refs_wusn_ref(vkey, sub, 0, ent->file);
	refs_wusn_ref(vkey, dir_id, 0, ent->parent);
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
	ret = usn_ent(ns->usn->vkey, from, src->key + 4, (src->klen - 4) / 2,
		      src->val, src->vlen, time, &o);
	if (!ret)
		ret = usn_ent(ns->usn->vkey, to, name, units, src->val,
			      src->vlen, time, &n);
	if (!ret && target)
		ret = usn_ent(ns->usn->vkey, to, target->key + 4,
			      (target->klen - 4) / 2, target->val, target->vlen,
			      time, &t);
	return ret ? ret : usn_rename(ns, &o, &n, target ? &t : NULL,
				      src->val, src->vlen);
}

/* Everything a create needs, off the stack */
struct wn_create {
	struct wn_row own;
	struct wn_row hit;
	struct wn_edit ed;
	struct wn_edit sed;	/* object 0x530's, 1.x */
	struct wn_sdrow sd;
	struct refs_wrec_new in;
	u8 nkey[REFS_WDIR_NAME_KEY_MAX];
	u8 ikey[REFS_WDIR_ID_KEY_LEN];
	u8 ival[REFS_WDIR_NAMED_MAX];
	u8 obj[WN_OBJ_VAL_MAX];
	u8 rec[REFS_WREC_MAX];
	u8 *nrec;		/* the record over its leaf page: 3.1/3.2, R-10 */
	u32 nrlen;
};

/* Room for a new file's empty data rows (refs_wdata_empty_rows()) */
#define WN_DATA_ROWBUF	1024

static int rec31_fill(struct refs_wtx *tx, u64 holder, const u8 *rec,
		      u32 len, u16 rklen, u8 **out, u32 *olen);
static int mkdir31_rows(struct refs_wtx *tx, const struct refs_vbr *v,
			const struct refs_wrec_new *in, u64 id, const u8 *rec,
			u32 len, u8 **out, u32 *olen);
static int mkdir_two_rows(struct refs_wtx *tx, const struct refs_vbr *v,
			  struct refs_wrec_new *in, u16 units, const u8 *rec,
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
	ret = dir_find(tx, ns, dir, key, sizeof(key), false,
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

/*
 * A new entry inside an encrypted folder (spec 054 FR-004, spec 034
 * FR-030, owner 2026-12-02, kept 2026-12-10): Windows makes it encrypted
 * (F-WR-128 item 9), which needs a key; refused with EACCES, nothing
 * written. A raw EFS restore (@x->efs_restore) is allowed: Windows
 * restores into an encrypted folder exactly as into a plain one, the new
 * entry carrying the stream's $EFS row, no key needed (F-FEAT-072 F-12)
 */
static int efs_parent_ok(u32 parent_attr, const struct refs_wns_extra *x)
{
	if (!(parent_attr & REFS_WREC_ATTR_EFS) || (x && x->efs_restore))
		return 0;
	refs_log_ratelimited(REFS_LOG_WARN,
			     "refs: write refused: a new entry in an encrypted folder");
	return -EACCES;
}

/* One edit of a record's rows: a delete (@row.val NULL) or an insert */
struct wn_redit {
	struct refs_row row;
	bool set;	/* 1.x: the key is there, the value replaces its value */
};

/*
 * Flag of rec_edit_flags(): a trial through refs_wtree_attach_dry() that
 * reads through the transaction and changes nothing (3.1/3.2 records,
 * a 3.4/3.7 symbolic link of create_rp())
 */
#define WN_EDIT_DRY	0x100

static int rec_edit_flags(struct refs_wtx *tx, u64 holder, const u8 *rec,
			  u32 len, u16 rklen, const struct wn_redit *ed, u32 n,
			  u8 **out, u32 *olen, unsigned int flags);
static int rec_edit(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		    u16 rklen, const struct wn_redit *ed, u32 n, u8 **out,
		    u32 *olen);

/*
 * A new file with a reparse point (spec 051 FR-011, FR-013; F-WR-134):
 * 3.4, 3.7 and 3.14 only (the versions F-WR-134 states)
 */
#define WN_NEW_RP_PARTS		8	/* as WN_RP_PARTS: a 16 KiB buffer */
#define WN_NEW_ATTR_RP		0x400	/* F-WR-134 R-1 */
#define WN_NEW_RP_LINK37	0x10	/* +0x24 of a 3.7 symlink, R-1 */
#define WN_NEW_RP_LINK314	0x20	/* +0x24 of a 3.14 symlink, R-1 */

static bool create_rp_version(const struct refs_vbr *v)
{
	const struct refs_wns_policy *pol;

	return !refs_wns_policy_vbr(v, &pol) && pol->reparse_create;
}

/*
 * The standard information of a new file that gets @tag (F-WR-134 R-1):
 * attribute 0x400 (0x420 with the archive bit of a new file), the tag at
 * +0x54; on 3.4 and 3.7 the tag's low 16 bits at +0x50 (F-REC-020; 3.14
 * keeps the EA size there); +0x24: 0x10 (3.7) or 0x20 (3.14) for
 * 0xA000000C only, every other tag leaves it (3.14 keeps 0x8 of a new
 * file's resident data, so a symlink is 0x28, F-REC-015)
 */
static int create_rp_si(u8 vkey, u8 *rec, u32 len, u32 tag)
{
	u32 flags;
	u64 attr;
	int ret;

	ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = refs_wrec_patch_si(vkey, rec, len, REFS_WREC_F_ATTR,
					 attr | WN_NEW_ATTR_RP);
	if (ret)
		return ret;
	refs_wrec_poke_si(vkey, rec, REFS_WREC_F_REPARSE, tag);
	if (vkey != 14)
		refs_wrec_poke_si(vkey, rec, REFS_WREC_F_EA, tag & 0xFFFF);
	flags = refs_wrec_peek_si(vkey, rec, REFS_WREC_F_FLAGS);
	if (tag == REFS_TAG_SYMLINK && vkey == 7)
		flags |= WN_NEW_RP_LINK37;
	else if (tag == REFS_TAG_SYMLINK && vkey == 14)
		flags |= WN_NEW_RP_LINK314;
	refs_wrec_poke_si(vkey, rec, REFS_WREC_F_FLAGS, flags);
	return 0;
}

/*
 * A new file with a reparse point of any tag on 3.4 and 3.7 (F-WR-134
 * R-10, R-11, V on EXP-870 and EXP-871 s1): Windows writes its record
 * two-level, an inner root of one empty-key row (flags 0x2) over a 16 KiB
 * leaf in the parent folder's table that holds the record's rows. That is
 * the form the tree writer gives an embedded root that outgrew its fixed
 * size (all rows to one page below it, F-WR-095, F-WR-114 part 2).
 */
static bool create_rp_two(const struct refs_vbr *v)
{
	const struct refs_wns_policy *pol;

	return !refs_wns_policy_vbr(v, &pol) && pol->rp_two_level;
}

/*
 * The 0xC0 rows of @rp for the new record @rec (FR-003) into @re; @buf
 * gets their bytes (the caller frees it, also on an error)
 */
static int create_rp_rows(const struct refs_vbr *v, const u8 *rec,
			  const u8 *rp, u32 rplen, struct wn_redit *re,
			  u32 *n, u8 **buf)
{
	struct refs_row rows[WN_NEW_RP_PARTS];
	u32 need, nr = 0, i;
	bool simple;
	int ret;

	*buf = NULL;
	*n = 0;
	if (rplen < REFS_WRP_HDR || rplen > REFS_WRP_MAX)
		return -EINVAL;
	simple = refs_attr_simple_keys(refs_le32(rec + 0x0C));
	need = refs_wrp_rows_buf(v, simple, rplen, &nr);
	if (nr > WN_NEW_RP_PARTS)
		return -E2BIG;
	*buf = refs_alloc(need);
	if (!*buf)
		return -ENOMEM;
	ret = refs_wrp_rows(v, simple, rp, rplen, rows, WN_NEW_RP_PARTS, n,
			    *buf, need);
	for (i = 0; !ret && i < *n; i++)
		re[i].row = rows[i];
	return ret;
}

/* The new record @rec has EAs (create_extra(), F-WR-134 R-8) */
static bool create_rp_has_ea(u8 vkey, const u8 *rec, u32 len)
{
	u64 attr;

	return !refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &attr) &&
	       (attr & REFS_WREC_ATTR_EA);
}

/*
 * Put the reparse point @rp into the new file record @rec of name key
 * length @nkl before it is inserted (FR-011, FR-013): the journal of
 * F-WR-134 R-3 on the handle of the create (File create with 0x20, File
 * create | Reparse point change with 0x420, then with Close), the
 * standard information of R-1 and the 0xC0 rows (FR-003). The record must
 * stay one level (-E2BIG otherwise), except on 3.4 and 3.7 (R-10, R-11,
 * create_rp_two()): the rows are only tried here (a trial that puts
 * nothing) and @two is set; create_rp_fill() moves them into the leaf
 * page after the operation's first change. Nothing outside @rec and the
 * journal queue is changed; on an error the queued records are dropped.
 */
static int create_rp(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u16 nkl, u8 *rec,
		     u32 *rlen, const u8 *rp, u32 rplen, u64 time, bool *two)
{
	const struct refs_vbr *v = tx->pc->v;
	struct wn_redit re[WN_NEW_RP_PARTS];
	struct refs_wns_ctx hn = *ns;
	struct refs_wusn_hctx h = {};
	struct refs_wusn_mark m = {};
	struct refs_wusn_ent ent;
	u32 n = 0, olen = 0;
	u8 *buf = NULL, *out = NULL, *nrec = rec;
	int ret = 0;

	*two = false;
	if (!create_rp_version(v)) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: a reparse point on this version (F-WR-134 covers 3.4, 3.7, 3.14)");
		return -EOPNOTSUPP;
	}
	ret = create_rp_rows(v, rec, rp, rplen, re, &n, &buf);
	if (ret)
		goto out;
	if (!hn.usn_h)
		hn.usn_h = &h;
	if (ns->usn)
		refs_wusn_mark(ns->usn, &m);
	/*
	 * R-3: "File create" with the new file's 0x20; EAs put in by
	 * create_extra() before the reparse point add "EA change" (R-3, R-8:
	 * 0x100, 0x500, then 0x100500 and Close, attributes 0x20, 0x20,
	 * 0x420, 0x420)
	 */
	if (ns->usn) {
		ret = usn_ent(wn_key(tx), dir_id, name, units, rec, *rlen, time,
			      &ent);
		if (!ret)
			ret = usn_rec_op(&hn, &ent, rec, *rlen,
					 REFS_USN_FILE_CREATE);
		if (!ret && create_rp_has_ea(wn_key(tx), rec, *rlen))
			ret = usn_rec_op(&hn, &ent, rec, *rlen,
					 REFS_USN_EA_CHANGE);
	}
	if (!ret)
		ret = create_rp_si(refs_wver_key(v), rec, *rlen, refs_le32(rp));
	if (!ret && create_rp_two(v)) {
		/* R-10, R-11: a root over one leaf; the trial puts no page */
		ret = rec_edit_flags(tx, dir_id, rec, *rlen, nkl, re, n, &out,
				     &olen, WN_EDIT_DRY);
		if (ret == -EFBIG ||
		    (!ret && (olen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
			      olen > REFS_WREC_MAX ||
			      out[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF] > 1)))
			ret = -E2BIG;
		refs_free(out);
		out = NULL;
		olen = *rlen;
		*two = !ret;
		goto journal;
	}
	if (!ret)
		ret = rec_edit_flags(tx, dir_id, rec, *rlen, nkl, re, n, &out,
				     &olen, REFS_WTREE_EMB_TRY);
	if (ret == -EFBIG)
		ret = -E2BIG;
	else if (!ret && (olen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
			  olen > REFS_WREC_MAX ||
			  out[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF]))
		ret = -E2BIG;
	/* it fits in one level: the edit itself puts no page (ea_fits()) */
	if (!ret) {
		refs_free(out);
		out = NULL;
		ret = rec_edit(tx, dir_id, rec, *rlen, nkl, re, n, &out, &olen);
	}
	if (!ret && olen > REFS_WREC_MAX)
		ret = -E2BIG;
	if (!ret)
		nrec = out;
journal:
	/* R-3: "File create | Reparse point change" (0x420), then Close */
	if (!ret && ns->usn) {
		ret = usn_ent(wn_key(tx), dir_id, name, units, nrec, olen, time,
			      &ent);
		if (!ret)
			ret = usn_rec_op(&hn, &ent, nrec, olen,
					 REFS_USN_REPARSE);
		if (!ret && hn.usn_h == &h)
			ret = refs_wusn_close_handle(ns->usn, &h, &ent);
		if (!ret && hn.usn_h == &h)
			ret = usn_patch(&hn, nrec, olen);
	}
	if (!ret) {
		if (nrec != rec)
			memcpy(rec, nrec, olen);
		*rlen = olen;
	} else if (ns->usn) {
		refs_wusn_rollback(ns->usn, &m);
	}
out:
	refs_free(out);
	refs_free(buf);
	return ret;
}

/*
 * The two-level record of create_rp_two() (F-WR-134 R-10, R-11): the 0xC0
 * rows of
 * @rp go into the record @rec (standard information and journal fields
 * set by create_rp()), which turns into a root over one leaf page of the
 * parent folder @dir_id's table; @out gets that record (refs_free()).
 * After the operation's first change: an error fails the transaction.
 */
static int create_rp_fill(struct refs_wtx *tx, u64 dir_id, const u8 *rec,
			  u32 len, u16 nkl, const u8 *rp, u32 rplen, u8 **out,
			  u32 *olen)
{
	struct wn_redit re[WN_NEW_RP_PARTS];
	u8 *buf = NULL;
	u32 n = 0;
	int ret = create_rp_rows(tx->pc->v, rec, rp, rplen, re, &n, &buf);

	if (!ret)
		ret = rec_edit(tx, dir_id, rec, len, nkl, re, n, out, olen);
	if (!ret && *olen > REFS_WREC_MAX) {
		refs_free(*out);
		*out = NULL;
		ret = -E2BIG;
	}
	refs_free(buf);
	return ret;
}

/*
 * The attributes and rows of refs_wns_create_ex() put into the new
 * record @rec before it is inserted: the standard information gets
 * @x->attr and, when given, the packed EA size @x->ea_size at +0x50
 * (F-REC-020), the rows go in one level (-E2BIG otherwise, the reparse
 * rule of create_rp()). Nothing outside @rec changes.
 */
static int create_extra(struct refs_wtx *tx, u64 dir_id, u8 *rec, u32 *rlen,
			u16 nkl, const struct refs_wns_extra *x)
{
	struct wn_redit re[WN_NEW_RP_PARTS] = {};
	u8 *out = NULL;
	u32 olen = 0, i;
	int ret;

	if (x->nrows > ARRAY_SIZE(re) || (x->nrows && !x->rows))
		return -EINVAL;
	ret = refs_wrec_patch_si(wn_key(tx), rec, *rlen, REFS_WREC_F_ATTR,
				 x->attr);
	if (!ret && x->ea_size)
		refs_wrec_poke_si(wn_key(tx), rec, REFS_WREC_F_EA, x->ea_size);
	if (ret || !x->nrows)
		return ret;
	for (i = 0; i < x->nrows; i++)
		re[i].row = x->rows[i];
	ret = rec_edit_flags(tx, dir_id, rec, *rlen, nkl, re, x->nrows, &out,
			     &olen, REFS_WTREE_EMB_TRY);
	if (ret == -EFBIG)
		ret = -E2BIG;
	else if (!ret && (olen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
			  olen > REFS_WREC_MAX ||
			  out[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF]))
		ret = -E2BIG;
	refs_free(out);
	out = NULL;
	if (!ret)
		ret = rec_edit(tx, dir_id, rec, *rlen, nkl, re, x->nrows, &out,
			       &olen);
	if (!ret && olen > REFS_WREC_MAX)
		ret = -E2BIG;
	if (!ret) {
		memcpy(rec, out, olen);
		*rlen = olen;
	}
	refs_free(out);
	return ret;
}

/* The create of refs_wns_create(), _rp() and _ex() */
static int wns_create(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time,
		      const u8 *rp, u32 rplen, const struct refs_wns_extra *x,
		      struct refs_wns_new *out);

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
	return wns_create(tx, ns, dir_id, name, units, time, NULL, 0, NULL,
			  out);
}

/**
 * refs_wns_create_rp() - create a file with a reparse point: a symbolic
 *	link or a special file (spec 051 FR-011 to FR-013, FR-014, FR-015;
 *	F-WR-134 R-1, R-3)
 * @tx: the transaction
 * @ns: upcase table, pending deletes, journal; a path operation
 *	(@ns->usn_h NULL) gets the three records of one create handle
 * @dir_id: the directory's object ID
 * @name: the new name, UTF-16LE
 * @units: its length
 * @time: the operation time (FILETIME)
 * @rp: the reparse buffer (refs_wrp_build_win_link(),
 *	refs_wrp_build_lx_link(), refs_wrp_build_special())
 * @rplen: its length
 * @out: as refs_wns_create()
 *
 * The file of refs_wns_create() (security descriptor and times of any
 * new file, FR-012) with the reparse point in its record from the start,
 * in one transaction step. 3.4, 3.7 and 3.14 only.
 *
 * On 3.4 and 3.7 the file gets the two-level record of F-WR-134 R-10 and
 * R-11 for every tag (a root over one leaf page in @dir_id's table).
 *
 * Return: as refs_wns_create(); also, with the transaction untouched,
 * -EOPNOTSUPP on another version and -E2BIG when the record would need
 * a second level (3.14) or more than one leaf.
 */
int refs_wns_create_rp(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, u64 time,
		       const u8 *rp, u32 rplen, struct refs_wns_new *out)
{
	if (!rp)
		return -EINVAL;
	return wns_create(tx, ns, dir_id, name, units, time, rp, rplen, NULL,
			  out);
}

/**
 * refs_wns_create_ex() - create a file with given attributes and extra
 *	record rows (spec 054 T009: the raw EFS restore)
 * @tx: the transaction
 * @ns: as refs_wns_create()
 * @dir_id: the directory's object ID
 * @name: the new name, UTF-16LE
 * @units: its length
 * @time: the operation time (FILETIME)
 * @x: the attributes of the new file's standard information (they are
 *	also the attributes of its "File create" journal record) and the
 *	rows put into its record (keys of the record's own form, in key
 *	order; for an encrypted file the 0x100 rows of
 *	refs_efsraw_efs_rows())
 * @out: as refs_wns_create()
 *
 * The file of refs_wns_create() with @x applied before the record is
 * inserted, in one transaction step. The record must stay one level.
 * With @x->rp the reparse point follows as in refs_wns_create_rp(),
 * after the rows (an EA list among them adds the journal's "EA change",
 * F-WR-134 R-3, R-8).
 *
 * Return: as refs_wns_create(); also, with the transaction untouched,
 * -E2BIG when the record would need a second level.
 */
int refs_wns_create_ex(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, u64 time,
		       const struct refs_wns_extra *x, struct refs_wns_new *out)
{
	if (!x || (x->rp && !x->rplen))
		return -EINVAL;
	return wns_create(tx, ns, dir_id, name, units, time, x->rp, x->rplen,
			  x, out);
}

/* st_mode's file types of a device node (POSIX values, F-FEAT-058) */
#define WN_DEV_IFMT		0170000
#define WN_DEV_IFCHR		0020000
#define WN_DEV_IFBLK		0060000
/* A device node's attributes before its 0x400 (F-WR-134 R-8: 0x40420) */
#define WN_DEV_NEW_ATTR		(0x20 | REFS_WREC_ATTR_EA)

/**
 * refs_wns_create_dev() - create a character or block device node in
 *	WSL's form (spec 051 FR-013; F-WR-134 R-3, R-8; F-FEAT-058)
 * @tx: the transaction
 * @ns: as refs_wns_create_rp()
 * @dir_id: the directory's object ID
 * @name: the new name, UTF-16LE
 * @units: its length
 * @time: the operation time (FILETIME)
 * @d: the tag, owner, mode and device numbers
 * @out: as refs_wns_create()
 *
 * The file of refs_wns_create_ex() with the four EAs $LXUID, $LXGID,
 * $LXMOD and $LXDEV (refs_wea_lx_dev(), the 0xD0 and 0xE0 rows of
 * spec 050) and the reparse point LX_CHR or LX_BLK without data, in one
 * transaction step: attributes 0x40420, +0x50 the packed EA size 0x40,
 * +0x54 the tag, +0x24 0x8 of a new file's resident data; the journal
 * of one handle 0x100, 0x500, 0x100500, 0x80100500. 3.14 only (3.4 and
 * 3.7 have no EAs).
 *
 * Return: as refs_wns_create(); also, with the transaction untouched,
 * -EOPNOTSUPP on another version and -EINVAL for another tag or a mode
 * whose type is not the tag's.
 */
int refs_wns_create_dev(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 dir_id, const u8 *name, u16 units, u64 time,
			const struct refs_wns_dev *d, struct refs_wns_new *out)
{
	struct refs_row rows[WN_NEW_RP_PARTS];
	struct refs_wns_extra x = { .attr = WN_DEV_NEW_ATTR };
	u8 info[REFS_WEA_INFO_LEN], rp[REFS_WRP_HDR];
	struct refs_wea_list l = {};
	u32 llen, tail, blen, nr = 0, n = 0, rplen = 0, type;
	u8 *list = NULL, *buf = NULL;
	int ret;

	if (!tx || !ns || !name || !d || !out)
		return -EINVAL;
	type = d->tag == REFS_TAG_LX_CHR ? WN_DEV_IFCHR :
	       d->tag == REFS_TAG_LX_BLK ? WN_DEV_IFBLK : 0;
	if (!type || (d->mode & WN_DEV_IFMT) != type)
		return -EINVAL;
	if (refs_wver_key(tx->pc->v) != 14)
		return -EOPNOTSUPP;
	ret = refs_wrp_build_special(d->tag, rp, sizeof(rp), &rplen);
	if (!ret)
		ret = refs_wea_lx_dev(&l, d->uid, d->gid, d->mode, d->major,
				      d->minor);
	if (ret)
		return ret;
	llen = refs_wea_list_len(&l);
	tail = refs_wea_tail(llen, refs_wea_pad);
	blen = refs_wea_rows_buf(tx->pc->v, llen, tail, &nr);
	list = refs_alloc(llen);
	buf = list ? refs_alloc(blen) : NULL;
	if (!buf) {
		ret = -ENOMEM;
		goto out;
	}
	if (nr > ARRAY_SIZE(rows)) {
		ret = -E2BIG;
		goto out;
	}
	ret = refs_wea_encode(&l, info, list, llen, &llen);
	if (!ret)
		ret = refs_wea_rows(tx->pc->v, info, list, llen, tail, rows,
				    ARRAY_SIZE(rows), &n, buf, blen);
	if (ret)
		goto out;
	x.ea_size = refs_wea_packed(&l);
	x.rows = rows;
	x.nrows = n;
	x.rp = rp;
	x.rplen = rplen;
	ret = refs_wns_create_ex(tx, ns, dir_id, name, units, time, &x, out);
out:
	refs_free(buf);
	refs_free(list);
	refs_wea_free(&l);
	return ret;
}

static int wns_create(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time,
		      const u8 *rp, u32 rplen, const struct refs_wns_extra *x,
		      struct refs_wns_new *out)
{
	const struct refs_wns_policy *pol;
	const struct refs_wobj_policy *wp;
	const struct refs_vbr *v = tx->pc->v;
	struct wn_create *c;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 attr = 0, flags = 0, counter = 0;
	bool has_payload = false, two = false, cs;
	u32 olen, rlen, ilen;
	u16 nkl;
	int ret;

	if (!tx || !ns || !name || !out)
		return -EINVAL;
	if (refs_wver_rf1x(refs_wver_key(v)))
		return rp || x ? -EOPNOTSUPP :
		       refs_wname_check(name, units) ?:
		       v1x_create(tx, ns, dir_id, name, units, time, out);
	ret = refs_wns_policy_vbr(v, &pol);
	if (!ret)
		ret = refs_wobj_policy_get(refs_wver_key(v), &wp);
	if (!ret)
		ret = refs_wname_check(name, units);
	if (!ret && rp && !pol->reparse_create)
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, NULL, 0);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	/* the parent's own record: attributes, flags (FR-016, FR-009) */
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
		       false, &c->own);
	if (!ret)
		ret = count_refused(tx, ns, dir_id);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->own.val, c->own.vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = efs_parent_ok((u32)attr, x);
	if (!ret)
		flags = refs_wrec_peek_si(wn_key(tx), c->own.val,
					  REFS_WREC_F_FLAGS);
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
	ret = name_new(tx, ns, dir_id, cs, c->nkey, nkl, &c->hit);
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
	/* attributes and rows before the first journal record (054) */
	if (!ret && x)
		ret = create_extra(tx, dir_id, c->rec, &rlen, nkl, x);
	/* a reparse point from the start, with its own journal (F-WR-134) */
	if (!ret && rp) {
		ret = create_rp(tx, ns, dir_id, name, units, nkl, c->rec, &rlen,
				rp, rplen, time, &two);
	} else if (!ret && ns->usn) {
		/* "File create" (F-WR-032), through the handle or a path op */
		struct refs_wusn_ent ent;

		ret = usn_ent(wn_key(tx), dir_id, name, units, c->rec, rlen,
			      time, &ent);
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
	if (!ret && refs_wver_rf31(refs_wver_key(v)))
		ret = rec31_fill(tx, dir_id, c->rec, rlen, nkl, &c->nrec,
				 &c->nrlen);
	/* 3.4/3.7: the reparse record's rows into a leaf (F-WR-134 R-11) */
	if (!ret && two)
		ret = create_rp_fill(tx, dir_id, c->rec, rlen, nkl, rp, rplen,
				     &c->nrec, &c->nrlen);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->ikey, sizeof(c->ikey),
					c->ival, ilen, 0);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->nkey, nkl,
					c->nrec ? c->nrec : c->rec,
					c->nrec ? c->nrlen : rlen,
					refs_wver_rf34(refs_wver_key(v)) ? 0 :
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
	u8 *nrec;		/* the record over its leaf page: 3.1/3.2, R-10 */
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

/* Room for the journal records of a folder's raw EFS restore (F-2) */
#define WN_EFS_DIR_USN		8

/*
 * The journal of a folder restored from its raw EFS stream (spec 054
 * T010; F-FEAT-072 F-2, refs_efsraw_journal()): one handle's File create
 * (attributes 0x14), Basic info change (0x10), Encryption change (0x4010)
 * and its Close (0x80048100, 0x4010) for the folder @sub in @dir_id; then
 * +0x40/+0x48 in its record @rec. On an error the records are dropped
 * again. Nothing without a journal.
 */
static int efs_dir_journal(const struct refs_wns_ctx *ns, u64 dir_id,
			   u64 sub, const u8 *name, u16 units, u8 *rec,
			   u32 rlen, u64 time)
{
	struct refs_efsraw_usn t[WN_EFS_DIR_USN];
	struct refs_wusn_hctx h = {};
	struct refs_wusn_ent ent;
	struct refs_wusn_mark m;
	u32 n = 0, i;
	int ret;

	if (!ns->usn)
		return 0;
	ret = refs_efsraw_journal(true, false, false, t, ARRAY_SIZE(t), &n);
	/* the last record is the Close of the reasons before it */
	if (!ret && (n < 2 || t[n - 1].reason !=
		     (t[n - 2].reason | REFS_USN_CLOSE)))
		ret = -EINVAL;
	if (ret)
		return ret;
	refs_wusn_mark(ns->usn, &m);
	for (i = 0; !ret && i < n; i++) {
		ret = usn_dir_ent(ns->usn->vkey, dir_id, sub, name, units, rec,
				  rlen, time, &ent);
		if (ret)
			break;
		ent.attributes = t[i].attr & WN_USN_ATTR_MASK;
		if (i + 1 == n)
			ret = refs_wusn_close_handle(ns->usn, &h, &ent);
		else
			ret = refs_wusn_note(ns->usn, &h, &ent, t[i].reason &
					     ~(i ? t[i - 1].reason : 0));
	}
	if (!ret)
		ret = usn_patch(ns, rec, rlen);
	if (ret)
		refs_wusn_rollback(ns->usn, &m);
	return ret;
}

/*
 * The mkdir of refs_wns_mkdir() and refs_wns_efs_restore_dir(): with @x
 * the new folder's standard information gets @x->attr and its record the
 * rows @x->rows before it is inserted (create_extra()), its reference in
 * the parent @x->attr with the directory bit (F-FEAT-072 F-4) and the
 * journal the records of a raw EFS restore (efs_dir_journal())
 */
static int wns_mkdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     struct refs_wids *ids, u64 dir_id, const u8 *name,
		     u16 units, u64 time, const struct refs_wns_extra *x,
		     u64 *new_id)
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
	bool cs, two = false;
	int ret;

	if (!tx || !ns || !ids || !name || !new_id)
		return -EINVAL;
	if (refs_wver_rf1x(wn_key(tx)))
		return x ? -EOPNOTSUPP :
		       refs_wname_check(name, units) ?:
		       v1x_mkdir(tx, ns, ids, dir_id, name, units, time, new_id);
	ret = refs_wns_policy_vbr(v, &pol);
	if (!ret)
		ret = refs_wobj_policy_get(refs_wver_key(v), &wp);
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
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
		       false, &c->own);
	if (!ret)
		ret = count_refused(tx, ns, dir_id);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->own.val, c->own.vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = efs_parent_ok((u32)attr, x);
	/*
	 * A restored folder under a parent with integrity or
	 * not-content-indexed: F-2 and F-4 show neither (not stated)
	 */
	if (!ret && x && (attr & (REFS_WREC_ATTR_INTEGRITY |
				  REFS_WREC_ATTR_NOT_INDEXED)))
		ret = -EOPNOTSUPP;
	if (ret)
		goto out;
	flags = refs_wrec_peek_si(wn_key(tx), c->own.val, REFS_WREC_F_FLAGS);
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
	ret = name_new(tx, ns, dir_id, cs, c->nkey, nkl, &c->hit);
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
	if (ret == -E2BIG && dir_two(v) && !x) {
		/* a long name: its row comes with the leaf (mkdir_two_rows()) */
		two = true;
		c->in.name_units = 1;
		ret = refs_wrec_new_dir(v, &c->in, c->rec, sizeof(c->rec), &rlen);
	}
	if (ret == -E2BIG)
		ret = -ENAMETOOLONG;
	/* attributes and rows before the first journal record (054) */
	if (!ret && x)
		ret = create_extra(tx, id, c->rec, &rlen, sizeof(okey), x);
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
	c->ref.attr = (x ? x->attr : refs_wrec_inherit((u32)attr, true)) |
		      REFS_WREC_ATTR_DIR_FORM;
	ret = refs_wdir_ref_val(pol->ref_row_len, &c->ref, c->rval);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, name, units, c->rkey,
					 &rkl);
	if (!ret)
		ret = refs_wobj_lsn(REFS_WLSN_CKPT, NULL, 0, &tx->base,
				    &c->orow.lsn);
	/* "File create" and with Close (F-WR-032 "create a directory") */
	if (!ret && x) {
		ret = efs_dir_journal(ns, dir_id, id, name, units, c->rec, rlen,
				      time);
	} else if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_dir_ent(wn_key(tx), dir_id, id, name, units, c->rec,
				  rlen, time, &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, c->rec, rlen,
					 REFS_USN_FILE_CREATE);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	c->wtc.tx = tx;
	c->wtc.table_id = id;
	c->wtc.own = NULL;
	c->wb.v = v;
	c->wb.ops = &refs_wtree_tx_ops;
	c->wb.ops_ctx = &c->wtc;
	c->wb.table_id = id;
	c->wb.schema = REFS_SCHEMA_DIRECTORY;
	c->wb.cmp = dir_cmp(tx);
	c->wb.cmp_ctx = ns->upcase;
	c->wb.upcase = ns->upcase;
	c->wb.root16 = root16;
	ret = sd_add(tx, ns, &c->sd, &c->ed);
	/*
	 * 3.1/3.2 (F-WR-131 W-2b): the name and `$I30` rows go to a leaf page
	 * of the folder's own table below its record
	 */
	if (!ret && refs_wver_rf31(refs_wver_key(v)))
		ret = mkdir31_rows(tx, v, &c->in, id, c->rec, rlen, &c->nrec,
				   &c->nrlen);
	else if (!ret && two)
		ret = mkdir_two_rows(tx, v, &c->in, units, c->rec, rlen,
				     &c->nrec, &c->nrlen);
	if (ret)
		goto fail;
	own = (struct refs_row){ .key = okey, .key_len = sizeof(okey),
				 .val = c->nrec ? c->nrec : c->rec,
				 .val_len = c->nrec ? c->nrlen : rlen,
				 .flags = refs_wver_rf34(refs_wver_key(v)) ? 0 :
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
	return wns_mkdir(tx, ns, ids, dir_id, name, units, time, NULL,
			 new_id);
}

/**
 * refs_wns_efs_restore_dir() - restore an encrypted folder from its raw
 *	EFS stream (spec 054 T010, FR-010; Windows' OpenEncryptedFileRaw
 *	with CREATE_FOR_IMPORT | CREATE_FOR_DIR, then WriteEncryptedFileRaw)
 * @tx: the transaction
 * @ns: upcase table, pending deletes, the journal (its handle @ns->usn_h
 *	is not used: the restore is one handle of its own, closed here)
 * @ids: as refs_wns_mkdir()
 * @dir_id: the parent's object ID
 * @name: the new name, UTF-16LE
 * @units: its length
 * @time: the operation time (FILETIME)
 * @r: the checked folder stream (refs_efsraw_parse(),
 *	refs_efsraw_restore_ok())
 * @new_id: set to the new folder's object ID
 *
 * The new, empty folder of refs_wns_mkdir() with the 0x100 rows of the
 * stream's $EFS body (refs_efsraw_efs_rows()) in its own record and
 * attributes 0x4000 in its standard information, 0x10004000 in its
 * reference in the parent (F-FEAT-072 F-4); the journal of one handle
 * 0x100 (0x14), 0x8100 (0x10), 0x48100 (0x4010) and 0x80048100 (0x4010)
 * (F-2). A folder stream is the header, the "10 19" name record and the
 * metadata record only (F-FEAT-071): no child and no data is restored.
 * One transaction step; no key is read or needed.
 *
 * Return: as refs_wns_mkdir() (-EEXIST for a name the parent has,
 * -EACCES in an encrypted parent); also, with the transaction untouched,
 * -EOPNOTSUPP for another version, a file stream, a parent with integrity
 * or not-content-indexed (not stated by F-2 and F-4), -E2BIG for a $EFS
 * body whose rows do not fit the folder record's one level.
 */
int refs_wns_efs_restore_dir(struct refs_wtx *tx,
			     const struct refs_wns_ctx *ns,
			     struct refs_wids *ids, u64 dir_id,
			     const u8 *name, u16 units, u64 time,
			     const struct refs_efsraw *r, u64 *new_id)
{
	struct refs_row rows[WN_NEW_RP_PARTS];
	struct refs_wns_extra x = { .attr = REFS_WREC_ATTR_EFS,
				    .efs_restore = true };
	u32 part, need, n = 0;
	u8 *buf;
	int ret;

	if (!tx || !ns || !ids || !name || !r || !new_id)
		return -EINVAL;
	if (refs_wver_key(tx->pc->v) != 14 || r->kind != REFS_EFSRAW_FOLDER)
		return -EOPNOTSUPP;
	ret = refs_efsraw_restore_ok(r, tx->pc->v->cluster_size);
	if (ret)
		return ret == -EINVAL ? -EOPNOTSUPP : ret;
	part = refs_wres_part_len(tx->pc->v, 16);
	need = refs_efsraw_efs_rows_buf(r->body_len, part, &n);
	if (!need || n > ARRAY_SIZE(rows))
		return -E2BIG;
	buf = refs_alloc(need);
	if (!buf)
		return -ENOMEM;
	ret = refs_efsraw_efs_rows(r->body, r->body_len, part, rows,
				   ARRAY_SIZE(rows), &n, buf, need);
	x.rows = rows;
	x.nrows = n;
	if (!ret)
		ret = wns_mkdir(tx, ns, ids, dir_id, name, units, time, &x,
				new_id);
	refs_free(buf);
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
	struct refs_wrc rc;	/* root 6 rows of its clusters (spec 055) */
	bool snaps;		/* the version writes snapshotted files (052) */
	bool layered;		/* a file with stream snapshots */
	struct refs_wsnap_iv *iv;	/* a layered file: the union (FR-013) */
	u32 niv;
	struct refs_wext_map lm;	/* its live element's rows (root 6) */
	bool lm_loaded;
	/* every element's rows root 6 counts, repeats kept (snap_names()) */
	struct refs_wsnap_iv *cn;
	u32 ncn;
	u32 ccn;
	struct refs_wcz cz;	/* compressed containers it releases (053) */
	bool efs;		/* an encrypted file: extents only (054) */
};

/*
 * Snapshots refuse where the version does not write them (spec 052:
 * their rows go with the record); non-resident named streams are noted
 * to be freed
 */
static int data_stream_chk(void *ctx, const struct refs_stream_ent *se)
{
	struct wn_data *d = ctx;

	if (se->snapshot)
		return d->snaps ? 0 : -EOPNOTSUPP;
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
static int data_ext_row_efs(void *ctx, const struct refs_row *row);

/*
 * A named stream's extent map; -EOPNOTSUPP for a multi-level table. The
 * named streams of an encrypted file are never resident and carry the
 * EFS marks (F-FEAT-072 F-5): opened for their extents only
 */
static int dstream_map(struct refs_wns_ctx const *ns, struct wn_data *d,
		       const struct wn_dstream *ds, struct refs_wext_map *m,
		       struct refs_stream_info *si)
{
	struct refs_stream *st = NULL;
	struct refs_tree_info ti;
	int ret = refs_stream_open_rec(ns->vol, &d->rv, d->efs ?
				       REFS_S_NAMED_EXT : REFS_S_NAMED,
				       ds->name, ds->units, &st);

	if (ret)
		return ret;
	refs_stream_stat(st, si);
	ret = refs_stream_rows_info(st, d->efs ? data_ext_row_efs :
				    data_ext_row, m, &ti);
	refs_stream_close(st);
	if (!ret && ti.root_level)
		ret = -EOPNOTSUPP;
	return ret;
}

static int data_ext_row(void *ctx, const struct refs_row *row)
{
	return refs_wext_load_row(ctx, row->val, row->val_len);
}

/*
 * A row of an encrypted file for the delete (spec 054): 0x850, 0x8D0 and
 * 0x840 (F-FEAT-039, F-FEAT-072 F-3, F-13) own their clusters as 0x50,
 * 0xD0 and 0x40 do, and the 0x40 rows of a restored sparse file (F-9,
 * F-13) as they are; the map is only freed, never stored, so the mark is
 * dropped from a copy
 */
static int data_ext_row_efs(void *ctx, const struct refs_row *row)
{
	u16 flags;
	u8 *v;
	int ret;

	if (row->val_len < REFS_WEXT_ROW_LEN)
		return -REFS_EFSCORRUPTED;
	flags = refs_le16(row->val + WN_EXT_FLAGS);
	if (flags == REFS_WEXT_UNWRITTEN)
		return refs_wext_load_row(ctx, row->val, row->val_len);
	if (flags != WN_EXT_EFS && flags != WN_EXT_EFS_INTEG &&
	    flags != WN_EXT_EFS_UNWR)
		return -EOPNOTSUPP;
	v = refs_alloc(row->val_len);
	if (!v)
		return -ENOMEM;
	memcpy(v, row->val, row->val_len);
	refs_put_le16(v + WN_EXT_FLAGS, flags & ~WN_EXT_EFS_MARK);
	ret = refs_wext_load_row(ctx, v, row->val_len);
	refs_free(v);
	return ret;
}

/*
 * Shared clusters (spec 055, 035 T030 to T033): the root 6 rows of the
 * clusters of @m inside [@vcn, @end) are loaded into @rc and checked
 * before any change; clusters with flag bits refuse (FR-005), shared ones
 * are copied on write or lowered by the data writer (refs_wdata_ctx.rc)
 */
static int rc_prepare(struct refs_wtx *tx, struct refs_wrc *rc,
		      const struct refs_wext_map *m, u64 vcn, u64 end)
{
	int ret;

	if (!m->n || vcn >= end)
		return 0;
	ret = refs_wrc_load(rc, tx, m, vcn, end);
	return ret ? ret : refs_wrc_check(rc, m, vcn, end);
}

/* Largest run of one rc_range() step (a run counts clusters in a u32) */
#define WN_RC_STEP	0x40000000u

/*
 * rc_prepare() for the clusters [@vlcn, @vlcn + @n) of a run of kind
 * @flags: the clusters a layered file releases (spec 052 with 055's rules)
 */
static int rc_range(struct refs_wtx *tx, struct refs_wrc *rc, u64 vlcn,
		    u64 n, u16 flags)
{
	struct refs_wext e = { .vlcn = vlcn, .flags = flags };
	struct refs_wext_map m = { .r = &e, .n = 1 };
	int ret = 0;

	while (!ret && n) {
		e.n = n > WN_RC_STEP ? WN_RC_STEP : (u32)n;
		ret = rc_prepare(tx, rc, &m, 0, U64_MAX);
		e.vlcn += e.n;
		n -= e.n;
	}
	return ret;
}

static void data_release(struct wn_data *d)
{
	if (d->s)
		refs_stream_close(d->s);
	if (d->loaded)
		refs_wext_free(&d->m);
	refs_free(d->ds);
	refs_free(d->tval);
	refs_wrc_free(&d->rc);
	refs_wcz_free(&d->cz);
	refs_free(d->iv);
	refs_free(d->cn);
	if (d->lm_loaded)
		refs_wext_free(&d->lm);
	memset(d, 0, sizeof(*d));
}

/*
 * The rows of one element that root 6 counts as names of their clusters
 * (F-WR-046 count rule: every extent row but those with 0x08 or 0x400,
 * in snapshot layers too; 0x60 rows name none): 0x50, checksummed and
 * 0x40 rows, appended to @d->cn with repeats
 */
static int snap_names(struct wn_data *d, const struct refs_wext_map *m)
{
	u32 i;

	for (i = 0; i < m->n; i++) {
		if (!refs_wsnap_own_row(m->r[i].flags))
			continue;
		if (d->ncn == d->ccn) {
			u32 nc = d->ccn ? 2 * d->ccn : 16;
			struct refs_wsnap_iv *x;

			if (nc < d->ccn)
				return -ENOMEM;
			x = refs_alloc((size_t)nc * sizeof(*x));
			if (!x)
				return -ENOMEM;
			if (d->cn)
				memcpy(x, d->cn, (size_t)d->ncn * sizeof(*x));
			refs_free(d->cn);
			d->cn = x;
			d->ccn = nc;
		}
		d->cn[d->ncn].start = m->r[i].vlcn;
		d->cn[d->ncn++].n = m->r[i].n;
	}
	return 0;
}

/*
 * The delete of a file with stream snapshots (spec 052 FR-013): the union
 * of the clusters the owning rows of all elements name (0x50, 0xD0,
 * 0x150, 0x40, 0x450; not 0x48, 0x58 or 0x60), each once (F-WR-035; a
 * 0x58 row names another layer's clusters, counted with that layer, or
 * freed own ones, F-FEAT-073 S-3 (b): it adds none); no
 * element may have data in a compressed container (FR-002) and every
 * element's table must be unchanged in this transaction (its pages go
 * with the file, drop_below())
 */
static int rec_clean_any(struct refs_wtx *tx, u64 holder, const u8 *val,
			 u32 len);
static int drop_below(struct refs_wtx *tx, u64 holder, const u8 *val,
		      u32 len);

static int data_layers(struct refs_wtx *tx, struct wn_data *d,
		       const struct refs_wext_geom *g0)
{
	struct refs_wext_geom g = *g0;
	u32 nl = refs_stream_layers(d->s), cap = 0, i;
	int ret = 0;

	g.layered = 1;
	d->layered = true;
	for (i = 0; !ret && i < nl; i++) {
		struct refs_wext_map m;
		const u8 *val;
		u64 elem, parent;
		u32 len;

		ret = refs_stream_layer(d->s, i, &elem, &parent, &val, &len);
		if (ret)
			break;
		refs_wext_init(&m, &g);
		ret = refs_stream_layer_rows(d->s, i, data_ext_row, &m, NULL);
		if (!ret)
			ret = refs_wcz_map(tx->cmap, &m);
		if (!ret)
			ret = refs_wsnap_union(&d->iv, &d->niv, &cap, &m);
		if (!ret)
			ret = snap_names(d, &m);
		/* the live element's rows stay for root 6 (snap_rc_union()) */
		if (elem == REFS_WSNAP_LIVE && !d->lm_loaded) {
			d->lm = m;
			d->lm_loaded = true;
		} else {
			refs_wext_free(&m);
		}
		if (!ret)
			ret = rec_clean_any(tx, d->rv.holder, val, len);
	}
	if (!ret)
		ret = refs_wsnap_union_done(d->iv, &d->niv);
	return ret;
}

/*
 * Root 6 of a layered file's delete (spec 052 FR-013 with spec 055's
 * rules), before any change: the rows of the live element's own rows and
 * of every cluster of the union, checked as written data
 * (refs_wrc_check(): flag bits refuse). The count rule counts every
 * element's rows but tombstones and weak copies (F-WR-046,
 * snap_rc_release()).
 */
static int snap_rc_union(struct refs_wtx *tx, struct wn_data *d)
{
	const struct refs_wext *r;
	int ret = 0;
	u32 i;

	/*
	 * every name of the file goes, so a counted 0x40 row (Windows' rows
	 * that alias lower clusters) is no "shared unwritten" case: the
	 * count drops by the file's names (snap_rc_release())
	 */
	for (i = 0; !ret && d->lm_loaded && i < d->lm.n; i++) {
		r = &d->lm.r[i];
		if (refs_wsnap_own_row(r->flags))
			ret = rc_range(tx, &d->rc, r->vlcn, r->n,
				       REFS_WEXT_WRITTEN);
	}
	for (i = 0; !ret && i < d->niv; i++)
		ret = rc_range(tx, &d->rc, d->iv[i].start, d->iv[i].n,
			       REFS_WEXT_WRITTEN);
	return ret;
}

/*
 * One cluster of a layered file's union goes (FR-013, F-WR-046 count
 * rule): with count E in its root 6 entry (names on the volume - 1) and L
 * names among the rows of all the file's elements that root 6 counts
 * (snap_names(): rows of snapshot layers count too, only rows with 0x08
 * or 0x400 do not; Windows' 0x40 rows that alias lower clusters make
 * such clusters shared, lab EXP-875 to EXP-878), the delete takes L
 * references. E >= L leaves other counted names: the count drops by L and
 * the cluster stays (@keep). E < L means the file held every counted
 * name: the count drops to 0 and the cluster is freed. No row or E = 0:
 * freed (one name at most, the file's).
 */
static int snap_rc_release(struct wn_data *d, u64 vlcn, bool *keep)
{
	u16 e = refs_wrc_entry(&d->rc, vlcn);
	u64 cnt = e & REFS_WRC_COUNT, l = 0, k;
	int ret = 0;
	u32 i;

	*keep = false;
	if (refs_wrc_cls_of(&d->rc, e) == REFS_WRC_FLAGGED)
		return -EOPNOTSUPP;	/* refused before any change */
	if (!cnt)
		return 0;
	for (i = 0; i < d->ncn; i++)
		if (vlcn >= d->cn[i].start && vlcn - d->cn[i].start < d->cn[i].n)
			l++;
	*keep = cnt >= l;
	for (k = 0; !ret && k < l && k < cnt; k++)
		ret = refs_wrc_dec(&d->rc, vlcn);
	return ret;
}

/*
 * data_free() of a layered file: the union, root 6 counts lowered where
 * shared (snap_rc_release()), then every table's pages
 */
static int data_free_layers(struct refs_wtx *tx, struct wn_data *d)
{
	u32 nl = refs_stream_layers(d->s), i;
	int ret = 0;

	for (i = 0; !ret && i < d->niv; i++) {
		u64 k, lcn;
		bool keep;

		for (k = 0; !ret && k < d->iv[i].n; k++) {
			ret = snap_rc_release(d, d->iv[i].start + k, &keep);
			if (ret || keep)
				continue;
			ret = refs_vlcn_to_lcn(tx->cmap, d->iv[i].start + k,
					       &lcn);
			if (!ret)
				ret = tx->al->free_at(tx->al_ctx, REFS_WA_DATA,
						      lcn, 1, NULL);
		}
	}
	for (i = 0; !ret && i < nl; i++) {
		const u8 *val;
		u64 elem, parent;
		u32 len;

		ret = refs_stream_layer(d->s, i, &elem, &parent, &val, &len);
		if (!ret)
			ret = drop_below(tx, d->rv.holder, val, len);
	}
	return ret;
}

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
	bool integ;
	u32 i;
	int ret;

	memset(d, 0, sizeof(*d));
	if (!ns->vol)
		return -EOPNOTSUPP;
	{
		const struct refs_wpolicy_feat *fp;

		d->snaps = !refs_wpolicy_feat_get(refs_wver_key(tx->pc->v), &fp) &&
			   fp->snap_write;
	}
	d->rv.val = rec;
	d->rv.len = len;
	d->rv.holder = holder;
	ret = refs_record_parse(rec, len, REFS_REC_FILE, &d->rv.rec);
	/*
	 * an encrypted file (054, F-FEAT-072 F-7): its clusters are freed
	 * by the plain rules; the streams open for their extents only
	 */
	d->efs = !ret && (d->rv.rec.attributes_raw & REFS_ATTR_ENCRYPTED);
	if (!ret)
		ret = refs_stream_list_rec(ns->vol, &d->rv, data_stream_chk, d);
	if (!ret)
		ret = refs_stream_open_rec(ns->vol, &d->rv, d->efs ?
					   REFS_S_DATA_EXT : REFS_S_DATA_RAW,
					   NULL, 0, &d->s);
	if (!ret)
		ret = refs_wext_geom_ck(tx->pc->v, tx->base.flags, &g);
	if (ret)
		goto fail;
	refs_stream_stat(d->s, &d->info);
	refs_wext_init(&d->m, &g);
	d->loaded = true;
	if (!d->info.resident && refs_stream_layers(d->s) > 1) {
		memset(&ti, 0, sizeof(ti));
		ret = d->snaps ? data_layers(tx, d, &g) : -EOPNOTSUPP;
	} else {
		ret = refs_stream_rows_info(d->s, d->efs ? data_ext_row_efs :
					    data_ext_row, &d->m, &ti);
	}
	/*
	 * pages below the record's or the table's root go with the file, at
	 * any depth (data_free(), drop_below(); F-WR-045)
	 */
	if (!ret)
		ret = rec_clean(tx, holder, rec, len);
	if (!ret && ti.root_level)
		ret = data_tval(tx, holder, d->rv.val, d->rv.len, d);
	/*
	 * the named streams' maps load as the data's does; every cluster is
	 * released: the root 6 rows of the data's and the named streams'
	 * clusters, checked before any change (spec 055), and the compressed
	 * ones prepared for F-WR-083 (1) (spec 053 Story 2)
	 */
	integ = d->rv.rec.attributes_raw & REFS_WREC_ATTR_INTEGRITY;
	if (!ret)
		ret = rc_prepare(tx, &d->rc, &d->m, 0, U64_MAX);
	if (!ret && !d->layered)
		ret = refs_wcz_prepare(&d->cz, tx, &d->m, 0, U64_MAX,
				       d->rc.n ? &d->rc : NULL, integ);
	for (i = 0; !ret && i < d->nds; i++) {
		struct refs_wext_map sm;
		struct refs_stream_info si;

		refs_wext_init(&sm, &g);
		ret = dstream_map(ns, d, &d->ds[i], &sm, &si);
		if (!ret)
			ret = rc_prepare(tx, &d->rc, &sm, 0, U64_MAX);
		if (!ret)
			ret = refs_wcz_prepare(&d->cz, tx, &sm, 0, U64_MAX,
					       d->rc.n ? &d->rc : NULL, integ);
		refs_wext_free(&sm);
	}
	/* a layered file: root 6 for its union (snap_rc_union()) */
	if (!ret && d->layered)
		ret = snap_rc_union(tx, d);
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
		.rc = d->rc.n ? &d->rc : NULL,
		.cz = d->cz.n ? &d->cz : NULL,
	};
	struct refs_wext_geom g;
	u32 i;
	int ret = 0;

	if (!d->info.resident && d->m.n)
		ret = refs_wdata_truncate(&c, 0);
	if (!ret && d->layered)
		ret = data_free_layers(tx, d);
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
	/* the lowered counts of shared clusters (F-WR-046 "Delete") */
	if (!ret)
		ret = refs_wrc_store(&d->rc, tx);
	/* the released compressed clusters (F-WR-083 (1), spec 053) */
	if (!ret)
		ret = refs_wcz_store(&d->cz, tx);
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
	ret = dir_find(tx, ns, dir, okey, sizeof(okey), false,
		       own);
	if (!ret)
		ret = dir_parent(tx, dir, own->val, own->vlen, parent, buf,
				 &units);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, buf, units,
					 buf + 2 * REFS_NS_NAME_MAX, &kl);
	if (!ret)
		ret = dir_find(tx, ns, *parent,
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
		ret = refs_wrec_get_si(wn_key(tx), rec, len,
				       REFS_WREC_F_ORIG_NUMBER, &onum);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), rec, len,
				       REFS_WREC_F_ORIG_DIR, &odir);
	if (ret || (!onum && !odir))
		return ret;
	if (!onum != !odir)
		return -REFS_EFSCORRUPTED;
	refs_wdir_id_key(onum, fw->key);
	ret = dir_find(tx, ns, odir, fw->key, sizeof(fw->key),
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

	return !refs_wver_rf34(refs_wver_key(v)) && refs_wns_rules34(v) ? -EOPNOTSUPP :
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
	return refs_wrec_get_si(wn_key(tx), rec, len, REFS_WREC_F_NUMBER,
				number);
}

struct wn_taken {
	u8 vkey;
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
	if (refs_wrec_get_si(c->vkey, row->val, row->val_len,
			     REFS_WREC_F_NUMBER, &n))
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
	struct wn_taken c = { .vkey = wn_key(tx), .number = number };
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
	ret = dir_find(tx, ns, dir_id, ikey,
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
	if (refs_wver_rf34(refs_wver_key(v)) || !refs_wns_rules34(v))
		return 0;
	ret = refs_wrec_get_si(wn_key(tx), src->val, src->vlen,
			       REFS_WREC_F_ORIG_NUMBER, &onum);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), src->val, src->vlen,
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

/*
 * The entry @name of @dir_id as the directory compares names; -ENOTUNIQ as
 * name_find()
 */
static int entry_find_ex(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const u8 *name, u16 units,
			 struct wn_del *c)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	const struct refs_wns_policy *pol;
	bool cs;
	u64 flags = 0;
	u16 kl;
	int ret = refs_wns_policy_vbr(tx->pc->v, &pol);

	if (ret)
		return ret;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
		       false, &c->own);
	if (ret)
		return ret;
	if (c->own.vlen >= REFS_REC_IHDR_OFF)
		flags = refs_wrec_peek_si(wn_key(tx), c->own.val,
					  REFS_WREC_F_FLAGS);
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units, c->key, &kl);
	if (ret)
		return ret;
	cs = pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE);
	return name_find(tx, ns, dir_id, cs, c->key, kl, &c->src, NULL);
}

/* An entry to work on: a name that is none of several equal ones is none */
static int entry_find(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, struct wn_del *c)
{
	int ret = entry_find_ex(tx, ns, dir_id, name, units, c);

	return ret == -ENOTUNIQ ? -ENOENT : ret;
}

/* A name about to be made: -ENOENT when it is free, 0 with the one in @c */
static int entry_new(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, struct wn_del *c)
{
	int ret = entry_find_ex(tx, ns, dir_id, name, units, c);

	return ret == -ENOTUNIQ ? -EEXIST : ret;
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
static int rec_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, u64 holder, const u8 *key, u16 klen,
		     const u8 *rec, u32 len);

/*
 * Convert the record in the found row @r of @holder's table (a file's 0x30
 * sub-type 1 row, or a directory's own 0x10 row with @dir) when it has an
 * older form than the volume's (F-WR-129), as Windows does when it opens
 * it (F-REC-083, F-WR-126): the converted value and its row flags replace
 * the row, and pages below a record whose rows the conversion embedded go
 * back to the allocator (drop_below()). A record the conversion does not
 * cover is refused (-EOPNOTSUPP, logged) before any change; a folder whose
 * long name does not fit a 3.7 record gets its rows in a new leaf (F-WR-129
 * "Spilled records", F-WR-138: H for a folder of a 3.4 volume); one whose
 * pages changed earlier in the transaction asks for a commit (-EAGAIN).
 * After the first change an error fails the transaction.
 */
static int conv_row(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 holder, const struct wn_row *r, bool dir)
{
	enum refs_wconv_from from;
	struct wn_edit *ed;
	const char *why = NULL;
	struct wn_redit name = {};
	u8 *out, *two = NULL;
	u16 flags = r->flags;
	u32 olen = 0;
	int ret;

	if (r->vlen < REFS_REC_IHDR_OFF)
		return 0;	/* the operation's own checks report it */
	from = refs_wconv_kind(refs_wver_key(tx->pc->v),
			       refs_le32(r->val + REFS_IROOT_SCHEMA_OFF), dir);
	if (from == REFS_WCONV_NONE)
		return 0;
	ret = from == REFS_WCONV_OTHER ? -EOPNOTSUPP :
	      rec_root_clean(tx, holder, r->val, r->vlen);
	if (ret == -EOPNOTSUPP)
		why = "a record of another version";
	if (ret)
		goto refused;
	out = refs_alloc(REFS_WCONV_MAX + REFS_WREC_ROWBUF);
	ed = refs_zalloc(sizeof(*ed));
	if (!out || !ed) {
		refs_free(out);
		refs_free(ed);
		return -ENOMEM;
	}
	ret = refs_wconv_record(tx->pc->v, tx->pc, tx->cmap, r->val, r->vlen,
				dir, holder, out, REFS_WCONV_MAX, &olen, &flags,
				&why);
	if (ret == -EOPNOTSUPP && dir && from == REFS_WCONV_FROM34 &&
	    refs_wver_key(tx->pc->v) == 7 &&
	    refs_le64(r->val + REFS_IROOT_PAGES_BELOW_OFF)) {
		ret = refs_wconv_dir_split(tx->pc->v, tx->pc, tx->cmap, r->val,
					   r->vlen, holder, out, REFS_WCONV_MAX,
					   &olen, &name.row, out + REFS_WCONV_MAX,
					   REFS_WREC_ROWBUF, &why);
		if (!ret)
			flags = REFS_ROW_FLAG_EMBEDDED;
	}
	/*
	 * 3.14 lays a converted record out at its length, up to 3,856 bytes
	 * (F-WR-129 "Spilled records"); the record writer edits an embedded
	 * root up to the size rule of F-WR-114 part 2 for the row's key
	 * (refs_wtree_emb_cap(): 4,096 less the key at 16 KiB pages) and
	 * would refuse the operation's own edit of a longer one after its
	 * first change
	 */
	if (!ret && refs_wver_key(tx->pc->v) == 14 &&
	    olen > refs_wtree_emb_cap(tx->pc->v,
				      refs_le32(out + REFS_IROOT_SCHEMA_OFF),
				      r->klen)) {
		why = "a converted record larger than the writer edits";
		ret = -EOPNOTSUPP;
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	if (name.row.key)
		ret = rec_edit(tx, holder, out, olen, r->klen, &name, 1, &two,
			       &olen);
	if (!ret)
		ret = edit_open(tx, ns, holder, ed);
	if (!ret)
		ret = refs_wtree_update(&ed->wt, r->key, r->klen,
					two ? two : out, olen, flags);
	if (!ret)
		ret = edit_close(ed);
	if (!ret && two)
		ret = rec_slots(tx, ns, holder, holder, r->key, r->klen, two,
				olen);
	/* the rows left their old pages; a 3.7 record keeps them on 3.14 */
	if (!ret && refs_le64(r->val + REFS_IROOT_PAGES_BELOW_OFF) &&
	    (two || !refs_le64(out + REFS_IROOT_PAGES_BELOW_OFF)))
		ret = drop_below(tx, holder, r->val, r->vlen);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(two);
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
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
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
	if (refs_wver_rf34(refs_wver_key(tx->pc->v)))
		return 0;	/* no 0x40 rows before 3.7 */
	ret = conv_dir(tx, ns, e.dir_id);
	if (ret)
		return ret;
	refs_wdir_rec40_key(e.file_number, e.dir_id, rkey);
	ret = dir_find(tx, ns, e.dir_id, rkey, sizeof(rkey),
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
	const struct refs_wns_policy *pol = NULL;
	struct refs_pageref root;
	struct refs_row row = {};
	struct wn_row own = {};
	struct wn_del *c;
	bool cs, rf1x;
	u64 flags = 0;
	bool dirty = false;
	u16 kl;
	int ret;

	if (!tx || !ns || !name || !out || !namebuf || !changed)
		return -EINVAL;
	rf1x = refs_wver_rf1x(refs_wver_key(tx->pc->v));
	*changed = false;
	if (!units || units > REFS_NS_NAME_MAX)
		return -ENOENT;
	/* 1.x has no rule of its own and no case-sensitive folder */
	ret = rf1x ? 0 : refs_wns_policy_vbr(tx->pc->v, &pol);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
		       false, &c->own);
	if (ret == -ENOENT)
		ret = -ENOTDIR;	/* no own record: not a directory's table */
	if (ret)
		goto out;
	if (c->own.vlen >= REFS_REC_IHDR_OFF)
		flags = refs_wrec_peek_si(wn_key(tx), c->own.val,
					  REFS_WREC_F_FLAGS);
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units, c->key, &kl);
	if (ret)
		goto out;
	cs = pol && pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE);
	ret = name_find(tx, ns, dir_id, cs, c->key, kl, &c->src, &dirty);
	if (ret == -ENOTUNIQ)
		ret = -ENOENT;	/* as refs_ns_lookup() */
	if (ret)
		goto out;
	row.key = c->src.key;
	row.key_len = c->src.klen;
	row.val = c->src.val;
	row.val_len = c->src.vlen;
	row.flags = c->src.flags;
	ret = refs_ns_row_entry_ex(&row, dir_id, rf1x, out);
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

		if (refs_wver_rf34(refs_wver_key(tx->pc->v))) {
			ret = -EAGAIN;	/* the reader refuses it */
			goto out;
		}
		refs_wdir_rec40_key(out->file_number, out->dir_id, rkey);
		ret = dir_find_ex(tx, ns, out->dir_id, rkey,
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
	ret = dir_find(tx, ns, out->dir_id, okey,
		       sizeof(okey), false, &own);
	if (!ret)
		out->rec_err = refs_record_parse_ex(own.val, own.vlen,
						    REFS_REC_DIR, rf1x,
						    &out->rec);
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
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
		       false, &own);
	if (ret == -ENOENT)
		ret = -ENOTDIR;
	if (!ret)
		ret = refs_record_parse_ex(own.val, own.vlen, REFS_REC_DIR,
					   refs_wver_rf1x(wn_key(tx)), r);
	row_free(&own);
	return ret;
}

/*
 * What the 2.4 entry gate lets a namespace change meet (refs_wgate_entry()):
 *  - WN_GATE_DEL, the delete of a name (unlink, rmdir, the target of a
 *    replacing rename): reparse points of every tag (spec 051 FR-001; the
 *    record goes whole, nothing tag-specific stays: F-WR-114 junction and
 *    symlink deletes, F-WR-074 no reparse index, F-USN-008) and encrypted
 *    entries (054 FR-002; F-WR-084, F-WR-045); a deduplicated file stays
 *    refused (F-WR-081: its data is in the chunk store);
 *  - WN_GATE_REN, a rename in place and a folder move: the same and the
 *    deduplicated file (051 FR-001, F-WR-081); a folder's reference row is
 *    carried byte for byte, its tag (+0x44, F-NS-016) and attributes
 *    (+0x40) included;
 *  - times and attributes: encrypted entries only (054 FR-002; on
 *    reparse entries gap R-7).
 * REFS_WGATE_F_EFS counts only where EFS entries are written (3.14).
 */
#define WN_GATE_DEL	(REFS_WGATE_F_REPARSE | REFS_WGATE_F_EFS)
#define WN_GATE_REN	(WN_GATE_DEL | REFS_WGATE_F_DEDUPTAG)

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
	if (refs_wver_rf1x(wn_key(tx)))
		return v1x_unlink(tx, ns, dir_id, name, units, time);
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
		else if (refs_wver_rf34(refs_wver_key(tx->pc->v)))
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
			 WN_GATE_DEL);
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
		ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
				       REFS_WREC_F_NUMBER, &number);
		if (!ret && refs_wver_key(tx->pc->v) == 7)
			f = refs_wpend_file_find(ns->pend, dir_id, number);
		/*
		 * 3.7, an open file: its only name is the one every handle
		 * was opened through, which stays until the last close
		 * (F-USN-010; refs_wns_hhide())
		 */
		if (!ret && f && f->handles && !ns->usn_open_delete)
			ret = hc == WN_HC_REPLACE ? -EBUSY : -EOPNOTSUPP;
		if (!ret)
			ret = usn_ent(wn_key(tx), dir_id, c->src.key + 4,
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
	if (refs_wver_rf1x(wn_key(tx)))
		return v1x_rmdir(tx, ns, dir_id, name, units, time);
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
	/* a reparse folder of any tag goes as a folder does (F-WR-114) */
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, sub, okey, sizeof(okey), false,
		       &c->drec);
	if (!ret)
		ret = entry_gate(tx, sub, c->drec.val, c->drec.vlen, true,
				 WN_GATE_DEL);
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
		ret = usn_dir_ent(wn_key(tx), dir_id, sub, c->src.key + 4,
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
	bool has;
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
		/*
		 * moved in this transaction: the base still has its old
		 * parent, so commit first here as well (spec 060 FR-005)
		 */
		ret = refs_pc_has(tx, u.parent, dir, &has);
		if (!ret && !has)
			ret = -EAGAIN;
		if (ret)
			return ret;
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
	if (refs_wver_key(tx->pc->v) != 14 || len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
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
	int ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);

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
	if (refs_wver_rf31(refs_wver_key(tx->pc->v))) {
		ret = rec_edit_flags(tx, holder, rec, len, rklen, ed, n, &out,
				     &olen, WN_EDIT_DRY);
		refs_free(out);
		return ret;
	}
	if (refs_wver_key(tx->pc->v) != 14 || len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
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
	int ret = refs_wrec_get_si(wn_key(tx), rec, len, REFS_WREC_F_ATTR,
				   &attr);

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

/*
 * 3.3 to 3.7: a new folder's own record @rec, made with the first unit of the
 * name, gets the name row of all @units, which it has no room for: the
 * record becomes a root over one leaf page of the folder's own table, all
 * its rows in key order there (F-WR-134 R-12, F-WR-095)
 */
static int mkdir_two_rows(struct refs_wtx *tx, const struct refs_vbr *v,
			  struct refs_wrec_new *in, u16 units, const u8 *rec,
			  u32 len, u8 **out, u32 *olen)
{
	struct wn_redit ed[2] = {};
	struct refs_row was[2], rows[2];
	u8 *buf = refs_alloc(4 * REFS_WREC_ROWBUF);
	int ret;

	if (!buf)
		return -ENOMEM;
	ret = refs_wrec_dir_rows(v, in, was, buf);
	in->name_units = units;
	if (!ret)
		ret = refs_wrec_dir_rows(v, in, rows, buf + 2 * REFS_WREC_ROWBUF);
	if (!ret) {
		ed[0].row = (struct refs_row){ .key = was[0].key,
					       .key_len = was[0].key_len };
		ed[1].row = rows[0];
		ret = rec_edit(tx, in->holder, rec, len, REFS_WDIR_OWN_KEY_LEN,
			       ed, 2, out, olen);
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
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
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

static int fmove_rec_check(u8 vkey, const u8 *rec, u32 len, bool rp);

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
	ret = dir_find(tx, ns, holder, rkey, sizeof(rkey),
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
static int ref_of_rec(u8 vkey, const struct refs_wns_policy *pol, const u8 *rec,
		      u32 len, u64 number, u64 holder, u8 *val)
{
	struct refs_wdir_ref r = { .number = number, .dir = holder };
	u64 v64;
	int ret, i;

	for (i = 0; i < 4; i++) {
		ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_CTIME + i,
				       &r.times[i]);
		if (ret)
			return ret;
	}
	ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ALLOC, &r.alloc);
	if (!ret)
		ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_SIZE,
				       &r.size);
	if (!ret)
		ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &v64);
	if (ret)
		return ret;
	r.attr = (u32)v64;
	/* every name's reference carries the tag (F-WR-134 R-6, F-NS-016) */
	r.reparse = refs_wrec_peek_si(vkey, rec, REFS_WREC_F_REPARSE);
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
	u16 ea_size;	/* of every reference row (F-FEAT-080) */
	u16 ea_pad;
	bool rp;	/* the operation takes a reparse file (link_rp()) */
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
static int usn_link_ent(u8 vkey, const struct wn_link *l, u64 number,
			u64 holder, const u8 *rec, u32 len, u64 time,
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
	ret = usn_ent(vkey, n->parent, n->name, n->units, rec, len, time, ent);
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
static int ea_fits(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		   u16 rklen, const struct wn_redit *re, u32 ne);

/* +0x4A of a reference row, from the two EA sizes (F-FEAT-080) */
static u16 ea_pad_of(u32 packed, u32 unpacked)
{
	return unpacked < packed || unpacked - packed > U16_MAX ? 0 :
	       (u16)(unpacked - packed);
}

/*
 * The EA sizes of the record @rec of @holder as its reference rows have them:
 * the packed one and ea_pad_of(), from its 0xD0 row (F-FEAT-055); both 0
 * without EAs, which only 3.14 has
 */
static int rec_ea_sizes(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
			u16 *size, u16 *pad)
{
	struct wn_row row;
	u32 full = 0;
	int ret;

	*size = 0;
	*pad = 0;
	if (wn_key(tx) != 14 || !refs_wrec_peek_si(14, rec, REFS_WREC_F_EA))
		return 0;
	ret = rec_find_type(tx, holder, rec, len, REFS_ATTR_EA_INFO, &row);
	if (ret)
		return ret == -ENOENT ? -REFS_EFSCORRUPTED : ret;
	ret = refs_ea_sizes(row.val, row.vlen, size, &full);
	if (!ret)
		*pad = ea_pad_of(*size, full);
	row_free(&row);
	return ret;
}

/*
 * Has the one-level 3.14 record @rec already more bytes than a 0x40 row leaves it?
 * Its key is longer than that of a one-letter name, so the room is less
 */
static bool rec40_full(const struct refs_wtx *tx, const u8 *rec, u32 len)
{
	return wn_key(tx) == 14 && !rec[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF] &&
	       len > refs_wtree_emb_cap(tx->pc->v, REFS_SCHEMA_FILE_314,
					REFS_WDIR_REC40_KEY_LEN);
}

/*
 * A record with EAs that takes the name rows @re must stay one level: what it
 * looks like past that is not known (gap E-3), and the first page would come
 * after the point of no return
 */
static int name_rows_fit(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
			 const struct wn_redit *re, u32 ne, u16 ea_size)
{
	if (!ea_size || rec[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF])
		return 0;
	if (rec40_full(tx, rec, len))
		return -ENOSPC;
	return ea_fits(tx, holder, rec, len, REFS_WDIR_REC40_KEY_LEN, re, ne);
}

/*
 * Reparse files in the 0x40 record form (spec 051 FR-001, FR-016;
 * F-WR-134 R-6, R-7): on 3.7 and 3.14 a hard link or a move makes it,
 * every name's reference row carrying the attributes (0x420) and the tag
 * (ref_of_rec()). The operations that set wn_link.rp take such a file: a
 * new name, unlink, rename, move, times and attributes, the journal's
 * close; data, named streams and EAs through a 0x40 record do not (not
 * stated for this form), nor does any operation on 3.4 (no 0x40 records
 * there: hard links are refused, F-WR-055, the record moves whole).
 */
static bool link_rp(u8 vkey)
{
	return vkey == 7 || vkey == 14;
}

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

/*
 * spec 056 FR-012: a linked file whose 0x40 record lies in a refused
 * directory, or one of whose names does, is refused while the operation
 * still checks (names_sync() would meet that directory after the point
 * of no return)
 */
static int names_dmg(struct refs_wtx *tx, u64 holder,
		     const struct wn_names *nm)
{
	u32 i;

	if (refs_dmg_blocked(tx->pc, holder))
		return -EIO;
	for (i = 0; i < nm->count; i++)
		if (refs_dmg_blocked(tx->pc, nm->n[i].parent))
			return -EIO;
	return 0;
}

/* The 0x40 record of file (@number, @holder): as link_load() */
static int link_load_id(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 holder, u64 number, struct wn_link *l)
{
	u16 low = 0;
	int ret;

	refs_wdir_rec40_key(number, holder, l->rkey);
	ret = dir_find(tx, ns, holder, l->rkey,
		       sizeof(l->rkey), false, &l->r40);
	if (ret == -ENOENT)
		ret = -REFS_EFSCORRUPTED;
	/*
	 * the namespace operations (@rp set) take encrypted files' names
	 * as plain ones (054, F-FEAT-072 F-6, F-7); data changes do not
	 */
	if (!ret)
		ret = entry_gate(tx, holder, l->r40.val, l->r40.vlen, false,
				 (l->rp ? REFS_WGATE_F_EFS : 0) |
				 (l->rp && link_rp(refs_wver_key(tx->pc->v)) ?
				  REFS_WGATE_F_REPARSE : 0));
	if (!ret)
		ret = rec_keys_known(tx, holder, l->r40.val, l->r40.vlen, &low);
	if (!ret)
		ret = rec_names(tx, holder, l->r40.val, l->r40.vlen, &l->names);
	if (!ret)
		ret = names_dmg(tx, holder, &l->names);
	if (ret)
		return ret;
	l->rec = refs_alloc(l->r40.vlen);
	if (!l->rec)
		return -ENOMEM;
	memcpy(l->rec, l->r40.val, l->r40.vlen);
	l->rlen = l->r40.vlen;
	return rec_ea_sizes(tx, holder, l->rec, l->rlen, &l->ea_size, &l->ea_pad);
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
 * The EA fields of the 84-byte reference row @rval, whose other bytes there are
 * 0 (F-FEAT-080): +0x48 the packed EA size, +0x4A what the unpacked one has more
 */
static void ref_ea_put(const struct refs_wns_policy *pol, u8 *rval, u16 size,
		       u16 pad)
{
	if (pol->ref_row_len <= WN_REF_EA)
		return;
	refs_put_le16(rval + WN_REF_EA, size);
	refs_put_le16(rval + WN_REF_EA_PAD, pad);
}

/*
 * Every listed name but @skip (-1 for none) gets its reference row in its
 * parent rewritten from the record @rec (the copies of F-NS-012 to
 * F-NS-015) and the file's EA sizes (@l->ea_size, @l->ea_pad); a reference row that
 * does not name (@number, @holder) is corruption. After the first change:
 * errors fail the transaction.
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
			ret = dir_find(tx, ns, n->parent, l->okey,
				       kl, false, &l->ref);
		if (!ret && (!ref_len_ok(tx->pc->v, pol, l->ref.vlen) ||
			     refs_le64(l->ref.val) != number ||
			     refs_le64(l->ref.val + 8) != holder))
			ret = -REFS_EFSCORRUPTED;
		if (!ret)
			ret = ref_of_rec(wn_key(tx), pol, l->nrec, l->nrlen,
					 number, holder, l->rval);
		if (!ret)
			ref_ea_put(pol, l->rval, l->ea_size, l->ea_pad);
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
	int ret = refs_wrec_name_row(refs_wver_key(tx->pc->v), parent, name, units,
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
	/* 1.x has one name per file (F-V1X-018) */
	if (refs_wver_rf1x(wn_key(tx)))
		return -EPERM;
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
	l->rp = true;
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (!ret)
		ret = count_refused(tx, ns, to);
	if (ret)
		goto out;
	first = refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD;
	if (first) {
		u8 vkey = refs_wver_key(tx->pc->v);

		/* reparse files: 3.7 and 3.14 (F-WR-134 R-6), not dedup */
		holder = dir_id;
		/*
		 * encrypted files on 3.14 (054, F-FEAT-072 F-6): every name's
		 * reference carries the record's attributes, the 0x100 row
		 * goes with the record untouched
		 */
		ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
				 REFS_WGATE_F_EFS |
				 (link_rp(vkey) ? REFS_WGATE_F_REPARSE : 0));
		if (!ret)
			ret = fmove_rec_check(vkey, c->src.val, c->src.vlen,
					      link_rp(vkey));
		if (!ret)
			ret = rec_keys_known(tx, dir_id, c->src.val, c->src.vlen,
					     &low);
		if (!ret && low && low <= 0x39)
			ret = -EOPNOTSUPP;
		if (!ret)
			ret = id_row_check(tx, ns, dir_id, &c->src, l->ikey,
					   &l->idr);
		if (!ret)
			ret = refs_wrec_get_si(wn_key(tx), c->src.val,
					       c->src.vlen, REFS_WREC_F_NUMBER,
					       &number);
		if (ret)
			goto out;
		l->rec = refs_alloc(c->src.vlen);
		ret = l->rec ? 0 : -ENOMEM;
		if (ret)
			goto out;
		memcpy(l->rec, c->src.val, c->src.vlen);
		l->rlen = c->src.vlen;
		ret = rec_ea_sizes(tx, dir_id, l->rec, l->rlen, &l->ea_size,
				   &l->ea_pad);
		if (!ret)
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
	ret = entry_new(tx, ns, to, nname, nunits, t);
	if (!ret)
		ret = -EEXIST;
	if (ret != -ENOENT)
		goto out;
	/* the record: change time, archive bit, link count (F-WR-055) */
	ret = refs_wrec_get_si(wn_key(tx), l->rec, l->rlen, REFS_WREC_F_LINKS,
			       &links);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), l->rec, l->rlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret && links != l->names.count)
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), l->rec, l->rlen,
					 REFS_WREC_F_LINKS, links + 1);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), l->rec, l->rlen,
					 REFS_WREC_F_ATTR,
					 attr | REFS_WREC_ATTR_ARCHIVE);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), l->rec, l->rlen,
					 REFS_WREC_F_CHTIME, time);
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
		ret = name_rows_fit(tx, holder, l->rec, l->rlen, l->re, ne,
				    l->ea_size);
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

		ret = usn_ent(wn_key(tx), to, nname, nunits, l->rec, l->rlen,
			      time, &ent);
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
		ret = ref_of_rec(wn_key(tx), pol, l->nrec, l->nrlen, number,
				 holder, l->rval);
	if (!ret) {
		ref_ea_put(pol, l->rval, l->ea_size, l->ea_pad);
		ret = edit_open(tx, ns, holder, &l->ed);
	}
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
	/* the new name's row, after names_sync() used the buffer */
	if (!ret && !first) {
		ret = ref_of_rec(wn_key(tx), pol, l->nrec, l->nrlen, number,
				 holder, l->rval);
		if (!ret)
			ref_ea_put(pol, l->rval, l->ea_size, l->ea_pad);
	}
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
	if (refs_wver_key(tx->pc->v) != 7 || holder == REFS_NS_ROOT)
		return 0;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, holder, okey, sizeof(okey),
		       false, &l->hrec);
	if (!ret)
		ret = dir_parent(tx, holder, l->hrec.val, l->hrec.vlen, &parent,
				 l->hname, &units);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, l->hname, units,
					 l->okey, &kl);
	if (ret)
		return ret;
	ret = dir_find(tx, ns, parent, l->okey, kl, false,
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
	bool v7 = refs_wver_key(tx->pc->v) == 7;
	u32 q0 = ns->usn->queued;
	int other = 0, ret;

	if (k < 0)
		return -EOPNOTSUPP;
	uc->f = v7 ? refs_wpend_file_find(ns->pend, holder, number) : NULL;
	ret = usn_ent(wn_key(tx), dir_id, name, units, l->rec, l->rlen, time,
		      &rm);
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
	} else if (ns->usn_open_delete && refs_wver_key(tx->pc->v) == 14) {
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
	l->rp = true;
	if (ns->usn)
		refs_wusn_mark(ns->usn, &um);
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = link_load(tx, ns, dir_id, &c->src, l, &holder, &number);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), l->rec, l->rlen,
				       REFS_WREC_F_LINKS, &links);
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
		ret = dir_find(tx, ns, holder, l->ikey,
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
		ret = refs_wrec_patch_si(wn_key(tx), l->rec, l->rlen,
					 REFS_WREC_F_LINKS, links - 1);
		if (!ret)
			ret = refs_wrec_patch_si(wn_key(tx), l->rec, l->rlen,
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
 * The name rows of the 0x40 record @l of @holder for a rename of its name @src
 * of @from to @nname of @to, into @l->re
 */
static int rename_ref_rows(struct refs_wtx *tx, struct wn_link *l, u64 holder,
			   u64 from, const struct wn_row *src, u64 to,
			   const u8 *nname, u16 nunits)
{
	int ret = link_name_row(tx, l, 0, from, src->key + 4,
				(src->klen - 4) / 2, true);

	if (!ret)
		ret = link_name_row(tx, l, 1, to, nname, nunits, false);
	return ret ? ret : name_rows_fit(tx, holder, l->rec, l->rlen, l->re, 2,
					 l->ea_size);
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
	l->rp = true;
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = link_load(tx, ns, from, src, l, &holder, &number);
	if (ret)
		goto out;
	k = names_find(&l->names, from, src->key + 4, (src->klen - 4) / 2);
	ret = refs_wrec_patch_si(wn_key(tx), l->rec, l->rlen,
				 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = rename_ref_rows(tx, l, holder, from, src, to, nname,
				      nunits);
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

		ret = usn_ent(wn_key(tx), from, src->key + 4,
			      (src->klen - 4) / 2, l->rec, l->rlen, time, &o);
		if (!ret)
			ret = usn_ent(wn_key(tx), to, nname, nunits, l->rec,
				      l->rlen, time, &n);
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
		ret = ref_of_rec(wn_key(tx), pol, l->nrec, l->nrlen, number,
				 holder, l->rval);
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
		ret = ref_of_rec(wn_key(tx), pol, l->nrec, l->nrlen, number,
				 holder, l->rval);
	if (!ret) {
		ref_ea_put(pol, l->rval, l->ea_size, l->ea_pad);
		ret = edit_open(tx, ns, from, &l->ed);
	}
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
#define WN_ATTR_SPARSE	0x200U	/* follows the data, 1.x (F-V1X-052 (b)) */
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
static int setinfo_rec(u8 vkey, u8 *rec, u32 len, const struct wn_setinfo *si,
		       bool dir, u64 time)
{
	u64 old;
	int ret = 0, i;

	for (i = 0; !ret && i < 4; i++)
		if (si->times[i])
			ret = refs_wrec_patch_si(vkey, rec, len,
						 REFS_WREC_F_CTIME + i,
						 *si->times[i]);
	if (!ret && si->set_attr) {
		u32 keep = WN_ATTR_KEEP | (dir ? 0 : WN_ATTR_TEMP);

		ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &old);
		if (!ret)
			ret = refs_wrec_patch_si(vkey, rec, len,
						 REFS_WREC_F_ATTR,
						 ((u32)old & ~keep) | (si->attr & keep));
	}
	if (!ret)
		ret = refs_wrec_patch_si(vkey, rec, len, REFS_WREC_F_CHTIME,
					 time);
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
	ret = usn_ent(ns->usn->vkey, dir_id, name, units, rec, len, time, &ent);
	return ret ? ret : usn_rec_op(ns, &ent, rec, len, reason);
}

/* The same for the folder @sub of reference row @ref in @dir_id */
static int usn_dir_op(const struct refs_wns_ctx *ns, u64 dir_id, u64 sub,
		      const struct wn_row *ref, u8 *rec, u32 len, u32 reason,
		      u64 time)
{
	struct refs_wusn_ent ent;
	int ret;

	if (!ns->usn)
		return 0;
	ret = usn_dir_ent(ns->usn->vkey, dir_id, sub, ref->key + 4,
			  (ref->klen - 4) / 2, rec, len, time, &ent);
	return ret ? ret : usn_rec_op(ns, &ent, rec, len, reason);
}

static int v1x_setinfo(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units,
		       const struct wn_setinfo *si, u64 time);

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
	if (refs_wver_rf1x(refs_wver_key(tx->pc->v)))
		return v1x_setinfo(tx, ns, dir_id, name, units, si, time);
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = refs_wdata_policy_get(refs_wver_key(tx->pc->v), &dpol);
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
		/*
		 * a file whose record is its name row (054 FR-002: EFS too;
		 * 051: reparse files, F-WR-134 R-7: only the times change,
		 * 0x400 is kept by setinfo_rec(), "Basic info change")
		 */
		ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
				 REFS_WGATE_F_EFS | REFS_WGATE_F_REPARSE);
		if (!ret && si->set_attr && (si->attr & ~(WN_ATTR_KEEP |
						WN_ATTR_TEMP | WN_ATTR_IGNORED)))
			ret = -EINVAL;
		if (!ret)
			ret = setinfo_rec(wn_key(tx), c->src.val, c->src.vlen,
					  si, false, time);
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
		ret = dir_find(tx, ns, sub, okey, sizeof(okey),
			       false, &c->drec);
		/*
		 * reparse folders too (F-WR-134 R-7): the reference follows,
		 * 0x10000400 | the asked bits, its tag at +0x44 kept
		 */
		if (!ret)
			ret = entry_gate(tx, sub, c->drec.val, c->drec.vlen, true,
					 REFS_WGATE_F_EFS | REFS_WGATE_F_REPARSE);
		if (!ret)
			ret = setinfo_rec(wn_key(tx), c->drec.val, c->drec.vlen,
					  si, true, time);
		if (!ret)
			ret = dir_si_rewritten(tx, c->drec.val, c->drec.vlen);
		if (!ret)
			ret = refs_wrec_get_si(wn_key(tx), c->drec.val,
					       c->drec.vlen, REFS_WREC_F_ATTR,
					       &attr);
		/*
		 * 054 FR-002: an encrypted folder's reference is written as a
		 * plain folder's, its attributes with the directory bit
		 * (F-FEAT-072 F-4: 0x10004000, 0x10004002 after +h)
		 */
		/* "Basic info change" (F-WR-060); +0x40 in its own record */
		if (!ret && ns->usn) {
			struct refs_wusn_ent ent;

			ret = usn_dir_ent(wn_key(tx), dir_id, sub,
					  c->src.key + 4, (c->src.klen - 4) / 2,
					  c->drec.val, c->drec.vlen, time,
					  &ent);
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
	ret = refs_wver_rf34(refs_wver_key(tx->pc->v)) ? -REFS_EFSCORRUPTED : 0;
	if (!ret && si->set_attr && (si->attr & ~(WN_ATTR_KEEP | WN_ATTR_TEMP |
						  WN_ATTR_IGNORED)))
		ret = -EINVAL;
	l = ret ? NULL : refs_zalloc(sizeof(*l));
	if (!ret && !l)
		ret = -ENOMEM;
	if (l)
		l->rp = true;	/* F-WR-134 R-7 */
	if (!ret)
		ret = link_load(tx, ns, dir_id, &c->src, l, &holder, &number);
	if (!ret)
		ret = setinfo_rec(wn_key(tx), l->rec, l->rlen, si, false, time);
	if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_link_ent(wn_key(tx), l, number, holder, l->rec,
				   l->rlen, time, &ent);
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
	l->rp = true;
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
	ret = usn_ent(wn_key(tx), n->parent, n->name, n->units, l->rec, l->rlen,
		      time, &ent);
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
	u8 vkey = refs_wver_key(tx->pc->v);
	int ret, k;

	if (!l)
		return -ENOMEM;
	l->rp = true;
	ret = refs_wns_policy_get(vkey, &pol);
	if (!ret)
		ret = link_load(tx, ns, dir_id, &c->src, l, &holder, &number);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), l->rec, l->rlen,
				       REFS_WREC_F_LINKS, &links);
	if (!ret && (links != l->names.count || !links))
		ret = -REFS_EFSCORRUPTED;
	if (ret)
		goto out;
	if (hide) {
		k = names_find(&l->names, dir_id, c->src.key + 4,
			       (c->src.klen - 4) / 2);
		if (k < 0 || (vkey == 7 &&
			      (links == 1 || names_pending(ns, &l->names, k))))
			ret = -EOPNOTSUPP;
		if (ret || vkey != 14)
			goto out;
		/*
		 * 3.14: the unlink is a POSIX delete, "Hard link change |
		 * Close" with the name now (F-USN-009, F-USN-010)
		 */
		ret = usn_ent(wn_key(tx), dir_id, c->src.key + 4,
			      (c->src.klen - 4) / 2, l->rec, l->rlen, time,
			      &ent);
		ent.file[0] = number;
		ent.file[1] = holder;
	} else {
		ret = usn_link_ent(wn_key(tx), l, number, holder, l->rec,
				   l->rlen, time, &ent);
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
	/* 1.x as 3.4: a name stays until the last close */
	if (refs_wver_rf1x(wn_key(tx)))
		return hide ? 0 : v1x_usn_entry(tx, ns, dir_id, name, units,
						time, note);
	ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		return ret;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = entry_find(tx, ns, dir_id, name, units, c);
	if (!ret && refs_le16(c->src.key + 2) != REFS_WDIR_SUB_RECORD) {
		/* a 0x40 record's name (3.7, 3.14), or a directory */
		ret = !refs_wver_rf34(refs_wver_key(tx->pc->v)) &&
		      c->src.vlen >= 0x48 && refs_le64(c->src.val) ?
		      usn_entry40(tx, ns, dir_id, c, time, hide, note) :
		      -EOPNOTSUPP;
		goto out;
	}
	if (!ret && hide && refs_wver_key(tx->pc->v) != 14)
		goto out;
	if (!ret)
		ret = usn_ent(wn_key(tx), dir_id, c->src.key + 4,
			      (c->src.klen - 4) / 2, c->src.val, c->src.vlen,
			      time, &ent);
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
	return ns && ns->usn && ns->usn->vkey == 7 && ns->pend;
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
#define WN_SNAP_FLAGS	0x1C000000	/* a snapshot row (F-FEAT-016) */
#define WN_SNAP_SPARSE	0x80000000	/* of a sparse file (F-FEAT-062) */

struct wn_sfind {
	const u8 *name;
	u16 units;
	const u16 *upcase;	/* names compared with snapshots' (052) */
	bool snap;		/* a snapshot has the name */
	u32 n;
	u64 size;		/* of a resident one, as its first part says */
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
	if (!nm)
		return 0;
	/*
	 * A snapshot row (F-FEAT-016, F-FEAT-062, flags 0x1C000000 or
	 * 0x9C000000) is never a stream of this function: snapshots and
	 * streams share one name space (F-FEAT-062), a create of that name
	 * fails (spec 052 FR-012; compared case-insensitively, ours)
	 */
	if (row->val_len >= 4 &&
	    (refs_le32(row->val) & ~WN_SNAP_SPARSE) == WN_SNAP_FLAGS) {
		if (f->upcase && refs_name_eq_nocase(f->upcase, nm, units,
						     f->name, f->units))
			f->snap = true;
		return 0;
	}
	if (units != f->units || memcmp(nm, f->name, 2u * units))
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
	/* F-STRM-006, F-STRM-007 */
	if (!refs_le32(row->key + 4) && row->val_len >= 0x28)
		f->size = refs_le64(row->val + 0x20);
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

/*
 * The old bytes of a compressed cluster for a partial overwrite (spec 053
 * Story 2): through the reader's decompression (F-FEAT-037), never
 * changed by the writer, so the volume as found is read
 */
static int wn_cz_read(void *rctx, u64 vlcn, u8 *cl)
{
	struct refs_volume *vol = rctx;
	u64 lcn, got;
	u32 ci;
	int ret;

	ret = refs_vlcn_map(&vol->cmap, vlcn, 1, &lcn, &got, &ci);
	if (ret != REFS_XLAT_COMPRESSED)
		return ret ? ret : -EINVAL;
	ret = refs_cz_check(vol, ci);
	return ret ? ret : refs_cz_read(vol, ci, lcn, 0, cl,
					vol->vbr.cluster_size);
}

#define WN_EFS_USN_MAX		8
/* the summary area of a stream table value (refs_wres_table_summary()) */
#define WN_TBL_SUM		0x28

static int efs_clusters(struct refs_wdata_ctx *c, const struct refs_efsraw *r);
static int efs_named_journal(const struct refs_wns_ctx *ns, u64 dir_id,
			     const u8 *name, u16 units, u8 *rec, u32 rlen,
			     u64 time);
static int efs_table(struct refs_wtx *tx, const struct refs_efsraw *r,
		     u8 *tbl, u32 max, u32 *len);
static int v1x_stream(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, const u8 *sname,
		      u16 sunits, const u8 *data, u32 size, u64 time);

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
	struct refs_wrc rc;	/* root 6 rows of its clusters (spec 055) */
	struct refs_wcz cz;	/* compressed containers it releases (053) */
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
		     const u8 *sname, u16 sunits, u32 sid, u32 size,
		     const struct refs_efsraw *efs)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wext e = { .vlcn = 1, .flags = REFS_WEXT_WRITTEN };
	struct refs_wext_geom g;
	struct refs_wext_map m;
	u32 tlen = 0, i;
	int ret;

	if (refs_wver_key(v) != 14 || !size || ne + 3 > ARRAY_SIZE(o->re))
		return 0;
	ret = refs_wext_geom_ck(v, tx->base.flags, &g);
	if (ret)
		return ret;
	if (efs) {
		/* the rows of efs_clusters() (F-FEAT-072 F-9) */
		ret = efs_table(tx, efs, o->tbl, sizeof(o->tbl), &tlen);
	} else {
		refs_wext_init(&m, &g);
		e.n = (size + v->cluster_size - 1) / v->cluster_size;
		ret = refs_wext_add(&m, &e);
		if (!ret)
			ret = refs_wres_table(v, &m, size, false, false, o->tbl,
					      sizeof(o->tbl), &tlen);
		refs_wext_free(&m);
	}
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
		ret = usn_link_ent(ns->usn->vkey, l, number, holder, rec, rlen,
				   time, &ent);
	else
		ret = usn_ent(ns->usn->vkey, dir_id, src->key + 4,
			      (src->klen - 4) / 2, rec, rlen, time, &ent);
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
		     u16 sunits, const u8 *data, u32 size, u64 time,
		     const struct refs_efsraw *efs)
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
	    (!del && size && !data && !efs) || (efs && (del || !size)))
		return -EINVAL;
	if (refs_wver_rf1x(refs_wver_key(tx->pc->v)))
		return efs ? -EOPNOTSUPP :
		       v1x_stream(tx, ns, dir_id, name, units, sname, sunits,
				  data, size, time);
	ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = refs_wdata_policy_get(refs_wver_key(tx->pc->v), &dp);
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
		    refs_wver_rf34(refs_wver_key(tx->pc->v)))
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
		/* the restore's own new file carries its $EFS row (054) */
		ret = entry_gate(tx, dir_id, rec, rlen, false,
				 efs ? REFS_WGATE_F_EFS : 0);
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
	o->f.upcase = ns->upcase;
	ret = rec_stream_find(tx, holder, rec, rlen, &o->f);
	if (ret)
		goto out;
	/* a raw EFS restore adds the one named stream to its new file */
	ret = -EOPNOTSUPP;
	if (efs && (file40 || o->f.n || o->f.snap || o->f.ref || !ns->vol))
		goto out;
	/*
	 * a snapshot's name (spec 052): a create fails with EEXIST (FR-012),
	 * a delete with EOPNOTSUPP (FR-003: snapshots are never deleted)
	 */
	ret = del ? -EOPNOTSUPP : -EEXIST;
	if (!o->f.n && o->f.snap)
		goto out;
	ret = -ENOENT;
	if (del && !o->f.n)
		goto out;
	ret = refs_wrec_get_si(wn_key(tx), rec, rlen, REFS_WREC_F_ATTR, &attr);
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
		ret = o->f.ref || efs ? -E2BIG :
		      refs_wres_stream_rows(tx->pc->v, sname, sunits, data, size,
					    attr & REFS_WREC_ATTR_INTEGRITY,
					    o->rows, WN_SPARTS, &n, o->buf,
					    160 * 1024);
		if (ret == -E2BIG && o->f.ref) {
			n = 0;
			rewrite = true;
			ret = 0;
		} else if (ret == -E2BIG) {
			/*
			 * 3.14 from 2,048 bytes, and a named stream of an
			 * encrypted file at any size (F-FEAT-072 F-5): a
			 * reference (below)
			 */
			n = 0;
			nonres = true;
			ret = refs_wres_next_stream_id
				((u32)refs_wrec_peek_si(wn_key(tx), rec,
							REFS_WREC_F_STREAM_ID),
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
		/*
		 * every cluster is rewritten or released (spec 055); the
		 * compressed ones by F-WR-083 (1) (spec 053 Story 2)
		 */
		if (!ret)
			ret = rc_prepare(tx, &o->rc, &o->m, 0, U64_MAX);
		if (!ret)
			ret = refs_wcz_prepare(&o->cz, tx, &o->m, 0, U64_MAX,
					       o->rc.n ? &o->rc : NULL,
					       attr & REFS_WREC_ATTR_INTEGRITY);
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
	else if (nonres && efs && (attr & REFS_WREC_ATTR_INTEGRITY))
		ret = -EOPNOTSUPP;	/* F-3: 0x8D0 rows are not built */
	else if (nonres && !(attr & REFS_WREC_ATTR_INTEGRITY))
		ret = sref_fits(tx, holder, rec, rlen, rklen, o, ne, sname,
				sunits, sid, size, efs);
	if (ret)
		goto out;
	/*
	 * Times (F-WR-063: adding and deleting a named stream set the change
	 * time; F-WR-056: a write sets the last write time, on 3.14 also the
	 * last access time, a delete no other time); the archive bit on a
	 * write (F-WR-114)
	 */
	ret = refs_wrec_patch_si(wn_key(tx), rec, rlen, REFS_WREC_F_CHTIME,
				 time);
	if (!ret && !del)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_WTIME, time);
	if (!ret && !del && dp->last_access_on_write)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_ATIME, time);
	if (!ret && !del)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_ATTR,
					 attr | REFS_WREC_ATTR_ARCHIVE);
	if (!ret && ns->usn && efs)
		ret = efs_named_journal(ns, dir_id, name, units, rec, rlen,
					time);
	else if (!ret && ns->usn)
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
			.rc = o->rc.n ? &o->rc : NULL,
			.cz = o->cz.n ? &o->cz : NULL,
		};
		u32 tlen = 0;

		o->cz.read = wn_cz_read;
		o->cz.rctx = ns->vol;

		ret = refs_wext_geom_ck(tx->pc->v, tx->base.flags, &g);
		if (!ret && !o->loaded) {
			/* a raw EFS restore: an efs map, 0x850 rows only */
			if (efs)
				g.efs = 1;
			refs_wext_init(&o->m, &g);
			o->loaded = true;
		}
		dc.m = &o->m;
		if (!ret && nonres && efs) {
			/*
			 * the named stream of a raw EFS restore (F-FEAT-072
			 * F-5): its chunks as raw clusters in 0x850 rows
			 * (F-1 (c), F-9), a table with the marks of
			 * F-FEAT-039 (c) to (e), the reference with the
			 * encrypted bit (REFS_VAL_EFS_BIT)
			 */
			ret = efs_clusters(&dc, efs);
			if (!ret)
				ret = refs_wres_table(tx->pc->v, &o->m, dc.size,
						      false, false, o->tbl,
						      sizeof(o->tbl), &tlen);
			if (!ret)
				ret = tlen > WN_TBL_SUM ?
				      refs_efsraw_sum_marks(o->tbl + WN_TBL_SUM,
							    tlen - WN_TBL_SUM) :
				      -EIO;
			if (!ret)
				ret = refs_wres_stream_ref(tx->pc->v, sname, sunits,
							   sid, size, false,
							   o->tbl, tlen, o->rows,
							   o->buf, 160 * 1024);
			if (!ret) {
				u8 *val = (u8 *)o->rows[0].val;

				refs_put_le32(val, refs_le32(val) |
					      REFS_VAL_EFS_BIT);
			}
			for (i = 0; !ret && i < 3; i++)
				o->re[ne++].row = o->rows[i];
			if (!ret)
				refs_wrec_poke_si(wn_key(tx), rec,
						  REFS_WREC_F_STREAM_ID, sid);
		} else if (!ret && nonres) {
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
				refs_wrec_poke_si(wn_key(tx), rec,
						  REFS_WREC_F_STREAM_ID, sid);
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
		if (!ret)
			ret = refs_wrc_store(&o->rc, tx);
		if (!ret)
			ret = refs_wcz_store(&o->cz, tx);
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
	refs_wrc_free(&o->rc);
	refs_wcz_free(&o->cz);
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
			 size, time, NULL);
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
			 U32_MAX, time, NULL);
}

/*
 * Extended attributes (spec 050 part C, T008, T009): the record's 0xD0 and
 * 0xE0 rows are taken out and written again from the changed list
 * (refs_wea.c), the standard information gets attribute 0x40000 and the
 * packed size at +0x50 (F-REC-020), a directory's reference row and every
 * name's of a file kept as a 0x40 record (hard links) both sizes
 * (ref_ea_put(), F-FEAT-080) and the attributes with 0x40000 (F-NS-017), and
 * with the journal on one "EA change" pair (F-USN-007). Times stay (FR-016,
 * gap E-2). Refused, writing nothing: 3.4 and 3.7 (F-WR-080); an entry with
 * a 72-byte reference row of the old form; a record with more than one
 * level and a change that would make the record spill (gap E-3, FR-008:
 * -ENOSPC).
 */
#define WN_EA_PARTS	40	/* the rows of a 0xE0 value of 131,086 bytes: 33 */
#define WN_EA_OPS	4	/* changes of one call ($LXMOD, $LXUID, $LXGID) */

struct wn_eafind {
	u32 n;
	int err;
	u8 *keys[WN_EA_PARTS];
	u16 klen[WN_EA_PARTS];
	u8 *val[2];		/* 0xD0, 0xE0 joined */
	u32 total[2];
	u32 have[2];
};

static int eafind_cb(void *ctx, const struct refs_row *row)
{
	struct wn_eafind *f = ctx;
	const u8 *lk = row->key + WN_PREFIX;
	u16 t = rec_row_type(row);
	u32 tot, off;
	int i;

	if (t != REFS_ATTR_EA_INFO && t != REFS_ATTR_EA_LIST)
		return 0;
	i = t == REFS_ATTR_EA_LIST;
	/* the compact key of one sub-key (F-FEAT-054); another is not ours */
	if (row->key_len != WN_PREFIX + 8 || refs_le16(lk) != 1 ||
	    refs_le16(lk + 6) || f->n >= WN_EA_PARTS) {
		f->err = -EOPNOTSUPP;
		return f->err;
	}
	tot = refs_le32(row->key);
	off = refs_le32(row->key + 4);
	if (!tot || tot > 2 * REFS_EA_PACKED_MAX + 64 ||
	    (f->val[i] && f->total[i] != tot) ||
	    !refs_in_bounds(tot, off, row->val_len)) {
		f->err = -REFS_EFSCORRUPTED;
		return f->err;
	}
	if (!f->val[i]) {
		f->val[i] = refs_zalloc(tot);
		if (!f->val[i]) {
			f->err = -ENOMEM;
			return f->err;
		}
		f->total[i] = tot;
	}
	memcpy(f->val[i] + off, row->val, row->val_len);
	f->have[i] += row->val_len;
	f->keys[f->n] = refs_alloc(row->key_len);
	if (!f->keys[f->n]) {
		f->err = -ENOMEM;
		return f->err;
	}
	memcpy(f->keys[f->n], row->key, row->key_len);
	f->klen[f->n++] = row->key_len;
	return 0;
}

static void eafind_free(struct wn_eafind *f)
{
	u32 i;

	for (i = 0; i < f->n; i++)
		refs_free(f->keys[i]);
	refs_free(f->val[0]);
	refs_free(f->val[1]);
	memset(f, 0, sizeof(*f));
}

/*
 * The EAs of record @rec (held by @holder) through its own rows, checked
 * by the reader's rules (refs_ea_parse(), F-FEAT-057) and against the
 * standard information (attribute 0x40000 and +0x50, F-REC-020)
 */
static int ea_load(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		   struct wn_eafind *f, struct refs_wea_list *l)
{
	struct refs_ea_set set = {};
	struct refs_tree t = {};
	u64 attr;
	u32 size;
	int ret;

	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, eafind_cb, f, NULL);
	if (f->err)
		return f->err;
	if (ret < 0)
		return ret;
	ret = refs_wrec_get_si(wn_key(tx), rec, len, REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	size = refs_wrec_peek_si(wn_key(tx), rec, REFS_WREC_F_EA);
	if (!f->val[0] && !f->val[1]) {
		memset(l, 0, sizeof(*l));
		return (attr & REFS_WREC_ATTR_EA) || size ?
		       -REFS_EFSCORRUPTED : 0;
	}
	if (!f->val[0] || !f->val[1] || f->have[0] != f->total[0] ||
	    f->have[1] != f->total[1] || !(attr & REFS_WREC_ATTR_EA))
		return -REFS_EFSCORRUPTED;
	ret = refs_ea_parse(f->val[0], f->total[0], f->val[1], f->total[1],
			    &set);
	if (ret)
		return ret;
	ret = set.packed == size ? refs_wea_load(l, &set) : -REFS_EFSCORRUPTED;
	refs_ea_free(&set);
	return ret;
}

/* Everything an EA change needs, off the stack */
struct wn_eaop {
	struct wn_del *c;
	struct wn_link *lk;	/* a file with hard links: its 0x40 record */
	struct wn_eafind f;
	struct refs_wea_list l;
	struct wn_redit re[2 * WN_EA_PARTS];
	struct refs_row rows[WN_EA_PARTS];
	u8 info[REFS_WEA_INFO_LEN];
	u8 names[WN_EA_OPS][REFS_WEA_NAME_MAX];
	u8 *list;
	u8 *buf;
};

static void eaop_free(struct wn_eaop *o)
{
	eafind_free(&o->f);
	refs_wea_free(&o->l);
	refs_free(o->list);
	refs_free(o->buf);
	if (o->c)
		del_free(o->c);
	if (o->lk)
		link_free(o->lk);
	refs_free(o);
}

/*
 * The row edits of the new list (none for an empty one) and the standard
 * information of @rec: attribute 0x40000 and +0x50 (FR-014, FR-015)
 */
static int ea_edits(struct refs_wtx *tx, struct wn_eaop *o, u8 *rec, u32 len,
		    u32 *ne, u32 *packed)
{
	u32 i, n = 0, llen = 0, blen, nr, tail;
	u64 attr;
	int ret;

	*ne = 0;
	for (i = 0; i < o->f.n; i++)
		o->re[(*ne)++].row = (struct refs_row){
			.key = o->f.keys[i], .key_len = o->f.klen[i] };
	*packed = refs_wea_packed(&o->l);
	if (o->l.n) {
		llen = refs_wea_list_len(&o->l);
		tail = refs_wea_tail(llen, refs_wea_pad);
		o->list = refs_alloc(llen);
		blen = refs_wea_rows_buf(tx->pc->v, llen, tail, &nr);
		o->buf = o->list ? refs_alloc(blen) : NULL;
		if (!o->buf)
			return -ENOMEM;
		if (nr > WN_EA_PARTS)
			return -ENOSPC;
		ret = refs_wea_encode(&o->l, o->info, o->list, llen, &llen);
		if (!ret)
			ret = refs_wea_rows(tx->pc->v, o->info, o->list, llen,
					    tail, o->rows, WN_EA_PARTS, &n,
					    o->buf, blen);
		if (ret)
			return ret;
		for (i = 0; i < n; i++)
			o->re[(*ne)++].row = o->rows[i];
	}
	ret = refs_wrec_get_si(wn_key(tx), rec, len, REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	attr = o->l.n ? attr | REFS_WREC_ATTR_EA : attr & ~REFS_WREC_ATTR_EA;
	ret = refs_wrec_patch_si(wn_key(tx), rec, len, REFS_WREC_F_ATTR, attr);
	if (!ret)
		refs_wrec_poke_si(wn_key(tx), rec, REFS_WREC_F_EA, *packed);
	return ret;
}

/*
 * The new record of @rec with @ne edits, tried first: the record stays
 * one embedded level (FR-008, gap E-3: a spill is -ENOSPC). A dry trial:
 * it puts no page, so a refused spill leaves no page behind when the
 * transaction commits other changes
 */
static int ea_fits(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		   u16 rklen, const struct wn_redit *re, u32 ne)
{
	u8 *trial = NULL;
	u32 tlen = 0;
	int ret;

	ret = rec_edit_flags(tx, holder, rec, len, rklen, re, ne, &trial,
			     &tlen, REFS_WTREE_EMB_TRY | WN_EDIT_DRY);
	if (ret == -EFBIG)
		ret = -ENOSPC;
	else if (!ret && (tlen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
			  trial[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF]))
		ret = -ENOSPC;
	refs_free(trial);
	return ret;
}

/*
 * Apply @ops to the EAs of the entry @name in @dir_id in one transaction
 * step (FR-018); see refs_wns_ea_set()
 */
static int ea_op(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		 u64 dir_id, const u8 *name, u16 units,
		 const struct refs_wea_op *ops, u32 nops, u64 time)
{
	const struct refs_wpolicy_feat *fp;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_eaop *o;
	const struct refs_wns_policy *pol;
	u8 *rec, *nrec = NULL;
	u32 rlen, nrlen = 0, ne = 0, packed = 0, i;
	u64 holder, number = 0, attr = 0;
	bool dir = false;
	u16 low = 0, pad = 0, rklen;
	int ret;

	if (!tx || !ns || !name || !ops || !nops || nops > WN_EA_OPS)
		return -EINVAL;
	ret = refs_wpolicy_feat_get(refs_wver_key(tx->pc->v), &fp);
	if (!ret && !fp->ea_write)
		ret = -EOPNOTSUPP;	/* 3.4, 3.7: F-WR-080 */
	if (!ret)
		ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (ret)
		return ret;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	for (i = 0; !ret && i < nops; i++)
		ret = refs_wea_name(ops[i].name, ops[i].nlen, o->names[i]);
	if (!ret)
		ret = conv_prep(tx, ns, dir_id, name, units);
	if (ret)
		goto out;
	o->c = refs_zalloc(sizeof(*o->c));
	ret = o->c ? entry_find(tx, ns, dir_id, name, units, o->c) : -ENOMEM;
	if (ret)
		goto out;
	if (refs_le16(o->c->src.key + 2) == REFS_WDIR_SUB_RECORD) {
		holder = dir_id;
		rec = o->c->src.val;
		rlen = o->c->src.vlen;
		rklen = o->c->src.klen;
	} else if (o->c->src.vlen < WN_REF_EA + 12) {
		/* a 72-byte row of the old form: no EA bytes (F-NS-017) */
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: extended attributes of an entry with an old-form reference row");
		ret = -EOPNOTSUPP;
		goto out;
	} else if (!refs_le64(o->c->src.val)) {
		/* a directory: its own record, then its reference row */
		dir = true;
		holder = refs_le64(o->c->src.val + 8);
		refs_wdir_own_key(okey);
		rklen = sizeof(okey);
		ret = dir_find(tx, ns, holder, okey,
			       sizeof(okey), false, &o->c->drec);
		if (ret)
			goto out;
		rec = o->c->drec.val;
		rlen = o->c->drec.vlen;
	} else {
		/* a file with hard links: its 0x40 record */
		o->lk = refs_zalloc(sizeof(*o->lk));
		ret = o->lk ? link_load(tx, ns, dir_id, &o->c->src, o->lk,
					&holder, &number) : -ENOMEM;
		if (ret)
			goto out;
		rec = o->lk->rec;
		rlen = o->lk->rlen;
		rklen = o->lk->r40.klen;
	}
	ret = o->lk ? 0 : entry_gate(tx, holder, rec, rlen, dir, 0);
	if (!ret)
		ret = rec_keys_known(tx, holder, rec, rlen, &low);
	if (!ret && rec[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF]) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: extended attributes of a record with more than one level (gap E-3)");
		ret = -EOPNOTSUPP;
	}
	if (!ret)
		ret = ea_load(tx, holder, rec, rlen, &o->f, &o->l);
	for (i = 0; !ret && i < nops; i++)
		ret = refs_wea_apply(&o->l, o->names[i], (u8)ops[i].nlen,
				     ops[i].val, ops[i].val ? ops[i].vlen : 0,
				     ops[i].xflags);
	if (!ret)
		ret = ea_edits(tx, o, rec, rlen, &ne, &packed);
	/* the reference rows take both sizes (F-FEAT-080) */
	if (!ret)
		pad = ea_pad_of(packed, refs_wea_list_len(&o->l));
	if (!ret && o->lk) {
		o->lk->ea_size = (u16)packed;
		o->lk->ea_pad = pad;
	}
	if (!ret)
		ret = ea_fits(tx, holder, rec, rlen, rklen, o->re, ne);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), rec, rlen, REFS_WREC_F_ATTR,
				       &attr);
	/* "EA change", then with Close (F-USN-007, F-WR-128) */
	if (!ret && ns->usn && o->lk) {
		struct refs_wusn_ent ent;

		ret = usn_link_ent(wn_key(tx), o->lk, number, holder, rec, rlen,
				   time, &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, rec, rlen,
					 REFS_USN_EA_CHANGE);
	} else if (!ret && ns->usn && !dir) {
		ret = usn_file_op(ns, dir_id, o->c->src.key + 4,
				  (o->c->src.klen - 4) / 2, rec, rlen,
				  REFS_USN_EA_CHANGE, time);
	} else if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_dir_ent(wn_key(tx), dir_id, holder, o->c->src.key + 4,
				  (o->c->src.klen - 4) / 2, rec, rlen, time,
				  &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, rec, rlen,
					 REFS_USN_EA_CHANGE);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = rec_edit(tx, holder, rec, rlen, rklen, o->re, ne, &nrec, &nrlen);
	if (!ret && o->lk) {
		struct wn_link *l = o->lk;

		ret = edit_open(tx, ns, holder, &l->ed);
		if (!ret)
			ret = refs_wtree_update(&l->ed.wt, l->rkey,
						sizeof(l->rkey), nrec, nrlen,
						l->r40.flags);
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
	} else if (!ret && !dir) {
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
	} else if (!ret) {
		/* the copies in the reference row (F-NS-015, F-NS-017) */
		refs_put_le32(o->c->src.val + 0x40,
			      (u32)attr | REFS_WREC_ATTR_DIR_FORM);
		ref_ea_put(pol, o->c->src.val, (u16)packed, pad);
		ret = edit_open(tx, ns, holder, &o->c->ed);
		if (!ret)
			ret = refs_wtree_update(&o->c->ed.wt, okey, sizeof(okey),
						nrec, nrlen, o->c->drec.flags);
		if (!ret)
			ret = edit_close(&o->c->ed);
		if (!ret)
			ret = edit_open(tx, ns, dir_id, &o->c->ed);
		if (!ret)
			ret = refs_wtree_update(&o->c->ed.wt, o->c->src.key,
						o->c->src.klen, o->c->src.val,
						o->c->src.vlen, o->c->src.flags);
		if (!ret)
			ret = edit_close(&o->c->ed);
	}
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(nrec);
	eaop_free(o);
	return ret;
}

/**
 * refs_wns_ea_set() - set, change or remove extended attributes of a file
 *	or directory (spec 050 FR-001 to FR-018)
 * @tx: the transaction
 * @ns: upcase table, journal
 * @dir_id: the directory
 * @name: the entry's name, UTF-16LE
 * @units: its length
 * @ops: the changes, applied in order (a value of length 0 removes)
 * @nops: their number, 1 to 4
 * @time: the operation time (journal records only: no time changes,
 *	FR-016)
 *
 * The EAs are kept as Windows keeps them (F-WR-080): set order, a new or
 * changed EA appended, 0xD0 rewritten, both rows and attribute 0x40000
 * gone with the last EA. One call writes one "EA change" pair when the
 * journal is on.
 *
 * Return: 0; with the transaction untouched: -EINVAL (name bytes, gap E-1;
 * an empty value with REFS_WEA_CREATE), -ERANGE (a name above 254 bytes),
 * -EEXIST, -ENODATA, -E2BIG (packed size above 0xFFFB), -ENOSPC (the
 * record would spill, gap E-3), -ENOENT, -EOPNOTSUPP (3.4 and 3.7, a spilled
 * record, the entry's other features), -REFS_EFSCORRUPTED (a damaged EA pair); after the first
 * change any error, with the transaction failed.
 */
int refs_wns_ea_set(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units,
		    const struct refs_wea_op *ops, u32 nops, u64 time)
{
	return ea_op(tx, ns, dir_id, name, units, ops, nops, time);
}

/*
 * Reparse points through the raw interface (spec 051 FR-008, FR-009,
 * FR-014): the record's 0xC0 rows, its standard information and a
 * folder's reference row. All V: F-WR-074 (change: a new buffer replaces
 * the 0xC0 value and nothing else; delete: the 0xC0 attribute, the tag and
 * 0x400 go and nothing else, 3.14 folders keep 0), F-REC-077 and F-REC-090
 * (the rows, refs_wrp_rows()), F-NS-016 (a folder's reference +0x44),
 * F-USN-007 and F-USN-008 (the pair 0x00100000, 0x80100000). F-WR-134
 * R-1 (b'): a delete never clears the ReFS flags at +0x24 (F-REC-015, on
 * files and folders, every version; corrects F-WR-074) and on 3.4 and
 * 3.7 sets +0x50, the tag's low 16 bits there, back to 0 (F-REC-020). A
 * set on an entry without a reparse point waits for its own task (FR-007;
 * a new file with one: create_rp()).
 */
#define WN_RP_PARTS	8	/* 16,396 value bytes at 4,080 a row: 5 */
#define WN_ATTR_RP	0x400

struct wn_rpfind {
	u32 n;
	int err;
	bool has_guid;
	u8 guid[REFS_WRP_GUID];
	u8 *keys[WN_RP_PARTS];
	u16 klen[WN_RP_PARTS];
};

static int rpfind_cb(void *ctx, const struct refs_row *row)
{
	struct wn_rpfind *f = ctx;

	if (rec_row_type(row) != REFS_ATTR_REPARSE)
		return 0;
	if (f->n >= WN_RP_PARTS) {
		f->err = -EOPNOTSUPP;
		return f->err;
	}
	f->keys[f->n] = refs_alloc(row->key_len);
	if (!f->keys[f->n]) {
		f->err = -ENOMEM;
		return f->err;
	}
	memcpy(f->keys[f->n], row->key, row->key_len);
	f->klen[f->n++] = row->key_len;
	/* the first part: the value header, then the buffer (F-REC-090) */
	if (!refs_le32(row->key + 4) &&
	    row->val_len >= REFS_WRP_VAL_HDR + REFS_WRP_HDR + REFS_WRP_GUID) {
		memcpy(f->guid, row->val + REFS_WRP_VAL_HDR + REFS_WRP_HDR,
		       REFS_WRP_GUID);
		f->has_guid = true;
	}
	return 0;
}

/* Everything a reparse change needs, off the stack */
struct wn_rpop {
	struct wn_del *c;
	struct wn_link *lk;	/* a file with hard links: its 0x40 record */
	struct wn_rpfind f;
	struct wn_redit re[2 * WN_RP_PARTS];
	struct refs_row rows[WN_RP_PARTS];
	u8 *buf;
};

static void rpop_free(struct wn_rpop *o)
{
	u32 i;

	for (i = 0; i < o->f.n; i++)
		refs_free(o->f.keys[i]);
	refs_free(o->buf);
	if (o->c)
		del_free(o->c);
	if (o->lk)
		link_free(o->lk);
	refs_free(o);
}

/*
 * The edits of a change (@buf) or a delete (@buf NULL) and, for a delete,
 * the standard information of @rec (FR-008, FR-009)
 */
static int rp_edits(struct refs_wtx *tx, struct wn_rpop *o, u8 *rec, u32 len,
		    bool dir, const u8 *buf, u32 blen, u32 *ne)
{
	const u8 vkey = wn_key(tx);
	u32 i, n = 0, nr, need, tag;
	u64 attr;
	int ret;

	*ne = 0;
	for (i = 0; i < o->f.n; i++)
		o->re[(*ne)++].row = (struct refs_row){
			.key = o->f.keys[i], .key_len = o->f.klen[i] };
	if (buf) {
		bool simple = refs_attr_simple_keys(refs_le32(rec + 0x0C));

		need = refs_wrp_rows_buf(tx->pc->v, simple, blen, &nr);
		if (nr > WN_RP_PARTS)
			return -ENOSPC;
		o->buf = refs_alloc(need);
		if (!o->buf)
			return -ENOMEM;
		ret = refs_wrp_rows(tx->pc->v, simple, buf, blen, o->rows,
				    WN_RP_PARTS, &n, o->buf, need);
		if (ret)
			return ret;
		for (i = 0; i < n; i++)
			o->re[(*ne)++].row = o->rows[i];
		/* a change keeps the standard information (F-WR-074) */
		if (o->f.n)
			return 0;
	}
	ret = refs_wrec_get_si(wn_key(tx), rec, len, REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	if (buf) {
		/*
		 * a new reparse point (F-WR-134 R-1): attribute 0x400, on a
		 * 3.4 or 3.7 folder in place of 0x10000000; +0x54 the tag; on
		 * 3.4 and 3.7 +0x50 its low 16 bits (3.14: the EA size, kept);
		 * +0x24 stays for every tag but the two links, refused here
		 */
		tag = refs_le32(buf);
		if (dir && refs_wver_key(tx->pc->v) != 14)
			attr &= ~(u64)REFS_WREC_ATTR_DIR_FORM;
		ret = refs_wrec_patch_si(wn_key(tx), rec, len, REFS_WREC_F_ATTR,
					 attr | WN_ATTR_RP);
		if (ret)
			return ret;
		refs_wrec_poke_si(vkey, rec, REFS_WREC_F_REPARSE, tag);
		if (vkey != 14)
			refs_wrec_poke_si(vkey, rec, REFS_WREC_F_EA,
					  tag & 0xFFFF);
		return 0;
	}
	ret = refs_wrec_patch_si(wn_key(tx), rec, len, REFS_WREC_F_ATTR,
				 attr & ~(u64)WN_ATTR_RP);
	if (ret)
		return ret;
	refs_wrec_poke_si(vkey, rec, REFS_WREC_F_REPARSE, 0);
	/* 3.4, 3.7: the tag's copy at +0x50 back to 0 (F-WR-134 R-1 (b')) */
	if (vkey != 14)
		refs_wrec_poke_si(vkey, rec, REFS_WREC_F_EA, 0);
	return 0;
}

/*
 * R-9 of F-WR-134: a reparse point goes only on an empty folder (Windows
 * refuses others with 145, the directory is not empty). -ENOTEMPTY for a
 * folder with a name, -EOPNOTSUPP for one with other rows than its own
 * record (moved-out records: not traced), -EAGAIN when its table changed
 * in this transaction (the reader counts the last commit).
 */
static int rp_dir_empty(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 sub)
{
	struct wn_count cnt = {};
	struct refs_object ob;
	struct refs_tree t;
	struct refs_tree_info ti;
	struct refs_pageref root;
	int ret = dir_root(tx, sub, &root);

	if (!ret)
		ret = base_dir(tx, ns, sub, &ob, &t);
	if (ret)
		return ret;
	if (root.lcn[0] != ob.root.lcn[0])
		return -EAGAIN;
	cnt.fwd1 = refs_wns_rules34(tx->pc->v);
	ret = refs_tree_iter(&t, count_cb, &cnt, &ti);
	if (ret < 0)
		return ret;
	if (cnt.names)
		return -ENOTEMPTY;
	return cnt.other || cnt.moved ? -EOPNOTSUPP : 0;
}

/*
 * F-WR-134 R-11 (V on EXP-870 and EXP-871 s1, the `r\` files): a new
 * reparse point on an empty file of 3.4 or 3.7 makes its record the
 * two-level form of a new one (create_rp_two()): tried here, the edit
 * itself puts the leaf. A file with data keeps the one-level rule
 * (ea_fits(), -ENOSPC): no trace sets a reparse point there. R-12 (V on
 * EXP-870 s1 `m\` for 3.4, H for 3.7): an empty folder's own record the same
 * way, the leaf in the folder's own table; it stays one level while the row
 * fits.
 */
static int rp_two_fits(struct refs_wtx *tx, u64 holder, const u8 *rec,
		       u32 len, u16 rklen, const struct wn_redit *re, u32 ne)
{
	u8 *trial = NULL;
	u64 size, alloc;
	u32 tlen = 0;
	int ret;

	ret = refs_wrec_get_si(wn_key(tx), rec, len, REFS_WREC_F_SIZE, &size);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), rec, len, REFS_WREC_F_ALLOC,
				       &alloc);
	if (ret)
		return ret;
	if (size || alloc)
		return ea_fits(tx, holder, rec, len, rklen, re, ne);
	ret = rec_edit_flags(tx, holder, rec, len, rklen, re, ne, &trial,
			     &tlen, WN_EDIT_DRY);
	if (ret == -EFBIG)
		ret = -ENOSPC;
	else if (!ret && (tlen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
			  tlen > REFS_WREC_MAX ||
			  trial[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF] > 1))
		ret = -ENOSPC;
	refs_free(trial);
	return ret;
}

static int rp_op(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		 u64 dir_id, const u8 *name, u16 units, const u8 *buf,
		 u32 blen, u64 time)
{
	const struct refs_wpolicy_feat *fp;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	const struct refs_wns_policy *pol;
	struct wn_rpop *o;
	struct refs_tree t = {};
	u8 *rec, *nrec = NULL;
	u32 rlen, nrlen = 0, ne = 0, tag = 0, ntag = 0;
	u64 holder, number = 0, attr = 0;
	bool dir = false, leaf;
	u16 low = 0, rklen;
	int ret;

	if (!tx || !ns || !name)
		return -EINVAL;
	ret = buf ? refs_wrp_check(buf, blen, &ntag) : 0;
	/* links and junctions: not through this interface (FR-010) */
	if (!ret && (ntag == REFS_TAG_SYMLINK || ntag == REFS_TAG_JUNCTION))
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = refs_wns_policy_vbr(tx->pc->v, &pol);
	if (!ret)
		ret = refs_wpolicy_feat_get(refs_wver_key(tx->pc->v), &fp);
	if (!ret && !buf && !fp->rp_delete) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: removing a reparse point on this version (gap R-1)");
		ret = -EOPNOTSUPP;
	}
	if (!ret)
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
	if (refs_le16(o->c->src.key + 2) == REFS_WDIR_SUB_RECORD) {
		holder = dir_id;
		rec = o->c->src.val;
		rlen = o->c->src.vlen;
		rklen = o->c->src.klen;
	} else if (o->c->src.vlen >= 0x48 && !refs_le64(o->c->src.val)) {
		/* a directory: its own record, then its reference row */
		dir = true;
		holder = refs_le64(o->c->src.val + 8);
		refs_wdir_own_key(okey);
		rklen = sizeof(okey);
		ret = dir_find(tx, ns, holder, okey,
			       sizeof(okey), false, &o->c->drec);
		if (ret)
			goto out;
		rec = o->c->drec.val;
		rlen = o->c->drec.vlen;
	} else {
		/*
		 * a file with hard links (3.7, 3.14): its 0x40 record, and
		 * every name's reference row follows, +0x40 the attributes and
		 * +0x44 the tag (F-WR-134 R-6, names_sync())
		 */
		o->lk = refs_zalloc(sizeof(*o->lk));
		if (o->lk)
			o->lk->rp = true;
		ret = o->lk ? link_load(tx, ns, dir_id, &o->c->src, o->lk,
					&holder, &number) : -ENOMEM;
		if (ret)
			goto out;
		rec = o->lk->rec;
		rlen = o->lk->rlen;
		rklen = o->lk->r40.klen;
	}
	/* link_load() let encrypted names through: refused here as before */
	ret = entry_gate(tx, holder, rec, rlen, dir, REFS_WGATE_F_REPARSE);
	if (!ret)
		tag = refs_wrec_peek_si(wn_key(tx), rec, REFS_WREC_F_REPARSE);
	if (!ret && !tag && !buf)
		ret = -ENODATA;
	/*
	 * a new reparse point on a file with hard links: no trace sets one
	 * there (R-6 links files that already have one)
	 */
	if (!ret && !tag && o->lk) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: a new reparse point on a file with hard links (not traced)");
		ret = -EOPNOTSUPP;
	}
	/* a new reparse point on a folder: only an empty one (R-9) */
	if (!ret && !tag && dir)
		ret = rp_dir_empty(tx, ns, holder);
	/* links and junctions: not through this interface (FR-010) */
	if (!ret && (tag == REFS_TAG_SYMLINK || tag == REFS_TAG_JUNCTION))
		ret = -EOPNOTSUPP;
	/* another tag over an existing reparse point (FR-008, gap R-5) */
	if (!ret && buf && tag && ntag != tag)
		ret = -EINVAL;
	if (!ret)
		ret = rec_keys_known(tx, holder, rec, rlen, &low);
	/*
	 * a folder's leaf takes the 0xC0 row (F-WR-134 R-12, F-WR-138); any
	 * other record with pages, and 3.14's from before an upgrade, wait
	 */
	leaf = !ret && rec[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF];
	if (leaf && !(dir && dir_two(tx->pc->v))) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: the reparse point of a record with more than one level");
		ret = -EOPNOTSUPP;
	}
	if (!ret) {
		t.pc = tx->pc;
		t.cmap = tx->cmap;
		t.table_id = holder;
		t.emb = rec;
		t.emb_len = rlen;
		ret = refs_tree_iter(&t, rpfind_cb, &o->f, NULL);
		if (o->f.err)
			ret = o->f.err;
		else if (ret > 0)
			ret = 0;
		/* a tag without rows, or rows without a tag */
		if (!ret && !o->f.n != !tag)
			ret = -REFS_EFSCORRUPTED;
	}
	/*
	 * a non-Microsoft tag keeps its GUID (ours: no change of it was
	 * traced, gap R-5)
	 */
	if (!ret && buf && tag && !(tag & REFS_TAG_MICROSOFT) &&
	    (!o->f.has_guid ||
	     memcmp(o->f.guid, buf + REFS_WRP_HDR, REFS_WRP_GUID)))
		ret = -EINVAL;
	if (!ret)
		ret = rp_edits(tx, o, rec, rlen, dir, buf, blen, &ne);
	/*
	 * a new one on a 3.4/3.7 file: two-level when empty (R-11); on a
	 * folder its own record goes two-level when the row does not fit the
	 * root, the leaf in the folder's own table @holder (R-12; 3.7: H,
	 * F-WR-138). A folder with a leaf keeps it, whatever the change
	 */
	if (!ret && (leaf || (buf && !tag && !o->lk &&
			      (dir ? pol->rp_dir_two_level :
			       pol->rp_two_level))))
		ret = rp_two_fits(tx, holder, rec, rlen, rklen, o->re, ne);
	else if (!ret)
		ret = ea_fits(tx, holder, rec, rlen, rklen, o->re, ne);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), rec, rlen, REFS_WREC_F_ATTR,
				       &attr);
	/*
	 * "Reparse point change", then with Close (F-USN-007, F-USN-008);
	 * the attributes after the change (R-3: 0x410 on a folder). A file
	 * with hard links: under its first name (R-6)
	 */
	if (!ret && ns->usn && o->lk) {
		struct refs_wusn_ent ent;

		ret = usn_link_ent(wn_key(tx), o->lk, number, holder, rec, rlen,
				   time, &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, rec, rlen, REFS_USN_REPARSE);
	} else if (!ret && ns->usn && !dir) {
		ret = usn_file_op(ns, dir_id, o->c->src.key + 4,
				  (o->c->src.klen - 4) / 2, rec, rlen,
				  REFS_USN_REPARSE, time);
	} else if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_dir_ent(wn_key(tx), dir_id, holder, o->c->src.key + 4,
				  (o->c->src.klen - 4) / 2, rec, rlen, time,
				  &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, rec, rlen, REFS_USN_REPARSE);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = rec_edit(tx, holder, rec, rlen, rklen, o->re, ne, &nrec, &nrlen);
	if (!ret && o->lk) {
		struct wn_link *l = o->lk;

		ret = edit_open(tx, ns, holder, &l->ed);
		if (!ret)
			ret = refs_wtree_update(&l->ed.wt, l->rkey,
						sizeof(l->rkey), nrec, nrlen,
						l->r40.flags);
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
	} else if (!ret && !dir) {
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
	} else if (!ret) {
		/*
		 * a delete or a new reparse point: the reference row's tag
		 * (F-NS-016) and the folder's attributes, 0x10000400 with one
		 * (F-NS-015, F-WR-134 R-1); a change keeps the row
		 */
		bool ref = !buf || !tag;

		if (ref) {
			refs_put_le32(o->c->src.val + 0x40,
				      (u32)attr | REFS_WREC_ATTR_DIR_FORM);
			refs_put_le32(o->c->src.val + 0x44, buf ? ntag : 0);
		}
		ret = edit_open(tx, ns, holder, &o->c->ed);
		if (!ret)
			ret = refs_wtree_update(&o->c->ed.wt, okey, sizeof(okey),
						nrec, nrlen, o->c->drec.flags);
		if (!ret)
			ret = edit_close(&o->c->ed);
		/* a two-level record's leaf digest (R-12, rec_slots()) */
		if (!ret)
			ret = rec_slots(tx, ns, holder, holder, okey,
					sizeof(okey), nrec, nrlen);
		if (!ret && ref)
			ret = edit_open(tx, ns, dir_id, &o->c->ed);
		if (!ret && ref)
			ret = refs_wtree_update(&o->c->ed.wt, o->c->src.key,
						o->c->src.klen, o->c->src.val,
						o->c->src.vlen, o->c->src.flags);
		if (!ret && ref)
			ret = edit_close(&o->c->ed);
	}
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(nrec);
	rpop_free(o);
	return ret;
}

/**
 * refs_wns_reparse_set() - change or remove the reparse point of a file or
 *	directory through the raw interface (spec 051 FR-004, FR-005,
 *	FR-008 to FR-010, FR-014, FR-015)
 * @tx: the transaction
 * @ns: upcase table, journal
 * @dir_id: the directory
 * @name: the entry's name, UTF-16LE
 * @units: its length
 * @buf: the new reparse buffer (refs_wrp_check()), NULL to remove
 * @len: its length
 * @time: the operation time (journal records only: no time changes,
 *	F-WR-074)
 *
 * A change takes a buffer of the entry's own tag; a removal works on 3.4,
 * 3.7 and 3.14 (policy rp_delete, F-WR-134 R-1 (b')). Links and junctions
 * are refused (FR-010), so is a reparse point on an entry that has none
 * (not built yet). One call writes one "Reparse point change" pair when
 * the journal is on.
 *
 * Return: 0; with the transaction untouched: -EINVAL (a refused buffer, a
 * tag change), -E2BIG (above 16,384 bytes), -ENODATA (removal where there
 * is no reparse point), -ENOSPC (the record would spill; a new reparse
 * point on an empty file of 3.4 or 3.7 makes it two-level instead,
 * F-WR-134 R-11), -ENOENT,
 * -EOPNOTSUPP (a new reparse point, a link, a file with hard links, a
 * record of more than one level, the entry's other features), -EACCES
 * (an encrypted entry); after the first change any error, with the
 * transaction failed.
 */
int refs_wns_reparse_set(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const u8 *name, u16 units, const u8 *buf,
			 u32 len, u64 time)
{
	return rp_op(tx, ns, dir_id, name, units, buf, len, time);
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
	u8 rval[64];		/* a short first row's value (3.14 resident) */
	u32 rvlen;
};

static int dfind_cb(void *ctx, const struct refs_row *row)
{
	struct wn_dfind *f = ctx;
	const u8 *lk = row->key + WN_PREFIX;

	if (rec_row_type(row) != 0x80)
		return 0;
	/* the rows of the other elements of a stream set (spec 052 FR-003) */
	if (row->key_len == WN_PREFIX + 32 &&
	    refs_le64(lk + 8) != REFS_WSNAP_LIVE &&
	    refs_le64(lk + 8) != REFS_WSNAP_NONE)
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
	if (!f->n && !f->table[0] && row->val_len <= sizeof(f->rval)) {
		memcpy(f->rval, row->val, row->val_len);
		f->rvlen = row->val_len;
	}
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
	struct refs_wsnap ws;	/* the other elements of a layered file (052) */
	bool loaded, om_loaded, ml, layered;
	u32 tlen;		/* the stream table in @tbl (non-resident data) */
	u8 res[WN_RES_MAX + 0x40];
	u8 rbuf[WN_RES_MAX + 0x80];
	u8 key34[WN_PREFIX + 16];
	u8 lkey[WN_PREFIX + 32];	/* the live element's key (052) */
	u8 tbl[REFS_WREC_MAX];
	u8 sbuf[256];
	struct refs_wrc rc;	/* root 6 rows of the touched clusters (055) */
	struct refs_wcz cz;	/* compressed containers it releases (053) */
};

/*
 * The stream table @root (one level or more) edited as a tree from @old to
 * @m: refs_wext_store() writes the changed runs (its pages through the
 * transaction with @holder's ID, F-REC-008), the summary is put into the
 * new root; the value goes to @out. @dry: a trial, the pages go to
 * stand-in places and nothing is written (refs_wtree_attach_dry()).
 */
static int table_tree_ex(struct refs_wtx *tx, u64 holder, const u8 *root,
			 u32 rlen, u16 klen, const struct refs_wext_map *old,
			 const struct refs_wext_map *m, u64 size, bool sparse,
			 bool dry, u8 *out, u32 max, u32 *len)
{
	const struct refs_wpolicy *pol;
	struct refs_wtree_dry *dctx = NULL;
	struct refs_wtree_tx ctx;
	struct refs_wtree *wt;
	struct refs_tree t = {};
	int ret = refs_wpolicy_get(refs_wver_key(tx->pc->v), &pol);

	if (ret)
		return ret;
	wt = refs_zalloc(sizeof(*wt));
	if (!wt)
		return -ENOMEM;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = holder;
	t.emb = root;
	t.emb_len = rlen;
	t.cmp = refs_cmp_extent_key;
	t.compact = true;
	ret = refs_wtree_open(wt, &t, pol);
	if (ret)
		goto out;
	refs_wtree_emb_key(wt, klen);
	if (dry) {
		/*
		 * the trial writes every page the real edit writes, so an
		 * edit past the bound is refused here, before the first change
		 */
		dctx = refs_zalloc(sizeof(*dctx));
		if (dctx)
			dctx->max = REFS_WTREE_DRY_STREAM_MAX;
		ret = dctx ? refs_wtree_attach_dry(wt, dctx, tx) : -ENOMEM;
	} else {
		ret = refs_wtree_attach(wt, &ctx, tx);
	}
	if (!ret)
		ret = refs_wext_store(wt, old, m);
	/*
	 * Runs equal in both maps (an overwrite in place, a size change
	 * inside the allocated clusters) edit no row: the root stays the
	 * stored value. An edit below the root rewrites the path up to it
	 * (copy on write), so a root that did not change names no page of
	 * this transaction (rec_clean_any() saw none at the start).
	 */
	if (!ret && !wt->emb && !wt->root_changed) {
		if (rlen > max)
			ret = -EIO;
		else
			memcpy(out, root, rlen);
		*len = rlen;
	} else if (!ret && (!wt->emb || wt->emb_len > max)) {
		ret = -EIO;
	} else if (!ret) {
		memcpy(out, wt->emb, wt->emb_len);
		*len = wt->emb_len;
	}
	if (!ret)
		ret = refs_wres_table_summary(tx->pc->v, m, size, sparse, out,
					      *len);
	refs_wtree_close(wt);
	if (dctx) {
		refs_wtree_dry_release(dctx);
		refs_free(dctx);
	}
out:
	refs_free(wt);
	return ret;
}

/* the stored table of @o edited from the loaded map to @o->m */
static int table_tree(struct refs_wtx *tx, u64 holder, struct wn_dop *o,
		      u64 size, bool sparse, u32 *tlen)
{
	return table_tree_ex(tx, holder, o->f.tval, o->f.tvlen, o->f.tklen,
			     &o->om, &o->m, size, sparse, false, o->tbl,
			     sizeof(o->tbl), tlen);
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
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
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
	return refs_wver_key(v) == 14 && o->f.tval && o->f.tvlen >= WN_IR_SCHEMA2 + 4 &&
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
		      bool integ, const u8 *data, u64 off, u32 len, u64 punch)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wext_map m;
	struct wn_redit re[2] = {};
	struct refs_row rows[2] = {};
	u64 end = 0, last;
	u32 tlen = 0, i, k, extra = 0;
	u8 *dig = NULL;
	int ret;

	if (refs_wver_key(v) != 14 || o->ml || o->info.resident || o->f.n > 2)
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
	/*
	 * a punch splits at most one row and may copy its two edge clusters
	 * on write (refs_wdata_punch())
	 */
	if (punch)
		extra += 3;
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
 * The integrity switch (F-WR-075) before any change: the flipped map @o->m
 * as one embedded level when it fits (also for a table that had pages: they
 * go, F-FEAT-074 C-6 (f) q41), else as a trial of the tree edit from the
 * stored root (table_tree_ex(), dry: nothing is written); on 3.14 the
 * record must hold the table that results (rec_fits()). Every refusal
 * (-E2BIG for a row no page holds, -ENOSPC for the trial) comes here.
 */
static int iop_fits(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 rlen,
		    u16 rklen, struct wn_dop *o, u64 size, bool integ,
		    bool sparse)
{
	const struct refs_vbr *v = tx->pc->v;
	struct wn_redit re[2] = {};
	struct refs_row rows[2] = {};
	u32 tlen = 0, k;
	u8 *root;
	int ret;

	ret = refs_wres_table(v, &o->m, size, integ, sparse, o->tbl,
			      sizeof(o->tbl), &tlen);
	if (ret == -E2BIG) {
		/* the copy table37_to_314() would patch (3.7 form on 3.14) */
		root = refs_alloc(o->f.tvlen);
		if (!root)
			return -ENOMEM;
		memcpy(root, o->f.tval, o->f.tvlen);
		if (table37(v, o)) {
			refs_put_le32(root + REFS_IROOT_SCHEMA_OFF,
				      REFS_SCHEMA_STREAM_200);
			refs_put_le32(root + WN_IR_SCHEMA2,
				      REFS_SCHEMA_STREAM_200);
		}
		ret = table_tree_ex(tx, holder, root, o->f.tvlen, o->f.tklen,
				    &o->om, &o->m, size, sparse, true, o->tbl,
				    sizeof(o->tbl), &tlen);
		refs_free(root);
		if (!ret)
			ret = refs_wres_table_csum(v, integ ? o->m.g.csum_type :
						   0, o->tbl, tlen);
	}
	if (ret)
		return ret == -E2BIG ? -EOPNOTSUPP : ret;
	for (k = 0; k < o->f.n && !o->f.table[k]; k++)
		;
	if (refs_wver_key(v) != 14 || k == o->f.n)
		return 0;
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
 * Files with stream snapshots (spec 052): the live element's rows go into
 * @o->m (a layered map), every other element into @o->ws. Refused here,
 * before anything changes: a version without snapshot writes (FR-001),
 * data in a compressed container in any element (FR-002, ours: never
 * seen), plain written rows in an integrity file (gap S-6), a chain the
 * layer rules refuse (F-FEAT-016).
 */
static int snap_load(struct refs_wtx *tx, struct wn_dop *o, bool integ)
{
	const struct refs_wpolicy_feat *fp;
	struct refs_tree_info ti;
	u64 elem, parent, live_parent = 0;
	u32 nl = refs_stream_layers(o->s), i, k;
	bool live = false;
	int ret = refs_wpolicy_feat_get(refs_wver_key(tx->pc->v), &fp);

	if (!ret && !fp->snap_write)
		ret = -EOPNOTSUPP;
	for (i = 0; !ret && i < nl; i++) {
		ret = refs_stream_layer(o->s, i, &elem, &parent, NULL, NULL);
		if (!ret && elem == REFS_WSNAP_LIVE) {
			live = true;
			live_parent = parent;
		}
	}
	if (!ret && !live)
		ret = -REFS_EFSCORRUPTED;
	if (ret)
		return ret;
	refs_wsnap_init(&o->ws, &o->m, live_parent, fp);
	o->layered = true;
	for (i = 0; !ret && i < nl; i++) {
		struct refs_wext_map m;

		ret = refs_stream_layer(o->s, i, &elem, &parent, NULL, NULL);
		if (ret)
			break;
		if (elem == REFS_WSNAP_LIVE) {
			ret = refs_stream_layer_rows(o->s, i, data_ext_row, &o->m,
						     &ti);
			/* a multi-level table stays a tree (table_tree()) */
			o->ml = ti.root_level;
			continue;
		}
		refs_wext_init(&m, &o->m.g);
		ret = refs_stream_layer_rows(o->s, i, data_ext_row, &m, NULL);
		if (!ret)
			ret = refs_wsnap_add(&o->ws, elem, parent, &m);
		refs_wext_free(&m);
	}
	if (!ret)
		ret = refs_wsnap_finish(&o->ws);
	/* FR-002: a layered file with compressed data is not written */
	if (!ret)
		ret = refs_wcz_map(tx->cmap, &o->m);
	for (i = 0; !ret && i < o->ws.nlay; i++)
		ret = refs_wcz_map(tx->cmap, &o->ws.lay[i].m);
	/* S-6: an integrity file whose rows are not all checksummed */
	for (i = 0; !ret && integ && i <= o->ws.nlay; i++) {
		const struct refs_wext_map *m = i < o->ws.nlay ?
						&o->ws.lay[i].m : &o->m;

		for (k = 0; k < m->n; k++)
			if (m->r[k].flags == REFS_WEXT_WRITTEN ||
			    m->r[k].flags == REFS_WEXT_WEAK)
				ret = -EOPNOTSUPP;
	}
	return ret;
}

/* The file's bytes before the change, through the reader's layer walk */
static int snap_read(void *ctx, u64 off, u8 *buf, u32 len)
{
	u32 done = 0;
	int ret = refs_stream_read(ctx, off, buf, len, &done);

	return ret ? ret : done == len ? 0 : -EIO;
}

/* One change of a layered file (refs_wsnap_*()) */
static int snap_run(struct refs_wsnap_op *x, const u8 *data, u64 off,
		    u32 len, u64 size, u64 punch)
{
	if (punch)
		return refs_wsnap_punch(x, off, punch);
	if (data)
		return refs_wsnap_write(x, off, data, len);
	if (size > x->c->size)
		return refs_wsnap_extend(x, size);
	return refs_wsnap_truncate(x, size);
}

/*
 * The clusters a change of a layered file releases (the dry run of
 * snap_fits()): their root 6 rows join the operation's set and are
 * checked by spec 055's rules before any change (refs_wrc_check(): flag
 * bits refuse, so do shared unwritten clusters). The real run lowers a
 * shared cluster's count instead of freeing it (refs_wsnap.c, F-WR-046
 * count rule: the live element's rows count, those of snapshot layers do
 * not).
 */
struct wn_snaprc {
	struct refs_wtx *tx;
	struct refs_wrc *rc;
};

static int snap_rc_load(void *ctx, u64 vlcn, u64 n, u16 flags)
{
	struct wn_snaprc *sr = ctx;

	return rc_range(sr->tx, sr->rc, vlcn, n, flags);
}

/*
 * The plan of a change of a layered file, before anything changes: the
 * change is run on a copy of the live map without touching anything
 * (refs_wsnap_op @dry, new clusters as runs of their own), which makes
 * every refusal of the real run and loads the root 6 rows of each
 * cluster it would free, keep as 0x40 or write in place (snap_rc_load(),
 * F-FEAT-073 S-4, S-5); on 3.14, with the live table
 * embedded in the record, the record must hold the table that leaves
 * (rec_fits(), as table_fits() for plain files: new clusters that come
 * in more pieces than one per request may still fail after the first
 * change).
 */
static int snap_fits(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 holder, const u8 *rec, u32 rlen, u16 rklen,
		     struct wn_dop *o, struct refs_wdata_ctx *c, bool integ,
		     const u8 *data, u64 off, u32 len, u64 size, u64 punch)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wdata_ctx dc = *c;
	struct refs_wsnap ds = o->ws;
	struct wn_snaprc sr = { .tx = tx, .rc = &o->rc };
	struct refs_wsnap_op x = { .c = &dc, .s = &ds, .dry = true,
				   .fake = REFS_WSNAP_FAKE,
				   .check = snap_rc_load, .cctx = &sr };
	struct wn_redit re[2] = {};
	struct refs_row rows[2] = {};
	struct refs_wext_map m;
	u32 tlen = 0, k;
	bool fits;
	int ret;

	for (k = 0; k < o->f.n && !o->f.table[k]; k++)
		;
	fits = refs_wver_key(v) == 14 && !o->ml && k < o->f.n;
	ret = refs_wext_clone(&m, &o->m);
	if (ret)
		return ret;
	ds.live = &m;
	dc.m = &m;
	/* the rows snap_rc_load() loads decide in-place writes (S-5) */
	dc.rc = &o->rc;
	ret = snap_run(&x, data, off, len, size, punch);
	if (!ret && fits)
		ret = refs_wres_table(v, &m, dc.size, integ, dc.sparse, o->tbl,
				      sizeof(o->tbl), &tlen);
	refs_wext_free(&m);
	/* a table past one level becomes a tree: not this check */
	if (ret == -E2BIG || (!ret && !fits))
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
 * A raw EFS restore (spec 054 T009, F-FEAT-072): the new file has the
 * system bit (F-2: created with 0x24), ends with 0x4020
 */
#define WN_EFS_SYSTEM		0x4
#define WN_EFS_NEW_ATTR		0x24
#define WN_EFS_ATTR(a)		(((u32)(a) & ~WN_EFS_SYSTEM) | \
				 REFS_WREC_ATTR_EFS | REFS_WREC_ATTR_ARCHIVE)

/*
 * The journal of a raw EFS restore between its "File create" and its
 * Close (F-FEAT-072 F-2, refs_efsraw_journal()): Basic info change with
 * 0x20, Encryption change with 0x4020, Data extend with 0x4020, each
 * through the handle @ns->usn_h with the reasons gathered so far
 */
static int efs_journal(const struct refs_wns_ctx *ns, u64 dir_id,
		       const u8 *name, u16 units, const u8 *rec, u32 rlen,
		       u64 time, bool sparse)
{
	struct refs_efsraw_usn t[WN_EFS_USN_MAX];
	struct refs_wusn_ent ent;
	u32 n = 0, i;
	int ret;

	if (!ns->usn_h)
		return -EINVAL;
	ret = refs_efsraw_journal(false, sparse, false, t, ARRAY_SIZE(t), &n);
	if (!ret && n < 3)
		ret = -EINVAL;
	for (i = 1; !ret && i + 1 < n; i++) {
		ret = usn_ent(ns->usn->vkey, dir_id, name, units, rec, rlen,
			      time, &ent);
		ent.attributes = t[i].attr & WN_USN_ATTR_MASK;
		if (!ret)
			ret = usn_rec_op(ns, &ent, NULL, 0,
					 t[i].reason & ~t[i - 1].reason);
	}
	return ret;
}

/*
 * The journal of the named stream of a raw EFS restore (F-FEAT-072 F-2,
 * spec 054 F-8): Stream change (0x248102) and Named data extend
 * (0x248122) with 0x4020 through the handle @ns->usn_h after the Data
 * extend, before the Close (0x80248122); then +0x40/+0x48 in @rec
 */
static int efs_named_journal(const struct refs_wns_ctx *ns, u64 dir_id,
			     const u8 *name, u16 units, u8 *rec, u32 rlen,
			     u64 time)
{
	struct refs_efsraw_usn t[WN_EFS_USN_MAX];
	struct refs_wusn_ent ent;
	u32 n = 0, i, first;
	int ret;

	if (!ns->usn_h)
		return -EINVAL;
	ret = refs_efsraw_journal(false, false, true, t, ARRAY_SIZE(t), &n);
	/* the records from the first Stream change on, without the Close */
	for (first = 0; first < n &&
	     !(t[first].reason & REFS_USN_STREAM_CHANGE); first++)
		;
	if (!ret && (!first || first + 1 >= n))
		ret = -EINVAL;
	for (i = first; !ret && i + 1 < n; i++) {
		ret = usn_ent(ns->usn->vkey, dir_id, name, units, rec, rlen,
			      time, &ent);
		ent.attributes = t[i].attr & WN_USN_ATTR_MASK;
		if (!ret)
			ret = usn_rec_op(ns, &ent, i + 2 == n ? rec : NULL,
					 rlen, t[i].reason & ~t[i - 1].reason);
	}
	return ret;
}

/*
 * The data of a raw EFS restore: every chunk of @r as whole clusters,
 * the ciphertext then zeros (F-FEAT-072 F-1 (c)), in 0x850 rows; a chunk
 * with a cluster without data (a hole of a sparse file, an unwritten
 * cluster of one that is not, F-11) cluster by cluster, every cluster
 * without data an unwritten row of its own: 0x40 in a sparse file (F-9),
 * else 0x840 (F-13; refs_wdata_efs_mask())
 */
static int efs_clusters(struct refs_wdata_ctx *c, const struct refs_efsraw *r)
{
	struct refs_efsraw_iter it = {};
	struct refs_efsraw_chunk ch;
	u32 cs = c->v->cluster_size, len = 0, i, nclu;
	u8 *buf;
	int ret = 0;

	buf = refs_alloc(REFS_EFSRAW_CHUNK);
	if (!buf)
		return -ENOMEM;
	for (i = 0; !ret && i < r->nchunks; i++) {
		ret = refs_efsraw_next(r, &it, &ch);
		if (!ret)
			ret = refs_efsraw_clusters(&ch, cs, buf,
						   REFS_EFSRAW_CHUNK, &len);
		if (ret)
			break;
		nclu = (ch.real + cs - 1) / cs;
		if (!r->sparse && ch.present == (1u << nclu) - 1)
			ret = refs_wdata_efs(c, ch.off, buf, len / cs,
					     ch.off + ch.real);
		else
			ret = refs_wdata_efs_mask(c, ch.off, ch.present,
						  len ? buf : NULL,
						  ch.off + ch.real);
	}
	if (!ret && c->size != r->size)
		ret = -REFS_EFSCORRUPTED;
	refs_free(buf);
	return ret;
}

/* One run of efs_fits(): VCN 0 a row of its own (F-FEAT-072 F-9) */
static int efs_run(struct refs_wext_map *m, u64 vcn, u32 n, u16 flags)
{
	struct refs_wext e = { .vcn = vcn, .vlcn = vcn + 1, .n = n,
			       .flags = flags };
	int ret = 0;

	if (!vcn && n > 1) {
		e.n = 1;
		ret = refs_wext_add(m, &e);
		e.vcn = 1;
		e.vlcn = 2;
		e.n = n - 1;
	}
	return ret ? ret : refs_wext_add(m, &e);
}

/*
 * The shapes of an encrypted stream table the facts state as Windows'
 * (V): at 4 KiB level 0, 1, and 2 with one inner page (F-FEAT-076 (a));
 * at 64 KiB level 0 and 1 (F-FEAT-077 (a), (b)), level 1 only past the
 * 577 rows a level-0 root holds there. Level 2 at 64 KiB
 * (F-FEAT-077 (d), H), an inner page that splits (F-FEAT-079: V only for
 * restores, H for tables written in VCN order) and level 3 are refused.
 */
/* Rows a 64 KiB stream table root holds at level 0 (F-FEAT-077 (a)) */
#define WN_EFS_ROOT64_ROWS	577

static int efs_shape_ok(const struct refs_vbr *v, const u8 *val, u32 len)
{
	struct refs_iroot ir;
	u8 level;

	if (refs_iroot_parse(val, len, &ir) ||
	    len < ir.ihdr_off + REFS_IHDR_SIZE)
		return -EIO;
	level = val[ir.ihdr_off + REFS_IHDR_LEVEL_OFF];
	/*
	 * 64 KiB: Windows keeps up to 577 rows in a level-0 root (F-FEAT-077
	 * (a), V); the writer's root room at 64 KiB is smaller, so such a
	 * table would get a leaf Windows does not make
	 */
	if (level && v->cluster_size == 65536 &&
	    ir.tree_rows <= WN_EFS_ROOT64_ROWS) {
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: restore refused: %llu rows of a 64 KiB encrypted stream table that Windows keeps in its root",
				     (unsigned long long)ir.tree_rows);
		return -EOPNOTSUPP;
	}
	if (level <= 1)
		return 0;
	if (level == 2 && v->cluster_size == 4096 &&
	    refs_le32(val + ir.ihdr_off + REFS_IHDR_ROW_COUNT_OFF) == 1)
		return 0;
	return -EOPNOTSUPP;
}

/*
 * A new stream table past one embedded level (F-WR-118): the general tree
 * writer from the empty one-level root (refs_wres_table() of no runs, with
 * the checksum type of an @integ file) with the runs of @m in VCN order
 * (refs_wext_store()), the tree a file gets that grows past one level.
 * @dry: a trial (table_tree_ex()). Into @out (@max bytes).
 */
static int new_tree(struct refs_wtx *tx, u64 holder,
		    const struct refs_wext_map *m, u64 size, bool integ,
		    bool sparse, bool dry, u8 *out, u32 max, u32 *len)
{
	struct refs_wext_map empty;
	u8 *root = refs_alloc(REFS_WREC_MAX);
	u32 rlen = 0;
	int ret;

	if (!root)
		return -ENOMEM;
	refs_wext_init(&empty, &m->g);
	ret = refs_wres_table(tx->pc->v, &empty, size, integ, sparse, root,
			      REFS_WREC_MAX, &rlen);
	/* the key of the table's row: the 3.14 element key (F-FEAT-077 (a)) */
	if (!ret)
		ret = table_tree_ex(tx, holder, root, rlen, WN_PREFIX + 32,
				    &empty, m, size, sparse, dry, out, max,
				    len);
	refs_wext_free(&empty);
	refs_free(root);
	return ret;
}

/*
 * An encrypted file's stream table past one embedded level, built like a
 * plain one (F-FEAT-076 writer rule, new_tree()); the root keeps the summary
 * at +0x28 (F-FEAT-075 (a)), the caller puts its marks
 * (refs_efsraw_sum_marks()); the leaves carry only the rows (F-FEAT-075
 * (b)). @dry: a trial (table_tree_ex()), bounded as the integrity
 * switch's (REFS_WTREE_DRY_STREAM_MAX pages). Into @out (@max bytes).
 * Return: 0, -EOPNOTSUPP for a shape the facts do not state or a trial
 * past its bound, or another error.
 */
static int efs_tree(struct refs_wtx *tx, u64 holder,
		    const struct refs_wext_map *m, u64 size, bool sparse,
		    bool dry, u8 *out, u32 max, u32 *len)
{
	int ret = new_tree(tx, holder, m, size, false, sparse, dry, out, max,
			   len);

	if (!ret)
		ret = efs_shape_ok(tx->pc->v, out, *len);
	return ret == -E2BIG ? -EOPNOTSUPP : ret;
}

/*
 * The stream table of @r's restore: the runs of efs_clusters() at
 * placeholder clusters, in one embedded level (refs_wres_table()) or, with
 * @tree (the unnamed data), as a trial tree (efs_tree()); into @tbl (@max
 * bytes), its length in @len, *@ml (may be NULL) whether it has pages.
 * Return: 0, -EOPNOTSUPP when they do not fit, or another error.
 */
static int efs_table_ex(struct refs_wtx *tx, const struct refs_efsraw *r,
			bool tree, u8 *tbl, u32 max, u32 *len, bool *ml)
{
	const struct refs_vbr *v = tx->pc->v;
	struct refs_efsraw_iter it = {};
	struct refs_efsraw_chunk ch;
	struct refs_wext_geom g;
	struct refs_wext_map m;
	u32 cs = v->cluster_size, nclu, i, j, k;
	int ret = refs_wext_geom_ck(v, tx->base.flags, &g);

	if (ret)
		return ret;
	g.efs = 1;
	refs_wext_init(&m, &g);
	for (i = 0; !ret && i < r->nchunks; i++) {
		u64 vcn;

		ret = refs_efsraw_next(r, &it, &ch);
		if (ret)
			break;
		vcn = ch.off / cs;
		nclu = (ch.real + cs - 1) / cs;
		for (j = 0; !ret && j < nclu; j = k) {
			bool d = ch.present & (1u << j);

			for (k = j + 1; d && k < nclu &&
			     (ch.present & (1u << k)); k++)
				;
			ret = efs_run(&m, vcn + j, k - j, d ? REFS_WEXT_EFS :
				      r->sparse ? REFS_WEXT_UNWRITTEN :
				      REFS_WEXT_EFS_UNWR);
		}
	}
	if (!ret)
		ret = refs_wres_table(v, &m, r->size, false, r->sparse, tbl,
				      max, len);
	if (ml)
		*ml = ret == -E2BIG && tree;
	if (ret == -E2BIG && tree)
		ret = efs_tree(tx, 0, &m, r->size, r->sparse, true, tbl, max,
			       len);
	if (ret == -E2BIG)
		ret = -EOPNOTSUPP;
	refs_wext_free(&m);
	return ret;
}

/* One embedded level only (the named stream, stream_op()) */
static int efs_table(struct refs_wtx *tx, const struct refs_efsraw *r,
		     u8 *tbl, u32 max, u32 *len)
{
	return efs_table_ex(tx, r, false, tbl, max, len, NULL);
}

/*
 * Do the rows of @r's restore fit: the unnamed data as one embedded level
 * or as a trial tree (efs_table_ex()), its named stream as one level; a
 * named stream next to an unnamed table with pages is refused (the
 * following stream_op() would meet pages this transaction changed,
 * rec_keys_known()). Checked before any change.
 * Return: 0, -EOPNOTSUPP when they do not fit, or another error.
 */
static int efs_fits(struct refs_wtx *tx, const struct refs_efsraw *r)
{
	struct refs_efsraw nsr;
	u8 *tbl = refs_alloc(REFS_WREC_MAX);
	bool ml = false;
	u32 len;
	int ret;

	if (!tbl)
		return -ENOMEM;
	ret = efs_table_ex(tx, r, true, tbl, REFS_WREC_MAX, &len, &ml);
	if (!ret && ml && r->named)
		ret = -EOPNOTSUPP;
	if (!ret && r->named) {
		ret = refs_efsraw_named(r, &nsr);
		/* stream_op() takes a u32 size, U32_MAX meaning a delete */
		if (!ret && nsr.size >= U32_MAX)
			ret = -EOPNOTSUPP;
		if (!ret)
			ret = efs_table(tx, &nsr, tbl, REFS_WREC_MAX, &len);
	}
	refs_free(tbl);
	return ret;
}

static int data_op(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 off,
		   const u8 *data, u32 len, u64 size, u64 punch, u64 time,
		   bool jrn, const struct refs_efsraw *efs);

/**
 * refs_wns_efs_restore() - restore an encrypted file from its raw EFS
 *	stream (spec 054 T009, FR-009; Windows' WriteEncryptedFileRaw)
 * @tx: the transaction
 * @ns: upcase table, the volume, the journal; a path operation
 *	(@ns->usn_h NULL) gets the records of one handle
 * @dir_id: the directory
 * @name: the new name, UTF-16LE
 * @units: its length
 * @time: the operation time (FILETIME)
 * @r: the checked stream (refs_efsraw_parse(), refs_efsraw_restore_ok())
 * @out: as refs_wns_create()
 *
 * The file of refs_wns_create_ex() with attributes 0x24 and the 0x100
 * row of the stream's $EFS body, then its data as a stream table with
 * the marks of F-FEAT-039 (c) to (e): never resident, every chunk as
 * whole clusters in 0x850 rows in Windows' form (F-FEAT-072 F-9), size
 * and valid data length the stream's size; final attributes 0x4020; the
 * journal of F-FEAT-072 F-2. A sparse stream gives a sparse file: summary
 * flags 0xC0000001 (F-FEAT-039 (d)), a 0x40 row per cluster without data
 * (F-9), the summary's allocated size in the standard information (F-10),
 * attributes 0x4220 from the Data extend record on (F-2). One named
 * stream (F-5) is added in the same transaction: never resident, a 0xB0
 * reference with the encrypted bit (stream ID from 0xF000) and its own
 * stream table with the same marks and 0x850 rows, the journal's Stream
 * change and Named data extend before the Close (F-2, F-8). No key is
 * read or needed.
 *
 * The stream table of the data grows into pages as a plain one
 * (F-FEAT-076 writer rule, efs_tree()); a named stream's table stays one
 * embedded level.
 *
 * Return: as refs_wns_create(); -EOPNOTSUPP for another version, a
 * folder, more than one, an empty or a sparse named stream (refused by
 * the parser), a file or named stream of 2^32 bytes or more (F-FEAT-078),
 * a data table past the trial's bound (REFS_WTREE_DRY_STREAM_MAX pages) or
 * of a shape the facts do not state (efs_shape_ok()), a named stream next
 * to a data table with pages or one past one level, a cluster size other
 * than the stream's, an integrity folder; after the first change any
 * error, with the transaction failed.
 */
int refs_wns_efs_restore(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const u8 *name, u16 units, u64 time,
			 const struct refs_efsraw *r, struct refs_wns_new *out)
{
	struct refs_row rows[WN_NEW_RP_PARTS];
	struct refs_wns_extra x = { .attr = WN_EFS_NEW_ATTR,
				    .efs_restore = true };
	struct refs_wns_ctx hn;
	struct refs_wusn_hctx h = {};
	u32 part, need, n = 0;
	u8 *buf;
	int ret;

	if (!tx || !ns || !name || !r || !out)
		return -EINVAL;
	/* a folder stream: refs_wns_efs_restore_dir() */
	if (refs_wver_key(tx->pc->v) != 14 || r->kind != REFS_EFSRAW_FILE)
		return -EOPNOTSUPP;
	ret = refs_efsraw_restore_ok(r, tx->pc->v->cluster_size);
	if (ret == -EINVAL)
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = efs_fits(tx, r);
	if (ret)
		return ret;
	part = refs_wres_part_len(tx->pc->v, 16);
	need = refs_efsraw_efs_rows_buf(r->body_len, part, &n);
	if (!need || n > ARRAY_SIZE(rows))
		return -E2BIG;
	buf = refs_alloc(need);
	if (!buf)
		return -ENOMEM;
	ret = refs_efsraw_efs_rows(r->body, r->body_len, part, rows,
				   ARRAY_SIZE(rows), &n, buf, need);
	x.rows = rows;
	x.nrows = n;
	hn = *ns;
	if (!hn.usn_h)
		hn.usn_h = &h;
	if (!ret)
		ret = refs_wns_create_ex(tx, &hn, dir_id, name, units, time, &x,
					 out);
	refs_free(buf);
	if (ret)
		return ret;
	/* the file exists in the transaction: an error fails it */
	ret = data_op(tx, &hn, dir_id, name, units, 0, NULL, 0, 0, 0, time,
		      false, r);
	if (!ret && r->named) {
		struct refs_efsraw nsr;

		/* the one named stream (F-FEAT-072 F-5), same transaction */
		ret = refs_efsraw_named(r, &nsr);
		if (!ret)
			ret = stream_op(tx, &hn, dir_id, name, units, r->ns_name,
					r->ns_units, NULL, (u32)nsr.size, time,
					&nsr);
	}
	if (!ret && hn.usn_h == &h)
		ret = refs_wns_usn_close(tx, &hn, dir_id, name, units, time);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
	return ret;
}

/* ---- ReFS 1.1 and 1.2 (spec 057) --------------------------------------- */

/*
 * Clusters a table leaves when it asks for new ones: one change asks for up
 * to eight tables, each by itself (a folder that takes the place of another)
 */
#define V1X_ROOM_MORE	8

/*
 * refs_w1x_own_room() for @own; -EAGAIN: a commit gives room back, or spares
 * the table its first leaf
 */
static int v1x_own_room(struct refs_wtx *tx, struct refs_wtx_own *own, u32 pages)
{
	int ret = refs_w1x_own_room(&own->rows, tx->al_ctx, pages,
				    refs_wtx_own_owed(tx, own) + V1X_ROOM_MORE,
				    tx->ndirty);

	if (ret == -EBUSY)
		return tx->ndirty ? -EAGAIN : -ENOSPC;
	return ret;
}

/*
 * Can table @tbl place the pages of a change, asked before it begins: a
 * page that is refused in the middle of it would end the writing of the mount
 * (the volume is full, or the table has all the clusters it can name). @paths rows are
 * changed, @new of them are new. At most every page of their paths moves; a
 * new row can split the pages of its path and give the tree one more level.
 * -EAGAIN: a commit gives the room back, the caller makes one first
 */
static int v1x_room(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
		    const struct refs_pageref *root, u32 paths, u32 new)
{
	struct refs_wtx_own *own;
	struct refs_wnode n;
	u32 below;
	int ret = refs_wtx_own_table(tx, tbl, root, &own);

	if (!ret)
		ret = refs_wtx_load(tx, tbl, root, true, &n);
	if (ret)
		return ret;
	below = n.level;
	refs_wnode_release(&n);
	return v1x_own_room(tx, own,
			    1 + paths * below + new * (below + 1) + !!new);
}

/*
 * A new name leaves room for the changes that give space back (FR-023):
 * -ENOSPC, or -EAGAIN when a commit brings clusters back
 */
static int v1x_name_room(struct refs_wtx *tx)
{
	const struct refs_w1x_alloc *al = tx->al_ctx;

	if (refs_w1x_free_pages(al) >= REFS_W1X_NAME_ROOM)
		return 0;
	return tx->ndirty && refs_hold_clusters(&al->hold) ? -EAGAIN : -ENOSPC;
}

/* v1x_room() for the table of a folder */
static int v1x_dir_room(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 dir_id, u32 paths, u32 new)
{
	struct refs_pageref root;
	struct refs_wtx_tbl tbl;
	int ret = dir_root(tx, dir_id, &root);

	if (ret)
		return ret;
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
	return v1x_room(tx, &tbl, &root, paths, new);
}

/*
 * Is the object table's row of @dir_id one of the volume's version; if not,
 * both versions wrote the volume and the writer stops (FR-004 item 4). And
 * can the rows of the folders of one change be written: at most three, an
 * object's, its parent's and that of the descriptors
 */
static int v1x_obj_ok(struct refs_wtx *tx, u64 dir_id)
{
	int idx = refs_wtx_role(tx, REFS_ROOT_OBJECT);
	u8 val[WN_OBJ_VAL_MAX];
	struct refs_wtx_tbl tbl;
	u32 len;
	int ret = refs_wobj_get(tx, dir_id, val, sizeof(val), &len, NULL);

	if (!ret)
		ret = refs_wtx_tbl(tx, idx, &tbl);
	if (!ret)
		ret = v1x_room(tx, &tbl, refs_wtx_root(tx, idx), 3, 0);
	if (ret)
		return ret;
	if (len == refs_wobj_len_1x(wn_key(tx)))
		return 0;
	refs_log_ratelimited(REFS_LOG_ERR,
			     "refs: object 0x%llx has a row of another ReFS version: writing stops",
			     (unsigned long long)dir_id);
	return refs_wtx_fail(tx, -EROFS);
}

/*
 * The per-entry gate for a record of a 1.x volume. It reads the pages of the
 * record from the volume: -EAGAIN when they changed in this transaction, as
 * entry_gate(). -EROFS: an attribute that the version does not have, the
 * writer stops (FR-004 item 4)
 */
static int v1x_gate(struct refs_wtx *tx, u64 holder, const u8 *rec, u32 len,
		    bool dir, unsigned int allow)
{
	const char *feat = NULL;
	int ret = v1x_rec_clean(tx, holder, rec, len);

	if (!ret)
		ret = refs_wgate_entry(tx->pc, tx->cmap, holder, rec, len, dir,
				       allow, &feat);
	if (ret == -EOPNOTSUPP && feat)
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: the entry has %s",
				     feat);
	return ret == -EROFS ? refs_wtx_fail(tx, ret) : ret;
}

/*
 * -EAGAIN when pages of file @r of @dir_id were written in this transaction
 * (it moved): its record names them without a digest until the commit
 */
static int v1x_pages_done(struct refs_wtx *tx, u64 dir_id, const struct wn_row *r)
{
	const struct refs_wtx_own *own = refs_wtx_own_find(tx, dir_id, r->key,
							   r->klen);

	return own && own->changed ? -EAGAIN : 0;
}

/*
 * The entry @name of folder @dir_id into @c->src: no folder of 1.x compares
 * names with case (F-V1X-042)
 */
static int v1x_find(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units, struct wn_del *c)
{
	u16 kl;
	int ret = v1x_obj_ok(tx, dir_id);

	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->key, &kl);
	if (!ret)
		ret = name_find(tx, ns, dir_id, false, c->key, kl, &c->src,
				NULL);
	if (!ret)
		ret = v1x_pages_done(tx, dir_id, &c->src);
	return ret == -ENOTUNIQ ? -ENOENT : ret;
}

/* @r, a row of the folder open in @ed, goes back with its key and flags */
static int v1x_put_row(struct wn_edit *ed, const struct wn_row *r)
{
	int ret = refs_wtree_update(&ed->wt, r->key, r->klen, r->val, r->vlen,
				    r->flags);

	return ret ? ret : edit_close(ed);
}

/*
 * The order of the rows of a 1.x record: that of directory rows, by the upcased
 * name (F-V1X-043; 3.x has another: refs_wns_rec_key_cmp()), behind the 8-byte
 * prefix, then the part offset. @ctx: the volume's upcase table
 */
static int v1x_rec_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		       u16 blen, int *res)
{
	u32 la, lb;
	int ret;

	if (alen < WN_PREFIX + 4 || blen < WN_PREFIX + 4)
		return -REFS_EFSCORRUPTED;
	ret = refs_ns_cmp_of(REFS_WVER_1X, false)(ctx, a + WN_PREFIX,
						  alen - WN_PREFIX,
						  b + WN_PREFIX,
						  blen - WN_PREFIX, res);
	if (ret || *res)
		return ret;
	la = refs_le32(a + 4);
	lb = refs_le32(b + 4);
	*res = la == lb ? 0 : (la < lb ? -1 : 1);
	return 0;
}

/*
 * The @n edits @ed of the rows of the 1.x record @val, whose pages carry the ID
 * of @table and lie in the clusters of @own; @val has the new root then. A record
 * whose rows went into pages keeps them there (FR-018). With @pages a trial: only
 * what the tree refuses is told, and how many pages the edits write
 */
static int v1x_rec_edit(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 table, u8 *val, u32 len, struct refs_wtx_own *own,
			const struct wn_redit *ed, u32 n, u32 *pages)
{
	const struct refs_wpolicy *pol;
	struct refs_tree t = { .pc = tx->pc, .cmap = tx->cmap,
			       .table_id = table, .emb = val, .emb_len = len,
			       .cmp = v1x_rec_cmp, .cmp_ctx = ns->upcase };
	struct refs_wtree_dry *dry = NULL;
	struct refs_wtree_tx ctx;
	struct refs_wtree *wt;
	int ret = refs_wpolicy_get(wn_key(tx), &pol);
	u32 i;

	if (ret)
		return ret;
	wt = refs_zalloc(sizeof(*wt));
	if (pages)
		dry = refs_zalloc(sizeof(*dry));
	ret = wt && (dry || !pages) ? refs_wtree_open(wt, &t, pol) : -ENOMEM;
	if (ret)
		goto out;
	if (dry) {
		/* the leaves of the largest stream, twice, and those above */
		dry->max = 2 * WN_SPARTS;
		ret = refs_wtree_attach_dry(wt, dry, tx);
	} else {
		ret = refs_wtree_attach_own(wt, &ctx, tx, own);
	}
	for (i = 0; !ret && i < n; i++) {
		const struct refs_row *r = &ed[i].row;

		if (ed[i].set)
			ret = refs_wtree_update(wt, r->key, r->key_len, r->val,
						r->val_len, r->flags);
		else if (r->val)
			ret = refs_wtree_insert(wt, r->key, r->key_len, r->val,
						r->val_len, r->flags);
		else
			ret = refs_wtree_delete(wt, r->key, r->key_len);
	}
	if (!ret && (!wt->emb || wt->emb_len != len))
		ret = -REFS_EFSCORRUPTED;
	if (!ret && !dry)
		memcpy(val, wt->emb, len);
	refs_wtree_close(wt);
	if (dry) {
		*pages = dry->n;
		refs_wtree_dry_release(dry);
	}
out:
	refs_free(dry);
	refs_free(wt);
	return ret;
}

/*
 * The clusters [@lo, @hi) have data (or @holes: are none), and the allocator
 * says so too: writing in place over a cluster that is free, or a table's, would
 * destroy what is or will be there. No change begins after that (FR-051)
 */
static int v1x_runs_ok(struct refs_wtx *tx, const struct refs_wext_map *m,
		       u64 lo, u64 hi, bool holes)
{
	struct refs_w1x_alloc *al = tx->al_ctx;
	u32 i;

	for (i = 0; i < m->n && lo < hi; i++) {
		const struct refs_wext *e = &m->r[i];
		u64 end = e->vcn + e->n < hi ? e->vcn + e->n : hi;
		int ret;

		if (holes && lo < e->vcn)
			lo = e->vcn;
		if (end <= lo)
			continue;
		if (e->vcn > lo || e->flags != REFS_WEXT_WRITTEN)
			return -EOPNOTSUPP;
		ret = refs_w1x_data_check(al, e->vlcn + (lo - e->vcn), end - lo);
		if (ret) {
			al->damaged |= ret == -EROFS;
			return ret;
		}
		lo = end;
	}
	return lo < hi && !holes ? -EOPNOTSUPP : 0;
}

/*
 * What an extent row takes beside its value, and the room for rows in the root
 * of a stream table in its record (F-V1X-045 (b): three plain rows, or two of a
 * cluster with checksums) and in the one leaf a table with more of them has
 * (FR-018: 313 plain ones, 194 with checksums)
 */
#define V1X_EXT_OVER	20
#define V1X_ROOT_EXTS	3
#define V1X_ROOT_ROOM	184
#define V1X_LEAF_ROOM	(REFS_V1X_BLOCK_SIZE - 0x30 - 0x20)
static int v1x_rec_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const struct wn_row *r);
static int v1x_move_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 to, const u8 *key, u16 klen, const u8 *rec, u32 len);

/* Leaves a record may have before a change: its root has room for nine */
#define V1X_REC_LEAVES	7

/* Clusters asked for at once: those of a 64 MiB range, a bitmap row's */
#define V1X_RUN_MAX	1024U
/* The summary behind the fixed part of that root (F-V1X-037) */
#define V1X_SUM_LEN	0x60

/* What a change of a file's data on 1.x works on; off the stack */
struct v1x_dop {
	struct wn_del *c;
	struct wn_row tab;	/* a copy of the row of attribute 0x80 */
	u8 *val;		/* its value inside the record @c->src.val */
	struct refs_wext_map m;
	struct refs_wext_map om;	/* @m as it was */
	struct refs_w1x_sum sum;
	bool exts;		/* @m changed */
	bool sums;		/* with checksums (FR-041) */
	bool leaf;		/* the extent rows are in the record's row */
	bool paged;		/* and that row is in a page of the record */
	struct refs_pageref page;	/* else the page they are in */
	struct refs_wtx_own *own;	/* opened for a change of these pages */
	u8 row[V1X_ROOT_ROOM];
	struct refs_row rows[V1X_ROOT_EXTS];
	u8 sbuf[REFS_W1X_STREAM_LEN];
};

/* The bytes that the rows of @m take in a node */
static u64 v1x_rows_len(const struct refs_wext_map *m)
{
	u64 len = 0;
	u32 i;

	for (i = 0; i < m->n; i++)
		len += V1X_EXT_OVER + refs_w1x_ext_len(&m->g, &m->r[i]);
	return len;
}

static u64 v1x_mapped(const struct refs_wext_map *m)
{
	u64 n = 0;
	u32 i;

	for (i = 0; i < m->n; i++)
		n += m->r[i].n;
	return n;
}

static int v1x_val_cb(void *ctx, const struct refs_row *row)
{
	struct v1x_dop *o = ctx;

	if (row->key_len == o->tab.klen && row->val_len == o->tab.vlen &&
	    !memcmp(row->key, o->tab.key, row->key_len) &&
	    row->val >= o->c->src.val &&
	    row->val + row->val_len <= o->c->src.val + o->c->src.vlen)
		o->val = o->c->src.val + (row->val - o->c->src.val);
	return 0;
}

/* The one page below the index root @val; none is set when it has more */
static int v1x_leaf_ref(struct refs_wtx *tx, u64 dir_id, const u8 *val, u32 len,
			struct refs_pageref *ref)
{
	struct refs_page *pg = refs_zalloc(sizeof(*pg));
	struct refs_row row;
	int ret;

	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, val, len, dir_id, REFS_PAGE_V1X);
	if (!ret && pg->level == 1 && pg->nrows == 1) {
		refs_page_row(pg, 0, &row);
		ret = refs_wtx_ref_get(tx, row.val, ref);
	}
	refs_page_put(pg);
	return ret;
}

/* The level of the root of file record @r: above 0 its rows are in pages */
static u8 v1x_rec_level(const struct wn_row *r)
{
	return r->vlen < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ? 0 :
	       r->val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF];
}

/* The summary and the extents of the file @o->c->src */
static int v1x_dop_load(struct refs_wtx *tx, u64 dir_id, struct v1x_dop *o)
{
	struct refs_tree_info ti = {};
	struct refs_tree t = {};
	int ret = rec_find_type(tx, dir_id, o->c->src.val, o->c->src.vlen, 0x80,
				&o->tab);

	if (!ret)
		ret = refs_w1x_sum_get(o->tab.val, o->tab.vlen, &o->sum);
	if (ret)
		return ret;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = dir_id;
	t.emb = o->c->src.val;
	t.emb_len = o->c->src.vlen;
	ret = refs_tree_iter(&t, v1x_val_cb, o, NULL);
	if (ret)
		return ret;
	t.emb = o->tab.val;
	t.emb_len = o->tab.vlen;
	ret = refs_tree_iter(&t, data_ext_row, &o->m, &ti);
	o->leaf = !ti.root_level;
	o->paged = v1x_rec_level(&o->c->src);
	if (ti.root_level == 1 && !ret)
		ret = v1x_leaf_ref(tx, dir_id, o->tab.val, o->tab.vlen, &o->page);
	return ret;
}

/*
 * May the file's size, written length or clusters change? The clusters must be
 * those of the allocated size, in a sparse file (FR-039) those the summary
 * counts, or what is added or freed would be wrong. -EFBIG: a stream table of
 * several leaves (OQ-32)
 */
static int v1x_may_size(const struct v1x_dop *o, u32 cs)
{
	const struct refs_wext *e = o->m.n ? &o->m.r[o->m.n - 1] : NULL;
	const struct refs_w1x_sum *sum = &o->sum;
	u64 n, end = e ? (e->vcn + e->n) * cs : 0;
	u32 i;

	if (o->tab.vlen != REFS_W1X_STREAM_LEN)
		return -EOPNOTSUPP;
	if (!o->val != o->paged)
		return -REFS_EFSCORRUPTED;
	if (!o->leaf && !o->page.csum_type)
		return -EFBIG;
	for (i = 0; i < o->m.n; i++)
		if (o->m.r[i].flags != (o->sums ? o->m.g.csum_flag :
						  REFS_WEXT_WRITTEN))
			return -EOPNOTSUPP;
	n = v1x_mapped(&o->m) * cs;
	if (sum->sparse)
		return n == sum->bytes && end <= sum->alloc ? 0 : -EOPNOTSUPP;
	/* a cleared sparse flag leaves the bytes, all of them (F-V1X-052 (b)) */
	if (sum->bytes && sum->bytes != sum->alloc)
		return -EOPNOTSUPP;
	return n == sum->alloc && end == n ? 0 : -EOPNOTSUPP;
}

/*
 * The run @e is the file's. With checksums each cluster gets a row, as Windows
 * writes them; v1x_put_sums() puts the checksums in
 */
static int v1x_run_add(struct v1x_dop *o, const struct refs_wext *e)
{
	u8 none[32] = {};
	u32 i;
	int ret = 0;

	if (!o->sums)
		return refs_wext_replace(&o->m, e->vcn, e->n, e, 1, NULL, NULL);
	for (i = 0; i < e->n && !ret; i++) {
		struct refs_wext one = { .vcn = e->vcn + i, .vlcn = e->vlcn + i,
					 .n = 1, .flags = o->m.g.csum_flag,
					 .dig = none };

		ret = refs_wext_replace(&o->m, one.vcn, 1, &one, 1, NULL, NULL);
	}
	return ret;
}

/*
 * @n clusters for the file from @vcn on, where it has none: the lowest free ones
 * (FR-020), in as few runs as a search from large to small finds. Nothing is
 * written yet: on an error the caller takes the allocator back to where it was.
 * -EAGAIN: a commit frees what is missing
 */
static int v1x_take(struct refs_wtx *tx, struct v1x_dop *o, u64 vcn, u64 n)
{
	struct refs_w1x_alloc *al = tx->al_ctx;
	bool held = tx->ndirty && (refs_hold_clusters(&al->hold) || al->nadded);
	u32 min = V1X_RUN_MAX;

	/* known without a search */
	if (o->sums && (n > V1X_LEAF_ROOM ||
			v1x_rows_len(&o->m) + n * (V1X_EXT_OVER + 64) >
			V1X_LEAF_ROOM))
		return -EFBIG;
	/* FR-023: before anything changes */
	if (n > refs_w1x_free_data(al))
		return held ? -EAGAIN : -ENOSPC;
	while (n) {
		struct refs_wext e = { .vcn = vcn, .flags = REFS_WEXT_WRITTEN };
		u32 want = n < V1X_RUN_MAX ? (u32)n : V1X_RUN_MAX;
		int ret;

		if (min > want)
			min = want;
		ret = refs_w1x_data_take(al, min, want, &e.vlcn, &e.n);
		if ((ret == -ENOSPC || ret == -EBUSY) && min > 1) {
			min /= 2;
			continue;
		}
		if (ret)
			return ret == -EBUSY ? (held ? -EAGAIN : -ENOSPC) : ret;
		ret = v1x_run_add(o, &e);
		if (ret)
			return ret;
		if (v1x_rows_len(&o->m) > V1X_LEAF_ROOM) {
			refs_log_ratelimited(REFS_LOG_WARN,
					     "not supported yet: a 1.x table with too many pages (OQ-32)");
			return held ? -EAGAIN : -EFBIG;
		}
		vcn += e.n;
		n -= e.n;
	}
	return 0;
}

/* Each cluster in [@lo, @hi) that the file does not have */
static int v1x_fill(struct refs_wtx *tx, struct v1x_dop *o, u64 lo, u64 hi)
{
	u32 i = 0;
	int ret = 0;

	while (lo < hi && !ret) {
		const struct refs_wext *e = i < o->m.n ? &o->m.r[i] : NULL;
		u64 end = e && e->vcn < hi ? e->vcn : hi;

		if (e && e->vcn + e->n <= lo) {
			i++;
			continue;
		}
		if (lo < end) {
			ret = v1x_take(tx, o, lo, end - lo);
			o->exts = true;
			/* the rows are others now */
			i = 0;
			lo = end;
		} else {
			lo = e->vcn + e->n;
		}
	}
	return ret;
}

/*
 * The clusters [@lo, @hi) of the file are free after the next commit; what lies
 * around them stays where it is (F-V1X-048 (a))
 */
static int v1x_drop(struct refs_wtx *tx, struct v1x_dop *o, u64 lo, u64 hi)
{
	struct refs_w1x_alloc *al = tx->al_ctx;
	struct refs_wext *drop = NULL;
	u32 nd = 0, i;
	int ret;

	if (lo >= hi)
		return 0;
	ret = refs_wext_replace(&o->m, lo, hi - lo, NULL, 0, &drop, &nd);
	for (i = 0; i < nd && !ret; i++) {
		ret = refs_w1x_data_free(al, drop[i].vlcn, drop[i].n);
		al->damaged |= ret == -EROFS;
		o->exts = true;
	}
	refs_wext_free_runs(drop, nd);
	return ret;
}

/*
 * The stream table @o->tab.val edited to the extents @o->m, with its rows in a
 * leaf page; the new root into @o->tab.val. The rows that go are deleted before
 * new ones come, so they never need more than V1X_LEAF_ROOM, and no split
 */
static int v1x_tab_tree(struct refs_wtx *tx, u64 dir_id, struct v1x_dop *o)
{
	const struct refs_wpolicy *pol;
	struct refs_wtree_tx ctx;
	struct refs_wtree *wt;
	struct refs_tree t = {};
	int ret = refs_wpolicy_get(wn_key(tx), &pol);

	if (ret)
		return ret;
	wt = refs_zalloc(sizeof(*wt));
	if (!wt)
		return -ENOMEM;
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = dir_id;
	t.emb = o->tab.val;
	t.emb_len = o->tab.vlen;
	t.cmp = refs_cmp_extent_key;
	ret = refs_wtree_open(wt, &t, pol);
	if (ret)
		goto out;
	ret = refs_wtree_attach_own(wt, &ctx, tx, o->own);
	if (!ret)
		ret = refs_wext_store(wt, &o->om, &o->m);
	if (!ret && (!wt->emb || wt->emb_len != o->tab.vlen))
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		memcpy(o->tab.val, wt->emb, wt->emb_len);
	refs_wtree_close(wt);
out:
	refs_free(wt);
	return ret;
}

/*
 * Before the first change: has the file room for the pages that move, and
 * does the table take its new extents
 */
static int v1x_tab_ok(struct refs_wtx *tx, u64 dir_id, struct v1x_dop *o)
{
	u64 room = v1x_rows_len(&o->m);
	bool tree = o->exts && room > V1X_ROOT_ROOM;
	const struct wn_row *rec = &o->c->src;
	int ret;

	if (!o->paged && (!o->exts || (!tree && o->leaf)))
		return 0;
	if (tree && room > V1X_LEAF_ROOM)
		return -EFBIG;
	ret = refs_wtx_own_file(tx, dir_id, rec->key, rec->klen, rec->val,
				rec->vlen, &o->own);
	/* a page for the extents, and the record's from its root to the row */
	return ret || (!tree && !o->paged) ? ret :
	       v1x_own_room(tx, o->own, tree + v1x_rec_level(rec));
}

/* The rows that the root has room for go there, and it had them in a page */
static int v1x_tab_unleaf(struct refs_wtx *tx, u64 dir_id, struct v1x_dop *o)
{
	return o->leaf ? 0 : refs_wtx_drop_own(tx, dir_id, &o->page, o->own);
}

/*
 * The row of attribute 0x80 in the record, for the extents and @sum. The rows
 * that fit the root are there, also after more of them: Windows goes back as
 * well (F-V1X-045 (b)), and no volume has an empty leaf
 */
static int v1x_tab_put(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, struct v1x_dop *o,
		       const struct refs_w1x_sum *sum)
{
	struct refs_wbulk b = { .v = tx->pc->v,
				.schema = REFS_SCHEMA_STREAM_120,
				.root16 = o->sums ? REFS_V1X_INTEGRITY_CRC64 : 0 };
	u32 i, len, at = 0;
	int ret = 0;

	if (o->exts && v1x_rows_len(&o->m) > V1X_ROOT_ROOM) {
		ret = v1x_tab_tree(tx, dir_id, o);
	} else if (o->exts) {
		for (i = 0; i < o->m.n && !ret; i++) {
			ret = refs_w1x_ext_build(&o->m.g, &o->m.r[i], o->row + at,
						 sizeof(o->row) - at, &len);
			o->rows[i] = (struct refs_row){
				.key = o->row + at,
				.key_len = REFS_V1X_EXT_KEY_LEN,
				.val = o->row + at, .val_len = len };
			at += len;
		}
		b.tsa = o->tab.val + REFS_IROOT_MIN_FIXED;
		b.tsa_len = V1X_SUM_LEN;
		if (!ret)
			ret = refs_wbulk_embedded(&b, o->rows, o->m.n, o->sbuf,
						  sizeof(o->sbuf), &len);
		if (!ret && len != o->tab.vlen)
			ret = -REFS_EFSCORRUPTED;
		if (!ret)
			ret = v1x_tab_unleaf(tx, dir_id, o);
		if (!ret)
			memcpy(o->tab.val, o->sbuf, len);
	}
	if (!ret)
		ret = refs_w1x_sum_put(o->tab.val, o->tab.vlen, sum);
	if (!ret && o->paged) {
		const struct wn_redit ed = {
			.row = { .key = o->tab.key, .key_len = o->tab.klen,
				 .val = o->tab.val, .val_len = o->tab.vlen,
				 .flags = o->tab.flags },
			.set = true };

		return v1x_rec_edit(tx, ns, dir_id, o->c->src.val,
				    o->c->src.vlen, o->own, &ed, 1, NULL);
	}
	if (!ret)
		memcpy(o->val, o->tab.val, o->tab.vlen);
	return ret;
}

/*
 * The cluster @vcn of the file is @lcn; false: in a hole, and @lcn is the next
 * cluster of the file that is not, U64_MAX for none
 */
static bool v1x_lcn(const struct refs_wext_map *m, u64 vcn, u64 *lcn)
{
	u32 lo = 0, hi = m->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (m->r[mid].vcn + m->r[mid].n <= vcn)
			lo = mid + 1;
		else
			hi = mid;
	}
	*lcn = lo < m->n ? m->r[lo].vcn : U64_MAX;
	if (*lcn > vcn)
		return false;
	*lcn = m->r[lo].vlcn + (vcn - m->r[lo].vcn);
	return true;
}

/*
 * @data at @off, in place, into clusters the file has now; NULL: zeros. What
 * lies between the length written so far, @vdl, and @off, what follows @data in
 * its last cluster, and the rest of a cluster that comes for a hole become zeros
 * when they were never written: a cluster can hold what another file left there
 * (the gap rule, FR-038). A hole that stays one needs nothing
 */
static int v1x_put_data(struct refs_wtx *tx, const struct v1x_dop *o, u64 vdl,
			u64 off, const u8 *data, u64 len)
{
	const struct refs_vbr *v = tx->pc->v;
	u32 cs = v->cluster_size;
	u64 end = off + len, at = (off < vdl ? off : vdl) / cs * cs;
	u8 *cl = refs_alloc(cs);
	int ret = 0;

	if (!cl)
		return -ENOMEM;
	while (at < end && !ret) {
		u32 a = off > at ? (off - at < cs ? (u32)(off - at) : cs) : 0;
		u32 b = end - at < cs ? (u32)(end - at) : cs;
		u32 old = vdl > at ? (vdl - at < cs ? (u32)(vdl - at) : cs) : 0;
		u64 lcn, was;

		if (!v1x_lcn(&o->m, at / cs, &lcn)) {
			at = lcn < end / cs + 1 ? lcn * cs : end;
			continue;
		}
		if (o->exts && !v1x_lcn(&o->om, at / cs, &was))
			old = 0;
		if (old && (a || b < old))
			ret = refs_dev_read(tx->pc->dev, lcn * cs, cl, cs);
		if (ret)
			break;
		memset(cl + old, 0, cs - old);
		if (a < b && data)
			memcpy(cl + a, data + (at + a - off), b - a);
		else if (a < b)
			memset(cl + a, 0, b - a);
		ret = refs_dev_write_clusters(tx->pc->dev, v, lcn, cl, 1);
		at += cs;
	}
	refs_free(cl);
	return ret;
}

/*
 * v1x_put_data() for a file with checksums, whose clusters [@lo, @hi) are new
 * ones (F-V1X-020, F-WR-092): what of the old cluster is kept comes from there,
 * if its checksums are right, all that was never written is zero, and the row
 * gets the checksums. @look: only whether what is kept can be read
 */
static int v1x_put_sums(struct refs_wtx *tx, struct v1x_dop *o, u64 lo, u64 hi,
			u64 off, const u8 *data, u64 len, bool look)
{
	const struct refs_vbr *v = tx->pc->v;
	u32 cs = v->cluster_size, i = 0, j = 0;
	u64 vdl = o->sum.vdl, end = off + len, vcn;
	u8 *cl = refs_alloc(cs);
	int ret = cl ? 0 : -ENOMEM;

	for (vcn = lo; vcn < hi && !ret; vcn++) {
		u64 at = vcn * cs;
		u32 a = off > at ? (off - at < cs ? (u32)(off - at) : cs) : 0;
		u32 b = end > at ? (end - at < cs ? (u32)(end - at) : cs) : 0;
		u32 old = vdl > at ? (vdl - at < cs ? (u32)(vdl - at) : cs) : 0;
		const struct refs_wext *was;
		struct refs_wext *e;

		if (old && (a || b < old)) {
			while (i < o->om.n && o->om.r[i].vcn + o->om.r[i].n <= vcn)
				i++;
			was = &o->om.r[i];
			if (i == o->om.n || was->vcn > vcn || !was->dig) {
				ret = -REFS_EFSCORRUPTED;
				break;
			}
			ret = refs_dev_read(tx->pc->dev, (was->vlcn + (vcn - was->vcn)) * cs,
					    cl, cs);
			if (!ret)
				ret = refs_wintg_verify(&o->om.g, cl, 1, was->dig +
							(vcn - was->vcn) *
							o->om.g.units_per_cluster *
							o->om.g.dsize);
		}
		if (ret || look)
			continue;
		memset(cl + old, 0, cs - old);
		if (a < b && data)
			memcpy(cl + a, data + (at + a - off), b - a);
		while (j < o->m.n && o->m.r[j].vcn < vcn)
			j++;
		e = &o->m.r[j];
		if (j == o->m.n || e->vcn != vcn || e->n != 1 || !e->dig) {
			ret = -REFS_EFSCORRUPTED;
			break;
		}
		ret = refs_wintg_digests(&o->m.g, cl, 1, e->dig);
		if (!ret)
			ret = refs_dev_write_clusters(tx->pc->dev, v, e->vlcn, cl, 1);
	}
	refs_free(cl);
	return ret;
}

/* What is asked of a file's data */
enum v1x_what {
	V1X_WRITE,		/* @data, @len bytes at @off */
	V1X_SIZE,		/* the size @len */
	V1X_PUNCH,		/* zeros, @len bytes at @off, as holes if possible */
	V1X_SPARSE,		/* the sparse flag alone */
	V1X_PLAIN,		/* no flag, and no hole */
};

struct v1x_req {
	enum v1x_what what;
	u64 off;
	u64 len;
	const u8 *data;
};

/*
 * The parts of clusters at the ends of a hole, as far as they were written: the
 * clusters stay, so their bytes become zeros. @look: may that be done
 */
static int v1x_punch_ends(struct refs_wtx *tx, const struct v1x_dop *o,
			  const struct v1x_req *q, bool look)
{
	u32 cs = tx->pc->v->cluster_size;
	u64 vdl = o->sum.vdl, end = q->off + q->len, at = q->off;
	int ret = 0;

	if (end > vdl)
		end = vdl;
	while (at < end && !ret) {
		u64 next = (at / cs + 1) * cs, lcn;

		if (next > end)
			next = end;
		/* the whole clusters are gone, only the last one can be cut */
		if (!v1x_lcn(&o->m, at / cs, &lcn))
			next = end / cs * cs > next ? end / cs * cs : next;
		else if (look)
			ret = v1x_runs_ok(tx, &o->m, at / cs, at / cs + 1, true);
		else
			ret = v1x_put_data(tx, o, vdl, at, NULL, next - at);
		at = next;
	}
	return ret;
}

/*
 * Zeros in the clusters that came for holes, as far as the file says it was
 * written; behind that nobody reads them. What Windows leaves there is OQ-34.
 * @bytes: only how many there will be, asked with the extents of before
 */
static int v1x_zero_new(struct refs_wtx *tx, const struct v1x_dop *o, u64 *bytes)
{
	u32 cs = tx->pc->v->cluster_size, i;
	u64 vdl = o->sum.vdl, at = 0;
	int ret = 0;

	for (i = 0; i <= o->om.n && at < vdl && !ret; i++) {
		u64 end = i < o->om.n ? o->om.r[i].vcn * cs : vdl;

		if (end > vdl)
			end = vdl;
		if (at < end && bytes)
			*bytes += end - at;
		else if (at < end)
			ret = v1x_put_data(tx, o, vdl, at, NULL, end - at);
		if (i < o->om.n)
			at = (o->om.r[i].vcn + o->om.r[i].n) * cs;
	}
	return ret;
}

/*
 * The summary and the extents of the file after @q: into @sum and @o->m, with
 * the clusters taken from and given to the allocator, which the caller takes
 * back on an error
 */
static int v1x_plan(struct refs_wtx *tx, struct v1x_dop *o,
		    const struct v1x_req *q, struct refs_w1x_sum *sum)
{
	u32 cs = tx->pc->v->cluster_size;
	u64 end = q->off + q->len, lo = 0, hi = 0, zeros = 0;
	int ret;

	*sum = o->sum;
	switch (q->what) {
	case V1X_WRITE:
		sum->size = end > sum->size ? end : sum->size;
		sum->vdl = end > sum->vdl ? end : sum->vdl;
		lo = q->off / cs;
		hi = (end + cs - 1) / cs;
		/* the gap behind the written length is written too */
		if (o->sums && lo > o->sum.vdl / cs)
			lo = o->sum.vdl / cs;
		break;
	case V1X_SIZE:
		sum->size = q->len;
		sum->vdl = q->len < sum->vdl ? q->len : sum->vdl;
		break;
	case V1X_PUNCH:
		lo = (q->off + cs - 1) / cs;
		hi = (end == sum->size ? end + cs - 1 : end) / cs;
		/* without a whole cluster the file stays as it is */
		sum->sparse |= lo < hi;
		break;
	case V1X_SPARSE:
		sum->sparse = true;
		break;
	case V1X_PLAIN:
		sum->sparse = false;
		hi = sum->alloc / cs;
		break;
	}
	if (q->what == V1X_SIZE || sum->size > sum->alloc)
		sum->alloc = (sum->size + cs - 1) / cs * cs;
	ret = refs_wext_clone(&o->om, &o->m);
	/* an overwrite of what is there changes neither summary nor extents */
	if (!ret && (q->what != V1X_WRITE || sum->vdl != o->sum.vdl ||
		     sum->sparse || o->sums))
		ret = v1x_may_size(o, cs);
	/* the zeros for the holes have to fit one transaction */
	if (!ret && q->what == V1X_PLAIN)
		ret = v1x_zero_new(tx, o, &zeros);
	if (!ret && zeros > REFS_WSESS_BOUND_DATA)
		ret = -EFBIG;
	if (ret)
		return ret;
	/* no cluster with checksums is written where it is (F-WR-092) */
	if (q->what == V1X_WRITE && o->sums) {
		ret = v1x_drop(tx, o, lo, hi);
		if (!ret)
			ret = v1x_fill(tx, o, lo, hi);
		return ret;
	}
	if (q->what == V1X_PUNCH)
		ret = v1x_drop(tx, o, lo, hi);
	else if (sum->alloc < o->sum.alloc)
		ret = v1x_drop(tx, o, sum->alloc / cs, o->sum.alloc / cs);
	else if (sum->sparse || q->what == V1X_PLAIN)
		ret = v1x_fill(tx, o, lo, hi);
	else
		ret = v1x_fill(tx, o, o->sum.alloc / cs, sum->alloc / cs);
	if (sum->sparse)
		sum->bytes = v1x_mapped(&o->m) * cs;
	else if (sum->bytes || q->what == V1X_PLAIN)
		sum->bytes = sum->alloc;
	return ret;
}

/*
 * The change journal's records of v1x_data(), as data_op() queues them on 3.x
 * (F-WR-060, F-USN-008, F-USN-010): "Data overwrite" for bytes below the old
 * size @was, "Data extend" for bytes past it, "Data truncation" for a smaller
 * size, nothing for the same size. The sparse flag set or cleared is "Basic
 * info change", zeros over a range are "Data overwrite", and a hole in a plain
 * file (@flag) is the one and then the other, as fsutil makes it on both
 * versions (EXP-912, EXP-913, F-V1X-052 (b)). A file with checksums has the same
 * reasons: seen on 1.x for bytes behind its end (EXP-912 and EXP-913 s1), the
 * others H (F-USN-010, F-V1X-063; F-WR-136 has the cut and the growth on 3.x).
 * @rec is the file's row with the attributes it gets.
 */
static int v1x_usn_data(const struct refs_wns_ctx *ns, u64 dir_id,
			struct wn_row *rec, u64 was, const struct v1x_req *q,
			bool flag, u64 time)
{
	u32 r = 0, had = ns->usn_h ? ns->usn_h->reasons : 0;
	struct refs_wusn_mark m;
	int ret = 0;

	if (!ns->usn)
		return 0;
	switch (q->what) {
	case V1X_WRITE:
		if (q->off < was)
			r |= REFS_USN_DATA_OVERWRITE;
		if (q->off + q->len > was)
			r |= REFS_USN_DATA_EXTEND;
		break;
	case V1X_SIZE:
		if (q->len != was)
			r = q->len > was ? REFS_USN_DATA_EXTEND :
			    REFS_USN_DATA_TRUNC;
		break;
	case V1X_PUNCH:
		r = REFS_USN_DATA_OVERWRITE;
		break;
	case V1X_SPARSE:
	case V1X_PLAIN:
		flag = true;
		break;
	}
	refs_wusn_mark(ns->usn, &m);
	if (flag)
		ret = usn_file_op(ns, dir_id, rec->key + 4, (rec->klen - 4) / 2,
				  rec->val, rec->vlen, REFS_USN_BASIC_INFO, time);
	if (!ret && r)
		ret = usn_file_op(ns, dir_id, rec->key + 4, (rec->klen - 4) / 2,
				  rec->val, rec->vlen, r, time);
	if (ret) {
		refs_wusn_rollback(ns->usn, &m);
		if (ns->usn_h)
			ns->usn_h->reasons = had;
	}
	return ret;
}

/*
 * refs_wns_write(), refs_wns_setsize() and refs_wns_punch() on 1.x (FR-036 to
 * FR-041). Data goes in place, clusters are added for a larger size and freed
 * past a smaller one, and the valid data length says how far the file was
 * written; there are no unwritten extents. With checksums every cluster written
 * is a new one, and those of a larger size are zeros. A smaller size leaves the
 * last cluster as it is. No fact names a sparse file with checksums: refused.
 * A sparse file gets clusters where it is written only; a hole makes a plain
 * file sparse, in one step (F-V1X-052 (b)). The record gets the sizes, the write
 * and change time and the archive bit as on 3.4 (F-WR-091); the flag alone,
 * refs_wns_sparse(), changes no data and so only the change time. Every refusal
 * comes before the first change.
 */
static int v1x_data(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units,
		    const struct v1x_req *rq, u64 time)
{
	const struct refs_vbr *v = tx->pc->v;
	u8 vkey = refs_wver_key(v);
	u32 cs = v->cluster_size, mark;
	struct v1x_req q = *rq;
	struct refs_w1x_sum sum;
	struct refs_wext_geom g;
	struct v1x_dop *o;
	struct wn_row *rec;
	bool flag = q.what == V1X_SPARSE || q.what == V1X_PLAIN, sizes = flag;
	u64 attr, lo = 0, hi = 0;
	int ret;

	if (q.what != V1X_PUNCH && q.off + q.len > (U64_MAX >> 1) - cs)
		return -EFBIG;
	ret = refs_wext_geom_get(v, &g);
	if (ret)
		return ret;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	o->c = refs_zalloc(sizeof(*o->c));
	if (!o->c) {
		refs_free(o);
		return -ENOMEM;
	}
	rec = &o->c->src;
	refs_wext_init(&o->m, &g);
	refs_wext_init(&o->om, &g);
	mark = refs_w1x_alloc_mark(tx->al_ctx);
	ret = v1x_find(tx, ns, dir_id, name, units, o->c);
	if (!ret && refs_le16(rec->key + 2) != REFS_WDIR_SUB_RECORD)
		ret = -EISDIR;
	if (!ret)
		ret = v1x_gate(tx, dir_id, rec->val, rec->vlen, false, 0);
	if (!ret)
		ret = refs_wrec_get_si(vkey, rec->val, rec->vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = v1x_dop_load(tx, dir_id, o);
	if (ret)
		goto out;
	/* the stream table decides, and the attribute agrees (F-V1X-052 (a)) */
	o->sums = refs_le16(o->tab.val + REFS_V1X_IROOT_INTEGRITY_OFF);
	if (o->sums != !!(attr & REFS_WREC_ATTR_INTEGRITY) ||
	    (o->sums && (o->sum.sparse ||
			 (q.what != V1X_WRITE && q.what != V1X_SIZE)))) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	if (q.what == V1X_PUNCH) {
		/* the size stays, so there is nothing behind it */
		if (q.off >= o->sum.size)
			goto out;
		if (q.len > o->sum.size - q.off)
			q.len = o->sum.size - q.off;
	}
	if (q.what == (o->sum.sparse ? V1X_SPARSE : V1X_PLAIN))
		goto out;

	ret = v1x_plan(tx, o, &q, &sum);
	if (!ret && !flag)
		sizes = q.what == V1X_SIZE || o->exts ||
			memcmp(&sum, &o->sum, sizeof(sum));
	if (!ret && o->sums && q.what == V1X_WRITE) {
		lo = (q.off < o->sum.vdl ? q.off : o->sum.vdl) / cs;
		hi = (q.off + q.len + cs - 1) / cs;
	} else if (!ret && o->sums) {
		lo = o->sum.alloc / cs;
		hi = sum.alloc / cs;
	}
	if (!ret && o->sums)
		ret = v1x_put_sums(tx, o, lo, hi, q.off, q.data, q.len, true);
	else if (!ret && q.what == V1X_WRITE)
		ret = v1x_runs_ok(tx, &o->m,
				  (q.off < o->sum.vdl ? q.off : o->sum.vdl) / cs,
				  (q.off + q.len + cs - 1) / cs, sum.sparse);
	if (!ret && q.what == V1X_PUNCH)
		ret = v1x_punch_ends(tx, o, &q, true);
	if (!ret && sizes)
		ret = v1x_tab_ok(tx, dir_id, o);
	if (!ret && sizes)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_SIZE, sum.size);
	if (!ret && sizes)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_ALLOC,
					 sum.sparse ? sum.bytes : sum.alloc);
	if (!ret)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_ATTR,
					 (attr & ~(u64)WN_ATTR_SPARSE) |
					 (flag ? 0 : REFS_WREC_ATTR_ARCHIVE) |
					 (sum.sparse ? WN_ATTR_SPARSE : 0));
	if (!ret && !flag)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_WTIME, time);
	if (!ret)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_CHTIME, time);
	/* a folder whose clusters cannot be opened is refused here */
	if (!ret)
		ret = v1x_dir_room(tx, ns, dir_id, 1, 0);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &o->c->ed);
	if (!ret) {
		ret = v1x_usn_data(ns, dir_id, rec, o->sum.size, &q,
				   sum.sparse && !o->sum.sparse, time);
		if (ret)
			refs_wtree_close(&o->c->ed.wt);
	}
	if (ret) {
		refs_w1x_alloc_undo(tx->al_ctx, mark);
		goto out;
	}

	/* from here on an error fails the transaction */
	if (o->sums)
		ret = v1x_put_sums(tx, o, lo, hi, q.off, q.data, q.len, false);
	else if (q.what == V1X_WRITE)
		ret = v1x_put_data(tx, o, o->sum.vdl, q.off, q.data, q.len);
	else if (q.what == V1X_PUNCH)
		ret = v1x_punch_ends(tx, o, &q, false);
	else if (q.what == V1X_PLAIN)
		ret = v1x_zero_new(tx, o, NULL);
	if (!ret && sizes)
		ret = v1x_tab_put(tx, ns, dir_id, o, &sum);
	if (!ret)
		ret = v1x_put_row(&o->c->ed, rec);
	/* pages of the file moved: their digests, into the row */
	if (!ret && o->own && o->own->changed)
		ret = v1x_rec_slots(tx, ns, dir_id, rec);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	row_free(&o->tab);
	refs_wext_free(&o->m);
	refs_wext_free(&o->om);
	del_free(o->c);
	refs_free(o);
	return ret;
}

/* A stream name no path of Windows can say: a separator or NUL in it */
static bool v1x_sname_bad(const u8 *name, u16 units)
{
	while (units--) {
		u16 c = refs_le16(name + 2 * units);

		if (!c || c == ':' || c == '/' || c == '\\')
			return true;
	}
	return false;
}

/* @f->snap: another stream has the name but for case */
static int v1x_scase_cb(void *ctx, const struct refs_row *row)
{
	struct wn_sfind *f = ctx;
	u16 units;
	const u8 *nm = srow_name(row, &units);

	if (nm && refs_name_eq_nocase(f->upcase, nm, units, f->name, f->units) &&
	    memcmp(nm, f->name, 2u * units))
		f->snap = true;
	return 0;
}

/*
 * The records of a stream on 1.2, each change one open: a new one "Stream
 * change", with "Named data extend" (all 94 of EXP-912 s5, F-USN-010); one there
 * is (@old its size, U64_MAX for a new one) that gets other data "Named data
 * truncation", with "Named data extend", as CREATE_ALWAYS and a write, also when
 * it was empty; to no data the first alone, and nothing when it had none; a
 * delete "Stream change" (F-V1X-063). Then the last reasons with Close. Every
 * record names the file.
 */
static int v1x_usn_stream(const struct refs_wns_ctx *ns, u64 dir_id,
			  struct wn_row *rec, u64 old, u32 size, u64 time)
{
	bool del = size == U32_MAX;
	struct refs_wusn_hctx h = {};
	struct refs_wusn_ent ent;
	struct refs_wusn_mark m;
	int ret;

	if (!ns->usn || (!old && !size))
		return 0;
	ret = usn_ent(ns->usn->vkey, dir_id, rec->key + 4, (rec->klen - 4) / 2,
		      rec->val, rec->vlen, time, &ent);
	if (ret)
		return ret;
	refs_wusn_mark(ns->usn, &m);
	ret = refs_wusn_note(ns->usn, &h, &ent, del || old == U64_MAX ?
			     REFS_USN_STREAM_CHANGE : REFS_USN_NAMED_DATA_TRUNC);
	if (!ret && size && !del)
		ret = refs_wusn_note(ns->usn, &h, &ent,
				     REFS_USN_NAMED_DATA_EXTEND);
	if (!ret)
		ret = refs_wusn_close_handle(ns->usn, &h, &ent);
	if (!ret)
		ret = usn_patch(ns, rec->val, rec->vlen);
	if (ret)
		refs_wusn_rollback(ns->usn, &m);
	return ret;
}

/*
 * stream_op() on 1.x (FR-042): the rows of a resident stream, as on 3.4, take
 * the place of the old ones in the file's record, which gets pages when they do
 * not fit its row (FR-018). @size U32_MAX deletes. The times and the archive bit
 * are 3.4's: Server 2012 R2 writes streams as 3.4 does (F-WR-091). A stream whose
 * name is another's but for case is refused: no fact says what Windows does then.
 * Every refusal comes before the first change.
 */
static int v1x_stream(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, const u8 *sname,
		      u16 sunits, const u8 *data, u32 size, u64 time)
{
	bool del = size == U32_MAX;
	struct refs_tree t = { .pc = tx->pc, .cmap = tx->cmap,
			       .table_id = dir_id };
	const struct refs_wdata_policy *dp;
	struct refs_wtx_own *own = NULL;
	u8 vkey = wn_key(tx);
	struct wn_row *rec;
	struct wn_sop *o;
	u32 n = 0, ne = 0, pages = 0, i;
	u64 attr = 0;
	int ret = refs_wdata_policy_get(vkey, &dp);

	if (ret)
		return ret;
	if (dp->no_streams)
		return -EOPNOTSUPP;
	if (!del && v1x_sname_bad(sname, sunits))
		return -EINVAL;
	o = refs_zalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;
	o->c = refs_zalloc(sizeof(*o->c));
	o->buf = refs_alloc(160 * 1024);
	ret = o->c && o->buf ? v1x_find(tx, ns, dir_id, name, units, o->c) :
			       -ENOMEM;
	if (ret)
		goto out;
	rec = &o->c->src;
	/* a folder's streams (3.x: 035 T028); no fact names those of a file with checksums */
	if (refs_le16(rec->key + 2) != REFS_WDIR_SUB_RECORD)
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = v1x_gate(tx, dir_id, rec->val, rec->vlen, false, 0);
	if (!ret)
		ret = refs_wrec_get_si(vkey, rec->val, rec->vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret && (attr & REFS_WREC_ATTR_INTEGRITY))
		ret = -EOPNOTSUPP;
	if (ret)
		goto out;
	o->f.name = sname;
	o->f.units = sunits;
	o->f.upcase = ns->upcase;
	o->f.size = U64_MAX;
	t.emb = rec->val;
	t.emb_len = rec->vlen;
	ret = refs_tree_iter(&t, sfind_cb, &o->f, NULL);
	if (ret >= 0)
		ret = o->f.bad || o->f.ref || o->f.snap ? -REFS_EFSCORRUPTED : 0;
	/* a first part without a size, or none */
	if (!ret && o->f.n && o->f.size == U64_MAX)
		ret = -REFS_EFSCORRUPTED;
	if (!ret && del && !o->f.n)
		ret = -ENOENT;
	if (!ret && !del && !o->f.n) {
		ret = refs_tree_iter(&t, v1x_scase_cb, &o->f, NULL);
		if (!ret && o->f.snap)
			ret = -EEXIST;
	}
	/* a rewrite with the archive bit clear is not stated, as on 3.4 */
	if (!ret && !del && o->f.n && !(attr & REFS_WREC_ATTR_ARCHIVE))
		ret = -EOPNOTSUPP;
	if (!ret && !del)
		ret = refs_wres_stream_rows(tx->pc->v, sname, sunits, data, size,
					    false, o->rows, WN_SPARTS, &n,
					    o->buf, 160 * 1024);
	if (ret)
		goto out;
	for (i = 0; i < o->f.n; i++)
		o->re[ne++].row = (struct refs_row){ .key = o->f.keys[i],
						     .key_len = o->f.klen[i] };
	for (i = 0; i < n; i++)
		o->re[ne++].row = o->rows[i];
	ret = v1x_rec_edit(tx, ns, dir_id, rec->val, rec->vlen, NULL, o->re,
			   ne, &pages);
	if (!ret && (pages || v1x_rec_level(rec)))
		ret = refs_wtx_own_file(tx, dir_id, rec->key, rec->klen,
					rec->val, rec->vlen, &own);
	if (!ret && own)
		ret = v1x_own_room(tx, own, pages);
	if (!ret)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret && !del)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_WTIME, time);
	if (!ret && !del)
		ret = refs_wrec_patch_si(vkey, rec->val, rec->vlen,
					 REFS_WREC_F_ATTR,
					 attr | REFS_WREC_ATTR_ARCHIVE);
	/* a folder whose clusters cannot be opened is refused here */
	if (!ret)
		ret = v1x_dir_room(tx, ns, dir_id, 1, 0);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &o->c->ed);
	if (!ret) {
		ret = v1x_usn_stream(ns, dir_id, rec, o->f.size, size, time);
		if (ret)
			refs_wtree_close(&o->c->ed.wt);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = v1x_rec_edit(tx, ns, dir_id, rec->val, rec->vlen, own, o->re,
			   ne, NULL);
	if (!ret)
		ret = v1x_put_row(&o->c->ed, rec);
	if (!ret && own && own->changed)
		ret = v1x_rec_slots(tx, ns, dir_id, rec);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	sfind_free(&o->f);
	if (o->c)
		del_free(o->c);
	refs_free(o->buf);
	refs_free(o);
	return ret;
}

/*
 * The tag of @rec, 0 for an object without: as the 1.x driver of Windows
 * takes it, from the 0xC0 attribute. An object with that attribute and without
 * bit 0x400, or the other way round, is damaged (F-V1X-056, D). Its two copies
 * in the standard information are written with it.
 */
static int v1x_tag(struct refs_wtx *tx, u64 holder, u8 *rec, u32 len, u32 *tag)
{
	u8 vkey = wn_key(tx);
	struct wn_row r;
	u64 attr;
	int ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_ATTR, &attr);

	*tag = 0;
	if (ret)
		return ret;
	ret = rec_find_type(tx, holder, rec, len, 0xC0, &r);
	if (ret == -ENOENT)
		return attr & WN_ATTR_RP ? -REFS_EFSCORRUPTED : 0;
	if (ret)
		return ret;
	if (!(attr & WN_ATTR_RP) || r.vlen < WN_N38_HDR + 4)
		ret = -REFS_EFSCORRUPTED;
	else
		*tag = refs_le32(r.val + WN_N38_HDR);
	row_free(&r);
	if (!ret)
		ret = refs_wrec_patch_si(vkey, rec, len, REFS_WREC_F_REPARSE,
					 *tag);
	return ret ?: refs_wrec_patch_si(vkey, rec, len, REFS_WREC_F_EA,
					 (u16)*tag);
}

/*
 * setinfo() of folder @c->src on 1.x: its own record, then its row in
 * @dir_id, which starts with its object ID. The copies in its 0x38 attribute
 * are as old as its last rename or move and stay so (F-V1X-060); bit 0x10 of
 * the row's attributes, which not every row has, stays as it is
 */
static int v1x_setinfo_dir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			   u64 dir_id, struct wn_del *c,
			   const struct wn_setinfo *si, u64 time)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_edit *up;
	u64 sub, attr = 0;
	u32 lazy, tag;
	int ret;

	if (c->src.vlen < 0x48)
		return -REFS_EFSCORRUPTED;
	sub = refs_le64(c->src.val);
	refs_wdir_own_key(okey);
	ret = v1x_obj_ok(tx, sub);
	if (!ret)
		ret = dir_find(tx, ns, sub, okey, sizeof(okey), false, &c->drec);
	if (!ret)
		ret = v1x_gate(tx, sub, c->drec.val, c->drec.vlen, true,
			       REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = v1x_tag(tx, sub, c->drec.val, c->drec.vlen, &tag);
	if (!ret)
		ret = setinfo_rec(wn_key(tx), c->drec.val, c->drec.vlen, si,
				  true, time);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->drec.val, c->drec.vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (ret)
		return ret;
	memcpy(c->src.val + WN_REF_TIMES, c->drec.val + REFS_WREC_SI0, 32);
	lazy = refs_le32(c->src.val + 0x40) & 0x10;
	refs_put_le32(c->src.val + 0x40,
		      ((u32)attr & ~0x10U) | lazy | REFS_WREC_ATTR_DIR_FORM);
	if (tag)
		refs_put_le32(c->src.val + 0x44, tag);

	/* both folders are open before the first of them changes */
	up = refs_zalloc(sizeof(*up));
	if (!up)
		return -ENOMEM;
	ret = v1x_dir_room(tx, ns, sub, 1, 0);
	if (!ret)
		ret = v1x_dir_room(tx, ns, dir_id, 1, 0);
	if (!ret)
		ret = edit_open(tx, ns, sub, &c->ed);
	if (!ret) {
		ret = edit_open(tx, ns, dir_id, up);
		if (!ret) {
			ret = usn_dir_op(ns, dir_id, sub, &c->src, c->drec.val,
					 c->drec.vlen, REFS_USN_BASIC_INFO, time);
			if (ret)
				refs_wtree_close(&up->wt);
		}
		if (ret)
			refs_wtree_close(&c->ed.wt);
	}
	if (ret)
		goto out;
	/* from here on an error fails the transaction */
	ret = v1x_put_row(&c->ed, &c->drec);
	if (!ret)
		ret = v1x_put_row(up, &c->src);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	refs_free(up);
	return ret;
}

/*
 * setinfo() on 1.x (FR-030, FR-034, FR-035, FR-043): the record and, for a
 * folder, its row in the parent; the times of the folder above stay, as on
 * 3.4. An entry with a reparse point is refused: no fact says what Windows
 * does with its tag here
 */
static int v1x_setinfo(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units,
		       const struct wn_setinfo *si, u64 time)
{
	const struct refs_wdata_policy *dp;
	u32 known = WN_ATTR_KEEP | WN_ATTR_IGNORED;
	struct wn_del *c;
	bool dir;
	u32 tag;
	int ret = refs_wdata_policy_get(wn_key(tx), &dp);

	if (ret)
		return ret;
	if (si->set_attr && (si->attr & dp->attr_refused))
		return -EINVAL;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = v1x_find(tx, ns, dir_id, name, units, c);
	if (ret)
		goto out;
	dir = refs_le16(c->src.key + 2) != REFS_WDIR_SUB_RECORD;
	if (!dir)
		known |= WN_ATTR_TEMP;
	ret = -EINVAL;
	if (si->set_attr && (si->attr & ~known))
		goto out;
	if (dir) {
		ret = v1x_setinfo_dir(tx, ns, dir_id, c, si, time);
		goto out;
	}
	ret = v1x_gate(tx, dir_id, c->src.val, c->src.vlen, false,
		       REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = v1x_tag(tx, dir_id, c->src.val, c->src.vlen, &tag);
	if (!ret)
		ret = setinfo_rec(wn_key(tx), c->src.val, c->src.vlen, si, false,
				  time);
	if (!ret)
		ret = v1x_dir_room(tx, ns, dir_id, 1, 0);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret) {
		ret = usn_file_op(ns, dir_id, c->src.key + 4,
				  (c->src.klen - 4) / 2, c->src.val,
				  c->src.vlen, REFS_USN_BASIC_INFO, time);
		if (ret)
			refs_wtree_close(&c->ed.wt);
	}
	if (ret)
		goto out;
	/* from here on an error fails the transaction */
	ret = v1x_put_row(&c->ed, &c->src);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	del_free(c);
	return ret;
}

/*
 * usn_entry() on 1.x: a journal record of an open file without another
 * change, the new reason @note of the handle, or its Close record (@note 0);
 * the file's record gets the USN and the journal's ID (F-V1X-046 (a))
 */
static int v1x_usn_entry(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const u8 *name, u16 units, u64 time,
			 u32 note)
{
	struct refs_wusn_mark m = {};
	struct refs_wusn_ent ent;
	struct wn_del *c;
	u32 r = ns->usn_h ? ns->usn_h->reasons : 0;
	int ret;

	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	ret = v1x_find(tx, ns, dir_id, name, units, c);
	if (!ret && refs_le16(c->src.key + 2) != REFS_WDIR_SUB_RECORD)
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = usn_ent(wn_key(tx), dir_id, c->src.key + 4,
			      (c->src.klen - 4) / 2, c->src.val, c->src.vlen,
			      time, &ent);
	if (!ret)
		ret = v1x_dir_room(tx, ns, dir_id, 1, 0);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (ret)
		goto out;
	usn_data_attr(&ent, note | r);
	refs_wusn_mark(ns->usn, &m);
	ret = note ? refs_wusn_note(ns->usn, ns->usn_h, &ent, note) :
		     refs_wusn_close_handle(ns->usn, ns->usn_h, &ent);
	if (!ret)
		ret = usn_patch(ns, c->src.val, c->src.vlen);
	if (ret) {
		refs_wusn_rollback(ns->usn, &m);
		if (ns->usn_h)
			ns->usn_h->reasons = r;
		refs_wtree_close(&c->ed.wt);
		goto out;
	}
	/* from here on an error fails the transaction */
	ret = v1x_put_row(&c->ed, &c->src);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	del_free(c);
	return ret;
}

/*
 * The row of folder @own, in table @dir_id, in the table of its parent, with
 * the times of a change below it (FR-035): into @p->ref, its key into
 * @p->key. The 0x38 attribute has the parent's ID at +0x0C of its value and
 * the name at +0x5E (F-V1X-050); its own times are left as they are. The
 * root directory is its own parent and has no such row: @parent is @dir_id
 */
static int v1x_ref_row(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const struct wn_row *own, u64 time,
		       struct wn_ptimes *p, u64 *parent)
{
	struct wn_row r = {};
	u16 units, kl;
	int ret, i;

	ret = rec_find_type(tx, dir_id, own->val, own->vlen, 0x38, &r);
	if (ret)
		return ret == -ENOENT ? -REFS_EFSCORRUPTED : ret;
	ret = -REFS_EFSCORRUPTED;
	if (r.vlen < WN_N38_HDR + WN_N38_NAME)
		goto out;
	units = refs_le16(r.val + WN_N38_HDR + WN_N38_NLEN);
	*parent = refs_le64(r.val + WN_N38_HDR);
	if (units > REFS_WNAME_MAX ||
	    WN_N38_HDR + WN_N38_NAME + 2U * units > r.vlen)
		goto out;
	ret = 0;
	if (*parent == dir_id)
		goto out;
	ret = refs_wdir_name_key(REFS_WDIR_SUB_REF,
				 r.val + WN_N38_HDR + WN_N38_NAME, units, p->key,
				 &kl);
	if (!ret)
		ret = v1x_obj_ok(tx, *parent);
	if (!ret)
		ret = dir_find(tx, ns, *parent, p->key, kl, false, &p->ref);
	if (ret == -ENOENT || (!ret && (p->ref.vlen < 0x48 ||
					refs_le64(p->ref.val) != dir_id)))
		ret = -REFS_EFSCORRUPTED;
	for (i = 1; i < 4 && !ret; i++)
		refs_put_le64(p->ref.val + WN_REF_TIMES + 8 * i, time);
out:
	row_free(&r);
	return ret;
}

/*
 * The leaf before the one that @steps lead to; -ENOENT: there is none. A page
 * is read, not taken over
 */
static int v1x_prev_leaf(struct refs_wtx *tx, const struct refs_wtx_tbl *tbl,
			 const struct refs_tree_step *steps, u32 depth,
			 struct refs_wnode *leaf)
{
	struct refs_pageref ref;
	u32 d = depth - 1, pos;
	int ret;

	while (d && !steps[d - 1].pos)
		d--;
	if (!d)
		return -ENOENT;
	ref = steps[d - 1].ref;
	pos = steps[d - 1].pos - 1;
	for (; d < depth; d++) {
		ret = refs_wtx_load(tx, tbl, &ref, d == 1, leaf);
		if (ret)
			return ret;
		if (pos == U32_MAX)
			pos = leaf->nrows - 1;
		if (!leaf->level || pos >= leaf->nrows ||
		    leaf->rows[pos].val_len != refs_wtx_ref_len(tx))
			ret = -REFS_EFSCORRUPTED;
		else
			ret = refs_wtx_ref_get(tx, leaf->rows[pos].val, &ref);
		refs_wnode_release(leaf);
		if (ret)
			return ret;
		pos = U32_MAX;
	}
	ret = refs_wtx_load(tx, tbl, &ref, false, leaf);
	if (!ret && (leaf->level || !leaf->nrows)) {
		refs_wnode_release(leaf);
		ret = -REFS_EFSCORRUPTED;
	}
	return ret;
}

/*
 * The highest number in the 0x20 rows of @dir_id's own files, 0 without one.
 * Rows of files that moved away count, those of files that moved in have the
 * ID of another folder (F-V1X-053). The key order looks at the low word of a
 * number first (F-V1X-043): exact below 2^32.
 */
static int v1x_last_number(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			   u64 dir_id, u64 *number)
{
	u8 key[REFS_WDIR_ID_KEY_LEN];
	struct refs_tree_step *steps;
	const struct refs_wrow *r;
	struct refs_pageref root;
	struct refs_wnode leaf;
	struct refs_wtx_tbl tbl;
	u32 depth, pos;
	bool found;
	int ret;

	*number = 0;
	ret = dir_root(tx, dir_id, &root);
	if (ret)
		return ret;
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	refs_wdir_id_key_1x(dir_id, U64_MAX, key);
	ret = refs_wtx_path(tx, &tbl, &root, key, sizeof(key), steps,
			    REFS_MAX_DEPTH, &depth, &found);
	if (ret)
		goto out;
	pos = steps[depth - 1].pos + found;
	if (pos) {
		ret = refs_wtx_load(tx, &tbl, &steps[depth - 1].ref, depth == 1,
				    &leaf);
	} else {
		ret = v1x_prev_leaf(tx, &tbl, steps, depth, &leaf);
		if (!ret)
			pos = leaf.nrows;
	}
	if (ret) {
		ret = ret == -ENOENT ? 0 : ret;
		goto out;
	}
	r = &leaf.rows[pos - 1];
	/* type, flag and folder as asked */
	if (r->key_len == sizeof(key) && !memcmp(r->key, key, 16))
		*number = refs_le64(r->key + 16);
	refs_wnode_release(&leaf);
out:
	refs_free(steps);
	return ret;
}

/*
 * The number of a new file: the counter in the record of the folder, as
 * Windows takes it. Windows keeps it above every number in use; where it is
 * not, a create fails there with a collision, and here the next number above
 * all of them is taken, never the counter's value (F-V1X-062, D). The copy in
 * the 1.2 object table is not looked at, the new counter goes there too.
 */
static int v1x_number(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const struct wn_row *own, u64 *number)
{
	u8 key[REFS_WDIR_ID_KEY_LEN];
	struct wn_row r = {};
	u64 last;
	int ret;

	ret = refs_wrec_get_si(wn_key(tx), own->val, own->vlen,
			       REFS_WREC_F_COUNTER, number);
	if (!ret)
		ret = v1x_last_number(tx, ns, dir_id, &last);
	if (ret)
		return ret;
	if (last == U64_MAX || *number == U64_MAX)
		return -REFS_EFSCORRUPTED;
	if (*number <= last)
		*number = last + 1;
	if (*number <= U32_MAX)
		return 0;
	/* above that the last row need not be the highest */
	refs_wdir_id_key_1x(dir_id, *number, key);
	ret = dir_find(tx, ns, dir_id, key, sizeof(key), false, &r);
	row_free(&r);
	return ret == -ENOENT ? 0 : ret ?: -REFS_EFSCORRUPTED;
}

/*
 * The own record of a folder with a new entry in it: the times, and the next
 * file number when @counter is not 0. The 0x10000000 bit and the copies in
 * the 0x38 attribute stay as found (F-V1X-046 (d), F-V1X-060)
 */
static int v1x_own_touch(struct refs_wtx *tx, struct wn_row *own, u64 time,
			 u64 counter)
{
	u8 vkey = wn_key(tx);
	int ret;

	ret = refs_wrec_patch_si(vkey, own->val, own->vlen, REFS_WREC_F_WTIME,
				 time);
	if (!ret)
		ret = refs_wrec_patch_si(vkey, own->val, own->vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = refs_wrec_patch_si(vkey, own->val, own->vlen,
					 REFS_WREC_F_ATIME, time);
	if (!ret && counter)
		ret = refs_wrec_patch_si(vkey, own->val, own->vlen,
					 REFS_WREC_F_COUNTER, counter);
	return ret;
}

/*
 * The security reference of a new object in folder @dir_id with record @own
 * (FR-045): one that is there, else the descriptor it inherits, whose new
 * row for object 0x530 goes into @add. Another descriptor of the same hash
 * takes nothing away: the new one gets the next index (F-V1X-054 (c), D)
 */
static int v1x_sd_new(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const struct wn_row *own, bool dir, u32 *hash,
		      u32 *index, struct wn_sdrow *add)
{
	struct refs_wtx_tbl tbl = { .table_id = WN_SD_OBJ,
				    .schema = WN_SD_SCHEMA,
				    .cmp = refs_wsd_key_cmp };
	struct refs_pageref root;
	int ret;

	add->vlen = 0;
	ret = refs_wns_sd_pick(tx, ns, dir_id, dir, hash, index);
	if (ret != -EOPNOTSUPP)
		return ret;
	ret = sd_computed(tx, dir_id, own->val, own->vlen, dir, hash, index,
			  add);
	if (ret)
		return ret;
	if (!add->vlen)
		return 0;
	ret = v1x_obj_ok(tx, WN_SD_OBJ);
	if (!ret)
		ret = dir_root(tx, WN_SD_OBJ, &root);
	return ret ?: v1x_room(tx, &tbl, &root, 1, 1);
}

/*
 * refs_wns_create() on 1.x: the file's record in its name row, which has row
 * flag 0x8, and its 0x20 row (FR-029, F-V1X-046); the folder's times and
 * next file number, the latter on 1.2 also in the object table; the times in
 * the folder's row in its parent (FR-031, FR-035)
 */
/*
 * Does folder @dir_id, with @attr in its record, hand down integrity? The word in
 * its root page says so, and the attribute agrees on every volume seen
 * (F-V1X-052 (a)); where they do not, nothing is made in it. The records of a
 * journal are those of any new file and folder (EXP-912, EXP-913 s1)
 */
static int v1x_sums_new(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 dir_id, u64 attr)
{
	bool sums = attr & REFS_WREC_ATTR_INTEGRITY;
	struct refs_pageref root;
	struct refs_wtx_tbl tbl;
	struct refs_wnode n;
	u16 word;
	int ret = dir_root(tx, dir_id, &root);

	if (ret)
		return ret;
	dir_tbl(&tbl, tx, dir_id, ns->upcase);
	ret = refs_wtx_load(tx, &tbl, &root, true, &n);
	if (ret)
		return ret;
	word = n.root16;
	refs_wnode_release(&n);
	if (word != (sums ? REFS_V1X_INTEGRITY_CRC64 : 0))
		return -EOPNOTSUPP;
	return 0;
}

static int v1x_create(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time,
		      struct refs_wns_new *out)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct wn_ptimes *up;
	struct wn_create *c;
	u64 parent = dir_id, attr;
	u32 rlen, ilen;
	u16 nkl;
	int ret;

	/* names Server 2012 R2 may not open (FR-034) */
	if (!refs_wns_new_name_1x(wn_key(tx)) && refs_wname_lower_pair(name, units))
		return -EINVAL;
	c = refs_zalloc(sizeof(*c));
	up = refs_zalloc(sizeof(*up));
	ret = c && up ? v1x_obj_ok(tx, dir_id) : -ENOMEM;
	if (ret)
		goto out;
	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey), false, &c->own);
	if (!ret)
		ret = v1x_gate(tx, dir_id, c->own.val, c->own.vlen, true, 0);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->own.val, c->own.vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = v1x_sums_new(tx, ns, dir_id, attr);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->nkey, &nkl);
	/* a hidden name of an open file comes first, as on 3.x */
	if (!ret)
		ret = refs_wpend_check_new(ns->pend, ns->upcase, false, dir_id,
					   name, units);
	if (ret)
		goto out;
	ret = name_new(tx, ns, dir_id, false, c->nkey, nkl, &c->hit);
	if (ret != -ENOENT) {
		ret = ret ?: -EEXIST;
		goto out;
	}
	ret = v1x_number(tx, ns, dir_id, &c->own, &out->number);
	if (!ret)
		ret = v1x_sd_new(tx, ns, dir_id, &c->own, false, &c->in.sd_hash,
				 &c->in.sd_index, &c->sd);
	if (ret)
		goto out;
	out->counter = out->number + 1;
	c->in.holder = dir_id;
	c->in.time = time;
	c->in.parent_attr = (u32)attr;
	c->in.number = out->number;
	ret = refs_w1x_rec_file(tx->pc->v, &c->in, c->rec, sizeof(c->rec),
				&rlen);
	if (!ret)
		ret = refs_wdir_id_named(name, units, c->ival, &ilen);
	if (!ret)
		ret = v1x_ref_row(tx, ns, dir_id, &c->own, time, up, &parent);
	if (!ret)
		ret = v1x_own_touch(tx, &c->own, time, out->counter);
	refs_wdir_id_key_1x(dir_id, out->number, c->ikey);
	/* both folders can take the change before the first of them does */
	if (!ret)
		ret = v1x_name_room(tx);
	if (!ret)
		ret = v1x_dir_room(tx, ns, dir_id, 3, 2);
	if (!ret && parent != dir_id)
		ret = v1x_dir_room(tx, ns, parent, 1, 0);
	if (!ret)
		ret = edit_open(tx, ns, dir_id, &c->ed);
	if (!ret && parent != dir_id) {
		ret = edit_open(tx, ns, parent, &up->ed);
		if (ret)
			refs_wtree_close(&c->ed.wt);
	}
	if (!ret) {
		ret = usn_file_op(ns, dir_id, name, units, c->rec, rlen,
				  REFS_USN_FILE_CREATE, time);
		if (ret && parent != dir_id)
			refs_wtree_close(&up->ed.wt);
		if (ret)
			refs_wtree_close(&c->ed.wt);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = sd_add(tx, ns, &c->sd, &c->sed);
	if (!ret)
		ret = refs_wobj_counter_1x(tx, dir_id, out->counter);
	if (!ret)
		ret = refs_wtree_update(&c->ed.wt, okey, sizeof(okey), c->own.val,
					c->own.vlen, c->own.flags);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->ikey, sizeof(c->ikey),
					c->ival, ilen, 0);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, c->nkey, nkl, c->rec, rlen,
					REFS_V1X_ROW_FLAG_EMBEDDED);
	if (!ret)
		ret = edit_close(&c->ed);
	if (!ret && parent != dir_id)
		ret = v1x_put_row(&up->ed, &up->ref);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
out:
	if (c) {
		row_free(&c->own);
		row_free(&c->hit);
	}
	if (up)
		row_free(&up->ref);
	refs_free(up);
	refs_free(c);
	return ret;
}

/*
 * @data with @len at @off (a write), or the size @size (@data NULL: a
 * SetLength, up or down) for the file @name; see refs_wns_write(). @jrn:
 * the 3.1/3.2 change journal's stream gets @size written clusters from
 * VCN 0 (refs_wns_journal_written()), nothing else of the record changes
 */
/* The integrity switch of data_op_i() (system.refs_integrity) */
#define WN_IOP_ON	1
#define WN_IOP_OFF	2
/* Not stated for the switch: sparse, reparse, compressed, encrypted */
#define WN_IOP_REFUSED	(0x200 | 0x400 | 0x800 | REFS_WREC_ATTR_EFS)

/*
 * The integrity switch (F-WR-075) on 3.14 data that is resident: an empty
 * file only, its value as refs_wdata_empty_rows() builds it with the old
 * state, rebuilt with the new one (+0x3A the checksum type or 0)
 */
static int iop_resident(struct refs_wtx *tx, u64 holder, const u8 *rec,
			u32 rlen, u16 rklen, struct wn_dop *o, bool on, u32 *ne)
{
	const struct refs_vbr *v = tx->pc->v;
	u32 n = 0;
	int ret;

	if (refs_wver_key(v) != 14 || o->info.size || o->f.n != 1 || o->f.table[0])
		return -EOPNOTSUPP;
	ret = refs_wdata_empty_rows(v, !on, o->rows, 2, &n, o->rbuf,
				    sizeof(o->rbuf));
	if (ret)
		return ret == -EINVAL ? -EOPNOTSUPP : ret;
	/* another form (enforcement off, F-WR-075 +0x10): not stated */
	if (n != 1 || o->rows[0].val_len != o->f.rvlen ||
	    memcmp(o->rows[0].val, o->f.rval, o->f.rvlen) ||
	    o->rows[0].key_len != o->f.klen[0] ||
	    memcmp(o->rows[0].key, o->f.keys[0], o->f.klen[0]))
		return -EOPNOTSUPP;
	ret = refs_wdata_empty_rows(v, on, o->rows, 2, &n, o->rbuf,
				    sizeof(o->rbuf));
	if (ret)
		return ret;
	o->re[(*ne)++].row = (struct refs_row){ .key = o->f.keys[0],
						 .key_len = o->f.klen[0] };
	o->re[(*ne)++].row = o->rows[0];
	return rec_fits(tx, holder, rec, rlen, rklen, o->re, *ne);
}

static int data_op_i(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u64 off,
		     const u8 *data, u32 len, u64 size, u64 punch, u64 time,
		     bool jrn, const struct refs_efsraw *efs, int iop)
{
	const struct refs_wdata_policy *dp;
	const struct refs_wns_policy *pol;
	const struct refs_vbr *v = tx->pc->v;
	struct refs_wdata_ctx c = {};
	struct refs_wext_geom g;
	struct refs_tree_info ti;
	struct wn_dop *o;
	bool file40, integ, exact = true, same = false, keep_res;
	u64 holder, number = 0, attr, nsize, alloc = 0;
	u8 *rec, *nrec = NULL;
	u32 rlen, nrlen = 0, ne = 0, i, tlen = 0;
	u16 rklen;
	int ret;

	if (!tx || !ns || !name || (data && !len))
		return -EINVAL;
	if (data && off > U64_MAX - len)
		return -EFBIG;
	if (refs_wver_rf1x(refs_wver_key(v))) {
		struct v1x_req q = { .what = V1X_SIZE, .len = size };

		if (jrn || efs || iop)
			return -EOPNOTSUPP;
		if (data || punch)
			q = (struct v1x_req){
				.what = data ? V1X_WRITE : V1X_PUNCH,
				.off = off, .len = data ? len : punch,
				.data = data };
		return v1x_data(tx, ns, dir_id, name, units, &q, time);
	}
	ret = refs_wns_policy_vbr(v, &pol);
	if (!ret)
		ret = refs_wdata_policy_get(refs_wver_key(v), &dp);
	if (!ret)
		ret = refs_wext_geom_ck(v, tx->base.flags, &g);
	if (ret)
		return ret;
	if (!ns->vol || (efs && (data || jrn || punch)))
		return -EOPNOTSUPP;
	/* a raw EFS restore: an efs map, 0x850 rows only (spec 054) */
	if (efs)
		g.efs = 1;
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
		if (refs_wver_rf34(refs_wver_key(v)))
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
		/* the restore's own new file carries its $EFS row (054) */
		ret = entry_gate(tx, dir_id, rec, rlen, false,
				 efs ? REFS_WGATE_F_EFS : 0);
		if (ret)
			goto out;
	}
	{
		u16 low = 0;

		ret = rec_keys_known(tx, holder, rec, rlen, &low);
	}
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), rec, rlen, REFS_WREC_F_ATTR,
				       &attr);
	if (ret)
		goto out;
	integ = attr & REFS_WREC_ATTR_INTEGRITY;
	if (iop) {
		/* already so: nothing changes, nothing is journaled */
		ret = 0;
		if (iop == (integ ? WN_IOP_ON : WN_IOP_OFF))
			goto out;
		/* F-WR-075 names plain files with one record (no hard link) */
		ret = -EOPNOTSUPP;
		if (data || punch || jrn || efs || file40 ||
		    (attr & WN_IOP_REFUSED))
			goto out;
	}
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
	/* stream snapshots (spec 052): the live element's rows, layered */
	if (!o->info.resident && refs_stream_layers(o->s) > 1)
		g.layered = 1;
	/*
	 * A punch: files with stream snapshots (052 FR-009, S-4), and
	 * uncompressed files with or without sparse and integrity streams
	 * (F-WR-135, C-6 (a) to (d); refs_wdata_punch()), compressed ones
	 * whole clusters at a time or with integrity streams (C-6 (f),
	 * below); not resident data (no fact)
	 */
	ret = -EOPNOTSUPP;
	if (punch && !g.layered && o->info.resident)
		goto out;
	/* the switch: not stream snapshots (no fact), nor a sparse stream */
	if (iop && (g.layered || o->info.sparse))
		goto out;
	/* a raw EFS restore goes into a new, empty, plain file only */
	if (efs && (!o->info.resident || o->info.size || g.layered || integ ||
		    !(attr & WN_EFS_SYSTEM)))
		goto out;
	refs_wext_init(&o->m, &g);
	o->loaded = true;
	if (g.layered) {
		ret = snap_load(tx, o, integ);
		if (ret)
			goto out;
	} else if (!o->info.resident) {
		ret = refs_stream_rows_info(o->s, data_ext_row, &o->m, &ti);
		if (ret)
			goto out;
		/* a multi-level table stays a tree (table_tree()) */
		o->ml = ti.root_level;
	}
	nsize = data ? (off + len > o->info.size ? off + len : o->info.size) :
		punch || iop ? o->info.size : efs ? efs->size : size;
	/* 3.14 resident data that stays resident (never an encrypted file) */
	keep_res = !efs && !iop && o->info.resident &&
		   refs_wres_stays_resident(v, false, integ, false, nsize);
	/*
	 * the clusters the change may touch (the written ones, the old last
	 * cluster a growth zeroes, the ones a truncate cuts or rewrites) are
	 * looked up first: spec 055, their root 6 rows decide copy on write
	 * and decrements (F-WR-046), a SetLength's from the new or old end
	 * on; spec 053 Story 2, the compressed ones are copied on write and
	 * released by F-WR-083 (1) (refs_wcz_prepare()), except in a layered
	 * file (052 FR-002). A layered file never writes in place and loads
	 * the rows of the clusters it releases (snap_fits()).
	 */
	if (o->m.n) {
		u64 cs = v->cluster_size, lo, hi;

		if (data) {
			lo = (off < o->info.size ? off : o->info.size) / cs;
			hi = (off + len + cs - 1) / cs;
		} else if (size > o->info.size) {
			lo = o->info.size / cs;
			hi = lo + 1;
		} else {
			lo = size / cs;
			hi = U64_MAX;
		}
		if (!data)
			hi = U64_MAX;
		ret = o->layered ? refs_wcz_range(tx->cmap, &o->m, lo, hi - lo) :
		      rc_prepare(tx, &o->rc, &o->m, lo, hi);
		if (!ret && !o->layered)
			ret = refs_wcz_prepare(&o->cz, tx, &o->m, lo, hi,
					       o->rc.n ? &o->rc : NULL, integ);
		/*
		 * zeroing a compressed file (F-FEAT-074 C-6 (f)): whole
		 * clusters in place, a cluster covered in part copied on
		 * write with integrity streams; the cases not stated are
		 * refused before the first change
		 */
		if (!ret && punch && !g.layered && o->cz.n &&
		    refs_wdata_punch_cz(tx->cmap, &o->m, cs, o->info.size,
					o->info.sparse, integ, off, punch))
			ret = -EOPNOTSUPP;
		/*
		 * the switch flips compressed rows in place (C-3, C-6 (f));
		 * on shared clusters it is not stated
		 */
		if (!ret && iop && o->rc.n)
			ret = -EOPNOTSUPP;
		if (ret)
			goto out;
	}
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
	/* a sparse raw EFS stream gives a sparse file (F-FEAT-071 restore) */
	c.sparse = o->info.sparse || (efs && efs->sparse);
	c.integrity = integ;
	if (jrn && (o->info.resident || o->ml)) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	c.rc = o->rc.n ? &o->rc : NULL;
	o->cz.read = wn_cz_read;
	o->cz.rctx = ns->vol;
	c.cz = o->cz.n ? &o->cz : NULL;
	if (keep_res) {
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
	if (keep_res) {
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
	} else if (o->layered) {
		ret = snap_fits(tx, ns, holder, rec, rlen, rklen, o, &c, integ,
				data, off, len, size, punch);
		if (ret)
			goto out;
		/* the rows the dry run loaded (snap_rc_load()) */
		c.rc = o->rc.n ? &o->rc : NULL;
	} else if (!o->info.resident && refs_wver_key(v) == 14) {
		ret = table_fits(tx, holder, rec, rlen, rklen, o, nsize, integ,
				 data, off, len, punch);
		if (ret)
			goto out;
	}
	/*
	 * The integrity switch (F-WR-075): the runs flip in the map (only
	 * reads), the table is built to see that it stays one embedded level;
	 * from here on integ and attr are the new state
	 */
	if (iop && o->info.resident) {
		ret = iop_resident(tx, holder, rec, rlen, rklen, o,
				   iop == WN_IOP_ON, &ne);
	} else if (iop) {
		/*
		 * not enforced (F-WR-075: bit 0x2 of the table root's u32
		 * +0x08): what the switch does with it is not stated
		 */
		ret = !o->f.tval || o->f.tvlen < 12 ||
		      (refs_le32(o->f.tval + 8) & 0x2) ? -EOPNOTSUPP : 0;
		/* the map as loaded, for refs_wext_store() (table_tree()) */
		if (!ret) {
			ret = refs_wext_clone(&o->om, &o->m);
			o->om_loaded = !ret;
		}
		if (!ret)
			ret = refs_wdata_integrity(&c, iop == WN_IOP_ON);
		if (!ret)
			ret = iop_fits(tx, holder, rec, rlen, rklen, o, c.size,
				       c.integrity, c.sparse);
	}
	if (ret)
		goto out;
	if (iop) {
		integ = iop == WN_IOP_ON;
		attr = integ ? attr | REFS_WREC_ATTR_INTEGRITY :
		       attr & ~(u64)REFS_WREC_ATTR_INTEGRITY;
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
	if (ns->usn && efs) {
		ret = efs_journal(ns, dir_id, o->c->src.key + 4,
				  (o->c->src.klen - 4) / 2, rec, rlen, time,
				  efs->sparse);
		if (ret)
			goto out;
	} else if (ns->usn && !jrn) {
		struct refs_wusn_ent ent;
		u32 r = 0;

		if (iop) {
			/* 0x800000, in the first record already (F-WR-128) */
			r = REFS_USN_INTEGRITY;
		} else if (data) {
			if (off < o->info.size)
				r |= REFS_USN_DATA_OVERWRITE;
			if (off + len > o->info.size)
				r |= REFS_USN_DATA_EXTEND;
		} else if (punch) {
			/* zeroing a range: 0x1 alone (F-WR-128 item 1) */
			r = REFS_USN_DATA_OVERWRITE;
		} else if (nsize > o->info.size) {
			r = REFS_USN_DATA_EXTEND;
		} else if (nsize < o->info.size) {
			r = REFS_USN_DATA_TRUNC;
		}
		if (!r)
			ret = 0;
		else if (file40)
			ret = usn_link_ent(wn_key(tx), o->l, number, holder,
					   rec, rlen, time, &ent);
		else
			ret = usn_ent(wn_key(tx), dir_id, o->c->src.key + 4,
				      (o->c->src.klen - 4) / 2, rec, rlen, time,
				      &ent);
		ent.attributes = (u32)(iop ? attr :
				       attr | REFS_WREC_ATTR_ARCHIVE) &
				 WN_USN_ATTR_MASK;
		if (!ret && r)
			ret = usn_rec_op(ns, &ent, NULL, 0, r);
		if (ret)
			goto out;
		same = !r;
	}
	/* from here on 035 writes clusters: an error fails the transaction */
	if (keep_res || (iop && o->info.resident)) {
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
		if (!ret && efs)
			ret = efs_clusters(&c, efs);
		else if (!ret && wend)
			ret = refs_wres_convert(&c, buf, (u32)wend,
						!data && nsize > wend ? nsize :
						wend, o->tbl, sizeof(o->tbl),
						&tlen);
		else if (!ret && !data && nsize)
			ret = refs_wdata_extend(&c, nsize);
		refs_free(buf);
		/* the clusters are there, only the table is past one level */
		if (ret == -E2BIG)
			ret = 0;
		if (!ret && data && off > have)
			ret = refs_wdata_write(&c, off, data, len);
		if (!ret && c.size != nsize)
			ret = -EIO;
		if (!ret)
			ret = refs_wres_table(v, &o->m, c.size, integ, c.sparse,
					      o->tbl, sizeof(o->tbl), &tlen);
		/*
		 * a restore past one level: the tree efs_fits() tried. The real
		 * map may hold more rows than that trial (write_new_rows()
		 * splits a run on ENOSPC), so it is tried again first: past
		 * the bound, or next to a named stream (whose stream_op() would
		 * meet the pages, efs_fits()), the transaction fails here and
		 * nothing is committed
		 */
		if (ret == -E2BIG && efs) {
			ret = efs->named ? -EOPNOTSUPP :
			      efs_tree(tx, holder, &o->m, c.size, c.sparse,
				       true, o->tbl, sizeof(o->tbl), &tlen);
			if (!ret)
				ret = efs_tree(tx, holder, &o->m, c.size,
					       c.sparse, false, o->tbl,
					       sizeof(o->tbl), &tlen);
		} else if (ret == -E2BIG) {
			/*
			 * more runs than one level holds (138 at 4 KiB,
			 * F-WR-118) in the first change of the file: a large
			 * SetLength, or a write into fragmented free space
			 */
			ret = new_tree(tx, holder, &o->m, c.size, integ,
				       c.sparse, false, o->tbl, sizeof(o->tbl),
				       &tlen);
		}
		/* table_slots() registers the root's pages for the commit */
		o->tlen = tlen;
		/* F-FEAT-039 (c), (d): summary word 4, flags 0x40000001 */
		if (!ret && efs)
			ret = tlen > WN_TBL_SUM ?
			      refs_efsraw_sum_marks(o->tbl + WN_TBL_SUM,
						    tlen - WN_TBL_SUM) : -EIO;
		if (!ret)
			ret = refs_wres_data_set(o->tbl, tlen, o->rows, o->sbuf,
						 sizeof(o->sbuf));
		o->re[ne++].row = (struct refs_row){ .key = o->f.keys[0],
						     .key_len = o->f.klen[0] };
		o->re[ne++].row = o->rows[0];
		o->re[ne++].row = o->rows[1];
		/*
		 * table_slots() finds the table by the key of o->rows[0]: the
		 * data row (rows[1] here, the edits hold their own copies)
		 */
		o->rows[0] = o->rows[1];
	} else {
		/* the switch cloned the map before its runs flipped */
		if (!iop) {
			ret = refs_wext_clone(&o->om, &o->m);
			o->om_loaded = !ret;
		}
		if (!ret && iop) {
			/* the runs were switched before the journal */
		} else if (!ret && jrn) {
			ret = refs_wusn_split31(&o->m, size);
		} else if (!ret && o->layered) {
			struct refs_wsnap_op x = { .c = &c, .s = &o->ws,
						   .read = snap_read,
						   .rctx = o->s };

			ret = snap_run(&x, data, off, len, size, punch);
		} else if (!ret && data) {
			ret = refs_wdata_write(&c, off, data, len);
		} else if (!ret && punch) {
			ret = refs_wdata_punch(&c, off, punch);
		} else if (!ret && size > c.size) {
			ret = refs_wdata_extend(&c, size);
		} else if (!ret && size < c.size) {
			ret = refs_wdata_truncate(&c, size);
		}
		/* lowered counts of shared clusters (F-WR-046, spec 055) */
		if (!ret)
			ret = refs_wrc_store(&o->rc, tx);
		/* the released compressed clusters (F-WR-083 (1), spec 053) */
		if (!ret)
			ret = refs_wcz_store(&o->cz, tx);
		/*
		 * the switch: one level when the new rows fit it, the pages
		 * of a multi-level table then go (F-FEAT-074 C-6 (f), q41;
		 * F-WR-119), else the tree as below
		 */
		if (!ret && (!o->ml || iop))
			ret = refs_wres_table(v, &o->m, c.size, integ, c.sparse,
					      o->tbl, sizeof(o->tbl), &tlen);
		if (!ret && iop && o->ml)
			ret = drop_below(tx, holder, o->f.tval, o->f.tvlen);
		/*
		 * the runs no longer fit one embedded level, or the table has
		 * pages already: the table is edited as a tree (032,
		 * refs_wext_store()), its root grows into pages (3.4, 3.7) or
		 * in place (3.14, up to 032's limit)
		 */
		else if (((!ret && o->ml) || ret == -E2BIG) && o->f.tval) {
			table37_to_314(v, o);
			ret = table_tree(tx, holder, o, c.size, c.sparse, &tlen);
		}
		/*
		 * the tree writer keeps the root's u16 +0x16 as stored: the
		 * switch sets the checksum type or clears it (F-WR-075,
		 * F-FEAT-074 C-6 (f))
		 */
		if (!ret && iop)
			ret = refs_wres_table_csum(v, integ ? o->m.g.csum_type :
						   0, o->tbl, tlen);
		o->tlen = tlen;
		for (i = 0; !ret && i < o->f.n; i++)
			if (o->f.table[i])
				break;
		if (!ret && i == o->f.n)
			ret = -REFS_EFSCORRUPTED;
		if (!ret && refs_wver_rf34(refs_wver_key(v))) {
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
			/*
			 * a layered file: the live element keeps its key, its
			 * parent included (spec 052 FR-003); the prefix's
			 * total length is the new table's (F-REC-028)
			 */
			if (!ret && o->layered) {
				ret = o->f.klen[i] == sizeof(o->lkey) ? 0 :
				      -REFS_EFSCORRUPTED;
				if (!ret) {
					memcpy(o->lkey, o->f.keys[i],
					       sizeof(o->lkey));
					refs_put_le32(o->lkey, tlen);
					o->rows[0].key = o->lkey;
					o->rows[0].key_len = sizeof(o->lkey);
				}
			}
		}
		if (!ret) {
			o->re[ne++].row = (struct refs_row){
				.key = o->f.keys[i], .key_len = o->f.klen[i] };
			o->re[ne++].row = o->rows[0];
		}
	}
	if (ret)
		goto fail;
	/*
	 * A layered file (FR-011): every size change (an extend, an append,
	 * a write past the end, a truncate) and a punch set the standard
	 * information's allocated size to the live element's bytes actually
	 * allocated (Q-117 S-1, V: recomputed on every size change, never by
	 * a snapshot; F-WR-128 item 4 for the punch; F-FEAT-064); a write
	 * that keeps the size leaves it (F-WR-128 a-snap-write)
	 */
	if (o->layered && (punch || nsize != o->info.size))
		alloc = refs_wsnap_bytes(&o->m, v->cluster_size);
	else if (o->layered)
		ret = refs_wrec_get_si(wn_key(tx), rec, rlen, REFS_WREC_F_ALLOC,
				       &alloc);
	else if (!keep_res)
		for (i = 0, alloc = 0; i < o->m.n; i++)
			alloc += (u64)o->m.r[i].n * v->cluster_size;
	/*
	 * The record: size and allocated size (F-REC-017, F-REC-018: on a
	 * sparse file the bytes actually allocated, the mapped clusters),
	 * last write and change time (3.14 also last access, F-WR-028), the
	 * archive bit (F-WR-063)
	 */
	/* the switch: the attribute alone (F-WR-075; no time is stated) */
	if (!ret && iop)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_ATTR, attr);
	else if (!ret && !jrn)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_SIZE, nsize);
	if (!ret && !jrn && !iop)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_ALLOC, alloc);
	if (!ret && !jrn && !iop)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_WTIME, time);
	if (!ret && !jrn && !iop)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret && !jrn && !iop && dp->last_access_on_write)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_ATIME, time);
	if (!ret && !jrn && !iop)
		ret = refs_wrec_patch_si(wn_key(tx), rec, rlen,
					 REFS_WREC_F_ATTR,
					 efs ? WN_EFS_ATTR(attr) |
					 (efs->sparse ? REFS_EFSRAW_ATTR_SPARSE :
					  0) :
					 attr | REFS_WREC_ATTR_ARCHIVE);
	/* +0x40/+0x48: the record queued above (F-REC-019) */
	if (!ret && !same && !jrn)
		ret = usn_patch(ns, rec, rlen);
	/* 3.14: flag 0x8 marks a file with resident data (F-REC-015) */
	if (!ret && o->info.resident && !keep_res && !iop)
		refs_wrec_poke_si(wn_key(tx), rec, REFS_WREC_F_FLAGS,
				  refs_wrec_peek_si(wn_key(tx), rec,
						    REFS_WREC_F_FLAGS) &
				  ~(u64)REFS_WREC_FLAG_RESIDENT);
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
	refs_wrc_free(&o->rc);
	refs_wcz_free(&o->cz);
	if (o->layered)
		refs_wsnap_free(&o->ws);
	if (o->l)
		link_free(o->l);
	if (o->c)
		del_free(o->c);
	refs_free(o);
	return ret;
}

static int data_op(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 off,
		   const u8 *data, u32 len, u64 size, u64 punch, u64 time,
		   bool jrn, const struct refs_efsraw *efs)
{
	return data_op_i(tx, ns, dir_id, name, units, off, data, len, size,
			 punch, time, jrn, efs, 0);
}

/**
 * refs_wns_sparse() - make a file of a 1.x volume sparse, or plain again
 *	(FSCTL_SET_SPARSE)
 * @tx: the transaction
 * @ns: upcase table, the journal
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @on: true: sparse, false: plain
 * @time: the operation time, for the change time
 *
 * F-V1X-052 (b): the extents stay, the attribute, the summary word and both
 * allocated sizes change. A file made plain first gets clusters for its holes,
 * which read as zeros. A file that is so already: 0, nothing changes.
 * -EFBIG when that is more than a transaction may write
 * (REFS_WSESS_BOUND_DATA).
 *
 * Return: 0; with the transaction untouched: -EOPNOTSUPP on 3.x (no caller) and
 * for @on false on 1.1 (Windows refuses it too), the errors of
 * refs_wns_setsize(); after the first change any error, with the transaction
 * failed.
 */
int refs_wns_sparse(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 dir_id, const u8 *name, u16 units, bool on, u64 time)
{
	const struct refs_wdata_policy *dp;
	struct v1x_req q = { .what = on ? V1X_SPARSE : V1X_PLAIN };
	u8 vkey;
	int ret;

	if (!tx || !ns || !name)
		return -EINVAL;
	vkey = wn_key(tx);
	if (!refs_wver_rf1x(vkey))
		return -EOPNOTSUPP;
	ret = refs_wdata_policy_get(vkey, &dp);
	if (!ret && !on && !dp->sparse_clear)
		ret = -EOPNOTSUPP;
	return ret ?: v1x_data(tx, ns, dir_id, name, units, &q, time);
}

/**
 * refs_wns_integrity() - turn a file's integrity streams on or off
 *	(Set-FileIntegrity; the xattr system.refs_integrity)
 * @tx: the transaction
 * @ns: upcase table, the volume, the journal
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @on: true: on, false: off
 * @time: the operation time (FILETIME; no time of the record changes)
 *
 * F-WR-075 (V; EXP-382 to EXP-384, EXP-489 to EXP-491): attribute 0x8000
 * set or cleared and the checksum type in the stream table root's u16
 * +0x16 (3.14 empty resident data: value +0x3A) set or cleared; on a file
 * with data the extents stay in place, written rows go from 0x50 to 0xD0
 * with the digests of their clusters (refs_wdata_integrity()) or back,
 * the digests dropped; 0x40 rows stay without digests (F-WR-048). The
 * journal gets Integrity change 0x800000 with the attributes after the
 * change (F-WR-128). A file already in the state: 0, nothing changes.
 * Rows in a compressed container flip in place and stay there, with the
 * digests of the decompressed data; the container row, root 10 and the
 * container table's counters stay (F-FEAT-074 C-3, C-6 (f), V).
 *
 * Return: 0; with the transaction untouched: -ENOENT, -EISDIR (folders:
 * not built), -EOPNOTSUPP for what the facts do not state (sparse,
 * encrypted, reparse and hard-linked files, stream snapshots,
 * shared clusters, 3.14 resident data that is not empty, a checksummed
 * row flag other than 0xD0, zeroed 0xC0 rows when switching off, a
 * multi-level 3.7-form table on 3.14, a row no page holds) and for
 * 3.1/3.2; after the first change any error, with the transaction failed.
 * The stream table grows into child pages or shrinks out of them as the
 * new rows need (table_tree(), F-FEAT-074 C-6 (f)).
 */
int refs_wns_integrity(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, const u8 *name, u16 units, bool on, u64 time)
{
	if (!tx)
		return -EINVAL;
	if (refs_wver_rf31(refs_wver_key(tx->pc->v)))
		return -EOPNOTSUPP;
	return data_op_i(tx, ns, dir_id, name, units, 0, NULL, 0, 0, 0, time,
			 false, NULL, on ? WN_IOP_ON : WN_IOP_OFF);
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
	return data_op(tx, ns, dir_id, name, units, off, data, len, 0, 0, time,
		       false, NULL);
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
	return data_op(tx, ns, dir_id, name, units, 0, NULL, 0, size, 0, time,
		       false, NULL);
}

/**
 * refs_wns_punch() - punch a hole into a file that has stream snapshots
 *	(fallocate PUNCH_HOLE with KEEP_SIZE; spec 052 FR-009)
 * @tx: the transaction
 * @ns: upcase table, the volume
 * @dir_id: the directory
 * @name: the file's name, UTF-16LE
 * @units: its length
 * @off: the first byte
 * @len: bytes, ending at most at the end of the last cluster
 * @time: the operation time
 *
 * Built only for a file with stream snapshots, in the forms Windows'
 * FSCTL_SET_ZERO_DATA leaves (F-WR-128 item 4, F-FEAT-073 S-4): per row
 * piece of the range a tombstone (sparse file) or a 0x40 row (not
 * sparse; own rows kept in place as 0x40), a weak copy of the rest of the
 * last lower row, clusters covered in part copied; the size stays, the
 * standard information's allocated size becomes the live element's bytes
 * actually allocated; the journal gets "Data overwrite" (F-WR-128 item 1,
 * F-FEAT-073 S-7).
 *
 * Any other uncompressed file (2.4: F-WR-135, F-WR-031, F-WR-058,
 * F-WR-075; refs_wdata_punch()): in a sparse file the whole clusters of
 * the range are freed and their rows removed, a row split around the
 * hole, no tombstone, and the allocated size becomes the mapped clusters;
 * in a file that is not sparse they stay allocated at the same LCNs as
 * 0x40 rows (0xC0 keeping the old digests with integrity streams) and the
 * allocated size stays; the bytes of clusters covered in part are written
 * as zeros (in place, or copy on write with integrity streams); the
 * journal gets "Data overwrite" alone (F-WR-128 item 1, F-WR-135). The
 * part of the range past the size is ignored. Linux fallocate PUNCH_HOLE
 * on a file that is not sparse gets this zeroing (it reads as zeros, the
 * size stays) and does not make the file sparse.
 *
 * Compressed clusters (F-FEAT-074 C-6 (f), V): whole ones are zeroed in
 * place in the compressed container (0x40, or 0xC0 with the old digests),
 * which keeps them counted as used; only the file's stream table changes.
 *
 * Return: as refs_wns_write(); -EOPNOTSUPP for a compressed cluster the
 * range covers in part in a file without integrity streams or compressed
 * clusters in a sparse file (C-6 (f): not stated), resident data, and in
 * a file with stream snapshots a range past the last cluster.
 */
int refs_wns_punch(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   u64 dir_id, const u8 *name, u16 units, u64 off, u64 len,
		   u64 time)
{
	if (!len)
		return -EINVAL;
	return data_op(tx, ns, dir_id, name, units, off, NULL, 0, 0, len,
		       time, false, NULL);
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

	if (!tx || !refs_wver_rf31(refs_wver_key(tx->pc->v)))
		return -EOPNOTSUPP;
	for (i = 0; i < sizeof(cj) - 1; i++) {
		uname[2 * i] = (u8)cj[i];
		uname[2 * i + 1] = 0;
	}
	/* the journal file is in object 0x520 (F-USN-001) */
	return data_op(tx, ns, 0x520, uname, sizeof(cj) - 1, 0, NULL, 0,
		       need, 0, 0, true, NULL);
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
	const struct refs_wpolicy_feat *fp;
	const char *feat = NULL;
	int ret = rec_clean(tx, holder, rec, len);

	if (ret)
		return ret;
	/*
	 * Files with stream snapshots are written on 3.7 and 3.14 (spec 052
	 * FR-002): every operation keeps the snapshot rows and the other
	 * elements; the data paths check the layers themselves
	 */
	if (!refs_wpolicy_feat_get(refs_wver_key(tx->pc->v), &fp) && fp->snap_write)
		allow |= REFS_WGATE_F_SNAPSHOT;
	ret = refs_wgate_entry(tx->pc, tx->cmap, holder, rec, len, dir, allow,
			       &feat);

	if ((ret == -EOPNOTSUPP || ret == -EACCES) && feat)
		refs_log_ratelimited(REFS_LOG_WARN,
				     "refs: write refused: the entry has %s",
				     feat);
	return ret;
}

static int fmove_rec_check(u8 vkey, const u8 *rec, u32 len, bool rp)
{
	u32 tag;
	u64 links;
	int ret;

	if (len < REFS_REC_IHDR_OFF + REFS_IHDR_SIZE ||
	    refs_le32(rec) != REFS_REC_IHDR_OFF)
		return -REFS_EFSCORRUPTED;
	ret = refs_wrec_get_si(vkey, rec, len, REFS_WREC_F_LINKS, &links);
	if (ret)
		return ret;
	tag = refs_wrec_peek_si(vkey, rec, REFS_WREC_F_REPARSE);
	if (links != 1 || (tag && !rp))
		return -EOPNOTSUPP;
	/*
	 * +0x50: the EA size on 3.14 (its reference rows: ref_ea_put()), part
	 * of the reparse tag on 3.4/3.7, which have no EAs. @rp (a 3.4 move,
	 * spec 051 FR-001): the record moves whole, +0x50 with it (F-REC-020,
	 * F-WR-026)
	 */
	if (vkey == 14 || (tag && rp))
		return 0;
	return refs_wrec_peek_si(vkey, rec, REFS_WREC_F_EA) ? -EOPNOTSUPP : 0;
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
	u16 nkl, low = 0, ea, pad;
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
		ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
				       REFS_WREC_F_NUMBER, &number);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
					 REFS_WREC_F_CHTIME, time);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, nname, nunits, f->nkey,
					 &nkl);
	if (ret)
		goto out;
	f->ref.number = number;
	f->ref.dir = from;
	for (i = 0; i < 4; i++) {
		ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
				       REFS_WREC_F_CTIME + i, &f->ref.times[i]);
		if (ret)
			goto out;
	}
	ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
			       REFS_WREC_F_ALLOC, &f->ref.alloc);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
				       REFS_WREC_F_SIZE, &f->ref.size);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
				       REFS_WREC_F_ATTR, &v64);
	if (!ret) {
		f->ref.attr = (u32)v64;
		/* the tag of a reparse file (F-WR-134 R-6, F-NS-016) */
		f->ref.reparse = refs_wrec_peek_si(wn_key(tx), c->src.val,
						   REFS_WREC_F_REPARSE);
		ret = refs_wdir_ref_val(pol->ref_row_len, &f->ref, f->rval);
	}
	if (!ret)
		ret = rec_ea_sizes(tx, from, c->src.val, c->src.vlen, &ea, &pad);
	if (ret)
		goto out;
	ref_ea_put(pol, f->rval, ea, pad);
	ret = refs_wrec_name_row(refs_wver_key(tx->pc->v), to, nname, nunits, NULL,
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
	dir_tbl(&tbl, tx, to, ns->upcase);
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
	ret = refs_wobj_policy_get(refs_wver_key(tx->pc->v), &wp);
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
		ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
				       REFS_WREC_F_ORIG_NUMBER, &onum);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->src.val, c->src.vlen,
				       REFS_WREC_F_ORIG_DIR, &odir);
	if (ret)
		goto out;
	ret = -REFS_EFSCORRUPTED;
	if (!onum != !odir)
		goto out;
	if (onum) {
		/* moved before: the original directory's forwarding row */
		refs_wdir_id_key(onum, f->okey);
		ret = dir_find(tx, ns, odir, f->okey,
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
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
					 REFS_WREC_F_ORIG_NUMBER, number);
		if (!ret)
			ret = refs_wrec_patch_si(wn_key(tx), c->src.val,
						 c->src.vlen,
						 REFS_WREC_F_ORIG_DIR, from);
	}
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
					 REFS_WREC_F_NUMBER, nw.number);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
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
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
					 REFS_WREC_F_ORIG_NUMBER, 0);
	if (!ret && back)
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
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
	if (!ret && refs_wver_rf34(refs_wver_key(tx->pc->v)) &&
	    !refs_wver_rf31(refs_wver_key(tx->pc->v)))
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
static u8 *wn_rename_nkey(struct wn_rename *c);
static size_t wn_rename_size(void);
static int dir_rec31_apply(struct refs_wtx *tx, u64 sub, struct wn_rename *c,
			   u32 *len);

/* Off the stack: the 0x39 row of a moved file */
struct wn_mvfit {
	struct refs_row row;
	u8 buf[REFS_WREC_ROWBUF];
	struct wn_redit re;
};

/*
 * Can the record of file @src of @from become a 0x40 record with the name @nname
 * of @to? One with EAs must stay one level (name_rows_fit()), and one that has no
 * room as it is cannot be opened to take a row (rec40_full(), as for a link).
 * Asked before a target is replaced
 */
static int move_fits(struct refs_wtx *tx, u64 from, const struct wn_row *src,
		     u64 to, const u8 *nname, u16 nunits)
{
	struct wn_mvfit *f;
	u16 size, pad;
	int ret;

	if (wn_key(tx) != 14)
		return 0;
	if (!refs_wrec_peek_si(14, src->val, REFS_WREC_F_EA))
		return rec40_full(tx, src->val, src->vlen) ? -EOPNOTSUPP : 0;
	f = refs_zalloc(sizeof(*f));
	if (!f)
		return -ENOMEM;
	ret = rec_clean(tx, from, src->val, src->vlen);
	if (!ret)
		ret = rec_ea_sizes(tx, from, src->val, src->vlen, &size, &pad);
	if (!ret)
		ret = refs_wrec_name_row(wn_key(tx), to, nname, nunits, NULL,
					 &f->row, f->buf, sizeof(f->buf));
	if (!ret) {
		f->re.row = f->row;
		ret = name_rows_fit(tx, from, src->val, src->vlen, &f->re, 1,
				    size);
	}
	refs_free(f);
	return ret;
}

/*
 * The name @nname of @to that a move from another folder replaces
 * (F-WR-124: the target name's file is removed as by a delete of that
 * name, then the source moves as an ordinary move): @t is the row
 * found, which can have the name in another case: it goes under its own (F-WR-144).
 * A directory is -EISDIR; an open file is -EBUSY (owner 2026-12-06, as
 * rename_over()). The delete is checked first without a change (@ns->check_only), then done;
 * its journal record is the replaced target's (WN_HC_REPLACE). Return: 0
 * with the target gone, or an error with the transaction untouched (or
 * failed, after the first change).
 */
static int replace_target(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 to, const struct wn_row *t, u64 time)
{
	struct refs_wns_ctx cns = *ns;
	const u8 *name = t->key + 4;
	u16 units = (t->klen - 4) / 2;
	u64 tnum, tdir = to;
	int ret;

	if (refs_le16(t->key + 2) != REFS_WDIR_SUB_RECORD) {
		if (t->vlen < 0x48)
			return -REFS_EFSCORRUPTED;
		if (!refs_le64(t->val))
			return -EISDIR;
		/* a name of a 0x40 record (3.7, 3.14): (number, holder) */
		tnum = refs_le64(t->val);
		tdir = refs_le64(t->val + 8);
	} else {
		ret = refs_wrec_get_si(wn_key(tx), t->val, t->vlen,
				       REFS_WREC_F_NUMBER, &tnum);
		if (ret)
			return ret;
	}
	if (ns->is_open && ns->is_open(ns->open_ctx, tdir, tnum))
		return -EBUSY;
	cns.check_only = true;
	ret = wns_unlink(tx, &cns, to, name, units, time, WN_HC_REPLACE);
	if (!ret)
		ret = wns_unlink(tx, ns, to, name, units, time,
				 WN_HC_REPLACE);
	return ret == WN_FINAL ? -EINVAL : ret;
}

/*
 * Are the reference rows @a and @b two names of one file (3.7, 3.14)? POSIX: a
 * rename from one to the other succeeds and changes nothing, whatever the case of
 * the names (spec 060 FR-010)
 */
static bool same_file(const struct wn_row *a, const struct wn_row *b)
{
	return refs_le16(a->key + 2) != REFS_WDIR_SUB_RECORD &&
	       refs_le16(b->key + 2) != REFS_WDIR_SUB_RECORD &&
	       a->vlen >= 0x48 && b->vlen >= 0x48 && refs_le64(a->val) &&
	       refs_le64(a->val) == refs_le64(b->val) &&
	       refs_le64(a->val + 8) == refs_le64(b->val + 8);
}

/* The checks rename_ref() makes of the 0x40 record before a change */
static int move_ref_check(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			  u64 from, const struct wn_row *src, u64 to,
			  const u8 *nname, u16 nunits)
{
	struct wn_link *l = refs_zalloc(sizeof(*l));
	u64 holder, number;
	int ret;

	if (!l)
		return -ENOMEM;
	l->rp = true;
	ret = link_load(tx, ns, from, src, l, &holder, &number);
	if (!ret)
		ret = rename_ref_rows(tx, l, holder, from, src, to, nname,
				      nunits);
	link_free(l);
	return ret;
}

/*
 * A name of a 0x40 record (3.7, 3.14) moves to @to under @nname: not a
 * pending name; an existing one is replaced (F-WR-124, replace_target(),
 * after the record passed rename_ref()'s checks: a refusal after the
 * delete fails the transaction); then rename_ref(). @same: set when the two
 * names are of one file, where nothing changes
 */
static int move_ref(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 from, struct wn_del *c, struct wn_del *t, u64 to,
		    const u8 *nname, u16 nunits, u64 time, bool *same)
{
	bool replaced = false;
	int ret;

	if (refs_wver_rf34(refs_wver_key(tx->pc->v)))
		return -REFS_EFSCORRUPTED;	/* no 0x40 rows on 3.4 */
	ret = refs_wpend_check_new(ns->pend, ns->upcase, false, to, nname,
				   nunits);
	if (ret)
		return ret;
	ret = entry_new(tx, ns, to, nname, nunits, t);
	if (!ret) {
		*same = same_file(&c->src, &t->src);
		if (*same)
			return 0;
		ret = move_ref_check(tx, ns, from, &c->src, to, nname, nunits);
		if (!ret)
			ret = replace_target(tx, ns, to, &t->src, time);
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
	const struct refs_wpolicy_feat *fp;
	const struct refs_wns_policy *pol;
	bool replaced = false, rp;
	int ret = refs_wns_policy_vbr(tx->pc->v, &pol);

	/*
	 * spec 051 FR-001: a reparse file moves where its record moves whole
	 * (3.4); encrypted files move on 3.14 (054 FR-002, F-WR-084)
	 */
	rp = !refs_wpolicy_feat_get(refs_wver_key(tx->pc->v), &fp) && fp->rp_file_move;
	if (!ret)
		ret = entry_gate(tx, from, c->src.val, c->src.vlen, false,
				 REFS_WGATE_F_EFS |
				 (rp ? REFS_WGATE_F_REPARSE |
				  REFS_WGATE_F_DEDUPTAG : 0));
	if (!ret)
		ret = fmove_rec_check(refs_wver_key(tx->pc->v), c->src.val,
				      c->src.vlen, rp);
	if (!ret)
		ret = move_fits(tx, from, &c->src, to, nname, nunits);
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
	ret = entry_new(tx, ns, to, nname, nunits, t);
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
			ret = replace_target(tx, ns, to, &t->src, time);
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
 * +0x58 of its standard information becomes 0 (dir_si_rewritten()). Under
 * another name (spec 060) the rows are those of the move with that name in
 * the two keys, and on 3.14 the folder gets the change time of a rename
 * (F-WR-145, rename_dir()).
 *
 * Return: 0; with the transaction untouched: -ENOENT, -EINVAL for a move
 * below itself or a bad name, -EBUSY for a pending name, -EOPNOTSUPP for
 * what is not supported yet (files: T022, T023; on 3.x a directory moved to a
 * name that exists); after the first change any error, with the transaction
 * failed.
 */
int refs_wns_move(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		  u64 from, const u8 *name, u16 units, u64 to,
		  const u8 *nname, u16 nunits, u64 time)
{
	struct wn_del *c, *t;
	struct wn_rename *r = NULL;
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	bool is_below, chtime, same = false;
	u32 rlen = 0;
	u16 nkl;
	u64 sub;
	int ret;

	if (!tx || !ns || !name || !nname)
		return -EINVAL;
	if (from == to)
		return refs_wns_rename(tx, ns, from, name, units, nname, nunits,
				       time);
	ret = refs_wname_check(nname, nunits);
	if (!ret && refs_wver_rf1x(wn_key(tx)))
		return v1x_move(tx, ns, from, name, units, to, nname, nunits,
				time);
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
		ret = move_ref(tx, ns, from, c, t, to, nname, nunits, time,
			       &same);
		goto out;
	}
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
	ret = entry_new(tx, ns, to, nname, nunits, t);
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
	ret = refs_wdir_name_key(REFS_WDIR_SUB_REF, nname, nunits,
				 wn_rename_nkey(r), &nkl);
	if (ret)
		goto out;
	/*
	 * A new name changes the folder's change time on 3.14, in its record
	 * and its reference row alike, as in rename_dir() (F-WR-113, F-WR-129,
	 * F-WR-145). A move alone does not: Windows' own volume after one has
	 * the old time in both places (F-WR-045 s6; Q-129)
	 */
	chtime = wn_key(tx) == 14 &&
		 (c->src.klen != nkl ||
		  memcmp(c->src.key, wn_rename_nkey(r), nkl));
	ret = dir_find(tx, ns, sub, okey, sizeof(okey), false,
		       wn_rename_drec(r));
	if (!ret)
		ret = entry_gate(tx, sub, wn_rename_drec(r)->val,
				 wn_rename_drec(r)->vlen, true, WN_GATE_REN);
	if (!ret)
		ret = dir_rec_renamed(tx, sub, to, r, nname, nunits,
				      chtime ? &time : NULL, &rlen);
	if (!ret && ns->usn) {
		struct refs_wusn_ent o, n;

		ret = usn_dir_ent(wn_key(tx), from, sub, c->src.key + 4,
				  (c->src.klen - 4) / 2, wn_rename_drec(r)->val,
				  wn_rename_drec(r)->vlen, time, &o);
		if (!ret)
			ret = usn_dir_ent(wn_key(tx), to, sub, nname, nunits,
					  wn_rename_rec(r), rlen, time, &n);
		if (!ret)
			ret = usn_rename(ns, &o, &n, NULL, wn_rename_rec(r),
					 rlen);
	}
	if (ret)
		goto out;
	if (chtime)
		refs_put_le64(c->src.val + WN_REF_TIMES + 16, time);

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
	if (!ret)
		ret = rec_slots(tx, ns, sub, sub, okey, sizeof(okey),
				wn_rename_rec(r), rlen);
	if (!ret)
		ret = edit_open(tx, ns, to, &c->ed);
	if (!ret)
		ret = refs_wtree_insert(&c->ed.wt, wn_rename_nkey(r), nkl,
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
	if (!ret && !same)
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
	bool back;	/* 3.14: @rec has the rows of @drec's leaf, which goes */
	/* the old name row's key when dir_rec31_apply() replaces the row */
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

static u8 *wn_rename_nkey(struct wn_rename *c)
{
	return c->nkey;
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
 * rows or more rows than WN_REC_ROWS is refused, a name whose row does not
 * fit with ENAMETOOLONG. A 3.14 record over a leaf (a junction from before an
 * upgrade, F-WR-138) takes its rows back, as every record Windows writes
 * there does when they fit (F-WR-129); one they do not fit is refused. On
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
	/* the record's start with the new standard information */
	u8 head[REFS_REC_IHDR_OFF];
	u8 *si = head + REFS_WREC_SI0;
	struct refs_row old;
	bool leaf, back;
	int ret = refs_wns_policy_vbr(v, &pol);

	if (ret)
		return ret;
	if (c->drec.vlen < ih + REFS_IHDR_SIZE || refs_le32(r) != ih ||
	    refs_le32(r + 0x0C) != pol->dir_schema)
		return -REFS_EFSCORRUPTED;
	/*
	 * 3.1/3.2 keep the rows in a leaf page (F-WR-087), later ones do with
	 * a long name: dir_rec31_apply()
	 */
	leaf = r[ih + REFS_IHDR_LEVEL_OFF] || refs_wver_rf31(refs_wver_key(v));
	back = leaf && refs_wver_key(v) == 14;
	if (leaf && !back && !refs_wver_rf31(refs_wver_key(v)) && !dir_two(v))
		return -EOPNOTSUPP;
	if (back) {
		ret = rec_root_clean(tx, sub, r, c->drec.vlen);
		if (ret)
			return ret;
	}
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
	memcpy(head, r, sizeof(head));
	if (chtime)
		refs_wrec_poke_si(wn_key(tx), head, REFS_WREC_F_CHTIME, *chtime);
	if (dir_si_zero58(tx))
		refs_wrec_poke_si(wn_key(tx), head, REFS_WREC_F_COUNTER, 0);
	if (refs_wrec_n38_word3(v)) {
		/* upgraded 3.4: the 0x38 row, times zero (F-WR-125 Q-107) */
		struct refs_wrec_n38 n38 = {
			.val_len = refs_wrec_n38_len(units),
			.word3 = refs_wrec_n38_word3(v) };

		ret = refs_wrec_name_row(refs_wver_key(v), parent, name, units, &n38,
					 &c->rows[0], c->rbuf, REFS_WREC_ROWBUF);
		if (ret)
			goto out;
	} else if (refs_wver_rf34(refs_wver_key(v))) {
		const struct refs_row *o = &rr->r[slot];
		struct refs_wrec_n38 n38 = {
			.val_len = refs_wrec_n38_len(units) };
		u8 *d;

		if (o->val_len < WN_N38_HDR + WN_N38_NLEN) {
			ret = -REFS_EFSCORRUPTED;
			goto out;
		}
		ret = refs_wrec_name_row(refs_wver_key(v), parent, name, units, &n38,
					 &c->rows[0], c->rbuf, REFS_WREC_ROWBUF);
		if (ret)
			goto out;
		/* the record's four times; +0x30 to +0x47 as the row had them */
		d = (u8 *)c->rows[0].val + WN_N38_HDR;
		memcpy(d + 0x10, si, 32);
		memcpy(d + 0x30, o->val + WN_N38_HDR + 0x30, WN_N38_NLEN - 0x30);
	} else {
		ret = refs_wrec_name_row(refs_wver_key(v), parent, name, units, NULL,
					 &c->rows[0], c->rbuf, REFS_WREC_ROWBUF);
		if (ret)
			goto out;
	}
	c->rows[0].flags = rr->r[slot].flags;
	old = rr->r[slot];
	if (!leaf || back) {
		rr->r[slot] = c->rows[0];
		/* 3.14: a quarter page less the row's key (F-WR-114 part 2) */
		ret = refs_wrec_build(v, sub, pol->dir_schema,
				      refs_le16(r + 0x16), si, rr->r, rr->n,
				      c->rec, sizeof(c->rec) -
				      REFS_WDIR_OWN_KEY_LEN, len);
		if (ret == -E2BIG && !dir_two(v))
			ret = back ? -EOPNOTSUPP : -ENAMETOOLONG;
		leaf = ret == -E2BIG;
		c->back = back && !ret;
	}
	if (leaf) {
		/*
		 * the record as it is with the new standard information; the
		 * name row is replaced in its leaf page once the operation
		 * changes the volume (dir_rec31_apply())
		 */
		ret = -EOPNOTSUPP;
		if (c->drec.vlen > sizeof(c->rec) ||
		    old.key_len > sizeof(c->r31key))
			goto out;
		memcpy(c->rec, r, c->drec.vlen);
		memcpy(c->rec + REFS_WREC_SI0, si, sizeof(head) - REFS_WREC_SI0);
		memcpy(c->r31key, old.key, old.key_len);
		c->r31klen = old.key_len;
		*len = c->drec.vlen;
		ret = 0;
	}
out:
	refs_free(rr->buf);
	refs_free(rr);
	return ret;
}

/*
 * 3.1/3.2 (F-WR-087), and 3.3 to 3.7 when the name is or was long
 * (dir_two()): the folder's own record keeps its rows in a leaf
 * page of its own table; dir_rec_renamed() left the record in @c->rec with
 * the new standard information and the new name row in @c->rows[0]: the
 * old row goes and the new one comes through the tree writer (the leaf
 * written again copy-on-write with the folder's table ID), @len gets the
 * new length. Called after the operation's first change; a record that
 * dir_rec_renamed() built whole is left as it is, its old leaf goes.
 */
static int dir_rec31_apply(struct refs_wtx *tx, u64 sub, struct wn_rename *c,
			   u32 *len)
{
	struct wn_redit ed[2] = {};
	u8 *out = NULL;
	u32 olen = 0;
	int ret;

	if (c->back)
		return drop_below(tx, sub, c->drec.val, c->drec.vlen);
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
	bool ch14 = refs_wver_key(tx->pc->v) == 14;
	u32 rlen;
	int ret;

	refs_wdir_own_key(okey);
	ret = dir_find(tx, ns, sub, okey, sizeof(okey), false,
		       &c->drec);
	if (!ret)
		ret = entry_gate(tx, sub, c->drec.val, c->drec.vlen, true,
				 WN_GATE_REN);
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

		ret = usn_dir_ent(wn_key(tx), dir_id, sub, c->src.key + 4,
				  (c->src.klen - 4) / 2, c->drec.val,
				  c->drec.vlen, time, &o);
		if (!ret)
			ret = usn_dir_ent(wn_key(tx), dir_id, sub, name, units,
					  c->rec, rlen, time, &n);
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
		       u16 units, u64 time, u16 nkl, bool checked)
{
	u32 ilen;
	int ret;

	ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
			 WN_GATE_REN);
	/*
	 * the file's 0x20 row must name it (F-NS-036, F-NS-042, Q-109);
	 * @checked: also before a target was replaced (rename_over_link())
	 */
	if (!ret)
		ret = id_row_check_ex(tx, ns, dir_id, &c->src, c->ikey, &c->idr,
				      !checked);
	if (ret)
		return ret;
	ret = refs_wdir_id_named(name, units, c->ival, &ilen);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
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
 * target's name, the target's 0x20 row goes and its data is freed. A name
 * given in another case than the target has takes its place in every row
 * (F-WR-144); the target's journal record has the old one.
 */
static int rename_over(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir_id, struct wn_rename *c, const u8 *name,
		       u16 units, u64 time, u16 nkl)
{
	bool respell = c->hit.klen != nkl || memcmp(c->hit.key, c->nkey, nkl);
	u64 number;
	u32 ilen;
	int ret;

	ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
			 WN_GATE_REN);
	if (!ret)
		ret = entry_gate(tx, dir_id, c->hit.val, c->hit.vlen, false,
				 WN_GATE_DEL);
	if (!ret)
		ret = id_row_check(tx, ns, dir_id, &c->src, c->ikey, &c->idr);
	if (!ret)
		ret = id_row_check(tx, ns, dir_id, &c->hit, c->tikey, &c->tidr);
	/* a replaced moved 3.4 file takes its form-1 row too (F-WR-114) */
	if (!ret)
		ret = fwd_find(tx, ns, dir_id, c->hit.val, c->hit.vlen, &c->fwd);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), c->hit.val, c->hit.vlen,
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
		ret = refs_wrec_patch_si(wn_key(tx), c->src.val, c->src.vlen,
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
	if (!ret && !respell)
		ret = refs_wtree_update(&c->ed.wt, c->hit.key, c->hit.klen,
					c->src.val, c->src.vlen, c->src.flags);
	else if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->hit.key, c->hit.klen);
	if (!ret)
		ret = refs_wtree_delete(&c->ed.wt, c->src.key, c->src.klen);
	if (!ret && respell)
		ret = refs_wtree_insert(&c->ed.wt, c->nkey, nkl, c->src.val,
					c->src.vlen, c->src.flags);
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

/*
 * The same where the file, the target or both are names of 0x40 records (3.7,
 * 3.14): the target's name goes as by a delete and its file keeps its other names,
 * then the file is renamed, as in a move to another folder (F-WR-124; F-WR-144:
 * the folder makes no difference). What could refuse the rename is asked first.
 */
static int rename_over_link(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			    u64 dir_id, struct wn_rename *c, const u8 *name,
			    u16 units, u64 time, u16 nkl)
{
	bool link = refs_le16(c->src.key + 2) != REFS_WDIR_SUB_RECORD;
	int ret;

	if (refs_wver_rf34(refs_wver_key(tx->pc->v)))
		return -REFS_EFSCORRUPTED;	/* no 0x40 rows on 3.4 */
	if (link) {
		ret = move_ref_check(tx, ns, dir_id, &c->src, dir_id, name,
				     units);
	} else {
		ret = entry_gate(tx, dir_id, c->src.val, c->src.vlen, false,
				 WN_GATE_REN);
		if (!ret)
			ret = id_row_check(tx, ns, dir_id, &c->src, c->ikey,
					   &c->idr);
		row_free(&c->idr);
	}
	if (!ret)
		ret = replace_target(tx, ns, dir_id, &c->hit, time);
	if (ret)
		return ret;
	ret = link ? rename_ref(tx, ns, dir_id, &c->src, dir_id, name, units,
				time) :
		     rename_file(tx, ns, dir_id, c, name, units, time, nkl,
				 true);
	return ret ? refs_wtx_fail(tx, ret) : 0;
}

/* A directory's row: it names no file (F-NS-010) */
static bool row_is_dir(const struct wn_row *r)
{
	return refs_le16(r->key + 2) != REFS_WDIR_SUB_RECORD &&
	       r->vlen >= 0x48 && !refs_le64(r->val);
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
	if (refs_wver_rf1x(wn_key(tx)))
		return refs_wname_check(name, units) ?:
		       v1x_move(tx, ns, dir_id, old, old_units, dir_id, name,
				units, time);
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
	ret = dir_find(tx, ns, dir_id, okey, sizeof(okey),
		       false, &c->own);
	if (!ret)
		ret = count_refused(tx, ns, dir_id);
	if (ret)
		goto out;
	if (c->own.vlen >= REFS_REC_IHDR_OFF)
		flags = refs_wrec_peek_si(wn_key(tx), c->own.val,
					  REFS_WREC_F_FLAGS);
	cs = pol->case_sensitive && (flags & REFS_WREC_FLAG_CASE);
	ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, old, old_units,
				 c->okey, &okl);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->nkey, &nkl);
	if (!ret)
		ret = name_find(tx, ns, dir_id, cs, c->okey, okl, &c->src, NULL);
	if (ret == -ENOTUNIQ)
		ret = -ENOENT;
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
	ret = name_new(tx, ns, dir_id, cs, c->nkey, nkl, &c->hit);
	if (!ret && (c->hit.klen != c->src.klen ||
		     memcmp(c->hit.key, c->src.key, c->src.klen))) {
		/* rename over an entry (T021): a file over a file */
		if (row_is_dir(&c->src))
			ret = -EOPNOTSUPP;
		else if (row_is_dir(&c->hit))
			ret = -EISDIR;
		else if (same_file(&c->src, &c->hit))
			goto free;
		else if (refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD &&
			 refs_le16(c->hit.key + 2) == REFS_WDIR_SUB_RECORD)
			ret = rename_over(tx, ns, dir_id, c, name, units, time,
					  nkl);
		else
			ret = rename_over_link(tx, ns, dir_id, c, name, units,
					       time, nkl);
		goto out;
	}
	if (ret && ret != -ENOENT)
		goto out;
	if (refs_le16(c->src.key + 2) == REFS_WDIR_SUB_RECORD)
		ret = rename_file(tx, ns, dir_id, c, name, units, time, nkl,
				  false);
	else if (c->src.vlen >= 0x48 && !refs_le64(c->src.val))
		ret = rename_dir(tx, ns, dir_id, c, name, units, time, nkl);
	else if (c->src.vlen >= 0x48 && !refs_wver_rf34(refs_wver_key(tx->pc->v)))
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
free:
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

/* ---- 1.x: names that go, change and move (spec 057 FR-029, F-V1X-053) ---- */

/* Where the name is in the value of a 0x20 row (F-V1X-053) */
#define V1X_ID_NAME	0x0C
/* A folder's row in its parent (F-V1X-046 (d)) and its record's schema */
#define V1X_REF_LEN	0x48
#define V1X_REF_ATTR	0x40
#define V1X_REF_TAG	0x44
#define V1X_ATTR_DIR	0x10
#define V1X_DIR_SCHEMA	0x110
#define V1X_N38_PARENT	0x0C	/* in the value of its 0x38 row */
/* An object's root page: index root 0xE8, 0x28 of it fixed (F-V1X-049) */
#define V1X_OBJ_TSA_LEN	0xC0

/* What a change does to a row of a folder; the deletes of a folder go first */
enum v1x_op {
	V1X_DEL,
	V1X_SET,
	V1X_ADD
};

struct v1x_rowop {
	u64 dir;
	enum v1x_op op;
	const u8 *key;
	const u8 *val;
	u32 vlen;
	u16 klen;
	u16 flags;
};

#define V1X_OPS		16

/* A folder whose parent-child row changes */
struct v1x_pc {
	u64 child;
	u64 from;		/* its parent until now, 0 for a new folder */
	u64 to;			/* and from now on, 0 for one that goes */
};

/* All rows of one change, gathered before the first of them changes */
struct v1x_ops {
	struct v1x_rowop o[V1X_OPS];
	u32 n;
	int err;
	u64 gone;		/* a folder whose object goes */
	u64 made;		/* or comes */
	struct v1x_pc pc[2];	/* one folder can take the name of another */
	u32 npc;
	u64 paged;		/* a folder whose record's rows are in pages */
};

/* A folder whose times change: its own record and its row in its parent */
struct v1x_touch {
	struct wn_row own;
	struct wn_ptimes up;
};

/* A file with one name, and the rows that lead from its file ID to it */
struct v1x_file {
	struct wn_row row;	/* its name row */
	struct wn_row idr;	/* the 0x20 row beside it */
	struct wn_row far;	/* the first folder's 0x20 row when it moved */
	struct wn_row hrec;	/* and that folder's own record */
	u64 dir;		/* the folder it is in */
	u64 home;		/* the first folder and the number there: */
	u64 number;		/* its identity, and the key of both 0x20 rows */
	u8 ikey[REFS_WDIR_ID_KEY_LEN];
};

/* A rename, move or unlink; off the stack */
struct v1x_names {
	struct v1x_ops ops;
	struct v1x_file src;
	struct v1x_file hit;	/* what has the new name already */
	struct v1x_touch t[2];
	struct wn_edit ed;
	struct wn_row drec;	/* a folder's own record */
	u8 rec[REFS_W1X_REC_LEN];	/* and what it becomes */
	struct refs_row name;	/* its row with the new name, in @nbuf */
	u8 nbuf[REFS_WREC_ROWBUF];
	u8 key[REFS_WDIR_NAME_KEY_MAX];
	u8 nkey[REFS_WDIR_NAME_KEY_MAX];
	u8 ival[REFS_WDIR_NAMED_MAX];
	u8 fwd[REFS_WDIR_FWD_LEN];
};

static void v1x_file_free(struct v1x_file *f)
{
	row_free(&f->row);
	row_free(&f->idr);
	row_free(&f->far);
	row_free(&f->hrec);
}

static void v1x_names_free(struct v1x_names *c)
{
	u32 i;

	if (!c)
		return;
	v1x_file_free(&c->src);
	v1x_file_free(&c->hit);
	row_free(&c->drec);
	for (i = 0; i < ARRAY_SIZE(c->t); i++) {
		row_free(&c->t[i].own);
		row_free(&c->t[i].up.ref);
	}
	refs_free(c);
}

static void v1x_op_add(struct v1x_ops *s, u64 dir, enum v1x_op op,
		       const u8 *key, u16 klen, const u8 *val, u32 vlen,
		       u16 flags)
{
	if (s->n == V1X_OPS) {
		s->err = -EINVAL;
		return;
	}
	s->o[s->n++] = (struct v1x_rowop){
		.dir = dir, .op = op, .key = key, .klen = klen, .val = val,
		.vlen = vlen, .flags = flags };
}

static void v1x_op_del(struct v1x_ops *s, u64 dir, const struct wn_row *r)
{
	v1x_op_add(s, dir, V1X_DEL, r->key, r->klen, NULL, 0, 0);
}

/*
 * How the row of the new name @key comes into @to where @hit has the name: with
 * its stored case the row is replaced, in another case that row goes and the name
 * comes as given (F-WR-144)
 */
static enum v1x_op v1x_op_over(struct v1x_ops *s, u64 to,
			       const struct wn_row *hit, const u8 *key, u16 klen)
{
	if (hit->klen == klen && !memcmp(hit->key + 4, key + 4, klen - 4))
		return V1X_SET;
	v1x_op_del(s, to, hit);
	return V1X_ADD;
}

static void v1x_op_set(struct v1x_ops *s, u64 dir, const struct wn_row *r)
{
	v1x_op_add(s, dir, V1X_SET, r->key, r->klen, r->val, r->vlen, r->flags);
}

/* Folder @child changes its parent (struct v1x_pc) */
static void v1x_op_pc(struct v1x_ops *s, u64 child, u64 from, u64 to)
{
	if (s->npc == ARRAY_SIZE(s->pc)) {
		s->err = -EINVAL;
		return;
	}
	s->pc[s->npc++] = (struct v1x_pc){ .child = child, .from = from,
					   .to = to };
}

/* Is op @i the first one of its folder */
static bool v1x_op_first(const struct v1x_ops *s, u32 i)
{
	u32 k;

	for (k = 0; k < i; k++)
		if (s->o[k].dir == s->o[i].dir)
			return false;
	return true;
}

/*
 * The parent-child rows below folder @dir, which goes and has no names: each
 * is that of a removed folder that is still needed. It stays as it is, and so
 * does the 0x38 row that names @dir (F-V1X-053).
 */
static int v1x_pc_kept(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 dir)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 child = 0;
	int ret;

	refs_wdir_own_key(okey);
	do {
		struct wn_row own = {};

		ret = refs_pc_next(tx, dir, child, &child);
		if (ret || !child)
			return ret;
		ret = dir_find(tx, ns, child, okey, sizeof(okey), false, &own);
		if (!ret && (own.vlen < REFS_REC_IHDR_OFF ||
			     refs_wrec_peek_si(wn_key(tx), own.val,
					       REFS_WREC_F_FLAGS) != 1))
			ret = -REFS_EFSCORRUPTED;
		row_free(&own);
	} while (!ret);
	return ret == -ENOENT ? -REFS_EFSCORRUPTED : ret;
}

/*
 * The parent-child rows of @s: those there and room for them, before the
 * first change. 1.1 has none.
 */
static int v1x_pc_room(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       const struct v1x_ops *s)
{
	int idx = refs_wtx_role(tx, REFS_ROOT_PARENT_CHILD), ret = 0;
	struct refs_wtx_tbl tbl;
	u32 i, paths = 0, new = 0;
	bool has;

	if (!s->npc || !refs_wns_pc_1x(wn_key(tx)))
		return 0;
	for (i = 0; i < s->npc && !ret; i++) {
		const struct v1x_pc *pc = &s->pc[i];

		if (pc->from) {
			ret = refs_pc_has(tx, pc->from, pc->child, &has);
			if (!ret && !has)
				ret = -REFS_EFSCORRUPTED;
			paths += 2;
		}
		if (!ret && pc->to) {
			ret = refs_pc_has(tx, pc->to, pc->child, &has);
			if (!ret && has)
				ret = -REFS_EFSCORRUPTED;
			new++;
		}
	}
	if (!ret && s->gone)
		ret = v1x_pc_kept(tx, ns, s->gone);
	if (!ret)
		ret = refs_wtx_tbl(tx, idx, &tbl);
	if (!ret)
		ret = v1x_room(tx, &tbl, refs_wtx_root(tx, idx), paths, new);
	return ret;
}

/*
 * Can every folder take its rows: before the first change (FR-021).
 * @objs: rows of the object table that change besides the folders' own
 */
static int v1x_ops_room(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			const struct v1x_ops *s, u32 objs)
{
	int idx = refs_wtx_role(tx, REFS_ROOT_OBJECT), ret = s->err;
	struct refs_wtx_tbl tbl;
	u32 i, k;

	for (i = 0; i < s->n && !ret; i++) {
		u32 paths = 0, new = 0;

		if (!v1x_op_first(s, i))
			continue;
		objs++;
		/* a delete can take the page beside its own along */
		for (k = i; k < s->n; k++)
			if (s->o[k].dir == s->o[i].dir) {
				paths += s->o[k].op == V1X_DEL ? 2 : 1;
				new += s->o[k].op == V1X_ADD;
			}
		ret = v1x_dir_room(tx, ns, s->o[i].dir, paths, new);
	}
	/* that page can split; those of a new folder are in its first cluster */
	if (!ret && s->paged && s->paged != s->made) {
		ret = v1x_dir_room(tx, ns, s->paged, 1, 2);
		objs++;
	}
	if (!ret)
		ret = refs_wtx_tbl(tx, idx, &tbl);
	if (!ret)
		ret = v1x_room(tx, &tbl, refs_wtx_root(tx, idx),
			       objs + (s->gone ? 2 : 0), !!s->made);
	return ret ? ret : v1x_pc_room(tx, ns, s);
}

/* The changes of @s, folder after folder; an error fails the transaction */
static int v1x_ops_run(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       const struct v1x_ops *s, struct wn_edit *ed)
{
	u32 i, k, npc = refs_wns_pc_1x(wn_key(tx)) ? s->npc : 0;
	int ret = 0, op;

	if (s->gone)
		ret = refs_wobj_remove(tx, s->gone);
	for (i = 0; i < npc && !ret; i++) {
		if (s->pc[i].from)
			ret = refs_pc_remove(tx, s->pc[i].from, s->pc[i].child);
		if (!ret && s->pc[i].to)
			ret = refs_pc_add(tx, s->pc[i].to, s->pc[i].child);
	}
	for (i = 0; i < s->n && !ret; i++) {
		if (!v1x_op_first(s, i))
			continue;
		ret = edit_open(tx, ns, s->o[i].dir, ed);
		if (ret)
			break;
		for (op = V1X_DEL; op <= V1X_ADD && !ret; op++) {
			for (k = i; k < s->n && !ret; k++) {
				const struct v1x_rowop *o = &s->o[k];

				if (o->dir != s->o[i].dir || (int)o->op != op)
					continue;
				if (op == V1X_DEL)
					ret = refs_wtree_delete(&ed->wt, o->key,
								o->klen);
				else if (op == V1X_SET)
					ret = refs_wtree_update(&ed->wt, o->key,
								o->klen, o->val,
								o->vlen, o->flags);
				else
					ret = refs_wtree_insert(&ed->wt, o->key,
								o->klen, o->val,
								o->vlen, o->flags);
			}
		}
		if (ret)
			refs_wtree_close(&ed->wt);
		else
			ret = edit_close(ed);
	}
	return ret ? refs_wtx_fail(tx, ret) : 0;
}

/* Folder @dir changes at @time: its rows into @s (FR-035) */
static int v1x_touch(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir, u64 time, struct v1x_touch *t, struct v1x_ops *s)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u64 parent;
	int ret = v1x_obj_ok(tx, dir);

	refs_wdir_own_key(okey);
	if (!ret)
		ret = dir_find(tx, ns, dir, okey, sizeof(okey), false, &t->own);
	if (!ret)
		ret = v1x_gate(tx, dir, t->own.val, t->own.vlen, true,
			       REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = v1x_ref_row(tx, ns, dir, &t->own, time, &t->up, &parent);
	if (!ret)
		ret = v1x_own_touch(tx, &t->own, time, 0);
	if (ret)
		return ret;
	v1x_op_set(s, dir, &t->own);
	if (parent != dir)
		v1x_op_set(s, parent, &t->up.ref);
	return 0;
}

/*
 * The row that leads from the first folder of @f to the folder it is in now,
 * always straight (F-V1X-053)
 */
static int v1x_file_far(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			struct v1x_file *f)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	int ret = v1x_obj_ok(tx, f->home);

	refs_wdir_own_key(okey);
	if (!ret)
		ret = dir_find(tx, ns, f->home, okey, sizeof(okey), false,
			       &f->hrec);
	if (!ret)
		ret = v1x_gate(tx, f->home, f->hrec.val, f->hrec.vlen, true,
			       REFS_WGATE_F_REPARSE);
	if (!ret)
		ret = dir_find(tx, ns, f->home, f->ikey, sizeof(f->ikey), false,
			       &f->far);
	if (!ret && (f->far.vlen != REFS_WDIR_FWD_LEN ||
		     refs_le64(f->far.val) != REFS_WDIR_FWD_MOVED ||
		     refs_le64(f->far.val + 8) != f->dir))
		ret = -REFS_EFSCORRUPTED;
	return ret;
}

/*
 * The identity and the 0x20 rows of the file of row @f->row in @f->dir; one
 * whose rows do not lead to it is damage
 */
static int v1x_file_load(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 struct v1x_file *f)
{
	const struct wn_row *r = &f->row;
	u8 vkey = wn_key(tx);
	u32 nb = r->klen - 4;
	int ret;

	ret = refs_wrec_get_si(vkey, r->val, r->vlen, REFS_WREC_F_HOME, &f->home);
	if (!ret)
		ret = refs_wrec_get_si(vkey, r->val, r->vlen, REFS_WREC_F_NUMBER,
				       &f->number);
	if (!ret && (!f->home || !f->number))
		ret = -REFS_EFSCORRUPTED;
	if (ret)
		return ret;
	refs_wdir_id_key_1x(f->home, f->number, f->ikey);
	ret = dir_find(tx, ns, f->dir, f->ikey, sizeof(f->ikey), false, &f->idr);
	if (!ret && (f->idr.vlen < V1X_ID_NAME + nb || refs_le64(f->idr.val) ||
		     refs_le16(f->idr.val + 8) != V1X_ID_NAME ||
		     refs_le16(f->idr.val + 10) != nb ||
		     memcmp(f->idr.val + V1X_ID_NAME, r->key + 4, nb)))
		ret = -REFS_EFSCORRUPTED;
	if (!ret && f->home != f->dir)
		ret = v1x_file_far(tx, ns, f);
	return ret == -ENOENT ? -REFS_EFSCORRUPTED : ret;
}

/*
 * The clusters of file @f go back, those of its data and those its pages lie
 * in; before the first change, the caller undoes them after an error
 */
static int v1x_file_drop(struct refs_wtx *tx, const struct v1x_file *f)
{
	struct refs_w1x_alloc *al = tx->al_ctx;
	const struct wn_row *r = &f->row;
	struct refs_wtx_own *own;
	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_tree t = {};
	struct wn_row tab = {};
	u32 i;
	int ret;

	ret = refs_wext_geom_get(tx->pc->v, &g);
	if (ret)
		return ret;
	refs_wext_init(&m, &g);
	ret = refs_wtx_own_file(tx, f->dir, r->key, r->klen, r->val, r->vlen,
				&own);
	if (!ret)
		ret = rec_find_type(tx, f->dir, r->val, r->vlen, 0x80, &tab);
	if (ret == -ENOENT)
		ret = -REFS_EFSCORRUPTED;	/* F-V1X-017 */
	t.pc = tx->pc;
	t.cmap = tx->cmap;
	t.table_id = f->dir;
	t.emb = tab.val;
	t.emb_len = tab.vlen;
	if (!ret)
		ret = refs_tree_iter(&t, data_ext_row, &m, NULL);
	for (i = 0; i < m.n && !ret; i++)
		if (m.r[i].vlcn)
			ret = refs_w1x_data_free(al, m.r[i].vlcn, m.r[i].n);
	if (!ret) {
		ret = refs_w1x_own_drop(&own->rows, al);
		/* also after an error: its rows are not the record's any more */
		refs_wtx_own_forget(tx, own);
	}
	al->damaged |= ret == -EROFS;
	row_free(&tab);
	refs_wext_free(&m);
	return ret;
}

/* Rows of a folder besides its own record, up to 2 */
static int v1x_two_rows(void *ctx, const struct refs_row *row)
{
	u32 *n = ctx;

	if (row->key_len < 2 || refs_le16(row->key) != REFS_WDIR_KEY_OWN)
		++*n;
	return *n == 2 ? REFS_ITER_STOP : 0;
}

/*
 * Every cluster of folder @dir with root page @root goes back; they hold all
 * its pages, also those of its record
 */
static int v1x_dir_drop(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 dir, const struct refs_pageref *root)
{
	struct refs_wtx_own *own;
	struct refs_wtx_tbl tbl;
	int ret;

	dir_tbl(&tbl, tx, dir, ns->upcase);
	ret = refs_wtx_own_table(tx, &tbl, root, &own);
	if (!ret && own->changed)
		ret = -EAGAIN;
	if (!ret) {
		ret = refs_w1x_own_drop(&own->rows, tx->al_ctx);
		refs_wtx_own_forget(tx, own);
	}
	return ret;
}

/*
 * File @f, deleted or replaced: its 0x20 rows into @s. A removed folder that
 * is only there for them goes with the last one, then its clusters are given
 * back here; the caller undoes that after an error.
 */
static int v1x_file_unnamed(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			    const struct v1x_file *f, struct v1x_ops *s)
{
	struct refs_pageref root;
	struct wn_row n38 = {};
	struct refs_object o;
	struct refs_tree t;
	u32 rows = 0;
	int ret;

	v1x_op_del(s, f->dir, &f->idr);
	if (f->home == f->dir)
		return 0;
	if (refs_wrec_peek_si(wn_key(tx), f->hrec.val, REFS_WREC_F_FLAGS)) {
		ret = dir_root(tx, f->home, &root);
		if (!ret)
			ret = base_dir(tx, ns, f->home, &o, &t);
		/* changed in this transaction: the caller commits first */
		if (!ret && root.lcn[0] != o.root.lcn[0])
			ret = -EAGAIN;
		if (!ret)
			ret = refs_tree_iter(&t, v1x_two_rows, &rows, NULL);
		if (ret < 0)
			return ret;
	}
	if (rows != 1) {
		v1x_op_del(s, f->home, &f->far);
		return 0;
	}
	ret = rec_find_type(tx, f->home, f->hrec.val, f->hrec.vlen, 0x38, &n38);
	if (ret == -ENOENT || (!ret && n38.vlen < V1X_N38_PARENT + 8))
		ret = -REFS_EFSCORRUPTED;
	if (!ret) {
		s->gone = f->home;
		v1x_op_pc(s, f->home, refs_le64(n38.val + V1X_N38_PARENT), 0);
		ret = v1x_dir_drop(tx, ns, f->home, &root);
	}
	row_free(&n38);
	return ret;
}

/* "File delete | Close" for the file of row @r; its record goes (F-WR-032) */
static int v1x_usn_gone(const struct refs_wns_ctx *ns, u64 dir_id,
			const struct wn_row *r, u64 time)
{
	struct refs_wusn_ent ent;
	int ret;

	if (!ns->usn)
		return 0;
	ret = usn_ent(ns->usn->vkey, dir_id, r->key + 4, (r->klen - 4) / 2,
		      r->val, r->vlen, time, &ent);
	return ret ? ret : refs_wusn_unlink(ns->usn, ns->usn_open_delete ?
					    REFS_WUSN_UL_OPEN :
					    REFS_WUSN_UL_LAST, &ent, NULL);
}

/* The same for folder @sub of reference row @ref with the record @own */
static int v1x_usn_rmdir(const struct refs_wns_ctx *ns, u64 dir_id, u64 sub,
			 const struct wn_row *ref, const struct wn_row *own,
			 u64 time)
{
	struct refs_wusn_ent ent;
	int ret;

	if (!ns->usn)
		return 0;
	ret = usn_dir_ent(ns->usn->vkey, dir_id, sub, ref->key + 4,
			  (ref->klen - 4) / 2, own->val, own->vlen, time, &ent);
	return ret ? ret : refs_wusn_unlink(ns->usn, REFS_WUSN_UL_LAST, &ent,
					    NULL);
}

/* unlink on 1.x, with the rules and the answers of wns_unlink() */
static int v1x_unlink(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, const u8 *name, u16 units, u64 time)
{
	struct v1x_names *c;
	u32 mark;
	u16 kl;
	int ret;

	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	mark = refs_w1x_alloc_mark(tx->al_ctx);
	c->src.dir = dir_id;
	ret = v1x_obj_ok(tx, dir_id);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->key, &kl);
	if (!ret)
		ret = name_find(tx, ns, dir_id, false, c->key, kl, &c->src.row,
				NULL);
	if (!ret && refs_le16(c->src.row.key + 2) != REFS_WDIR_SUB_RECORD)
		ret = -EISDIR;
	if (!ret)
		ret = v1x_pages_done(tx, dir_id, &c->src.row);
	if (!ret)
		ret = v1x_gate(tx, dir_id, c->src.row.val, c->src.row.vlen,
			       false, WN_GATE_DEL);
	if (!ret)
		ret = v1x_file_load(tx, ns, &c->src);
	if (ret)
		goto out;
	v1x_op_del(&c->ops, dir_id, &c->src.row);
	ret = v1x_file_unnamed(tx, ns, &c->src, &c->ops);
	if (!ret)
		ret = v1x_touch(tx, ns, dir_id, time, &c->t[0], &c->ops);
	if (!ret)
		ret = v1x_file_drop(tx, &c->src);
	if (!ret)
		ret = v1x_ops_room(tx, ns, &c->ops, 0);
	if (!ret && !ns->check_only)
		ret = v1x_usn_gone(ns, dir_id, &c->src.row, time);
	if (ret || ns->check_only) {
		refs_w1x_alloc_undo(tx->al_ctx, mark);
		goto out;
	}
	ret = v1x_ops_run(tx, ns, &c->ops, &c->ed);
out:
	v1x_names_free(c);
	return ret == -ENOTUNIQ ? -ENOENT : ret;
}

/* The folder of reference row @ref: its ID and its own record into @own */
static int v1x_sub(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		   const struct wn_row *ref, struct wn_row *own, u64 *sub)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	int ret;

	if (ref->vlen != V1X_REF_LEN)
		return -REFS_EFSCORRUPTED;
	*sub = refs_le64(ref->val);
	refs_wdir_own_key(okey);
	ret = v1x_obj_ok(tx, *sub);
	if (!ret)
		ret = dir_find(tx, ns, *sub, okey, sizeof(okey), false, own);
	if (ret == -ENOENT)
		ret = -REFS_EFSCORRUPTED;
	return ret ? ret : v1x_gate(tx, *sub, own->val, own->vlen, true,
				    WN_GATE_DEL);
}

/*
 * Has folder @sub no names on the volume, and is that what the transaction
 * has: the caller commits first when it has changed. @kept: files that moved
 * out still need it.
 */
static int v1x_empty(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 sub, struct refs_pageref *root, bool *kept)
{
	struct wn_count cnt = { .fwd1 = true };
	struct refs_object o;
	struct refs_tree t;
	int ret = dir_root(tx, sub, root);

	if (!ret)
		ret = base_dir(tx, ns, sub, &o, &t);
	if (!ret && root->lcn[0] != o.root.lcn[0])
		ret = -EAGAIN;
	if (!ret)
		ret = refs_tree_iter(&t, count_cb, &cnt, NULL);
	if (ret < 0)
		return ret;
	if (cnt.names)
		return -ENOTEMPTY;
	*kept = cnt.moved;
	return cnt.other ? -EOPNOTSUPP : 0;
}

/*
 * The folder of row @ref in @parent, removed or replaced: what becomes of its
 * object into @s, its own record into @own; the row in @parent is the
 * caller's. Its clusters are given back here, the caller undoes that after an
 * error.
 */
static int v1x_dir_unnamed(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			   u64 parent, const struct wn_row *ref,
			   struct wn_row *own, struct v1x_ops *s)
{
	struct refs_pageref root;
	bool kept;
	u64 sub;
	int ret = v1x_sub(tx, ns, ref, own, &sub);

	if (!ret)
		ret = v1x_empty(tx, ns, sub, &root, &kept);
	/* only one without a name has the mark */
	if (!ret && refs_wrec_peek_si(wn_key(tx), own->val, REFS_WREC_F_FLAGS))
		ret = -REFS_EFSCORRUPTED;
	if (ret)
		return ret;
	if (kept) {
		/*
		 * files that moved out still have its ID in theirs: the object
		 * stays until the last of them goes (F-V1X-053)
		 */
		v1x_op_set(s, sub, own);
		return refs_wrec_patch_si(wn_key(tx), own->val, own->vlen,
					  REFS_WREC_F_FLAGS, 1);
	}
	s->gone = sub;
	v1x_op_pc(s, sub, parent, 0);
	return v1x_dir_drop(tx, ns, sub, &root);
}

/* rmdir on 1.x, with the rules and the answers of refs_wns_rmdir() */
static int v1x_rmdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir_id, const u8 *name, u16 units, u64 time)
{
	struct v1x_names *c;
	u32 mark;
	u16 kl;
	int ret;

	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	mark = refs_w1x_alloc_mark(tx->al_ctx);
	ret = v1x_obj_ok(tx, dir_id);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->key, &kl);
	if (!ret)
		ret = name_find(tx, ns, dir_id, false, c->key, kl, &c->src.row,
				NULL);
	if (!ret && refs_le16(c->src.row.key + 2) != REFS_WDIR_SUB_REF)
		ret = -ENOTDIR;
	if (ret)
		goto out;
	v1x_op_del(&c->ops, dir_id, &c->src.row);
	ret = v1x_dir_unnamed(tx, ns, dir_id, &c->src.row, &c->drec, &c->ops);
	if (!ret)
		ret = v1x_touch(tx, ns, dir_id, time, &c->t[0], &c->ops);
	if (!ret)
		ret = v1x_ops_room(tx, ns, &c->ops, 0);
	if (!ret)
		ret = v1x_usn_rmdir(ns, dir_id, refs_le64(c->src.row.val),
				    &c->src.row, &c->drec, time);
	if (ret) {
		refs_w1x_alloc_undo(tx->al_ctx, mark);
		goto out;
	}
	ret = v1x_ops_run(tx, ns, &c->ops, &c->ed);
out:
	v1x_names_free(c);
	return ret == -ENOTUNIQ ? -ENOENT : ret;
}

/*
 * The record of folder @sub (@c->drec) with a new 0x38 row into @c->rec: the
 * new name and parent, and what the reference row @ref has now (F-V1X-060)
 */
static int v1x_dir_named(struct refs_wtx *tx, u64 sub, u64 parent,
			 struct v1x_names *c, const u8 *name, u16 units,
			 const u8 *ref)
{
	struct refs_wbulk w = { .v = tx->pc->v, .table_id = sub,
				.schema = V1X_DIR_SCHEMA };
	const struct wn_row *r = &c->drec;
	struct refs_tree t = { .pc = tx->pc, .cmap = tx->cmap,
			       .table_id = sub, .emb = r->val,
			       .emb_len = r->vlen };
	struct rec_rows *rr;
	u32 i, slot = 0, found = 0, len;
	int ret;

	if (r->vlen != REFS_W1X_REC_LEN ||
	    refs_le32(r->val) != REFS_REC_IHDR_OFF ||
	    refs_le32(r->val + 0x0C) != V1X_DIR_SCHEMA)
		return -REFS_EFSCORRUPTED;
	ret = refs_w1x_rec_name(tx->pc->v, parent, name, units,
				ref + WN_REF_TIMES,
				refs_le32(ref + V1X_REF_ATTR),
				refs_le32(ref + V1X_REF_TAG), &c->name, c->nbuf,
				sizeof(c->nbuf));
	if (ret)
		return ret;
	memcpy(c->rec, r->val, sizeof(c->rec));
	/* its rows are in pages, and stay there (FR-018) */
	if (r->val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF]) {
		if (r->val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF] > 1 ||
		    refs_le32(r->val + REFS_REC_IHDR_OFF +
			      REFS_IHDR_ROW_COUNT_OFF) > V1X_REC_LEAVES) {
			refs_log_ratelimited(REFS_LOG_WARN,
					     "not supported yet: a 1.x record with too many pages (OQ-30)");
			return -EFBIG;
		}
		c->ops.paged = sub;
		return 0;
	}
	rr = refs_zalloc(sizeof(*rr));
	if (!rr)
		return -ENOMEM;
	rr->cap = r->vlen;
	rr->buf = refs_alloc(rr->cap);
	ret = rr->buf ? refs_tree_iter(&t, rec_rows_cb, rr, NULL) : -ENOMEM;
	if (rr->err)
		ret = rr->err;
	for (i = 0; !ret && i < rr->n; i++)
		if (rec_row_type(&rr->r[i]) == 0x38) {
			slot = i;
			found++;
		}
	if (!ret && found != 1)
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		rr->r[slot] = c->name;
	w.tsa = r->val + REFS_WREC_SI0;
	w.tsa_len = REFS_REC_IHDR_OFF - REFS_WREC_SI0;
	if (!ret)
		ret = refs_wbulk_embedded(&w, rr->r, rr->n, c->rec,
					  sizeof(c->rec), &len);
	/* a long name: the rows go into a page (FR-018) */
	if (ret == -E2BIG || ret == -ENOSPC) {
		memcpy(c->rec, r->val, sizeof(c->rec));
		c->ops.paged = sub;
		ret = 0;
	}
	refs_free(rr->buf);
	refs_free(rr);
	return ret;
}

/*
 * The record @c->rec of folder @sub gets the name row @c->name and has its
 * rows in pages of the folder's own table. After the first change, an error
 * fails the transaction
 */
static int v1x_dir_paged(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 sub, struct v1x_names *c, u16 flags)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct refs_wtx_own *own = NULL;
	struct wn_row old = {};
	struct wn_redit ed[2] = {};
	struct refs_pageref root;
	struct refs_wtx_tbl tbl;
	int ret = dir_root(tx, sub, &root);

	dir_tbl(&tbl, tx, sub, ns->upcase);
	if (!ret)
		ret = refs_wtx_own_table(tx, &tbl, &root, &own);
	if (!ret)
		ret = rec_find_type(tx, sub, c->rec, sizeof(c->rec), 0x38, &old);
	/* the key has the length of the row; the `$I30` row stays beside it */
	ed[0].row = (struct refs_row){ .key = old.key, .key_len = old.klen };
	ed[1].row = c->name;
	if (!ret)
		ret = v1x_rec_edit(tx, ns, sub, c->rec, sizeof(c->rec), own, ed,
				   2, NULL);
	refs_wdir_own_key(okey);
	if (!ret)
		ret = edit_open(tx, ns, sub, &c->ed);
	if (!ret) {
		ret = refs_wtree_update(&c->ed.wt, okey, sizeof(okey), c->rec,
					sizeof(c->rec), flags);
		ret = ret ? ret : edit_close(&c->ed);
	}
	if (!ret)
		ret = v1x_move_slots(tx, ns, sub, okey, sizeof(okey), c->rec,
				     sizeof(c->rec));
	row_free(&old);
	return ret ? refs_wtx_fail(tx, ret) : 0;
}

/* Is folder @sub @dir itself or above it: -EINVAL, a folder into itself */
static int v1x_below(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     u64 dir, u64 sub)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	u32 depth;
	int ret = 0;

	refs_wdir_own_key(okey);
	for (depth = 0; depth < 4096; depth++) {
		struct wn_row own = {}, n38 = {};

		if (dir == sub)
			return -EINVAL;
		if (dir == REFS_NS_ROOT)
			return 0;
		ret = dir_find(tx, ns, dir, okey, sizeof(okey), false, &own);
		if (!ret)
			ret = rec_find_type(tx, dir, own.val, own.vlen, 0x38,
					    &n38);
		if (!ret && n38.vlen < V1X_N38_PARENT + 8)
			ret = -REFS_EFSCORRUPTED;
		if (!ret)
			dir = refs_le64(n38.val + V1X_N38_PARENT);
		row_free(&own);
		row_free(&n38);
		if (ret)
			return ret == -ENOENT ? -REFS_EFSCORRUPTED : ret;
	}
	return -ELOOP;
}

/*
 * The rows of folder @c->src for its new name @c->nkey in @to; @over: the
 * folder @c->hit had that name, and goes as by rmdir
 */
static int v1x_dir_ops(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		       u64 to, struct v1x_names *c, u16 nkl, bool over)
{
	struct wn_row *ref = &c->src.row;
	u64 sub, from = c->src.dir;
	enum v1x_op op = V1X_ADD;
	int ret = v1x_sub(tx, ns, ref, &c->drec, &sub);

	if (!ret && from != to)
		ret = v1x_below(tx, ns, to, sub);
	if (ret)
		return ret;
	/* the plain directory bit, which a new folder does not have yet */
	refs_put_le32(ref->val + V1X_REF_ATTR,
		      refs_le32(ref->val + V1X_REF_ATTR) | V1X_ATTR_DIR);
	ret = v1x_dir_named(tx, sub, to, c, c->nkey + 4, (nkl - 4) / 2,
			    ref->val);
	if (ret)
		return ret;
	refs_put_le16(c->nkey + 2, REFS_WDIR_SUB_REF);
	v1x_op_del(&c->ops, from, ref);
	if (over)
		op = v1x_op_over(&c->ops, to, &c->hit.row, c->nkey, nkl);
	v1x_op_add(&c->ops, to, op, c->nkey, nkl,
		   ref->val, ref->vlen, ref->flags);
	if (!c->ops.paged)
		v1x_op_add(&c->ops, sub, V1X_SET, c->drec.key, c->drec.klen,
			   c->rec, sizeof(c->rec), c->drec.flags);
	if (from != to)
		v1x_op_pc(&c->ops, sub, from, to);
	return over ? v1x_dir_unnamed(tx, ns, to, &c->hit.row, &c->hit.hrec,
				      &c->ops) : 0;
}

/*
 * Who has the name @c->nkey in @dir_id now, into @c->hit: -ENOENT for nobody
 * and for what is renamed itself (another case of its name). A file may be
 * replaced when it is not open, a folder by a folder when it is empty, which
 * v1x_dir_ops() finds out.
 */
static int v1x_target(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		      u64 dir_id, struct v1x_names *c, u16 nkl)
{
	struct wn_row *h = &c->hit.row;
	bool dir;
	int ret;

	ret = refs_wpend_check_new(ns->pend, ns->upcase, false, dir_id,
				   c->nkey + 4, (nkl - 4) / 2);
	if (!ret)
		ret = name_new(tx, ns, dir_id, false, c->nkey, nkl, h);
	if (ret)
		return ret;
	c->hit.dir = dir_id;
	if (dir_id == c->src.dir && h->klen == c->src.row.klen &&
	    !memcmp(h->key, c->src.row.key, h->klen)) {
		row_free(h);
		return -ENOENT;
	}
	dir = refs_le16(c->src.row.key + 2) != REFS_WDIR_SUB_RECORD;
	if (dir != (refs_le16(h->key + 2) != REFS_WDIR_SUB_RECORD))
		return dir ? -ENOTDIR : -EISDIR;
	if (dir)
		return 0;
	ret = v1x_pages_done(tx, dir_id, h);
	if (!ret)
		ret = v1x_gate(tx, dir_id, h->val, h->vlen, false, WN_GATE_DEL);
	if (!ret)
		ret = v1x_file_load(tx, ns, &c->hit);
	if (!ret && ns->is_open &&
	    ns->is_open(ns->open_ctx, c->hit.home, c->hit.number))
		ret = -EBUSY;
	return ret;
}

/* ---- 1.x: the pages of a file, and its move ---- */

/* The record's row that holds the stream table of its data (F-V1X-017) */
static bool v1x_is_table(const u8 *key, u16 klen)
{
	const struct refs_row r = { .key = key, .key_len = klen };

	return rec_row_type(&r) == 0x80;
}

/*
 * The references in the index root @val, at @base in the value of row @key of
 * page @page of @table, get the digests of their pages at the commit; also
 * those in the stream table of a record @val
 */
static int v1x_emb_slots(struct refs_wtx *tx, u64 table,
			 const struct refs_pageref *page, const u8 *key,
			 u16 klen, u32 base, const u8 *val, u32 len)
{
	struct refs_page *pg = refs_zalloc(sizeof(*pg));
	u32 i;
	int ret;

	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, val, len, table, REFS_PAGE_V1X);
	for (i = 0; !ret && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_row row;
		u32 at;

		refs_page_row(pg, i, &row);
		at = base + (u32)(row.val - val);
		if (!pg->level) {
			if (pg->schema == REFS_SCHEMA_REC_V1X &&
			    v1x_is_table(row.key, row.key_len))
				ret = v1x_emb_slots(tx, table, page, key, klen,
						    at, row.val, row.val_len);
			continue;
		}
		ret = refs_wtx_ref_get(tx, row.val, &ref);
		if (!ret)
			ret = refs_wtx_slot(tx, table, page, key, klen, at, &ref,
					    false);
	}
	refs_page_put(pg);
	return ret;
}

/* The moved record @rec is row @key of @to now: its slots */
static int v1x_move_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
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
	dir_tbl(&tbl, tx, to, ns->upcase);
	steps = refs_zalloc(REFS_MAX_DEPTH * sizeof(*steps));
	if (!steps)
		return -ENOMEM;
	ret = refs_wtx_path(tx, &tbl, &root, key, klen, steps, REFS_MAX_DEPTH,
			    &depth, &found);
	if (!ret && !found)
		ret = -EIO;
	if (!ret)
		ret = v1x_emb_slots(tx, to, &steps[depth - 1].ref, key, klen, 0,
				    rec, len);
	refs_free(steps);
	return ret;
}

/*
 * The stream table in the pages of a record at and below @ref, as far as they
 * were written: its page gets its digest there at the commit
 */
static int v1x_table_slots(struct refs_wtx *tx, u64 table,
			   const struct refs_pageref *ref, u32 depth)
{
	const struct refs_wnode *dn = refs_wtx_peek(tx, table, ref);
	u32 i;
	int ret = 0;

	if (!dn)
		return 0;
	if (depth >= REFS_MAX_DEPTH)
		return -REFS_EFSCORRUPTED;
	for (i = 0; !ret && i < dn->nrows; i++) {
		const struct refs_wrow *r = &dn->rows[i];
		struct refs_pageref sub;

		if (!dn->level) {
			if (v1x_is_table(r->key, r->key_len))
				ret = v1x_emb_slots(tx, table, ref, r->key,
						    r->key_len, 0, r->val,
						    r->val_len);
			continue;
		}
		ret = refs_wtx_ref_get(tx, r->val, &sub);
		if (!ret)
			ret = v1x_table_slots(tx, table, &sub, depth + 1);
	}
	return ret;
}

/* The digests of the pages of file @r of @dir_id that this change wrote */
static int v1x_rec_slots(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			 u64 dir_id, const struct wn_row *r)
{
	struct refs_page *pg;
	u32 i;
	int ret = v1x_move_slots(tx, ns, dir_id, r->key, r->klen, r->val,
				 r->vlen);

	if (ret || !v1x_rec_level(r))
		return ret;
	pg = refs_zalloc(sizeof(*pg));
	if (!pg)
		return -ENOMEM;
	ret = refs_node_embedded(pg, r->val, r->vlen, dir_id, REFS_PAGE_V1X);
	for (i = 0; !ret && i < pg->nrows; i++) {
		struct refs_pageref ref;
		struct refs_row row;

		refs_page_row(pg, i, &row);
		ret = refs_wtx_ref_get(tx, row.val, &ref);
		if (!ret)
			ret = v1x_table_slots(tx, dir_id, &ref, 0);
	}
	refs_page_put(pg);
	return ret;
}

/*
 * The rows of file @c->src for its new name @c->nkey in @to, by the table of
 * F-V1X-053; @over: the file @c->hit had that name. The name row is written
 * without the flag a create gives it.
 */
static int v1x_file_ops(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			u64 to, struct v1x_names *c, u16 nkl, bool over,
			u64 time)
{
	struct v1x_file *f = &c->src;
	struct wn_row there = {};
	enum v1x_op op = V1X_SET;
	u32 ilen;
	int ret;

	ret = refs_wdir_id_named(c->nkey + 4, (nkl - 4) / 2, c->ival, &ilen);
	if (!ret)
		ret = refs_wrec_patch_si(wn_key(tx), f->row.val, f->row.vlen,
					 REFS_WREC_F_CHTIME, time);
	if (ret)
		return ret;
	v1x_op_del(&c->ops, f->dir, &f->row);
	if (f->dir != to) {
		refs_wdir_id_fwd(REFS_WDIR_FWD_MOVED, to, 0, c->fwd);
		if (f->home != f->dir)
			v1x_op_del(&c->ops, f->dir, &f->idr);
		/* straight from the first folder to the new one, or home again */
		if (f->home != to) {
			v1x_op_add(&c->ops, f->home, V1X_SET, f->ikey,
				   sizeof(f->ikey), c->fwd, sizeof(c->fwd), 0);
			op = V1X_ADD;
			ret = dir_find(tx, ns, to, f->ikey, sizeof(f->ikey),
				       false, &there);
			row_free(&there);
			if (ret != -ENOENT)
				return ret ? ret : -REFS_EFSCORRUPTED;
		}
	}
	v1x_op_add(&c->ops, to, op, f->ikey, sizeof(f->ikey), c->ival, ilen, 0);
	op = over ? v1x_op_over(&c->ops, to, &c->hit.row, c->nkey, nkl) :
		    V1X_ADD;
	v1x_op_add(&c->ops, to, op, c->nkey, nkl, f->row.val, f->row.vlen, 0);
	ret = over ? v1x_file_unnamed(tx, ns, &c->hit, &c->ops) : 0;
	if (!ret && over)
		ret = v1x_file_drop(tx, &c->hit);
	if (ret)
		return ret;
	/*
	 * its pages stay as they are, with the ID of the folder they were
	 * written in (F-V1X-045 (a)); the next change opens its clusters in
	 * the new folder: here nothing of them changed (v1x_pages_done())
	 */
	refs_wtx_own_forget(tx, refs_wtx_own_find(tx, f->dir, f->row.key,
						  f->row.klen));
	return 0;
}

/*
 * The records of folder @c->src that gets the name @name in @to; its new
 * record @c->rec takes the USN (usn_rename()). @over: first that of the empty
 * folder @c->hit, which goes as by rmdir.
 */
static int v1x_usn_move_dir(const struct refs_wns_ctx *ns, u64 to,
			    struct v1x_names *c, const u8 *name, u16 units,
			    bool over, u64 time)
{
	const struct wn_row *ref = &c->src.row, *hit = &c->hit.row;
	struct refs_wusn_ent o, n, t;
	u64 sub;
	int ret;

	if (!ns->usn)
		return 0;
	sub = refs_le64(ref->val);
	ret = usn_dir_ent(ns->usn->vkey, c->src.dir, sub, ref->key + 4,
			  (ref->klen - 4) / 2, c->rec, sizeof(c->rec), time, &o);
	if (!ret)
		ret = usn_dir_ent(ns->usn->vkey, to, sub, name, units, c->rec,
				  sizeof(c->rec), time, &n);
	if (!ret && over)
		ret = usn_dir_ent(ns->usn->vkey, to, refs_le64(hit->val),
				  hit->key + 4, (hit->klen - 4) / 2,
				  c->hit.hrec.val, c->hit.hrec.vlen, time, &t);
	return ret ? ret : usn_rename(ns, &o, &n, over ? &t : NULL, c->rec,
				      sizeof(c->rec));
}

/*
 * rename and move on 1.x, with the rules and the answers of
 * refs_wns_rename() and refs_wns_move()
 */
static int v1x_move(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		    u64 from, const u8 *name, u16 units, u64 to,
		    const u8 *nname, u16 nunits, u64 time)
{
	struct v1x_names *c;
	bool over, dir;
	u16 kl, nkl;
	u32 mark;
	int ret;

	/* names Server 2012 R2 may not open (FR-034) */
	if (!refs_wns_new_name_1x(wn_key(tx)) &&
	    refs_wname_lower_pair(nname, nunits))
		return -EINVAL;
	c = refs_zalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;
	mark = refs_w1x_alloc_mark(tx->al_ctx);
	c->src.dir = from;
	ret = v1x_obj_ok(tx, from);
	if (!ret && from != to)
		ret = v1x_obj_ok(tx, to);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->key, &kl);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, nname, nunits,
					 c->nkey, &nkl);
	if (!ret)
		ret = name_find(tx, ns, from, false, c->key, kl, &c->src.row,
				NULL);
	if (ret == -ENOTUNIQ)
		ret = -ENOENT;
	/* the same name: nothing to do */
	if (ret || (from == to && c->src.row.klen == nkl &&
		    !memcmp(c->src.row.key + 4, nname, 2U * nunits)))
		goto out;
	ret = v1x_pages_done(tx, from, &c->src.row);
	if (ret)
		goto out;
	ret = v1x_target(tx, ns, to, c, nkl);
	over = !ret;
	if (ret && ret != -ENOENT)
		goto out;
	dir = refs_le16(c->src.row.key + 2) != REFS_WDIR_SUB_RECORD;
	ret = dir ? v1x_dir_ops(tx, ns, to, c, nkl, over) :
	      v1x_gate(tx, from, c->src.row.val, c->src.row.vlen, false,
		       WN_GATE_DEL);
	if (!ret && !dir)
		ret = v1x_file_load(tx, ns, &c->src);
	if (!ret && !dir)
		ret = v1x_file_ops(tx, ns, to, c, nkl, over, time);
	if (!ret)
		ret = v1x_touch(tx, ns, from, time, &c->t[0], &c->ops);
	if (!ret && from != to)
		ret = v1x_touch(tx, ns, to, time, &c->t[1], &c->ops);
	if (!ret)
		ret = v1x_ops_room(tx, ns, &c->ops, 0);
	if (!ret)
		ret = dir ? v1x_usn_move_dir(ns, to, c, nname, nunits, over,
					     time) :
		      usn_rename_file(ns, from, &c->src.row, to, nname, nunits,
				      over ? &c->hit.row : NULL, time);
	if (ret) {
		refs_w1x_alloc_undo(tx->al_ctx, mark);
		goto out;
	}
	ret = v1x_ops_run(tx, ns, &c->ops, &c->ed);
	if (!ret && c->ops.paged)
		ret = v1x_dir_paged(tx, ns, c->ops.paged, c, c->drec.flags);
out:
	v1x_names_free(c);
	return ret;
}

/* Off the stack: a new folder */
struct v1x_new_dir {
	struct v1x_names n;
	struct refs_wrec_new in;
	struct refs_wnode page;
	struct refs_wobjrow orow;
	struct wn_edit sed;
	struct wn_sdrow sd;
	u8 ref[V1X_REF_LEN];
};

/* Its table, one root page with its record, and its object table row */
static int v1x_mkdir_table(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
			   struct v1x_new_dir *d, u64 id)
{
	u8 okey[REFS_WDIR_OWN_KEY_LEN];
	struct refs_pageref root;
	int ret;

	refs_wdir_own_key(okey);
	ret = refs_wnode_init(&d->page, tx->pc->v, id, REFS_SCHEMA_DIRECTORY, 0,
			      true, NULL, V1X_OBJ_TSA_LEN, dir_cmp(tx),
			      ns->upcase);
	if (!ret)
		ret = refs_wnode_add(&d->page, okey, sizeof(okey), d->n.rec,
				     sizeof(d->n.rec),
				     REFS_V1X_ROW_FLAG_EMBEDDED);
	d->page.tree_rows = 1;
	/* below a folder with integrity the new one has it too (FR-041) */
	if (d->in.parent_attr & REFS_WREC_ATTR_INTEGRITY)
		d->page.root16 = REFS_V1X_INTEGRITY_CRC64;
	/* a new table: its page gets the first block of a cluster of its own */
	if (!ret)
		ret = refs_wtx_put(tx, &d->page, NULL, &root);
	refs_wnode_release(&d->page);
	if (ret)
		return ret;
	d->orow.id = id;
	d->orow.root = root;
	d->orow.has_payload = true;
	d->orow.payload = 1;		/* its next file number */
	ret = refs_wobj_add(tx, &d->orow, 0);
	return ret ? ret : refs_wobj_set_root(tx, id, &root);
}

/*
 * A name that the record has no room for: the record gets a short one, and
 * the row with the real one when it has pages (v1x_dir_paged())
 */
static int v1x_mkdir_long(struct refs_wtx *tx, struct v1x_new_dir *d, u64 id)
{
	struct v1x_names *c = &d->n;
	u16 units = d->in.name_units;
	u8 times[32];
	u32 i, len;
	int ret;

	d->in.name_units = 1;
	ret = refs_w1x_rec_dir(tx->pc->v, &d->in, c->rec, sizeof(c->rec), &len);
	d->in.name_units = units;
	for (i = 0; i < 4; i++)
		refs_put_le64(times + 8 * i, d->in.time);
	if (!ret)
		ret = refs_w1x_rec_name(tx->pc->v, d->in.parent, d->in.name,
					units, times,
					refs_wrec_inherit(d->in.parent_attr, true) |
					REFS_WREC_ATTR_DIR_FORM, 0, &c->name,
					c->nbuf, sizeof(c->nbuf));
	c->ops.paged = id;
	return ret;
}

/* mkdir on 1.x, with the rules and the answers of wns_mkdir() */
static int v1x_mkdir(struct refs_wtx *tx, const struct refs_wns_ctx *ns,
		     struct refs_wids *ids, u64 dir_id, const u8 *name,
		     u16 units, u64 time, u64 *new_id)
{
	struct v1x_new_dir *d;
	struct v1x_names *c;
	struct wn_row *own;
	u64 attr, id;
	u32 len, i;
	u16 nkl;
	int ret;

	/* names Server 2012 R2 may not open (FR-034) */
	if (!refs_wns_new_name_1x(wn_key(tx)) && refs_wname_lower_pair(name, units))
		return -EINVAL;
	d = refs_zalloc(sizeof(*d));
	if (!d)
		return -ENOMEM;
	c = &d->n;
	own = &c->t[0].own;
	ret = v1x_touch(tx, ns, dir_id, time, &c->t[0], &c->ops);
	if (!ret)
		ret = v1x_gate(tx, dir_id, own->val, own->vlen, true, 0);
	if (!ret)
		ret = refs_wrec_get_si(wn_key(tx), own->val, own->vlen,
				       REFS_WREC_F_ATTR, &attr);
	if (!ret)
		ret = v1x_sums_new(tx, ns, dir_id, attr);
	if (!ret)
		ret = refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, units,
					 c->nkey, &nkl);
	if (!ret)
		ret = refs_wpend_check_new(ns->pend, ns->upcase, false, dir_id,
					   name, units);
	if (ret)
		goto out;
	ret = name_new(tx, ns, dir_id, false, c->nkey, nkl, &c->hit.row);
	if (ret != -ENOENT) {
		ret = ret ?: -EEXIST;
		goto out;
	}
	ret = v1x_sd_new(tx, ns, dir_id, own, true, &d->in.sd_hash,
			 &d->in.sd_index, &d->sd);
	if (!ret)
		ret = refs_wids_next_dir(ids, &id);
	if (ret)
		goto out;
	d->in.holder = id;
	d->in.parent = dir_id;
	d->in.time = time;
	d->in.parent_attr = (u32)attr;
	d->in.name = name;
	d->in.name_units = units;
	ret = refs_w1x_rec_dir(tx->pc->v, &d->in, c->rec, sizeof(c->rec), &len);
	if (ret == -E2BIG)
		ret = v1x_mkdir_long(tx, d, id);
	/* the reference row in the parent (F-V1X-046 (d)) */
	refs_put_le64(d->ref, id);
	for (i = 0; i < 4; i++)
		refs_put_le64(d->ref + WN_REF_TIMES + 8 * i, time);
	refs_put_le32(d->ref + V1X_REF_ATTR,
		      refs_wrec_inherit((u32)attr, true) |
		      REFS_WREC_ATTR_DIR_FORM);
	refs_put_le16(c->nkey + 2, REFS_WDIR_SUB_REF);
	v1x_op_add(&c->ops, dir_id, V1X_ADD, c->nkey, nkl, d->ref,
		   sizeof(d->ref), 0);
	c->ops.made = id;
	v1x_op_pc(&c->ops, id, 0, dir_id);
	if (!ret)
		ret = v1x_name_room(tx);
	/* object 0x530's row changes with a new descriptor */
	if (!ret)
		ret = v1x_ops_room(tx, ns, &c->ops, d->sd.vlen ? 1 : 0);
	if (!ret && ns->usn) {
		struct refs_wusn_ent ent;

		ret = usn_dir_ent(wn_key(tx), dir_id, id, name, units, c->rec,
				  sizeof(c->rec), time, &ent);
		if (!ret)
			ret = usn_rec_op(ns, &ent, c->rec, sizeof(c->rec),
					 REFS_USN_FILE_CREATE);
	}
	if (ret)
		goto out;

	/* from here on an error fails the transaction */
	ret = sd_add(tx, ns, &d->sd, &d->sed);
	if (!ret)
		ret = v1x_mkdir_table(tx, ns, d, id);
	if (ret)
		ret = refs_wtx_fail(tx, ret);
	else
		ret = v1x_ops_run(tx, ns, &c->ops, &c->ed);
	if (!ret && c->ops.paged)
		ret = v1x_dir_paged(tx, ns, id, c, REFS_V1X_ROW_FLAG_EMBEDDED);
	if (!ret)
		*new_id = id;
out:
	row_free(&c->hit.row);
	row_free(&c->t[0].own);
	row_free(&c->t[0].up.ref);
	refs_free(d);
	return ret;
}
