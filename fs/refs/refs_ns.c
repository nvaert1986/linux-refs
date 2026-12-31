// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ns.c - directories and their entries (spec 004 FR-010 to FR-013,
 * FR-030, FR-050, FR-051). A directory is an object whose table has schema
 * 0x130 (F-OBJ-024); its rows start with a 16-bit key type (F-NS-002 to
 * F-NS-005). Only key type 0x30 rows are entries; metadata always comes
 * from records, not from the copies in references (F-NS-018).
 */
#include "refs_ckpt.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_stream.h"
#include "refs_upcase.h"
#include "refs_util.h"
#include "refs_wver.h"

#define KEY_OWN		0x10	/* F-NS-002 */
#define KEY_FILENO	0x20	/* F-NS-004 */
#define KEY_NAME	0x30	/* F-NS-003 */
#define KEY_LINK	0x40	/* F-NS-005 */
#define NAME_FILE	1	/* F-NS-008 */
#define NAME_REF	2	/* F-NS-009 */
#define REF_LEN		72	/* F-NS-017: 3.4 and 3.7 */
#define REF_LEN_314	84	/* F-NS-017: 3.10 and 3.14, 12 bytes more */
#define REF_FILENO	0x00	/* F-NS-010 */
#define REF_DIR		0x08	/* F-NS-011 */
#define REF_TAG		0x44	/* F-NS-016, F-V1X-036 */
#define REF_V1X_DIR	0x00	/* F-V1X-015: the object ID on 1.x */
#define LINK_KEY_LEN	24	/* F-NS-005 */
#define NAME_KEY_MAX	(4 + 2 * REFS_NS_NAME_MAX)
#define CASE_SENSITIVE	0x2	/* F-NS-024: standard information +0x24 */

static void put_le64(u8 *p, u64 v)
{
	int i;

	for (i = 0; i < 8; i++)
		p[i] = v >> (8 * i);
}

static int ns_bad(u64 dir, const char *what)
{
	refs_err_ratelimited("directory 0x%llx: %s", (unsigned long long)dir,
			     what);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_ns_open() - prepare a namespace on an open volume
 * @vol: the volume; must stay open until refs_ns_close()
 * @out: the namespace
 *
 * Loads the upcase table (F-NS-023) and checks that the root directory
 * (F-OBJ-022) is a directory.
 *
 * Return: 0 or a negative errno.
 */
int refs_ns_open(struct refs_volume *vol, struct refs_ns **out)
{
	struct refs_ns *ns = refs_zalloc(sizeof(*ns));
	struct refs_record r;
	int ret;

	if (!ns)
		return -ENOMEM;
	ns->vol = vol;
	ret = refs_upcase_load(vol, &ns->upcase);
	if (!ret)
		ret = refs_ns_stat_dir(ns, REFS_NS_ROOT, &r);
	if (ret) {
		refs_ns_close(ns);
		return ret;
	}
	*out = ns;
	return 0;
}

/**
 * refs_ns_close() - release a namespace (not its volume)
 * @ns: the namespace, or NULL
 */
void refs_ns_close(struct refs_ns *ns)
{
	if (!ns)
		return;
	refs_upcase_free(ns->upcase);
	refs_free(ns);
}

/*
 * Key type of a directory row for comparisons. Every key has a 16-bit key
 * type; 0x20 and 0x40 keys hold the file number at +0x08 (F-NS-026); name
 * keys (0x30) are the type, the sub-type and UTF-16 units, also in the
 * shortened separators of inner nodes (F-BTREE-061). -EOPNOTSUPP for
 * another type still sets @type: inner-node separators can carry one that
 * no row has (0x31 between the last name and the next leaf).
 */
static int dirkey_type(const u8 *k, u16 len, u16 *type)
{
	if (len < 4 || len % 2)
		return -REFS_EFSCORRUPTED;
	*type = refs_le16(k);
	switch (*type) {
	case KEY_OWN:
	case KEY_NAME:
		return 0;
	case KEY_FILENO:
	case KEY_LINK:
		return len < 16 ? -REFS_EFSCORRUPTED : 0;
	}
	return -EOPNOTSUPP;
}

static int dirkey_cmp(const u16 *map, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, bool raw_ties, int *res)
{
	u16 ta, tb, na, nb, n, i;
	int aerr, berr;

	aerr = dirkey_type(a, alen, &ta);
	berr = dirkey_type(b, blen, &tb);
	if (aerr && aerr != -EOPNOTSUPP)
		return aerr;
	if (berr && berr != -EOPNOTSUPP)
		return berr;
	/* key type first, as a 16-bit number (F-NS-025) */
	if (ta != tb) {
		*res = ta < tb ? -1 : 1;
		return 0;
	}
	if (aerr)
		return aerr;
	if (ta == KEY_OWN) {
		*res = 0;
		return 0;
	}
	/* 0x20 and 0x40: by file number only (F-NS-026) */
	if (ta != KEY_NAME) {
		u64 fa = refs_le64(a + 8), fb = refs_le64(b + 8);

		*res = fa < fb ? -1 : fa > fb;
		return 0;
	}
	/*
	 * Names: upcased units, unsigned, the first difference decides, a
	 * prefix sorts first; the sub-type takes no part (F-NS-027). Names
	 * equal after upcasing: raw units, unsigned (F-NS-028).
	 */
	na = (alen - 4) / 2;
	nb = (blen - 4) / 2;
	n = na < nb ? na : nb;
	a += 4;
	b += 4;
	for (i = 0; i < n; i++) {
		u16 ua = map[refs_le16(a + 2 * i)], ub = map[refs_le16(b + 2 * i)];

		if (ua != ub) {
			*res = ua < ub ? -1 : 1;
			return 0;
		}
	}
	if (na != nb) {
		*res = na < nb ? -1 : 1;
		return 0;
	}
	*res = 0;
	for (i = 0; raw_ties && i < n; i++) {
		u16 ra = refs_le16(a + 2 * i), rb = refs_le16(b + 2 * i);

		if (ra != rb) {
			*res = ra < rb ? -1 : 1;
			break;
		}
	}
	return 0;
}

/*
 * ReFS 1.x (spec 016 T005, F-V1X-035): every key is the 16-bit row type,
 * then the rest from +0x04 compared as a name: upcased 16-bit units, the
 * first difference decides, a prefix sorts first, then (@raw_ties) the
 * raw units. Keys whose u16 at +0x02 has bit 15 set (the 0x20 file-ID
 * rows, 0x8000) are compared from +0x04 as a binary blob instead:
 * consecutive little-endian u32 words, unsigned, then the remaining bytes
 * one by one, then the shorter key first (F-V1X-043).
 */
static int dirkey_cmp_v1x(const u16 *map, const u8 *a, u16 alen, const u8 *b,
			  u16 blen, bool raw_ties, int *res)
{
	u16 ta, tb, na, nb, n, i;

	if (alen < 4 || alen % 2 || blen < 4 || blen % 2)
		return -REFS_EFSCORRUPTED;
	ta = refs_le16(a);
	tb = refs_le16(b);
	if (ta != tb) {
		*res = ta < tb ? -1 : 1;
		return 0;
	}
	if ((refs_le16(a + 2) | refs_le16(b + 2)) & 0x8000) {
		u16 la = alen - 4, lb = blen - 4, m = la < lb ? la : lb;

		a += 4;
		b += 4;
		for (i = 0; i + 4 <= m; i += 4) {
			u32 wa = refs_le32(a + i), wb = refs_le32(b + i);

			if (wa != wb) {
				*res = wa < wb ? -1 : 1;
				return 0;
			}
		}
		for (; i < m; i++) {
			if (a[i] != b[i]) {
				*res = a[i] < b[i] ? -1 : 1;
				return 0;
			}
		}
		*res = la < lb ? -1 : la > lb;
		return 0;
	}
	na = (alen - 4) / 2;
	nb = (blen - 4) / 2;
	n = na < nb ? na : nb;
	a += 4;
	b += 4;
	for (i = 0; i < n; i++) {
		u16 ua = map[refs_le16(a + 2 * i)], ub = map[refs_le16(b + 2 * i)];

		if (ua != ub) {
			*res = ua < ub ? -1 : 1;
			return 0;
		}
	}
	if (na != nb) {
		*res = na < nb ? -1 : 1;
		return 0;
	}
	*res = 0;
	for (i = 0; raw_ties && i < n; i++) {
		u16 ra = refs_le16(a + 2 * i), rb = refs_le16(b + 2 * i);

		if (ra != rb) {
			*res = ra < rb ? -1 : 1;
			break;
		}
	}
	return 0;
}

/* refs_ns_key_cmp() and refs_ns_key_cmp_nocase() for 1.x directories */
static int key_cmp_v1x(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		       u16 blen, int *res)
{
	return dirkey_cmp_v1x(ctx, a, alen, b, blen, true, res);
}

static int key_cmp_v1x_nocase(const void *ctx, const u8 *a, u16 alen,
			      const u8 *b, u16 blen, int *res)
{
	return dirkey_cmp_v1x(ctx, a, alen, b, blen, false, res);
}

/**
 * refs_ns_key_cmp() - the key order of directory tables (F-NS-025 to
 *	F-NS-028)
 * @ctx: the volume's upcase table (REFS_UPCASE_ENTRIES units)
 * @a: first key
 * @alen: its length
 * @b: second key
 * @blen: its length
 * @res: set to <0, 0 or >0
 *
 * Return: 0, -REFS_EFSCORRUPTED for a key without the form of its key
 * type, -EOPNOTSUPP for two keys of one unknown key type (keys of
 * different types order by type alone).
 */
int refs_ns_key_cmp(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		    u16 blen, int *res)
{
	return dirkey_cmp(ctx, a, alen, b, blen, true, res);
}

/**
 * refs_ns_key_cmp_nocase() - as refs_ns_key_cmp(), but names equal after
 *	upcasing compare equal: the search of a case-insensitive lookup
 *	(F-NS-028)
 * @ctx: the volume's upcase table
 * @a: first key
 * @alen: its length
 * @b: second key
 * @blen: its length
 * @res: set to <0, 0 or >0
 *
 * Return: as refs_ns_key_cmp().
 */
int refs_ns_key_cmp_nocase(const void *ctx, const u8 *a, u16 alen,
			   const u8 *b, u16 blen, int *res)
{
	return dirkey_cmp(ctx, a, alen, b, blen, false, res);
}

/**
 * refs_ns_cmp_of() - the key order of a version's directory tables
 * @vkey: version key (refs_wver_key())
 * @nocase: names equal after upcasing compare equal (a search)
 *
 * 1.x has its own order (F-V1X-043): the 0x20 rows compare as u32 words,
 * not as numbers. The reader and the writer take their comparator from
 * here, so that a table is edited in the order it is checked (spec 057
 * FR-015). The context is the volume's upcase table for all.
 *
 * Return: the comparator.
 */
refs_key_cmp refs_ns_cmp_of(u8 vkey, bool nocase)
{
	/* the key alone: the writer's tables are not in a read-only build */
	if (vkey & REFS_WVER_1X)
		return nocase ? key_cmp_v1x_nocase : key_cmp_v1x;
	return nocase ? refs_ns_key_cmp_nocase : refs_ns_key_cmp;
}

/* The directory's table, checked to be a directory (FR-010) */
static int dir_tree(struct refs_ns *ns, u64 dir_id, struct refs_object *o,
		    struct refs_tree *t)
{
	u32 schema;
	int ret;

	ret = refs_obj_lookup(ns->vol, dir_id, o);
	if (!ret)
		ret = refs_obj_schema(ns->vol, o, &schema);
	if (ret)
		return ret;
	if (schema != REFS_SCHEMA_DIRECTORY) {
		refs_err_ratelimited("object 0x%llx is not a directory (schema 0x%x)",
				     (unsigned long long)dir_id, schema);
		return -ENOTDIR;
	}
	memset(t, 0, sizeof(*t));
	t->pc = &ns->vol->pc;
	t->cmap = &ns->vol->cmap;
	t->root = &o->root;
	t->table_id = dir_id;
	/* order checks always */
	t->cmp = refs_ns_cmp_of(refs_wver_key(&ns->vol->vbr), false);
	t->cmp_ctx = ns->upcase;
	/* 1.x: real block numbers, no containers (F-V1X-004) */
	if (ns->vol->vbr.v1x)
		t->cmap = NULL;
	return 0;
}

/**
 * refs_ns_row_entry() - parse a key type 0x30 row of a directory
 * @row: the row
 * @dir_id: the directory's object ID
 * @e: result; @e->rec is filled for sub-type 1 (the record is the value)
 *
 * Key: u16 0x30, u16 sub-type 1 or 2, the name in UTF-16LE with 1 to 255
 * code units (F-NS-003, F-NS-038). Sub-type 1: the value is the file record
 * (F-NS-008), whose file number gives the file ID with @dir_id (F-NS-020).
 * Sub-type 2: a reference of 72 or 84 bytes (F-NS-010 to F-NS-017); file
 * number 0 names a subdirectory, otherwise a hard-linked file (F-NS-019).
 *
 * Return: 0, -EOPNOTSUPP for another sub-type, -REFS_EFSCORRUPTED for a
 * damaged key or reference. A damaged record of a sub-type 1 row is not an
 * error here: it is reported in @e->rec_err.
 */
int refs_ns_row_entry(const struct refs_row *row, u64 dir_id,
		      struct refs_entry *e)
{
	return refs_ns_row_entry_ex(row, dir_id, false, e);
}

/**
 * refs_ns_row_entry_ex() - refs_ns_row_entry() for 3.x or ReFS 1.x
 * @row: the row
 * @dir_id: the directory it belongs to
 * @v1x: a 1.x directory (spec 016 T005): file records are 1.x records,
 *	and a reference (72 bytes) holds the subdirectory's object ID at
 *	+0x00 with +0x08 zero; there are no hard links on 1.x (F-V1X-015,
 *	F-V1X-022, F-V1X-036)
 * @e: result
 *
 * Return: as refs_ns_row_entry().
 */
int refs_ns_row_entry_ex(const struct refs_row *row, u64 dir_id, bool v1x,
			 struct refs_entry *e)
{
	u16 sub;

	memset(e, 0, sizeof(*e));
	if (row->key_len < 6 || row->key_len % 2 ||
	    refs_le16(row->key) != KEY_NAME)
		return ns_bad(dir_id, "name key");
	sub = refs_le16(row->key + 2);
	e->subtype = sub;
	e->name = row->key + 4;
	e->name_len = (row->key_len - 4) / 2;
	/* at most 255 code units (F-NS-038); callers copy names by it */
	if (e->name_len > REFS_NS_NAME_MAX)
		return ns_bad(dir_id, "name longer than 255 code units");

	if (sub == NAME_FILE) {
		e->dir_id = dir_id;
		e->rec_err = refs_record_parse_ex(row->val, row->val_len,
						  REFS_REC_FILE, v1x, &e->rec);
		if (!e->rec_err)
			e->file_number = e->rec.file_number;
		/*
		 * 0 is a directory's number (files count from 1 or 2 in the
		 * write-side facts of 2.0; no lab file has 0): refused, as such
		 * a file would take its folder's
		 * identity in refs-fuse and the dcache (review finding 21)
		 */
		if (!e->rec_err && !e->file_number)
			e->rec_err = ns_bad(dir_id, "file record with file number 0");
		return 0;
	}
	if (sub != NAME_REF)
		return -EOPNOTSUPP;
	if (v1x) {
		if (row->val_len != REF_LEN)
			return ns_bad(dir_id, "reference size");
		if (refs_le64(row->val + REF_DIR))
			return ns_bad(dir_id, "1.x reference with a file number");
		e->dir_id = refs_le64(row->val + REF_V1X_DIR);
		e->ref_reparse_tag = refs_le32(row->val + REF_TAG);
		e->is_dir = true;
		if (!e->dir_id)
			return ns_bad(dir_id, "reference without directory");
		e->rec_err = -ENODATA;	/* resolved by the caller (FR-050) */
		return 0;
	}
	if (row->val_len != REF_LEN && row->val_len != REF_LEN_314)
		return ns_bad(dir_id, "reference size");
	/*
	 * The twelve bytes after 0x48 of the 84-byte form hold the EA size of
	 * a subdirectory with EAs, zero otherwise; Windows copies them
	 * unchecked, so they are not checked here either (F-NS-017, Q-038)
	 */
	e->file_number = refs_le64(row->val + REF_FILENO);
	e->dir_id = refs_le64(row->val + REF_DIR);
	e->ref_reparse_tag = refs_le32(row->val + REF_TAG);
	e->is_dir = !e->file_number;
	if (!e->dir_id)
		return ns_bad(dir_id, "reference without directory");
	e->rec_err = -ENODATA;	/* resolved by the caller (FR-050) */
	return 0;
}

/**
 * refs_entry_id() - the identity of an entry: the file ID Windows reports
 * @e: the entry
 * @id: result
 *
 * A file whose record holds an original file ID (F-REC-023: +0x60 and
 * +0x68 both not 0, only in files moved on 3.4) is identified by it, as
 * Windows does, in the key space of moved files: on a 3.4 volume that
 * Server 2025 upgraded, a moved file keeps its original number at +0x58,
 * which another file of its new directory can hold (F-NS-042), so the
 * location (@e->dir_id, @e->file_number) is not unique there. Any other
 * sub-type 1 file: (holding directory, +0x58), as before. A hard link's
 * name (sub-type 2): its reference pair, the same for every name of the
 * file and known before its record is read. A directory: (object ID, 0).
 * Only the record's own fields are used: no I/O, and the same result for
 * every copy of an entry.
 *
 * F-NS-043's reader rule takes the original ID when +0x60 is not 0. On a
 * volume Windows wrote that is the same as requiring both: +0x68 is a
 * directory's object ID, and those are 0x520, 0x600 and 0x701 up
 * (F-OBJ-019, F-OBJ-022, F-OBJ-023), never 0; a record with only one of
 * the two set is not Windows' and is taken as not moved. The fallback
 * number is +0x58 instead of the number of the 0x20 row that names the
 * file (F-NS-042's rule): the two are equal on every volume Windows made
 * or wrote except for moved files, which take the first branch (F-NS-042),
 * and +0x58 needs no scan of the directory's 0x20 rows.
 *
 * A 1.x file: the folder it was created in and its number there, which its
 * record holds and a move changes neither of (F-V1X-046, F-V1X-053). Its
 * location is no identity: the new folder can have a file of its own with
 * that number, and a mount then served one file's data for both. A record
 * that names no folder is not Windows'. Only its location is left to tell
 * it from other files; it is taken as moved, so that it cannot equal the
 * file whose real ID that location is.
 */
void refs_entry_id(const struct refs_entry *e, struct refs_file_id *id)
{
	if (!e->is_dir && e->subtype == NAME_FILE && !e->rec_err &&
	    e->rec.v1x) {
		id->dir = e->rec.home_dir ? e->rec.home_dir : e->dir_id;
		id->number = e->rec.file_number;
		id->moved = !e->rec.home_dir;
		return;
	}
	if (!e->is_dir && e->subtype == NAME_FILE && !e->rec_err &&
	    e->rec.orig_number && e->rec.orig_dir) {
		id->dir = e->rec.orig_dir;
		id->number = e->rec.orig_number;
		id->moved = true;
		return;
	}
	id->dir = e->dir_id;
	id->number = e->is_dir ? 0 : e->file_number;
	id->moved = false;
}

/**
 * refs_entry_key() - what the writer calls an open or hidden file by
 * @e: the entry
 * @dir: set to a folder's object ID
 * @number: set to a file number
 *
 * Its location, the folder and the number its rows there have; on 1.x, where
 * a moved file keeps its number and the new folder can have a file with that
 * number too, its identity (refs_entry_id()).
 */
void refs_entry_key(const struct refs_entry *e, u64 *dir, u64 *number)
{
	bool id = !e->is_dir && e->subtype == NAME_FILE && !e->rec_err &&
		  e->rec.v1x && e->rec.home_dir;

	*dir = id ? e->rec.home_dir : e->dir_id;
	*number = id ? e->rec.file_number : e->file_number;
}

struct own_ctx {
	struct refs_record *r;
	struct refs_recval *rv;	/* also copy the value when set */
	u64 dir;
	int ret;
	bool found;
	bool v1x;
};

/* Keep a copy of a parsed record's value (spec 005 T005) */
static int keep_recval(struct refs_recval *rv, const struct refs_row *row,
		       u64 holder)
{
	rv->val = refs_zalloc(row->val_len);
	if (!rv->val)
		return -ENOMEM;
	memcpy(rv->val, row->val, row->val_len);
	rv->len = row->val_len;
	rv->holder = holder;
	return 0;
}

/*
 * F-LOG-019 "EXP-824" (V): Windows sets a file record's sizes (F-REC-017,
 * F-REC-018) from its data stream when the file is opened, not at replay
 * or mount, so after a cut a record can say 0 while its data stream holds
 * the data, and a clean dismount leaves it so. A reader takes the size
 * from the data stream then. Only the case seen (both record sizes 0) is
 * looked up; a stream that cannot be read leaves the record's sizes,
 * reading it reports the error.
 */
static void stream_sizes(struct refs_ns *ns, const struct refs_row *row,
			 struct refs_entry *e)
{
	struct refs_recval rv = { .rec = e->rec };
	struct refs_stream_info si;
	struct refs_stream *s;

	if (ns->vol->vbr.v1x || e->rec_err || e->subtype != NAME_FILE ||
	    e->rec.is_dir || e->rec.size || e->rec.alloc_size)
		return;
	if (keep_recval(&rv, row, e->dir_id))
		return;
	if (!refs_stream_open_rec(ns->vol, &rv, REFS_S_DATA_RAW, NULL, 0,
				  &s)) {
		refs_stream_stat(s, &si);
		e->rec.size = si.size;
		if (si.layers <= 1)
			e->rec.alloc_size = si.sparse ? si.bytes :
							si.alloc_size;
		refs_stream_close(s);
	}
	refs_recval_free(&rv);
}

/* The directory's own record: the key type 0x10 row (F-NS-002) */
static int own_row(void *ctx, const struct refs_row *row)
{
	struct own_ctx *oc = ctx;

	if (row->key_len < 2 || refs_le16(row->key) != KEY_OWN)
		return 0;
	if (row->key_len != 4)
		oc->ret = ns_bad(oc->dir, "own record key");
	else
		oc->ret = refs_record_parse_ex(row->val, row->val_len,
					       REFS_REC_DIR, oc->v1x, oc->r);
	if (!oc->ret && oc->rv)
		oc->ret = keep_recval(oc->rv, row, oc->dir);
	oc->found = true;
	return REFS_ITER_STOP;
}

static int link_lookup(struct refs_ns *ns, u64 file_number, u64 dir_id,
		       struct refs_record *r, struct refs_recval *rv);

/* The own record from an opened directory table: its first row */
static int own_record_rv(const struct refs_tree *t, u64 dir_id,
			 struct refs_record *r, struct refs_recval *rv)
{
	struct own_ctx oc = { .r = r, .rv = rv, .dir = dir_id,
			      .v1x = t->pc->v->v1x };
	int ret;

	ret = refs_tree_iter(t, own_row, &oc, NULL);
	if (ret)
		return ret;
	if (!oc.found)
		return ns_bad(dir_id, "no own record");
	return oc.ret;
}

static int own_record(const struct refs_tree *t, u64 dir_id,
		      struct refs_record *r)
{
	return own_record_rv(t, dir_id, r, NULL);
}

/**
 * refs_ns_stat_dir() - a directory's own record
 * @ns: the namespace
 * @dir_id: the directory's object ID
 * @r: result
 *
 * Walks the directory's table until its key type 0x10 row (F-NS-002,
 * F-REC-004). Uniqueness of that row is checked by full listings.
 *
 * Return: 0, -ENOTDIR for an object that is not a directory, or a negative
 * errno.
 */
int refs_ns_stat_dir(struct refs_ns *ns, u64 dir_id, struct refs_record *r)
{
	struct refs_object o;
	struct refs_tree t = {};
	int ret;

	ret = dir_tree(ns, dir_id, &o, &t);
	if (ret)
		return ret;
	return own_record(&t, dir_id, r);
}

struct list_ctx {
	struct refs_ns *ns;
	u64 dir;
	unsigned int flags;
	refs_entry_fn fn;
	void *ctx;
	u32 own;
	bool stopped;
};

static int list_row(void *ctx, const struct refs_row *row)
{
	struct list_ctx *lc = ctx;
	struct refs_entry e;
	u16 type;
	int ret;

	if (row->key_len < 4)
		return ns_bad(lc->dir, "row key");
	type = refs_le16(row->key);
	switch (type) {
	case KEY_OWN:
		if (row->key_len != 4)
			return ns_bad(lc->dir, "own record key");
		lc->own++;
		return 0;
	case KEY_FILENO:
	case KEY_LINK:
		return 0;	/* not entries (F-NS-004, F-NS-005) */
	case KEY_NAME:
		break;
	default:
		refs_err_ratelimited("directory 0x%llx: unknown key type 0x%x",
				     (unsigned long long)lc->dir, type);
		return -EOPNOTSUPP;
	}

	ret = refs_ns_row_entry_ex(row, lc->dir, lc->ns->vol->vbr.v1x, &e);
	if (ret)
		return ret;
	stream_sizes(lc->ns, row, &e);
	if (e.subtype == NAME_REF && (lc->flags & REFS_NS_INFO))
		e.rec_err = e.is_dir ?
			refs_ns_stat_dir(lc->ns, e.dir_id, &e.rec) :
			refs_ns_link_record(lc->ns, e.file_number, e.dir_id,
					    &e.rec);
	ret = lc->fn(lc->ctx, &e);
	if (ret == REFS_ITER_STOP)
		lc->stopped = true;
	return ret;
}

/**
 * refs_ns_list() - deliver the entries of a directory in table order
 * @ns: the namespace
 * @dir_id: the directory's object ID
 * @flags: REFS_NS_INFO to resolve the records of subdirectories (file
 *	records are always read, they are the row's value)
 * @fn: called per entry; returns 0, REFS_ITER_STOP or a negative errno
 * @ctx: passed to @fn
 *
 * A record that cannot be resolved is reported in the entry's rec_err and
 * the listing continues (FR-051). A complete listing also checks that the
 * directory has exactly one own record (FR-011).
 *
 * Return: 0, @fn's negative return, or a negative errno.
 */
int refs_ns_list(struct refs_ns *ns, u64 dir_id, unsigned int flags,
		 refs_entry_fn fn, void *ctx)
{
	struct list_ctx lc = { ns, dir_id, flags, fn, ctx, 0, false };
	struct refs_object o;
	struct refs_tree t = {};
	int ret;

	ret = dir_tree(ns, dir_id, &o, &t);
	if (ret)
		return ret;
	ret = refs_tree_iter(&t, list_row, &lc, NULL);
	if (ret)
		return ret;
	/* only a complete listing has seen every own-record row */
	if (!lc.stopped && lc.own != 1)
		return ns_bad(dir_id, "own record missing or repeated");
	return 0;
}

struct link_ctx {
	struct refs_record *r;
	struct refs_recval *rv;	/* also copy the value when set */
	u64 file_number;
	u64 dir;
	int ret;
	bool found;
};

/* The 0x40 row of a hard-linked file (F-NS-005) */
static int link_row(void *ctx, const struct refs_row *row)
{
	struct link_ctx *lk = ctx;

	if (row->key_len < 2 || refs_le16(row->key) != KEY_LINK)
		return 0;
	if (row->key_len != 24 || refs_le16(row->key + 2) != 0x8000 ||
	    refs_le32(row->key + 4) ||
	    refs_le64(row->key + 8) != lk->file_number)
		return 0;
	if (refs_le64(row->key + 16) != lk->dir) {
		lk->ret = ns_bad(lk->dir, "link row of another directory");
		return REFS_ITER_STOP;
	}
	lk->ret = refs_record_parse(row->val, row->val_len, REFS_REC_FILE,
				    lk->r);
	if (!lk->ret && lk->r->file_number != lk->file_number)
		lk->ret = ns_bad(lk->dir, "link record file number");
	if (!lk->ret && lk->rv)
		lk->ret = keep_recval(lk->rv, row, lk->dir);
	lk->found = true;
	return REFS_ITER_STOP;
}

/**
 * refs_ns_link_record() - the record of a hard-linked file
 * @ns: the namespace
 * @file_number: the file number from the name's reference (F-NS-010)
 * @dir_id: the directory that holds the record (F-NS-011)
 * @r: result
 *
 * The record is the value of the key type 0x40 row with key
 * `40 00 00 80`, u32 0, file number, directory object ID (F-NS-005,
 * F-NS-019). 3.4 has no hard links (VD-23): such a reference is refused
 * below 3.7. Searched by key: 0x40 rows sort by file number on 3.7 and
 * 3.14 (F-NS-026).
 *
 * Return: 0, -EOPNOTSUPP on volumes below 3.7, or a negative errno.
 */
int refs_ns_link_record(struct refs_ns *ns, u64 file_number, u64 dir_id,
			struct refs_record *r)
{
	return link_lookup(ns, file_number, dir_id, r, NULL);
}

static int link_lookup(struct refs_ns *ns, u64 file_number, u64 dir_id,
		       struct refs_record *r, struct refs_recval *rv)
{
	struct link_ctx lk = { .r = r, .rv = rv, .file_number = file_number,
			       .dir = dir_id };
	u8 key[LINK_KEY_LEN] = { KEY_LINK, 0, 0, 0x80 };
	struct refs_object o;
	struct refs_tree t = {};
	int ret;

	if (ns->vol->vbr.minor < 7) {
		refs_err_ratelimited("hard-link reference on a ReFS 3.%u volume",
				     ns->vol->vbr.minor);
		return -EOPNOTSUPP;
	}
	ret = dir_tree(ns, dir_id, &o, &t);
	if (ret)
		return ret;
	/* 0x40 rows sort by file number on 3.7 and 3.14 (F-NS-026) */
	put_le64(key + 8, file_number);
	put_le64(key + 16, dir_id);
	ret = refs_tree_lookup(&t, key, sizeof(key), link_row, &lk, NULL);
	if (ret == -ENOENT)
		ret = 0;
	if (ret)
		return ret;
	if (!lk.found)
		return ns_bad(dir_id, "no record for a hard link");
	return lk.ret;
}

struct find_ctx {
	struct refs_ns *ns;
	const u8 *name;
	u16 len;
	struct refs_entry *out;
	u8 *namebuf;
	u32 nocase;
	bool exact;
};

static void keep(struct find_ctx *f, const struct refs_entry *e)
{
	*f->out = *e;
	f->out->name = NULL;
	if (f->namebuf && e->name_len <= REFS_NS_NAME_MAX) {
		memcpy(f->namebuf, e->name, 2 * (size_t)e->name_len);
		f->out->name = f->namebuf;
	}
}

static int find_row(void *ctx, const struct refs_entry *e)
{
	struct find_ctx *f = ctx;

	if (refs_name_eq_exact(e->name, e->name_len, f->name, f->len)) {
		keep(f, e);
		f->exact = true;
		return REFS_ITER_STOP;
	}
	if (refs_name_eq_nocase(f->ns->upcase, e->name, e->name_len, f->name,
				f->len)) {
		if (!f->nocase++)
			keep(f, e);
	}
	return 0;
}

/*
 * Asking for a name in a case the directory has several times in is up to
 * any user, so the log is limited
 */
static void ambiguous(u64 dir_id, u32 n)
{
	refs_log_ratelimited(REFS_LOG_WARN,
			     "directory 0x%llx: %u names differ only in case",
			     (unsigned long long)dir_id, n);
}

/* A reference's record: the subdirectory's own or the hard link's */
static void resolve_ref(struct refs_ns *ns, struct refs_entry *e)
{
	if (e->subtype == NAME_REF)
		e->rec_err = e->is_dir ?
			refs_ns_stat_dir(ns, e->dir_id, &e->rec) :
			refs_ns_link_record(ns, e->file_number, e->dir_id,
					    &e->rec);
}

/**
 * refs_ns_lookup_scan() - find a name in a directory by reading all rows
 * @ns: the namespace
 * @dir_id: the directory's object ID
 * @name: the name, UTF-16LE
 * @name_len: its length in code units
 * @out: the entry, with its record resolved (rec_err tells if it failed)
 * @namebuf: room for the stored name (REFS_NS_NAME_MAX code units) or NULL;
 *	out->name points into it when the stored name fits
 *
 * The cross-check of refs_ns_lookup() in the lab tests (FR-033). A name
 * that matches exactly wins; else the single name that matches after
 * upcasing (F-NS-007); several such names (case-sensitive directories
 * only) are ambiguous and give -ENOENT. Does not look at the case flag.
 *
 * Return: 0, -ENOENT, or a negative errno.
 */
int refs_ns_lookup_scan(struct refs_ns *ns, u64 dir_id, const u8 *name,
			u16 name_len, struct refs_entry *out, u8 *namebuf)
{
	struct find_ctx f = { ns, name, name_len, out, namebuf, 0, false };
	int ret;

	if (!name_len)
		return -ENOENT;
	ret = refs_ns_list(ns, dir_id, 0, find_row, &f);
	if (ret)
		return ret;
	if (!f.exact && f.nocase != 1) {
		if (f.nocase > 1)
			ambiguous(dir_id, f.nocase);
		return -ENOENT;
	}
	resolve_ref(ns, out);
	return 0;
}

struct search_ctx {
	struct find_ctx *f;
	u64 dir;
	bool v1x;
};

static int search_row(void *ctx, const struct refs_row *row)
{
	struct search_ctx *sc = ctx;
	struct refs_entry e;
	int ret;

	ret = refs_ns_row_entry_ex(row, sc->dir, sc->v1x, &e);
	if (ret)
		return ret;
	stream_sizes(sc->f->ns, row, &e);
	keep(sc->f, &e);
	sc->f->exact = true;
	return 0;
}

/* A row whose name equals the wanted one without case: the first is kept */
static int nocase_row(void *ctx, const struct refs_row *row)
{
	struct search_ctx *sc = ctx;

	return sc->f->nocase++ ? 0 : search_row(ctx, row);
}

/**
 * refs_ns_lookup() - find a name in a directory
 * @ns: the namespace
 * @dir_id: the directory's object ID
 * @name: the name, UTF-16LE
 * @name_len: its length in code units
 * @out: the entry, with its record resolved (rec_err tells if it failed)
 * @namebuf: room for the stored name (REFS_NS_NAME_MAX code units) or NULL;
 *	out->name points into it when the stored name fits
 *
 * Searches the directory's table (FR-033) by the key order F-NS-025 to
 * F-NS-028, first for the exact code units, which are the answer in every
 * directory. Without an exact match, a directory with the case-sensitive
 * flag (F-NS-024) has no answer; any other directory is searched again
 * ignoring case (FR-031), and the one such name is returned as stored.
 * Several such names (ReFS 1.x can hold them, F-V1X-057, and a directory
 * that was case-sensitive before) are ambiguous and give -ENOENT, as in
 * refs_ns_lookup_scan().
 *
 * Return: 0, -ENOENT, -ENOTDIR, or a negative errno.
 */
int refs_ns_lookup(struct refs_ns *ns, u64 dir_id, const u8 *name,
		   u16 name_len, struct refs_entry *out, u8 *namebuf)
{
	struct find_ctx f = { ns, name, name_len, out, namebuf, 0, false };
	struct search_ctx sc = { &f, dir_id, ns->vol->vbr.v1x };
	u8 key[NAME_KEY_MAX] = { KEY_NAME, 0, NAME_FILE, 0 };
	struct refs_record dr;
	struct refs_object o;
	struct refs_tree t = {};
	refs_key_cmp nocase;
	int ret;

	if (!name_len || name_len > REFS_NS_NAME_MAX)
		return -ENOENT;
	ret = dir_tree(ns, dir_id, &o, &t);
	if (ret)
		return ret;
	memcpy(key + 4, name, 2 * (size_t)name_len);
	/* the exact name is the answer in every directory */
	ret = refs_tree_lookup(&t, key, 4 + 2 * name_len, search_row, &sc,
			       NULL);
	if (ret == -ENOENT) {
		ret = own_record(&t, dir_id, &dr);
		if (ret)
			return ret;
		if (dr.flags_raw & CASE_SENSITIVE)
			return -ENOENT;
		nocase = refs_ns_cmp_of(refs_wver_key(&ns->vol->vbr), true);
		ret = refs_tree_lookup_range(&t, nocase, key, 4 + 2 * name_len,
					     nocase_row, &sc, NULL);
		if (!ret && f.nocase > 1) {
			ambiguous(dir_id, f.nocase);
			ret = -ENOENT;
		}
	}
	if (ret)
		return ret;
	resolve_ref(ns, out);
	return 0;
}

/* refs_ns_find_id(): the walk for the wanted identity */
struct id_ctx {
	const struct refs_file_id *want;
	struct refs_entry *out;
	u8 *namebuf;
	bool found;
};

static bool same_id(const struct refs_entry *e, const struct refs_file_id *w)
{
	struct refs_file_id id;

	refs_entry_id(e, &id);
	return id.dir == w->dir && id.number == w->number &&
	       id.moved == w->moved;
}

static int id_one(void *ctx, const struct refs_entry *e)
{
	struct id_ctx *ic = ctx;

	/* a reference's record is not read by the walk (no REFS_NS_INFO) */
	if (e->is_dir || (e->rec_err && e->subtype != NAME_REF) ||
	    !same_id(e, ic->want))
		return 0;
	*ic->out = *e;
	ic->out->name = NULL;
	if (e->name && e->name_len && e->name_len <= REFS_NS_NAME_MAX) {
		memcpy(ic->namebuf, e->name, 2 * (size_t)e->name_len);
		ic->out->name = ic->namebuf;
	}
	ic->found = true;
	return REFS_ITER_STOP;
}

/**
 * refs_ns_find_id() - a file's entry in a directory by its identity
 * @ns: the namespace
 * @dir_id: a directory that holds a name of the file
 * @want: the file's identity (refs_entry_id())
 * @hint: a stored name the file had in @dir_id, tried first; or NULL
 * @hint_len: its length in code units
 * @out: the entry, with its record resolved (rec_err tells if it failed)
 * @namebuf: room for the stored name (REFS_NS_NAME_MAX code units);
 *	out->name points into it
 *
 * Spec 042 FR-020 (the fifth stale view): an entry kept from before a
 * commit locates the record by a name (a sub-type 1 row) or a file number
 * (a reference), which a rename or a second name of the file changes
 * (F-NS-008, F-NS-019); the name may even belong to another file now.
 * The file's identity does not change by a rename in its directory or a
 * second name (F-NS-020); a move to another directory changes it on 3.7
 * and 3.14, sets the moved flag on 3.4 (F-REC-023) and changes nothing on
 * 1.x (F-V1X-053). @hint is looked up first; when it names another file or
 * none, every name of @dir_id is read. Directories are never answered: a
 * directory is found by its object ID (refs_ns_stat_dir()).
 *
 * Return: 0, -ENOENT when no name of @dir_id has the identity, or a
 * negative errno.
 */
int refs_ns_find_id(struct refs_ns *ns, u64 dir_id,
		    const struct refs_file_id *want, const u8 *hint,
		    u16 hint_len, struct refs_entry *out, u8 *namebuf)
{
	struct id_ctx ic = { want, out, namebuf, false };
	int ret;

	if (hint && hint_len) {
		ret = refs_ns_lookup(ns, dir_id, hint, hint_len, out, namebuf);
		if (!ret && !out->is_dir && !out->rec_err && same_id(out, want))
			return 0;
		if (ret && ret != -ENOENT)
			return ret;
	}
	ret = refs_ns_list(ns, dir_id, 0, id_one, &ic);
	if (ret == REFS_ITER_STOP)
		ret = 0;
	if (ret)
		return ret;
	if (!ic.found)
		return -ENOENT;
	resolve_ref(ns, out);
	return 0;
}

static bool is_dot(const u8 *c, u16 len, int dots)
{
	int i;

	if (len != dots)
		return false;
	for (i = 0; i < dots; i++)
		if (refs_le16(c + 2 * i) != '.')
			return false;
	return true;
}

/**
 * refs_ns_resolve() - resolve a path from the root
 * @ns: the namespace
 * @path: '/'-separated UTF-16LE path; empty components and "." are
 *	skipped, ".." goes back one directory (never above the root)
 * @path_len: its length in code units
 * @out: the entry the path names (the root directory for an empty path)
 * @namebuf: as for refs_ns_lookup()
 *
 * At most REFS_NS_MAX_COMPONENTS components; a directory reached again on
 * the same path is a cycle (FR-034).
 *
 * Return: 0, -ENOENT, -ENOTDIR (a component under a file), -ELOOP,
 * -ENAMETOOLONG (too many components), or a negative errno.
 */
int refs_ns_resolve(struct refs_ns *ns, const u8 *path, u16 path_len,
		    struct refs_entry *out, u8 *namebuf)
{
	/* the root, then at most one directory per component */
	u64 *stack = refs_zalloc((REFS_NS_MAX_COMPONENTS + 1) * sizeof(u64));
	u32 depth = 0, comps = 0, j, pos = 0;	/* pos is 32-bit: no wrap */
	int ret = 0;

	if (!stack)
		return -ENOMEM;
	stack[depth++] = REFS_NS_ROOT;
	memset(out, 0, sizeof(*out));
	out->is_dir = true;
	out->dir_id = REFS_NS_ROOT;
	out->rec_err = -ENODATA;

	while (pos < path_len) {
		const u8 *c = path + 2 * pos;
		u16 len = 0;

		while (pos + len < path_len && refs_le16(c + 2 * len) != '/')
			len++;
		pos += len + 1;
		if (++comps > REFS_NS_MAX_COMPONENTS) {
			ret = -ENAMETOOLONG;
			goto out;
		}
		if (!len || is_dot(c, len, 1))
			continue;
		if (!out->is_dir) {
			ret = -ENOTDIR;
			goto out;
		}
		if (is_dot(c, len, 2)) {
			if (depth > 1)
				depth--;
			memset(out, 0, sizeof(*out));
			out->is_dir = true;
			out->dir_id = stack[depth - 1];
			out->rec_err = -ENODATA;
			continue;
		}
		ret = refs_ns_lookup(ns, stack[depth - 1], c, len, out, namebuf);
		if (ret)
			goto out;
		if (out->is_dir) {
			for (j = 0; j < depth; j++)
				if (stack[j] == out->dir_id) {
					ret = -ELOOP;
					goto out;
				}
			stack[depth++] = out->dir_id;
		}
	}
	/* a directory named by the path itself, or by "..": its record */
	if (out->is_dir && out->rec_err)
		out->rec_err = refs_ns_stat_dir(ns, out->dir_id, &out->rec);
out:
	refs_free(stack);
	return ret;
}

struct name_rec_ctx {
	struct refs_recval *rv;
	u64 dir;
	int ret;
	bool found;
	bool v1x;
};

/* The sub-type 1 row with exactly the name searched: its file record */
static int name_rec_row(void *ctx, const struct refs_row *row)
{
	struct name_rec_ctx *nc = ctx;

	nc->found = true;
	if (row->key_len < 4 || refs_le16(row->key + 2) != NAME_FILE) {
		nc->ret = ns_bad(nc->dir, "entry is not a file record");
		return REFS_ITER_STOP;
	}
	nc->ret = refs_record_parse_ex(row->val, row->val_len, REFS_REC_FILE,
				       nc->v1x, &nc->rv->rec);
	if (!nc->ret)
		nc->ret = keep_recval(nc->rv, row, nc->dir);
	return REFS_ITER_STOP;
}

/**
 * refs_ns_record() - a copy of an entry's record value (spec 005 T005)
 * @ns: the namespace
 * @e: an entry from refs_ns_list(), refs_ns_lookup() or refs_ns_resolve();
 *	a file named by a sub-type 1 row needs its stored name (@e->name)
 * @rv: result; release with refs_recval_free()
 *
 * The row is found again where the entry's record lives: a directory's
 * own record in its 0x10 row (F-NS-002), a hard-linked file's record in
 * the 0x40 row of the directory the reference names (F-NS-005, F-NS-019),
 * any other file's record in its 0x30 row, searched by the exact stored
 * name (F-NS-008). The value is copied, and @rv->holder is the directory
 * whose table holds the row: its pages below a multi-level record carry
 * that ID (F-REC-008).
 *
 * Return: 0, -EINVAL for an entry without what is needed to find it, or a
 * negative errno.
 */
int refs_ns_record(struct refs_ns *ns, const struct refs_entry *e,
		   struct refs_recval *rv)
{
	u8 key[NAME_KEY_MAX] = { KEY_NAME, 0, NAME_FILE, 0 };
	struct name_rec_ctx nc = { .rv = rv, .dir = e->dir_id,
				   .v1x = ns->vol->vbr.v1x };
	struct refs_object o;
	struct refs_tree t = {};
	int ret;

	memset(rv, 0, sizeof(*rv));
	if (e->is_dir) {
		ret = dir_tree(ns, e->dir_id, &o, &t);
		if (!ret)
			ret = own_record_rv(&t, e->dir_id, &rv->rec, rv);
	} else if (e->subtype == NAME_REF) {
		ret = link_lookup(ns, e->file_number, e->dir_id, &rv->rec, rv);
	} else if (e->subtype == NAME_FILE && e->name && e->name_len &&
		   e->name_len <= REFS_NS_NAME_MAX) {
		ret = dir_tree(ns, e->dir_id, &o, &t);
		if (!ret) {
			memcpy(key + 4, e->name, 2 * (size_t)e->name_len);
			ret = refs_tree_lookup(&t, key, 4 + 2 * e->name_len,
					       name_rec_row, &nc, NULL);
		}
		if (!ret)
			ret = nc.found ? nc.ret : -ENOENT;
	} else {
		return -EINVAL;
	}
	if (ret)
		refs_recval_free(rv);
	return ret;
}

/**
 * refs_recval_free() - release a record copy
 * @rv: the copy; may be empty
 */
void refs_recval_free(struct refs_recval *rv)
{
	refs_free(rv->val);
	rv->val = NULL;
	rv->len = 0;
}

/* ---------- a directory's parent (spec 094: NFS export) ---------- */

#define PC_ROOT		4	/* parent-child table (F-CKPT-033) */

struct parent_ctx {
	u64 child;
	u64 parent;
	bool found;
	int err;
};

/* one row: key = value: 0, parent, 0, child (F-WR-025, refs_pc_parse()) */
static int parent_row(void *ctx, const struct refs_row *row)
{
	struct parent_ctx *pc = ctx;
	struct refs_pc r;

	pc->err = refs_pc_parse(row, &r);
	if (pc->err)
		return pc->err;
	if (r.child != pc->child)
		return 0;
	pc->parent = r.parent;
	pc->found = true;
	return REFS_ITER_STOP;
}

/**
 * refs_ns_parent() - the parent of a directory, from the parent-child
 *	table (F-CKPT-033; rows F-WR-025: one per directory, key and value
 *	the same 32 bytes: u64 0, u64 parent object ID, u64 0, u64 child)
 * @ns: the namespace
 * @dir_id: the directory's object ID
 * @parent: set to its parent's object ID (the root's is the root)
 *
 * The rows are in parent order, so the whole table is walked; NFS asks
 * this only to reconnect a directory that left the dentry cache.
 *
 * Return: 0, -ENOENT when no row names the directory, -EOPNOTSUPP on a
 * version without a verified row layout (all but 3.4, 3.7 and 3.14), or a
 * negative errno.
 */
int refs_ns_parent(struct refs_ns *ns, u64 dir_id, u64 *parent)
{
	const struct refs_vbr *v = &ns->vol->vbr;
	const struct refs_global_root *g = &refs_global_roots[PC_ROOT];
	struct refs_tree t = { .pc = &ns->vol->pc, .cmap = &ns->vol->cmap,
			       .root = &ns->vol->ck.roots[PC_ROOT],
			       .table_id = g->table_id };
	struct parent_ctx pc = { .child = dir_id };
	struct refs_tree_info info = {};
	int ret;

	if (dir_id == REFS_NS_ROOT) {
		*parent = REFS_NS_ROOT;
		return 0;
	}
	if (v->v1x || v->major != 3 ||
	    (v->minor != 4 && v->minor != 7 && v->minor != 14))
		return -EOPNOTSUPP;
	ret = refs_tree_iter(&t, parent_row, &pc, &info);
	if (pc.err)
		return pc.err;
	if (ret)
		return ret;
	if (info.schema != g->schema) {
		refs_err_ratelimited("parent-child table (root 4): schema 0x%x",
				     info.schema);
		return -REFS_EFSCORRUPTED;
	}
	if (!pc.found)
		return -ENOENT;
	*parent = pc.parent;
	return 0;
}
