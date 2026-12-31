// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wconv.c - the conversion of an old-form record (spec 045, T002 to
 * T004): a file or directory record of an older version brought to the
 * form of the volume's version, as Windows does when it opens it on an
 * upgraded volume (F-REC-083, F-WR-126, F-WR-129). A pure function of the
 * record and the (source, target) pair; the caller puts the result into
 * the row that holds the record.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed, all V (F-WR-129 unless named):
 *  - from 3.1 or 3.4 (0x110/0x170, 0x180/0x190) to 3.7 or 3.14: the
 *    standard information byte for byte; the index root as it was except
 *    the two schema words (+0x0C, +0x10: 0x1C0/0x1D0 on 3.7, 0x1E0/0x1F0
 *    on 3.14), pages below 0 and the row count + 1 for a file (the
 *    element row added); simple keys to the composite form with the
 *    8-byte prefix kept (0x38: 01 00 00 80 38 00 00 00; 0x90 and 0xB0:
 *    02 00 00 80 type 00 05 00 name), values kept; the 0x80 data row to
 *    an element row (key 02 00 00 80 80 00 0E 00 + u64 8, 8, 1, flags 0,
 *    value u64 0x1001, u64 1, zeros, 40 bytes) and a table row (the same
 *    key with u64 0x1000, 8, 0, flags 0x1) holding the stream table:
 *    schema words 0x1A0 (3.7) or 0x200 (3.14), the rest of its root kept,
 *    length 376 on 3.7 and the old length on 3.14, the 3.4 summary to the
 *    3.7 form (F-REC-057 to F-REC-062: u32 0, u32 0x28, allocated size,
 *    size, valid data length, at +0x20 the old +0x24 when the sparse flag
 *    0x80000000 is set else the allocated size, the flags at +0x28, the
 *    rest 0), the live extent rows copied as they are in key order; record
 *    length 800 (files) and 640 (folders) on 3.7, fit to size on 3.14
 *    (F-WR-095); the holding row's flags become 0x1;
 *  - from 3.7 to 3.14: the two schema words only (0x1C0 to 0x1E0, 0x1D0
 *    to 0x1F0); the rows of a file or folder record laid out again in key
 *    order (corrected by Q-120: files too), the length and the row flags
 *    kept; the data stream table keeps schema 0x1A0 (F-REC-083). A record
 *    in a 0x40 row (a hard-linked or moved file) converts the same way
 *    (the 0x40 record of the pair nos37-314). Also on a volume of 3.4
 *    origin (the fifth path of F-WR-125, F-WR-126 G-10), whose 0x1C0 and
 *    0x1D0 records Server 2022 converted: Q-120 states every such record
 *    converted by this rule, a folder's 0x38 name row (composite key
 *    0x80000001/0x38) kept byte for byte, key and value.
 *
 * Not covered, refused with -EOPNOTSUPP and a reason (F-WR-129 "Not
 * covered", and our own limits):
 *  - a 3.7 record with rows the 3.7 to 3.14 pairs do not hold, such as
 *    the 0xF0 row of the Change Journal record in object 0x520 (G-10 (a);
 *    the writer never changes object 0x520);
 *  - 64 KiB clusters on 4 KiB sectors (4Kn) (F-WR-129: 4 KiB pairs on
 *    512-byte and 4Kn volumes, 64 KiB pairs on 512-byte sectors only);
 *  - reparse points, EFS, extended attributes, integrity streams (the
 *    attribute bits and rows of F-WR-126 "Sources with features",
 *    checksummed extent rows F-REC-076) and multi-level stream tables,
 *    from 3.7 as from 3.4 (rows37());
 *  - rows of other types, keys of other forms, a file without a data
 *    row, a named stream split over rows (F-STRM-007; F-WR-129 cuts it
 *    again for the longer key, but parts of about 4 KiB never fit a
 *    record again, so such a record would need the new page below);
 *  - from 3.1 or 3.4, a record whose rows lie in a page below it is
 *    embedded again when the result fits (F-WR-129 "Spilled records":
 *    3.7 its fixed size; 3.14 the embedded root limit of F-WR-114 part 2,
 *    a quarter of the metadata page less the row's key, which the caller
 *    applies with the key) and its old pages go to the caller to free; a
 *    result Windows would put into a new page below a page-reference root
 *    is refused, but for a folder on 3.7 (a long name, F-WR-138), whose
 *    page the caller makes (refs_wconv_dir_split()).
 *
 * Writer choices, not format facts: the rows are laid out by the bulk
 * builder of embedded roots (refs_wbulk_embedded(), F-WR-095's layout;
 * Windows' converted 3.7 files hold the same rows with the table row
 * first in the row area, which the key index makes the same record); a
 * converted 3.14 stream table keeps the plain key index of the old one
 * (its index header is "the rest of the root kept"; the lab pairs show
 * it); a one-level 3.7 record converted to 3.14 is laid out again at its
 * length, which drops stale bytes (F-WR-129: "bytes equal except stale
 * padding").
 */
#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wbulk.h"
#include "refs_wconv.h"
#include "refs_wrec.h"
#include "refs_wver.h"

/* The 8-byte prefix of an attribute row's key (F-REC-027) */
#define WC_PREFIX	8
/* Simple key: u16 type, u16 0, then the name (F-REC-028) */
#define WC_SIMPLE_HDR	4
/* Composite compact key header: u16 form, u16 0x8000, u16 type, u16 sub */
#define WC_COMP_HDR	8
#define WC_SUB_NAME	0x05
#define WC_SUB_ELEM	0x0E
/* Attribute types (F-REC-028 to F-REC-034, F-STRM-002) */
#define WC_T_N38	0x38
#define WC_T_DATA	0x80
#define WC_T_I30	0x90
#define WC_T_STREAM	0xB0
/* The element and table rows of the data attribute (F-WR-129) */
#define WC_ELEM_KEY	(WC_PREFIX + WC_COMP_HDR + 24)
#define WC_ELEM_VAL	40
#define WC_ELEM_NEXT	0x1001
#define WC_TABLE_ID	0x1000
/* Index root fields (F-BTREE-016 to F-BTREE-024) */
#define WC_IR_SCHEMA2	0x10
#define WC_IR_VOL	0x14
#define WC_IR_16	0x16
/* Standard information (F-REC-014, F-REC-020, F-REC-021) */
#define WC_ATTR_REPARSE		0x400
#define WC_ATTR_EFS		0x4000
#define WC_ATTR_INTEGRITY	0x8000
#define WC_ATTR_EA		0x40000
/* The two summary forms (F-REC-057 to F-REC-062, F-REC-080) */
#define WC_SUM_FLAG_ONE		0x1
#define WC_SUM_FLAG_SPARSE	0x80000000U
#define WC_SUM_FLAG_EFS		0x40000000U
#define WC_SUM34_ALLOC	0x0C
#define WC_SUM34_SIZE	0x14
#define WC_SUM34_VDL	0x1C
#define WC_SUM34_BYTES	0x24
#define WC_SUM34_END	0x2C
#define WC_SUM37_HDR	0x28
#define WC_SUM37_FLAGS	0x28
/* Extent row flags that carry checksums (F-REC-064, F-REC-076) */
#define WC_EXT_CSUM	0x180
#define WC_EXT_FLAGS_OFF 0x08
/*
 * The geometry of F-WR-129's pairs: 4 KiB clusters on 512-byte sectors
 * and on 4096-byte sectors ("4Kn"), 64 KiB clusters on 512-byte sectors
 */
#define WC_CLUSTER	4096
#define WC_CLUSTER64	65536
#define WC_SECTOR	512
#define WC_SECTOR_4KN	4096
/* Most rows of a record we convert, and their bytes (our bounds) */
#define WC_MAX_ROWS	64
#define WC_ARENA	0x10000

/* Schemas (F-REC-003 to F-REC-005, F-V31-006, F-V31-007) */
#define WC_FILE31	0x110
#define WC_DIR31	0x170
#define WC_STREAM31	0x120
#define WC_FILE34	0x180
#define WC_DIR34	0x190
#define WC_STREAM34	0x1A0
#define WC_FILE37	0x1C0
#define WC_DIR37	0x1D0
#define WC_FILE314	0x1E0
#define WC_DIR314	0x1F0
#define WC_STREAM314	0x200

/**
 * refs_wconv_kind() - which conversion a record needs
 * @vkey: version key (refs_wver_key())
 * @schema: the record's schema (index root +0x0C)
 * @dir: a directory's own record (a 0x10 row), else a file record
 *
 * Return: REFS_WCONV_NONE for the volume's own form; FROM34 for the 3.1
 * and 3.4 forms on 3.7 and 3.14; FROM37 for the 3.7 form on 3.14;
 * REFS_WCONV_OTHER for any other schema (a file schema on a directory row
 * included).
 */
enum refs_wconv_from refs_wconv_kind(u8 vkey, u32 schema, bool dir)
{
	u32 cur;

	switch (vkey) {
	case 4:
		cur = dir ? WC_DIR34 : WC_FILE34;
		break;
	case 7:
		cur = dir ? WC_DIR37 : WC_FILE37;
		break;
	case 14:
		cur = dir ? WC_DIR314 : WC_FILE314;
		break;
	default:
		return REFS_WCONV_OTHER;
	}
	if (schema == cur)
		return REFS_WCONV_NONE;
	if (vkey != 4 && schema == (dir ? WC_DIR34 : WC_FILE34))
		return REFS_WCONV_FROM34;
	if (vkey != 4 && schema == (dir ? WC_DIR31 : WC_FILE31))
		return REFS_WCONV_FROM34;
	if (vkey == 14 && schema == (dir ? WC_DIR37 : WC_FILE37))
		return REFS_WCONV_FROM37;
	return REFS_WCONV_OTHER;
}

/**
 * refs_wconv_old_row() - would a directory table row hold an old-form
 *	record (the tree writer's last check, spec 045 FR-006)
 * @vkey: version key (refs_wver_key())
 * @key: the row's key in a directory table
 * @klen: its length
 * @val: the value about to be written
 * @vlen: its length
 *
 * The writer converts a record before it changes it (refs_wns.c,
 * conv_prep()) and never writes a record in an older form (F-WR-126: new
 * records take the volume's form): a 0x10, 0x40 or 0x30 sub-type 1 row
 * whose value is a record (index header at 0xA8, F-REC-009) of an older
 * version's schema means an operation skipped the conversion.
 *
 * Return: true for such a row.
 */
bool refs_wconv_old_row(u8 vkey, const u8 *key, u16 klen, const u8 *val,
			u32 vlen)
{
	enum refs_wconv_from f;
	bool dir;
	u16 t;

	if (vkey == 4 || !key || klen < 2 || !val || vlen < REFS_REC_IHDR_OFF ||
	    refs_le32(val) != REFS_REC_IHDR_OFF)
		return false;
	t = refs_le16(key);
	if (t == 0x10)
		dir = true;
	else if (t == 0x40 || (t == 0x30 && klen >= 4 &&
			       refs_le16(key + 2) == 1))
		dir = false;
	else
		return false;
	f = refs_wconv_kind(vkey, refs_le32(val + REFS_IROOT_SCHEMA_OFF), dir);
	return f == REFS_WCONV_FROM34 || f == REFS_WCONV_FROM37;
}

static int no(const char **why, const char *what)
{
	*why = what;
	return -EOPNOTSUPP;
}

/* The fields of the old index root a conversion keeps (F-WR-129) */
static void root_keep(u8 *out, const u8 *old, u32 schema, u64 rows)
{
	memcpy(out + 0x06, old + 0x06, 6);	/* selector, flags, +0x0A */
	refs_put_le32(out + REFS_IROOT_SCHEMA_OFF, schema);
	refs_put_le32(out + WC_IR_SCHEMA2, schema);
	memcpy(out + WC_IR_VOL, old + WC_IR_VOL, 4);	/* +0x14, +0x16 */
	refs_put_le64(out + REFS_IROOT_PAGES_BELOW_OFF, 0);
	refs_put_le64(out + REFS_IROOT_ROW_COUNT_OFF, rows);
}

/* The rows of a one-level embedded root, borrowed from @pg */
static int emb_rows(struct refs_page *pg, const u8 *val, u32 len,
		    unsigned int flags, struct refs_row *rows, u32 max, u32 *n,
		    const char **why, const char *deep)
{
	u32 i;
	int ret;

	ret = refs_node_embedded(pg, val, len, 0, flags);
	if (ret)
		return ret;
	if (pg->level || pg->pages_below)
		return no(why, deep);
	if (pg->nrows > max)
		return no(why, "too many rows");
	for (i = 0; i < pg->nrows; i++)
		refs_page_row(pg, i, &rows[i]);
	*n = pg->nrows;
	return 0;
}

/*
 * The data row's stream table in the target form; @out gets the value,
 * @olen its length
 */
static int conv_table(const struct refs_vbr *v, const u8 *val, u32 len,
		      u8 *out, u32 max, u32 *olen, const char **why)
{
	struct refs_page pg = {};
	struct refs_row *rows;
	struct refs_wbulk w = {};
	u8 sum[96] = {};
	const u8 *s;
	u32 n, i, schema, tsa, flags;
	u64 alloc;
	int ret;

	if (len < REFS_IROOT_MIN_FIXED)
		return -REFS_EFSCORRUPTED;
	schema = refs_le32(val + REFS_IROOT_SCHEMA_OFF);
	if (schema != WC_STREAM34 && schema != WC_STREAM31)
		return no(why, "a data attribute of another form");
	tsa = refs_le32(val) - REFS_IROOT_MIN_FIXED;
	if (refs_le32(val) < REFS_IROOT_MIN_FIXED + WC_SUM34_END ||
	    refs_le32(val) > len || tsa > sizeof(sum))
		return -REFS_EFSCORRUPTED;
	s = val + REFS_IROOT_MIN_FIXED;
	flags = refs_le32(s);
	/* the 3.4 summary form: flags at +0x00 with bit 0x1 (F-REC-080) */
	if (!(flags & WC_SUM_FLAG_ONE))
		return -REFS_EFSCORRUPTED;
	if (flags & WC_SUM_FLAG_EFS)
		return no(why, "EFS encryption");
	if (flags & ~(WC_SUM_FLAG_ONE | WC_SUM_FLAG_SPARSE))
		return no(why, "data attribute flags of no rule");
	rows = refs_alloc(WC_MAX_ROWS * sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	ret = emb_rows(&pg, val, len, REFS_PAGE_COMPACT, rows, WC_MAX_ROWS, &n,
		       why, "a multi-level stream table");
	for (i = 0; !ret && i < n; i++)
		if (!(rows[i].flags & REFS_ROW_FLAG_COMPACT) ||
		    rows[i].val_len < WC_EXT_FLAGS_OFF + 2)
			ret = no(why, "a stream table row of no rule");
		else if (refs_le16(rows[i].val + WC_EXT_FLAGS_OFF) &
			 WC_EXT_CSUM)
			ret = no(why, "integrity streams");
	if (ret)
		goto out;
	/* the 3.7 summary (F-REC-057 to F-REC-062, F-WR-129) */
	alloc = refs_le64(s + WC_SUM34_ALLOC);
	refs_put_le32(sum + 4, WC_SUM37_HDR);
	refs_put_le64(sum + 0x08, alloc);
	refs_put_le64(sum + 0x10, refs_le64(s + WC_SUM34_SIZE));
	refs_put_le64(sum + 0x18, refs_le64(s + WC_SUM34_VDL));
	refs_put_le64(sum + 0x20, flags & WC_SUM_FLAG_SPARSE ?
			      refs_le64(s + WC_SUM34_BYTES) : alloc);
	refs_put_le32(sum + WC_SUM37_FLAGS, flags);
	w.v = v;
	w.schema = refs_wver_key(v) == 14 ? WC_STREAM314 : WC_STREAM34;
	w.tsa = sum;
	w.tsa_len = sizeof(sum);
	w.root16 = refs_le16(val + WC_IR_16);
	w.vol_value = refs_le16(val + WC_IR_VOL);
	/* 376 on 3.7 (the fixed size); on 3.14 the old length */
	w.emb_size = refs_wver_key(v) == 14 ? len : 0;
	w.plain_keys = true;
	ret = refs_wbulk_embedded(&w, rows, n, out, max, olen);
	if (ret == -E2BIG)
		ret = no(why, "a stream table that does not fit");
	if (!ret)
		root_keep(out, val, w.schema,
			  refs_le64(val + REFS_IROOT_ROW_COUNT_OFF));
out:
	refs_free(rows);
	return ret;
}

/* The attribute type of a simple key, 0 when the key is not simple */
static u16 simple_type(const struct refs_row *r)
{
	if (r->key_len < WC_PREFIX + WC_SIMPLE_HDR ||
	    refs_le16(r->key + WC_PREFIX + 2))
		return 0;
	return refs_le16(r->key + WC_PREFIX);
}

/*
 * A simple key in the composite form of F-WR-129: the prefix kept, then
 * u16 @form, 0x8000, the type, u16 @sub and the name (the simple key's
 * bytes after its 4-byte header). @k gets it; return its length.
 */
static u16 comp_key(const struct refs_row *r, u16 form, u16 sub, u8 *k)
{
	u16 nl = r->key_len - WC_PREFIX - WC_SIMPLE_HDR;

	memcpy(k, r->key, WC_PREFIX);
	refs_put_le16(k + WC_PREFIX, form);
	refs_put_le16(k + WC_PREFIX + 2, 0x8000);
	refs_put_le16(k + WC_PREFIX + 4, simple_type(r));
	refs_put_le16(k + WC_PREFIX + 6, sub);
	memcpy(k + WC_PREFIX + WC_COMP_HDR,
	       r->key + WC_PREFIX + WC_SIMPLE_HDR, nl);
	return WC_PREFIX + WC_COMP_HDR + nl;
}

/* Working storage of one conversion (large: heap) */
struct wc_work {
	struct refs_page pg;
	u8 arena[WC_ARENA];
	u32 used;
	u32 nold;
	int err;
	struct refs_row old[WC_MAX_ROWS];
	struct refs_row rows[WC_MAX_ROWS + 1];
	u8 keys[WC_MAX_ROWS + 1][WC_PREFIX + WC_COMP_HDR + 2 * 255 + 8];
	u8 elem[WC_ELEM_VAL];
	u8 table[REFS_WCONV_MAX];
};

static int gather_cb(void *ctx, const struct refs_row *row)
{
	struct wc_work *w = ctx;
	struct refs_row *o;
	u32 need = row->key_len + row->val_len;

	if (w->nold >= WC_MAX_ROWS || need > WC_ARENA - w->used) {
		w->err = -E2BIG;
		return w->err;
	}
	o = &w->old[w->nold++];
	*o = *row;
	memcpy(w->arena + w->used, row->key, row->key_len);
	o->key = w->arena + w->used;
	memcpy(w->arena + w->used + row->key_len, row->val, row->val_len);
	o->val = w->arena + w->used + row->key_len;
	w->used += need;
	return 0;
}

/*
 * The rows of the old record into @w->old: borrowed from the record when
 * they are in it, copied when they lie in pages below it (read through
 * @pc and @cmap; without them such a record is refused)
 */
static int gather(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		  const u8 *rec, u32 len, u64 table_id, struct wc_work *w,
		  bool *spilled, const char **why)
{
	struct refs_tree t = {};
	int ret;

	*spilled = !!refs_le64(rec + REFS_IROOT_PAGES_BELOW_OFF);
	if (!*spilled)
		return emb_rows(&w->pg, rec, len, 0, w->old, WC_MAX_ROWS,
				&w->nold, why, "rows in a page below the record");
	if (!pc || !cmap)
		return no(why, "rows in a page below the record");
	t.pc = pc;
	t.cmap = cmap;
	t.table_id = table_id;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, gather_cb, w, NULL);
	if (w->err == -E2BIG)
		return no(why, "too many rows");
	return ret < 0 ? ret : 0;
}

/* The rows of an old record in the target form, into @w->rows */
static int conv_rows(const struct refs_vbr *v, struct wc_work *w, u32 n,
		     bool dir, u32 *nout, const char **why)
{
	bool data = false;
	u32 i, j = 0, tlen;
	u16 t;
	int ret;

	for (i = 0; i < n; i++) {
		const struct refs_row *r = &w->old[i];
		struct refs_row *o = &w->rows[j];

		t = simple_type(r);
		if (r->flags)
			return no(why, "a record row of no rule");
		if (r->key_len > sizeof(w->keys[0]) - WC_SIMPLE_HDR)
			return -REFS_EFSCORRUPTED;
		*o = *r;
		o->key = w->keys[j];
		switch (t) {
		case WC_T_N38:
			/* the key is the type alone (F-WR-043) */
			if (!dir || r->key_len != WC_PREFIX + 6 ||
			    refs_le16(r->key + WC_PREFIX + 4))
				return no(why, "a name row of no rule");
			memcpy(w->keys[j], r->key, WC_PREFIX);
			refs_put_le16(w->keys[j] + WC_PREFIX, 1);
			refs_put_le16(w->keys[j] + WC_PREFIX + 2, 0x8000);
			refs_put_le16(w->keys[j] + WC_PREFIX + 4, WC_T_N38);
			refs_put_le16(w->keys[j] + WC_PREFIX + 6, 0);
			o->key_len = WC_PREFIX + WC_COMP_HDR;
			j++;
			break;
		case WC_T_I30:
		case WC_T_STREAM:
			if (t == WC_T_I30 && !dir)
				return no(why, "a row of no rule");
			/* one part, starting at 0 (F-STRM-007) */
			if (refs_le32(r->key) != r->val_len ||
			    refs_le32(r->key + 4))
				return no(why, "a named stream split over rows");
			o->key_len = comp_key(r, 2, WC_SUB_NAME, w->keys[j]);
			j++;
			break;
		case WC_T_DATA:
			if (dir || data || r->key_len != WC_PREFIX + 6 ||
			    refs_le16(r->key + WC_PREFIX + 4))
				return no(why, "a data row of no rule");
			data = true;
			ret = conv_table(v, r->val, r->val_len, w->table,
					 sizeof(w->table), &tlen, why);
			if (ret)
				return ret;
			/* the element row */
			memset(w->keys[j], 0, WC_ELEM_KEY);
			refs_put_le32(w->keys[j], WC_ELEM_VAL);
			refs_put_le16(w->keys[j] + WC_PREFIX, 2);
			refs_put_le16(w->keys[j] + WC_PREFIX + 2, 0x8000);
			refs_put_le16(w->keys[j] + WC_PREFIX + 4, WC_T_DATA);
			refs_put_le16(w->keys[j] + WC_PREFIX + 6, WC_SUB_ELEM);
			refs_put_le64(w->keys[j] + WC_PREFIX + WC_COMP_HDR, 8);
			refs_put_le64(w->keys[j] + WC_PREFIX + WC_COMP_HDR + 8,
				      8);
			refs_put_le64(w->keys[j] + WC_PREFIX + WC_COMP_HDR + 16,
				      1);
			memset(w->elem, 0, sizeof(w->elem));
			refs_put_le64(w->elem, WC_ELEM_NEXT);
			refs_put_le64(w->elem + 8, 1);
			*o = (struct refs_row){ .key = w->keys[j],
						.key_len = WC_ELEM_KEY,
						.val = w->elem,
						.val_len = WC_ELEM_VAL };
			j++;
			/* the table row */
			memcpy(w->keys[j], w->keys[j - 1], WC_ELEM_KEY);
			refs_put_le32(w->keys[j], tlen);
			refs_put_le64(w->keys[j] + WC_PREFIX + WC_COMP_HDR,
				      WC_TABLE_ID);
			refs_put_le64(w->keys[j] + WC_PREFIX + WC_COMP_HDR + 16,
				      0);
			w->rows[j] = (struct refs_row){
				.key = w->keys[j], .key_len = WC_ELEM_KEY,
				.val = w->table, .val_len = tlen,
				.flags = REFS_ROW_FLAG_EMBEDDED };
			j++;
			break;
		default:
			return no(why, t == 0xC0 ? "a reparse point" :
				  t == 0xD0 || t == 0xE0 ?
				  "extended attributes" :
				  t == 0x100 ? "EFS encryption" :
				  "a row of no rule");
		}
	}
	if (!dir && !data)
		return no(why, "a file without a data row");
	*nout = j;
	return 0;
}

/* The standard information's features F-WR-129 does not cover */
static int si_check(const u8 *rec, const char **why)
{
	const u8 *si = rec + REFS_WREC_SI0;
	u32 attr = refs_le32(si + REFS_WREC_SI_ATTR);

	if ((attr & WC_ATTR_REPARSE) || refs_le32(si + REFS_WREC_SI_REPARSE) ||
	    refs_le32(si + REFS_WREC_SI_EA))
		return no(why, (attr & WC_ATTR_EA) ? "extended attributes" :
			  "a reparse point");
	if (attr & WC_ATTR_EA)
		return no(why, "extended attributes");
	if (attr & WC_ATTR_EFS)
		return no(why, "EFS encryption");
	if (attr & WC_ATTR_INTEGRITY)
		return no(why, "integrity streams");
	return 0;
}

/* The name row of a folder's rows @w->rows, taken out into @name and @buf */
static int name_out(struct wc_work *w, u32 *n, struct refs_row *name, u8 *buf,
		    u32 max, const char **why)
{
	u32 i;

	for (i = 0; i < *n; i++) {
		const struct refs_row *r = &w->rows[i];

		if (r->key_len != WC_PREFIX + WC_COMP_HDR ||
		    refs_le16(r->key + WC_PREFIX + 4) != WC_T_N38)
			continue;
		if (r->key_len + r->val_len > max)
			return -ENOSPC;
		memcpy(buf, r->key, r->key_len);
		memcpy(buf + r->key_len, r->val, r->val_len);
		*name = (struct refs_row){ .key = buf, .key_len = r->key_len,
					   .val = buf + r->key_len,
					   .val_len = r->val_len };
		for (--*n; i < *n; i++)
			w->rows[i] = w->rows[i + 1];
		return 0;
	}
	return no(why, "a folder without a name row");
}

/* @name: a folder's name row is left out of the result (name_out()) */
static int from34(const struct refs_vbr *v, const struct refs_pctx *pc,
		  const struct refs_cmap *cmap, const u8 *rec, u32 len,
		  bool dir, u64 table_id, u8 *out, u32 max, u32 *out_len,
		  struct refs_row *name, u8 *nbuf, u32 nmax, const char **why)
{
	struct refs_wbulk b = {};
	struct wc_work *w;
	bool spilled;
	u32 m, schema;
	int ret = si_check(rec, why);

	if (ret)
		return ret;
	w = refs_zalloc(sizeof(*w));
	if (!w)
		return -ENOMEM;
	ret = gather(pc, cmap, rec, len, table_id, w, &spilled, why);
	if (!ret)
		ret = conv_rows(v, w, w->nold, dir, &m, why);
	if (!ret && name)
		ret = name_out(w, &m, name, nbuf, nmax, why);
	if (ret)
		goto out;
	schema = refs_wver_key(v) == 14 ? (dir ? WC_DIR314 : WC_FILE314) :
				  (dir ? WC_DIR37 : WC_FILE37);
	b.v = v;
	b.table_id = table_id;
	b.schema = schema;
	b.tsa = rec + REFS_WREC_SI0;
	b.tsa_len = REFS_WREC_SI_LEN;
	b.root16 = refs_le16(rec + WC_IR_16);
	b.vol_value = refs_le16(rec + WC_IR_VOL);
	ret = refs_wbulk_embedded(&b, w->rows, m, out, max, out_len);
	/*
	 * a result Windows would put into a new page below: refused (the
	 * page-reference root of F-WR-129 is not built here). On 3.14 the
	 * bound is a quarter of the metadata page (F-WR-114 part 2); the
	 * caller takes off the row's key.
	 */
	if (ret == -E2BIG ||
	    (!ret && spilled && refs_wver_key(v) == 14 &&
	     *out_len > ((u64)v->cluster_size * v->clusters_per_page / 4 &
			 ~7ULL)))
		ret = no(why, "a record that stays in a page below it");
	if (!ret)
		root_keep(out, rec, schema,
			  refs_le64(rec + REFS_IROOT_ROW_COUNT_OFF) + !dir -
			  !!name);
out:
	refs_free(w);
	return ret;
}

/* The rows of a 3.7 record F-WR-129's 3.7 to 3.14 pair holds (rows37()) */
#define WC_T_N39	0x39
#define WC_SUB_N39	0x0D

struct wc_rows37 {
	bool dir;
	u32 tables;
	const char *why;
};

/* A 3.7 data stream table: one level, no feature F-WR-129 leaves out */
static int table37(const struct refs_row *r, const char **why)
{
	struct refs_page pg = {};
	struct refs_row e;
	u32 i, flags;
	int ret;

	if (r->val_len < REFS_IROOT_MIN_FIXED ||
	    refs_le32(r->val + REFS_IROOT_SCHEMA_OFF) != WC_STREAM34)
		return no(why, "a data attribute of another form");
	if (refs_le32(r->val) < REFS_IROOT_MIN_FIXED + WC_SUM37_FLAGS + 4 ||
	    refs_le32(r->val) > r->val_len)
		return -REFS_EFSCORRUPTED;
	flags = refs_le32(r->val + REFS_IROOT_MIN_FIXED + WC_SUM37_FLAGS);
	if (flags & WC_SUM_FLAG_EFS)
		return no(why, "EFS encryption");
	if (flags & ~(WC_SUM_FLAG_ONE | WC_SUM_FLAG_SPARSE))
		return no(why, "data attribute flags of no rule");
	ret = refs_node_embedded(&pg, r->val, r->val_len, 0, REFS_PAGE_COMPACT);
	if (ret)
		return ret;
	if (pg.level || pg.pages_below)
		return no(why, "a multi-level stream table");
	for (i = 0; i < pg.nrows; i++) {
		refs_page_row(&pg, i, &e);
		if (!(e.flags & REFS_ROW_FLAG_COMPACT) ||
		    e.val_len < WC_EXT_FLAGS_OFF + 2)
			return no(why, "a stream table row of no rule");
		if (refs_le16(e.val + WC_EXT_FLAGS_OFF) & WC_EXT_CSUM)
			return no(why, "integrity streams");
	}
	return 0;
}

static int rows37_cb(void *ctx, const struct refs_row *r)
{
	struct wc_rows37 *c = ctx;
	const u8 *k = r->key + WC_PREFIX;
	u16 t, sub;

	if (r->key_len < WC_PREFIX + WC_COMP_HDR ||
	    (refs_le16(k) != 1 && refs_le16(k) != 2) ||
	    refs_le16(k + 2) != 0x8000)
		return no(&c->why, "a key of another form");
	t = refs_le16(k + 4);
	sub = refs_le16(k + 6);
	switch (t) {
	case WC_T_N39:
		if (sub == WC_SUB_N39 && !r->flags)
			return 0;
		break;
	case WC_T_N38:
		/*
		 * a folder's 0x38 row in the 3.7 key form (01 00 00 80 38 00
		 * 00 00): every folder record that holds one converts by the
		 * 3.7 to 3.14 rule with the row kept byte for byte, key and
		 * value (F-WR-129 Q-120, V: the root, System Volume
		 * Information and every user folder of lab q107)
		 */
		if (c->dir && !sub && !r->flags)
			return 0;
		break;
	case WC_T_I30:
		if (c->dir && sub == WC_SUB_NAME && !r->flags)
			return 0;
		break;
	case WC_T_STREAM:
		if (sub == WC_SUB_NAME && !r->flags)
			return 0;
		break;
	case WC_T_DATA:
		if (c->dir || sub != WC_SUB_ELEM)
			break;
		if (!r->flags)
			return 0;	/* the element row */
		if (r->flags != REFS_ROW_FLAG_EMBEDDED || c->tables++)
			break;
		return table37(r, &c->why);
	case 0xC0:
		return no(&c->why, "a reparse point");
	case 0xD0:
	case 0xE0:
		return no(&c->why, "extended attributes");
	case 0x100:
		return no(&c->why, "EFS encryption");
	}
	return no(&c->why, "a row of no rule");
}

/*
 * F-WR-129 "Not covered", for a 3.7 record: what its 3.7 to 3.14 pair
 * (nos37-314: names 0x39, $I30 0x90, named streams 0xB0, the data element
 * and its one-level 0x1A0 table) and the folders of Q-120 (their 0x38 row)
 * do not hold is refused; the rows of a
 * record whose rows lie in a page below are read through @pc
 */
static int rows37(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		  const u8 *rec, u32 len, bool dir, u64 table_id,
		  const char **why)
{
	struct wc_rows37 c = { .dir = dir };
	struct refs_page pg = {};
	struct refs_tree t = {};
	struct refs_row r;
	u32 i;
	int ret = si_check(rec, why);

	if (ret)
		return ret;
	if (refs_le64(rec + REFS_IROOT_PAGES_BELOW_OFF) && (!pc || !cmap))
		return no(why, "rows in a page below the record");
	if (!refs_le64(rec + REFS_IROOT_PAGES_BELOW_OFF)) {
		/* one level: its rows as they lie in the record */
		ret = refs_node_embedded(&pg, rec, len, 0, 0);
		for (i = 0; !ret && i < pg.nrows; i++) {
			refs_page_row(&pg, i, &r);
			ret = rows37_cb(&c, &r);
		}
	} else {
		t.pc = pc;
		t.cmap = cmap;
		t.table_id = table_id;
		t.emb = rec;
		t.emb_len = len;
		ret = refs_tree_iter(&t, rows37_cb, &c, NULL);
	}
	if (ret == -EOPNOTSUPP)
		return no(why, c.why);
	if (ret < 0)
		return ret;
	if (!dir && !c.tables)
		return no(why, "a file without a data row");
	return 0;
}

static int from37(const struct refs_vbr *v, const struct refs_pctx *pc,
		  const struct refs_cmap *cmap, const u8 *rec, u32 len,
		  bool dir, u64 table_id, u8 *out, u32 max, u32 *out_len,
		  const char **why)
{
	struct refs_wbulk b = {};
	struct wc_work *w;
	u32 schema = dir ? WC_DIR314 : WC_FILE314, n;
	int ret;

	if (len > max)
		return -ENOSPC;
	ret = rows37(pc, cmap, rec, len, dir, table_id, why);
	if (ret)
		return ret;
	if (refs_le64(rec + REFS_IROOT_PAGES_BELOW_OFF)) {
		/* the schema words only; a page below stays untouched */
		memcpy(out, rec, len);
		refs_put_le32(out + REFS_IROOT_SCHEMA_OFF, schema);
		refs_put_le32(out + WC_IR_SCHEMA2, schema);
		*out_len = len;
		return 0;
	}
	/*
	 * one level: the rows laid out again in key order, the length kept
	 * (F-WR-129 "From 3.7 to 3.14", corrected by Q-120: the rows of a
	 * file record too, the element row before the table row where
	 * Server 2022 wrote them the other way round)
	 */
	w = refs_zalloc(sizeof(*w));
	if (!w)
		return -ENOMEM;
	ret = emb_rows(&w->pg, rec, len, 0, w->old, WC_MAX_ROWS, &n, why,
		       "too many rows");
	if (ret)
		goto out;
	b.v = v;
	b.table_id = table_id;
	b.schema = schema;
	b.tsa = rec + REFS_WREC_SI0;
	b.tsa_len = REFS_WREC_SI_LEN;
	b.root16 = refs_le16(rec + WC_IR_16);
	b.vol_value = refs_le16(rec + WC_IR_VOL);
	b.emb_size = len;
	ret = refs_wbulk_embedded(&b, w->old, n, out, max, out_len);
	if (ret == -E2BIG)
		ret = no(why, "a record that does not fit");
	if (!ret) {
		u8 *ir = out;

		root_keep(ir, rec, schema,
			  refs_le64(rec + REFS_IROOT_ROW_COUNT_OFF));
	}
out:
	refs_free(w);
	return ret;
}

/*
 * F-WR-129: the rule holds at 4 KiB clusters on 512-byte and on 4096-byte
 * sectors (its "4Kn" pairs k34-37, k34-314, k37-314, 2026-12-13), and at
 * 64 KiB clusters on 512-byte sectors: 3.4 and 3.7 to 3.14 (Q-114 G-9),
 * 3.4 to 3.7 (the pair c3437, 2026-12-13), and on 4096-byte sectors ("4Kn
 * at 64 KiB clusters", V, 2026-12-14: 3.4 to 3.7 and to 3.14, EXP-839).
 */
static bool geometry_covered(const struct refs_vbr *v)
{
	if (v->cluster_size != WC_CLUSTER && v->cluster_size != WC_CLUSTER64)
		return false;
	return v->sector_size == WC_SECTOR || v->sector_size == WC_SECTOR_4KN;
}

/**
 * refs_wconv_record() - an old-form record in the form of the volume's
 *	version (F-WR-129)
 * @v: the volume's boot sector: the target version and its geometry
 * @rec: the record, a row value starting with its index root
 * @len: its length
 * @pc: page context to read the pages below a record whose rows lie there;
 *	NULL refuses such a record
 * @cmap: the volume's container map, with @pc
 * @dir: a directory's own record (a 0x10 row), else a file record (a 0x30
 *	sub-type 1 row)
 * @table_id: the table that holds the record (F-REC-008), for the pages
 *	the result would have (it has none)
 * @out: gets the converted record
 * @max: room in @out (REFS_WCONV_MAX)
 * @out_len: set to its length
 * @row_flags: the holding row's flags, changed as the conversion says
 *	(from 3.1 and 3.4: 0x1; from 3.7: kept)
 * @why: set to a short reason on -EOPNOTSUPP, for the log line
 *
 * Return: 0; -EINVAL for a record that needs no conversion or a bad
 * argument; -EOPNOTSUPP with @why for a record F-WR-129 does not cover;
 * -REFS_EFSCORRUPTED, -ENOSPC, -ENOMEM.
 */
int refs_wconv_record(const struct refs_vbr *v, const struct refs_pctx *pc,
		      const struct refs_cmap *cmap, const u8 *rec, u32 len,
		      bool dir, u64 table_id, u8 *out, u32 max, u32 *out_len,
		      u16 *row_flags, const char **why)
{
	enum refs_wconv_from kind;
	int ret;

	*why = NULL;
	if (!v || !rec || !out || !out_len || !row_flags || v->v1x ||
	    v->major != 3)
		return -EINVAL;
	if (len < REFS_REC_IHDR_OFF ||
	    refs_le32(rec) != REFS_REC_IHDR_OFF ||
	    refs_le16(rec + REFS_IROOT_FIXED_SIZE_OFF) != REFS_IROOT_MIN_FIXED)
		return -REFS_EFSCORRUPTED;
	kind = refs_wconv_kind(refs_wver_key(v), refs_le32(rec + REFS_IROOT_SCHEMA_OFF),
			       dir);
	if ((kind == REFS_WCONV_FROM34 || kind == REFS_WCONV_FROM37) &&
	    !geometry_covered(v))
		return no(why, "a cluster or sector size the conversion rule does not cover");
	switch (kind) {
	case REFS_WCONV_FROM34:
		ret = from34(v, pc, cmap, rec, len, dir, table_id, out, max,
			     out_len, NULL, NULL, 0, why);
		if (!ret)
			*row_flags = REFS_ROW_FLAG_EMBEDDED;
		return ret;
	case REFS_WCONV_FROM37:
		/*
		 * F-WR-129's 3.7 to 3.14 rule, on a 3.7 source (flags 0x26)
		 * and on a volume of 3.4 origin alike: there a 3.7 record is
		 * one Server 2022 converted, and Server 2025 converts every
		 * such folder and file record by the same rule (Q-120, V:
		 * all 8 folder and 15 file records of lab q107)
		 */
		return from37(v, pc, cmap, rec, len, dir, table_id, out, max,
			      out_len, why);
	case REFS_WCONV_OTHER:
		return no(why, "a record of another version");
	default:
		return -EINVAL;
	}
}

/**
 * refs_wconv_dir_split() - a 3.4 folder record whose rows do not fit a 3.7
 *	record, converted without its name row (F-WR-129 "Spilled records",
 *	F-WR-138)
 * @v: as refs_wconv_record(), 3.7
 * @pc: as refs_wconv_record()
 * @cmap: as refs_wconv_record()
 * @rec: as refs_wconv_record(), rows in a page below it
 * @len: its length
 * @table_id: the folder's own table
 * @out: gets the converted record, one level
 * @max: room in @out
 * @out_len: set to its length
 * @name: gets the name row in the new form, in @nbuf
 * @nbuf: its bytes
 * @nmax: room in @nbuf
 * @why: as refs_wconv_record()
 *
 * The caller puts @name into the record, whose rows go to a new page then: the
 * root over one leaf that a long name has on 3.7.
 *
 * Return: as refs_wconv_record().
 */
int refs_wconv_dir_split(const struct refs_vbr *v, const struct refs_pctx *pc,
			 const struct refs_cmap *cmap, const u8 *rec, u32 len,
			 u64 table_id, u8 *out, u32 max, u32 *out_len,
			 struct refs_row *name, u8 *nbuf, u32 nmax,
			 const char **why)
{
	*why = NULL;
	if (refs_wver_key(v) != 7 || len < REFS_REC_IHDR_OFF ||
	    refs_wconv_kind(7, refs_le32(rec + REFS_IROOT_SCHEMA_OFF), true) !=
	    REFS_WCONV_FROM34)
		return -EINVAL;
	if (!geometry_covered(v))
		return no(why, "a cluster or sector size the conversion rule does not cover");
	return from34(v, pc, cmap, rec, len, true, table_id, out, max, out_len,
		      name, nbuf, nmax, why);
}

/**
 * refs_wconv_unspill() - the rows of a 3.14 record that lie in pages below
 *	it, laid out again as the record itself (F-WR-129 "After the
 *	conversion, a write")
 * @v: the volume's boot sector (3.14)
 * @pc: page context to read the pages below the record
 * @cmap: the volume's container map
 * @rec: the record (schema 0x1E0 or 0x1F0) with pages below
 * @len: its length
 * @table_id: the table that holds the record (F-REC-008), whose ID its
 *	pages carry
 * @out: gets the record at level 0, fit to size (F-WR-095)
 * @max: room in @out: the most bytes the result may take
 * @out_len: set to its length
 *
 * Windows' first write to such a record (an append, a first named stream,
 * a new hard link) brings the rows back into the record when they fit, at
 * level 0, and frees the page; the caller applies its edit to the result
 * and gives the old pages back. The index root keeps its fields as a
 * conversion keeps them (root_keep()); the rows keep their keys, values
 * and flags.
 *
 * Return: 0; -E2BIG when the rows do not fit @max (the caller keeps the
 * page); -EINVAL for a record that is not a 3.14 record with pages below;
 * an error of the read.
 */
int refs_wconv_unspill(const struct refs_vbr *v, const struct refs_pctx *pc,
		       const struct refs_cmap *cmap, const u8 *rec, u32 len,
		       u64 table_id, u8 *out, u32 max, u32 *out_len)
{
	struct refs_wbulk b = {};
	struct wc_work *w;
	const char *why = NULL;
	bool spilled;
	u32 schema;
	int ret;

	if (!v || !pc || !cmap || !rec || !out || !out_len || v->v1x ||
	    v->major != 3 || refs_wver_key(v) != 14 || len < REFS_REC_IHDR_OFF ||
	    refs_le32(rec) != REFS_REC_IHDR_OFF ||
	    refs_le16(rec + REFS_IROOT_FIXED_SIZE_OFF) != REFS_IROOT_MIN_FIXED ||
	    !refs_le64(rec + REFS_IROOT_PAGES_BELOW_OFF))
		return -EINVAL;
	schema = refs_le32(rec + REFS_IROOT_SCHEMA_OFF);
	if (schema != WC_FILE314 && schema != WC_DIR314)
		return -EINVAL;
	w = refs_zalloc(sizeof(*w));
	if (!w)
		return -ENOMEM;
	ret = gather(pc, cmap, rec, len, table_id, w, &spilled, &why);
	if (ret == -EOPNOTSUPP)
		ret = -E2BIG;	/* more rows than the work area */
	if (ret)
		goto out;
	b.v = v;
	b.table_id = table_id;
	b.schema = schema;
	b.tsa = rec + REFS_WREC_SI0;
	b.tsa_len = REFS_WREC_SI_LEN;
	b.root16 = refs_le16(rec + WC_IR_16);
	b.vol_value = refs_le16(rec + WC_IR_VOL);
	ret = refs_wbulk_embedded(&b, w->old, w->nold, out, max, out_len);
	if (ret == -ENOSPC || (!ret && *out_len > max))
		ret = -E2BIG;	/* larger than @max */
	if (!ret)
		root_keep(out, rec, schema, w->nold);
out:
	refs_free(w);
	return ret;
}
