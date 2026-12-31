// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_rec.c - the rows of object 0x600 (root directory) and object
 * 0x520 (system directory) of a fresh volume (spec 040 part G, F-WR-037,
 * F-WR-043, F-WR-044, F-WR-069, F-WR-072, F-WR-095, F-WR-106, F-WR-110,
 * F-REC-009 to F-REC-026, F-REC-056 to F-REC-062, F-BTREE-047, F-BTREE-065,
 * F-BTREE-067, F-NS-004, F-OBJ-025 to F-OBJ-028). Userspace only.
 *
 * Built from the facts, every byte:
 *  - the rows of both tables, their keys and flags (0x10 row of both, three
 *    0x20 ID rows and three 0x30 name rows with the system files on 3.4 and
 *    3.7), their order (type, then file number or name);
 *  - the standard information of every record (128 bytes, F-WR-110): the
 *    four times, the attributes (0x20 on the system files, 0 on the
 *    directories, 0x8000 on the root with -I, F-WR-072), the security
 *    reference (F-WR-106), the file number or counter at +0x58 and u8 1 at
 *    +0x70, every other byte 0;
 *  - the name row of the two directory records (F-WR-110): 0x38 on 3.4,
 *    0x39 on 3.7 and 3.14; the leftover bytes Windows leaves in the 0x38
 *    value are free, written as zeros;
 *  - the 0x90 `$I30` row with its 128-byte constant body (F-WR-043), 148
 *    bytes long on 3.4 and 140 on 3.7 and 3.14;
 *  - the rows inside the three system files and the `$R` value (F-WR-037),
 *    the empty data stream table (F-WR-095, F-WR-110);
 *  - index root +0x14 = 2 and +0x16 (F-BTREE-065, F-WR-037);
 *  - the size of every record (refs_wbulk_embedded(), F-WR-095, F-WR-110).
 *
 * The padding of a 0x20 value is free (F-NS-004): zeros. The standard
 * information, the `$I30` row and the name row come from the shared core
 * (refs_wrec.c), which the namespace writer uses for new records.
 */
#include <errno.h>
#include <string.h>

#include "refs_le.h"
#include "refs_mkfs_rec.h"
#include "refs_util.h"
#include "refs_wbulk.h"
#include "refs_wobj.h"
#include "refs_wpage.h"
#include "refs_wrec.h"
#include "refs_wver.h"

#define ARENA_SIZE	32768
#define STD_LEN		128
#define STREAM_SUM_LEN	96
#define ATTR_PREFIX	8

#define ATTR_DATA	0x80
#define ATTR_STREAM	0xB0

/* 3.1 and 3.2 (F-WR-127): schemas and the empty stream table's length */
#define SCHEMA_FILE31	0x110
#define SCHEMA_DIR31	0x170
#define SCHEMA_STREAM31	0x120
#define STREAM31_LEN	352
#define IROOT16_OFF	0x16
#define IHDR_FREE_OFF	0x08

/* Key types of a directory table (F-NS-002 to F-NS-005) */
#define KEY_OWN		0x10
#define KEY_ID		0x20
#define KEY_NAME	0x30

/* The parent of both directory records' own names: the root (F-WR-110) */
#define NAME_PARENT	0x600

/* The system files of 0x520 on 3.4 and 3.7 (F-WR-037) */
enum sysfile_kind {
	SYS_NONE,	/* no attribute row */
	SYS_DATA,	/* an unnamed data stream table with no extent */
	SYS_REPARSE,	/* one named row `$R`, no unnamed data */
};

/*
 * In the order of the names: the ID row's file number, which is also the
 * record's own +0x58 (F-WR-037), and the security reference (F-WR-037,
 * F-WR-106: row A, or none on `Security Descriptor Stream`)
 */
static const struct {
	const char *name;
	enum sysfile_kind kind;
	u64 number;
	bool sd;
} sysfiles[REFS_WFMT_MAX_SYSFILES] = {
	{ "Reparse Index", SYS_REPARSE, 0x400, true },
	{ "Security Descriptor Stream", SYS_DATA, 0x200, false },
	{ "Volume Direct IO File", SYS_NONE, 0x100, true },
};

/*
 * The own name of the two directory records (F-WR-110) and, on 3.4, the
 * length of its 0x38 value: 100 bytes for `.`, 140 for `File System
 * Metadata`
 */
static const struct {
	u64 obj;
	const char *name;
	u32 len_34;
} dirnames[2] = {
	{ REFS_WFMT_ROOTDIR, ".", 100 },
	{ REFS_WFMT_SYSDIR, "File System Metadata", 140 },
};

struct arena {
	u8 *p;
	u32 size;
	u32 used;
};

static u8 *ar_get(struct arena *a, u32 n)
{
	u8 *r;

	n = (n + 7) & ~7U;
	if (n > a->size - a->used)
		return NULL;
	r = a->p + a->used;
	a->used += n;
	memset(r, 0, n);
	return r;
}

static u32 put_utf16(u8 *p, const char *s)
{
	u32 n = 0;

	for (; *s; s++, n += 2)
		refs_put_le16(p + n, (u8)*s);
	return n;
}

/* A row of a record: 8-byte prefix (total length, offset 0), the logical key */
static int attr_row(struct arena *a, struct refs_row *r, const u8 *lk,
		    u32 lk_len, const u8 *val, u32 val_len, u16 flags)
{
	u8 *k = ar_get(a, ATTR_PREFIX + lk_len);

	if (!k)
		return -ENOMEM;
	refs_put_le32(k, val_len);
	memcpy(k + ATTR_PREFIX, lk, lk_len);
	r->key = k;
	r->key_len = ATTR_PREFIX + lk_len;
	r->val = val;
	r->val_len = val_len;
	r->flags = flags;
	return 0;
}

/* A directory table row with its key and value copied into the arena */
static int dir_row(struct arena *a, struct refs_row *r, const u8 *key,
		   u32 key_len, const u8 *val, u32 val_len, u16 flags)
{
	u8 *k = ar_get(a, key_len);

	if (!k)
		return -ENOMEM;
	memcpy(k, key, key_len);
	r->key = k;
	r->key_len = key_len;
	r->val = val;
	r->val_len = val_len;
	r->flags = flags;
	return 0;
}

/* Standard information (F-WR-110); a zero @hash leaves the reference 0, 0 */
static void std_fill(u8 *s, u64 ft, u32 attr, u32 hash, u64 number)
{
	struct refs_wrec_si si = {};
	int i;

	for (i = 0; i < 4; i++)
		si.times[i] = ft;
	si.attr = attr;
	if (hash) {
		si.sd_hash = hash;
		si.sd_index = REFS_MKFS_SD_INDEX;
	}
	si.number = number;
	si.links = 1;
	refs_wrec_si_put(s, &si);
}

/* +0x16 where F-WR-037 gives it: 1 at 4 KiB clusters, 2 at 64 KiB */
static u16 sys_root16(const struct refs_vbr *v)
{
	return v->cluster_size == 4096 ? 1 : 2;
}

/**
 * refs_mkfs_rec_table16() - index root +0x16 of a directory table's root page
 * @v: the volume's geometry
 * @obj: 0x600 or 0x520
 * @integrity: -I: integrity streams on the root directory
 *
 * +0x16 is the table's integrity checksum type (F-BTREE-065). Object 0x520's
 * own table root has 1 at 4 KiB and 2 at 64 KiB clusters on 3.4 and 3.7, 0
 * on 3.14 (F-WR-037); the root directory's table root has 1 with -I (set by
 * format, F-WR-072; at 4 KiB clusters, the only size -I is made at); every
 * other root 0.
 *
 * Return: the value.
 */
u16 refs_mkfs_rec_table16(const struct refs_vbr *v, u64 obj, bool integrity)
{
	if (obj == REFS_WFMT_ROOTDIR)
		return integrity ? 1 : 0;
	return obj == REFS_WFMT_SYSDIR && v->minor != 14 ? sys_root16(v) : 0;
}

/*
 * Build the embedded root of one record or table into the arena: @std is the
 * table-specific area. The value is left in the arena; *val and *len say where.
 */
static int emb_build(struct arena *a, const struct refs_vbr *v, u64 table_id,
		     u32 schema, u16 root16, const u8 *std, u32 std_len,
		     const struct refs_row *rows, u32 n, const u8 **val, u32 *len)
{
	struct refs_wbulk w = {};
	u8 *out = a->p + a->used;
	u32 l = 0;
	int ret;

	w.v = v;
	w.table_id = table_id;
	w.schema = schema;
	w.tsa = std;
	w.tsa_len = std_len;
	w.root16 = root16;
	ret = refs_wbulk_embedded(&w, rows, n, out, a->size - a->used, &l);
	if (ret)
		return ret == -ENOSPC ? -ENOMEM : ret;
	*val = out;
	*len = l;
	/* keep the value: the arena moves on without clearing it */
	a->used += (l + 7) & ~7U;
	return 0;
}

/*
 * A root node of 3.1/3.2 at a fixed size (the 400-byte records and the
 * 352-byte stream table of F-WR-127): the page builder's node without the
 * page header, the key index moved to the end of the value (the form of
 * refs_wbulk_embedded(), F-WR-095)
 */
struct emb31 {
	u64 table_id;
	u32 schema;
	u8 level;
	u16 root16;
	const u8 *tsa;
	u32 tsa_len;
	u64 pages_below;
	u64 tree_rows;
	u32 size;
};

static int emb31_build(struct arena *a, const struct refs_vbr *v,
		       const struct emb31 *e, const struct refs_row *rows,
		       u32 n, const u8 **val, u32 *len)
{
	struct refs_wpage_args pa = {};
	u64 lcns[REFS_REF_LCNS] = {};
	u32 ptr = REFS_IROOT_MIN_FIXED + e->tsa_len, head, ks, i;
	struct refs_wpage pg;
	u8 *out, *h;
	int ret;

	pa.v = v;
	pa.table_id = e->table_id;
	pa.schema = e->schema;
	pa.root = true;
	pa.level = e->level;
	pa.lcns = lcns;
	pa.pages_below = e->pages_below;
	pa.tree_rows = e->tree_rows;
	pa.tsa = e->tsa;
	pa.tsa_len = e->tsa_len;
	ret = refs_wpage_init(&pg, &pa);
	for (i = 0; !ret && i < n; i++)
		ret = refs_wpage_add_row(&pg, &rows[i]);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (ret)
		goto out;
	head = ptr + pg.rows_end;
	out = ar_get(a, e->size);
	if (!out || head + REFS_KIDX_ENTRY_SIZE * n > e->size) {
		ret = -ENOMEM;
		goto out;
	}
	memcpy(out, pg.data + REFS_HDR_SIZE, head);
	ks = e->size - ptr - REFS_KIDX_ENTRY_SIZE * n;
	memcpy(out + ptr + ks, pg.data + pg.size - REFS_KIDX_ENTRY_SIZE * n,
	       REFS_KIDX_ENTRY_SIZE * n);
	refs_put_le16(out + IROOT16_OFF, e->root16);
	h = out + ptr;
	refs_put_le32(h + IHDR_FREE_OFF, ks - pg.rows_end);
	refs_put_le32(h + REFS_IHDR_KIDX_START_OFF, ks);
	refs_put_le32(h + REFS_IHDR_KIDX_END_OFF, e->size - ptr);
	*val = out;
	*len = e->size;
out:
	refs_wpage_free(&pg);
	return ret;
}

/* As emb_build(), level 0 at a fixed size */
static int emb_build_sized(struct arena *a, const struct refs_vbr *v,
			   u64 table_id, u32 schema, u16 root16, const u8 *std,
			   u32 std_len, const struct refs_row *rows, u32 n,
			   u32 size, const u8 **val, u32 *len)
{
	const struct emb31 e = { .table_id = table_id, .schema = schema,
				 .root16 = root16, .tsa = std,
				 .tsa_len = std_len, .tree_rows = n,
				 .size = size };

	return emb31_build(a, v, &e, rows, n, val, len);
}

/*
 * A 3.1/3.2 record whose rows live in a leaf page (F-WR-127): the rows go
 * to the page (@in->leaf), the record is a level 1 root of 400 bytes with
 * one index row naming it (key length 0, flag 0x0002, the 0x30-byte page
 * reference), +0x18 pages below 1, +0x20 the rows of the tree
 */
static int rec31_leaf(struct arena *a, const struct refs_mkfs_rec_in *in,
		      u64 table_id, u32 schema, u16 root16, const u8 *std,
		      const struct refs_row *rows, u32 n, const u8 **val,
		      u32 *len)
{
	const struct emb31 e = { .table_id = table_id, .schema = schema,
				 .level = 1, .root16 = root16, .tsa = std,
				 .tsa_len = STD_LEN, .pages_below = 1,
				 .tree_rows = n, .size = REFS_MKFS_REC31_LEN };
	struct refs_pageref ref;
	struct refs_row ir = {};
	u8 *refb = ar_get(a, REFS_REF_ROW_SIZE);
	int ret;

	if (!in->leaf || !refb)
		return -EINVAL;
	ret = in->leaf(in->leaf_ctx, table_id, rows, n, &ref);
	if (!ret)
		ret = refs_pageref_put(refb, REFS_REF_ROW_SIZE, &ref);
	if (ret)
		return ret;
	ir.val = refb;
	ir.val_len = REFS_REF_ROW_SIZE;
	ir.flags = REFS_ROW_FLAG_LAST;
	return emb31_build(a, in->v, &e, &ir, 1, val, len);
}

/*
 * The empty data stream table of `Security Descriptor Stream` (F-WR-095,
 * F-WR-110, F-REC-057): +0x16 as the record's
 */
static int stream_table(struct arena *a, const struct refs_mkfs_rec_in *in,
			u64 obj, const u8 **val, u32 *len)
{
	const struct refs_vbr *v = in->v;
	u8 sum[STREAM_SUM_LEN] = {};

	if (v->minor == 4) {
		refs_put_le32(sum, 1);
	} else {
		refs_put_le32(sum + 4, 0x28);
		refs_put_le32(sum + 0x28, 1);
	}
	/* 3.1, 3.2: schema 0x120, 352 bytes, the 3.4 summary (F-WR-127) */
	if (in->rec31)
		return emb_build_sized(a, v, obj, SCHEMA_STREAM31, sys_root16(v),
				       sum, sizeof(sum), NULL, 0, STREAM31_LEN,
				       val, len);
	return emb_build(a, v, obj, 0x1A0, sys_root16(v), sum, sizeof(sum), NULL,
			 0, val, len);
}

/* ---- the directory records ---- */

/* The `$I30` row of a directory record (F-WR-043), built by the core */
static int i30_row(struct arena *a, const struct refs_vbr *v,
		   struct refs_row *r)
{
	u8 *buf = ar_get(a, REFS_WREC_ROWBUF);

	if (!buf)
		return -ENOMEM;
	return refs_wrec_i30_row(refs_wver_key(v), r, buf, REFS_WREC_ROWBUF);
}

/*
 * The own name row of a directory record (F-WR-110, F-WR-043), built by the
 * core: parent 0x600; on 3.4 the 0x38 value of the length F-WR-110 gives
 * for the name, its times and attributes zero (the leftover bytes Windows
 * leaves there are free)
 */
static int name_attr_row(struct arena *a, const struct refs_vbr *v, u32 idx,
			 struct refs_row *r)
{
	const struct refs_wrec_n38 n38 = { .val_len = dirnames[idx].len_34 };
	const char *name = dirnames[idx].name;
	u8 *buf = ar_get(a, REFS_WREC_ROWBUF);
	u8 *u = ar_get(a, 2 * strlen(name));

	if (!buf || !u)
		return -ENOMEM;
	put_utf16(u, name);
	return refs_wrec_name_row(refs_wver_key(v), NAME_PARENT, u, strlen(name),
				  &n38, r, buf, REFS_WREC_ROWBUF);
}

/* The own record of a directory (key 0x10): standard information and two rows */
static int dir_record(struct arena *a, const struct refs_mkfs_rec_in *in,
		      u64 obj, const u8 **val, u32 *len)
{
	const struct refs_vbr *v = in->v;
	const struct refs_wobj_policy *pol;
	struct refs_row rows[2];
	u8 std[STD_LEN] = {};
	u64 counter = 0;
	u32 schema;
	int ret;

	ret = refs_wobj_policy_get(refs_wver_key(v), &pol);
	if (ret)
		return ret;
	if (pol->rec_counter) {
		const struct refs_wfmt_val *c = obj == REFS_WFMT_ROOTDIR ?
						&pol->fmt_ctr_600 :
						&pol->fmt_ctr_520;

		if (!c->known)
			return -ENODATA;
		counter = c->val;
	}
	/* the root names row B, the 0x520 directory row A (F-WR-106) */
	if (obj == REFS_WFMT_ROOTDIR)
		std_fill(std, in->filetime, refs_mkfs_rootdir_attr(in->integrity),
			 in->root_sd ? in->root_sd : REFS_MKFS_SD_HASH_B,
			 counter);
	else
		std_fill(std, in->filetime, 0, REFS_MKFS_SD_HASH_A, counter);
	schema = v->minor == 4 ? 0x190 : v->minor == 7 ? 0x1D0 : 0x1F0;
	/* key order: the name attribute (0x38, 0x39) before `$I30` (0x90) */
	ret = name_attr_row(a, v, obj == REFS_WFMT_ROOTDIR ? 0 : 1, &rows[0]);
	if (!ret)
		ret = i30_row(a, v, &rows[1]);
	if (!ret && in->rec31)
		return rec31_leaf(a, in, obj, SCHEMA_DIR31, 0, std, rows, 2, val,
				  len);
	if (!ret)
		ret = emb_build(a, v, obj, schema, 0, std, sizeof(std), rows, 2,
				val, len);
	if (ret)
		return ret;
	if (*len != (obj == REFS_WFMT_ROOTDIR ? refs_mkfs_rootdir_size(v->minor) :
		     refs_mkfs_sysdir_size(v->minor)))
		return -EINVAL;
	return 0;
}

/* ---- the system files of 0x520 ---- */

/* The record of one system file (F-WR-037, F-WR-095) */
static int sysfile_record(struct arena *a, const struct refs_mkfs_rec_in *in,
			  u32 idx, const u8 **val, u32 *len)
{
	const struct refs_vbr *v = in->v;
	struct refs_row rows[2];
	u8 std[STD_LEN] = {};
	u8 lk[32] = {};
	u32 n = 0, schema = in->rec31 ? SCHEMA_FILE31 :
			    v->minor == 4 ? 0x180 : 0x1C0;
	/* +0x16: `Security Descriptor Stream` (3.4, 3.7), the others on 3.7 */
	u16 r16 = sysfiles[idx].kind == SYS_DATA || v->minor == 7 ?
		  sys_root16(v) : 0;

	std_fill(std, in->filetime, 0x20,
		 sysfiles[idx].sd ? REFS_MKFS_SD_HASH_A : 0,
		 sysfiles[idx].number);
	if (sysfiles[idx].kind == SYS_DATA) {
		const u8 *st;
		u32 stlen;
		int ret = stream_table(a, in, REFS_WFMT_SYSDIR, &st, &stlen);

		if (ret)
			return ret;
		if (v->minor == 4) {
			refs_put_le16(lk, ATTR_DATA);
			ret = attr_row(a, &rows[n++], lk, 6, st, stlen, 0);
			/* 3.1/3.2: the row in a leaf page (F-WR-127) */
			if (!ret && in->rec31)
				return rec31_leaf(a, in, REFS_WFMT_SYSDIR,
						  schema, r16, std, rows, n,
						  val, len);
		} else {
			u8 *el = ar_get(a, 40);

			if (!el)
				return -ENOMEM;
			/* the stream set header row (F-REC-056) */
			refs_put_le64(el, 0x1001);
			refs_put_le64(el + 8, 1);
			refs_put_le16(lk, 2);
			refs_put_le16(lk + 2, 0x8000);
			refs_put_le16(lk + 4, ATTR_DATA);
			refs_put_le16(lk + 6, 0x0E);
			refs_put_le64(lk + 8, 8);
			refs_put_le64(lk + 16, 8);
			refs_put_le64(lk + 24, 1);
			ret = attr_row(a, &rows[n++], lk, 32, el, 40, 0);
			/* the data row: nested embedded root, flag 0x1 */
			refs_put_le64(lk + 8, 0x1000);
			refs_put_le64(lk + 16, 8);
			refs_put_le64(lk + 24, 0);
			if (!ret)
				ret = attr_row(a, &rows[n++], lk, 32, st, stlen,
					       REFS_ROW_FLAG_EMBEDDED);
		}
		if (ret)
			return ret;
	} else if (sysfiles[idx].kind == SYS_REPARSE) {
		/* value of `$R`: u32 0, body length 0x30, offset 0x0C, zeros */
		u32 vl = v->minor == 4 ? 68 : 60, kl;
		u8 *rv = ar_get(a, vl);
		int ret;

		if (!rv)
			return -ENOMEM;
		refs_put_le32(rv + 4, 0x30);
		refs_put_le16(rv + 8, 0x0C);
		if (v->minor == 4) {
			refs_put_le16(lk, ATTR_STREAM);
			kl = 4 + put_utf16(lk + 4, "$R");
		} else {
			refs_put_le16(lk, 2);
			refs_put_le16(lk + 2, 0x8000);
			refs_put_le16(lk + 4, ATTR_STREAM);
			refs_put_le16(lk + 6, 5);
			kl = 8 + put_utf16(lk + 8, "$R");
		}
		ret = attr_row(a, &rows[n++], lk, kl, rv, vl, 0);
		if (ret)
			return ret;
	}
	if (in->rec31)
		return emb_build_sized(a, v, REFS_WFMT_SYSDIR, schema, r16, std,
				       sizeof(std), rows, n, REFS_MKFS_REC31_LEN,
				       val, len);
	return emb_build(a, v, REFS_WFMT_SYSDIR, schema, r16, std, sizeof(std),
			 rows, n, val, len);
}

/*
 * The 0x20 ID row of a file: u64 0, u16 0x0C, name length, name (F-NS-004);
 * the padding to a multiple of 8 is free: zeros
 */
static int id_row(struct arena *a, struct refs_row *r, u64 number,
		  const char *name, u16 flags)
{
	u8 key[24] = {};
	u32 nb = 2 * strlen(name);
	u8 *val = ar_get(a, 12 + nb);

	if (!val)
		return -ENOMEM;
	refs_put_le16(key, KEY_ID);
	refs_put_le16(key + 2, 0x8000);
	refs_put_le64(key + 8, number);
	refs_put_le16(val + 8, 0x0C);
	refs_put_le16(val + 10, nb);
	put_utf16(val + 12, name);
	return dir_row(a, r, key, sizeof(key), val, (12 + nb + 7) & ~7U, flags);
}

static int name_row(struct arena *a, struct refs_row *r, const char *name,
		    const u8 *val, u32 len, u16 flags)
{
	u8 key[4 + 2 * 32] = {};
	u32 kl = 4 + put_utf16(key + 4, name);

	refs_put_le16(key, KEY_NAME);
	refs_put_le16(key + 2, 1);
	return dir_row(a, r, key, kl, val, len, flags);
}

/**
 * refs_mkfs_rec_rows() - the rows of the root or the system directory table
 * @in: geometry, time, -I
 * @obj: 0x600 or 0x520
 * @out: receives the rows in key order, and the memory behind them
 *
 * Return: 0; -EINVAL for a bad argument or a record of another size than
 * F-WR-069 and F-WR-110 state; -ENOMEM.
 */
int refs_mkfs_rec_rows(const struct refs_mkfs_rec_in *in, u64 obj,
		       struct refs_mkfs_recrows *out)
{
	const struct refs_wobj_policy *pol;
	struct arena a = {};
	struct refs_row *r;
	u16 emb;
	const u8 *val;
	u32 len, i, n = 0;
	u8 key[4] = { KEY_OWN, 0, 0, 0 };
	int ret;

	if (!out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (!in || !in->v || (obj != REFS_WFMT_ROOTDIR && obj != REFS_WFMT_SYSDIR) ||
	    (in->v->minor != 4 && in->v->minor != 7 && in->v->minor != 14))
		return -EINVAL;
	ret = refs_wobj_policy_get(refs_wver_key(in->v), &pol);
	if (ret)
		return ret;
	a.p = refs_alloc(ARENA_SIZE);
	if (!a.p)
		return -ENOMEM;
	a.size = ARENA_SIZE;
	r = out->rows;
	emb = in->v->minor == 4 ? 0 : REFS_ROW_FLAG_EMBEDDED;
	ret = dir_record(&a, in, obj, &val, &len);
	if (!ret)
		ret = dir_row(&a, &r[n++], key, sizeof(key), val, len, emb);
	if (ret)
		goto fail;
	if (obj == REFS_WFMT_SYSDIR && pol->nsysfiles) {
		const u8 *recs[REFS_WFMT_MAX_SYSFILES];
		u32 lens[REFS_WFMT_MAX_SYSFILES];

		for (i = 0; !ret && i < REFS_WFMT_MAX_SYSFILES; i++)
			ret = sysfile_record(&a, in, i, &recs[i], &lens[i]);
		/* ID rows by file number, then name rows by name */
		for (i = REFS_WFMT_MAX_SYSFILES; !ret && i-- > 0;)
			ret = id_row(&a, &r[n++], sysfiles[i].number,
				     sysfiles[i].name, 0);
		for (i = 0; !ret && i < REFS_WFMT_MAX_SYSFILES; i++)
			ret = name_row(&a, &r[n++], sysfiles[i].name, recs[i],
				       lens[i], emb);
		if (ret)
			goto fail;
	}
	out->n = n;
	out->mem = a.p;
	return 0;
fail:
	refs_free(a.p);
	memset(out, 0, sizeof(*out));
	return ret;
}

/**
 * refs_mkfs_rec_free() - release the memory behind the rows
 * @out: the rows from refs_mkfs_rec_rows(); left empty
 */
void refs_mkfs_rec_free(struct refs_mkfs_recrows *out)
{
	if (!out)
		return;
	refs_free(out->mem);
	memset(out, 0, sizeof(*out));
}
