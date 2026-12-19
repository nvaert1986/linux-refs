// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_attr.c - the attribute rows of file and directory records (spec 005
 * FR-010 to FR-013, plan "Records and attributes").
 *
 * A record is an embedded table (F-REC-002), possibly multi-level
 * (F-REC-008); its rows are scanned, never searched (F-BTREE-059). Every
 * row key starts with an 8-byte prefix: the total length of the attribute
 * value and the offset of this row's part (F-REC-027). The logical key
 * after it has one of the shapes of F-REC-078; which form (simple or
 * composite) follows the record's schema, not the volume version
 * (F-REC-082). Values split over several rows are joined only after all
 * parts were checked (F-STRM-007).
 */
#include "refs_attr.h"
#include "refs_ea.h"
#include "refs_le.h"
#include "refs_util.h"

#define PREFIX_LEN		8	/* F-REC-027 */
#define SIMPLE_HDR		4	/* u16 type, u16 0 (F-REC-028) */
#define COMP_HDR		8	/* count, flags, type, second type */
#define COMP_FLAG_COMPACT	0x8000	/* F-REC-030 */
#define SUB_ELEM		0x0E	/* 24-byte stream-set element */
#define SUB_NAME		0x05	/* name */
#define SUB_PARENT_NAME		0x0D	/* parent and name (0x39) */
#define SUB_ATTR_TYPE		0x0C	/* 16-bit attribute type (F-STRM-014) */
#define SUB_STREAM_ID		0x01	/* 64-bit stream ID (F-STRM-014) */
#define ELEM_LEN		24
#define NC_ENTRY		8	/* non-compact sub-key entry */

#define VAL_HDR			0x0C	/* F-REC-043: body offset */
#define VAL_BODY_LEN_OFF	0x04
#define VAL_BODY_OFF_OFF	0x08
#define VAL_DATA_OFF_OFF	0x0C	/* F-REC-047: 0x30 */
#define VAL_DATA_OFF		0x30
#define VAL_IFLAGS_OFF		0x10	/* F-REC-048: integrity flags */
#define VAL_IFLAG_NOENF		0x1	/* checksum enforcement off */
#define VAL_ALLOC_OFF		0x18	/* F-REC-049 */
#define VAL_SIZE_OFF		0x20	/* F-REC-050 */
#define VAL_VDL_OFF		0x28	/* F-REC-051 */
#define VAL_UNKNOWN_OFF		0x38	/* F-REC-053 */
#define VAL_DATA		0x3C	/* F-REC-054 */
#define VAL_SID_OFF		0x3C	/* F-STRM-011 */
#define VAL_REF_BODY		0x68	/* F-STRM-016 */
#define VAL_SNAP_ELEM_OFF	0x44	/* F-FEAT-016 */
#define VAL_SNAP_TIME_OFF	0x4C
#define VAL_SNAP_END		0x54

/**
 * refs_attr_simple_keys() - whether a record's attribute keys are simple
 * @schema: the record's schema
 *
 * Simple keys exactly in records with schema 0x180 or 0x110 (file) and
 * 0x190 or 0x170 (directory); composite keys in all others (F-REC-082).
 * The same records carry the 3.4 summary form (F-REC-080).
 *
 * Return: true for simple keys.
 */
bool refs_attr_simple_keys(u32 schema)
{
	return schema == REFS_SCHEMA_FILE_34 || schema == REFS_SCHEMA_DIRREC_34 ||
	       schema == REFS_SCHEMA_FILE_31 || schema == REFS_SCHEMA_DIRREC_31;
}

static bool all_zero(const u8 *p, u32 n)
{
	while (n--)
		if (*p++)
			return false;
	return true;
}

/* Stream and attribute names: 1 to 255 code units (F-NS-038) */
#define ATTR_NAME_MAX	255

static int key_simple(const u8 *k, u16 len, struct refs_attr *a)
{
	if (len < SIMPLE_HDR + 2 || len % 2 || refs_le16(k + 2))
		return -EOPNOTSUPP;
	a->type = refs_le16(k);
	switch (a->type) {
	case 0x38:
	case REFS_ATTR_DATA:
	case 0xC0:	/* unnamed: two zero bytes (F-REC-028) */
		return len == SIMPLE_HDR + 2 && !refs_le16(k + SIMPLE_HDR) ?
		       0 : -EOPNOTSUPP;
	case 0x90:
	case REFS_ATTR_STREAM:
	case REFS_ATTR_LOGGED:	/* not seen in this form (F-FEAT-042) */
		a->name = k + SIMPLE_HDR;
		a->name_len = (len - SIMPLE_HDR) / 2;
		return a->name_len > ATTR_NAME_MAX ? -REFS_EFSCORRUPTED : 0;
	}
	return -EOPNOTSUPP;
}

static void get_elem(const u8 *p, struct refs_attr *a)
{
	a->has_elem = true;
	a->elem[0] = refs_le64(p);
	a->elem[1] = refs_le64(p + 8);
	a->elem[2] = refs_le64(p + 16);
}

static int key_compact(const u8 *k, u16 len, struct refs_attr *a)
{
	u16 t2 = refs_le16(k + 6);

	a->form = REFS_AKEY_COMPACT;
	a->nsub = refs_le16(k);
	a->type = refs_le16(k + 4);
	/* one sub-key: 0xC0, resident data, the EA attributes (F-FEAT-054) */
	if (a->nsub == 1)
		return len == COMP_HDR && !t2 &&
		       (a->type == 0xC0 || a->type == REFS_ATTR_DATA ||
			a->type == REFS_ATTR_EA_INFO ||
			a->type == REFS_ATTR_EA_LIST) ? 0 : -EOPNOTSUPP;
	if (a->nsub != 2)
		return -EOPNOTSUPP;
	if (t2 == SUB_ELEM && a->type == REFS_ATTR_DATA &&
	    len == COMP_HDR + ELEM_LEN) {
		get_elem(k + COMP_HDR, a);
		return 0;
	}
	if (t2 == SUB_NAME && (a->type == 0x90 || a->type == REFS_ATTR_STREAM ||
			       a->type == REFS_ATTR_LOGGED) &&
	    len >= COMP_HDR + 2 && !(len % 2)) {
		a->name = k + COMP_HDR;
		a->name_len = (len - COMP_HDR) / 2;
		return a->name_len > ATTR_NAME_MAX ? -REFS_EFSCORRUPTED : 0;
	}
	if (t2 == SUB_PARENT_NAME && a->type == 0x39)
		return 0;
	return -EOPNOTSUPP;
}

/*
 * Non-compact form (F-STRM-014): 8-byte header (u16 count, u16 flags with
 * 0x8000 clear, u32 0), an 8-byte entry per sub-key (u16 flags 0, u16
 * type, u16 length, u16 offset from the key start), sub-keys 8-aligned
 * with zero gaps. Only attribute 0x200 with sub-keys 0x0C, 0x01, 0x0E.
 */
static int key_noncompact(const u8 *k, u16 len, struct refs_attr *a)
{
	static const u16 types[3] = { SUB_ATTR_TYPE, SUB_STREAM_ID, SUB_ELEM };
	static const u16 lens[3] = { 2, 8, ELEM_LEN };
	u32 pos = COMP_HDR + 3 * NC_ENTRY, off[3];
	int i;

	a->form = REFS_AKEY_NONCOMPACT;
	a->nsub = refs_le16(k);
	if (a->nsub != 3 || refs_le32(k + 4) || len < pos)
		return -EOPNOTSUPP;
	for (i = 0; i < 3; i++) {
		const u8 *e = k + COMP_HDR + i * NC_ENTRY;

		off[i] = refs_le16(e + 6);
		if (refs_le16(e) || refs_le16(e + 2) != types[i] ||
		    refs_le16(e + 4) != lens[i] || off[i] % 8 || off[i] < pos ||
		    off[i] + lens[i] > len || !all_zero(k + pos, off[i] - pos))
			return -EOPNOTSUPP;
		pos = off[i] + lens[i];
	}
	if (pos != len)
		return -EOPNOTSUPP;
	a->type = refs_le16(k + off[0]);
	if (a->type != REFS_ATTR_STREAMSET)
		return -EOPNOTSUPP;
	a->has_sid = true;
	a->stream_id = refs_le64(k + off[1]);
	get_elem(k + off[2], a);
	return 0;
}

/**
 * refs_attr_key() - classify a logical attribute key by the shapes of
 *	F-REC-078
 * @key: the logical key (after the 8-byte prefix)
 * @len: its length
 * @simple: the record has simple keys (refs_attr_simple_keys())
 * @a: filled with type, form, name, element and stream ID as present;
 *	@a->type is set when it can be read even if the shape is unknown,
 *	0 otherwise
 *
 * Return: 0 for a known shape, -EOPNOTSUPP otherwise.
 */
int refs_attr_key(const u8 *key, u16 len, bool simple, struct refs_attr *a)
{
	memset(a, 0, sizeof(*a));
	a->key = key;
	a->key_len = len;
	if (simple) {
		a->form = REFS_AKEY_SIMPLE;
		if (len >= 2)
			a->type = refs_le16(key);
		return key_simple(key, len, a);
	}
	if (len < COMP_HDR)
		return -EOPNOTSUPP;
	if (refs_le16(key + 2) == COMP_FLAG_COMPACT)
		return key_compact(key, len, a);
	if (refs_le16(key + 2) & COMP_FLAG_COMPACT)
		return -EOPNOTSUPP;
	return key_noncompact(key, len, a);
}

/**
 * refs_attr_set_header() - the key of a stream set's header row
 * @key: a logical attribute key of a 3.7 or 3.14 record (after the 8-byte
 *	prefix)
 * @len: its length
 *
 * The header row (F-FEAT-013) is the element (8, 8, 1) of a set
 * (F-FEAT-012): in the compact key of the unnamed data stream (attribute
 * 0x80, sub-key type 0x0E, F-REC-034) or, on 3.14, in the non-compact key
 * of a named stream's 0x200 set (F-STRM-014, F-STRM-017).
 *
 * Return: true for either key, false for any other.
 */
bool refs_attr_set_header(const u8 *key, u16 len)
{
	struct refs_attr a;

	return !refs_attr_key(key, len, false, &a) && a.has_elem &&
	       a.elem[0] == 8 && a.elem[1] == 8 && a.elem[2] == 1;
}

/* One row of the record: its logical key and its part of the value */
struct apart {
	u8 *key;
	u16 klen;
	u32 total;
	u32 off;
	u32 len;
	u8 *val;
};

struct acoll {
	bool simple;
	u64 holder;
	struct apart *p;
	u32 n;
	u32 max;
};

/* Types whose rows this layer must understand; others may be skipped */
static bool needed_type(const struct refs_attr *a)
{
	return !a->type || a->type == REFS_ATTR_DATA ||
	       a->type == REFS_ATTR_STREAM || a->type == REFS_ATTR_STREAMSET;
}

static int attr_bad(u64 holder, const char *what)
{
	refs_err_ratelimited("record in table 0x%llx: %s",
			     (unsigned long long)holder, what);
	return -REFS_EFSCORRUPTED;
}

static int collect_row(void *ctx, const struct refs_row *row)
{
	struct acoll *c = ctx;
	struct refs_attr a;
	struct apart *p;
	u16 klen;

	if (row->key_len < PREFIX_LEN)
		return attr_bad(c->holder, "attribute key without prefix");
	klen = row->key_len - PREFIX_LEN;
	if (refs_attr_key(row->key + PREFIX_LEN, klen, c->simple, &a)) {
		if (needed_type(&a)) {
			refs_err_ratelimited("record in table 0x%llx: attribute 0x%x with an unknown key shape",
					     (unsigned long long)c->holder, a.type);
			return -EOPNOTSUPP;
		}
		return 0;	/* not used by this layer (FR-012) */
	}
	if (c->n == c->max) {
		u32 m = c->max ? 2 * c->max : 16;
		struct apart *np;

		if (m > U32_MAX / sizeof(*np))
			return -ENOMEM;
		np = refs_zalloc(m * sizeof(*np));
		if (!np)
			return -ENOMEM;
		if (c->n)
			memcpy(np, c->p, c->n * sizeof(*np));
		refs_free(c->p);
		c->p = np;
		c->max = m;
	}
	p = &c->p[c->n];
	p->total = refs_le32(row->key);
	p->off = refs_le32(row->key + 4);
	p->len = row->val_len;
	if (p->off > p->total || p->len > p->total - p->off)
		return attr_bad(c->holder, "attribute part outside its value");
	p->klen = klen;
	p->key = refs_zalloc(klen ? klen : 1);
	p->val = refs_zalloc(p->len ? p->len : 1);
	c->n++;
	if (!p->key || !p->val)
		return -ENOMEM;
	memcpy(p->key, row->key + PREFIX_LEN, klen);
	memcpy(p->val, row->val, p->len);
	return 0;
}

/* Order: logical key (length, then bytes), then part offset */
static int part_cmp(const struct apart *x, const struct apart *y)
{
	int c;

	if (x->klen != y->klen)
		return x->klen < y->klen ? -1 : 1;
	c = memcmp(x->key, y->key, x->klen);
	if (c)
		return c;
	return x->off < y->off ? -1 : x->off > y->off;
}

/* Heap sort: bounded work for any number of parts */
static void sift(struct apart *p, u32 i, u32 n)
{
	for (;;) {
		u32 c = 2 * i + 1;
		struct apart t;

		if (c >= n)
			return;
		if (c + 1 < n && part_cmp(&p[c], &p[c + 1]) < 0)
			c++;
		if (part_cmp(&p[i], &p[c]) >= 0)
			return;
		t = p[i];
		p[i] = p[c];
		p[c] = t;
		i = c;
	}
}

static void sort_parts(struct apart *p, u32 n)
{
	u32 i;

	for (i = n / 2; i-- > 0;)
		sift(p, i, n);
	for (i = n; i-- > 1;) {
		struct apart t = p[0];

		p[0] = p[i];
		p[i] = t;
		sift(p, 0, i);
	}
}

static bool same_key(const struct apart *x, const struct apart *y)
{
	return x->klen == y->klen && !memcmp(x->key, y->key, x->klen);
}

/*
 * Parts [i, j) of one attribute: from offset 0, contiguous, one total,
 * adding up to it (F-STRM-007). Joins them into one value.
 */
static int join(struct acoll *c, u32 i, u32 j, u8 **out)
{
	u32 k, end = 0;
	u8 *v;

	for (k = i; k < j; k++) {
		if (c->p[k].total != c->p[i].total || c->p[k].off != end)
			return attr_bad(c->holder, "split value: gap, overlap or two totals");
		end += c->p[k].len;
	}
	if (end != c->p[i].total)
		return attr_bad(c->holder, "split value shorter than its total");
	if (j - i == 1) {
		*out = NULL;	/* the part itself is the value */
		return 0;
	}
	v = refs_zalloc(end ? end : 1);
	if (!v)
		return -ENOMEM;
	for (k = i; k < j; k++)
		memcpy(v + c->p[k].off, c->p[k].val, c->p[k].len);
	*out = v;
	return 0;
}

/**
 * refs_attr_iter() - deliver every attribute of a record this layer uses
 * @vol: the volume
 * @rv: the record (refs_ns_record())
 * @fn: called once per attribute, with its whole value; returns 0,
 *	REFS_ITER_STOP or a negative errno
 * @ctx: passed to @fn
 *
 * Reads all rows of the record table first (embedded root, child pages of
 * @rv->holder, F-REC-008), checks every part, then joins and delivers the
 * attributes in logical-key order. Rows whose key has an unknown shape are
 * refused when they could belong to an attribute this layer needs (0x80,
 * 0xB0, 0x200 or an unreadable type) and skipped otherwise (FR-012).
 * Attribute values stay valid only during @fn.
 *
 * Return: 0, @fn's negative return, -EOPNOTSUPP or -REFS_EFSCORRUPTED.
 */
int refs_attr_iter(struct refs_volume *vol, const struct refs_recval *rv,
		   refs_attr_fn fn, void *ctx)
{
	struct acoll c = { .simple = refs_attr_simple_keys(rv->rec.schema),
			   .holder = rv->holder };
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .emb = rv->val, .emb_len = rv->len,
			       .table_id = rv->holder };
	u32 i, j;
	int ret;

	ret = refs_tree_iter(&t, collect_row, &c, NULL);
	if (!ret)
		sort_parts(c.p, c.n);
	for (i = 0; !ret && i < c.n; i = j) {
		struct refs_attr a;
		u8 *joined = NULL;

		for (j = i + 1; j < c.n && same_key(&c.p[i], &c.p[j]); j++)
			;
		ret = join(&c, i, j, &joined);
		if (ret)
			break;
		refs_attr_key(c.p[i].key, c.p[i].klen, c.simple, &a);
		a.val = joined ? joined : c.p[i].val;
		a.len = c.p[i].total;
		a.parts = j - i;
		ret = fn(ctx, &a);
		refs_free(joined);
	}
	for (i = 0; i < c.n; i++) {
		refs_free(c.p[i].key);
		refs_free(c.p[i].val);
	}
	refs_free(c.p);
	return ret == REFS_ITER_STOP ? 0 : ret;
}

static int val_bad(const char *what)
{
	refs_err_ratelimited("attribute value: %s", what);
	return -REFS_EFSCORRUPTED;
}

/* refs_attr_value(), with @efs_ok refs_attr_value_efs() */
static int value_parse(const struct refs_attr *a, u16 data_csum,
		       struct refs_value *v, bool efs_ok)
{
	const u8 *p = a->val;
	u32 body, unk;

	memset(v, 0, sizeof(*v));
	if (a->type != REFS_ATTR_DATA && a->type != REFS_ATTR_STREAM)
		return -EINVAL;
	if (a->len < VAL_HDR)
		return val_bad("too short");
	v->flags = refs_le32(p);
	if (v->flags == REFS_VAL_SNAP_SPARSE && a->type == REFS_ATTR_STREAM) {
		v->flags = REFS_VAL_SNAPSHOT;
		v->snap_sparse = true;
	}
	if (efs_ok && a->type == REFS_ATTR_STREAM &&
	    v->flags == (REFS_VAL_REFERENCE | REFS_VAL_EFS_BIT)) {
		v->flags = REFS_VAL_REFERENCE;
		v->efs = true;
	}
	body = refs_le32(p + VAL_BODY_LEN_OFF);
	if (refs_le16(p + VAL_BODY_OFF_OFF) != VAL_HDR ||
	    body > a->len - VAL_HDR)
		return val_bad("body outside the value");
	if (v->flags != REFS_VAL_RESIDENT &&
	    (a->type == REFS_ATTR_DATA ||
	     (v->flags != REFS_VAL_REFERENCE && v->flags != REFS_VAL_SNAPSHOT))) {
		refs_err_ratelimited("attribute 0x%x: value flags 0x%x not supported",
				     a->type, v->flags);
		return -EOPNOTSUPP;
	}
	if (v->flags == REFS_VAL_SNAPSHOT) {
		if (VAL_HDR + body < VAL_SNAP_END)
			return val_bad("snapshot value too short");
	} else if (body < VAL_DATA - VAL_HDR ||
		   refs_le32(p + VAL_DATA_OFF_OFF) != VAL_DATA_OFF) {
		return val_bad("data offset");
	}
	v->alloc = refs_le64(p + VAL_ALLOC_OFF);
	v->size = refs_le64(p + VAL_SIZE_OFF);
	v->vdl = refs_le64(p + VAL_VDL_OFF);
	if ((v->alloc | v->size | v->vdl) >> 63)	/* F-REC-091 */
		return val_bad("size of 2^63 or more");
	switch (v->flags) {
	case REFS_VAL_SNAPSHOT:
		v->snap_elem = refs_le64(p + VAL_SNAP_ELEM_OFF);
		v->snap_time = refs_le64(p + VAL_SNAP_TIME_OFF);
		return 0;
	case REFS_VAL_REFERENCE:
		if (body != VAL_REF_BODY)
			return val_bad("reference length");
		v->stream_id = refs_le32(p + VAL_SID_OFF);
		return 0;
	}
	if (v->size > body - (VAL_DATA - VAL_HDR))
		return val_bad("resident data outside the body");
	if (a->type == REFS_ATTR_DATA) {
		u64 iflags = refs_le64(p + VAL_IFLAGS_OFF);

		unk = refs_le32(p + VAL_UNKNOWN_OFF);
		/* F-REC-048: bit 0x1 (enforcement off) only with a type */
		if (iflags > VAL_IFLAG_NOENF ||
		    (iflags && !(unk >> 16)) || (unk & 0xFFFF) != 2 ||
		    ((unk >> 16) && (unk >> 16) != data_csum))
			return val_bad("resident data header");
	}
	v->data = p + VAL_DATA;
	return 0;
}

/**
 * refs_attr_value() - read a value that is not an embedded table
 * @a: an attribute of type 0x80 (resident data) or 0xB0
 * @data_csum: the volume's resolved data checksum type (1 or 2,
 *	F-FEAT-031), which a resident integrity file carries in the high
 *	half of +0x38 (F-REC-053); 0 when unknown
 * @v: result; @v->data points into @a->val
 *
 * Header (F-REC-043, F-REC-079): body offset 0x0C, body inside the value,
 * slack after it ignored. Flags (F-FEAT-026): 0x80 only 0; 0xB0 0
 * (resident), 0x10000000 (reference, body length exactly 0x68, stream ID
 * at +0x3C, F-STRM-016) or 0x1C000000 (snapshot: element ID +0x44, time
 * +0x4C, F-FEAT-016; 0x9C000000 for a snapshot of a sparse file,
 * F-FEAT-062). Resident and reference values have the data offset
 * 0x30 (F-REC-047, F-STRM-006); resident data must fit the body; resident
 * 0x80 values also have the integrity flags (F-REC-048) 0, or 1
 * (enforcement off) with a checksum type, and at +0x38 the low half 2 and
 * the high half 0 or @data_csum (F-REC-053).
 *
 * Return: 0, -EOPNOTSUPP for other flags, -REFS_EFSCORRUPTED, or -EINVAL
 * for another attribute type.
 */
int refs_attr_value(const struct refs_attr *a, u16 data_csum,
		    struct refs_value *v)
{
	return value_parse(a, data_csum, v, false);
}

/**
 * refs_attr_value_efs() - refs_attr_value() for a record that is
 *	encrypted (spec 054)
 * @a: as refs_attr_value()
 * @data_csum: as refs_attr_value()
 * @v: as refs_attr_value()
 *
 * Also takes the 0xB0 reference of a named stream of an encrypted file,
 * which carries the encrypted bit (0x50000000; never resident, its own
 * stream table, F-FEAT-072 F-5), as REFS_VAL_REFERENCE with @v->efs set.
 * Callers use it only for records that are encrypted, and the stream's
 * data stays refused (refs_stream_open_rec()).
 *
 * Return: as refs_attr_value().
 */
int refs_attr_value_efs(const struct refs_attr *a, u16 data_csum,
			struct refs_value *v)
{
	return value_parse(a, data_csum, v, true);
}
