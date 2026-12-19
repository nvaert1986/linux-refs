// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_attr_test.c - KUnit tests for record attributes (spec 005 T006;
 * F-REC-027 to F-REC-034, F-REC-043, F-REC-078, F-REC-079, F-REC-082,
 * F-STRM-006, F-STRM-007, F-STRM-014, F-STRM-016, F-FEAT-016,
 * F-FEAT-026). Names and contents are invented.
 */
#include <kunit/test.h>

#include "../refs_attr.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "refs_build.h"

#define HOLDER	0x701
#define MAXROWS	64
#define KMAX	96
#define VMAX	2048

/* A record under test: its rows and their storage */
struct rec {
	struct rb_row rows[MAXROWS];
	u8 keys[MAXROWS][KMAX];
	u8 vals[MAXROWS][VMAX];
	u32 n;
	bool simple;
};

/* Add a row: prefix (total, offset), logical key, value part */
static void add(struct rec *r, const u8 *lkey, u16 klen, u32 total, u32 off,
		const u8 *part, u32 plen)
{
	u8 *k = r->keys[r->n], *v = r->vals[r->n];

	rb_put32(k, total);
	rb_put32(k + 4, off);
	memcpy(k + 8, lkey, klen);
	memcpy(v, part, plen);
	r->rows[r->n] = (struct rb_row){ k, 8 + klen, v, plen, 0, false };
	r->n++;
}

/* A whole value as one row, or split into @parts rows */
static void add_value(struct rec *r, const u8 *lkey, u16 klen, const u8 *val,
		      u32 len, u32 parts)
{
	u32 i, step = (len + parts - 1) / parts, off = 0;

	for (i = 0; i < parts && off < len; i++) {
		u32 n = len - off < step ? len - off : step;

		add(r, lkey, klen, len, off, val + off, n);
		off += n;
	}
}

/* Logical keys by form (F-REC-028, F-REC-034, F-STRM-004, F-STRM-014) */
static u16 key_unnamed(u8 *k, bool simple, u16 type)
{
	memset(k, 0, 8);
	if (simple) {
		rb_put16(k, type);
		return 6;
	}
	rb_put16(k, 1);
	rb_put16(k + 2, 0x8000);
	rb_put16(k + 4, type);
	return 8;
}

static u16 key_named(u8 *k, bool simple, u16 type, const char *name)
{
	u16 h = simple ? 4 : 8, i;

	memset(k, 0, h);
	if (simple) {
		rb_put16(k, type);
	} else {
		rb_put16(k, 2);
		rb_put16(k + 2, 0x8000);
		rb_put16(k + 4, type);
		rb_put16(k + 6, 5);
	}
	for (i = 0; name[i]; i++)
		rb_put16(k + h + 2 * i, (u8)name[i]);
	return h + 2 * i;
}

static u16 key_elem(u8 *k, u64 e0, u64 e1, u64 e2)
{
	memset(k, 0, 32);
	rb_put16(k, 2);
	rb_put16(k + 2, 0x8000);
	rb_put16(k + 4, REFS_ATTR_DATA);
	rb_put16(k + 6, 0x0E);
	rb_put64(k + 8, e0);
	rb_put64(k + 16, e1);
	rb_put64(k + 24, e2);
	return 32;
}

/* The 72-byte non-compact key of a 0x200 stream set (F-STRM-014) */
static u16 key_streamset(u8 *k, u64 sid, u64 e0, u64 e1, u64 e2)
{
	memset(k, 0, 72);
	rb_put16(k, 3);
	rb_put16(k + 8 + 2, 0x0C);
	rb_put16(k + 8 + 4, 2);
	rb_put16(k + 8 + 6, 0x20);
	rb_put16(k + 16 + 2, 0x01);
	rb_put16(k + 16 + 4, 8);
	rb_put16(k + 16 + 6, 0x28);
	rb_put16(k + 24 + 2, 0x0E);
	rb_put16(k + 24 + 4, 24);
	rb_put16(k + 24 + 6, 0x30);
	rb_put16(k + 0x20, REFS_ATTR_STREAMSET);
	rb_put64(k + 0x28, sid);
	rb_put64(k + 0x30, e0);
	rb_put64(k + 0x38, e1);
	rb_put64(k + 0x40, e2);
	return 72;
}

/* A one-level record of @r on layout @bp in @out; its recval */
static void make_rec(struct kunit *test, const struct refs_bparams *bp,
		     struct rec *r, struct refs_recval *rv)
{
	static const u64 lcns[4] = { 0x40, 0x41, 0x42, 0x43 };
	u32 schema = rb_rec_schema(bp, false);
	struct rb_iroot ir = { schema, 0, r->n };
	struct refs_record src = { .size = 1, .link_count = 1,
				   .file_number = 2 };
	u8 *page = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, page);
	rv->val = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, rv->val);
	rb_page(page, bp, lcns, HOLDER, 0, &ir, r->rows, r->n);
	rv->len = rb_record_from_root(rv->val, page, bp, false, &src);
	rv->holder = HOLDER;
	KUNIT_ASSERT_EQ(test, refs_record_parse(rv->val, rv->len, REFS_REC_FILE,
						&rv->rec), 0);
}

/* Attributes delivered by refs_attr_iter() */
struct got {
	u32 n;
	u16 type[MAXROWS];
	u32 parts[MAXROWS];
	u32 len[MAXROWS];
	u8 first[MAXROWS];
	u8 last[MAXROWS];
	u64 sid[MAXROWS];
	u16 name0[MAXROWS];
};

static int got_attr(void *ctx, const struct refs_attr *a)
{
	struct got *g = ctx;

	if (g->n == MAXROWS)
		return -ENOSPC;
	g->type[g->n] = a->type;
	g->parts[g->n] = a->parts;
	g->len[g->n] = a->len;
	g->first[g->n] = a->len ? a->val[0] : 0;
	g->last[g->n] = a->len ? a->val[a->len - 1] : 0;
	g->sid[g->n] = a->has_sid ? a->stream_id : 0;
	g->name0[g->n] = a->name ? refs_le16(a->name) : 0;
	g->n++;
	return 0;
}

static struct refs_volume *open_vol(struct kunit *test,
				    const struct refs_bparams *bp,
				    struct refs_dev **dev)
{
	struct refs_volume *vol = NULL;

	KUNIT_EXPECT_EQ(test, rb_volume_dev(bp, dev), 0);
	KUNIT_EXPECT_EQ(test, refs_volume_open(*dev, NULL, &vol), 0);
	return vol;
}

/* Key shapes of F-REC-078, accepted and refused */
static void attr_key_shapes(struct kunit *test)
{
	struct refs_attr a;
	u8 k[KMAX];
	u16 n;

	/* simple (3.4): unnamed 0x38, 0x80, 0xC0; named 0x90, 0xB0 */
	n = key_unnamed(k, true, REFS_ATTR_DATA);
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, true, &a), 0);
	KUNIT_EXPECT_EQ(test, a.type, REFS_ATTR_DATA);
	KUNIT_EXPECT_EQ(test, a.form, REFS_AKEY_SIMPLE);
	n = key_named(k, true, REFS_ATTR_STREAM, "big");
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, true, &a), 0);
	KUNIT_EXPECT_EQ(test, a.name_len, 3);
	KUNIT_EXPECT_EQ(test, refs_le16(a.name), 'b');
	n = key_unnamed(k, true, 0xF0);		/* not a shape we know */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, true, &a), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, a.type, 0xF0);
	n = key_named(k, true, REFS_ATTR_DATA, "x");	/* named data */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, true, &a), -EOPNOTSUPP);

	/* compact composite: one sub-key 0x80/0xC0, two sub-keys */
	n = key_unnamed(k, false, REFS_ATTR_DATA);
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), 0);
	KUNIT_EXPECT_EQ(test, a.nsub, 1);
	n = key_elem(k, 0x1000, 8, 0);
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), 0);
	KUNIT_EXPECT_TRUE(test, a.has_elem);
	KUNIT_EXPECT_EQ(test, a.elem[0], 0x1000);
	KUNIT_EXPECT_EQ(test, a.elem[1], 8);
	n = key_named(k, false, REFS_ATTR_STREAM, "meta");
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), 0);
	KUNIT_EXPECT_EQ(test, a.name_len, 4);
	/* the same composite key read as simple is refused, and the reverse */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, true, &a), -EOPNOTSUPP);
	n = key_unnamed(k, false, 0xB0);	/* stream without a name */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), -EOPNOTSUPP);
	n = key_elem(k, 0x1000, 8, 0);
	rb_put16(k, 3);				/* three sub-keys, compact */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), -EOPNOTSUPP);

	/* non-compact 0x200 (F-STRM-014) and its deviations */
	n = key_streamset(k, 0xF002, 0x1000, 8, 0);
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), 0);
	KUNIT_EXPECT_EQ(test, a.type, REFS_ATTR_STREAMSET);
	KUNIT_EXPECT_EQ(test, a.form, REFS_AKEY_NONCOMPACT);
	KUNIT_EXPECT_EQ(test, a.stream_id, 0xF002);
	KUNIT_EXPECT_EQ(test, a.elem[0], 0x1000);
	k[0x22] = 1;				/* gap not zero */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), -EOPNOTSUPP);
	n = key_streamset(k, 0xF002, 0x1000, 8, 0);
	rb_put16(k + 16 + 6, 0x24);		/* misaligned sub-key */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), -EOPNOTSUPP);
	n = key_streamset(k, 0xF002, 0x1000, 8, 0);
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n - 8, false, &a), -EOPNOTSUPP);
	rb_put16(k + 0x20, 0x80);		/* another attribute type */
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, n, false, &a), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_attr_key(k, 4, false, &a), -EOPNOTSUPP);
}

/*
 * The header row of a stream set (F-FEAT-013, F-LOG-019): element (8, 8,
 * 1) of the unnamed data stream (compact) and of a named stream's 0x200
 * set (non-compact, 3.14); layers, other elements and other shapes are not
 */
static void attr_set_header(struct kunit *test)
{
	u8 k[KMAX];
	u16 n;

	n = key_elem(k, 8, 8, 1);
	KUNIT_EXPECT_TRUE(test, refs_attr_set_header(k, n));
	n = key_streamset(k, 0xF000, 8, 8, 1);
	KUNIT_EXPECT_TRUE(test, refs_attr_set_header(k, n));
	n = key_streamset(k, 0xF003, 8, 8, 1);
	KUNIT_EXPECT_TRUE(test, refs_attr_set_header(k, n));
	/* a layer row (element 0x1000, parent 8) of either form */
	n = key_elem(k, 0x1000, 8, 0);
	KUNIT_EXPECT_FALSE(test, refs_attr_set_header(k, n));
	n = key_streamset(k, 0xF000, 0x1000, 8, 0);
	KUNIT_EXPECT_FALSE(test, refs_attr_set_header(k, n));
	n = key_streamset(k, 0xF000, 8, 8, 2);
	KUNIT_EXPECT_FALSE(test, refs_attr_set_header(k, n));
	/* a damaged non-compact key, a named stream's key, a short key */
	n = key_streamset(k, 0xF000, 8, 8, 1);
	k[0x22] = 1;
	KUNIT_EXPECT_FALSE(test, refs_attr_set_header(k, n));
	n = key_streamset(k, 0xF000, 8, 8, 1);
	KUNIT_EXPECT_FALSE(test, refs_attr_set_header(k, n - 8));
	n = key_named(k, false, REFS_ATTR_STREAM, "s");
	KUNIT_EXPECT_FALSE(test, refs_attr_set_header(k, n));
	KUNIT_EXPECT_FALSE(test, refs_attr_set_header(k, 4));
}

/*
 * Records with the attributes of every layout: data, a split resident
 * stream, a reparse point, on 3.14 resident data and a stream set
 */
static void attr_records(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct rec *r = kunit_kzalloc(test, sizeof(*r), GFP_KERNEL);
		u8 *stream = kunit_kzalloc(test, 1000, GFP_KERNEL);
		u8 *v = kunit_kzalloc(test, VMAX, GFP_KERNEL);
		u8 k[KMAX], opaque[100];
		struct refs_recval rv = {};
		struct refs_attr a;
		struct refs_value val;
		struct refs_dev *dev;
		struct refs_volume *vol = open_vol(test, bp, &dev);
		struct got *g = kunit_kzalloc(test, sizeof(*g), GFP_KERNEL);
		u32 j, vl;
		u16 n;

		KUNIT_ASSERT_NOT_NULL(test, r);
		KUNIT_ASSERT_NOT_NULL(test, stream);
		KUNIT_ASSERT_NOT_NULL(test, g);
		KUNIT_ASSERT_NOT_NULL(test, v);
		KUNIT_ASSERT_NOT_NULL(test, vol);
		r->simple = bp->minor < 7;
		for (j = 0; j < 1000; j++)
			stream[j] = j * 7 + 1;
		memset(opaque, 0x5A, sizeof(opaque));
		/* the data attribute's row (its table is not read here) */
		n = r->simple ? key_unnamed(k, true, REFS_ATTR_DATA) :
				key_elem(k, 0x1000, 8, 0);
		add_value(r, k, n, opaque, sizeof(opaque), 1);
		/* a resident stream split over three rows (F-STRM-007) */
		vl = rb_value(v, 0, stream, 1000, false);
		n = key_named(k, r->simple, REFS_ATTR_STREAM, "s1");
		add_value(r, k, n, v, vl, 3);
		/* a reparse point: passed through, not interpreted */
		n = key_unnamed(k, r->simple, 0xC0);
		add_value(r, k, n, opaque, 24, 1);
		/* an unknown attribute type with an unknown shape: skipped */
		n = key_unnamed(k, r->simple, 0xF0);
		add_value(r, k, n, opaque, 16, 1);
		if (bp->minor >= 14) {
			u8 sid[4] = { 0x02, 0xF0, 0, 0 };

			vl = rb_value(v, 0, stream, 40, true);
			n = key_unnamed(k, false, REFS_ATTR_DATA);
			add_value(r, k, n, v, vl, 1);
			n = key_streamset(k, 0xF002, 0x1000, 8, 0);
			add_value(r, k, n, opaque, 60, 1);
			vl = rb_value(v, 0x10000000, sid, 8000, false);
			n = key_named(k, false, REFS_ATTR_STREAM, "ns");
			add_value(r, k, n, v, vl, 1);
		}
		make_rec(test, bp, r, &rv);
		KUNIT_EXPECT_EQ(test, refs_attr_simple_keys(rv.rec.schema),
				r->simple);
		KUNIT_ASSERT_EQ(test, refs_attr_iter(vol, &rv, got_attr, g), 0);
		KUNIT_EXPECT_EQ(test, g->n, bp->minor >= 14 ? 6 : 3);
		for (j = 0; j < g->n; j++) {
			if (g->type[j] == REFS_ATTR_STREAM && g->name0[j] == 's') {
				KUNIT_EXPECT_EQ(test, g->parts[j], 3);
				KUNIT_EXPECT_EQ(test, g->len[j], 0x3C + 1000);
				KUNIT_EXPECT_EQ(test, g->last[j], stream[999]);
			}
			if (g->type[j] == REFS_ATTR_STREAMSET)
				KUNIT_EXPECT_EQ(test, g->sid[j], 0xF002);
			KUNIT_EXPECT_NE(test, g->type[j], 0xF0);
		}

		/* value rules on the joined stream and the 3.14 values */
		vl = rb_value(v, 0, stream, 1000, false);
		n = key_named(k, r->simple, REFS_ATTR_STREAM, "s1");
		KUNIT_ASSERT_EQ(test, refs_attr_key(k, n, r->simple, &a), 0);
		a.val = v;
		a.len = vl;
		KUNIT_ASSERT_EQ(test, refs_attr_value(&a, 1, &val), 0);
		KUNIT_EXPECT_EQ(test, val.size, 1000);
		KUNIT_EXPECT_TRUE(test, !memcmp(val.data, stream, 1000));
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/* Split values: gaps, overlaps, two totals, not from 0 (F-STRM-007) */
static void attr_split_refusals(struct kunit *test)
{
	static const u32 cases[5][3][2] = {	/* (offset, length) per part */
		{ { 0, 10 }, { 12, 8 }, { 0, 0 } },	/* gap */
		{ { 0, 10 }, { 8, 12 }, { 0, 0 } },	/* overlap */
		{ { 2, 10 }, { 12, 8 }, { 0, 0 } },	/* not from 0 */
		{ { 0, 10 }, { 10, 5 }, { 0, 0 } },	/* short of the total */
		{ { 0, 10 }, { 10, 10 }, { 20, 4 } },	/* part beyond the total */
	};
	const struct refs_bparams *bp = &rb_layouts[1];
	struct refs_dev *dev;
	struct refs_volume *vol = open_vol(test, bp, &dev);
	unsigned int c, p;

	KUNIT_ASSERT_NOT_NULL(test, vol);
	for (c = 0; c < ARRAY_SIZE(cases); c++) {
		struct rec *r = kunit_kzalloc(test, sizeof(*r), GFP_KERNEL);
		struct refs_recval rv = {};
		struct got g = {};
		u8 k[KMAX], part[32] = {};
		u16 n;

		KUNIT_ASSERT_NOT_NULL(test, r);
		n = key_named(k, false, REFS_ATTR_STREAM, "s");
		for (p = 0; p < 3 && cases[c][p][1]; p++)
			add(r, k, n, 20, cases[c][p][0], part, cases[c][p][1]);
		make_rec(test, bp, r, &rv);
		KUNIT_EXPECT_EQ_MSG(test, refs_attr_iter(vol, &rv, got_attr, &g),
				    -REFS_EFSCORRUPTED, "case %u", c);
	}
	/* an unknown shape for a stream refuses the record (FR-012) */
	{
		struct rec *r = kunit_kzalloc(test, sizeof(*r), GFP_KERNEL);
		struct refs_recval rv = {};
		struct got g = {};
		u8 k[KMAX], part[8] = {};
		u16 n;

		KUNIT_ASSERT_NOT_NULL(test, r);
		n = key_unnamed(k, false, REFS_ATTR_STREAM);
		add(r, k, n, 8, 0, part, 8);
		make_rec(test, bp, r, &rv);
		KUNIT_EXPECT_EQ(test, refs_attr_iter(vol, &rv, got_attr, &g),
				-EOPNOTSUPP);
		/* a row key shorter than its prefix */
		r->rows[0].klen = 6;
		make_rec(test, bp, r, &rv);
		KUNIT_EXPECT_EQ(test, refs_attr_iter(vol, &rv, got_attr, &g),
				-REFS_EFSCORRUPTED);
	}
	refs_volume_close(vol);
	refs_dev_put(dev);
}

static int val_of(const u8 *v, u32 len, u16 type, struct refs_value *out)
{
	struct refs_attr a = { .type = type, .val = v, .len = len };

	return refs_attr_value(&a, 1, out);
}

/* Value header and flags (F-REC-043, F-REC-079, F-FEAT-026, F-STRM-016) */
static void attr_value_rules(struct kunit *test)
{
	static const u8 data[40] = { 1, 2, 3 };
	u8 sid[4] = { 0x01, 0xF0, 0, 0 }, v[256];
	struct refs_value val;
	u32 len;

	/* resident data and stream, a reference, a snapshot */
	len = rb_value(v, 0, data, 40, true);
	KUNIT_ASSERT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val), 0);
	KUNIT_EXPECT_EQ(test, val.size, 40);
	KUNIT_EXPECT_EQ(test, val.data[2], 3);
	len = rb_value(v, 0, data, 0, false);		/* empty stream */
	KUNIT_EXPECT_EQ(test, len, 0x3C);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_STREAM, &val), 0);
	len = rb_value(v, 0x10000000, sid, 65536, false);
	KUNIT_ASSERT_EQ(test, val_of(v, len, REFS_ATTR_STREAM, &val), 0);
	KUNIT_EXPECT_EQ(test, val.stream_id, 0xF001);
	KUNIT_EXPECT_EQ(test, val.size, 65536);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-EOPNOTSUPP);		/* 0x80 values are only 0 */
	memset(v, 0, sizeof(v));
	rb_put32(v, 0x1C000000);
	rb_put32(v + 4, 0x48);
	rb_put16(v + 8, 0x0C);
	rb_put64(v + 0x20, 4096);
	rb_put64(v + 0x44, 0x1001);
	rb_put64(v + 0x4C, 133000000000000000ULL);
	KUNIT_ASSERT_EQ(test, val_of(v, 0x54, REFS_ATTR_STREAM, &val), 0);
	KUNIT_EXPECT_EQ(test, val.snap_elem, 0x1001);
	KUNIT_EXPECT_EQ(test, val_of(v, 0x50, REFS_ATTR_STREAM, &val),
			-REFS_EFSCORRUPTED);	/* body outside the value */
	rb_put32(v + 4, 0x40);
	KUNIT_EXPECT_EQ(test, val_of(v, 0x54, REFS_ATTR_STREAM, &val),
			-REFS_EFSCORRUPTED);	/* snapshot too short */

	/* refusals of the resident layout */
	len = rb_value(v, 0, data, 40, true);
	rb_put16(v + 8, 0x10);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);	/* body offset */
	len = rb_value(v, 0, data, 40, true);
	rb_put32(v + 0x0C, 0x28);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);	/* data offset */
	len = rb_value(v, 0, data, 40, true);
	rb_put64(v + 0x20, 41);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);	/* data past the body */
	/* integrity flags (F-REC-048): 1 = enforcement off, with a type */
	len = rb_value(v, 0, data, 40, true);
	rb_put64(v + 0x10, 1);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);	/* 1 without a type */
	rb_put32(v + 0x38, 0x10002);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val), 0);
	rb_put64(v + 0x10, 2);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);	/* another bit */
	rb_put64(v + 0x10, 3);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);
	rb_put64(v + 0x10, 0x100000001ULL);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);	/* a bit in the high half */
	rb_put64(v + 0x10, 0);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val), 0);
	len = rb_value(v, 0, data, 40, true);
	rb_put32(v + 0x38, 3);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);	/* F-REC-053 */
	/* resident integrity files carry the volume's type (F-REC-053) */
	rb_put32(v + 0x38, 0x10002);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val), 0);
	rb_put32(v + 0x38, 0x20002);		/* the type of another volume */
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-REFS_EFSCORRUPTED);
	len = rb_value(v, 0, data, 40, true);
	rb_put32(v, 0x2);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_DATA, &val),
			-EOPNOTSUPP);		/* unknown flags */
	len = rb_value(v, 0x10000000, sid, 100, false);
	rb_put32(v + 4, 0x60);
	KUNIT_EXPECT_EQ(test, val_of(v, len, REFS_ATTR_STREAM, &val),
			-REFS_EFSCORRUPTED);	/* reference length */
	KUNIT_EXPECT_EQ(test, val_of(v, 8, REFS_ATTR_STREAM, &val),
			-REFS_EFSCORRUPTED);	/* too short */
	KUNIT_EXPECT_EQ(test, val_of(v, len, 0xC0, &val), -EINVAL);
}

/*
 * A multi-level record (F-REC-008): a stream split over 40 rows in pages
 * below the record, which carry the holder's object ID
 */
static void attr_multilevel(struct kunit *test)
{
	struct refs_bparams bp = rb_layouts[1];		/* 3.7, 4 KiB */
	struct rec *r = kunit_kzalloc(test, sizeof(*r), GFP_KERNEL);
	u8 *stream = kunit_kzalloc(test, 8000, GFP_KERNEL);
	u8 *v = kunit_kzalloc(test, 8200, GFP_KERNEL);
	u8 *page = kunit_kzalloc(test, REFS_PAGE_SIZE_4K, GFP_KERNEL);
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8 };
	struct rb_tree_args ta = {};
	struct refs_recval rv = {};
	struct refs_record src = { .size = 1, .link_count = 1 };
	struct refs_pageref ref;
	struct got *g = kunit_kzalloc(test, sizeof(*g), GFP_KERNEL);
	struct refs_volume *vol = NULL;
	struct refs_dev *dev = NULL;
	u8 k[KMAX], rref[REFS_REF_SIZE_SMALL];
	u32 j, vl, np;
	u8 *img;
	u16 n;

	KUNIT_ASSERT_NOT_NULL(test, r);
	KUNIT_ASSERT_NOT_NULL(test, stream);
	KUNIT_ASSERT_NOT_NULL(test, v);
	KUNIT_ASSERT_NOT_NULL(test, page);
	KUNIT_ASSERT_NOT_NULL(test, g);
	bp.clusters = RB_BIG_CLUSTERS;
	for (j = 0; j < 8000; j++)
		stream[j] = j ^ (j >> 8);
	vl = rb_value(v, 0, stream, 8000, false);
	n = key_named(k, false, REFS_ATTR_STREAM, "big");
	add_value(r, k, n, v, vl, 40);
	KUNIT_ASSERT_EQ(test, r->n, 40);

	/* the rows as a tree of table HOLDER in container 4 */
	img = rb_volume_ex(&bp, &o);
	KUNIT_ASSERT_NOT_NULL(test, img);
	ta.bp = &bp;
	ta.first_lcn = RB_CONT4_START;
	ta.vdelta = 4ULL * 2 * RB_CONT_CLUSTERS - RB_CONT4_START;
	ta.limit_lcn = RB_CONT4_START + RB_CONT_CLUSTERS;
	ta.table_id = HOLDER;
	ta.schema = rb_rec_schema(&bp, false);
	ta.per_leaf = 8;
	ta.per_inner = 8;
	KUNIT_ASSERT_EQ(test, rb_tree_rows(img, &ta, r->rows, r->n, rref, &np),
			0);
	KUNIT_EXPECT_GT(test, np, 1);
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(rref, sizeof(rref), sizeof(rref),
						 rb_cpp(&bp), &ref), 0);
	memcpy(page, img + (ref.lcn[0] - ta.vdelta) * bp.cluster_size,
	       REFS_PAGE_SIZE_4K);
	rv.val = kunit_kzalloc(test, REFS_PAGE_SIZE_4K, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, rv.val);
	rv.len = rb_record_from_root(rv.val, page, &bp, false, &src);
	rv.holder = HOLDER;
	KUNIT_ASSERT_EQ(test, refs_record_parse(rv.val, rv.len, REFS_REC_FILE,
						&rv.rec), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(img, rb_bytes(&bp), &dev), 0);
	refs_free(img);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);

	KUNIT_ASSERT_EQ(test, refs_attr_iter(vol, &rv, got_attr, g), 0);
	KUNIT_ASSERT_EQ(test, g->n, 1);
	KUNIT_EXPECT_EQ(test, g->parts[0], 40);
	KUNIT_EXPECT_EQ(test, g->len[0], vl);
	KUNIT_EXPECT_EQ(test, g->last[0], v[vl - 1]);
	/* child pages of another table are refused */
	rv.holder = HOLDER + 1;
	g->n = 0;
	KUNIT_EXPECT_EQ(test, refs_attr_iter(vol, &rv, got_attr, g),
			-REFS_EFSCORRUPTED);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

static struct kunit_case refs_attr_test_cases[] = {
	KUNIT_CASE(attr_key_shapes),
	KUNIT_CASE(attr_set_header),
	KUNIT_CASE(attr_records),
	KUNIT_CASE(attr_split_refusals),
	KUNIT_CASE(attr_value_rules),
	KUNIT_CASE(attr_multilevel),
	{}
};

static struct kunit_suite refs_attr_test_suite = {
	.name = "refs_attr",
	.test_cases = refs_attr_test_cases,
};

kunit_test_suite(refs_attr_test_suite);

