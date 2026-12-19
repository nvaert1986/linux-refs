// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_stream_test.c - KUnit tests for reading unnamed data (spec 005
 * T008; F-REC-044 to F-REC-086, F-FEAT-013, F-FEAT-027, F-BTREE-049).
 * Contents are an invented pattern (rb_data_byte()).
 */
#include <kunit/test.h>

#include "../refs_efs.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_map.h"
#include "../refs_stream.h"
#include "../refs_util.h"
#include "refs_build.h"

#define HOLDER		0x701
#define C4(real)	((real) + RB_CONT4_VDELTA)	/* virtual LCN in c4 */
#define C5(real)	((real) + RB_CONT5_VDELTA)
#define MARKER_LCN	178				/* "old data" (0xEE) */
#define ML_EXTENTS	700

/* A data volume: the base volume with pattern clusters in c4 and c5 */
struct dvol {
	struct refs_bparams bp;
	u8 *img;
	struct refs_dev *dev;
	struct refs_volume *vol;
};

static int dvol_init(struct dvol *d, unsigned int layout, u32 cont4_flags)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8,
				 .cont4_flags = cont4_flags };

	memset(d, 0, sizeof(*d));
	d->bp = rb_layouts[layout];
	d->bp.clusters = RB_BIG_CLUSTERS;
	d->img = rb_volume_ex(&d->bp, &o);
	if (!d->img)
		return -ENOMEM;
	rb_data_fill(d->img, &d->bp, RB_CONT4_START, 50);	/* 128..177 */
	rb_fill_marker(d->img, &d->bp, MARKER_LCN, 8);	/* 178..185 */
	rb_data_fill(d->img, &d->bp, RB_CONT5_START + 8, 8);	/* 200..207 */
	return 0;
}

/* After all records are built (multi-level pages are in the image) */
static int dvol_open(struct dvol *d)
{
	int ret = refs_memdev_create(d->img, rb_bytes(&d->bp), &d->dev);

	if (!ret)
		ret = refs_volume_open(d->dev, NULL, &d->vol);
	return ret;
}

static void dvol_close(struct dvol *d)
{
	refs_volume_close(d->vol);
	refs_dev_put(d->dev);
	refs_free(d->img);
}

static u64 real_of(u64 vlcn)
{
	return vlcn >= 5ULL * 2 * RB_CONT_CLUSTERS ? vlcn - RB_CONT5_VDELTA :
						     vlcn - RB_CONT4_VDELTA;
}

/* The byte a reader must return at @off (FR-023) */
static u8 expect(const struct refs_bparams *bp, const struct rb_ext *e, u32 n,
		 u64 off)
{
	u64 vcn = off / bp->cluster_size;
	u32 i;

	for (i = 0; i < n; i++)
		if (vcn >= e[i].vcn && vcn - e[i].vcn < e[i].count)
			return (e[i].flags & 0x10) ?
			       rb_data_byte(real_of(e[i].vlcn + vcn - e[i].vcn),
					    off % bp->cluster_size) : 0;
	return 0;
}

/* Attribute rows of a record under construction */
struct drec {
	struct rb_row rows[16];
	u8 keys[16][96];
	u8 *vals[16];
	u32 n;
};

/* Add a row (or one part of a split value: total @tot, offset @off) */
static void dpart(struct drec *r, const u8 *lkey, u16 klen, u8 *val, u32 vlen,
		  u32 tot, u32 off)
{
	u8 *k = r->keys[r->n];

	rb_put32(k, tot);
	rb_put32(k + 4, off);
	memcpy(k + 8, lkey, klen);
	r->vals[r->n] = val;
	r->rows[r->n] = (struct rb_row){ k, 8 + klen, val, vlen, 0, false };
	r->n++;
}

static void drow(struct drec *r, const u8 *lkey, u16 klen, u8 *val, u32 vlen)
{
	u8 *k = r->keys[r->n];

	rb_put32(k, vlen);
	rb_put32(k + 4, 0);
	memcpy(k + 8, lkey, klen);
	r->vals[r->n] = val;
	r->rows[r->n] = (struct rb_row){ k, 8 + klen, val, vlen, 0, false };
	r->n++;
}

static u16 key_data(u8 *k, bool simple)
{
	memset(k, 0, 8);
	if (simple) {
		rb_put16(k, 0x80);
		return 6;
	}
	rb_put16(k, 1);
	rb_put16(k + 2, 0x8000);
	rb_put16(k + 4, 0x80);
	return 8;
}

static u16 key_elem(u8 *k, u64 e0, u64 e1, u64 e2)
{
	memset(k, 0, 32);
	rb_put16(k, 2);
	rb_put16(k + 2, 0x8000);
	rb_put16(k + 4, 0x80);
	rb_put16(k + 6, 0x0E);
	rb_put64(k + 8, e0);
	rb_put64(k + 16, e1);
	rb_put64(k + 24, e2);
	return 32;
}

/* Rows of a non-resident data attribute: 3.4 one row; else header + table */
static void data_rows(struct drec *r, bool simple, u8 *table, u32 tlen,
		      u8 *hdr, u64 count)
{
	u8 k[48];
	u16 n;

	if (simple) {
		n = key_data(k, true);
		drow(r, k, n, table, tlen);
		return;
	}
	memset(hdr, 0, 40);
	rb_put64(hdr, 0x1001);
	rb_put64(hdr + 8, count);
	n = key_elem(k, 8, 8, 1);
	drow(r, k, n, hdr, 40);
	n = key_elem(k, 0x1000, 8, 0);
	drow(r, k, n, table, tlen);
}

static void make_rec_kind(struct kunit *test, const struct refs_bparams *bp,
			  struct drec *r, u64 size, u64 alloc, u32 schema,
			  bool dir, struct refs_recval *rv);

/* The record of @r with standard information sizes; its recval */
static void make_rec(struct kunit *test, const struct refs_bparams *bp,
		     struct drec *r, u64 size, u64 alloc, u32 schema,
		     struct refs_recval *rv)
{
	make_rec_kind(test, bp, r, size, alloc, schema, false, rv);
}

static void make_rec_kind(struct kunit *test, const struct refs_bparams *bp,
			  struct drec *r, u64 size, u64 alloc, u32 schema,
			  bool dir, struct refs_recval *rv)
{
	static const u64 lcns[4] = { 1, 2, 3, 4 };
	struct rb_iroot ir = { schema, 0, r->n };
	struct refs_record src = { .size = size, .alloc_size = alloc,
				   .link_count = 1, .file_number = 2 };
	u8 *page = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, page);
	rv->val = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, rv->val);
	rb_page(page, bp, lcns, HOLDER, 0, &ir, r->rows, r->n);
	rv->len = rb_record_from_root(rv->val, page, bp, dir, &src);
	rb_put32(rv->val + REFS_IROOT_SCHEMA_OFF, schema);
	rv->holder = HOLDER;
	KUNIT_ASSERT_EQ(test, refs_record_parse(rv->val, rv->len,
						dir ? REFS_REC_DIR : REFS_REC_FILE,
						&rv->rec), 0);
}

/* A non-resident file: stream table, rows, record */
struct dfile {
	struct drec r;
	u8 *table;
	u8 hdr[40];
	struct refs_recval rv;
};

static void dfile_make(struct kunit *test, const struct refs_bparams *bp,
		       struct dfile *f, const struct rb_ext *e, u32 n,
		       const struct rb_sum *sum, u64 std_alloc)
{
	bool simple = bp->minor < 7;
	u32 tlen;

	memset(&f->r, 0, sizeof(f->r));
	f->table = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->table);
	tlen = rb_stream_table(f->table, bp, simple, e, n, sum);
	KUNIT_ASSERT_NE(test, tlen, 0);
	data_rows(&f->r, simple, f->table, tlen, f->hdr, 1);
	make_rec(test, bp, &f->r, sum->size, std_alloc,
		 rb_rec_schema(bp, false), &f->rv);
}

/*
 * Read @s in odd-sized pieces and at a few ranges; compare with expect().
 * The pieces grow with the cluster size (5,003 bytes on 4 KiB volumes,
 * 80,003 on 64 KiB ones): still odd, so they cross cluster and unit
 * boundaries, without re-verifying 64 KiB pages for every few KiB.
 */
static void check_reads(struct kunit *test, const struct refs_bparams *bp,
			struct refs_stream *s, const struct rb_ext *e, u32 n,
			u64 size)
{
	const u32 step = bp->cluster_size == 4096 ? 5003 : 80003;
	u8 *buf = kunit_kzalloc(test, step + 64, GFP_KERNEL);
	u64 off, bad = 0, k;
	u32 done;

	KUNIT_ASSERT_NOT_NULL(test, buf);
	for (off = 0; off < size; off += step) {
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, off, buf, step, &done), 0);
		KUNIT_ASSERT_EQ(test, done, (u32)(size - off < step ? size - off :
						  step));
		for (k = 0; k < done; k++)
			if (buf[k] != expect(bp, e, n, off + k))
				bad++;
	}
	KUNIT_EXPECT_EQ(test, bad, 0);
	/* past the end; a range that ends at the size */
	KUNIT_EXPECT_EQ(test, refs_stream_read(s, size, buf, 10, &done), 0);
	KUNIT_EXPECT_EQ(test, done, 0);
	if (size >= 7) {
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, size - 7, buf, 64, &done),
				0);
		KUNIT_EXPECT_EQ(test, done, 7);
		KUNIT_EXPECT_EQ(test, buf[6], expect(bp, e, n, size - 1));
	}
}

static void open_and_check(struct kunit *test, struct dvol *d,
			   struct dfile *f, const struct rb_ext *e, u32 n,
			   u64 size, bool sparse)
{
	struct refs_stream_info si;
	struct refs_stream *s;

	KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA,
						   NULL, 0, &s), 0);
	refs_stream_stat(s, &si);
	KUNIT_EXPECT_EQ(test, si.size, size);
	KUNIT_EXPECT_EQ(test, si.sparse, sparse);
	KUNIT_EXPECT_FALSE(test, si.resident);
	KUNIT_EXPECT_EQ(test, si.layers, 1);
	check_reads(test, &d->bp, s, e, n, size);
	refs_stream_close(s);
}

/*
 * Extents, holes, the 3.14 hole marker and unwritten extents on every
 * layout (F-REC-063 to F-REC-071, F-REC-085)
 */
static void stream_extents_and_holes(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, 4 * sizeof(*f), GFP_KERNEL);
		u32 cs;
		/* two extents; size not a multiple of the cluster */
		struct rb_ext a[2] = { { 0, 3, C4(130), 0x50 },
				       { 3, 2, C4(140), 0x50 } };
		/* data, hole, data, tail hole (sparse) */
		struct rb_ext b[2] = { { 0, 1, C4(150), 0x50 },
				       { 4, 2, C4(152), 0x50 } };
		/* all hole; on 3.14 with the hole marker row (F-REC-070) */
		struct rb_ext c[1] = { { 0, 1, 0, 0x60 } };
		/* written cluster, then unwritten clusters over old data */
		struct rb_ext u[2] = { { 0, 1, C4(160), 0x50 },
				       { 1, 3, C4(MARKER_LCN), 0x40 } };
		struct rb_sum sa = {}, sb = {}, sc = {}, su = {};

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		cs = d->bp.cluster_size;
		sa = (struct rb_sum){ 5 * cs - 100, 5 * cs, 5 * cs - 100, 5 * cs,
				      0x1 };
		sb = (struct rb_sum){ 8 * cs, 8 * cs, 8 * cs, 3 * cs,
				      0x80000001 };
		sc = (struct rb_sum){ 16 * cs, 16 * cs, 16 * cs, 0, 0x80000001 };
		su = (struct rb_sum){ 4 * cs, 4 * cs, 4 * cs, 4 * cs, 0x1 };
		dfile_make(test, &d->bp, &f[0], a, 2, &sa, sa.alloc);
		dfile_make(test, &d->bp, &f[1], b, 2, &sb, sb.bytes);
		dfile_make(test, &d->bp, &f[2], c, d->bp.minor >= 14 ? 1 : 0, &sc,
			   sc.bytes);
		dfile_make(test, &d->bp, &f[3], u, 2, &su, su.alloc);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		open_and_check(test, d, &f[0], a, 2, sa.size, false);
		open_and_check(test, d, &f[1], b, 2, sb.size, true);
		open_and_check(test, d, &f[2], c, 0, sc.size, true);
		open_and_check(test, d, &f[3], u, 2, su.size, false);

		/* map(): data, hole and unwritten runs (FR-072) */
		{
			struct refs_stream *s;
			u64 st, len;
			bool m;

			KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f[1].rv,
								   REFS_S_DATA, NULL,
								   0, &s), 0);
			KUNIT_EXPECT_EQ(test, refs_stream_map(s, 10, &st, &len, &m),
					0);
			KUNIT_EXPECT_TRUE(test, m);
			KUNIT_EXPECT_EQ(test, len, cs - 10);
			KUNIT_EXPECT_EQ(test, refs_stream_map(s, cs, &st, &len, &m),
					0);
			KUNIT_EXPECT_FALSE(test, m);
			KUNIT_EXPECT_EQ(test, len, 3 * cs);
			KUNIT_EXPECT_EQ(test, refs_stream_map(s, 6 * cs, &st, &len,
							      &m), 0);
			KUNIT_EXPECT_FALSE(test, m);
			KUNIT_EXPECT_EQ(test, len, 2 * cs);
			KUNIT_EXPECT_EQ(test, refs_stream_map(s, 8 * cs, &st, &len,
							      &m), -ENXIO);
			refs_stream_close(s);
			KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f[3].rv,
								   REFS_S_DATA, NULL,
								   0, &s), 0);
			KUNIT_EXPECT_EQ(test, refs_stream_map(s, cs, &st, &len, &m),
					0);
			KUNIT_EXPECT_FALSE(test, m);	/* unwritten */
			KUNIT_EXPECT_EQ(test, len, 3 * cs);
			refs_stream_close(s);
		}
		dvol_close(d);
	}
}

/*
 * Records of Server 2016 (3.1) on volumes of every version (F-REC-007,
 * F-REC-080, F-REC-082, F-V31-013): a file record of schema 0x110 with a
 * stream table of schema 0x120 reads with the rules of 0x180 and 0x1A0
 * (simple keys, the 3.4 summary form), and a directory record of schema
 * 0x170 parses
 */
static void stream_31_schemas(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
		struct rb_ext a[2] = { { 0, 3, C4(130), 0x50 },
				       { 3, 2, C4(140), 0x50 } };
		struct refs_recval dir = {};
		struct drec *dr = kunit_kzalloc(test, sizeof(*dr), GFP_KERNEL);
		struct rb_sum sa;
		u32 cs, tlen;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_NOT_NULL(test, dr);
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		cs = d->bp.cluster_size;
		sa = (struct rb_sum){ 5 * cs - 100, 5 * cs, 5 * cs - 100, 5 * cs,
				      0x1 };
		f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, f->table);
		tlen = rb_stream_table(f->table, &d->bp, true, a, 2, &sa);
		KUNIT_ASSERT_NE(test, tlen, 0);
		/* the builder's own form: 0x120 on its 3.1 layouts (F-V31-007) */
		KUNIT_ASSERT_EQ(test, refs_le32(f->table + REFS_IROOT_SCHEMA_OFF),
				d->bp.minor >= 14 ? REFS_SCHEMA_STREAM_200 :
				d->bp.minor == REFS_MINOR_31 ?
				REFS_SCHEMA_STREAM_120 : REFS_SCHEMA_STREAM_1A0);
		rb_put32(f->table + REFS_IROOT_SCHEMA_OFF, REFS_SCHEMA_STREAM_120);
		data_rows(&f->r, true, f->table, tlen, f->hdr, 1);
		make_rec(test, &d->bp, &f->r, sa.size, sa.alloc,
			 REFS_SCHEMA_FILE_31, &f->rv);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		open_and_check(test, d, f, a, 2, sa.size, false);

		/* a 3.1 table in a 3.7-form record is still the 3.7 form */
		if (d->bp.minor >= 7) {
			struct refs_stream *s;

			make_rec(test, &d->bp, &f->r, sa.size, sa.alloc,
				 rb_rec_schema(&d->bp, false), &f->rv);
			KUNIT_EXPECT_NE(test, refs_stream_open_rec(d->vol, &f->rv,
								   REFS_S_DATA,
								   NULL, 0, &s),
					0);
		}
		make_rec_kind(test, &d->bp, dr, 0, 0, REFS_SCHEMA_DIRREC_31, true,
			      &dir);
		KUNIT_EXPECT_EQ(test, dir.rec.schema, REFS_SCHEMA_DIRREC_31);
		KUNIT_EXPECT_TRUE(test, refs_attr_simple_keys(REFS_SCHEMA_FILE_31));
		KUNIT_EXPECT_TRUE(test,
				  refs_attr_simple_keys(REFS_SCHEMA_DIRREC_31));
		dvol_close(d);
	}
}

/* A stream table of 700 extents in several pages (F-REC-074) */
static void stream_multilevel(struct kunit *test)
{
	unsigned int i, j;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
		struct rb_ext *e = kunit_kzalloc(test, ML_EXTENTS * sizeof(*e),
						 GFP_KERNEL);
		struct rb_sum sum;
		struct refs_stream *s;
		bool simple;
		u32 cs, tlen = 0;
		int ret;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_NOT_NULL(test, e);
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		cs = d->bp.cluster_size;
		simple = d->bp.minor < 7;
		for (j = 0; j < ML_EXTENTS; j++)
			e[j] = (struct rb_ext){ j, 1, C5(200 + j % 8), 0x50 };
		sum = (struct rb_sum){ (u64)ML_EXTENTS * cs, (u64)ML_EXTENTS * cs,
				       (u64)ML_EXTENTS * cs, (u64)ML_EXTENTS * cs,
				       0x1 };
		f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, f->table);
		KUNIT_ASSERT_EQ(test, rb_stream_table_ml(d->img, &d->bp, simple, e,
							 ML_EXTENTS, &sum, HOLDER,
							 210, 252, RB_CONT5_VDELTA,
							 100, f->table, &tlen), 0);
		data_rows(&f->r, simple, f->table, tlen, f->hdr, 1);
		make_rec(test, &d->bp, &f->r, sum.size, sum.alloc,
			 rb_rec_schema(&d->bp, false), &f->rv);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f->rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		check_reads(test, &d->bp, s, e, ML_EXTENTS, sum.size);
		refs_stream_close(s);
		/*
		 * the child pages carry the holder's ID (F-REC-008); with
		 * boot sector flag 0x20 clear any folder's ID is accepted
		 * (F-REC-008 exception, F-WR-125)
		 */
		f->rv.holder = HOLDER + 1;
		ret = refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA, NULL,
					   0, &s);
		if (d->vol->vbr.flags & REFS_VBR_FLAG_LINKS) {
			KUNIT_EXPECT_EQ(test, ret, -REFS_EFSCORRUPTED);
		} else {
			KUNIT_EXPECT_EQ(test, ret, 0);
			if (!ret)
				refs_stream_close(s);
		}
		dvol_close(d);
	}
}

/* Resident data (F-REC-044 to F-REC-055) and where it is refused */
static void stream_resident(struct kunit *test)
{
	unsigned int i, j;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct drec *r = kunit_kzalloc(test, sizeof(*r), GFP_KERNEL);
		u8 *v = kunit_kzalloc(test, 256, GFP_KERNEL);
		u8 data[100], buf[128], k[8];
		struct refs_stream_info si;
		struct refs_recval rv = {};
		struct refs_stream *s;
		u32 vl, done;
		u16 n;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, r);
		KUNIT_ASSERT_NOT_NULL(test, v);
		if (rb_layouts[i].minor < 7)
			continue;	/* no composite keys on 3.4 */
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		for (j = 0; j < sizeof(data); j++)
			data[j] = j * 3;
		vl = rb_value(v, 0, data, sizeof(data), true);
		n = key_data(k, false);
		drow(r, k, n, v, vl);
		make_rec(test, &d->bp, r, 100, 104, rb_rec_schema(&d->bp, false),
			 &rv);
		if (d->bp.minor < 14) {
			/* resident data only in 0x1E0 records (FR-020) */
			KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &rv,
								   REFS_S_DATA,
								   NULL, 0, &s),
					-EOPNOTSUPP);
			dvol_close(d);
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		refs_stream_stat(s, &si);
		KUNIT_EXPECT_TRUE(test, si.resident);
		KUNIT_EXPECT_EQ(test, si.size, 100);
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, buf, sizeof(buf),
						       &done), 0);
		KUNIT_EXPECT_EQ(test, done, 100);
		KUNIT_EXPECT_TRUE(test, !memcmp(buf, data, 100));
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 90, buf, 50, &done), 0);
		KUNIT_EXPECT_EQ(test, done, 10);
		KUNIT_EXPECT_EQ(test, buf[0], data[90]);
		/* 1.6, spec 090: resident data is inline, never compressed or shared */
		{
			struct refs_markers mk;
			struct refs_extent x;

			KUNIT_ASSERT_EQ(test, refs_stream_extent(s, 10, &x), 0);
			KUNIT_EXPECT_TRUE(test, x.resident && x.mapped);
			KUNIT_EXPECT_EQ(test, x.len, 90);
			KUNIT_EXPECT_EQ(test, x.lcn, U64_MAX);
			KUNIT_EXPECT_EQ(test, x.vlcn, U64_MAX);
			KUNIT_EXPECT_EQ(test, refs_stream_extent(s, 100, &x), -ENXIO);
			KUNIT_ASSERT_EQ(test, refs_stream_markers(s, &mk), 0);
			KUNIT_EXPECT_EQ(test, mk.compressed, 0);
			KUNIT_EXPECT_EQ(test, mk.shared, 0);
		}
		refs_stream_close(s);
		/* the standard information must agree (F-REC-084) */
		rb_put64(rv.val + REFS_REC_STDINFO_OFF + REFS_SI_SIZE_OFF, 99);
		KUNIT_ASSERT_EQ(test, refs_record_parse(rv.val, rv.len,
							REFS_REC_FILE, &rv.rec), 0);
		KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &rv,
							   REFS_S_DATA, NULL, 0,
							   &s), -REFS_EFSCORRUPTED);
		dvol_close(d);
	}
}

/* Open a one-extent-set file built from @e with summary @sum */
static int try_open(struct kunit *test, struct dvol *d, const struct rb_ext *e,
		    u32 n, const struct rb_sum *sum, u64 std_size, u64 std_alloc,
		    bool form34)
{
	struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	bool simple = d->bp.minor < 7;
	struct refs_stream *s = NULL;
	u32 tlen;
	int ret;

	f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
	tlen = rb_stream_table(f->table, &d->bp, form34, e, n, sum);
	data_rows(&f->r, simple, f->table, tlen, f->hdr, 1);
	make_rec(test, &d->bp, &f->r, std_size, std_alloc,
		 rb_rec_schema(&d->bp, false), &f->rv);
	ret = refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA, NULL, 0, &s);
	if (!ret) {
		u8 buf[64];
		u32 done;

		ret = refs_stream_read(s, 0, buf, sizeof(buf), &done);
		refs_stream_close(s);
	}
	return ret;
}

/* One case per refusal (FR-003, FR-021 to FR-024, FR-060) */
static void stream_refusals(struct kunit *test)
{
	static const unsigned int layouts[] = { 0, 1, 5 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(layouts); i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		bool form34;
		u32 cs;
		struct rb_ext ok1[1] = { { 0, 2, C4(130), 0x50 } };
		struct rb_ext flag[1] = { { 0, 2, C4(130), 0x70 } };
		struct rb_ext ovl[2] = { { 0, 3, C4(130), 0x50 },
					 { 2, 1, C4(140), 0x50 } };
		struct rb_ext same[2] = { { 0, 1, C4(130), 0x50 },
					  { 0, 1, C4(140), 0x50 } };
		struct rb_ext cross[1] = { { 0, 70, C4(128), 0x50 } };
		struct rb_ext csum[1] = { { 0, 1, C4(130), 0xD0 } };
		struct rb_sum s2;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_EQ(test, dvol_init(d, layouts[i], 0), 0);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		cs = d->bp.cluster_size;
		form34 = d->bp.minor < 7;
		s2 = (struct rb_sum){ 2 * cs, 2 * cs, 2 * cs, 2 * cs, 0x1 };

		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size,
					       s2.alloc, form34), 0);
		KUNIT_EXPECT_EQ(test, try_open(test, d, flag, 1, &s2, s2.size,
					       s2.alloc, form34), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, try_open(test, d, ovl, 2, &s2, s2.size,
					       s2.alloc, form34),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, try_open(test, d, same, 2, &s2, s2.size,
					       s2.alloc, form34),
				-REFS_EFSCORRUPTED);
		/* an extent longer than its container (F-REC-068) */
		KUNIT_EXPECT_EQ(test, try_open(test, d, cross, 1, &s2, s2.size,
					       s2.alloc, form34),
				-REFS_EFSCORRUPTED);
		/* the summary of the other form (F-REC-080) */
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size,
					       s2.alloc, !form34),
				-REFS_EFSCORRUPTED);
		/* sizes that disagree; a valid data length below the size */
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size - 1,
					       s2.alloc, form34),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size,
					       s2.alloc - 1, form34),
				-REFS_EFSCORRUPTED);
		/*
		 * both record sizes 0: Windows sets them when the file is
		 * opened, the stream's are the file's (F-LOG-019 "EXP-824");
		 * only one of them 0 still disagrees
		 */
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, 0, 0,
					       form34), 0);
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, 0,
					       s2.alloc, form34),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size,
					       0, form34),
				-REFS_EFSCORRUPTED);
		s2.vdl = cs;
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size,
					       s2.alloc, form34), -EOPNOTSUPP);
		s2.vdl = s2.size;
		/* unknown summary flags */
		s2.flags = 0x3;
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size,
					       s2.alloc, form34), -EOPNOTSUPP);
		s2.flags = 0x1;
		/* digests that do not match the data (zeros) */
		KUNIT_EXPECT_EQ(test, try_open(test, d, csum, 1, &s2, s2.size,
					       s2.alloc, form34), -EIO);
		dvol_close(d);

		/* data in a compressed container (F-FEAT-027, FR-060) */
		KUNIT_ASSERT_EQ(test, dvol_init(d, layouts[i],
						REFS_CONT_FLAG_COMPRESSED), 0);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		KUNIT_EXPECT_EQ(test, try_open(test, d, ok1, 1, &s2, s2.size,
					       s2.alloc, form34), -EOPNOTSUPP);
		dvol_close(d);
	}
}

/*
 * Compressed containers (spec 013 T001 to T006; F-FEAT-034 to F-FEAT-037,
 * F-FEAT-048, F-CONT-016): container 4 compressed and compacted into
 * container 5 by the builder. Its bitmap has gaps, so the dense index
 * differs from the offset; the file's extents are the bitmap's runs.
 */
#define CZ_BITMAP	(0x3FFULL | 0xFFFFFFF000ULL | (0x3FULL << 48))
#define CZ_CLUSTERS	44	/* bits set in CZ_BITMAP */

static int cvol_init(struct dvol *d, unsigned int layout,
		     const struct rb_cz *z)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .cz = z };

	memset(d, 0, sizeof(*d));
	d->bp = rb_layouts[layout];
	d->bp.clusters = RB_BIG_CLUSTERS;
	d->img = rb_volume_ex(&d->bp, &o);
	return d->img ? 0 : -ENOMEM;
}

/* File offset @off of the czfile() extents: container 4's cluster, byte */
static u8 cz_expect(const struct refs_bparams *bp, const struct rb_cz *z,
		    u64 off)
{
	u64 vcn = off / bp->cluster_size, coff;

	coff = vcn < 10 ? vcn : vcn < 38 ? vcn + 2 : vcn + 10;
	return rb_cz_byte(bp, z, coff, off % bp->cluster_size);
}

static const struct rb_ext cz_ext[3] = {
	{ 0, 10, C4(RB_CONT4_START + 0), 0x50 },
	{ 10, 28, C4(RB_CONT4_START + 12), 0x50 },
	{ 38, 6, C4(RB_CONT4_START + 48), 0x50 },
};

static void stream_compressed(struct kunit *test)
{
	static const unsigned int layouts[] = { 2, 5 };
	static const u16 formats[] = { REFS_CZ_FORMAT_LZ4, REFS_CZ_FORMAT_ZSTD };
	static const u32 nranges[] = { 1, 2, 3 };
	unsigned int n;

	/* every layout x format x range count */
	for (n = 0; n < 12; n++) {
		unsigned int i = n / 6, j = n / 3 % 2, k = n % 3;
		struct rb_cz z = { formats[j], CZ_BITMAP, 2, nranges[k], RB_CZ_OK,
				   RB_CZ_SUM_CRC32C };
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
		struct refs_stream *s;
		struct rb_sum sum;
		u64 size, off, bad = 0, st, len;
		u32 cs, step, done, b;
		u8 *buf;
		bool m;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_EQ(test, cvol_init(d, layouts[i], &z), 0);
		cs = d->bp.cluster_size;
		size = (u64)CZ_CLUSTERS * cs - 100;
		sum = (struct rb_sum){ size, CZ_CLUSTERS * cs, size,
				       CZ_CLUSTERS * cs, 0x1 };
		dfile_make(test, &d->bp, f, cz_ext, 3, &sum, sum.alloc);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		/* three or four ranges only with the switch (F-CONT-013) */
		KUNIT_EXPECT_EQ(test, d->vol->cz_allow, REFS_CZ_ALLOW_DEFAULT);
		if (nranges[k] > 2 && !REFS_CZ_MULTIRANGE_VERIFIED) {
			KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &f->rv,
								   REFS_S_DATA,
								   NULL, 0, &s),
					-EOPNOTSUPP);
			d->vol->cz_allow |= REFS_CZ_ALLOW_MULTIRANGE;
			/* the refusal is kept for this volume: reopen */
			refs_volume_close(d->vol);
			KUNIT_ASSERT_EQ(test, refs_volume_open(d->dev, NULL,
							       &d->vol), 0);
			d->vol->cz_allow |= REFS_CZ_ALLOW_MULTIRANGE;
		}
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f->rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		step = cs == 4096 ? 5003 : 80003;
		buf = kunit_kzalloc(test, step, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, buf);
		for (off = 0; off < size; off += step) {
			KUNIT_ASSERT_EQ(test, refs_stream_read(s, off, buf, step,
							       &done), 0);
			for (b = 0; b < done; b++)
				if (buf[b] != cz_expect(&d->bp, &z, off + b))
					bad++;
		}
		KUNIT_EXPECT_EQ(test, bad, 0);
		/* backwards, one cluster at a time: the unit cache's refills */
		for (off = CZ_CLUSTERS; off-- > 0;) {
			KUNIT_ASSERT_EQ(test, refs_stream_read(s, off * cs, buf, 64,
							       &done), 0);
			KUNIT_EXPECT_EQ(test, buf[63],
					cz_expect(&d->bp, &z, off * cs + 63));
		}
		/* data without a disk address (FR-072, spec 013 T006) */
		KUNIT_ASSERT_EQ(test, refs_stream_map(s, cs, &st, &len, &m), 0);
		KUNIT_EXPECT_TRUE(test, m);
		KUNIT_EXPECT_EQ(test, len, 9ULL * cs);
		/* 1.6, spec 090: all of it compressed, nothing shared */
		{
			struct refs_markers mk;
			struct refs_extent x;

			KUNIT_ASSERT_EQ(test, refs_stream_extent(s, 0, &x), 0);
			KUNIT_EXPECT_TRUE(test, x.compressed && x.mapped);
			KUNIT_EXPECT_EQ(test, x.lcn, U64_MAX);
			KUNIT_EXPECT_EQ(test, x.vlcn, C4(RB_CONT4_START));
			KUNIT_ASSERT_EQ(test, refs_stream_markers(s, &mk), 0);
			KUNIT_EXPECT_EQ(test, mk.compressed, size);
			KUNIT_EXPECT_TRUE(test, mk.shared_known);
			KUNIT_EXPECT_EQ(test, mk.shared, 0);
		}
		refs_stream_close(s);
		dvol_close(d);
	}
}

/*
 * 1.6, spec 090: shared bytes from the block reference count table (root
 * 6 rows, F-WR-046) over a file's runs; refs_stream_extent() of plain runs
 */
static void stream_markers_shared(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
		u8 *key = kunit_kzalloc(test, 16 + 2080, GFP_KERNEL);
		/* three clusters, then two: clusters 131 and 132 shared */
		struct rb_ext a[2] = { { 0, 3, C4(130), 0x50 },
				       { 3, 2, C4(140), 0x50 } };
		struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8 };
		bool known = rb_layouts[i].minor == 4 ||
			     rb_layouts[i].minor == 7 ||
			     rb_layouts[i].minor == 14;
		struct refs_markers mk;
		struct refs_extent x;
		struct refs_stream *s;
		struct rb_row row;
		struct rb_sum sa;
		u8 *val;
		u32 cs;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_NOT_NULL(test, key);
		val = key + 16;
		/* one row from C4(128): entries 3 and 4 (131, 132) at 1 */
		rb_put64(key, C4(128));
		rb_put64(key + 8, 0x400);
		memcpy(val, key, 16);
		rb_put32(val + 0x10, 1);
		rb_put32(val + 0x14, 1);
		rb_put16(val + 0x1C + 2 * 3, 1);
		rb_put16(val + 0x1C + 2 * 4, 1);
		row = (struct rb_row){ key, 16, val, 2080, 0, false };
		o.rc_rows = &row;
		o.rc_n = 1;
		memset(d, 0, sizeof(*d));
		d->bp = rb_layouts[i];
		d->bp.clusters = RB_BIG_CLUSTERS;
		d->img = rb_volume_ex(&d->bp, &o);
		KUNIT_ASSERT_NOT_NULL(test, d->img);
		rb_data_fill(d->img, &d->bp, RB_CONT4_START, 50);
		cs = d->bp.cluster_size;
		sa = (struct rb_sum){ 5 * cs - 100, 5 * cs, 5 * cs - 100, 5 * cs,
				      0x1 };
		dfile_make(test, &d->bp, f, a, 2, &sa, sa.alloc);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f->rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		/* the second cluster: its run to the extent's end */
		KUNIT_ASSERT_EQ(test, refs_stream_extent(s, cs + 7, &x), 0);
		KUNIT_EXPECT_TRUE(test, x.mapped && !x.compressed && !x.resident);
		KUNIT_EXPECT_EQ(test, x.len, 2ULL * cs - 7);
		KUNIT_EXPECT_EQ(test, x.vlcn, C4(131));
		KUNIT_EXPECT_EQ(test, x.lcn, 131);
		KUNIT_ASSERT_EQ(test, refs_stream_markers(s, &mk), 0);
		KUNIT_EXPECT_EQ(test, mk.compressed, 0);
		KUNIT_EXPECT_EQ(test, mk.shared_known, known);
		KUNIT_EXPECT_EQ(test, mk.shared, known ? 2ULL * cs : 0);
		/* without the shared count: no reference counts read */
		refs_stream_markers_init(s, &mk, false);
		KUNIT_EXPECT_FALSE(test, mk.shared_known);
		refs_stream_close(s);
		dvol_close(d);
	}
}

/*
 * The file of cz_ext on a volume with @z, read whole with the forms of
 * @allow turned on and compared with cz_expect(): 0, or the first error
 */
static int cz_read_all(struct kunit *test, unsigned int layout,
		       const struct rb_cz *z, unsigned int allow)
{
	struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct refs_stream *s = NULL;
	struct rb_sum sum;
	u64 size, off, bad = 0;
	u32 cs, done, b;
	u8 *buf;
	int ret;

	if (!d || !f || cvol_init(d, layout, z))
		return -ENOMEM;
	cs = d->bp.cluster_size;
	size = (u64)CZ_CLUSTERS * cs - 100;
	sum = (struct rb_sum){ size, CZ_CLUSTERS * cs, size, CZ_CLUSTERS * cs,
			       0x1 };
	dfile_make(test, &d->bp, f, cz_ext, 3, &sum, sum.alloc);
	buf = kunit_kzalloc(test, cs, GFP_KERNEL);
	ret = buf ? dvol_open(d) : -ENOMEM;
	if (!ret) {
		d->vol->cz_allow |= allow;
		ret = refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA, NULL,
					   0, &s);
	}
	for (off = 0; !ret && off < size; off += cs) {
		ret = refs_stream_read(s, off, buf, cs, &done);
		for (b = 0; !ret && b < done; b++)
			if (buf[b] != cz_expect(&d->bp, z, off + b))
				bad++;
	}
	KUNIT_EXPECT_EQ(test, bad, 0);
	refs_stream_close(s);
	dvol_close(d);
	return ret;
}

/*
 * The forms of Q-033 (F-FEAT-052, F-FEAT-053): units without checksums
 * (below 3.13: read with the length check only), CRC-64 unit checksums
 * and format 3 (refused unless their switches are on, then read)
 */
static void stream_compressed_forms(struct kunit *test)
{
	static const unsigned int layouts[] = { 2, 5 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(layouts); i++) {
		struct rb_cz z = { REFS_CZ_FORMAT_LZ4, CZ_BITMAP, 2, 1,
				   RB_CZ_OK, RB_CZ_SUM_NONE };
		unsigned int l = layouts[i];

		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z, 0), 0);
		/* without checksums a changed checksum area does not matter */
		z.fault = RB_CZ_UNIT_CSUM;
		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z, 0), 0);
		z.fault = RB_CZ_OK;
		z.format = REFS_CZ_FORMAT_ZSTD;
		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z, 0), 0);

		z.sum = RB_CZ_SUM_CRC64;
		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z, 0),
				REFS_CZ_CSUM64_VERIFIED ? 0 : -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z,
						  REFS_CZ_ALLOW_CSUM64), 0);
		z.fault = RB_CZ_UNIT_CSUM;
		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z,
						  REFS_CZ_ALLOW_CSUM64), -EIO);

		z.fault = RB_CZ_OK;
		z.sum = RB_CZ_SUM_CRC32C;
		z.format = REFS_CZ_FORMAT_LZ4_HW;
		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z, 0),
				REFS_CZ_FORMAT3_VERIFIED ? 0 : -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, cz_read_all(test, l, &z,
						  REFS_CZ_ALLOW_FORMAT3), 0);
	}
}

/*
 * Options cannot turn on compressed forms (constitution 1.0.3: none is
 * offered now; unverified=crc64 was removed when EXP-101 verified CRC-64
 * units): the parser takes no name, and refs_open_opts.unverified turns
 * on nothing; CRC-64 units read by default
 */
static void stream_compressed_option(struct kunit *test)
{
	struct rb_cz z = { REFS_CZ_FORMAT_LZ4, CZ_BITMAP, 2, 1, RB_CZ_OK,
			   RB_CZ_SUM_CRC64 };
	struct refs_open_opts oo = { .unverified = ~0U };
	struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	unsigned int bits = 0;

	KUNIT_EXPECT_EQ(test, refs_cz_unverified("crc64", &bits), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_cz_unverified("format3", &bits), -EINVAL);
	KUNIT_EXPECT_EQ(test, bits, 0);

	KUNIT_ASSERT_NOT_NULL(test, d);
	KUNIT_ASSERT_EQ(test, cvol_init(d, 2, &z), 0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(d->img, rb_bytes(&d->bp),
						 &d->dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d->dev, &oo, &d->vol), 0);
	KUNIT_EXPECT_EQ(test, d->vol->cz_allow, REFS_CZ_ALLOW_DEFAULT);
	KUNIT_EXPECT_TRUE(test, d->vol->cz_allow & REFS_CZ_ALLOW_CSUM64);
	dvol_close(d);
	/* CRC-64 units read by default (F-FEAT-053, EXP-101) */
	KUNIT_EXPECT_EQ(test, cz_read_all(test, 2, &z, 0), 0);
	KUNIT_EXPECT_EQ(test, cz_read_all(test, 5, &z, 0), 0);
}

/* Open and read 64 bytes of a file on a volume with @z, or the error */
static int cz_try(struct kunit *test, unsigned int layout,
		  const struct rb_cz *z, const struct rb_ext *e, u32 cont4)
{
	struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	struct rb_sum sum;
	u32 cs;
	int ret;

	if (!d)
		return -ENOMEM;
	if (z)
		ret = cvol_init(d, layout, z);
	else
		ret = dvol_init(d, layout, cont4);
	if (ret)
		return ret;
	cs = d->bp.cluster_size;
	sum = (struct rb_sum){ 2 * cs, 2 * cs, 2 * cs, 2 * cs, 0x1 };
	ret = dvol_open(d);
	if (!ret)
		ret = try_open(test, d, e, 1, &sum, sum.size, sum.alloc,
			       d->bp.minor < 7);
	dvol_close(d);
	return ret;
}

/* One case per refusal of the compressed path (spec 013 Story 2) */
static void stream_compressed_refusals(struct kunit *test)
{
	static const struct {
		int fault;
		int ret;
	} faults[] = {
		{ RB_CZ_BM_FIRST, -REFS_EFSCORRUPTED },
		{ RB_CZ_BM_MISSING, -REFS_EFSCORRUPTED },
		{ RB_CZ_HDR_GAP, -REFS_EFSCORRUPTED },
		{ RB_CZ_HDR_UNITS, -REFS_EFSCORRUPTED },
		{ RB_CZ_HDR_MISSING, -REFS_EFSCORRUPTED },
		{ RB_CZ_UNIT_ORDER, -REFS_EFSCORRUPTED },
		{ RB_CZ_UNIT_CSUM, -EIO },
		{ RB_CZ_DECODE, -EIO },
		{ RB_CZ_CSUM_TYPE, -EOPNOTSUPP },
		{ RB_CZ_HDR_FLAGS, -REFS_EFSCORRUPTED },
		{ RB_CZ_TARGET, -EOPNOTSUPP },
		{ RB_CZ_STREAM_LONG, -REFS_EFSCORRUPTED },
		{ RB_CZ_BM_TWICE, -REFS_EFSCORRUPTED },
		{ RB_CZ_BM_INDEX, -REFS_EFSCORRUPTED },
		{ RB_CZ_HDR_TWICE, -REFS_EFSCORRUPTED },
		{ RB_CZ_HDR_SHORTVAL, -REFS_EFSCORRUPTED },
		{ RB_CZ_NO_HDRS, -REFS_EFSCORRUPTED },
		{ RB_CZ_HDR_ODDLEN, -REFS_EFSCORRUPTED },
	};
	struct rb_ext e[1] = { { 0, 2, C4(RB_CONT4_START), 0x50 } };
	struct rb_ext hole[1] = { { 0, 2, C4(RB_CONT4_START + 10), 0x50 } };
	struct rb_cz z = { REFS_CZ_FORMAT_LZ4, CZ_BITMAP, 2, 1, RB_CZ_OK,
			   RB_CZ_SUM_CRC32C };
	unsigned int i, f;

	for (f = 0; f < 2; f++) {
		z.format = f ? REFS_CZ_FORMAT_ZSTD : REFS_CZ_FORMAT_LZ4;
		for (i = 0; i < ARRAY_SIZE(faults); i++) {
			z.fault = faults[i].fault;
			KUNIT_EXPECT_EQ_MSG(test, cz_try(test, 2, &z, e, 0),
					    faults[i].ret, "fault %d format %u",
					    faults[i].fault, z.format);
		}
	}
	z.fault = RB_CZ_OK;
	z.format = REFS_CZ_FORMAT_LZ4;
	KUNIT_EXPECT_EQ(test, cz_try(test, 2, &z, e, 0), 0);
	KUNIT_EXPECT_EQ(test, cz_try(test, 5, &z, e, 0), 0);
	/* a cluster whose bit is clear holds no data (F-FEAT-037 step 1) */
	KUNIT_EXPECT_EQ(test, cz_try(test, 2, &z, hole, 0), -REFS_EFSCORRUPTED);
	/* below 3.14 (Q-033), format 3 (Q-033), unknown formats */
	KUNIT_EXPECT_EQ(test, cz_try(test, 0, &z, e, 0), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, cz_try(test, 4, &z, e, 0), -EOPNOTSUPP);
	z.format = REFS_CZ_FORMAT_LZ4_HW;
	KUNIT_EXPECT_EQ(test, cz_try(test, 2, &z, e, 0),
			REFS_CZ_FORMAT3_VERIFIED ? 0 : -EOPNOTSUPP);
	z.format = 9;
	KUNIT_EXPECT_EQ(test, cz_try(test, 2, &z, e, 0), -EOPNOTSUPP);
	/* compacted without compressed (format 0, never seen) */
	KUNIT_EXPECT_EQ(test, cz_try(test, 2, NULL, e,
				     REFS_CONT_FLAG_COMPACTED), -EOPNOTSUPP);
}

/*
 * A 0x100 attribute row named @name (4 ASCII characters): the composite
 * key of F-FEAT-042, or the simple form for 3.4 schemas
 */
static void logged_val(struct drec *r, bool simple, const char *name,
		       u8 *val, u32 vlen)
{
	u8 k[16];
	u16 n, i;

	memset(k, 0, sizeof(k));
	if (simple) {
		rb_put16(k, 0x100);
		n = 4;
	} else {
		rb_put16(k, 2);
		rb_put16(k + 2, 0x8000);
		rb_put16(k + 4, 0x100);
		rb_put16(k + 6, 0x05);
		n = 8;
	}
	for (i = 0; i < 4; i++)
		rb_put16(k + n + 2 * i, name[i]);
	drow(r, k, n + 8, val, vlen);
}

static void logged_row(struct drec *r, bool simple, const char *name)
{
	static u8 val[16];

	logged_val(r, simple, name, val, sizeof(val));
}

/*
 * A one-extent file whose summary header word (+0x00 of the 3.7 form) is
 * @hdr0, whose standard information attributes are @attrs and that has a
 * 0x100 attribute named @logged (or none: NULL); opened and read: 0 or
 * the error
 */
static int try_efs(struct kunit *test, struct dvol *d, const struct rb_sum *sum,
		   u32 hdr0, u32 attrs, const char *logged)
{
	struct rb_ext e[1] = { { 0, 2, C4(130), 0x50 } };
	struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	bool simple = d->bp.minor < 7;
	struct refs_stream *s = NULL;
	u32 tlen;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, f);
	f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->table);
	tlen = rb_stream_table(f->table, &d->bp, simple, e, 1, sum);
	if (!simple)
		rb_put32(f->table + REFS_IROOT_MIN_FIXED, hdr0);
	if (logged)
		logged_row(&f->r, simple, logged);
	data_rows(&f->r, simple, f->table, tlen, f->hdr, 1);
	make_rec(test, &d->bp, &f->r, sum->size, sum->alloc,
		 rb_rec_schema(&d->bp, false), &f->rv);
	rb_put32(f->rv.val + REFS_REC_STDINFO_OFF + REFS_SI_ATTR_OFF, attrs);
	KUNIT_ASSERT_EQ(test, refs_record_parse(f->rv.val, f->rv.len,
						REFS_REC_FILE, &f->rv.rec), 0);
	ret = refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA, NULL, 0, &s);
	if (!ret) {
		u8 buf[64];
		u32 done;

		ret = refs_stream_read(s, 0, buf, sizeof(buf), &done);
		refs_stream_close(s);
	}
	return ret;
}

/*
 * EFS-encrypted files (F-FEAT-039 to F-FEAT-042, Q-012): attribute 0x4000
 * or a "$EFS" attribute refuses the data before reading, also of an empty
 * file; the summary
 * header word 4 does not make a plain summary unreadable (F-REC-058); the
 * encrypted stream flag alone is refused as an unknown form
 */
static void stream_efs(struct kunit *test)
{
	static const unsigned int layouts[] = { 0, 1, 5 };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(layouts); i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct rb_sum s2, empty = { 0, 0, 0, 0, 0x1 };
		u32 cs;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_EQ(test, dvol_init(d, layouts[i], 0), 0);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		cs = d->bp.cluster_size;
		s2 = (struct rb_sum){ 2 * cs, 2 * cs, 2 * cs, 2 * cs, 0x1 };

		KUNIT_EXPECT_EQ(test, try_efs(test, d, &s2, 0, 0x20, NULL), 0);
		KUNIT_EXPECT_EQ(test, try_efs(test, d, &s2, 0, 0x4020, NULL),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, try_efs(test, d, &empty, 4, 0x4020, NULL),
				-EOPNOTSUPP);
		/* the "$EFS" attribute alone; another 0x100 name is no mark */
		KUNIT_EXPECT_EQ(test, try_efs(test, d, &s2, 0, 0x20, "$EFS"),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, try_efs(test, d, &s2, 0, 0x20, "$TXF"), 0);
		/* header word 4 on a plain summary: still the 3.7 form */
		KUNIT_EXPECT_EQ(test, try_efs(test, d, &s2, 4, 0x20, NULL), 0);
		/* the encrypted stream flag without the attribute */
		s2.flags = 0x40000001;
		KUNIT_EXPECT_EQ(test, try_efs(test, d, &s2, 4, 0x20, NULL),
				-EOPNOTSUPP);
		dvol_close(d);
	}
}

/*
 * A fake decryptor (spec 017 T003): opens an entry whose thumbprint starts
 * with 0xA0 and "decrypts" by XOR with a byte of the file offset, so wrong
 * offsets, partial units and decrypted holes all show
 */
#define EFS_THUMB0	0xA0

static u8 efs_mask(u64 off)
{
	return 0x5A ^ (off >> 9) ^ (off * 3);
}

static int fake_open(const struct refs_efs_ops *ops, const struct refs_efs *efs,
		     void **fkey)
{
	int *opened = ops->priv;

	if (efs->e[0].thumb[0] != EFS_THUMB0)
		return -EACCES;
	(*opened)++;
	*fkey = opened;
	return 0;
}

static int fake_decrypt(const struct refs_efs_ops *ops, void *fkey, u64 off,
			u8 *buf, u32 len)
{
	u32 i;

	if (off % REFS_EFS_UNIT || len % REFS_EFS_UNIT)
		return -EINVAL;
	for (i = 0; i < len; i++)
		buf[i] ^= efs_mask(off + i);
	return 0;
}

static void fake_close(const struct refs_efs_ops *ops, void *fkey)
{
	int *opened = fkey;

	(*opened)--;
}

/* An encrypted file: attribute 0x4020, a $EFS row, its stream table */
struct efs_file {
	const struct rb_ext *e;
	u32 n;
	struct rb_sum sum;
	u8 thumb0;
	bool no_efs_row;
	bool no_flag;	/* without the summary flag 0x40000000 */
};

static int efs_open(struct kunit *test, struct dvol *d,
		    const struct efs_file *ef, enum refs_stream_kind kind,
		    struct refs_stream **s)
{
	struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	u8 *val = kunit_kzalloc(test, RB_EFS_VAL_LEN(256), GFP_KERNEL);
	struct rb_sum sum = ef->sum;
	u8 thumb[REFS_EFS_THUMB_LEN], key[256];
	u32 tlen;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, val);
	memset(thumb, 0x11, sizeof(thumb));
	thumb[0] = ef->thumb0;
	memset(key, 0x22, sizeof(key));
	rb_efs_value(val, thumb, key, sizeof(key));
	if (!ef->no_flag)
		sum.flags |= 0x40000000;
	f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->table);
	tlen = rb_stream_table(f->table, &d->bp, false, ef->e, ef->n, &sum);
	KUNIT_ASSERT_NE(test, tlen, 0);
	rb_put32(f->table + REFS_IROOT_MIN_FIXED, 4);	/* F-REC-058 */
	if (!ef->no_efs_row)
		logged_val(&f->r, false, "$EFS", val, RB_EFS_VAL_LEN(256));
	data_rows(&f->r, false, f->table, tlen, f->hdr, 1);
	/* a sparse file's standard information counts the bytes in use */
	make_rec(test, &d->bp, &f->r, sum.size,
		 (sum.flags & 0x80000000) ? sum.bytes : sum.alloc,
		 rb_rec_schema(&d->bp, false), &f->rv);
	rb_put32(f->rv.val + REFS_REC_STDINFO_OFF + REFS_SI_ATTR_OFF, 0x4020);
	KUNIT_ASSERT_EQ(test, refs_record_parse(f->rv.val, f->rv.len,
						REFS_REC_FILE, &f->rv.rec), 0);
	return refs_stream_open_rec(d->vol, &f->rv, kind,
				    kind == REFS_S_DATA ? NULL : (const u8 *)"x\0",
				    kind == REFS_S_DATA ? 0 : 1, s);
}

/* The plaintext byte at @off: the pattern decrypted, holes zero */
static u8 efs_expect(const struct refs_bparams *bp, const struct efs_file *ef,
		     u64 off)
{
	u64 vcn = off / bp->cluster_size;
	u32 i;

	for (i = 0; i < ef->n; i++)
		if (vcn >= ef->e[i].vcn && vcn - ef->e[i].vcn < ef->e[i].count)
			return expect(bp, ef->e, ef->n, off) ^ efs_mask(off);
	return 0;
}

/*
 * With a decryptor (spec 017 T003; F-FEAT-039, F-FEAT-045, F-FEAT-046):
 * an encrypted file reads as its plaintext, whole units at the right
 * offsets, holes as zeros; the forms outside the facts and the other
 * streams stay refused; without a decryptor nothing changes
 */
static void stream_efs_decrypt(struct kunit *test)
{
	static const unsigned int layouts[] = { 2, 5 };	/* 3.14 */
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(layouts); i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		int opened = 0;
		const struct refs_efs_ops ops = {
			.open = fake_open, .decrypt = fake_decrypt,
			.close = fake_close, .priv = &opened,
		};
		u32 cs, k, done, bad = 0;
		struct rb_ext e[2], plain[1];
		struct efs_file ef;
		struct refs_stream *s = NULL;
		u8 *buf;
		u64 size, off;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_EQ(test, dvol_init(d, layouts[i], 0), 0);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		cs = d->bp.cluster_size;
		buf = kunit_kzalloc(test, 3 * cs, GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, buf);
		/* sparse: cluster 0, a hole at 1, cluster 2 partly used */
		e[0] = (struct rb_ext){ 0, 1, C4(130), 0x850 };
		e[1] = (struct rb_ext){ 2, 1, C4(132), 0x850 };
		size = 2 * (u64)cs + 513;
		ef = (struct efs_file){ e, 2,
			{ size, 3 * cs, size, 2 * cs, 0x80000001 }, EFS_THUMB0,
			false, false };

		/* without a decryptor: refused as before */
		KUNIT_EXPECT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s),
				-EOPNOTSUPP);
		d->vol->efs = &ops;
		KUNIT_ASSERT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s), 0);
		KUNIT_EXPECT_EQ(test, opened, 1);
		/* odd pieces across units, clusters and the hole */
		for (off = 0; off < size; off += 777) {
			KUNIT_ASSERT_EQ(test, refs_stream_read(s, off, buf, 777,
							       &done), 0);
			for (k = 0; k < done; k++)
				if (buf[k] != efs_expect(&d->bp, &ef, off + k))
					bad++;
		}
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, buf, 3 * cs, &done),
				0);
		KUNIT_EXPECT_EQ(test, (u64)done, size);
		for (k = 0; k < done; k++)
			if (buf[k] != efs_expect(&d->bp, &ef, k))
				bad++;
		KUNIT_EXPECT_EQ(test, bad, 0);
		KUNIT_EXPECT_EQ(test, buf[cs + 5], 0);	/* the hole */
		refs_stream_close(s);
		KUNIT_EXPECT_EQ(test, opened, 0);	/* key released */

		/*
		 * an unwritten 0x840 row (F-FEAT-072 F-13): opened with the
		 * decryptor and for the extents only; it reads as zeros and
		 * is never decrypted
		 */
		e[1] = (struct rb_ext){ 1, 1, C4(131), 0x840 };
		KUNIT_ASSERT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, buf, 3 * cs, &done),
				0);
		KUNIT_EXPECT_EQ(test, (u64)done, size);
		ef.n = 1;
		for (k = 0; k < done; k++)
			if (buf[k] != efs_expect(&d->bp, &ef, k))
				bad++;
		ef.n = 2;
		KUNIT_EXPECT_EQ(test, bad, 0);
		refs_stream_close(s);
		KUNIT_ASSERT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA_EXT, &s),
				0);
		refs_stream_close(s);
		e[1] = (struct rb_ext){ 2, 1, C4(132), 0x850 };

		/* no entry for this key */
		ef.thumb0 = 0xB0;
		KUNIT_EXPECT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s),
				-EACCES);
		ef.thumb0 = EFS_THUMB0;
		/* a named stream of an encrypted file stays refused */
		KUNIT_EXPECT_EQ(test, efs_open(test, d, &ef, REFS_S_NAMED, &s),
				-EOPNOTSUPP);
		/* attribute 0x4000 without $EFS */
		ef.no_efs_row = true;
		KUNIT_EXPECT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s),
				-EOPNOTSUPP);
		ef.no_efs_row = false;
		/* without the summary flag 0x40000000 */
		ef.no_flag = true;
		KUNIT_EXPECT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s),
				-EOPNOTSUPP);
		ef.no_flag = false;
		/* a row without 0x800 in an encrypted file */
		plain[0] = (struct rb_ext){ 0, 1, C4(130), 0x50 };
		ef.e = plain;
		ef.n = 1;
		ef.sum = (struct rb_sum){ cs, cs, cs, cs, 0x1 };
		KUNIT_EXPECT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s),
				-EOPNOTSUPP);
		/* an empty encrypted file: opens, reads nothing */
		ef.n = 0;
		ef.sum = (struct rb_sum){ 0, 0, 0, 0, 0x1 };
		KUNIT_ASSERT_EQ(test, efs_open(test, d, &ef, REFS_S_DATA, &s), 0);
		KUNIT_EXPECT_EQ(test, refs_stream_read(s, 0, buf, 10, &done), 0);
		KUNIT_EXPECT_EQ(test, done, 0);
		refs_stream_close(s);
		KUNIT_EXPECT_EQ(test, opened, 0);
		d->vol->efs = NULL;
		dvol_close(d);
	}
}

/*
 * The EFS seed record of the fuzz corpus (spec 017 T008): on the 3.7 and
 * 3.14 layouts it opens with the fake decryptor and reads as the pattern
 * decrypted, the hole as zeros; without a decryptor it is refused; the
 * 3.4 and 3.1 layouts refuse it either way
 */
static void stream_efs_seed(struct kunit *test)
{
	unsigned int l;

	for (l = 0; l < RB_NLAYOUTS; l++) {
		struct refs_bparams bp = rb_layouts[l];
		u8 *img = rb_data_volume(&bp);
		u8 *out = kunit_kzalloc(test, rb_page_size(&bp), GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 3 * bp.cluster_size, GFP_KERNEL);
		bool efs_ok = bp.minor == 7 || bp.minor == 14;
		int opened = 0;
		const struct refs_efs_ops ops = {
			.open = fake_open, .decrypt = fake_decrypt,
			.close = fake_close, .priv = &opened,
		};
		struct refs_recval rv = { .val = out, .holder = HOLDER };
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		struct refs_stream *s = NULL;
		u32 cs = bp.cluster_size, done, k, bad = 0;
		u64 c4 = 4ULL * 2 * RB_CONT_CLUSTERS - RB_CONT4_START;
		struct rb_ext e[2] = {
			{ 0, 1, c4 + 150, 0x50 }, { 2, 1, c4 + 152, 0x50 },
		};

		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_NOT_NULL(test, out);
		KUNIT_ASSERT_NOT_NULL(test, buf);
		rv.len = rb_seed_efs_record(out, &bp);
		KUNIT_ASSERT_NE(test, rv.len, 0);
		KUNIT_ASSERT_EQ(test, refs_record_parse(out, rv.len, REFS_REC_FILE,
							&rv.rec), 0);
		bp.clusters = RB_BIG_CLUSTERS;
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, rb_bytes(&bp), &dev),
				0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_EXPECT_EQ(test, refs_stream_open_rec(vol, &rv, REFS_S_DATA,
							   NULL, 0, &s),
				-EOPNOTSUPP);
		vol->efs = &ops;
		if (!efs_ok) {
			KUNIT_EXPECT_NE(test, refs_stream_open_rec(vol, &rv,
								   REFS_S_DATA,
								   NULL, 0, &s),
					0);
		} else {
			KUNIT_ASSERT_EQ(test, refs_stream_open_rec(vol, &rv,
								   REFS_S_DATA,
								   NULL, 0, &s),
					0);
			KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, buf, 3 * cs,
							       &done), 0);
			KUNIT_EXPECT_EQ(test, done, 3 * cs - 100);
			for (k = 0; k < done; k++) {
				u8 want = k / cs == 1 ? 0 :
					  expect(&bp, e, 2, k) ^ efs_mask(k);

				if (buf[k] != want)
					bad++;
			}
			KUNIT_EXPECT_EQ(test, bad, 0);
			refs_stream_close(s);
		}
		KUNIT_EXPECT_EQ(test, opened, 0);
		refs_volume_close(vol);
		refs_dev_put(dev);
		refs_free(img);
	}
}

/* Read @len bytes at @off of the stream; 0 or the error */
static int rd(struct refs_stream *s, u64 off, u8 *buf, u32 len, u32 *done)
{
	return refs_stream_read(s, off, buf, len, done);
}

/*
 * Integrity streams (F-FEAT-003 to F-FEAT-010, F-FEAT-025, FR-050 to
 * FR-052): digests verified per unit; a flipped byte fails only the reads
 * that touch its unit
 */
static void stream_checksums(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, 2 * sizeof(*f), GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 4 * 16384, GFP_KERNEL);
		bool simple, f150;
		struct refs_stream_info si;
		struct refs_stream *s;
		struct rb_sum s1, s2;
		u32 cs, unit, tlen, done;
		u16 fl;
		struct rb_ext a[2], b[2];
		u64 k, bad = 0;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_NOT_NULL(test, buf);
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		cs = d->bp.cluster_size;
		unit = cs == 4096 ? 4096 : 16384;
		simple = d->bp.minor < 7;
		/* 0x150 on 64 KiB 3.4/3.7 volumes, 0xD0 elsewhere (F-FEAT-003) */
		f150 = cs == 65536 && d->bp.minor < 14;
		fl = f150 ? 0x150 : 0xD0;
		a[0] = (struct rb_ext){ 0, 3, C4(130), fl };
		a[1] = (struct rb_ext){ 3, 2, C4(133), fl };
		b[0] = (struct rb_ext){ 0, 2, C4(140), fl };
		b[1] = (struct rb_ext){ 2, 1, C4(150), fl };
		s1 = (struct rb_sum){ 5 * cs - 100, 5 * cs, 5 * cs - 100, 5 * cs,
				      0x1 };
		s2 = (struct rb_sum){ 3 * cs, 3 * cs, 3 * cs, 3 * cs, 0x1 };
		for (k = 0; k < 2; k++) {
			f[k].table = kunit_kzalloc(test, rb_page_size(&d->bp),
						   GFP_KERNEL);
			KUNIT_ASSERT_NOT_NULL(test, f[k].table);
			tlen = rb_stream_table_vol(f[k].table, &d->bp, simple,
						   k ? b : a, 2, k ? &s2 : &s1,
						   d->img);
			KUNIT_ASSERT_NE(test, tlen, 0);
			data_rows(&f[k].r, simple, f[k].table, tlen, f[k].hdr, 1);
			make_rec(test, &d->bp, &f[k].r, k ? s2.size : s1.size,
				 k ? s2.alloc : s1.alloc,
				 rb_rec_schema(&d->bp, false), &f[k].rv);
		}
		/* damage the first unit of file b after its digests were made */
		d->img[140 * (u64)cs + 100] ^= 0x01;
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);

		/* file a: every byte, all units verified */
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f[0].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		refs_stream_stat(s, &si);
		KUNIT_EXPECT_TRUE(test, si.checksummed);
		check_reads(test, &d->bp, s, a, 2, s1.size);
		refs_stream_close(s);

		/* file b: unit 0 is damaged */
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f[1].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		KUNIT_EXPECT_EQ(test, rd(s, 0, buf, 10, &done), -EIO);
		KUNIT_EXPECT_EQ(test, done, 0);
		KUNIT_EXPECT_EQ(test, rd(s, unit - 10, buf, 20, &done), -EIO);
		KUNIT_ASSERT_EQ(test, rd(s, unit, buf, 2 * unit, &done), 0);
		KUNIT_EXPECT_EQ(test, done, 2 * unit);
		for (k = 0; k < done; k++)
			if (buf[k] != expect(&d->bp, b, 2, unit + k))
				bad++;
		KUNIT_EXPECT_EQ(test, bad, 0);
		refs_stream_close(s);

		/* nocsum (spec 009 FR-020): the damaged unit reads as stored */
		d->vol->nocsum = true;
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f[1].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		KUNIT_ASSERT_EQ(test, rd(s, 0, buf, unit, &done), 0);
		KUNIT_EXPECT_EQ(test, done, unit);
		for (k = 0, bad = 0; k < done; k++) {
			u8 want = expect(&d->bp, b, 2, k);

			if (k == 100)		/* the damaged byte */
				want ^= 0x01;
			if (buf[k] != want)
				bad++;
		}
		KUNIT_EXPECT_EQ(test, bad, 0);
		refs_stream_close(s);
		/* an unknown checksum type stays refused with nocsum */
		d->vol->vbr.csum_type = 4;
		KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &f[0].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), -EOPNOTSUPP);
		d->vol->vbr.csum_type = 2;
		d->vol->nocsum = false;

		/* a data checksum type the reader does not verify (F-FEAT-031) */
		d->vol->vbr.csum_type = 4;
		KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &f[0].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), -EOPNOTSUPP);
		d->vol->vbr.csum_type = 2;
		/* a row one digest short (F-FEAT-025) */
		{
			u8 *row = f[0].table + refs_le32(f[0].table) +
				  REFS_IHDR_SIZE;

			rb_put16(row + REFS_CROW_LEN_OFF,
				 refs_le16(row + REFS_CROW_LEN_OFF) -
				 (cs == 4096 ? 4 : 8));
			memset(&f[0].r, 0, sizeof(f[0].r));
			data_rows(&f[0].r, simple, f[0].table, tlen, f[0].hdr, 1);
			make_rec(test, &d->bp, &f[0].r, s1.size, s1.alloc,
				 rb_rec_schema(&d->bp, false), &f[0].rv);
			KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &f[0].rv,
								   REFS_S_DATA, NULL,
								   0, &s),
					-REFS_EFSCORRUPTED);
		}
		dvol_close(d);
	}
}

/*
 * A zeroed range of an integrity file (0xC0, F-WR-135): checksummed row
 * length, the clusters read as zeros, the kept digests (of the old data)
 * are never verified, also when the old data no longer matches them
 */
static void stream_zeroed(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
		struct refs_stream_info si;
		struct refs_stream *s;
		struct rb_ext a[3];
		struct rb_sum s1;
		u32 cs, tlen;
		bool simple;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		cs = d->bp.cluster_size;
		/* 0xC0 is the zeroed form of 0xD0 only (F-WR-135) */
		if (cs == 65536 && d->bp.minor < 14) {
			dvol_close(d);
			continue;
		}
		simple = d->bp.minor < 7;
		a[0] = (struct rb_ext){ 0, 2, C4(160), 0xD0 };
		a[1] = (struct rb_ext){ 2, 2, C4(162), 0xC0 };
		a[2] = (struct rb_ext){ 4, 1, C4(164), 0xD0 };
		s1 = (struct rb_sum){ 5 * cs, 5 * cs, 5 * cs, 5 * cs, 0x1 };
		f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, f->table);
		tlen = rb_stream_table_vol(f->table, &d->bp, simple, a, 3, &s1,
					   d->img);
		KUNIT_ASSERT_NE(test, tlen, 0);
		data_rows(&f->r, simple, f->table, tlen, f->hdr, 1);
		make_rec(test, &d->bp, &f->r, s1.size, s1.alloc,
			 rb_rec_schema(&d->bp, false), &f->rv);
		/* the zeroed clusters' old data changes: nothing verifies it */
		d->img[162 * (u64)cs + 100] ^= 0x01;
		d->img[163 * (u64)cs + 7] ^= 0x80;
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &f->rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		refs_stream_stat(s, &si);
		KUNIT_EXPECT_TRUE(test, si.checksummed);
		check_reads(test, &d->bp, s, a, 3, s1.size);
		refs_stream_close(s);
		dvol_close(d);
	}
}

/*
 * Build @e (@extra leftover groups per row, the first row's length moved
 * by @delta bytes) as one file and open
 * its data stream: 0 with *@s open, or the error
 */
static int long_open(struct kunit *test, struct dvol *d, struct dfile *f,
		     const struct rb_ext *e, u32 n, const u32 *extra, int delta,
		     struct refs_stream **s)
{
	bool simple = d->bp.minor < 7;
	u64 size = (e[n - 1].vcn + e[n - 1].count) * d->bp.cluster_size;
	struct rb_sum sum = { size, size, size, size, 0x1 };
	u32 tlen;

	memset(f, 0, sizeof(*f));
	f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->table);
	tlen = rb_stream_table_extra(f->table, &d->bp, simple, e, n, &sum,
				     d->img, extra);
	KUNIT_ASSERT_NE(test, tlen, 0);
	if (delta) {
		u8 *row = f->table + refs_le32(f->table) + REFS_IHDR_SIZE;

		rb_put16(row + REFS_CROW_LEN_OFF,
			 refs_le16(row + REFS_CROW_LEN_OFF) + delta);
	}
	data_rows(&f->r, simple, f->table, tlen, f->hdr, 1);
	make_rec(test, &d->bp, &f->r, size, size,
		 rb_rec_schema(&d->bp, false), &f->rv);
	return refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA, NULL, 0, s);
}

/*
 * Checksummed rows longer than their count (F-FEAT-025, Q-119): 0x18 + n
 * groups (units per cluster x digest size) with n at least the count are
 * read, only the first count groups verified (group i for VCN + i), the
 * leftovers ignored even when they are wrong; fewer groups than the count
 * or a length that is not whole groups is refused
 */
#define LROW(delta)	long_open(test, d, f, a, 3, extra, (delta), &s)

static void stream_long_rows(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 65536, GFP_KERNEL);
		struct refs_stream *s;
		struct rb_ext a[3];
		u32 extra[3] = { 1, 129, 0 }, cs, done;
		int ds, grp;
		u16 fl, zfl;
		int ret;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_NOT_NULL(test, buf);
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		cs = d->bp.cluster_size;
		ds = cs == 4096 ? 4 : 8;
		grp = (cs == 4096 ? 1 : 4) * ds;
		/* 0x150 on 64 KiB 3.4/3.7 volumes, 0xD0 elsewhere (F-FEAT-003) */
		fl = cs == 65536 && d->bp.minor < 14 ? 0x150 : 0xD0;
		/* 0xC0 is the zeroed form of 0xD0 only (F-WR-135) */
		zfl = fl == 0xD0 ? 0xC0 : fl;
		a[0] = (struct rb_ext){ 0, 2, C4(160), fl };
		a[1] = (struct rb_ext){ 2, 2, C4(162), zfl };
		a[2] = (struct rb_ext){ 4, 1, C4(164), fl };
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);

		/* exact, +1 and +129 groups (wrong ones): every byte reads */
		KUNIT_ASSERT_EQ(test, LROW(0), 0);
		check_reads(test, &d->bp, s, a, 3, 5 * (u64)cs);
		refs_stream_close(s);

		/* one group short of the leftover: exact, still read */
		KUNIT_ASSERT_EQ(test, LROW(-grp), 0);
		check_reads(test, &d->bp, s, a, 3, 5 * (u64)cs);
		refs_stream_close(s);
		/* fewer groups than the count */
		KUNIT_EXPECT_EQ(test, LROW(-2 * grp), -REFS_EFSCORRUPTED);
		/* not whole groups: half a digest, or one digest of a group */
		KUNIT_EXPECT_EQ(test, LROW(-2), -REFS_EFSCORRUPTED);
		if (grp != ds)
			KUNIT_EXPECT_EQ(test, LROW(-ds), -REFS_EFSCORRUPTED);
		/* an exact row one group short */
		extra[0] = 0;
		KUNIT_EXPECT_EQ(test, LROW(-grp), -REFS_EFSCORRUPTED);
		extra[0] = 1;

		/*
		 * the count's digests are verified: a wrong digest for VCN 1
		 * of the +1 row (made from changed data; the device keeps the
		 * old) is an I/O error, VCN 0 and the rest still read
		 */
		d->img[161 * (u64)cs + 100] ^= 0x01;
		ret = LROW(0);
		d->img[161 * (u64)cs + 100] ^= 0x01;
		KUNIT_ASSERT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, rd(s, 0, buf, cs, &done), 0);
		KUNIT_EXPECT_EQ(test, rd(s, cs, buf, 10, &done), -EIO);
		KUNIT_EXPECT_EQ(test, rd(s, 4 * (u64)cs, buf, cs, &done), 0);
		KUNIT_EXPECT_EQ(test, done, cs);
		refs_stream_close(s);
		dvol_close(d);
	}
}

#undef LROW

/* Keys of named streams and of 0x200 stream sets (F-STRM-003, F-STRM-014) */
static u16 key_stream(u8 *k, bool simple, const char *name)
{
	u16 h = simple ? 4 : 8, i;

	memset(k, 0, h);
	if (simple) {
		rb_put16(k, 0xB0);
	} else {
		rb_put16(k, 2);
		rb_put16(k + 2, 0x8000);
		rb_put16(k + 4, 0xB0);
		rb_put16(k + 6, 5);
	}
	for (i = 0; name[i]; i++)
		rb_put16(k + h + 2 * i, (u8)name[i]);
	return h + 2 * i;
}

static u16 key_set(u8 *k, u64 sid, u64 e0, u64 e1, u64 e2)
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
	rb_put16(k + 0x20, 0x200);
	rb_put64(k + 0x28, sid);
	rb_put64(k + 0x30, e0);
	rb_put64(k + 0x38, e1);
	rb_put64(k + 0x40, e2);
	return 72;
}

/* UTF-16LE of an ASCII name, for opening by name */
static u16 u16name(u8 *out, const char *name)
{
	u16 i;

	for (i = 0; name[i]; i++)
		rb_put16(out + 2 * i, (u8)name[i]);
	return i;
}

static int open_name(struct dvol *d, struct refs_recval *rv,
		     enum refs_stream_kind kind, const char *name,
		     struct refs_stream **s)
{
	u8 n16[64];

	return refs_stream_open_rec(d->vol, rv, kind, n16, u16name(n16, name),
				    s);
}

/* A snapshot's 0xB0 value: flags 0x1C000000, sizes, layer, time */
static u32 snap_value(u8 *v, u64 elem, u64 size)
{
	memset(v, 0, 0x54);
	rb_put32(v, 0x1C000000);
	rb_put32(v + 4, 0x54 - 0x0C);
	rb_put16(v + 8, 0x0C);
	rb_put64(v + 0x18, size);
	rb_put64(v + 0x20, size);
	rb_put64(v + 0x28, size);
	rb_put64(v + 0x44, elem);
	rb_put64(v + 0x4C, 133000000000000000ULL + elem);
	return 0x54;
}

/* The streams Linux shows (spec 009): count them */
static int map_count(void *ctx, const struct refs_map_stream *ms)
{
	(*(u32 *)ctx)++;
	return ms->len ? 0 : -EINVAL;
}

struct seen {
	u32 n, snaps;
	u64 size[8];
	u16 first[8];
};

static int see(void *ctx, const struct refs_stream_ent *se)
{
	struct seen *sn = ctx;

	if (sn->n < 8) {
		sn->size[sn->n] = se->size;
		sn->first[sn->n] = se->name_len ? refs_le16(se->name) : 0;
	}
	sn->n++;
	sn->snaps += se->snapshot;
	return 0;
}

struct snapfile {
	struct drec r;
	u8 *tab[3];
	u8 hdr[40];
	u8 sv[2][0x54];
	struct refs_recval rv;
};

/*
 * A file with two snapshots, like two-snaps.bin (F-FEAT-017): base layer
 * 0x1001 (snap1, 4 clusters), 0x1002 (snap2, rewrites cluster 0), live
 * 0x1000 (rewrites cluster 2). @fault: 0 none, 1 header counts 2 layers,
 * 2 a missing parent, 3 a cycle, 4 snap2's sizes differ from its layer,
 * 5 snap2 named ".." (no Linux name), 6 snap1 names a layer that does not
 * exist (a form the facts do not cover), 7 snap1 with the value flags of a
 * snapshot of a sparse file (0x9C000000, F-FEAT-062).
 */
static void snap_make(struct kunit *test, struct dvol *d, struct snapfile *f,
		      int fault)
{
	static const u64 elem[3] = { 0x1001, 0x1002, 0x1000 };
	u64 parent[3] = { 8, 0x1001, 0x1002 };
	struct rb_ext base[1] = { { 0, 4, C4(130), 0x50 } };
	struct rb_ext l2[1] = { { 0, 1, C4(140), 0x50 } };
	struct rb_ext live[1] = { { 2, 1, C4(145), 0x50 } };
	const struct rb_ext *ext[3] = { base, l2, live };
	u32 cs = d->bp.cluster_size, i, tlen;
	struct rb_sum sum = { 4 * cs, 4 * cs, 4 * cs, 4 * cs, 0x1 };
	u8 k[96];
	u16 n;

	if (fault == 2)
		parent[1] = 0x1005;
	if (fault == 3)
		parent[0] = 0x1000;
	memset(&f->r, 0, sizeof(f->r));
	memset(f->hdr, 0, sizeof(f->hdr));
	rb_put64(f->hdr, 0x1003);
	rb_put64(f->hdr + 8, fault == 1 ? 2 : 3);
	n = key_elem(k, 8, 8, 1);
	drow(&f->r, k, n, f->hdr, 40);
	for (i = 0; i < 3; i++) {
		f->tab[i] = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, f->tab[i]);
		tlen = rb_stream_table(f->tab[i], &d->bp, false, ext[i], 1, &sum);
		n = key_elem(k, elem[i], parent[i], 0);
		drow(&f->r, k, n, f->tab[i], tlen);
	}
	n = key_stream(k, false, "snap1");
	drow(&f->r, k, n, f->sv[0],
	     snap_value(f->sv[0], fault == 6 ? 0x1005 : 0x1001, 4 * cs));
	if (fault == 7)
		rb_put32(f->sv[0], 0x9C000000);
	n = key_stream(k, false, fault == 5 ? ".." : "snap2");
	drow(&f->r, k, n, f->sv[1],
	     snap_value(f->sv[1], 0x1002, fault == 4 ? 3 * cs : 4 * cs));
	make_rec(test, &d->bp, &f->r, 4 * cs, 4 * cs,
		 rb_rec_schema(&d->bp, false), &f->rv);
}

/* The snapshots Linux shows (spec 014): names and sizes */
struct snapseen {
	u32 n;
	char names[4][8];
	u64 size[4];
};

static int snap_seen(void *ctx, const struct refs_map_stream *ms)
{
	struct snapseen *ss = ctx;

	if (!ms->se->snapshot)
		return -EINVAL;
	if (ss->n < 4) {
		u16 l = ms->len < 7 ? ms->len : 7;

		memcpy(ss->names[ss->n], ms->name, l);
		ss->names[ss->n][l] = 0;
		ss->size[ss->n] = ms->se->size;
	}
	ss->n++;
	return 0;
}

/* Stream snapshots: live data and each snapshot (F-FEAT-011 to F-FEAT-019) */
static void stream_snapshots(struct kunit *test)
{
	static const unsigned int layouts[] = { 1, 2, 4, 5 };	/* 3.7, 3.14 */
	unsigned int i, f;

	for (i = 0; i < ARRAY_SIZE(layouts); i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct snapfile *sf = kunit_kzalloc(test, 8 * sizeof(*sf),
						    GFP_KERNEL);
		/* what each view must read, cluster by cluster */
		struct rb_ext live[4], s2[4], s1[1];
		struct refs_stream_info si;
		struct refs_stream *s;
		u32 cs;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, sf);
		KUNIT_ASSERT_EQ(test, dvol_init(d, layouts[i], 0), 0);
		cs = d->bp.cluster_size;
		for (f = 0; f < 8; f++)
			snap_make(test, d, &sf[f], f);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		live[0] = (struct rb_ext){ 0, 1, C4(140), 0x50 };
		live[1] = (struct rb_ext){ 1, 1, C4(131), 0x50 };
		live[2] = (struct rb_ext){ 2, 1, C4(145), 0x50 };
		live[3] = (struct rb_ext){ 3, 1, C4(133), 0x50 };
		s2[0] = live[0];
		s2[1] = live[1];
		s2[2] = (struct rb_ext){ 2, 1, C4(132), 0x50 };
		s2[3] = live[3];
		s1[0] = (struct rb_ext){ 0, 4, C4(130), 0x50 };

		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &sf[0].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		refs_stream_stat(s, &si);
		KUNIT_EXPECT_EQ(test, si.layers, 3);
		check_reads(test, &d->bp, s, live, 4, 4 * cs);
		refs_stream_close(s);
		/* two snapshots listed, none shown by Linux before 1.2 */
		{
			struct seen sn = {};
			u32 shown = 0;

			KUNIT_ASSERT_EQ(test, refs_stream_list_rec(d->vol,
								   &sf[0].rv,
								   see, &sn), 0);
			KUNIT_EXPECT_EQ(test, sn.snaps, 2);
			KUNIT_ASSERT_EQ(test, refs_map_streams_rec(d->vol,
								   &sf[0].rv,
								   map_count,
								   &shown), 0);
			KUNIT_EXPECT_EQ(test, shown, sn.n - sn.snaps);
		}
		/* the snapshots Linux shows: both, with their sizes (T001) */
		{
			struct snapseen ss = {};

			KUNIT_ASSERT_EQ(test, refs_map_snapshots_rec(d->vol,
								     &sf[0].rv,
								     snap_seen,
								     &ss), 0);
			KUNIT_EXPECT_EQ(test, ss.n, 2);
			KUNIT_EXPECT_EQ(test, strcmp(ss.names[0], "snap1"), 0);
			KUNIT_EXPECT_EQ(test, strcmp(ss.names[1], "snap2"), 0);
			KUNIT_EXPECT_EQ(test, ss.size[0], 4 * cs);
			KUNIT_EXPECT_EQ(test, ss.size[1], 4 * cs);
			/* ".." is skipped with a log line (T002) */
			memset(&ss, 0, sizeof(ss));
			KUNIT_ASSERT_EQ(test, refs_map_snapshots_rec(d->vol,
								     &sf[5].rv,
								     snap_seen,
								     &ss), 0);
			KUNIT_EXPECT_EQ(test, ss.n, 1);
			/* a snapshot naming no layer: listed, refused on read */
			memset(&ss, 0, sizeof(ss));
			KUNIT_ASSERT_EQ(test, refs_map_snapshots_rec(d->vol,
								     &sf[6].rv,
								     snap_seen,
								     &ss), 0);
			KUNIT_EXPECT_EQ(test, ss.n, 2);
			KUNIT_EXPECT_EQ(test,
					open_name(d, &sf[6].rv, REFS_S_SNAPSHOT,
						  "snap1", &s),
					-REFS_EFSCORRUPTED);
			KUNIT_ASSERT_EQ(test,
					open_name(d, &sf[6].rv, REFS_S_SNAPSHOT,
						  "snap2", &s), 0);
			refs_stream_close(s);
			/* a snapshot of a sparse file reads as any other */
			KUNIT_ASSERT_EQ(test,
					open_name(d, &sf[7].rv, REFS_S_SNAPSHOT,
						  "snap1", &s), 0);
			check_reads(test, &d->bp, s, s1, 1, 4 * cs);
			refs_stream_close(s);
		}
		KUNIT_ASSERT_EQ(test, open_name(d, &sf[0].rv, REFS_S_SNAPSHOT,
						"snap2", &s), 0);
		refs_stream_stat(s, &si);
		KUNIT_EXPECT_EQ(test, si.layers, 2);
		check_reads(test, &d->bp, s, s2, 4, 4 * cs);
		refs_stream_close(s);
		KUNIT_ASSERT_EQ(test, open_name(d, &sf[0].rv, REFS_S_SNAPSHOT,
						"snap1", &s), 0);
		check_reads(test, &d->bp, s, s1, 1, 4 * cs);
		refs_stream_close(s);
		/* not a snapshot by that name; a snapshot is not a stream */
		KUNIT_EXPECT_EQ(test, open_name(d, &sf[0].rv, REFS_S_SNAPSHOT,
						"snap3", &s), -ENOENT);
		KUNIT_EXPECT_EQ(test, open_name(d, &sf[0].rv, REFS_S_NAMED,
						"snap1", &s), -ENOENT);
		/* faults: layer count, missing parent, cycle, snapshot sizes */
		KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &sf[1].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), -REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &sf[2].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), -REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, open_name(d, &sf[3].rv, REFS_S_SNAPSHOT,
						"snap1", &s), -REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, open_name(d, &sf[4].rv, REFS_S_SNAPSHOT,
						"snap2", &s), -REFS_EFSCORRUPTED);
		dvol_close(d);
	}
}

/*
 * Rows without data in a layered file (F-FEAT-060, F-FEAT-061): base layer
 * 0x1001 (snap1, 4 data clusters), live layer 0x1000 with a hole marker
 * (0x60), a 3.14 tombstone (0x48, LCN field = VCN), a 3.7 tombstone (0x58,
 * an LCN no translation could map) and a weak copy (0x450). The live file
 * reads zeros, zeros, zeros and the weak copy's data: the parent never
 * shows through. @flags3 replaces the weak copy's flags (refusals);
 * @alloc is the standard information's allocated size, which a snapshot
 * leaves stale (F-FEAT-064).
 */
static void layered_make(struct kunit *test, struct dvol *d,
			 struct snapfile *f, u16 flags3, u64 alloc)
{
	struct rb_ext base[1] = { { 0, 4, C4(130), 0x50 } };
	struct rb_ext live[4] = {
		{ 0, 1, C4(140), 0x60 }, { 1, 1, 1, 0x48 },
		{ 2, 1, 0xFFFFFFF000ULL, 0x58 }, { 3, 1, C4(150), flags3 },
	};
	u32 cs = d->bp.cluster_size, tlen;
	struct rb_sum sum = { 4 * cs, 4 * cs, 4 * cs, 4 * cs, 0x1 };
	u8 k[96];
	u16 n;

	memset(&f->r, 0, sizeof(f->r));
	memset(f->hdr, 0, sizeof(f->hdr));
	rb_put64(f->hdr, 0x1002);
	rb_put64(f->hdr + 8, 2);
	n = key_elem(k, 8, 8, 1);
	drow(&f->r, k, n, f->hdr, 40);
	f->tab[0] = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
	f->tab[1] = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->tab[0]);
	KUNIT_ASSERT_NOT_NULL(test, f->tab[1]);
	tlen = rb_stream_table(f->tab[0], &d->bp, false, base, 1, &sum);
	n = key_elem(k, 0x1001, 8, 0);
	drow(&f->r, k, n, f->tab[0], tlen);
	tlen = rb_stream_table(f->tab[1], &d->bp, false, live, 4, &sum);
	n = key_elem(k, 0x1000, 0x1001, 0);
	drow(&f->r, k, n, f->tab[1], tlen);
	n = key_stream(k, false, "snap1");
	drow(&f->r, k, n, f->sv[0], snap_value(f->sv[0], 0x1001, 4 * cs));
	make_rec(test, &d->bp, &f->r, 4 * cs, alloc,
		 rb_rec_schema(&d->bp, false), &f->rv);
}

static void stream_layer_rows(struct kunit *test)
{
	static const unsigned int layouts[] = { 1, 2, 4, 5 };	/* 3.7, 3.14 */
	static const u16 refused[] = { 0x68, 0x4D0, 0x448, 0x440 };
	unsigned int i, f;

	for (i = 0; i < ARRAY_SIZE(layouts); i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct snapfile *sf = kunit_kzalloc(test, 6 * sizeof(*sf),
						    GFP_KERNEL);
		struct rb_ext live[1], s1[1];
		struct refs_stream *s;
		u32 cs;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, sf);
		KUNIT_ASSERT_EQ(test, dvol_init(d, layouts[i], 0), 0);
		cs = d->bp.cluster_size;
		layered_make(test, d, &sf[0], 0x450, 4 * cs);
		for (f = 0; f < ARRAY_SIZE(refused); f++)
			layered_make(test, d, &sf[1 + f], refused[f], 4 * cs);
		layered_make(test, d, &sf[5], 0x450, cs);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
		live[0] = (struct rb_ext){ 3, 1, C4(150), 0x50 };
		s1[0] = (struct rb_ext){ 0, 4, C4(130), 0x50 };
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &sf[0].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		check_reads(test, &d->bp, s, live, 1, 4 * cs);
		refs_stream_close(s);
		KUNIT_ASSERT_EQ(test, open_name(d, &sf[0].rv, REFS_S_SNAPSHOT,
						"snap1", &s), 0);
		check_reads(test, &d->bp, s, s1, 1, 4 * cs);
		refs_stream_close(s);
		/* a stale allocated size with two layers (F-FEAT-064) */
		KUNIT_ASSERT_EQ(test, refs_stream_open_rec(d->vol, &sf[5].rv,
							   REFS_S_DATA, NULL, 0,
							   &s), 0);
		check_reads(test, &d->bp, s, live, 1, 4 * cs);
		refs_stream_close(s);
		/* other flags stay refused (F-REC-081) */
		for (f = 0; f < ARRAY_SIZE(refused); f++) {
			int ret = refs_stream_open_rec(d->vol, &sf[1 + f].rv,
						       REFS_S_DATA, NULL, 0, &s);

			KUNIT_EXPECT_EQ_MSG(test, ret, -EOPNOTSUPP,
					    "flags 0x%x", refused[f]);
		}
		dvol_close(d);
	}
}

/*
 * Named streams (F-STRM-002 to F-STRM-017): resident, split over rows,
 * empty, non-resident sets matched by ID, on a file and on a directory;
 * the listing; and the reference faults
 */
static void stream_named(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
		struct drec *r = kunit_kzalloc(test, 3 * sizeof(*r), GFP_KERNEL);
		u8 *big = kunit_kzalloc(test, 6000, GFP_KERNEL);
		u8 *v = kunit_kzalloc(test, 8 * 6200, GFP_KERNEL);
		u8 *tab = kunit_kzalloc(test, 2 * 65536, GFP_KERNEL);
		struct refs_recval rv[3] = {};
		struct rb_ext ne0[1], ne2[1], ns0[1];
		struct refs_stream_info si;
		struct refs_stream *s;
		struct seen sn = {};
		u8 k[96], hdr[2][40], sid[4];
		bool simple;
		u32 cs, j, vl, tl, done;
		u16 n;

		KUNIT_ASSERT_NOT_NULL(test, d);
		KUNIT_ASSERT_NOT_NULL(test, r);
		KUNIT_ASSERT_NOT_NULL(test, big);
		KUNIT_ASSERT_NOT_NULL(test, v);
		KUNIT_ASSERT_NOT_NULL(test, tab);
		KUNIT_ASSERT_EQ(test, dvol_init(d, i, 0), 0);
		cs = d->bp.cluster_size;
		simple = d->bp.minor < 7;
		for (j = 0; j < 6000; j++)
			big[j] = j * 11 + 5;

		/* file 0: resident "small" (40 bytes) and "empty" (0 bytes) */
		vl = rb_value(v, 0, big, 40, false);
		n = key_stream(k, simple, "small");
		drow(&r[0], k, n, v, vl);
		vl = rb_value(v + 6200, 0, big, 0, false);
		n = key_stream(k, simple, "empty");
		drow(&r[0], k, n, v + 6200, vl);
		/* on 3.4 and 3.7 a 5,000-byte stream split over two rows */
		if (d->bp.minor < 14) {
			vl = rb_value(v + 2 * 6200, 0, big, 5000, false);
			n = key_stream(k, simple, "split");
			dpart(&r[0], k, n, v + 2 * 6200, 3000, vl, 0);
			dpart(&r[0], k, n, v + 2 * 6200 + 3000, vl - 3000, vl,
			      3000);
		}
		/* on 3.14 two non-resident streams, IDs 0xF000 and 0xF002 */
		if (d->bp.minor >= 14) {
			ne0[0] = (struct rb_ext){ 0, 2, C4(160), 0x50 };
			ne2[0] = (struct rb_ext){ 0, 1, C4(165), 0x50 };
			for (j = 0; j < 2; j++) {
				struct rb_sum sm = { j ? cs - 3 : 2 * cs - 10,
						     j ? cs : 2 * cs,
						     j ? cs - 3 : 2 * cs - 10,
						     j ? cs : 2 * cs, 0x1 };
				u64 id = j ? 0xF002 : 0xF000;

				rb_put32(sid, id);
				vl = rb_value(v + (3 + j) * 6200, 0x10000000, sid,
					      sm.size, false);
				n = key_stream(k, false, j ? "nr2" : "nr0");
				drow(&r[0], k, n, v + (3 + j) * 6200, vl);
				memset(hdr[j], 0, 40);
				rb_put64(hdr[j], 0x1001);
				rb_put64(hdr[j] + 8, 1);
				n = key_set(k, id, 8, 8, 1);
				drow(&r[0], k, n, hdr[j], 40);
				tl = rb_stream_table(tab + j * 65536, &d->bp, false,
						     j ? ne2 : ne0, 1, &sm);
				n = key_set(k, id, 0x1000, 8, 0);
				drow(&r[0], k, n, tab + j * 65536, tl);
			}
		}
		make_rec(test, &d->bp, &r[0], 0, 0, rb_rec_schema(&d->bp, false),
			 &rv[0]);
		/* a directory with a stream (F-STRM-002) */
		vl = rb_value(v + 5 * 6200, 0, big + 100, 50, false);
		n = key_stream(k, simple, "dirs");
		drow(&r[1], k, n, v + 5 * 6200, vl);
		make_rec_kind(test, &d->bp, &r[1], 0, 0,
			      rb_rec_schema(&d->bp, true), true, &rv[1]);
		KUNIT_ASSERT_EQ(test, dvol_open(d), 0);

		KUNIT_ASSERT_EQ(test, open_name(d, &rv[0], REFS_S_NAMED, "small",
						&s), 0);
		refs_stream_stat(s, &si);
		KUNIT_EXPECT_TRUE(test, si.resident);
		KUNIT_EXPECT_EQ(test, si.size, 40);
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, v + 7 * 6200, 100,
						       &done), 0);
		KUNIT_EXPECT_EQ(test, done, 40);
		KUNIT_EXPECT_TRUE(test, !memcmp(v + 7 * 6200, big, 40));
		refs_stream_close(s);
		KUNIT_ASSERT_EQ(test, open_name(d, &rv[0], REFS_S_NAMED, "empty",
						&s), 0);
		refs_stream_stat(s, &si);
		KUNIT_EXPECT_EQ(test, si.size, 0);
		refs_stream_close(s);
		if (d->bp.minor < 14) {
			KUNIT_ASSERT_EQ(test, open_name(d, &rv[0], REFS_S_NAMED,
							"split", &s), 0);
			KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, v + 7 * 6200,
							       6000, &done), 0);
			KUNIT_EXPECT_EQ(test, done, 5000);
			KUNIT_EXPECT_TRUE(test, !memcmp(v + 7 * 6200, big, 5000));
			refs_stream_close(s);
		} else {
			KUNIT_ASSERT_EQ(test, open_name(d, &rv[0], REFS_S_NAMED,
							"nr2", &s), 0);
			refs_stream_stat(s, &si);
			KUNIT_EXPECT_FALSE(test, si.resident);
			check_reads(test, &d->bp, s, ne2, 1, cs - 3);
			refs_stream_close(s);
			KUNIT_ASSERT_EQ(test, open_name(d, &rv[0], REFS_S_NAMED,
							"nr0", &s), 0);
			check_reads(test, &d->bp, s, ne0, 1, 2 * cs - 10);
			refs_stream_close(s);
		}
		KUNIT_EXPECT_EQ(test, open_name(d, &rv[0], REFS_S_NAMED, "none",
						&s), -ENOENT);
		/* names are matched exactly as stored */
		KUNIT_EXPECT_EQ(test, open_name(d, &rv[0], REFS_S_NAMED, "SMALL",
						&s), -ENOENT);
		KUNIT_ASSERT_EQ(test, open_name(d, &rv[1], REFS_S_NAMED, "dirs",
						&s), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, v + 7 * 6200, 64,
						       &done), 0);
		KUNIT_EXPECT_EQ(test, done, 50);
		KUNIT_EXPECT_EQ(test, v[7 * 6200], big[100]);
		refs_stream_close(s);
		KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &rv[1],
							   REFS_S_DATA, NULL, 0,
							   &s), -EISDIR);

		/* listing (FR-071) */
		KUNIT_ASSERT_EQ(test, refs_stream_list_rec(d->vol, &rv[0], see,
							   &sn), 0);
		KUNIT_EXPECT_EQ(test, sn.n, d->bp.minor >= 14 ? 4 : 3);
		KUNIT_EXPECT_EQ(test, sn.snaps, 0);
		/* Linux shows every one of them (spec 009) */
		sn.n = 0;
		KUNIT_ASSERT_EQ(test, refs_map_streams_rec(d->vol, &rv[0],
							   map_count, &sn.n), 0);
		KUNIT_EXPECT_EQ(test, sn.n, d->bp.minor >= 14 ? 4 : 3);

		/* reference faults on 3.14: no set, a set with two layers */
		if (d->bp.minor >= 14) {
			ns0[0] = (struct rb_ext){ 0, 1, C4(160), 0x50 };
			memset(&r[2], 0, sizeof(r[2]));
			rb_put32(sid, 0xF004);
			vl = rb_value(v + 6 * 6200, 0x10000000, sid, cs, false);
			n = key_stream(k, false, "lost");
			drow(&r[2], k, n, v + 6 * 6200, vl);
			make_rec(test, &d->bp, &r[2], 0, 0, REFS_SCHEMA_FILE_314,
				 &rv[2]);
			KUNIT_EXPECT_EQ(test, open_name(d, &rv[2], REFS_S_NAMED,
							"lost", &s),
					-REFS_EFSCORRUPTED);
			/* the same ID, a header counting two layers, two tables */
			{
				struct rb_sum sm = { cs, cs, cs, cs, 0x1 };

				rb_put64(hdr[0] + 8, 2);
				n = key_set(k, 0xF004, 8, 8, 1);
				drow(&r[2], k, n, hdr[0], 40);
				tl = rb_stream_table(tab, &d->bp, false, ns0, 1, &sm);
				n = key_set(k, 0xF004, 0x1000, 0x1001, 0);
				drow(&r[2], k, n, tab, tl);
				n = key_set(k, 0xF004, 0x1001, 8, 0);
				drow(&r[2], k, n, tab, tl);
				make_rec(test, &d->bp, &r[2], 0, 0,
					 REFS_SCHEMA_FILE_314, &rv[2]);
				KUNIT_EXPECT_EQ(test, open_name(d, &rv[2],
								REFS_S_NAMED,
								"lost", &s),
						-EOPNOTSUPP);
			}
		}
		dvol_close(d);
	}
}

/* The layer set: header count, missing data, directories (FR-021, FR-030) */
static void stream_set_refusals(struct kunit *test)
{
	struct dvol *d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	struct dfile *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct rb_ext e[1] = { { 0, 1, C4(130), 0x50 } };
	struct refs_stream *s;
	struct rb_sum sum;
	u32 tlen, cs;

	KUNIT_ASSERT_NOT_NULL(test, d);
	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_EQ(test, dvol_init(d, 2, 0), 0);		/* 3.14 */
	KUNIT_ASSERT_EQ(test, dvol_open(d), 0);
	cs = d->bp.cluster_size;
	sum = (struct rb_sum){ cs, cs, cs, cs, 0x1 };
	f->table = kunit_kzalloc(test, rb_page_size(&d->bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->table);
	tlen = rb_stream_table(f->table, &d->bp, false, e, 1, &sum);
	/* the header counts two layers, one exists (F-FEAT-013) */
	data_rows(&f->r, false, f->table, tlen, f->hdr, 2);
	make_rec(test, &d->bp, &f->r, cs, cs, REFS_SCHEMA_FILE_314, &f->rv);
	KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA,
						   NULL, 0, &s),
			-REFS_EFSCORRUPTED);
	/* no data attribute at all */
	memset(&f->r, 0, sizeof(f->r));
	make_rec(test, &d->bp, &f->r, 0, 0, REFS_SCHEMA_FILE_314, &f->rv);
	KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA,
						   NULL, 0, &s),
			-REFS_EFSCORRUPTED);
	/* a directory has no unnamed data */
	f->rv.rec.is_dir = true;
	KUNIT_EXPECT_EQ(test, refs_stream_open_rec(d->vol, &f->rv, REFS_S_DATA,
						   NULL, 0, &s), -EISDIR);
	dvol_close(d);
}

/* The fuzz seed records open and read cleanly (spec 005 T016) */
static void stream_seed_records(struct kunit *test)
{
	unsigned int i;
	int kind;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = rb_layouts[i];
		u8 *img = rb_data_volume(&bp);
		u8 *out = kunit_kzalloc(test, rb_page_size(&bp), GFP_KERNEL);
		u8 *buf = kunit_kzalloc(test, 4096, GFP_KERNEL);
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;

		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_NOT_NULL(test, out);
		KUNIT_ASSERT_NOT_NULL(test, buf);
		bp.clusters = RB_BIG_CLUSTERS;
		for (kind = 0; kind < RB_SEED_KINDS; kind++) {
			struct refs_recval rv = {};
			struct refs_stream *s;
			u8 nm[4] = { 's', 0, '1', 0 };
			u32 done;
			int ret;

			rv.len = rb_seed_record(out, &bp, kind, img);
			KUNIT_ASSERT_NE(test, rv.len, 0);
			rv.val = out;
			rv.holder = HOLDER;
			KUNIT_ASSERT_EQ(test, refs_record_parse(out, rv.len,
								REFS_REC_FILE, &rv.rec),
					0);
			if (!dev) {
				ret = refs_memdev_create(img, rb_bytes(&bp), &dev);
				KUNIT_ASSERT_EQ(test, ret, 0);
				ret = refs_volume_open(dev, NULL, &vol);
				KUNIT_ASSERT_EQ(test, ret, 0);
			}
			if (kind == 4)
				ret = refs_stream_open_rec(vol, &rv, REFS_S_NAMED,
							   nm, 2, &s);
			else
				ret = refs_stream_open_rec(vol, &rv, REFS_S_DATA,
							   NULL, 0, &s);
			KUNIT_ASSERT_EQ(test, ret, 0);
			KUNIT_EXPECT_EQ(test, refs_stream_read(s, 0, buf, 4096,
							       &done), 0);
			refs_stream_close(s);
		}
		refs_volume_close(vol);
		refs_dev_put(dev);
		refs_free(img);
	}
}

static struct kunit_case refs_stream_test_cases[] = {
	KUNIT_CASE(stream_extents_and_holes),
	KUNIT_CASE(stream_31_schemas),
	KUNIT_CASE_SLOW(stream_multilevel),	/* about 22 s */
	KUNIT_CASE(stream_resident),
	KUNIT_CASE(stream_refusals),
	KUNIT_CASE(stream_compressed),
	KUNIT_CASE(stream_markers_shared),
	KUNIT_CASE(stream_compressed_refusals),
	KUNIT_CASE(stream_compressed_forms),
	KUNIT_CASE(stream_compressed_option),
	KUNIT_CASE(stream_efs),
	KUNIT_CASE(stream_efs_decrypt),
	KUNIT_CASE(stream_efs_seed),
	KUNIT_CASE(stream_checksums),
	KUNIT_CASE(stream_zeroed),
	KUNIT_CASE(stream_long_rows),
	KUNIT_CASE(stream_set_refusals),
	KUNIT_CASE(stream_snapshots),
	KUNIT_CASE(stream_layer_rows),
	KUNIT_CASE(stream_named),
	KUNIT_CASE(stream_seed_records),
	{}
};

static struct kunit_suite refs_stream_test_suite = {
	.name = "refs_stream",
	.test_cases = refs_stream_test_cases,
};

kunit_test_suite(refs_stream_test_suite);
