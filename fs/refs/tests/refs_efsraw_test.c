// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_efsraw_test.c - KUnit tests for the raw EFS backup stream parser
 * (spec 054 FR-008; F-FEAT-071): streams built by hand in the layout of
 * the fact (header, name records, metadata record, data records), the
 * sizes and holes the parser reports, and every refusal. Invented keys,
 * thumbprints and ciphertext only.
 */
#include <kunit/test.h>

#include "../refs_efs.h"
#include "../refs_efsraw.h"
#include "../refs_le.h"
#include "../refs_page.h"
#include "../refs_util.h"
#include "refs_build.h"

#define SB_MAX		0x40000
#define KEY_LEN		0x100
#define CL_4K		0x0C
#define CL_64K		0x10
#define CHUNK		REFS_EFSRAW_CHUNK
#define REC_HDR		REFS_EFSRAW_REC_HDR
#define REC_FULL	(REC_HDR + CHUNK)

/* Positions of the records of a stream under construction */
enum anchor {
	A_HDR,
	A_NAME1,
	A_META,
	A_NAME2,
	A_D0,
	A_D1,
	A_COUNT,
};

struct sbuf {
	u8 buf[SB_MAX];
	size_t n;
	u32 pos[A_COUNT];
	u8 val[RB_EFS_MAX];
	u32 blen;
};

static const u8 tag_ntfs[8] = { 'N', 0, 'T', 0, 'F', 0, 'S', 0 };
static const u8 tag_gure[8] = { 'G', 0, 'U', 0, 'R', 0, 'E', 0 };
static const u8 name_meta[2] = { 0x10, 0x19 };

static u8 *sb_rec(struct sbuf *s, const u8 *tag, u32 len)
{
	u8 *p = s->buf + s->n;

	memset(p, 0, len);
	refs_put_le32(p, len);
	memcpy(p + 4, tag, 8);
	s->n += len;
	return p;
}

static void sb_name(struct sbuf *s, const u8 *name, u32 nlen)
{
	u8 *p = sb_rec(s, tag_ntfs, 28 + nlen);

	refs_put_le32(p + 24, nlen);
	memcpy(p + 28, name, nlen);
}

/* A name from ASCII, as UTF-16LE */
static void sb_name_ascii(struct sbuf *s, const char *a)
{
	u8 w[64];
	u32 i, n = strlen(a);

	for (i = 0; i < n; i++) {
		w[2 * i] = a[i];
		w[2 * i + 1] = 0;
	}
	sb_name(s, w, 2 * n);
}

static void sb_meta(struct sbuf *s)
{
	u8 *p = sb_rec(s, tag_gure, 16 + s->blen);

	memcpy(p + 16, s->val + 12, s->blen);
}

/* The header, the 10 19 name record and the metadata record */
static void sb_start(struct sbuf *s)
{
	memset(s->buf, 0, 20);
	refs_put_le32(s->buf, 0x100);
	memcpy(s->buf + 4, "R\0O\0B\0S\0", 8);
	s->n = 20;
	s->pos[A_HDR] = 0;
	s->pos[A_NAME1] = s->n;
	sb_name(s, name_meta, sizeof(name_meta));
	s->pos[A_META] = s->n;
	sb_meta(s);
}

static void sb_name2(struct sbuf *s)
{
	s->pos[A_NAME2] = s->n;
	sb_name_ascii(s, "::$DATA");
}

/* The bytes of a cluster log2 */
static u32 cl_size(u8 cl)
{
	return cl == CL_4K ? 4096 : 65536;
}

/* A record with the F-1 header of refs_efsraw_data_hdr(), then ciphertext */
static u8 *sb_rec_hdr(struct sbuf *s, u32 idx, u64 size, u8 cl, bool sparse,
		      u16 present)
{
	u32 ct = 0, k;
	u8 *p = s->buf + s->n;

	if (idx < 2)
		s->pos[A_D0 + idx] = s->n;
	if (refs_efsraw_data_hdr(p, (u64)idx * CHUNK, size, cl_size(cl),
				 sparse, present, &ct)) {
		/* an invalid cluster log2: the plain header, then the byte */
		refs_efsraw_data_hdr(p, (u64)idx * CHUNK, size, 4096, sparse,
				     present, &ct);
		p[0x28] = cl;
	}
	for (k = 0; k < ct; k++)
		p[REC_HDR + k] = idx * 31 + k;
	s->n += REC_HDR + ct;
	return p;
}

/* A data record of a file that is not sparse: @real bytes in chunk @idx */
static u8 *sb_data(struct sbuf *s, u32 idx, u32 real, u8 cl)
{
	return sb_rec_hdr(s, idx, (u64)idx * CHUNK + real, cl, false,
			  REFS_EFSRAW_ALL);
}

/* A record of a sparse file: bit i of @present, cluster i holds data */
static u8 *sb_sdata(struct sbuf *s, u32 idx, u16 present, u8 cl)
{
	return sb_rec_hdr(s, idx, (u64)(idx + 1) * CHUNK, cl, true, present);
}

/* A hole: a sparse record without data */
static u8 *sb_hole(struct sbuf *s, u32 idx, u8 cl)
{
	return sb_sdata(s, idx, 0, cl);
}

static void sb_file(struct sbuf *s, u64 size, u8 cl)
{
	u32 idx, real;

	sb_start(s);
	sb_name2(s);
	for (idx = 0; (u64)idx * CHUNK < size; idx++) {
		real = size - (u64)idx * CHUNK < CHUNK ?
		       size - (u64)idx * CHUNK : CHUNK;
		sb_data(s, idx, real, cl);
	}
}

/* A new builder with a version 2 body */
static struct sbuf *sb_new(struct kunit *test)
{
	static const u8 thumb[REFS_EFS_THUMB_LEN] = { 0xA0, 0xA1, 0xA2 };
	u8 key[KEY_LEN];
	struct sbuf *s;
	u32 i;

	s = kunit_kzalloc(test, sizeof(*s), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, s);
	for (i = 0; i < KEY_LEN; i++)
		key[i] = i * 3;
	rb_efs_value(s->val, thumb, key, KEY_LEN);
	s->blen = refs_le32(s->val + 4);
	return s;
}

static int sb_parse(struct sbuf *s, struct refs_efsraw *r)
{
	return refs_efsraw_parse(s->buf, s->n, r);
}

/*
 * F-11: the payload of a chunk, per cluster holding data the cluster size,
 * the file's last cluster its bytes rounded up to 512
 */
static u32 f11_ct_len(u32 real, u16 present, u32 cs)
{
	u32 i, left, sum = 0;

	for (i = 0; i * cs < real; i++) {
		if (!(present & (1u << i)))
			continue;
		left = real - i * cs;
		sum += ((left < cs ? left : cs) + 511) & ~511U;
	}
	return sum;
}

/* Every chunk through the cursor and by index, and what they point at */
static void verify_chunks(struct kunit *test, const struct sbuf *s,
			  const struct refs_efsraw *r)
{
	struct refs_efsraw_iter it = { 0 };
	struct refs_efsraw_chunk c, d;
	u32 i = 0;

	while (!refs_efsraw_next(r, &it, &c)) {
		KUNIT_ASSERT_TRUE(test, i < r->nchunks);
		KUNIT_ASSERT_EQ(test, refs_efsraw_chunk(r, i, &d), 0);
		KUNIT_EXPECT_EQ(test, d.off, c.off);
		KUNIT_EXPECT_EQ(test, d.real, c.real);
		KUNIT_EXPECT_EQ(test, d.ct_len, c.ct_len);
		KUNIT_EXPECT_PTR_EQ(test, d.ct, c.ct);
		KUNIT_EXPECT_EQ(test, d.hole, c.hole);
		KUNIT_EXPECT_EQ(test, c.off, (u64)i * CHUNK);
		KUNIT_EXPECT_EQ(test, d.present, c.present);
		KUNIT_EXPECT_EQ(test, c.hole, !c.present);
		KUNIT_EXPECT_EQ(test, c.ct_len,
				f11_ct_len(c.real, c.present,
					   cl_size(r->cluster_log2)));
		if (c.hole) {
			KUNIT_EXPECT_NULL(test, c.ct);
			KUNIT_EXPECT_EQ(test, c.ct_len, 0U);
		} else {
			KUNIT_ASSERT_TRUE(test, c.ct >= s->buf + REC_HDR);
			KUNIT_ASSERT_TRUE(test, c.ct + c.ct_len <= s->buf + s->n);
			KUNIT_EXPECT_EQ(test, c.ct[0], (u8)(i * 31));
			KUNIT_EXPECT_EQ(test, c.ct[c.ct_len - 1],
					(u8)(i * 31 + c.ct_len - 1));
		}
		i++;
	}
	KUNIT_EXPECT_EQ(test, i, r->nchunks);
	KUNIT_EXPECT_EQ(test, refs_efsraw_next(r, &it, &c), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_efsraw_chunk(r, r->nchunks, &d), -EINVAL);
}

static void check_file(struct kunit *test, u64 size, u8 cl)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;

	sb_file(s, size, cl);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.kind == REFS_EFSRAW_FILE);
	KUNIT_EXPECT_EQ(test, r.size, size);
	KUNIT_EXPECT_TRUE(test, r.size_stated);
	KUNIT_EXPECT_EQ(test, r.nchunks, (u32)((size + CHUNK - 1) / CHUNK));
	KUNIT_EXPECT_EQ(test, r.cluster_log2, (u8)(size ? cl : 0));
	KUNIT_EXPECT_FALSE(test, r.sparse);
	KUNIT_EXPECT_EQ(test, r.efs_version, 2U);
	KUNIT_EXPECT_EQ(test, r.body_len, s->blen);
	KUNIT_EXPECT_PTR_EQ(test, r.body, s->buf + s->pos[A_META] + 16);
	KUNIT_EXPECT_MEMEQ(test, r.body, s->val + 12, s->blen);
	verify_chunks(test, s, &r);
}

static void efsraw_empty_file(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;

	sb_file(s, 0, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.kind == REFS_EFSRAW_FILE);
	KUNIT_EXPECT_EQ(test, r.size, 0ULL);
	KUNIT_EXPECT_EQ(test, r.nchunks, 0U);
	KUNIT_EXPECT_EQ(test, r.chunks_len, (size_t)0);
	verify_chunks(test, s, &r);
}

static void efsraw_sizes_4k(struct kunit *test)
{
	check_file(test, 1, CL_4K);
	check_file(test, 511, CL_4K);
	check_file(test, 512, CL_4K);
	check_file(test, 513, CL_4K);
	check_file(test, 4097, CL_4K);
	check_file(test, 8250, CL_4K);
	check_file(test, 65535, CL_4K);
	check_file(test, 65536, CL_4K);
	check_file(test, 65537, CL_4K);
	check_file(test, 2 * CHUNK + 1000, CL_4K);
}

static void efsraw_sizes_64k(struct kunit *test)
{
	check_file(test, 511, CL_64K);
	check_file(test, 65536, CL_64K);
	check_file(test, 65537, CL_64K);
	check_file(test, 200000, CL_64K);
}

/* The 20-byte name :alt:$DATA gives a 48-byte record (gap F-5) */
static void efsraw_name_records(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	size_t before;

	sb_start(s);
	before = s->n;
	sb_name_ascii(s, ":alt:$DATA");
	KUNIT_EXPECT_EQ(test, s->n - before, (size_t)48);
	KUNIT_EXPECT_EQ(test, s->pos[A_META] - s->pos[A_NAME1], 30U);
}

static void efsraw_folder(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	struct refs_efsraw_chunk c;

	sb_start(s);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.kind == REFS_EFSRAW_FOLDER);
	KUNIT_EXPECT_EQ(test, r.nchunks, 0U);
	KUNIT_EXPECT_EQ(test, r.size, 0ULL);
	KUNIT_EXPECT_EQ(test, r.cluster_log2, (u8)0);
	KUNIT_EXPECT_EQ(test, r.efs_version, 2U);
	KUNIT_EXPECT_EQ(test, r.body_len, s->blen);
	KUNIT_EXPECT_EQ(test, refs_efsraw_chunk(&r, 0, &c), -EINVAL);
}

/* refs_efsraw_build_folder() makes the same bytes, and they parse */
static void efsraw_build_folder(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	size_t len = 0, need;
	u8 *out;

	sb_start(s);
	need = refs_efsraw_folder_len(s->blen);
	KUNIT_EXPECT_EQ(test, need, s->n);
	out = kunit_kzalloc(test, need, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, out);
	KUNIT_ASSERT_EQ(test, refs_efsraw_build_folder(s->val + 12, s->blen,
						       out, need, &len), 0);
	KUNIT_EXPECT_EQ(test, len, need);
	KUNIT_EXPECT_EQ(test, memcmp(out, s->buf, need), 0);
	KUNIT_ASSERT_EQ(test, refs_efsraw_parse(out, len, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.kind == REFS_EFSRAW_FOLDER);
	KUNIT_EXPECT_EQ(test, r.body_len, s->blen);
	KUNIT_EXPECT_EQ(test, memcmp(r.body, s->val + 12, s->blen), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_build_folder(s->val + 12, s->blen,
						       out, need - 1, &len),
			-ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_efsraw_build_folder(s->val + 12, 0, out,
						       need, &len), -EINVAL);
}

/* refs_efsraw_data_name() is the record sb_name2() writes */
static void efsraw_data_name(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	u8 rec[REFS_EFSRAW_DATA_NAME_LEN];

	sb_start(s);
	sb_name2(s);
	refs_efsraw_data_name(rec);
	KUNIT_EXPECT_EQ(test, s->n - s->pos[A_NAME2], sizeof(rec));
	KUNIT_EXPECT_MEMEQ(test, rec, s->buf + s->pos[A_NAME2], sizeof(rec));
}

/*
 * Sparse at 4 KiB (F-1, F-11): a full chunk, a hole, a chunk with
 * clusters 0 and 3; the size is the last chunk's end (F-11)
 */
static void efsraw_sparse(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	struct refs_efsraw_chunk c;

	sb_start(s);
	sb_name2(s);
	sb_sdata(s, 0, 0xFFFF, CL_4K);
	sb_hole(s, 1, CL_4K);
	sb_sdata(s, 2, 0x9, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.sparse);
	KUNIT_EXPECT_TRUE(test, r.size_stated);
	KUNIT_EXPECT_EQ(test, r.nchunks, 3U);
	KUNIT_EXPECT_EQ(test, r.size, 3ULL * CHUNK);
	KUNIT_EXPECT_EQ(test, r.cluster_log2, (u8)CL_4K);
	KUNIT_ASSERT_EQ(test, refs_efsraw_chunk(&r, 1, &c), 0);
	KUNIT_EXPECT_TRUE(test, c.hole);
	KUNIT_ASSERT_EQ(test, refs_efsraw_chunk(&r, 2, &c), 0);
	KUNIT_EXPECT_FALSE(test, c.hole);
	KUNIT_EXPECT_EQ(test, c.off, 2ULL * CHUNK);
	KUNIT_EXPECT_EQ(test, c.present, 0x9);
	KUNIT_EXPECT_EQ(test, c.ct_len, 8192U);
	verify_chunks(test, s, &r);
}

/* Holes first, in a row and at the end, at 64 KiB clusters */
static void efsraw_sparse_holes(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;

	sb_start(s);
	sb_name2(s);
	sb_hole(s, 0, CL_64K);
	sb_hole(s, 1, CL_64K);
	sb_sdata(s, 2, 1, CL_64K);
	sb_hole(s, 3, CL_64K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.sparse);
	KUNIT_EXPECT_TRUE(test, r.size_stated);
	KUNIT_EXPECT_EQ(test, r.nchunks, 4U);
	KUNIT_EXPECT_EQ(test, r.size, 4ULL * CHUNK);
	verify_chunks(test, s, &r);
}

/* Version 4 (ECC user key, F-FEAT-068) */
static void efsraw_v4(struct kunit *test)
{
	static const u8 wfek[REFS_EFS_V4_WFEK_LEN] = { 0xF1, 0xF2 };
	static const u8 wiv[REFS_EFS_V4_WIV_LEN] = { 0xE1, 0xE2 };
	static const u8 thumb[REFS_EFS_THUMB_LEN] = { 0x31, 0x32 };
	u8 key[256] = { 1, 2, 3 };
	struct rb_efs_ent e[1] = { { thumb, key, 256, 2, false } };
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	u32 len;

	len = rb_efs_value_v4(s->val, 0x6610, wfek, wiv, e, 1);
	s->blen = refs_le32(s->val + 4);
	KUNIT_ASSERT_TRUE(test, len >= 12 + s->blen);
	sb_file(s, 4097, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_EQ(test, r.efs_version, 4U);
	KUNIT_EXPECT_EQ(test, r.body_len, s->blen);
	KUNIT_EXPECT_EQ(test, r.size, 4097ULL);
	verify_chunks(test, s, &r);
}

/* A field written into the stream: @width bytes of @val at anchor + delta */
struct bad_case {
	const char *what;
	u8 anchor;
	u32 delta;
	u64 val;
	u8 width;
	int ret;
};

#define EINV	(-EINVAL)

static const struct bad_case bad_cases[] = {
	/* header */
	{ "magic", A_HDR, 0, 0x101, 4, EINV },
	{ "ROBS", A_HDR, 4, 'X', 1, EINV },
	{ "ROBS high byte", A_HDR, 5, 1, 1, EINV },
	{ "header zero 12", A_HDR, 12, 1, 1, EINV },
	{ "header zero 19", A_HDR, 19, 1, 1, EINV },
	/* name record of the metadata */
	{ "name1 length below 12", A_NAME1, 0, 11, 4, EINV },
	{ "name1 length 12", A_NAME1, 0, 12, 4, EINV },
	{ "name1 length past end", A_NAME1, 0, 0xFFFFFFF0, 4, EINV },
	{ "name1 tag", A_NAME1, 4, 'X', 1, EINV },
	{ "name1 zero", A_NAME1, 17, 1, 1, EINV },
	{ "name1 name length", A_NAME1, 24, 4, 4, EINV },
	{ "name1 name length huge", A_NAME1, 24, 0xFFFFFFFE, 4, EINV },
	{ "name1 other name", A_NAME1, 28, 0x11, 1, EINV },
	{ "name1 record longer", A_NAME1, 0, 32, 4, EINV },
	/* metadata record */
	{ "meta length past end", A_META, 0, 0xFFFFFFF0, 4, EINV },
	{ "meta length below 12", A_META, 0, 8, 4, EINV },
	{ "meta tag", A_META, 4, 'X', 1, EINV },
	{ "meta zero", A_META, 12, 1, 4, EINV },
	{ "meta without body", A_META, 0, 16, 4, EINV },
	{ "body length field", A_META, 16, 0x50, 4, EINV },
	{ "body version 3", A_META, 16 + 8, 3, 4, EINV },
	{ "body version 5", A_META, 16 + 8, 5, 4, EINV },
	{ "body version 4 without items", A_META, 16 + 8, 4, 4, EINV },
	/* name record of the data */
	{ "name2 other name", A_NAME2, 28 + 8, 'B', 1, EINV },
	{ "name2 name length", A_NAME2, 24, 16, 4, EINV },
	{ "name2 zero", A_NAME2, 20, 1, 1, EINV },
	/* first data record */
	{ "d0 tag", A_D0, 5, 1, 1, EINV },
	{ "d0 unknown tag", A_D0, 4, 'X', 1, EINV },
	{ "d0 length below header", A_D0, 0, 0x1FF, 4, EINV },
	{ "d0 length past end", A_D0, 0, 0x7FFFFFFF, 4, EINV },
	{ "d0 length 512 more", A_D0, 0, REC_FULL + 512, 4, EINV },
	{ "d0 length 512 less", A_D0, 0, REC_FULL - 512, 4, EINV },
	{ "d0 real 1", A_D0, 0x1C, 65535, 4, EINV },
	{ "d0 real 2", A_D0, 0x20, 65535, 4, EINV },
	{ "d0 offset 64 KiB", A_D0, 0x10, CHUNK, 8, EINV },
	{ "d0 offset high", A_D0, 0x14, 1, 4, EINV },
	{ "d0 cluster 0x0D", A_D0, 0x28, 0x0D, 1, EINV },
	{ "d0 cluster 0", A_D0, 0x28, 0, 1, EINV },
	{ "d0 cluster 0x11", A_D0, 0x28, 0x11, 1, EINV },
	/* F-1: every other header byte has a rule */
	{ "d0 mark 0x18", A_D0, 0x18, 0x1F1, 4, EINV },
	{ "d0 log 0x26", A_D0, 0x26, 15, 1, EINV },
	{ "d0 log 0x27", A_D0, 0x27, 15, 1, EINV },
	{ "d0 form 0x29", A_D0, 0x29, 3, 1, EINV },
	{ "d0 count 0x2A", A_D0, 0x2A, 2, 1, EINV },
	{ "d0 entry", A_D0, 0x2C, CHUNK - 512, 4, EINV },
	{ "d0 EXTD", A_D0, 0x30, 'F', 1, EINV },
	{ "d0 EXTD length", A_D0, 0x34, 0x11, 4, EINV },
	{ "d0 sparse flag", A_D0, 0x38, 1, 4, EINV },
	{ "d0 zero 0x0C", A_D0, 0x0C, 1, 1, EINV },
	{ "d0 zero 0x24", A_D0, 0x24, 1, 1, EINV },
	{ "d0 zero 0x1FF", A_D0, 0x1FF, 1, 1, EINV },
	/* second data record */
	{ "d1 offset gap", A_D1, 0x10, 3ULL * CHUNK, 8, EINV },
	{ "d1 offset again", A_D1, 0x10, 0, 8, EINV },
	{ "d1 offset high", A_D1, 0x14, 1, 4, EINV },
	{ "d1 mixed cluster size", A_D1, 0x28, CL_4K, 1, EINV },
	{ "d1 real 1", A_D1, 0x1C, 0, 4, EINV },
	{ "d1 real 2", A_D1, 0x20, 101, 4, EINV },
	{ "d1 length 512 more", A_D1, 0, REC_HDR + 1024, 4, EINV },
	{ "d1 length 512 less", A_D1, 0, REC_HDR, 4, EINV },
	{ "d1 length below header", A_D1, 0, 0x100, 4, EINV },
};

static void put_field(struct sbuf *s, const struct bad_case *c)
{
	u8 *p = s->buf + s->pos[c->anchor] + c->delta;

	if (c->width == 1)
		*p = c->val;
	else if (c->width == 4)
		refs_put_le32(p, c->val);
	else
		refs_put_le64(p, c->val);
}

static void expect_refused(struct kunit *test, struct sbuf *s, size_t len,
			   int ret, const char *what)
{
	struct refs_efsraw r;

	memset(&r, 0xAB, sizeof(r));
	KUNIT_EXPECT_EQ_MSG(test, refs_efsraw_parse(s->buf, len, &r), ret,
			    "case: %s", what);
	/* nothing is left behind */
	KUNIT_EXPECT_NULL(test, r.body);
	KUNIT_EXPECT_NULL(test, r.chunks);
	KUNIT_EXPECT_EQ(test, r.nchunks, 0U);
	KUNIT_EXPECT_EQ(test, r.size, 0ULL);
}

/* A file of two chunks (a full one and 100 bytes) at 64 KiB clusters */
static void sb_basic(struct sbuf *s)
{
	sb_start(s);
	sb_name2(s);
	sb_data(s, 0, CHUNK, CL_64K);
	sb_data(s, 1, 100, CL_64K);
}

/*
 * F-FEAT-078: Windows makes no usable raw stream of a file of 2^32 bytes
 * or more and cannot restore one: the restore refuses it; one byte less
 * is taken. (A stream whose chunk offsets go back is refused by the
 * parser: every chunk at its index times 64 KiB, efsraw_order.)
 */
static void efsraw_size_4g(struct kunit *test)
{
	struct refs_efsraw r = {};

	r.kind = REFS_EFSRAW_FILE;
	r.size_stated = true;
	r.sparse = true;
	r.cluster_log2 = CL_4K;
	r.nchunks = 65536;
	r.size = REFS_EFSRAW_SIZE_MAX;
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), -EOPNOTSUPP);
	r.size = REFS_EFSRAW_SIZE_MAX + 1;
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), -EOPNOTSUPP);
	r.size = REFS_EFSRAW_SIZE_MAX - 1;
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), 0);
}

/*
 * F-FEAT-078 (b): past 2^32 Windows' export starts again at offset 0; a
 * stream whose chunk offsets go back is refused by the parser
 */
static void efsraw_offset_back(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	u32 n;

	sb_file(s, 2 * CHUNK, CL_4K);
	n = s->n;
	KUNIT_EXPECT_EQ(test, sb_parse(s, &r), 0);
	/* a third chunk with the offset of the first again */
	sb_data(s, 0, CHUNK, CL_4K);
	KUNIT_EXPECT_EQ(test, sb_parse(s, &r), -EINVAL);
	s->n = n;
	KUNIT_EXPECT_EQ(test, sb_parse(s, &r), 0);
}

static void efsraw_refusals(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	size_t i;

	sb_basic(s);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	for (i = 0; i < ARRAY_SIZE(bad_cases); i++) {
		const struct bad_case *c = &bad_cases[i];

		sb_basic(s);
		put_field(s, c);
		expect_refused(test, s, s->n, c->ret, c->what);
	}
}

static void efsraw_truncated(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	size_t n;

	sb_file(s, 100, CL_4K);
	/*
	 * Every shorter length is refused, except where a record ends: the
	 * folder stream (no ::$DATA) and the empty file (no data record)
	 * are valid streams
	 */
	for (n = 0; n < s->n; n++) {
		if (n == s->pos[A_NAME2]) {
			KUNIT_EXPECT_EQ(test, refs_efsraw_parse(s->buf, n, &r),
					0);
			KUNIT_EXPECT_TRUE(test, r.kind == REFS_EFSRAW_FOLDER);
		} else if (n == s->pos[A_D0]) {
			KUNIT_EXPECT_EQ(test, refs_efsraw_parse(s->buf, n, &r),
					0);
			KUNIT_EXPECT_EQ(test, r.size, 0ULL);
		} else {
			expect_refused(test, s, n, -EINVAL, "truncated");
		}
	}
	/* bytes after the last record that are no record */
	s->buf[s->n] = 1;
	expect_refused(test, s, s->n + 5, -EINVAL, "5 bytes after the end");
}

/* The records in the wrong order or twice */
static void efsraw_order(struct kunit *test)
{
	struct sbuf *s = sb_new(test);

	/* no 10 19 name record */
	sb_start(s);
	s->n = s->pos[A_NAME1];
	sb_meta(s);
	expect_refused(test, s, s->n, -EINVAL, "metadata without its name");

	/* two metadata records */
	sb_start(s);
	sb_meta(s);
	expect_refused(test, s, s->n, -EINVAL, "two metadata records");

	/* the 10 19 name twice */
	sb_start(s);
	sb_name(s, name_meta, sizeof(name_meta));
	expect_refused(test, s, s->n, -EINVAL, "two metadata names");

	/* data before ::$DATA */
	sb_start(s);
	sb_data(s, 0, 100, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "data before ::$DATA");

	/* ::$DATA twice */
	sb_file(s, 100, CL_4K);
	sb_name2(s);
	expect_refused(test, s, s->n, -EINVAL, "::$DATA twice");

	/* ::$DATA before the metadata */
	sb_start(s);
	s->n = s->pos[A_META];
	sb_name2(s);
	sb_meta(s);
	expect_refused(test, s, s->n, -EINVAL, "::$DATA before metadata");

	/* a data record where the metadata belongs */
	sb_start(s);
	s->n = s->pos[A_META];
	sb_data(s, 0, 100, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "data for metadata");

	/* nothing after the name record */
	sb_start(s);
	s->n = s->pos[A_META];
	expect_refused(test, s, s->n, -EINVAL, "no metadata record");
}

/*
 * One named stream after the unnamed data (F-FEAT-072 F-5): taken, and
 * walked as a stream of its own (refs_efsraw_named())
 */
static void check_named(struct kunit *test, struct sbuf *s, u64 size,
			u32 nsize, u8 cl)
{
	static const u8 alt[6] = { 'a', 0, 'l', 0, 't', 0 };
	struct refs_efsraw r, nr;
	struct refs_efsraw_iter it = { 0 };
	struct refs_efsraw_chunk c;
	size_t at;
	u32 i, real;

	sb_file(s, size, cl);
	at = s->n;
	sb_name_ascii(s, ":alt:$DATA");
	for (i = 0; (u64)i * CHUNK < nsize; i++) {
		real = nsize - i * CHUNK < CHUNK ? nsize - i * CHUNK : CHUNK;
		sb_data(s, i, real, cl);
	}
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_EQ(test, r.size, size);
	KUNIT_EXPECT_TRUE(test, r.size_stated);
	KUNIT_EXPECT_EQ(test, r.nchunks, (u32)((size + CHUNK - 1) / CHUNK));
	KUNIT_EXPECT_EQ(test, r.cluster_log2, cl);
	/* the unnamed data ends at the named stream's name record */
	KUNIT_EXPECT_PTR_EQ(test, (const u8 *)r.chunks + r.chunks_len,
			    (const u8 *)s->buf + at);
	KUNIT_ASSERT_TRUE(test, r.named);
	KUNIT_EXPECT_EQ(test, r.ns_units, 3);
	KUNIT_EXPECT_EQ(test, memcmp(r.ns_name, alt, sizeof(alt)), 0);
	KUNIT_EXPECT_EQ(test, r.ns_size, (u64)nsize);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, cl_size(cl)), 0);
	KUNIT_ASSERT_EQ(test, refs_efsraw_named(&r, &nr), 0);
	KUNIT_EXPECT_FALSE(test, nr.named);
	KUNIT_EXPECT_FALSE(test, nr.sparse);
	KUNIT_EXPECT_EQ(test, nr.size, (u64)nsize);
	KUNIT_EXPECT_EQ(test, nr.cluster_log2, cl);
	KUNIT_EXPECT_PTR_EQ(test, nr.body, r.body);
	for (i = 0; !refs_efsraw_next(&nr, &it, &c); i++) {
		real = nsize - i * CHUNK < CHUNK ? nsize - i * CHUNK : CHUNK;
		KUNIT_EXPECT_EQ(test, c.off, (u64)i * CHUNK);
		KUNIT_EXPECT_EQ(test, c.real, real);
		KUNIT_EXPECT_EQ(test, c.ct_len, (real + 511) / 512 * 512);
		KUNIT_EXPECT_EQ(test, c.ct[1], (u8)(i * 31 + 1));
	}
	KUNIT_EXPECT_EQ(test, i, nr.nchunks);
	/* the unnamed data still reads as before */
	it = (struct refs_efsraw_iter){ 0 };
	for (i = 0; !refs_efsraw_next(&r, &it, &c); i++)
		;
	KUNIT_EXPECT_EQ(test, i, r.nchunks);
}

static void efsraw_named_stream(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;

	/* EXP-807/808 ns.txt: 5,000 bytes and a 3,000-byte stream */
	check_named(test, s, 5000, 3000, CL_4K);
	check_named(test, s, 5000, 3000, CL_64K);
	check_named(test, s, 130000, 70000, CL_4K);
	check_named(test, s, 0, 50, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_EQ(test, r.nchunks, 0U);
	KUNIT_EXPECT_EQ(test, r.cluster_log2, CL_4K);

	/* no named stream: refs_efsraw_named() says so */
	sb_file(s, 5000, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_FALSE(test, r.named);
	{
		struct refs_efsraw nr;

		KUNIT_EXPECT_EQ(test, refs_efsraw_named(&r, &nr), -ENOENT);
	}

	/* no sample: an empty named stream, two, a sparse one */
	sb_file(s, 5000, CL_4K);
	sb_name_ascii(s, ":alt:$DATA");
	expect_refused(test, s, s->n, -EOPNOTSUPP, "empty named stream");

	sb_file(s, 5000, CL_4K);
	sb_name_ascii(s, ":alt:$DATA");
	sb_data(s, 0, 100, CL_4K);
	sb_name_ascii(s, ":two:$DATA");
	sb_data(s, 0, 100, CL_4K);
	expect_refused(test, s, s->n, -EOPNOTSUPP, "two named streams");

	sb_file(s, 5000, CL_4K);
	sb_name_ascii(s, ":alt:$DATA");
	sb_sdata(s, 0, 0x1, CL_4K);
	expect_refused(test, s, s->n, -EOPNOTSUPP, "sparse named stream");

	sb_start(s);
	sb_name2(s);
	sb_sdata(s, 0, 0x1, CL_4K);
	sb_name_ascii(s, ":alt:$DATA");
	sb_data(s, 0, 100, CL_4K);
	expect_refused(test, s, s->n, -EOPNOTSUPP, "named, sparse file");

	/* outside F-5 */
	sb_file(s, 5000, CL_4K);
	sb_name_ascii(s, ":alt:$DATA");
	sb_data(s, 0, 100, CL_64K);
	expect_refused(test, s, s->n, -EINVAL, "named, other cluster size");

	sb_file(s, 5000, CL_4K);
	sb_name_ascii(s, ":alt:$DATA");
	sb_data(s, 1, 100, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "named, chunk 0 missing");

	sb_file(s, 5000, CL_4K);
	sb_name_ascii(s, ":alt:$DATA");
	sb_data(s, 0, 100, CL_4K);
	sb_name2(s);
	expect_refused(test, s, s->n, -EINVAL, "::$DATA after the named");

	sb_start(s);
	sb_name_ascii(s, ":x:$DATA");
	expect_refused(test, s, s->n, -EINVAL, "named stream, folder");

	sb_start(s);
	s->n = s->pos[A_NAME1];
	sb_name_ascii(s, ":alt:$DATA");
	expect_refused(test, s, s->n, -EINVAL, "named stream first");

	/* names that only look like one */
	sb_start(s);
	sb_name_ascii(s, ":alt:$DAT");
	expect_refused(test, s, s->n, -EINVAL, "no $DATA tail");
	sb_start(s);
	sb_name_ascii(s, "alt:$DATA");
	expect_refused(test, s, s->n, -EINVAL, "no leading colon");
	sb_start(s);
	sb_name_ascii(s, "::$DATA2");
	expect_refused(test, s, s->n, -EINVAL, "::$DATA with a tail");
}

static void efsraw_chunk_shapes(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	u8 *p;

	/* a middle chunk shorter than 64 KiB */
	sb_start(s);
	sb_name2(s);
	sb_data(s, 0, 4096, CL_4K);
	sb_data(s, 1, 100, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "short middle chunk");

	sb_start(s);
	sb_name2(s);
	sb_data(s, 0, CHUNK - 1, CL_4K);
	sb_data(s, 1, CHUNK, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "one byte short");

	/* a short chunk before a hole */
	sb_start(s);
	sb_name2(s);
	sb_data(s, 0, 100, CL_4K);
	sb_hole(s, 1, CL_4K);
	sb_data(s, 2, 100, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "short chunk before hole");

	/* more than 64 KiB in a chunk */
	sb_start(s);
	sb_name2(s);
	p = sb_data(s, 0, CHUNK, CL_4K);
	refs_put_le32(p + 0x1C, CHUNK + 1);
	refs_put_le32(p + 0x20, CHUNK + 1);
	expect_refused(test, s, s->n, -EINVAL, "chunk over 64 KiB");

	/* a data record without real bytes */
	sb_start(s);
	sb_name2(s);
	p = sb_data(s, 0, 100, CL_4K);
	refs_put_le32(p + 0x1C, 0);
	refs_put_le32(p + 0x20, 0);
	expect_refused(test, s, s->n, -EINVAL, "real length 0");
}

/* The form must not change and a hole must follow the sequence (F-1) */
static void efsraw_sparse_form(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	u8 *p;

	sb_start(s);
	sb_name2(s);
	sb_data(s, 0, CHUNK, CL_4K);
	sb_hole(s, 1, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "plain, then sparse");

	sb_start(s);
	sb_name2(s);
	sb_hole(s, 0, CL_4K);
	sb_data(s, 1, 100, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "sparse, then plain");

	sb_start(s);
	sb_name2(s);
	sb_sdata(s, 0, 0xFFFF, CL_4K);
	sb_hole(s, 2, CL_4K);
	expect_refused(test, s, s->n, -EINVAL, "hole skips a chunk");

	sb_start(s);
	sb_name2(s);
	sb_sdata(s, 0, 0xFFFF, CL_4K);
	sb_hole(s, 1, CL_64K);
	expect_refused(test, s, s->n, -EINVAL, "hole with another cluster size");

	/* an entry that is neither 0 nor the cluster size */
	sb_start(s);
	sb_name2(s);
	p = sb_sdata(s, 0, 0x1, CL_4K);
	refs_put_le32(p + 0x2C, 512);
	expect_refused(test, s, s->n, -EINVAL, "sparse entry 512");

	/* +0x20 other than +0x1C */
	sb_start(s);
	sb_name2(s);
	p = sb_hole(s, 0, CL_64K);
	refs_put_le32(p + 0x20, 100);
	expect_refused(test, s, s->n, -EINVAL, "sparse +0x20 differs");
}

/* The $EFS body must be one refs_efs_parse() accepts */
static void efsraw_bad_body(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	u32 n;

	/* every truncation of the body fails, in a valid record */
	for (n = 1; n < s->blen; n += 7) {
		u32 save = s->blen;

		s->blen = n;
		sb_start(s);
		expect_refused(test, s, s->n, -EINVAL, "body truncated");
		s->blen = save;
	}
	/* a body that is a different kind of structure */
	memset(s->val + 12, 0, s->blen);
	sb_start(s);
	expect_refused(test, s, s->n, -EINVAL, "zero body");
}

/*
 * refs_efsraw_data_hdr() on a short, not sparse stream: +0x26 and +0x27
 * hold ceil(log2(size)), the one entry is the size rounded up to 512
 */
static void efsraw_data_hdr_values(struct kunit *test)
{
	static const struct {
		u32 size;
		u8 log;
		u32 ent;
	} v[] = {
		{ 8192, 13, 8192 },
		{ 8250, 14, 8704 },
		{ 511, 9, 512 },
	};
	u8 hdr[REC_HDR];
	u32 payload, i;

	for (i = 0; i < ARRAY_SIZE(v); i++) {
		KUNIT_ASSERT_EQ(test, refs_efsraw_data_hdr(hdr, 0, v[i].size,
							   4096, false,
							   REFS_EFSRAW_ALL,
							   &payload), 0);
		KUNIT_EXPECT_EQ(test, hdr[0x26], v[i].log);
		KUNIT_EXPECT_EQ(test, hdr[0x27], v[i].log);
		KUNIT_EXPECT_EQ(test, hdr[0x28], CL_4K);
		KUNIT_EXPECT_EQ(test, hdr[0x2A], 1);
		KUNIT_EXPECT_EQ(test, refs_le32(hdr + 0x1C), v[i].size);
		KUNIT_EXPECT_EQ(test, refs_le32(hdr + 0x20), v[i].size);
		KUNIT_EXPECT_EQ(test, refs_le32(hdr + 0x2C), v[i].ent);
		KUNIT_EXPECT_EQ(test, payload, v[i].ent);
		KUNIT_EXPECT_EQ(test, refs_le32(hdr), REC_HDR + v[i].ent);
		KUNIT_EXPECT_EQ(test, refs_efsraw_data_hdr_ok(hdr, v[i].size,
							      4096, false), 0);
	}
}

/* F-FEAT-072 F-2 and F-8: the journal records of a raw restore */
static void efsraw_journal(struct kunit *test)
{
	static const u32 named[] = { 0x100, 0x8100, 0x48100, 0x48102,
				     0x248102, 0x248122, 0x80248122 };
	static const u32 file[] = { 0x100, 0x8100, 0x48100, 0x48102,
				    0x80048102 };
	static const u32 dir[] = { 0x100, 0x8100, 0x48100, 0x80048100 };
	struct refs_efsraw_usn u[8];
	u32 n, i;

	KUNIT_ASSERT_EQ(test, refs_efsraw_journal(false, false, true, u,
						  ARRAY_SIZE(u), &n), 0);
	KUNIT_ASSERT_EQ(test, n, ARRAY_SIZE(named));
	for (i = 0; i < n; i++) {
		KUNIT_EXPECT_EQ(test, u[i].reason, named[i]);
		KUNIT_EXPECT_EQ(test, u[i].attr, i ? (i < 2 ? 0x20 : 0x4020) :
				0x24);
	}
	KUNIT_ASSERT_EQ(test, refs_efsraw_journal(false, true, false, u,
						  ARRAY_SIZE(u), &n), 0);
	KUNIT_ASSERT_EQ(test, n, ARRAY_SIZE(file));
	for (i = 0; i < n; i++)
		KUNIT_EXPECT_EQ(test, u[i].reason, file[i]);
	KUNIT_EXPECT_EQ(test, u[2].attr, 0x4020);
	KUNIT_EXPECT_EQ(test, u[3].attr, 0x4220);
	KUNIT_EXPECT_EQ(test, u[4].attr, 0x4220);
	KUNIT_ASSERT_EQ(test, refs_efsraw_journal(true, false, false, u,
						  ARRAY_SIZE(u), &n), 0);
	KUNIT_ASSERT_EQ(test, n, ARRAY_SIZE(dir));
	for (i = 0; i < n; i++)
		KUNIT_EXPECT_EQ(test, u[i].reason, dir[i]);
	KUNIT_EXPECT_EQ(test, u[0].attr, 0x14);
	KUNIT_EXPECT_EQ(test, u[1].attr, 0x10);
	KUNIT_EXPECT_EQ(test, u[2].attr, 0x4010);
	KUNIT_EXPECT_EQ(test, u[3].attr, 0x4010);
	/* the folder restore's writer: the last record closes the one before */
	KUNIT_EXPECT_EQ(test, u[3].reason, u[2].reason | 0x80000000u);
	KUNIT_EXPECT_EQ(test, refs_efsraw_journal(false, false, true, u, 6,
						  &n), -ENOSPC);
}

/*
 * The restore writer takes a file of the volume's clusters; every size is
 * stated (F-FEAT-071, F-11)
 */
static void efsraw_restore_ok(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;

	sb_file(s, 8250, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 65536), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 512), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(NULL, 4096), -EINVAL);

	s = sb_new(test);
	sb_file(s, 0, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 65536), 0);

	/* a folder stream: a new, empty folder at both sizes (T010) */
	s = sb_new(test);
	sb_start(s);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_EQ(test, r.kind, REFS_EFSRAW_FOLDER);
	KUNIT_EXPECT_EQ(test, r.nchunks, 0u);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 65536), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 512), -EINVAL);
	/* one with data records (not a stream the parser gives) */
	r.nchunks = 1;
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), -EOPNOTSUPP);

	s = sb_new(test);
	sb_start(s);
	sb_name2(s);
	sb_sdata(s, 0, 0x1, CL_4K);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.size_stated);
	KUNIT_EXPECT_EQ(test, r.size, 65536ULL);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 65536), -EINVAL);

	/*
	 * a file that is not sparse with unwritten clusters (0 entries, F-11
	 * flag 2): taken, restored as 0x840 rows (F-FEAT-072 F-13)
	 */
	s = sb_new(test);
	sb_start(s);
	sb_name2(s);
	sb_rec_hdr(s, 0, CHUNK, CL_4K, false, 0x3);
	sb_rec_hdr(s, 1, 2 * CHUNK, CL_4K, false, 0);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_FALSE(test, r.sparse);
	KUNIT_EXPECT_EQ(test, r.size, 2ULL * CHUNK);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 65536), -EINVAL);
}

static bool all_zero(const u8 *p, u32 n)
{
	while (n--)
		if (*p++)
			return false;
	return true;
}

/* F-1 (c): the ciphertext, then zeros to the end of the last cluster */
static void check_clusters(struct kunit *test, u64 size, u8 cl)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw r;
	struct refs_efsraw_chunk c;
	struct refs_efsraw_iter it = {};
	u32 csize = 1u << cl, len, want;
	u8 *out;

	out = kunit_kzalloc(test, 2 * CHUNK, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, out);
	sb_file(s, size, cl);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	while (refs_efsraw_next(&r, &it, &c) == 0) {
		memset(out, 0xA5, 2 * CHUNK);
		KUNIT_ASSERT_EQ(test, refs_efsraw_clusters(&c, csize, out,
							   2 * CHUNK, &len), 0);
		want = (c.ct_len + csize - 1) / csize * csize;
		KUNIT_EXPECT_EQ(test, len, want);
		KUNIT_EXPECT_MEMEQ(test, out, c.ct, c.ct_len);
		KUNIT_EXPECT_TRUE(test, all_zero(out + c.ct_len,
						 len - c.ct_len));
		KUNIT_EXPECT_EQ(test, out[len], 0xA5);
		KUNIT_EXPECT_EQ(test, refs_efsraw_clusters(&c, csize, out,
							   len - 1, &len),
				-ENOSPC);
	}
	KUNIT_EXPECT_EQ(test, it.idx, r.nchunks);
}

static void efsraw_clusters(struct kunit *test)
{
	struct refs_efsraw_chunk c = { .real = 100, .ct_len = 512 };
	u8 *out;
	u32 len;

	out = kunit_kzalloc(test, 4096, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, out);
	check_clusters(test, 1, CL_4K);
	check_clusters(test, 511, CL_4K);
	check_clusters(test, 513, CL_4K);
	check_clusters(test, 4097, CL_4K);
	check_clusters(test, 8250, CL_4K);
	check_clusters(test, 2 * CHUNK + 1000, CL_4K);
	check_clusters(test, 511, CL_64K);
	check_clusters(test, 200000, CL_64K);
	/* a hole, or ciphertext that is not the covered bytes rounded */
	KUNIT_EXPECT_EQ(test, refs_efsraw_clusters(&c, 4096, out, 4096,
						   &len), -EINVAL);
	c.ct = out;
	c.ct_len = 1024;
	KUNIT_EXPECT_EQ(test, refs_efsraw_clusters(&c, 4096, out, 4096,
						   &len), -EINVAL);
	c.hole = true;
	c.ct_len = 512;
	KUNIT_EXPECT_EQ(test, refs_efsraw_clusters(&c, 4096, out, 4096,
						   &len), -EINVAL);
}

/* One F-11 header: its form, flag and entries */
struct f11_hdr {
	u64 off;
	u64 size;
	u32 cs;
	bool sparse;
	u16 present;
	u8 form;	/* +0x29 */
	u8 shift;	/* +0x26 and +0x27 */
	u32 flag;
	u32 n;
	u32 ent[16];
};

static void check_f11(struct kunit *test, const struct f11_hdr *h)
{
	u8 hdr[REC_HDR];
	u32 payload, i, sum = 0, cov;

	cov = h->size - h->off < CHUNK ? h->size - h->off : CHUNK;
	KUNIT_ASSERT_EQ(test, refs_efsraw_data_hdr(hdr, h->off, h->size, h->cs,
						   h->sparse, h->present,
						   &payload), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(hdr + 0x1C), cov);
	KUNIT_EXPECT_EQ(test, refs_le32(hdr + 0x20), cov);
	KUNIT_EXPECT_EQ(test, hdr[0x26], h->shift);
	KUNIT_EXPECT_EQ(test, hdr[0x27], h->shift);
	KUNIT_EXPECT_EQ(test, hdr[0x29], h->form);
	KUNIT_ASSERT_EQ(test, hdr[0x2A], h->n);
	for (i = 0; i < h->n; i++) {
		KUNIT_EXPECT_EQ(test, refs_le32(hdr + 0x2C + 4 * i), h->ent[i]);
		sum += h->ent[i];
	}
	KUNIT_EXPECT_EQ(test, refs_le32(hdr + 0x2C + 4 * h->n + 8), h->flag);
	KUNIT_EXPECT_EQ(test, payload, sum);
	KUNIT_EXPECT_EQ(test, refs_efsraw_data_hdr_ok(hdr, h->size, h->cs,
						      h->sparse), 0);
}

/*
 * F-FEAT-072 F-11, the forms of EXP-885 (4 KiB) and EXP-886 (64 KiB):
 * the size in +0x1C of every last chunk, sparse or not; the per-cluster
 * form for sparse files at 4 KiB (flag 5) and for chunks holding an
 * unwritten cluster (flag 2); the file's last cluster its bytes rounded
 * up to 512
 */
static void efsraw_f11_forms(struct kunit *test)
{
	static const struct f11_hdr v[] = {
		/* sparse 1,000,000 bytes at 4 KiB, data in the last chunk */
		{ 15 * CHUNK, 1000000, 4096, true, 0x1F, 3, 12, 5, 5,
		  { 4096, 4096, 4096, 4096, 1024 } },
		/* its hole tail: five 0 entries */
		{ 15 * CHUNK, 1000000, 4096, true, 0, 3, 12, 5, 5, { 0 } },
		/* sparse 70,000 bytes at 4 KiB: 4,464 in the last chunk */
		{ CHUNK, 70000, 4096, true, 0x3, 3, 12, 5, 2,
		  { 4096, 512 } },
		{ 0, 100, 4096, true, 0x1, 3, 12, 5, 1, { 512 } },
		/* sparse at 64 KiB: one entry */
		{ 15 * CHUNK, 1000000, 65536, true, 0x1, 1, 16, 1, 1,
		  { 0x4400 } },
		{ 15 * CHUNK, 1000000, 65536, true, 0, 1, 16, 1, 1, { 0 } },
		{ CHUNK, 70000, 65536, true, 0x1, 1, 16, 1, 1, { 0x1200 } },
		{ 0, 100, 65536, true, 0x1, 1, 16, 1, 1, { 0x200 } },
		/* not sparse, 8 KiB written then SetLength: 4 KiB */
		{ 0, 1000000, 4096, false, 0x3, 3, 12, 2, 16, { 4096, 4096 } },
		{ 15 * CHUNK, 1000000, 4096, false, 0, 3, 12, 2, 5, { 0 } },
		/* 64 KiB: the written first chunk keeps the flag 0 form */
		{ 0, 1000000, 65536, false, 0x1, 1, 16, 0, 1, { 0x10000 } },
		{ CHUNK, 1000000, 65536, false, 0, 3, 16, 2, 1, { 0 } },
		{ 15 * CHUNK, 1000000, 65536, false, 0, 3, 16, 2, 1, { 0 } },
		/* not sparse, every cluster written: F-1 */
		{ 15 * CHUNK, 1000000, 4096, false, REFS_EFSRAW_ALL, 1, 15, 0,
		  1, { 0x4400 } },
	};
	u32 i;

	for (i = 0; i < ARRAY_SIZE(v); i++)
		check_f11(test, &v[i]);
}

/*
 * F-11 streams: a sparse file whose size is not a multiple of 64 KiB, and
 * a file that is not sparse with unwritten clusters; the size is the last
 * record's offset plus its covered bytes, the 0 entries are clusters
 * without data, and the clusters of a chunk are its data padded per
 * cluster
 */
static void efsraw_f11_streams(struct kunit *test)
{
	struct sbuf *s = sb_new(test);
	struct refs_efsraw_iter it = {};
	struct refs_efsraw_chunk c;
	struct refs_efsraw r;
	u32 len;
	u8 *out;

	out = kunit_kzalloc(test, CHUNK, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, out);
	sb_start(s);
	sb_name2(s);
	sb_rec_hdr(s, 0, 70000, CL_4K, true, 0x8001);
	sb_rec_hdr(s, 1, 70000, CL_4K, true, 0x3);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_TRUE(test, r.sparse);
	KUNIT_EXPECT_TRUE(test, r.size_stated);
	KUNIT_EXPECT_EQ(test, r.size, 70000ULL);
	verify_chunks(test, s, &r);
	KUNIT_ASSERT_EQ(test, refs_efsraw_next(&r, &it, &c), 0);
	KUNIT_EXPECT_EQ(test, c.present, 0x8001);
	KUNIT_ASSERT_EQ(test, refs_efsraw_clusters(&c, 4096, out, CHUNK,
						   &len), 0);
	KUNIT_EXPECT_EQ(test, len, 8192U);
	KUNIT_ASSERT_EQ(test, refs_efsraw_next(&r, &it, &c), 0);
	KUNIT_EXPECT_EQ(test, c.real, 4464U);
	KUNIT_EXPECT_EQ(test, c.present, 0x3);
	KUNIT_EXPECT_EQ(test, c.ct_len, 4096U + 512);
	memset(out, 0xA5, CHUNK);
	KUNIT_ASSERT_EQ(test, refs_efsraw_clusters(&c, 4096, out, CHUNK,
						   &len), 0);
	KUNIT_EXPECT_EQ(test, len, 8192U);
	KUNIT_EXPECT_MEMEQ(test, out, c.ct, 4096 + 512);
	KUNIT_EXPECT_TRUE(test, all_zero(out + 4096 + 512, 4096 - 512));
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), 0);

	/* not sparse, unwritten: per cluster at 4 KiB, flag 2 */
	s = sb_new(test);
	sb_start(s);
	sb_name2(s);
	sb_rec_hdr(s, 0, 2 * CHUNK + 100, CL_4K, false, 0x3);
	sb_rec_hdr(s, 1, 2 * CHUNK + 100, CL_4K, false, REFS_EFSRAW_ALL);
	sb_rec_hdr(s, 2, 2 * CHUNK + 100, CL_4K, false, 0);
	KUNIT_ASSERT_EQ(test, sb_parse(s, &r), 0);
	KUNIT_EXPECT_FALSE(test, r.sparse);
	KUNIT_EXPECT_EQ(test, r.size, 2ULL * CHUNK + 100);
	verify_chunks(test, s, &r);
	it = (struct refs_efsraw_iter){};
	KUNIT_ASSERT_EQ(test, refs_efsraw_next(&r, &it, &c), 0);
	KUNIT_EXPECT_EQ(test, c.present, 0x3);
	KUNIT_EXPECT_EQ(test, c.ct_len, 8192U);
	KUNIT_ASSERT_EQ(test, refs_efsraw_next(&r, &it, &c), 0);
	KUNIT_EXPECT_EQ(test, c.present, 0xFFFF);
	KUNIT_ASSERT_EQ(test, refs_efsraw_next(&r, &it, &c), 0);
	KUNIT_EXPECT_EQ(test, c.present, 0);
	KUNIT_EXPECT_TRUE(test, c.hole);
	KUNIT_ASSERT_EQ(test, refs_efsraw_clusters(&c, 4096, out, CHUNK,
						   &len), 0);
	KUNIT_EXPECT_EQ(test, len, 0U);
	/* taken: its unwritten clusters restore as 0x840 rows (F-13) */
	KUNIT_EXPECT_EQ(test, refs_efsraw_restore_ok(&r, 4096), 0);

	/* a flag 2 record in a sparse file is refused */
	s = sb_new(test);
	sb_start(s);
	sb_name2(s);
	sb_rec_hdr(s, 0, 2 * CHUNK, CL_4K, true, 0x3);
	sb_rec_hdr(s, 1, 2 * CHUNK, CL_4K, false, 0x3);
	expect_refused(test, s, s->n, -EINVAL, "flag 2 after flag 5");
}

/* F-FEAT-071: the ":alt:$DATA" name record of EXP-807/808 is 48 bytes */
static void efsraw_named_name(struct kunit *test)
{
	static const u8 alt[6] = { 'a', 0, 'l', 0, 't', 0 };
	static const u8 want[20] = { ':', 0, 'a', 0, 'l', 0, 't', 0, ':', 0,
				     '$', 0, 'D', 0, 'A', 0, 'T', 0, 'A', 0 };
	u8 out[64];
	size_t len = 0;
	u32 i;

	memset(out, 0xEE, sizeof(out));
	KUNIT_ASSERT_EQ(test, refs_efsraw_named_name(alt, 3, out, sizeof(out),
						     &len), 0);
	KUNIT_EXPECT_EQ(test, len, (size_t)48);
	KUNIT_EXPECT_EQ(test, refs_le32(out), 48U);
	KUNIT_EXPECT_EQ(test, memcmp(out + 4, "N\0T\0F\0S\0", 8), 0);
	for (i = 12; i < 24; i++)
		KUNIT_EXPECT_EQ(test, out[i], 0);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 24), 20U);
	KUNIT_EXPECT_EQ(test, memcmp(out + 28, want, sizeof(want)), 0);
	KUNIT_EXPECT_EQ(test, refs_efsraw_named_name(alt, 3, out, 47, &len),
			-ENOSPC);
	KUNIT_EXPECT_EQ(test, refs_efsraw_named_name(alt, 0, out, sizeof(out),
						     &len), -EINVAL);
}

/* F-FEAT-039 (c) to (e): summary word 4, flags 0x40000001, rows 0x850 */
static void efsraw_marks(struct kunit *test)
{
	u8 sum[0x30] = {};
	u16 flags = 0;

	refs_put_le32(sum + 0x04, 0x28);
	refs_put_le32(sum + 0x28, 1);
	KUNIT_EXPECT_EQ(test, refs_efsraw_sum_marks(sum, 0x2B), -EINVAL);
	KUNIT_ASSERT_EQ(test, refs_efsraw_sum_marks(sum, sizeof(sum)), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(sum), 4U);
	KUNIT_EXPECT_EQ(test, refs_le32(sum + 0x04), 0x28U);
	KUNIT_EXPECT_EQ(test, refs_le32(sum + 0x28), 0x40000001U);
	/* marked twice, not the 3.7 form */
	KUNIT_EXPECT_EQ(test, refs_efsraw_sum_marks(sum, sizeof(sum)), -EINVAL);
	memset(sum, 0, sizeof(sum));
	refs_put_le32(sum, 1);
	KUNIT_EXPECT_EQ(test, refs_efsraw_sum_marks(sum, sizeof(sum)), -EINVAL);
	memset(sum, 0, sizeof(sum));
	refs_put_le32(sum + 0x04, 0x28);
	/* sparse: 0xC0000001 (F-FEAT-039 (d)) */
	refs_put_le32(sum + 0x28, 0x80000001);
	KUNIT_ASSERT_EQ(test, refs_efsraw_sum_marks(sum, sizeof(sum)), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(sum), 4U);
	KUNIT_EXPECT_EQ(test, refs_le32(sum + 0x28), 0xC0000001U);

	KUNIT_ASSERT_EQ(test, refs_efsraw_ext_flags(false, &flags), 0);
	KUNIT_EXPECT_EQ(test, flags, (u16)0x850);
	KUNIT_EXPECT_EQ(test, refs_efsraw_ext_flags(true, &flags), -EOPNOTSUPP);
}

/* F-FEAT-042, F-REC-043: the 0x100 rows of a restore, one part and two */
static void efsraw_efs_rows(struct kunit *test)
{
	static const u8 key[16] = { 0x02, 0x00, 0x00, 0x80, 0x00, 0x01, 0x05,
				    0x00, '$', 0, 'E', 0, 'F', 0, 'S', 0 };
	struct refs_row rows[4];
	u8 body[680], *buf;
	u32 n = 0, need, i;

	for (i = 0; i < sizeof(body); i++)
		body[i] = (u8)(i * 13 + 5);
	need = refs_efsraw_efs_rows_buf(sizeof(body), 4080, &n);
	KUNIT_EXPECT_EQ(test, n, 1U);
	KUNIT_EXPECT_EQ(test, need, 12U + 680 + 24);
	buf = kunit_kzalloc(test, need, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_EXPECT_EQ(test, refs_efsraw_efs_rows(body, sizeof(body), 4080,
						   rows, 4, &n, buf, need - 1),
			-ENOSPC);
	KUNIT_ASSERT_EQ(test, refs_efsraw_efs_rows(body, sizeof(body), 4080,
						   rows, 4, &n, buf, need), 0);
	KUNIT_ASSERT_EQ(test, n, 1U);
	KUNIT_EXPECT_EQ(test, rows[0].val_len, 692U);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val), 0U);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 4), 680U);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 8), 0x0CU);
	KUNIT_EXPECT_MEMEQ(test, rows[0].val + 12, body, sizeof(body));
	KUNIT_ASSERT_EQ(test, rows[0].key_len, 24);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].key), 692U);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].key + 4), 0U);
	KUNIT_EXPECT_MEMEQ(test, rows[0].key + 8, key, sizeof(key));
	/* a part of 512 bytes: two rows, the second at offset 512 */
	need = refs_efsraw_efs_rows_buf(sizeof(body), 512, &n);
	KUNIT_EXPECT_EQ(test, n, 2U);
	buf = kunit_kzalloc(test, need, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_EXPECT_EQ(test, refs_efsraw_efs_rows(body, sizeof(body), 512,
						   rows, 1, &n, buf, need),
			-ENOSPC);
	KUNIT_ASSERT_EQ(test, refs_efsraw_efs_rows(body, sizeof(body), 512,
						   rows, 4, &n, buf, need), 0);
	KUNIT_EXPECT_EQ(test, rows[0].val_len, 512U);
	KUNIT_EXPECT_EQ(test, rows[1].val_len, 180U);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].key + 4), 512U);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].key), 692U);
	/* no body, no part, too long */
	KUNIT_EXPECT_EQ(test, refs_efsraw_efs_rows(body, 0, 512, rows, 4, &n,
						   buf, need), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_efsraw_efs_rows(body, sizeof(body), 0, rows,
						   4, &n, buf, need), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_efsraw_efs_rows_buf(REFS_EFSRAW_BODY_MAX + 1,
						       512, &n), 0U);
}

static struct kunit_case refs_efsraw_test_cases[] = {
	KUNIT_CASE(efsraw_journal),
	KUNIT_CASE(efsraw_restore_ok),
	KUNIT_CASE(efsraw_named_name),
	KUNIT_CASE(efsraw_clusters),
	KUNIT_CASE(efsraw_marks),
	KUNIT_CASE(efsraw_efs_rows),
	KUNIT_CASE(efsraw_data_hdr_values),
	KUNIT_CASE(efsraw_empty_file),
	KUNIT_CASE(efsraw_sizes_4k),
	KUNIT_CASE(efsraw_sizes_64k),
	KUNIT_CASE(efsraw_name_records),
	KUNIT_CASE(efsraw_folder),
	KUNIT_CASE(efsraw_build_folder),
	KUNIT_CASE(efsraw_data_name),
	KUNIT_CASE(efsraw_sparse),
	KUNIT_CASE(efsraw_sparse_holes),
	KUNIT_CASE(efsraw_f11_forms),
	KUNIT_CASE(efsraw_f11_streams),
	KUNIT_CASE(efsraw_v4),
	KUNIT_CASE(efsraw_refusals),
	KUNIT_CASE(efsraw_size_4g),
	KUNIT_CASE(efsraw_offset_back),
	KUNIT_CASE(efsraw_truncated),
	KUNIT_CASE(efsraw_order),
	KUNIT_CASE(efsraw_named_stream),
	KUNIT_CASE(efsraw_chunk_shapes),
	KUNIT_CASE(efsraw_sparse_form),
	KUNIT_CASE(efsraw_bad_body),
	{}
};

static struct kunit_suite refs_efsraw_test_suite = {
	.name = "refs_efsraw",
	.test_cases = refs_efsraw_test_cases,
};

kunit_test_suite(refs_efsraw_test_suite);
