// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mlog_test.c - KUnit tests of the redo log reader and the replay's
 * allow-list (spec 041 T003 to T009): the block checksum (F-LOG-008), the
 * control block builder, the discard position (FR-034, the trace values of
 * SC-002), the strict and lenient record iterator (FR-014), the window
 * scan with a wrap to block 0 and its end reasons (FR-010 to FR-013) on a
 * memory device, and the code and value-form table (FR-019, FR-020).
 * Every block is invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_replay.h"
#include "../refs_util.h"
#include "refs_mlog_build.h"

#define BLK	REFS_MLOG_BLOCK

/* F-LOG-008 written out the slow way, as the fact states it */
static u32 ref_csum(const u8 *b, u32 len)
{
	u64 acc = 0, w;
	u32 c, i;

	for (c = 0; c < len; c += BLK) {
		acc = (acc << 1) | (acc >> 63);
		for (i = 0; i < BLK; i += 8) {
			w = refs_le64(b + c + i);
			if (!c && i == 0x80)
				w = 0;
			acc ^= w;
		}
		acc = (acc ^ (acc >> 32)) & 0xFFFFFFFFULL;
	}
	return (u32)acc;
}

static void mlog_csum(struct kunit *test)
{
	u8 *b = kunit_kzalloc(test, 2 * BLK, GFP_KERNEL);
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, b);
	for (i = 0; i < 2 * BLK; i++)
		b[i] = (u8)(i * 7 + 3);
	KUNIT_EXPECT_EQ(test, refs_mlog_csum(b, BLK), ref_csum(b, BLK));
	KUNIT_EXPECT_EQ(test, refs_mlog_csum(b, 2 * BLK), ref_csum(b, 2 * BLK));
	/* the field itself never counts */
	refs_put_le64(b + 0x80, 0x1122334455667788ULL);
	KUNIT_EXPECT_EQ(test, refs_mlog_csum(b, BLK), ref_csum(b, BLK));
	refs_put_le64(b + 0x80, refs_mlog_csum(b, BLK));
	KUNIT_EXPECT_TRUE(test, refs_mlog_csum_ok(b));
	b[0x300] ^= 1;
	KUNIT_EXPECT_FALSE(test, refs_mlog_csum_ok(b));
}

static void mlog_ctl_build(struct kunit *test)
{
	static const u32 minors[] = { 4, 7, 14 };
	struct refs_mlog_ctl c = {
		.seq = 0x15, .w44 = 0x1C, .log_start = 0x10000,
		.log_end = 0x20000, .lsn = 0x100000007ULL, .generation = 2,
		.volsig = 0x13572468,
	};
	u8 *b = kunit_kzalloc(test, BLK, GFP_KERNEL);
	u32 i, area;

	KUNIT_ASSERT_NOT_NULL(test, b);
	for (i = 0; i < 16; i++)
		c.guid[i] = (u8)(0xA0 + i);
	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		KUNIT_ASSERT_EQ(test, refs_mlog_ctl_build(minors[i], &c, b), 0);
		area = minors[i] == 14 ? 0xB8 : 0xB0;
		KUNIT_EXPECT_TRUE(test, refs_mlog_csum_ok(b));
		KUNIT_EXPECT_EQ(test, refs_le32(b + 0x04), 0x13572468U);
		KUNIT_EXPECT_EQ(test, refs_le32(b + 0x78 + 0x20),
				(u32)REFS_MLOG_CTL_PAYLOAD);
		KUNIT_EXPECT_EQ(test, refs_le64(b + area + 0x18), c.lsn);
		KUNIT_EXPECT_EQ(test, refs_le64(b + area + 0x08), c.log_start);
		KUNIT_EXPECT_EQ(test, refs_le32(b + area + 0x40), 1U);
		KUNIT_EXPECT_MEMEQ(test, b + area + 0x28, c.guid, 16);
	}
	KUNIT_EXPECT_EQ(test, refs_mlog_ctl_build(8, &c, b), -EINVAL);
}

/* FR-034: the three traced replays of F-WR-062 step 4 (SC-002) */
static void mlog_discard(struct kunit *test)
{
	static const u64 v[][2] = {
		{ 0x1000008A6ULL, 0x2000008A6ULL },
		{ 0x100000116ULL, 0x200000116ULL },
		{ 0x100001736ULL, 0x200001736ULL },
	};
	u64 pos;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(v); i++) {
		KUNIT_ASSERT_EQ(test, refs_mlog_discard_pos(v[i][0], &pos), 0);
		KUNIT_EXPECT_EQ(test, pos, v[i][1]);
	}
	KUNIT_EXPECT_EQ(test, refs_mlog_discard_pos(0xFFFFFFFF00000005ULL, &pos),
			-EOVERFLOW);
}

struct cnt {
	u32 n;
	u32 ops;
};

static int count_cb(void *ctx, const struct refs_mlog_rec *r)
{
	struct cnt *c = ctx;

	c->n++;
	c->ops |= 1U << (r->op & 31);
	return 0;
}

static const struct rmb_log tlog = {
	.guid = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
	.volsig = 0x2468ACE0, .generation = 3, .poff = 0x40, .form = 1,
};

/* an entry of two batches: open + insert, then a delete */
static void entry_of(struct kunit *test, u8 *blk, u64 lsn, u64 prev,
		     const struct rmb_log *l)
{
	u8 key[16] = { 0x30 }, val[8] = { 9 };
	u8 *pl = kunit_kzalloc(test, BLK, GFP_KERNEL);
	struct rmb_elt e = { 0xE030, 0x130, key, 16 };
	struct rmb_val iv[] = { { key, 6 }, { val, 8 } };
	struct rmb_rec b1[] = {
		{ 0x00, 0x1, 5, 4, &e, 1, NULL, 0 },
		{ 0x01, 0x0, 5, 4, NULL, 0, iv, 2 },
	};
	struct rmb_rec b2[] = { { 0x02, 0x2, 5, 4, &e, 1, iv, 1 } };
	int a, b;

	KUNIT_ASSERT_NOT_NULL(test, pl);
	a = rmb_batch(pl, BLK, b1, ARRAY_SIZE(b1));
	KUNIT_ASSERT_TRUE(test, a > 0);
	b = rmb_batch(pl + a, BLK - a, b2, 1);
	KUNIT_ASSERT_TRUE(test, b > 0);
	KUNIT_ASSERT_EQ(test, rmb_entry(blk, l, lsn, prev, pl, a + b), 0);
}

/* FR-014: the strict iterator and the lenient one of F3 */
static void mlog_records(struct kunit *test)
{
	u8 *blk = kunit_kzalloc(test, BLK, GFP_KERNEL);
	struct cnt c = {};
	u32 poff = 0x40, first;

	KUNIT_ASSERT_NOT_NULL(test, blk);
	entry_of(test, blk, 0x100000005ULL, 0x100000004ULL, &tlog);
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, poff,
						REFS_MLOG_STRICT, count_cb, &c), 0);
	KUNIT_EXPECT_EQ(test, c.n, 3U);
	KUNIT_EXPECT_EQ(test, c.ops, 0x7U);
	/* another payload offset than the volume's native form */
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, 0x38,
						REFS_MLOG_STRICT, count_cb, &c),
			-EOPNOTSUPP);
	/* a MAC form */
	refs_put_le32(blk + 0x78 + 0x34, 3);
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, poff,
						REFS_MLOG_STRICT, count_cb, &c),
			-EOPNOTSUPP);
	refs_put_le32(blk + 0x78 + 0x34, 1);
	/* the first record longer than its batch: strict error, F3 stops */
	first = 0x78 + poff + 8;
	refs_put_le32(blk + first, 0x2000);
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, poff,
						REFS_MLOG_STRICT, count_cb, &c),
			-EINVAL);
	c.n = 0;
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, 0, 0, count_cb,
						&c), 0);
	KUNIT_EXPECT_EQ(test, c.n, 1U);
	/* a path element outside its record */
	entry_of(test, blk, 5, 4, &tlog);
	refs_put_le32(blk + first + 0x38, 0x1000);
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, poff,
						REFS_MLOG_STRICT, count_cb, &c),
			-EINVAL);
	/* a reserved word other than 0 (F-LOG-005) */
	entry_of(test, blk, 5, 4, &tlog);
	blk[first + refs_le32(blk + first + 0x38) + 8] = 1;
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, poff,
						REFS_MLOG_STRICT, count_cb, &c),
			-EOPNOTSUPP);
	/* a batch shorter than one record (F-LOG-010) */
	entry_of(test, blk, 5, 4, &tlog);
	refs_put_le32(blk + 0x78 + poff, 0x20);
	KUNIT_EXPECT_EQ(test, refs_mlog_records(blk, BLK, 5, poff,
						REFS_MLOG_STRICT, count_cb, &c),
			-EINVAL);
}

/* A log area of @nb blocks on a memory device, as refs_mlog_scan() reads */
struct mdev {
	struct refs_volume vol;
	struct refs_mlog log;
	u8 *img;
	u32 nb;
};

static void mdev_make(struct kunit *test, struct mdev *m, u32 nb)
{
	m->nb = nb;
	m->img = kunit_kzalloc(test, (size_t)nb * BLK, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, m->img);
	m->vol.vbr.cluster_size = BLK;
	m->log.area_lcn = 0;
	m->log.blocks = nb;
	memcpy(m->log.guid, tlog.guid, 16);
	m->log.volsig = tlog.volsig;
	m->log.poff = tlog.poff;
}

static void mdev_put(struct kunit *test, struct mdev *m, u64 lsn, u64 prev,
		     const struct rmb_log *l)
{
	entry_of(test, m->img + (u32)lsn * (size_t)BLK, lsn, prev, l);
}

static void scan(struct kunit *test, struct mdev *m, u64 pos,
		 struct refs_mlog_win *w)
{
	enum refs_rwhy why;
	u64 det;

	KUNIT_ASSERT_EQ(test, refs_memdev_create(m->img, (size_t)m->nb * BLK,
						 &m->vol.dev), 0);
	KUNIT_EXPECT_EQ(test, refs_mlog_scan(&m->vol, &m->log, pos, w, &why,
					     &det), 0);
	refs_dev_put(m->vol.dev);
}

/* FR-011, FR-012, F-LOG-017: the chain, the wrap to block 0, the ends */
static void mlog_scan(struct kunit *test)
{
	struct mdev *m = kunit_kzalloc(test, sizeof(*m), GFP_KERNEL);
	struct refs_mlog_win w;
	struct rmb_log other = tlog;
	const u64 W1 = 1ULL << 32, W2 = 2ULL << 32;

	KUNIT_ASSERT_NOT_NULL(test, m);
	mdev_make(test, m, 8);
	/* an old pass (wrap 1) in every block, then wrap 2 from block 6 on */
	mdev_put(test, m, W1 | 2, W1 | 1, &tlog);
	mdev_put(test, m, W1 | 3, W1 | 2, &tlog);
	mdev_put(test, m, W2 | 6, W2 | 5, &tlog);
	mdev_put(test, m, W2 | 7, W2 | 6, &tlog);
	mdev_put(test, m, (W2 + W1) | 0, W2 | 7, &tlog);
	mdev_put(test, m, (W2 + W1) | 1, (W2 + W1) | 0, &tlog);
	scan(test, m, W2 | 6, &w);
	KUNIT_EXPECT_EQ(test, w.n, 4U);
	if (w.n == 4)
		KUNIT_EXPECT_EQ(test, w.lsn[2], (W2 + W1) | 0);
	KUNIT_EXPECT_EQ(test, (int)w.end, (int)REFS_MLOG_END_LSN);
	KUNIT_EXPECT_EQ(test, w.end_lsn, (W2 + W1) | 2);
	KUNIT_EXPECT_EQ(test, w.dropped, 0U);
	refs_mlog_win_free(&w);
	/* a previous LSN that does not name the entry before ends it */
	mdev_put(test, m, (W2 + W1) | 1, W2 | 7, &tlog);
	scan(test, m, W2 | 6, &w);
	KUNIT_EXPECT_EQ(test, w.n, 3U);
	KUNIT_EXPECT_EQ(test, (int)w.end, (int)REFS_MLOG_END_PREV);
	refs_mlog_win_free(&w);
	/* another GUID ends it */
	other.guid[0] ^= 0xFF;
	mdev_put(test, m, (W2 + W1) | 1, (W2 + W1) | 0, &other);
	scan(test, m, W2 | 6, &w);
	KUNIT_EXPECT_EQ(test, (int)w.end, (int)REFS_MLOG_END_GUID);
	refs_mlog_win_free(&w);
	/* a lower generation ends it */
	other = tlog;
	other.generation = 2;
	mdev_put(test, m, (W2 + W1) | 1, (W2 + W1) | 0, &other);
	scan(test, m, W2 | 6, &w);
	KUNIT_EXPECT_EQ(test, (int)w.end, (int)REFS_MLOG_END_GEN);
	refs_mlog_win_free(&w);
	/* a damaged middle entry: the valid ones after it are counted */
	mdev_put(test, m, (W2 + W1) | 1, (W2 + W1) | 0, &tlog);
	m->img[7 * BLK + 0x400] ^= 0x10;
	scan(test, m, W2 | 6, &w);
	KUNIT_EXPECT_EQ(test, w.n, 1U);
	KUNIT_EXPECT_EQ(test, (int)w.end, (int)REFS_MLOG_END_CSUM);
	KUNIT_EXPECT_EQ(test, w.end_lsn, W2 | 7);
	KUNIT_EXPECT_EQ(test, w.dropped, 2U);
	refs_mlog_win_free(&w);
	/* a torn last entry: the normal end, nothing dropped */
	m->img[7 * BLK + 0x400] ^= 0x10;
	m->img[1 * BLK + 0x400] ^= 0x10;
	scan(test, m, W2 | 6, &w);
	KUNIT_EXPECT_EQ(test, w.n, 3U);
	KUNIT_EXPECT_EQ(test, w.dropped, 0U);
	refs_mlog_win_free(&w);
	/* nothing at the position (one past the newest entry): empty */
	scan(test, m, W2 | 4, &w);
	KUNIT_EXPECT_EQ(test, w.n, 0U);
	refs_mlog_win_free(&w);
	/* a position outside the area */
	scan(test, m, W2 | 9, &w);
	KUNIT_EXPECT_EQ(test, w.n, 0U);
	refs_mlog_win_free(&w);
}

/* FR-019, FR-020: the allow-list and the value forms */
/* the volume forms the replay takes as native (F-CKPT-056: 0x2680, 0x0) */
static void rplan_native_forms(struct kunit *test)
{
	KUNIT_EXPECT_TRUE(test, refs_rplan_native_form(14, 0x66, 0x2682));
	KUNIT_EXPECT_TRUE(test, refs_rplan_native_form(14, 0x66, 0x2680));
	/* after a repair by refsutil leak /a (F-CKPT-051), only there */
	KUNIT_EXPECT_TRUE(test, refs_rplan_native_form(14, 0x66, 0x268A));
	KUNIT_EXPECT_FALSE(test, refs_rplan_native_form(14, 0x06, 0x268A));
	KUNIT_EXPECT_FALSE(test, refs_rplan_native_form(7, 0x26, 0xA));
	KUNIT_EXPECT_TRUE(test, refs_rplan_native_form(7, 0x26, 0x0));
	KUNIT_EXPECT_TRUE(test, refs_rplan_native_form(4, 0x06, 0x0));
	KUNIT_EXPECT_TRUE(test, refs_rplan_native_form(7, 0x26, 0x2));
	KUNIT_EXPECT_FALSE(test, refs_rplan_native_form(14, 0x06, 0x2680));
	KUNIT_EXPECT_FALSE(test, refs_rplan_native_form(14, 0x66, 0x0));
	KUNIT_EXPECT_FALSE(test, refs_rplan_native_form(14, 0x66, 0x26C0));
	KUNIT_EXPECT_FALSE(test, refs_rplan_native_form(3, 0x06, 0x0));
	KUNIT_EXPECT_FALSE(test, refs_rplan_native_form(1, 0x0A, 0x2));
}

static void rplan_codes(struct kunit *test)
{
	static const u8 applied[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
				      0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0D, 0x0E,
				      0x0F, 0x10, 0x12, 0x1F, 0x20 };
	u8 *buf = kunit_kzalloc(test, BLK, GFP_KERNEL);
	u8 key[8] = { 1 }, v4[4] = {}, v3[3] = {}, f2[2] = {}, f4[4] = { 1 };
	u8 f4hi[4] = { 0, 0, 1, 0 }, s12[12] = {}, fl[4] = { 0x40 }, p8[8] = {};
	u8 fl20[4] = { 0x20 }, fl10[4] = { 0x10 }, f5[2] = { 5 }, f6[2] = { 6 };
	struct rmb_val two[] = { { key, 8 }, { key, 8 } };
	struct rmb_val ins2[] = { { key, 8 }, { key, 8 }, { v4, 4 }, { f2, 2 } };
	struct rmb_val ins4[] = { { key, 8 }, { key, 8 }, { v4, 4 }, { f4, 4 } };
	struct rmb_val ins4hi[] = { { key, 8 }, { key, 8 }, { v4, 4 },
				    { f4hi, 4 } };
	struct rmb_val alloc0[] = { { s12, 12 }, { v4, 4 }, { p8, 8 } };
	struct rmb_val alloc40[] = { { s12, 12 }, { fl, 4 }, { p8, 8 } };
	struct rmb_val alloc20[] = { { s12, 12 }, { fl20, 4 }, { p8, 8 } };
	struct rmb_val alloc10[] = { { s12, 12 }, { fl10, 4 }, { p8, 8 } };
	struct rmb_val ins5[] = { { key, 8 }, { key, 8 }, { v4, 4 }, { f5, 2 } };
	struct rmb_val ins6[] = { { key, 8 }, { key, 8 }, { v4, 4 }, { f6, 2 } };
	struct rmb_val tail_ok[] = { { key, 8 }, { key, 8 }, { v4, 4 } };
	struct rmb_val tail_bad[] = { { key, 8 }, { key, 8 }, { v3, 3 } };
	struct rmb_rec rec = { 0x02, 0x3, 0, 0, NULL, 0, two, 1 };
	struct refs_mlog_rec r = {};
	char text[REFS_RWHY_LEN];
	u32 op, i;
	int len;

	KUNIT_ASSERT_NOT_NULL(test, buf);
	for (op = 0; op <= 0x2B; op++) {
		bool want = false;

		for (i = 0; i < ARRAY_SIZE(applied); i++)
			want |= applied[i] == op;
		KUNIT_EXPECT_EQ(test, !!refs_rplan_code(op), want);
	}
	KUNIT_EXPECT_NULL(test, refs_rplan_code(0x17));
	KUNIT_EXPECT_NULL(test, refs_rplan_code(0x2C));
	/* every handler has its facts (F-LOG-019); a form gap names itself */
	for (i = 0; i < ARRAY_SIZE(applied); i++)
		KUNIT_EXPECT_EQ(test, refs_rplan_code(applied[i])->gap, 0);
	refs_rwhy_format(REFS_RWHY_OP_GAP, 0x0C, text, sizeof(text));
	KUNIT_EXPECT_NOT_NULL(test, strstr(text, "0x0c"));
	refs_rwhy_format(REFS_RWHY_FORM_GAP, 22 << 8 | 0x06, text,
			 sizeof(text));
	KUNIT_EXPECT_NOT_NULL(test, strstr(text, "G-22"));
	/* 0x01 value 3: two bytes, or four with the upper half 0 (G-20) */
	rec = (struct rmb_rec){ 0x01, 0x3, 0, 0, NULL, 0, ins2, 4 };
	len = rmb_record(buf, BLK, &rec);
	r = (struct refs_mlog_rec){ .op = 0x01, .rec = buf, .len = len,
				    .nval = 4 };
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	rec.val = ins4;
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	rec.val = ins4hi;
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 20);
	/* row flags 0x4 and 0x5 (3.14) are applied AND 0x3; 0x2 refuses: G-28 */
	rec.val = ins5;
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	rec.val = ins6;
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 28);
	/* 0x06 value 1: 0, 0x40, 0x20 (G-22 answered); another value refuses */
	rec = (struct rmb_rec){ 0x06, 0x3, 0, 0, NULL, 0, alloc0, 3 };
	r = (struct refs_mlog_rec){ .op = 0x06, .rec = buf, .nval = 3 };
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	KUNIT_EXPECT_EQ(test, refs_rplan_run_flags(&r), 0);
	rec.val = alloc40;
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	KUNIT_EXPECT_EQ(test, refs_rplan_run_flags(&r), 0x40);
	rec.val = alloc20;
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	KUNIT_EXPECT_EQ(test, refs_rplan_run_flags(&r), 0x20);
	rec.val = alloc10;
	r.len = rmb_record(buf, BLK, &rec);
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 22);
	KUNIT_EXPECT_EQ(test, refs_rplan_run_flags(&r), U32_MAX);
	/* value forms */
	len = rmb_record(buf, BLK, &rec);
	KUNIT_ASSERT_TRUE(test, len > 0);
	r = (struct refs_mlog_rec){ .op = 0x02, .rec = buf, .len = len,
				    .nval = 1 };
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	rec.nval = 2;
	len = rmb_record(buf, BLK, &rec);
	r.len = len;
	r.nval = 2;
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), -EINVAL);
	rec = (struct rmb_rec){ 0x03, 0x3, 0, 0, NULL, 0, tail_ok, 3 };
	len = rmb_record(buf, BLK, &rec);
	r = (struct refs_mlog_rec){ .op = 0x03, .rec = buf, .len = len,
				    .nval = 3 };
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), 0);
	rec.val = tail_bad;
	len = rmb_record(buf, BLK, &rec);
	r.len = len;
	KUNIT_EXPECT_EQ(test, refs_rplan_value_form(&r), -EINVAL);
	/* every ledger row names its fact */
	for (i = 0; i < REFS_RLED_COUNT; i++)
		KUNIT_EXPECT_NOT_NULL(test, refs_rledger[i].fact);
	KUNIT_EXPECT_EQ(test, refs_rledger[REFS_RLED_HANDLER].conf,
			REFS_RCONF_V);
	KUNIT_EXPECT_EQ(test, refs_rledger[REFS_RLED_UPDOFF].conf,
			REFS_RCONF_D);
	KUNIT_EXPECT_EQ(test, refs_rledger[REFS_RLED_CLONE].conf,
			REFS_RCONF_D);
}

static struct kunit_case refs_mlog_test_cases[] = {
	KUNIT_CASE(mlog_csum),
	KUNIT_CASE(mlog_ctl_build),
	KUNIT_CASE(mlog_discard),
	KUNIT_CASE(mlog_records),
	KUNIT_CASE(mlog_scan),
	KUNIT_CASE(rplan_codes),
	KUNIT_CASE(rplan_native_forms),
	{}
};

static struct kunit_suite refs_mlog_test_suite = {
	.name = "refs_mlog",
	.test_cases = refs_mlog_test_cases,
};

kunit_test_suite(refs_mlog_test_suite);
