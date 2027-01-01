// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_replay_test.c - the log replay (spec 041) on synthetic windows:
 * mkfs.refs volumes of 3.4, 3.7 and 3.14 whose newest checkpoint is made
 * payload-less and whose log gets invented entries after the checkpoint's
 * position (fs/refs/tests/refs_mlog_build.c). R1 (the replay into the
 * overlay) is checked row by row; every refusal of FR-009 to FR-023 and
 * FR-032 is checked for its reason and for leaving the image unchanged.
 * Invented names and values only.
 */
#include <fcntl.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_vbr.h"
#include "refs_wckpt.h"
#include "refs_wdev.h"
#include "refs_wdirrow.h"
#include "refs_wgate.h"
#include "refs_wsess.h"
#include "tests/refs_mlog_build.h"

#define SIZE_2G		(2048ULL << 20)
#define DIR_ID		REFS_NS_ROOT
#define OBJ_SCHEMA	REFS_SCHEMA_OBJECT

struct rt {
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	char path[64];
	/* the volume as mkfs.refs wrote it */
	u32 cs;
	u32 ref_size;
	u64 ck_lcn;
	u64 ck_lsn;
	u64 ck_clock;
	u64 log_area;		/* byte offset of log block 0 */
	u64 blocks;
	u64 start_lsn;
	struct rmb_log lg;
	u8 dkey[16];
	u8 *payload;
	u32 plen;
	u64 lsn;		/* the next entry's LSN */
	u64 prev;
	bool clean;	/* rt_window() keeps the clean mark (F-WR-142) */
};

static void rt_init(struct kunit *test, struct rt *r, const char *ver)
{
	char err[512];
	const char *argv[24];
	struct refs_mkfs_in in;
	struct refs_volume *vol;
	struct refs_mlog log;
	struct refs_dev *d;
	enum refs_rwhy why;
	u64 det;
	int fd, n = 0;

	memset(r, 0, sizeof(*r));
	snprintf(r->path, sizeof(r->path), "/tmp/replay-test-XXXXXX");
	fd = mkstemp(r->path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(r->path);
	argv[n++] = "mkfs.refs";
	argv[n++] = "-V";
	argv[n++] = ver;
	argv[n++] = "--size";
	argv[n++] = "2147483648";
	argv[n++] = "--seed";
	argv[n++] = "41";
	argv[n++] = "--time";
	argv[n++] = "133000000000000000";
	argv[n++] = "-q";
	argv[n++] = r->path;
	argv[n] = NULL;
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(n, (char *const *)argv,
						   &r->o, err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&r->o, NULL, &r->t, err,
						  sizeof(err)), 0);
	in.minor = r->o.minor;
	in.target_bytes = r->t.bytes;
	in.cluster_size = r->o.cluster_size;
	in.sector_size = r->t.sector_size;
	in.min_containers = r->o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &r->l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&r->o, &r->t, &r->l, err,
					      sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, NULL, &vol), 0);
	r->cs = vol->vbr.cluster_size;
	r->ref_size = vol->ck.ref_size;
	r->ck_lcn = vol->ck.lcn;
	r->ck_lsn = vol->ck.log_lsn;
	r->ck_clock = vol->ck.clock;
	KUNIT_ASSERT_EQ(test, refs_mlog_open(vol, &log, &why, &det), 0);
	r->log_area = log.area_lcn * r->cs;
	r->blocks = log.blocks;
	r->start_lsn = log.start_lsn;
	rmb_log_from(&r->lg, &log);
	refs_mlog_close(&log);
	refs_volume_close(vol);
	refs_dev_put(d);
	rmb_obj_key(r->dkey, DIR_ID);
	r->payload = calloc(1, REFS_MLOG_BLOCK);
	KUNIT_ASSERT_NOT_NULL(test, r->payload);
	r->lsn = r->ck_lsn;
	r->prev = r->ck_lsn - 1;
}

static void rt_free(struct rt *r)
{
	free(r->payload);
	refs_mkfs_layout_free(&r->l);
	unlink(r->path);
}

static void pwrite_all(struct kunit *test, const char *path, u64 off,
		       const void *buf, size_t len)
{
	int fd = open(path, O_RDWR);

	KUNIT_ASSERT_TRUE(test, fd >= 0);
	KUNIT_ASSERT_EQ(test, (long)pwrite(fd, buf, len, (off_t)off), (long)len);
	close(fd);
}

static void pread_all(struct kunit *test, const char *path, u64 off,
		      void *buf, size_t len)
{
	int fd = open(path, O_RDONLY);

	KUNIT_ASSERT_TRUE(test, fd >= 0);
	KUNIT_ASSERT_EQ(test, (long)pread(fd, buf, len, (off_t)off), (long)len);
	close(fd);
}

/* the newest checkpoint without its payload: not shut down cleanly */
static void rt_unclean(struct kunit *test, struct rt *r)
{
	u8 *b = calloc(1, r->cs);
	u32 ref_off;
	int type;

	KUNIT_ASSERT_NOT_NULL(test, b);
	pread_all(test, r->path, r->ck_lcn * r->cs, b, r->cs);
	refs_put_le32(b + REFS_CKPT_PAYLOAD_OFF, 0);
	refs_put_le32(b + REFS_CKPT_PAYLOAD_LEN, 0);
	ref_off = refs_le32(b + REFS_CKPT_SELF_REF_OFF);
	type = refs_wr_self_csum_type(r->cs);
	KUNIT_ASSERT_TRUE(test, type >= 0);
	KUNIT_ASSERT_EQ(test, refs_self_csum_seal(b, r->cs, ref_off,
						  r->ref_size, r->ck_lcn, type),
			0);
	pwrite_all(test, r->path, r->ck_lcn * r->cs, b, r->cs);
	free(b);
}

/* append the batch of @recs to the entry being built */
static void rt_batch(struct kunit *test, struct rt *r,
		     const struct rmb_rec *recs, u32 n)
{
	int len = rmb_batch(r->payload + r->plen,
			    REFS_MLOG_BLOCK - 0x78 - 0x40 - r->plen, recs, n);

	KUNIT_ASSERT_TRUE(test, len > 0);
	r->plen += len;
}

/* write the entry being built at the next LSN */
static void rt_entry(struct kunit *test, struct rt *r)
{
	u8 blk[REFS_MLOG_BLOCK];

	KUNIT_ASSERT_EQ(test, rmb_entry(blk, &r->lg, r->lsn, r->prev,
					r->payload, r->plen), 0);
	pwrite_all(test, r->path, r->log_area + (u32)r->lsn * 4096ULL, blk,
		   sizeof(blk));
	r->prev = r->lsn;
	r->lsn++;
	r->plen = 0;
	memset(r->payload, 0, REFS_MLOG_BLOCK);
}

/* both control blocks: the u64 at @off of the control area set to @val */
static void rt_ctl_set(struct kunit *test, struct rt *r, u32 off, u64 val)
{
	struct refs_volume *vol;
	struct refs_mlog log;
	struct refs_dev *raw;
	enum refs_rwhy why;
	u8 *blk = calloc(1, REFS_MLOG_BLOCK);
	u64 det, at[2];
	int b;

	KUNIT_ASSERT_NOT_NULL(test, blk);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_mlog_open(vol, &log, &why, &det), 0);
	at[0] = log.ctl_lcn[0] * r->cs;
	at[1] = log.ctl_lcn[1] * r->cs;
	refs_mlog_close(&log);
	refs_volume_close(vol);
	refs_dev_put(raw);
	for (b = 0; b < 2; b++) {
		u32 area;

		pread_all(test, r->path, at[b], blk, REFS_MLOG_BLOCK);
		area = 0x78 + refs_le32(blk + 0x78 + 0x28);
		refs_put_le64(blk + area + off, val);
		refs_put_le64(blk + 0x80, refs_mlog_csum(blk, REFS_MLOG_BLOCK));
		pwrite_all(test, r->path, at[b], blk, REFS_MLOG_BLOCK);
	}
	free(blk);
}

static int prep(struct rt *r, enum refs_replay_mode mode, unsigned int flags,
		struct refs_replay *out, struct refs_dev **dev)
{
	int ret = refs_filedev_open(r->path, dev);

	if (ret)
		return ret;
	return refs_replay_prepare(*dev, NULL, mode, flags, out);
}

static void name_key(u8 *k, u16 *len, const char *ascii)
{
	u8 name[64];
	u16 i, n = (u16)strlen(ascii);

	for (i = 0; i < n; i++) {
		name[2 * i] = (u8)ascii[i];
		name[2 * i + 1] = 0;
	}
	refs_wdir_name_key(REFS_WDIR_SUB_RECORD, name, n, k, len);
}

struct found {
	u8 val[4096];
	u32 len;
	u16 flags;
	bool ok;
};

static int found_cb(void *ctx, const struct refs_row *row)
{
	struct found *f = ctx;

	if (row->val_len <= sizeof(f->val)) {
		memcpy(f->val, row->val, row->val_len);
		f->len = row->val_len;
		f->flags = row->flags;
		f->ok = true;
	}
	return REFS_ITER_STOP;
}

/* a row of directory DIR_ID as @dev shows it */
static int dir_row(struct kunit *test, struct refs_dev *dev, const u8 *key,
		   u16 klen, struct found *f, u64 *clock, u64 *lsn)
{
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct refs_object o;
	struct refs_tree t = {};
	int ret;

	memset(f, 0, sizeof(*f));
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, DIR_ID, &o), 0);
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &o.root;
	t.table_id = DIR_ID;
	t.cmp = refs_ns_key_cmp;
	t.cmp_ctx = ns->upcase;
	ret = refs_tree_lookup(&t, key, klen, found_cb, f, NULL);
	if (clock)
		*clock = vol->ck.clock;
	if (lsn)
		*lsn = vol->ck.log_lsn;
	refs_ns_close(ns);
	refs_volume_close(vol);
	return ret == -ENOENT ? 0 : ret;
}

static const char *const vers[] = { "3.4", "3.7", "3.14" };

/*
 * T016: insert, insert with a zero tail and row flags 0x4 (stored AND 0x3,
 * G-28), update at an offset (value 2), update with a shorter value at
 * offset 0 (in place, the row keeps its length; F-LOG-019 fifth pass, D),
 * delete
 */
static void replay_rows(struct kunit *test)
{
	u8 k1[REFS_WDIR_NAME_KEY_MAX], k2[REFS_WDIR_NAME_KEY_MAX];
	u8 v1[16], v2[16], v3[16], tail[4], rf4[2] = { 4 };
	u16 l1, l2;
	size_t i;

	memset(v1, 0x11, sizeof(v1));
	memset(v2, 0x22, sizeof(v2));
	memset(v3, 0x33, sizeof(v3));
	refs_put_le32(tail, 8);
	name_key(k1, &l1, "alpha.txt");
	name_key(k2, &l2, "beta.txt");
	for (i = 0; i < ARRAY_SIZE(vers); i++) {
		struct rt *r = calloc(1, sizeof(*r));
		struct rmb_elt dir = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY,
				       NULL, 16 };
		struct rmb_val ins1[] = { { k1, l1 }, { v1, 16 } };
		struct rmb_val ins2[] = { { k2, l2 }, { v2, 16 }, { tail, 4 },
					  { rf4, 2 } };
		struct rmb_val upd[] = { { k2, l2 }, { v3, 16 }, { tail, 4 } };
		struct rmb_val upd0[] = { { k2, l2 }, { v1, 8 } };
		struct rmb_val del[] = { { k1, l1 } };
		struct rmb_rec tx1[] = {
			{ 0x00, 0x1, 1, 1, &dir, 1, NULL, 0 },
			{ 0x01, 0x0, 1, 1, NULL, 0, ins1, 2 },
			{ 0x01, 0x0, 1, 1, &dir, 1, ins2, 4 },
			{ 0x03, 0x0, 1, 1, &dir, 1, upd, 3 },
			{ 0x03, 0x2, 1, 1, &dir, 1, upd0, 2 },
		};
		struct rmb_rec tx2[] = {
			{ 0x02, 0x3, 1, 1, &dir, 1, del, 1 },
		};
		struct refs_replay res;
		struct refs_dev *dev, *raw;
		struct found f;
		u64 clock, lsn, disc;

		KUNIT_ASSERT_NOT_NULL(test, r);
		rt_init(test, r, vers[i]);
		dir.key = r->dkey;
		rt_unclean(test, r);
		rt_batch(test, r, tx1, ARRAY_SIZE(tx1));
		rt_entry(test, r);
		rt_batch(test, r, tx2, ARRAY_SIZE(tx2));
		rt_entry(test, r);
		/* 0x03 with value 2 is H: without unverified=replay it refuses */
		KUNIT_EXPECT_EQ(test, prep(r, REFS_REPLAY_MEMORY, 0, &res, &dev),
				-EROFS);
		KUNIT_EXPECT_EQ(test, res.why, REFS_RWHY_UNVERIFIED);
		refs_dev_put(dev);
		KUNIT_ASSERT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
					   REFS_REPLAY_UNVERIFIED |
					   REFS_REPLAY_OWN_BASE, &res, &raw), 0);
		KUNIT_ASSERT_NOT_NULL(test, res.dev);
		KUNIT_EXPECT_EQ(test, res.entries, 2);
		KUNIT_EXPECT_EQ(test, res.applied, 2);
		KUNIT_EXPECT_EQ(test, res.skipped, 0);
		KUNIT_EXPECT_EQ(test, res.first_lsn, r->ck_lsn);
		/* the discard checkpoint: clock + 1, (wrap + 1, start block) */
		disc = (((r->start_lsn >> 32) + 1) << 32) | (u32)r->start_lsn;
		KUNIT_EXPECT_EQ(test, res.discard, disc);
		KUNIT_EXPECT_EQ(test, dir_row(test, res.dev, k1, l1, &f, &clock,
					      &lsn), 0);
		KUNIT_EXPECT_FALSE(test, f.ok);
		KUNIT_EXPECT_EQ(test, clock, r->ck_clock + 1);
		KUNIT_EXPECT_EQ(test, lsn, disc);
		KUNIT_EXPECT_EQ(test, dir_row(test, res.dev, k2, l2, &f, NULL,
					      NULL), 0);
		KUNIT_EXPECT_TRUE(test, f.ok);
		KUNIT_EXPECT_EQ(test, f.len, 24);
		KUNIT_EXPECT_EQ(test, f.flags, 0);
		KUNIT_EXPECT_MEMEQ(test, f.val, v1, 8);
		KUNIT_EXPECT_MEMEQ(test, f.val + 8, v3, 16);
		refs_dev_put(res.dev);
		/* the image itself: unchanged (the newest checkpoint, no rows) */
		KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &dev), 0);
		KUNIT_EXPECT_EQ(test, dir_row(test, dev, k2, l2, &f, &clock,
					      NULL), 0);
		KUNIT_EXPECT_FALSE(test, f.ok);
		KUNIT_EXPECT_EQ(test, clock, r->ck_clock);
		refs_dev_put(dev);
		rt_free(r);
		free(r);
	}
}

/*
 * 0x03 without an offset and a value 1 shorter than the row (F-LOG-019
 * fifth pass, D): refused without unverified=replay; with it, written in
 * place over the first bytes, the row keeps its length
 */
static void replay_update_short(struct kunit *test)
{
	struct rt *r = calloc(1, sizeof(*r));
	u8 k1[REFS_WDIR_NAME_KEY_MAX], v1[16], v2[8];
	u16 l1;
	struct rmb_elt dir = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_val ins[] = { { k1, 0 }, { v1, 16 } };
	struct rmb_val upd[] = { { k1, 0 }, { v2, 8 } };
	struct rmb_rec tx[] = {
		{ 0x01, 0x1, 1, 1, &dir, 1, ins, 2 },
		{ 0x03, 0x2, 1, 1, &dir, 1, upd, 2 },
	};
	struct refs_replay res;
	struct refs_dev *raw;
	struct found f;

	KUNIT_ASSERT_NOT_NULL(test, r);
	memset(v1, 0x44, sizeof(v1));
	memset(v2, 0x55, sizeof(v2));
	name_key(k1, &l1, "delta.bin");
	ins[0].len = l1;
	upd[0].len = l1;
	rt_init(test, r, "3.14");
	dir.key = r->dkey;
	rt_unclean(test, r);
	rt_batch(test, r, tx, ARRAY_SIZE(tx));
	rt_entry(test, r);
	KUNIT_EXPECT_EQ(test, prep(r, REFS_REPLAY_MEMORY, 0, &res, &raw),
			-EROFS);
	KUNIT_EXPECT_EQ(test, res.why, REFS_RWHY_UNVERIFIED);
	KUNIT_EXPECT_NULL(test, res.dev);
	refs_dev_put(raw);
	KUNIT_ASSERT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
				   REFS_REPLAY_UNVERIFIED | REFS_REPLAY_OWN_BASE,
				   &res, &raw), 0);
	KUNIT_ASSERT_NOT_NULL(test, res.dev);
	KUNIT_EXPECT_EQ(test, dir_row(test, res.dev, k1, l1, &f, NULL, NULL),
			0);
	KUNIT_EXPECT_TRUE(test, f.ok);
	KUNIT_EXPECT_EQ(test, f.len, 16);
	KUNIT_EXPECT_MEMEQ(test, f.val, v2, 8);
	KUNIT_EXPECT_MEMEQ(test, f.val + 8, v1 + 8, 8);
	refs_dev_put(res.dev);
	rt_free(r);
	free(r);
}

/* FR-038: an unclean volume with an empty window replays to clock + 1 */
static void replay_empty(struct kunit *test)
{
	struct rt *r = calloc(1, sizeof(*r));
	struct refs_replay res;
	struct refs_dev *raw;
	struct refs_volume *vol;

	KUNIT_ASSERT_NOT_NULL(test, r);
	rt_init(test, r, "3.14");
	/* a clean volume needs no replay (FR-001) */
	KUNIT_ASSERT_EQ(test, prep(r, REFS_REPLAY_MEMORY, 0, &res, &raw), 0);
	KUNIT_EXPECT_NULL(test, res.dev);
	refs_dev_put(raw);
	rt_unclean(test, r);
	KUNIT_ASSERT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
				   REFS_REPLAY_UNVERIFIED | REFS_REPLAY_OWN_BASE,
				   &res, &raw), 0);
	KUNIT_ASSERT_NOT_NULL(test, res.dev);
	KUNIT_EXPECT_EQ(test, res.entries, 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(res.dev, NULL, &vol), 0);
	KUNIT_EXPECT_EQ(test, vol->ck.clock, r->ck_clock + 1);
	KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
	refs_volume_close(vol);
	refs_dev_put(res.dev);
	rt_free(r);
	free(r);
}

struct refusal {
	const char *name;
	enum refs_rwhy why;
	struct rmb_rec rec[3];
	u32 n;
	bool second_entry;	/* the same records again in a second entry */
};

/* T039, SC-006: one window per refusal; each leaves the image as it was */
static void replay_refusals(struct kunit *test)
{
	u8 k1[REFS_WDIR_NAME_KEY_MAX], v1[16], okey[16], badkey[16];
	u16 l1;
	struct rmb_elt dir = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_elt obj100 = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_elt nobj = { OBJ_SCHEMA, REFS_SCHEMA_STREAM_200, NULL, 16 };
	struct rmb_val ins[] = { { k1, 0 }, { v1, 16 } };
	struct rmb_val del[] = { { k1, 0 } };
	struct rmb_val two[] = { { k1, 0 }, { v1, 16 } };
	struct rmb_val one[] = { { v1, 8 } };
	u8 off4[4] = { 4 };
	struct rmb_val updl[] = { { k1, 0 }, { v1, 16 }, { off4, 4 } };
	u8 run[12] = { 0x40 }, fl10[4] = { 0x10 }, pos[8] = {}, alg3[8] = { 3 };
	u8 rf2[2] = { 2 }, u64z[8] = {}, nz4[4] = { 1 }, sf[2] = { 0x8 };
	u8 cpath[48] = {};
	struct rmb_val alloc[] = { { run, 12 }, { fl10, 4 }, { pos, 8 } };
	struct rmb_val intg[] = { { alg3, 8 } };
	struct rmb_val insf[] = { { k1, 0 }, { v1, 16 }, { u64z, 4 }, { rf2, 2 } };
	struct rmb_val clone[] = { { cpath, sizeof(cpath) }, { u64z, 8 },
				   { u64z, 8 }, { run, 8 }, { nz4, 4 } };
	struct rmb_val sum[] = { { u64z, 0 }, { u64z, 0 }, { u64z, 0 },
				 { sf, 2 }, { u64z, 2 } };
	struct refusal cases[] = {
		{ "flags", REFS_RWHY_FLAGS,
		  { { 0x01, 0x8003, 1, 1, &dir, 1, ins, 2 } }, 1, false },
		{ "flags not on a first record", REFS_RWHY_FLAGS,
		  { { 0x00, 0x1, 1, 1, &dir, 1, NULL, 0 },
		    { 0x00, 0x2002, 1, 1, &dir, 1, NULL, 0 } }, 2, false },
		{ "0x04 on a paged root", REFS_RWHY_TABLE,
		  { { 0x04, 0x3, 1, 1, &dir, 1, one, 1 } }, 1, false },
		{ "0x06 value 1 not 0, 0x20, 0x40 (G-22)", REFS_RWHY_FORM_GAP,
		  { { 0x06, 0x3, 1, 1, &dir, 1, alloc, 3 } }, 1, false },
		{ "0x0D algorithm 3", REFS_RWHY_VALUES,
		  { { 0x0D, 0x3, 1, 1, &dir, 1, intg, 1 } }, 1, false },
		{ "0x01 row flags 0x2, never logged (G-28)", REFS_RWHY_FORM_GAP,
		  { { 0x01, 0x3, 1, 1, &dir, 1, insf, 4 } }, 1, false },
		{ "0x0A value 4 not 0 (G-26: H meanings)", REFS_RWHY_FORM_GAP,
		  { { 0x0A, 0x3, 1, 1, &dir, 1, clone, 5 } }, 1, false },
		{ "0x1F flag 0x8 (G-23)", REFS_RWHY_FORM_GAP,
		  { { 0x1F, 0x3, 1, 1, &dir, 1, sum, 5 } }, 1, false },
		{ "select 0x12", REFS_RWHY_OP_SELECT,
		  { { 0x12, 0x3, 1, 1, &dir, 1, one, 1 } }, 1, false },
		{ "error 0x17", REFS_RWHY_OP_ERROR,
		  { { 0x17, 0x3, 1, 1, &dir, 1, NULL, 0 } }, 1, false },
		{ "unseen 0x13", REFS_RWHY_OP_UNSEEN,
		  { { 0x13, 0x3, 1, 1, &dir, 1, NULL, 0 } }, 1, false },
		{ "seen without rule 0x0C", REFS_RWHY_OP_GAP,
		  { { 0x0C, 0x3, 1, 1, &dir, 1, NULL, 0 } }, 1, false },
		{ "nested", REFS_RWHY_NESTED,
		  { { 0x00, 0x1, 1, 1, &dir, 1, NULL, 0 },
		    { 0x00, 0x1, 1, 1, &dir, 1, NULL, 0 },
		    { 0x00, 0x2, 1, 1, &dir, 1, NULL, 0 } }, 3, false },
		{ "no path", REFS_RWHY_NO_PATH,
		  { { 0x01, 0x3, 1, 1, NULL, 0, ins, 2 } }, 1, false },
		{ "object 0x100", REFS_RWHY_OBJ_100,
		  { { 0x00, 0x3, 1, 1, &obj100, 1, NULL, 0 } }, 1, false },
		{ "values", REFS_RWHY_VALUES,
		  { { 0x02, 0x3, 1, 1, &dir, 1, two, 2 } }, 1, false },
		{ "delete missing", REFS_RWHY_APPLY,
		  { { 0x02, 0x3, 1, 1, &dir, 1, del, 1 } }, 1, false },
		{ "0x03 past the row's end", REFS_RWHY_APPLY,
		  { { 0x01, 0x1, 1, 1, &dir, 1, ins, 2 },
		    { 0x03, 0x2, 1, 1, &dir, 1, updl, 3 } }, 2, false },
		{ "insert present", REFS_RWHY_APPLY,
		  { { 0x01, 0x3, 1, 1, &dir, 1, ins, 2 } }, 1, true },
		{ "create of a table not a folder", REFS_RWHY_TABLE,
		  { { 0x00, 0x3, 1, 1, &nobj, 1, NULL, 0 } }, 1, false },
		{ "outside a transaction", REFS_RWHY_OUTSIDE,
		  { { 0x00, 0x3, 1, 1, &dir, 1, NULL, 0 },
		    { 0x00, 0x0, 1, 1, &dir, 1, NULL, 0 } }, 2, false },
	};
	size_t i;

	memset(v1, 0x5a, sizeof(v1));
	name_key(k1, &l1, "gamma.dat");
	ins[0].len = l1;
	del[0].len = l1;
	two[0].len = l1;
	insf[0].len = l1;
	updl[0].len = l1;
	/* 0x0A's source: one element in the embedded form (F-LOG-019 G-10) */
	refs_put_le32(cpath, 1);
	refs_put_le32(cpath + 4, 8);
	refs_put_le32(cpath + 8, 16);
	refs_put_le32(cpath + 12, 28);
	refs_put_le32(cpath + 16, OBJ_SCHEMA);
	refs_put_le32(cpath + 20, REFS_SCHEMA_DIRECTORY);
	rmb_obj_key(cpath + 28, 0x7001);
	rmb_obj_key(okey, 0x100);
	rmb_obj_key(badkey, 0x7777);
	obj100.key = okey;
	nobj.key = badkey;
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct rt *r = calloc(1, sizeof(*r));
		struct refs_replay res;
		struct refs_dev *raw;
		u8 before[64], after[64];

		KUNIT_ASSERT_NOT_NULL(test, r);
		rt_init(test, r, "3.14");
		dir.key = r->dkey;
		rt_unclean(test, r);
		rt_batch(test, r, cases[i].rec, cases[i].n);
		rt_entry(test, r);
		if (cases[i].second_entry) {
			rt_batch(test, r, cases[i].rec, cases[i].n);
			rt_entry(test, r);
		}
		pread_all(test, r->path, r->ck_lcn * r->cs, before,
			  sizeof(before));
		KUNIT_EXPECT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
					   REFS_REPLAY_UNVERIFIED, &res, &raw),
				-EROFS);
		KUNIT_EXPECT_EQ_MSG(test, res.why, cases[i].why, "%s: %s",
				    cases[i].name, res.msg);
		KUNIT_EXPECT_NULL(test, res.dev);
		refs_dev_put(raw);
		pread_all(test, r->path, r->ck_lcn * r->cs, after,
			  sizeof(after));
		KUNIT_EXPECT_MEMEQ(test, before, after, sizeof(before));
		rt_free(r);
		free(r);
	}
}

/* The analysis of one entry of @n records on a 3.14 volume */
static void plan_of(struct kunit *test, struct rt *r, const struct rmb_rec *recs,
		    u32 n, unsigned int flags, struct refs_rplan *p)
{
	struct refs_volume *vol;
	struct refs_dev *raw;

	rt_unclean(test, r);
	rt_batch(test, r, recs, n);
	rt_entry(test, r);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_rplan_build(vol, flags, p), 0);
	refs_volume_close(vol);
	refs_dev_put(raw);
}

/*
 * The analysis' rules of Q-115's answers: an object deleted by an 0x0F of
 * a one-element path is that path's object, not the transaction's first
 * (G-24: the parent's later transactions stay applied); 0x06 value 1 =
 * 0x20 maps no data and names no clusters to hold (G-22); the D and H
 * forms of 0x0D, 0x1F and 0x0A need unverified=replay (G-23, 0x0A)
 */
static void replay_plan_rules(struct kunit *test)
{
	u8 ckey[16], k[REFS_WDIR_NAME_KEY_MAX], v[16], pid[16] = {};
	u8 run[12] = {}, f20[4] = { 0x20 }, pos[8] = {}, alg1[8] = { 1 };
	u8 z8[8] = {}, one[8] = { 1 }, sf4[2] = { 0x4 }, z2[2] = {};
	u8 cpath[48] = {};
	u16 kl;
	struct rmb_elt root = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_elt child = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, ckey, 16 };
	struct rmb_val upd[] = { { k, 0 }, { v, 16 } };
	struct rmb_val del[] = { { pid, 16 } };
	struct rmb_val nod[] = { { run, 12 }, { f20, 4 }, { pos, 8 } };
	struct rmb_val intg[] = { { alg1, 8 } };
	struct rmb_val sum[] = { { z8, 0 }, { z8, 0 }, { z8, 0 }, { sf4, 2 },
				 { z2, 2 } };
	struct rmb_val clone[] = { { cpath, sizeof(cpath) }, { one, 8 },
				   { z8, 8 }, { one, 8 } };
	struct {
		struct rmb_rec rec;
		u32 led;
	} gated[] = {
		{ { 0x0D, 0x3, 1, 1, &root, 1, intg, 1 }, REFS_RLED_INTEG },
		{ { 0x1F, 0x3, 1, 1, &root, 1, sum, 5 }, REFS_RLED_SFLAGS },
		{ { 0x0A, 0x3, 1, 1, &root, 1, clone, 4 }, REFS_RLED_CLONE },
	};
	struct refs_rplan *p = calloc(1, sizeof(*p));
	struct rt *r = calloc(1, sizeof(*r));
	size_t i;

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_NOT_NULL(test, r);
	name_key(k, &kl, "delta.txt");
	upd[0].len = kl;
	memset(v, 0x3c, sizeof(v));
	rmb_obj_key(ckey, 0x7001);
	refs_put_le64(pid + 8, DIR_ID);
	refs_put_le64(run, 5);
	refs_put_le32(run + 8, 3);
	refs_put_le64(pos, 5);
	refs_put_le32(cpath, 1);
	refs_put_le32(cpath + 4, 8);
	refs_put_le32(cpath + 8, 16);
	refs_put_le32(cpath + 12, 28);
	refs_put_le32(cpath + 16, OBJ_SCHEMA);
	refs_put_le32(cpath + 20, REFS_SCHEMA_DIRECTORY);
	rmb_obj_key(cpath + 28, 0x7001);

	/* a folder made and deleted; the parent's next transaction applies */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	{
		struct rmb_rec recs[] = {
			{ 0x00, 0x3, 1, 1, &child, 1, NULL, 0 },
			{ 0x03, 0x1, 1, 1, &root, 1, upd, 2 },
			{ 0x02, 0x0, 1, 1, &child, 1, upd, 1 },
			{ 0x0F, 0x2, 1, 1, NULL, 0, del, 1 },
			{ 0x00, 0x3, 1, 1, &root, 1, NULL, 0 },
			{ 0x00, 0x3, 1, 1, &child, 1, NULL, 0 },
		};

		plan_of(test, r, recs, ARRAY_SIZE(recs), REFS_REPLAY_UNVERIFIED,
			p);
		KUNIT_ASSERT_EQ(test, p->ntx, 4);
		KUNIT_EXPECT_EQ(test, p->tx[0].fate, REFS_RTX_APPLY);
		KUNIT_EXPECT_EQ(test, p->tx[1].fate, REFS_RTX_APPLY);
		KUNIT_EXPECT_EQ(test, p->tx[2].fate, REFS_RTX_APPLY);
		/* the folder is gone: a later create of it applies again */
		KUNIT_EXPECT_EQ(test, p->tx[3].fate, REFS_RTX_APPLY);
		KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_OK);
		refs_rplan_free(p);
	}
	rt_free(r);

	/* 0x06 with value 1 = 0x20: accepted, nothing held */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	{
		struct rmb_rec rec = { 0x06, 0x3, 1, 1, &root, 1, nod, 3 };

		plan_of(test, r, &rec, 1, 0, p);
		KUNIT_EXPECT_EQ_MSG(test, p->why, REFS_RWHY_OK, "%s", p->text);
		KUNIT_EXPECT_EQ(test, p->nhold, 0);
		KUNIT_EXPECT_EQ(test, p->applied, 1);
		refs_rplan_free(p);
	}
	rt_free(r);

	/* the D and H forms: refused without unverified=replay, for that row */
	for (i = 0; i < ARRAY_SIZE(gated); i++) {
		rt_init(test, r, "3.14");
		root.key = r->dkey;
		plan_of(test, r, &gated[i].rec, 1, 0, p);
		KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_UNVERIFIED);
		KUNIT_EXPECT_TRUE(test, p->need_unverified &
					(1U << gated[i].led));
		refs_rplan_free(p);
		rt_free(r);
	}
	free(r);
	free(p);
}

/* both boot sectors' flags word, with their checksums (F-VBR-013) */
static void rt_vbr_flags(struct kunit *test, struct rt *r, u32 flags)
{
	u8 b[REFS_VBR_SECTOR_SIZE];
	u64 at[2] = { 0, 0 };
	int i;

	pread_all(test, r->path, 0, b, sizeof(b));
	at[1] = (refs_le64(b + REFS_VBR_SECTORS_OFF) - 1) * REFS_VBR_SECTOR_SIZE;
	for (i = 0; i < 2; i++) {
		u16 len;

		pread_all(test, r->path, at[i], b, sizeof(b));
		len = refs_le16(b + REFS_VBR_LEN_OFF);
		refs_put_le32(b + REFS_VBR_FLAGS_OFF, flags);
		refs_put_le16(b + REFS_VBR_CSUM_OFF, refs_vbr_checksum(b, len));
		pwrite_all(test, r->path, at[i], b, sizeof(b));
	}
}

/* the newest checkpoint's flags (+0x78); rt_unclean() seals it */
static void rt_ck_flags(struct kunit *test, struct rt *r, u32 flags)
{
	u8 f[4];

	refs_put_le32(f, flags);
	pwrite_all(test, r->path, r->ck_lcn * r->cs + REFS_CKPT_FLAGS_OFF, f,
		   sizeof(f));
}

/*
 * FR-021, G-16: a 3.4 volume Server 2025 upgraded to 3.14 (boot sector
 * flags 0x06, checkpoint flags 0x2602) is replayed when its records name
 * the new forms (F-LOG-019 third pass); a record naming an older table
 * form refuses, in its path or in 0x0A's source path; the other upgraded
 * forms (3.7 to 3.14: 0x26; 3.4 to 3.7: 0x06 on 3.7) stay refused
 */
static void replay_upgraded(struct kunit *test)
{
	u8 k[REFS_WDIR_NAME_KEY_MAX], v[16], one[8] = { 1 }, z8[8] = {};
	u8 cpath[48] = {};
	u16 kl;
	struct rmb_elt root = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_elt old[2] = {
		{ OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 },
		{ REFS_SCHEMA_DIRECTORY, REFS_SCHEMA_FILE_34, NULL, 0 },
	};
	struct rmb_val ins[] = { { k, 0 }, { v, 16 } };
	struct rmb_val clone[] = { { cpath, sizeof(cpath) }, { z8, 8 },
				   { z8, 8 }, { one, 8 } };
	struct refs_rplan *p = calloc(1, sizeof(*p));
	struct rt *r = calloc(1, sizeof(*r));
	static const struct {
		const char *ver;
		u32 vbr;
		u32 ck;
	} other[] = {
		{ "3.14", 0x26, 0x2602 },	/* 3.7 upgraded to 3.14 */
		{ "3.7", 0x06, 0x2 },		/* 3.4 upgraded to 3.7 */
	};
	size_t i;

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_NOT_NULL(test, r);
	name_key(k, &kl, "gamma.txt");
	ins[0].len = kl;
	old[1].key = k;
	old[1].klen = kl;
	memset(v, 0x5a, sizeof(v));
	refs_put_le32(cpath, 1);
	refs_put_le32(cpath + 4, 8);
	refs_put_le32(cpath + 8, 16);
	refs_put_le32(cpath + 12, 28);
	refs_put_le32(cpath + 16, OBJ_SCHEMA);
	refs_put_le32(cpath + 20, REFS_SCHEMA_DIRREC_34);
	rmb_obj_key(cpath + 28, 0x7002);

	/* the new forms: replayed, the plan marks the volume */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	rt_vbr_flags(test, r, 0x06);
	rt_ck_flags(test, r, 0x2602);
	{
		struct rmb_rec rec = { 0x01, 0x3, 1, 1, &root, 1, ins, 2 };

		plan_of(test, r, &rec, 1, 0, p);
		KUNIT_EXPECT_EQ_MSG(test, p->why, REFS_RWHY_OK, "%s", p->text);
		KUNIT_EXPECT_TRUE(test, p->upgraded);
		KUNIT_EXPECT_EQ(test, p->applied, 1);
		refs_rplan_free(p);
	}
	rt_free(r);

	/* a 3.4 record in the path: refused, the schema named */
	rt_init(test, r, "3.14");
	old[0].key = r->dkey;
	rt_vbr_flags(test, r, 0x06);
	rt_ck_flags(test, r, 0x2602);
	{
		struct rmb_rec rec = { 0x01, 0x3, 1, 1, old, 2, ins, 2 };

		plan_of(test, r, &rec, 1, 0, p);
		KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_UPG_FORM);
		KUNIT_EXPECT_EQ(test, p->detail, REFS_SCHEMA_FILE_34);
		refs_rplan_free(p);
	}
	rt_free(r);

	/* a block clone whose source path names a 3.4 directory record */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	rt_vbr_flags(test, r, 0x06);
	rt_ck_flags(test, r, 0x2602);
	{
		struct rmb_rec rec = { 0x0A, 0x3, 1, 1, &root, 1, clone, 4 };

		plan_of(test, r, &rec, 1, REFS_REPLAY_UNVERIFIED, p);
		KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_UPG_FORM);
		KUNIT_EXPECT_EQ(test, p->detail, REFS_SCHEMA_DIRREC_34);
		refs_rplan_free(p);
	}
	rt_free(r);

	/* the upgraded forms no fact covers */
	for (i = 0; i < ARRAY_SIZE(other); i++) {
		struct rmb_rec rec = { 0x01, 0x3, 1, 1, &root, 1, ins, 2 };

		rt_init(test, r, other[i].ver);
		root.key = r->dkey;
		rt_vbr_flags(test, r, other[i].vbr);
		rt_ck_flags(test, r, other[i].ck);
		plan_of(test, r, &rec, 1, 0, p);
		KUNIT_EXPECT_EQ_MSG(test, p->why, REFS_RWHY_UPGRADED, "%s",
				    other[i].ver);
		KUNIT_EXPECT_FALSE(test, p->upgraded);
		refs_rplan_free(p);
		rt_free(r);
	}
	free(r);
	free(p);
}

/*
 * FR-021, W-9: 3.1, 3.2 and 3.3 in their own forms (VBR flags 0x0A, 0x0A,
 * 0x06; checkpoint flags 0, 0x2, 0x2) replay as 3.4 does (F-LOG-019
 * seventh pass); a first record's flag bit is 0x1000 as on 3.4 (F-LOG-019
 * "Other answers"), 0x2000 only on the pair of replay_pair_2000(); another
 * boot sector form refuses
 */
static void replay_old_versions(struct kunit *test)
{
	u8 k[REFS_WDIR_NAME_KEY_MAX], v[16];
	u16 kl;
	struct rmb_elt root = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_val ins[] = { { k, 0 }, { v, 16 } };
	struct refs_rplan *p = calloc(1, sizeof(*p));
	struct rt *r = calloc(1, sizeof(*r));
	static const char *const olds[] = { "3.1", "3.2", "3.3" };
	static const struct {
		u32 flags;
		enum refs_rwhy why;
	} fl[] = {
		{ 0x1003, REFS_RWHY_OK },
		{ 0x1007, REFS_RWHY_OK },
		{ 0x2003, REFS_RWHY_FLAGS },
		{ 0x2007, REFS_RWHY_FLAGS },
		{ 0x3003, REFS_RWHY_FLAGS },
		{ 0x8003, REFS_RWHY_FLAGS },
	};
	size_t i;

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_NOT_NULL(test, r);
	name_key(k, &kl, "delta.txt");
	ins[0].len = kl;
	memset(v, 0x3c, sizeof(v));
	for (i = 0; i < ARRAY_SIZE(olds); i++) {
		struct rmb_rec rec = { 0x01, 0x3, 1, 1, &root, 1, ins, 2 };

		rt_init(test, r, olds[i]);
		root.key = r->dkey;
		plan_of(test, r, &rec, 1, 0, p);
		KUNIT_EXPECT_EQ_MSG(test, p->why, REFS_RWHY_OK, "%s: %s",
				    olds[i], p->text);
		KUNIT_EXPECT_EQ(test, p->applied, 1);
		refs_rplan_free(p);
		rt_free(r);
	}
	for (i = 0; i < ARRAY_SIZE(fl); i++) {
		struct rmb_rec rec = { 0x01, fl[i].flags, 1, 1, &root, 1, ins,
				       2 };

		rt_init(test, r, "3.3");
		root.key = r->dkey;
		plan_of(test, r, &rec, 1, 0, p);
		KUNIT_EXPECT_EQ_MSG(test, p->why, fl[i].why, "flags 0x%x",
				    fl[i].flags);
		refs_rplan_free(p);
		rt_free(r);
	}
	/* 3.3 with 3.1's boot sector flags: no form of the version */
	{
		struct rmb_rec rec = { 0x01, 0x3, 1, 1, &root, 1, ins, 2 };

		rt_init(test, r, "3.3");
		root.key = r->dkey;
		rt_vbr_flags(test, r, 0x0A);
		plan_of(test, r, &rec, 1, 0, p);
		KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_UPGRADED);
		refs_rplan_free(p);
		rt_free(r);
	}
	free(r);
	free(p);
}

/*
 * W-9 (F-LOG-019 "Other answers", V): on 3.1 to 3.4 the one transaction
 * with 0x2000 is an UpdateRow on object 0x500 (flags 0x2001) and one on
 * object 0x501 (flags 0x2), each with two values: row 0x510's 8-byte
 * key and an empty new value (RE 65c1d0c). The flag check takes exactly
 * that pair; any other shape with 0x2000 refuses with the
 * flags reason. The objects are invented and absent, so the accepted pair
 * may still stop later for another reason, never for its flags.
 */
static void replay_pair_2000(struct kunit *test)
{
	u8 k500[16], k501[16], k600[16], key[8] = { 0x10, 0x05 };
	u8 other[8] = { 0x20, 0x05 }, v8[8] = { 2 };
	struct rmb_elt e500 = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, k500, 16 };
	struct rmb_elt e501 = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, k501, 16 };
	struct rmb_elt e600 = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, k600, 16 };
	struct rmb_val u8v[] = { { key, 8 }, { v8, 0 } };
	struct rmb_val nonempty[] = { { key, 8 }, { v8, 8 } };
	struct rmb_val okey[] = { { other, 8 }, { v8, 0 } };
	static const char *const olds[] = { "3.1", "3.2", "3.3", "3.4", "3.7" };
	struct refs_rplan *p = calloc(1, sizeof(*p));
	struct rt *r = calloc(1, sizeof(*r));
	const struct {
		const char *what;
		struct rmb_rec rec[3];
		u32 n;
		bool flags;
	} cases[] = {
		{ "the pair",
		  { { 0x03, 0x2001, 1, 1, &e500, 1, u8v, 2 },
		    { 0x03, 0x2, 1, 1, &e501, 1, u8v, 2 } }, 2, false },
		{ "first record on another object",
		  { { 0x03, 0x2001, 1, 1, &e600, 1, u8v, 2 },
		    { 0x03, 0x2, 1, 1, &e501, 1, u8v, 2 } }, 2, true },
		{ "second record on another object",
		  { { 0x03, 0x2001, 1, 1, &e500, 1, u8v, 2 },
		    { 0x03, 0x2, 1, 1, &e600, 1, u8v, 2 } }, 2, true },
		{ "a non-empty new value",
		  { { 0x03, 0x2001, 1, 1, &e500, 1, nonempty, 2 },
		    { 0x03, 0x2, 1, 1, &e501, 1, u8v, 2 } }, 2, true },
		{ "a key other than row 0x510",
		  { { 0x03, 0x2001, 1, 1, &e500, 1, u8v, 2 },
		    { 0x03, 0x2, 1, 1, &e501, 1, okey, 2 } }, 2, true },
		{ "not an UpdateRow",
		  { { 0x01, 0x2001, 1, 1, &e500, 1, u8v, 2 },
		    { 0x03, 0x2, 1, 1, &e501, 1, u8v, 2 } }, 2, true },
		{ "a third record",
		  { { 0x03, 0x2001, 1, 1, &e500, 1, u8v, 2 },
		    { 0x03, 0x0, 1, 1, &e501, 1, u8v, 2 },
		    { 0x03, 0x2, 1, 1, &e501, 1, u8v, 2 } }, 3, true },
		{ "committed alone",
		  { { 0x03, 0x2003, 1, 1, &e500, 1, u8v, 2 } }, 1, true },
	};
	size_t i, j;

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_NOT_NULL(test, r);
	rmb_obj_key(k500, 0x500);
	rmb_obj_key(k501, 0x501);
	rmb_obj_key(k600, 0x600);
	for (j = 0; j < ARRAY_SIZE(olds); j++) {
		for (i = 0; i < ARRAY_SIZE(cases); i++) {
			/* 3.7 writes 0x2000 on every first record */
			bool want = j == 4 ? false : cases[i].flags;

			rt_init(test, r, olds[j]);
			plan_of(test, r, cases[i].rec, cases[i].n, 0, p);
			KUNIT_EXPECT_EQ_MSG(test, p->why == REFS_RWHY_FLAGS,
					    want, "%s, %s: %s", olds[j],
					    cases[i].what, p->text);
			refs_rplan_free(p);
			rt_free(r);
		}
	}
	free(r);
	free(p);
}

/*
 * Both log control blocks in the 0x38 form Windows 11 writes on 3.14
 * (F-LOG-004: payload offset 0x38, header form 0; the control area moves
 * to +0xB0, F-WR-036), and the entries built from now on in that form
 */
static void rt_log_38(struct kunit *test, struct rt *r)
{
	struct refs_volume *vol;
	struct refs_mlog log;
	struct refs_dev *raw;
	enum refs_rwhy why;
	u8 *blk = calloc(1, REFS_MLOG_BLOCK);
	u64 det, at[2];
	int b;

	KUNIT_ASSERT_NOT_NULL(test, blk);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_mlog_open(vol, &log, &why, &det), 0);
	KUNIT_ASSERT_EQ(test, log.poff, REFS_MLOG_POFF_314);
	at[0] = log.ctl_lcn[0] * r->cs;
	at[1] = log.ctl_lcn[1] * r->cs;
	refs_mlog_close(&log);
	refs_volume_close(vol);
	refs_dev_put(raw);
	for (b = 0; b < 2; b++) {
		pread_all(test, r->path, at[b], blk, REFS_MLOG_BLOCK);
		memmove(blk + 0x78 + REFS_MLOG_POFF_34,
			blk + 0x78 + REFS_MLOG_POFF_314, REFS_MLOG_CTL_PAYLOAD);
		memset(blk + 0x78 + REFS_MLOG_POFF_34 + REFS_MLOG_CTL_PAYLOAD, 0,
		       REFS_MLOG_POFF_314 - REFS_MLOG_POFF_34);
		refs_put_le32(blk + 0x78 + 0x28, REFS_MLOG_POFF_34);
		refs_put_le32(blk + 0x78 + 0x34, 0);
		refs_put_le64(blk + 0x80, refs_mlog_csum(blk, REFS_MLOG_BLOCK));
		pwrite_all(test, r->path, at[b], blk, REFS_MLOG_BLOCK);
	}
	r->lg.poff = REFS_MLOG_POFF_34;
	r->lg.form = 0;
	free(blk);
}

/*
 * Q-119 (a): a 0x38 log on 3.14 is replayed as Windows 11 does on a volume
 * Windows 11 formatted (checkpoint flags 0x682, F-CKPT-028) and refused,
 * naming Q-119, on a volume another writer formatted (Server 2025's flags
 * 0x2682); never classed as an upgrade. A Windows 11 volume with a 0x40
 * log and 3.14 checkpoint flags no replay was seen on are refused too.
 */
#define W11_LOG_MSG \
	"not supported yet: a log in Windows 11's 0x38 form on 3.14 (Q-119)"

static void replay_w11_log(struct kunit *test)
{
	u8 k[REFS_WDIR_NAME_KEY_MAX], v[16];
	u16 kl;
	struct rmb_elt root = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_val ins[] = { { k, 0 }, { v, 16 } };
	struct rmb_rec rec = { 0x01, 0x3, 1, 1, &root, 1, ins, 2 };
	struct refs_rplan *p = calloc(1, sizeof(*p));
	struct rt *r = calloc(1, sizeof(*r));

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_NOT_NULL(test, r);
	name_key(k, &kl, "delta.txt");
	ins[0].len = kl;
	memset(v, 0x3c, sizeof(v));

	/* Windows 11's own volume and log: replayed */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	rt_log_38(test, r);
	rt_ck_flags(test, r, 0x682);
	plan_of(test, r, &rec, 1, 0, p);
	KUNIT_EXPECT_EQ_MSG(test, p->why, REFS_RWHY_OK, "%s", p->text);
	KUNIT_EXPECT_TRUE(test, p->w11);
	KUNIT_EXPECT_FALSE(test, p->upgraded);
	KUNIT_EXPECT_EQ(test, p->log.poff, REFS_MLOG_POFF_34);
	KUNIT_EXPECT_EQ(test, p->applied, 1);
	refs_rplan_free(p);
	rt_free(r);

	/* a 0x38 log on a volume Server 2025 formatted: Q-119 named */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	rt_log_38(test, r);
	plan_of(test, r, &rec, 1, 0, p);
	KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_LOG_W11);
	refs_rplan_text(p);
	KUNIT_EXPECT_EQ(test, strcmp(p->text, W11_LOG_MSG), 0);
	refs_rplan_free(p);
	rt_free(r);

	/* Windows 11's flags with a 0x40 log: not seen */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	rt_ck_flags(test, r, 0x682);
	plan_of(test, r, &rec, 1, 0, p);
	KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_LOG_FORM);
	refs_rplan_free(p);
	rt_free(r);

	/* 3.14's own boot sector, other checkpoint flags: not an upgrade */
	rt_init(test, r, "3.14");
	root.key = r->dkey;
	rt_log_38(test, r);
	rt_ck_flags(test, r, 0x6C2);
	plan_of(test, r, &rec, 1, 0, p);
	KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_CK_FORM);
	KUNIT_EXPECT_EQ(test, p->detail, 0x6C2);
	refs_rplan_text(p);
	KUNIT_EXPECT_NOT_NULL(test, strstr(p->text, "flags 0x6c2"));
	KUNIT_EXPECT_NULL(test, strstr(p->text, "upgraded"));
	refs_rplan_free(p);
	rt_free(r);
	free(r);
	free(p);
}

/* The newest checkpoint's allocator clock (+0x68) */
static u64 rt_aclock(struct kunit *test, struct rt *r)
{
	u8 *b = calloc(1, r->cs);
	u64 ac;

	KUNIT_ASSERT_NOT_NULL(test, b);
	pread_all(test, r->path, r->ck_lcn * r->cs, b, r->cs);
	ac = refs_le64(b + REFS_WCKPT_ALLOC_CLOCK_OFF);
	free(b);
	return ac;
}

/* The analysis of the entries built so far on @r */
static void plan_built(struct kunit *test, struct rt *r, struct refs_rplan *p)
{
	struct refs_volume *vol;
	struct refs_dev *raw;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_rplan_build(vol, REFS_REPLAY_UNVERIFIED, p),
			0);
	refs_volume_close(vol);
	refs_dev_put(raw);
}

/*
 * The skip rule of F-LOG-011 ("Exact rule", G-29): an 0x12 counts only
 * with an allocator clock older than the checkpoint's, its flushed LSN is
 * its entry's plus 1 (a transaction in that entry is skipped too), it is
 * looked up before the object-table row, a creation is kept as flushed
 * LSN 0, and a transaction on an object with neither a row nor an 0x12
 * that is not a creation is skipped and decides nothing. Two counted 0x12
 * of one object with other values refuse (H). Invented objects.
 */
static void replay_skip_rule(struct kunit *test)
{
	u8 otkey[16], k1[16], k2[16], k3[16], s1[16] = {}, s2[16] = {};
	struct rmb_elt ot = { OBJ_SCHEMA, 0xE030, otkey, 16 };
	struct rmb_elt o1 = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, k1, 16 };
	struct rmb_elt o2 = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, k2, 16 };
	struct rmb_elt o3 = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, k3, 16 };
	struct rmb_val v1[] = { { s1, 16 } }, v2[] = { { s2, 16 } };
	struct refs_rplan *p = calloc(1, sizeof(*p));
	struct rt *r = calloc(1, sizeof(*r));
	static const enum refs_rtx_fate want[] = {
		REFS_RTX_SKIP_OBJTAB,	/* 0x12, the checkpoint's clock */
		REFS_RTX_APPLY,		/* creation: that 0x12 is ignored */
		REFS_RTX_APPLY,		/* later on it: flushed LSN 0 kept */
		REFS_RTX_SKIP_OBJTAB,	/* 0x12, an older clock */
		REFS_RTX_SKIP_FLUSHED,	/* creation in the 0x12's entry */
		REFS_RTX_SKIP_NOROW,	/* neither row nor 0x12 */
		REFS_RTX_APPLY,		/* creation in the next entry */
		REFS_RTX_SKIP_NOROW,	/* still nothing decided */
	};
	u64 ac, e2;
	u32 i;

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_NOT_NULL(test, r);
	rmb_obj_key(otkey, 0x2);
	rmb_obj_key(k1, 0x7001);
	rmb_obj_key(k2, 0x7002);
	rmb_obj_key(k3, 0x7003);
	refs_put_le64(s1 + 8, 0x7001);
	refs_put_le64(s2 + 8, 0x7002);
	rt_init(test, r, "3.14");
	ac = rt_aclock(test, r);
	KUNIT_ASSERT_TRUE(test, ac > 1);
	rt_unclean(test, r);
	{
		struct rmb_rec e1[] = {
			{ 0x12, 0x3, 1, ac, &ot, 1, v1, 1 },
			{ 0x00, 0x3, 1, ac, &o1, 1, NULL, 0 },
			{ 0x0F, 0x3, 1, ac, &o1, 1, NULL, 0 },
		};
		struct rmb_rec e2r[] = {
			{ 0x12, 0x3, 1, ac - 1, &ot, 1, v2, 1 },
			{ 0x00, 0x3, 1, ac, &o2, 1, NULL, 0 },
			{ 0x0F, 0x3, 1, ac, &o3, 1, NULL, 0 },
		};
		struct rmb_rec e3[] = {
			{ 0x00, 0x3, 1, ac, &o2, 1, NULL, 0 },
			{ 0x0F, 0x3, 1, ac, &o3, 1, NULL, 0 },
		};

		rt_batch(test, r, e1, ARRAY_SIZE(e1));
		rt_entry(test, r);
		e2 = r->lsn;
		rt_batch(test, r, e2r, ARRAY_SIZE(e2r));
		rt_entry(test, r);
		rt_batch(test, r, e3, ARRAY_SIZE(e3));
		rt_entry(test, r);
	}
	plan_built(test, r, p);
	KUNIT_EXPECT_EQ_MSG(test, p->why, REFS_RWHY_OK, "%s", p->text);
	KUNIT_ASSERT_EQ(test, p->ntx, ARRAY_SIZE(want));
	for (i = 0; i < ARRAY_SIZE(want); i++)
		KUNIT_EXPECT_EQ_MSG(test, p->tx[i].fate, want[i], "tx %u", i);
	/* the entry's LSN plus 1 in the low 32 bits */
	KUNIT_EXPECT_EQ(test, p->tx[4].flushed, e2 + 1);
	refs_rplan_free(p);
	rt_free(r);

	/* two counted 0x12 of one object, other values: H, refused */
	rt_init(test, r, "3.14");
	ac = rt_aclock(test, r);
	rt_unclean(test, r);
	{
		struct rmb_rec sel = { 0x12, 0x3, 1, ac - 1, &ot, 1, v1, 1 };

		rt_batch(test, r, &sel, 1);
		rt_entry(test, r);
		rt_batch(test, r, &sel, 1);
		rt_entry(test, r);
	}
	plan_built(test, r, p);
	KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_OP_SELECT);
	refs_rplan_free(p);
	rt_free(r);
	free(r);
	free(p);
}

/*
 * FR-015, FR-017: a transaction of the object table and one without its
 * commit are skipped, not refused
 */
static void replay_skips(struct kunit *test)
{
	struct rt *r = calloc(1, sizeof(*r));
	u8 otkey[16];
	struct rmb_elt ot = { OBJ_SCHEMA, 0xE030, NULL, 16 };
	struct rmb_elt dir = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_rec recs[] = {
		{ 0x00, 0x3, 1, 1, &ot, 1, NULL, 0 },
		{ 0x00, 0x1, 1, 1, &dir, 1, NULL, 0 },
	};
	struct refs_replay res;
	struct refs_dev *raw;

	KUNIT_ASSERT_NOT_NULL(test, r);
	rt_init(test, r, "3.7");
	rmb_obj_key(otkey, 0x2);
	ot.key = otkey;
	dir.key = r->dkey;
	rt_unclean(test, r);
	rt_batch(test, r, recs, ARRAY_SIZE(recs));
	rt_entry(test, r);
	KUNIT_ASSERT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
				   REFS_REPLAY_UNVERIFIED | REFS_REPLAY_OWN_BASE,
				   &res, &raw), 0);
	KUNIT_EXPECT_EQ(test, res.applied, 0);
	KUNIT_EXPECT_EQ(test, res.skipped, 2);
	refs_dev_put(res.dev);
	rt_free(r);
	free(r);
}

/*
 * FR-012, FR-013: a damaged middle entry ends the window and the valid
 * entries after it are counted; a torn last entry is the normal end
 */
static void replay_damage(struct kunit *test)
{
	struct rt *r = calloc(1, sizeof(*r));
	struct rmb_elt dir = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_rec rec = { 0x00, 0x3, 1, 1, &dir, 1, NULL, 0 };
	struct refs_replay res;
	struct refs_dev *raw;
	u8 flip;
	int e;

	KUNIT_ASSERT_NOT_NULL(test, r);
	rt_init(test, r, "3.4");
	dir.key = r->dkey;
	rt_unclean(test, r);
	for (e = 0; e < 4; e++) {
		rt_batch(test, r, &rec, 1);
		rt_entry(test, r);
	}
	/* one byte of the second entry's payload */
	pread_all(test, r->path, r->log_area + ((u32)r->ck_lsn + 1) * 4096ULL +
		  0x200, &flip, 1);
	flip ^= 0x40;
	pwrite_all(test, r->path, r->log_area + ((u32)r->ck_lsn + 1) * 4096ULL +
		   0x200, &flip, 1);
	KUNIT_ASSERT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
				   REFS_REPLAY_UNVERIFIED | REFS_REPLAY_OWN_BASE,
				   &res, &raw), 0);
	KUNIT_EXPECT_EQ(test, res.entries, 1);
	KUNIT_EXPECT_EQ(test, res.dropped, 2);
	KUNIT_EXPECT_EQ(test, res.bad_lsn, r->ck_lsn + 1);
	refs_dev_put(res.dev);
	/* the same byte in the last entry instead: a torn end, no report */
	flip ^= 0x40;
	pwrite_all(test, r->path, r->log_area + ((u32)r->ck_lsn + 1) * 4096ULL +
		   0x200, &flip, 1);
	pread_all(test, r->path, r->log_area + ((u32)r->ck_lsn + 3) * 4096ULL +
		  0x200, &flip, 1);
	flip ^= 0x40;
	pwrite_all(test, r->path, r->log_area + ((u32)r->ck_lsn + 3) * 4096ULL +
		   0x200, &flip, 1);
	KUNIT_ASSERT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
				   REFS_REPLAY_UNVERIFIED | REFS_REPLAY_OWN_BASE,
				   &res, &raw), 0);
	KUNIT_EXPECT_EQ(test, res.entries, 3);
	KUNIT_EXPECT_EQ(test, res.dropped, 0);
	refs_dev_put(res.dev);
	rt_free(r);
	free(r);
}

/*
 * FR-011, F-LOG-017: a window that crosses block 0 of the log area (wrap
 * count + 1) is scanned across the wrap, and refused for G-12
 */
static void replay_wrap(struct kunit *test)
{
	struct rt *r = calloc(1, sizeof(*r));
	struct rmb_elt dir = { OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, NULL, 16 };
	struct rmb_rec rec = { 0x00, 0x3, 1, 1, &dir, 1, NULL, 0 };
	struct refs_volume *vol;
	struct refs_rplan *p = calloc(1, sizeof(*p));
	struct refs_dev *raw;
	u8 *b;
	u32 ref_off;
	u64 pos;

	KUNIT_ASSERT_NOT_NULL(test, r);
	KUNIT_ASSERT_NOT_NULL(test, p);
	rt_init(test, r, "3.14");
	dir.key = r->dkey;
	rt_unclean(test, r);
	/* the checkpoint's position moved to the area's last block */
	pos = (r->start_lsn & ~0xFFFFFFFFULL) | (r->blocks - 1);
	b = calloc(1, r->cs);
	KUNIT_ASSERT_NOT_NULL(test, b);
	pread_all(test, r->path, r->ck_lcn * r->cs, b, r->cs);
	refs_put_le64(b + REFS_CKPT_LOG_LSN_OFF, pos);
	ref_off = refs_le32(b + REFS_CKPT_SELF_REF_OFF);
	KUNIT_ASSERT_EQ(test, refs_self_csum_seal(b, r->cs, ref_off,
						  r->ref_size, r->ck_lcn,
						  refs_wr_self_csum_type(r->cs)),
			0);
	pwrite_all(test, r->path, r->ck_lcn * r->cs, b, r->cs);
	free(b);
	/* the log start with it: the window starts there (F-LOG-019) */
	rt_ctl_set(test, r, 0x18, pos);
	rt_ctl_set(test, r, 0x20, pos);
	r->lsn = pos;
	r->prev = pos - 1;
	rt_batch(test, r, &rec, 1);
	rt_entry(test, r);
	r->lsn = ((pos >> 32) + 1) << 32;	/* block 0, wrap + 1 */
	rt_batch(test, r, &rec, 1);
	rt_entry(test, r);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_rplan_build(vol, REFS_REPLAY_UNVERIFIED, p),
			0);
	KUNIT_EXPECT_EQ(test, p->win.n, 2);
	if (p->win.n == 2)
		KUNIT_EXPECT_EQ(test, p->win.lsn[1], ((pos >> 32) + 1) << 32);
	KUNIT_EXPECT_EQ(test, p->why, REFS_RWHY_WRAP_GAP);
	refs_rplan_free(p);
	free(p);
	refs_volume_close(vol);
	refs_dev_put(raw);
	rt_free(r);
	free(r);
}

/* The control blocks as read: sequences, start, end, generation, +0x44 */
struct ctl_seen {
	u64 seq_max;
	u64 seq_min;
	u64 start;
	u64 end;
	u32 gen;
	u32 w44;
};

static void ctl_read(struct kunit *test, struct refs_dev *dev,
		     struct ctl_seen *c)
{
	struct refs_volume *vol;
	struct refs_mlog log;
	enum refs_rwhy why;
	u64 det;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_mlog_open(vol, &log, &why, &det), 0);
	c->seq_max = log.seq[0] > log.seq[1] ? log.seq[0] : log.seq[1];
	c->seq_min = log.seq[0] < log.seq[1] ? log.seq[0] : log.seq[1];
	c->start = log.start_lsn;
	c->end = log.end_lsn;
	c->gen = log.generation;
	c->w44 = refs_mlog_ctl_w44(&log, log.kept);
	refs_mlog_close(&log);
	refs_volume_close(vol);
}

/*
 * the window of the write tests: the last write time of the root folder's
 * own record (0x04 at value 1 = 8 of its standard information, key 0x10),
 * a change the writer's gates accept
 */
static void rt_window(struct kunit *test, struct rt *r, u8 *k, u16 *kl,
		      u8 *v)
{
	static const u32 own[] = { REFS_SCHEMA_DIRREC_34, REFS_SCHEMA_DIRREC_37,
				   REFS_SCHEMA_DIRREC_314 };
	struct rmb_elt path[2] = {
		{ OBJ_SCHEMA, REFS_SCHEMA_DIRECTORY, r->dkey, 16 },
		{ REFS_SCHEMA_DIRECTORY, 0, k, 4 },
	};
	u8 off[4];
	struct rmb_val val[] = { { v, 8 }, { off, 4 } };
	struct rmb_rec rec = { 0x04, 0x3, 1, 1, path, 2, val, 2 };

	memset(k, 0, 4);
	k[0] = 0x10;
	*kl = 4;
	path[1].schema = own[r->o.minor == 4 ? 0 : r->o.minor == 7 ? 1 : 2];
	refs_put_le64(v, 0x01D0000012345678ULL);
	refs_put_le32(off, 8);
	if (!r->clean)
		rt_unclean(test, r);
	rt_batch(test, r, &rec, 1);
	rt_entry(test, r);
}

/*
 * FR-031 to FR-035, F-WR-062: a read-write replay writes the volume in
 * Windows' order: the discard checkpoint is the newest, the older slot
 * holds the old one, the control blocks have the fields of Windows'
 * traces, and a writer session takes the discard checkpoint as its own;
 * its clean unmount makes the volume clean (FR-037)
 */
static void replay_write(struct kunit *test)
{
	size_t i;

	for (i = 0; i < 2 * ARRAY_SIZE(vers); i++) {
		const char *ver = vers[i % ARRAY_SIZE(vers)];
		struct rt *r = calloc(1, sizeof(*r));
		struct refs_wsess *w = calloc(1, sizeof(*w));
		u8 k[REFS_WDIR_NAME_KEY_MAX], v[16];
		char msg[REFS_WGATE_MSG_LEN];
		struct ctl_seen c0, c1;
		struct refs_replay res;
		struct refs_dev *rw;
		struct refs_volume *vol;
		struct refs_ns *ns;
		struct found f;
		u16 kl;
		int ret;

		KUNIT_ASSERT_NOT_NULL(test, r);
		KUNIT_ASSERT_NOT_NULL(test, w);
		rt_init(test, r, ver);
		r->clean = i >= ARRAY_SIZE(vers);
		rt_window(test, r, k, &kl, v);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &rw), 0);
		ctl_read(test, rw, &c0);
		refs_dev_put(rw);
		/* every rule of this window is verified: no unverified=replay */
		KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(r->path, &rw), 0);
		ret = refs_replay_prepare(rw, NULL, REFS_REPLAY_WRITE, 0, &res);
		if (ret)
			printf("        # %s: %d %s\n", ver, res.why, res.msg);
		KUNIT_ASSERT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, res.clock, r->ck_clock + 1);
		KUNIT_EXPECT_EQ(test, res.applied, 1);
		/* the volume from the device: the discard checkpoint */
		KUNIT_ASSERT_EQ(test, refs_volume_open(rw, NULL, &vol), 0);
		KUNIT_EXPECT_EQ(test, vol->ck.clock, r->ck_clock + 1);
		KUNIT_EXPECT_EQ(test, vol->ck.log_lsn, res.discard);
		KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
		KUNIT_EXPECT_TRUE(test, vol->ck.other_valid);
		KUNIT_EXPECT_EQ(test, vol->ck.other_clock, r->ck_clock);
		refs_volume_close(vol);
		KUNIT_EXPECT_EQ(test, dir_row(test, rw, k, kl, &f, NULL, NULL),
				0);
		KUNIT_EXPECT_TRUE(test, f.ok);
		KUNIT_EXPECT_MEMEQ(test, f.val + 0x28 + 8, v, 8);
		/* steps 2 and 5 (F-WR-062): three writes, generation + 1 */
		ctl_read(test, rw, &c1);
		KUNIT_EXPECT_EQ(test, c1.seq_max, c0.seq_max + 3);
		KUNIT_EXPECT_EQ(test, c1.seq_min, c0.seq_max + 2);
		KUNIT_EXPECT_EQ(test, c1.start, res.discard);
		KUNIT_EXPECT_EQ(test, c1.end, res.discard);
		KUNIT_EXPECT_EQ(test, c1.gen, c0.gen + 1);
		KUNIT_EXPECT_EQ(test, c1.w44, (u32)res.clock);
		/* the gates and a session on the replayed volume */
		KUNIT_ASSERT_EQ(test, refs_volume_open(rw, NULL, &vol), 0);
		ret = refs_wgate_mount_replayed(vol, REFS_WGATE_RW, res.clock,
						msg, sizeof(msg));
		KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s", msg);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		w->replay_clock = res.clock;
		KUNIT_EXPECT_EQ(test, refs_wsess_start(w, rw, NULL, vol, ns, 5),
				0);
		KUNIT_EXPECT_EQ(test, refs_wsess_close(w), 0);
		refs_wsess_free(w);
		KUNIT_ASSERT_EQ(test, refs_volume_open(rw, NULL, &vol), 0);
		KUNIT_EXPECT_FALSE(test, vol->ck.unclean);
		refs_volume_close(vol);
		refs_dev_put(rw);
		rt_free(r);
		free(r);
		free(w);
	}
}

/* The written ranges of a run and their bytes before it */
struct span {
	u64 off;
	size_t len;
	u8 *old;
};

/*
 * FR-036, SC-004: the read-write replay cut at every write (refs_wdev):
 * before the discard checkpoint the volume reads at the old checkpoint
 * with its window unchanged; after it, at the discard checkpoint. Either
 * way the next mount replays to the same result: the same row, and a
 * volume that a writer session takes
 */
static void replay_crash(struct kunit *test)
{
	size_t i;

	for (i = 0; i < 2 * ARRAY_SIZE(vers); i++) {
		const char *ver = vers[i % ARRAY_SIZE(vers)];
		struct rt *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
		u8 k[REFS_WDIR_NAME_KEY_MAX], v[16];
		struct span *sp = NULL;
		struct refs_replay res;
		struct refs_wdev *wd;
		struct refs_dev *rw;
		struct refs_volume *vol;
		struct found f;
		u32 n, j, nsp = 0, disc = U32_MAX, cuts = 0;
		u16 kl;

		KUNIT_ASSERT_NOT_NULL(test, a);
		KUNIT_ASSERT_NOT_NULL(test, b);
		rt_init(test, a, ver);
		rt_init(test, b, ver);
		a->clean = i >= ARRAY_SIZE(vers);
		b->clean = a->clean;
		rt_window(test, a, k, &kl, v);
		rt_window(test, b, k, &kl, v);
		/* the reference run on the twin: its events */
		KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(b->path, &rw), 0);
		KUNIT_ASSERT_EQ(test, refs_wdev_create(rw, &wd), 0);
		KUNIT_ASSERT_EQ(test, refs_replay_prepare(&wd->dev, NULL,
							  REFS_REPLAY_WRITE, 0,
							  &res), 0);
		n = refs_wdev_nevents(wd);
		sp = calloc(n, sizeof(*sp));
		KUNIT_ASSERT_NOT_NULL(test, sp);
		for (j = 0; j < n; j++) {
			const struct refs_wev *e = refs_wdev_event(wd, j);

			if (e->kind != REFS_WEV_WRITE)
				continue;
			if (disc == U32_MAX && e->off == b->ck_lcn * b->cs)
				disc = j;
			sp[nsp].off = e->off;
			sp[nsp].len = e->len;
			sp[nsp].old = malloc(e->len);
			KUNIT_ASSERT_NOT_NULL(test, sp[nsp].old);
			pread_all(test, a->path, e->off, sp[nsp].old, e->len);
			nsp++;
		}
		refs_wdev_free(wd);
		refs_dev_put(rw);
		KUNIT_ASSERT_TRUE(test, disc != U32_MAX);
		for (j = 0; j < n; j++) {
			u32 s;
			int ret;

			for (s = 0; s < nsp; s++)
				pwrite_all(test, a->path, sp[s].off, sp[s].old,
					   sp[s].len);
			KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(a->path, &rw),
					0);
			KUNIT_ASSERT_EQ(test, refs_wdev_create(rw, &wd), 0);
			refs_wdev_cut_at(wd, j);
			ret = refs_replay_prepare(&wd->dev, NULL,
						  REFS_REPLAY_WRITE, 0, &res);
			refs_wdev_free(wd);
			KUNIT_EXPECT_NE(test, ret, 0);
			/* the volume after the cut */
			KUNIT_ASSERT_EQ(test, refs_volume_open(rw, NULL, &vol),
					0);
			KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
			KUNIT_EXPECT_EQ_MSG(test, vol->ck.clock, j > disc ?
					    a->ck_clock + 1 : a->ck_clock,
					    "%s cut at %u of %u", ver, j, n);
			refs_volume_close(vol);
			/* the next mount: the same result */
			ret = refs_replay_prepare(rw, NULL, REFS_REPLAY_WRITE, 0,
						  &res);
			if (ret)
				printf("        # %s cut at %u of %u (discard %u): %s\n",
				       ver, j, n, disc, res.msg);
			KUNIT_EXPECT_EQ(test, ret, 0);
			KUNIT_EXPECT_EQ(test, dir_row(test, rw, k, kl, &f, NULL,
						      NULL), 0);
			KUNIT_EXPECT_EQ_MSG(test, f.ok, true, "%s cut at %u",
					    ver, j);
			KUNIT_EXPECT_MEMEQ(test, f.val + 0x28 + 8, v, 8);
			KUNIT_ASSERT_EQ(test, refs_volume_open(rw, NULL, &vol),
					0);
			KUNIT_EXPECT_EQ(test, vol->ck.clock, res.clock);
			refs_volume_close(vol);
			refs_dev_put(rw);
			cuts++;
		}
		printf("        # %s: %u events, discard checkpoint at %u, %u cuts\n",
		       ver, n, disc, cuts);
		for (j = 0; j < nsp; j++)
			free(sp[j].old);
		free(sp);
		rt_free(a);
		rt_free(b);
		free(a);
		free(b);
	}
}

/*
 * FR-009: the control area's refusals: the MAC flag, a flag not seen, +0x40
 * other than 1, a log start above the checkpoint's position, and no
 * control block that validates (both blocks changed alike)
 */
struct ctl_case {
	const char *name;
	u32 off;	/* in the control area */
	u32 width;	/* 4 or 8 */
	u64 val;
	bool break_both;	/* the checksum of both blocks broken */
	enum refs_rwhy why;
};

static void replay_ctl(struct kunit *test)
{
	static const struct ctl_case cases[] = {
		{ "mac", 0x3C, 4, 0x21, false, REFS_RWHY_CTL_MAC },
		{ "flag", 0x3C, 4, 0x5, false, REFS_RWHY_CTL_FIELD },
		{ "no csum flag", 0x3C, 4, 0x0, false, REFS_RWHY_CTL_FIELD },
		{ "+0x40", 0x40, 4, 2, false, REFS_RWHY_CTL_FIELD },
		{ "range", 0x08, 8, 0x1234, false, REFS_RWHY_CTL_FIELD },
		{ "start above", 0x18, 8, 0x1FFFFFFFFULL, false,
		  REFS_RWHY_CTL_START },
		{ "none valid", 0, 0, 0, true, REFS_RWHY_CTL_NONE },
	};
	u8 *blk = calloc(1, REFS_MLOG_BLOCK);
	size_t i;

	KUNIT_ASSERT_NOT_NULL(test, blk);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		const struct ctl_case *c = &cases[i];
		struct rt *r = calloc(1, sizeof(*r));
		struct refs_replay res;
		struct refs_dev *raw;
		struct refs_volume *vol;
		struct refs_mlog log;
		enum refs_rwhy why;
		u64 det, ctl[2];
		int b;

		KUNIT_ASSERT_NOT_NULL(test, r);
		rt_init(test, r, "3.7");
		rt_unclean(test, r);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_mlog_open(vol, &log, &why, &det), 0);
		ctl[0] = log.ctl_lcn[0] * r->cs;
		ctl[1] = log.ctl_lcn[1] * r->cs;
		refs_mlog_close(&log);
		refs_volume_close(vol);
		refs_dev_put(raw);
		for (b = 0; b < 2; b++) {
			u32 area;

			pread_all(test, r->path, ctl[b], blk, REFS_MLOG_BLOCK);
			area = 0x78 + refs_le32(blk + 0x78 + 0x28);
			if (c->width == 4)
				refs_put_le32(blk + area + c->off, (u32)c->val);
			else if (c->width == 8)
				refs_put_le64(blk + area + c->off, c->val);
			refs_put_le64(blk + 0x80, refs_mlog_csum(blk, REFS_MLOG_BLOCK) ^
				      (c->break_both ? 1 : 0));
			pwrite_all(test, r->path, ctl[b], blk, REFS_MLOG_BLOCK);
		}
		KUNIT_EXPECT_EQ(test, prep(r, REFS_REPLAY_MEMORY,
					   REFS_REPLAY_UNVERIFIED, &res, &raw),
				-EROFS);
		KUNIT_EXPECT_EQ_MSG(test, res.why, c->why, "%s: %s", c->name,
				    res.msg);
		refs_dev_put(raw);
		rt_free(r);
		free(r);
	}
	free(blk);
}

/*
 * Entries after the position of a checkpoint that carries the clean mark:
 * Windows replays them all the same, so the open takes the volume for one that
 * was not shut down cleanly and writing without a replay is refused. Entries
 * of an earlier pass (the volume as mkfs.refs left it has none) do not count,
 * nor does the older checkpoint or a reopen of the writer.
 */
static void replay_clean_mark(struct kunit *test)
{
	struct rt *r = calloc(1, sizeof(*r));
	const struct refs_open_opts again = { .again = true };
	char msg[REFS_WGATE_MSG_LEN];
	u8 blk[REFS_MLOG_BLOCK];
	struct refs_volume *vol;
	struct refs_dev *raw;
	unsigned int i;
	u32 k, n;

	KUNIT_ASSERT_NOT_NULL(test, r);
	for (i = 0; i < 3; i++) {
		rt_init(test, r, vers[i]);
		for (k = 0; k < 3; k++) {
			if (k)
				rt_entry(test, r);
			KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
			KUNIT_EXPECT_EQ(test, vol->ck.unclean, k > 0);
			KUNIT_EXPECT_EQ(test, refs_mlog_pending(vol, &n), 0);
			KUNIT_EXPECT_EQ(test, n, k);
			msg[0] = 0;
			KUNIT_EXPECT_EQ(test, refs_wgate_unclean(vol, 0, msg,
								 sizeof(msg)),
					k ? -EROFS : 0);
			/* the clock of a replay does not open it either */
			refs_volume_close(vol);
			KUNIT_ASSERT_EQ(test, refs_volume_open(raw, &again, &vol), 0);
			KUNIT_EXPECT_FALSE(test, vol->ck.unclean);
			KUNIT_EXPECT_EQ(test, refs_wgate_unclean(vol, vol->ck.clock,
								 msg, sizeof(msg)),
					k ? -EROFS : 0);
			KUNIT_EXPECT_EQ(test, !!strstr(msg, "redo log"), !!k);
			refs_volume_close(vol);
			refs_dev_put(raw);
		}
		rt_free(r);
		/* one entry of a form the scan does not know: it counts */
		rt_init(test, r, vers[i]);
		rt_entry(test, r);
		pread_all(test, r->path, r->log_area + (u32)r->prev * 4096ULL, blk,
			  sizeof(blk));
		refs_put_le32(blk + 0x38, 2);
		pwrite_all(test, r->path, r->log_area + (u32)r->prev * 4096ULL, blk,
			   sizeof(blk));
		KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
		KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
		KUNIT_EXPECT_EQ(test, refs_mlog_pending(vol, &n), 0);
		KUNIT_EXPECT_EQ(test, n, 1);
		refs_volume_close(vol);
		refs_dev_put(raw);
		rt_free(r);
	}
	free(r);
}

/*
 * A clean volume with a log that cannot be opened: it opens all the same, and
 * the look at its log keeps no memory (fuzz_upgrade_class found the control
 * blocks left behind once for every open).
 */
static void replay_clean_no_ctl(struct kunit *test)
{
	struct rt *r = calloc(1, sizeof(*r));
	u64 ctl[2], lcn, end, clusters;
	u8 blk[REFS_MLOG_BLOCK] = {};
	struct refs_volume *vol;
	struct refs_dev *raw;
	unsigned int i, k;
	size_t used;
	u32 n;

	KUNIT_ASSERT_NOT_NULL(test, r);
	for (i = 0; i < 3; i++) {
		rt_init(test, r, vers[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(r->path, &raw), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_mlog_find(vol, &lcn, &end, &clusters,
						     ctl), 0);
		for (k = 0; k < 2; k++)
			pwrite_all(test, r->path, ctl[k] * vol->vbr.cluster_size,
				   blk, sizeof(blk));
		KUNIT_EXPECT_EQ(test, refs_mlog_pending(vol, &n), 0);
		used = mallinfo2().uordblks;
		for (k = 0; k < 100; k++) {
			KUNIT_EXPECT_EQ(test, refs_mlog_pending(vol, &n), 0);
			KUNIT_EXPECT_EQ(test, n, 0);
		}
		KUNIT_EXPECT_LT(test, mallinfo2().uordblks,
				used + REFS_MLOG_BLOCK);
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_volume_open(raw, NULL, &vol), 0);
		KUNIT_EXPECT_FALSE(test, vol->ck.unclean);
		refs_volume_close(vol);
		refs_dev_put(raw);
		rt_free(r);
	}
	free(r);
}

static struct kunit_case replay_cases[] = {
	KUNIT_CASE(replay_clean_mark),
	KUNIT_CASE(replay_clean_no_ctl),
	KUNIT_CASE(replay_rows),
	KUNIT_CASE(replay_update_short),
	KUNIT_CASE(replay_empty),
	KUNIT_CASE(replay_refusals),
	KUNIT_CASE(replay_skips),
	KUNIT_CASE(replay_plan_rules),
	KUNIT_CASE(replay_upgraded),
	KUNIT_CASE(replay_old_versions),
	KUNIT_CASE(replay_pair_2000),
	KUNIT_CASE(replay_w11_log),
	KUNIT_CASE(replay_skip_rule),
	KUNIT_CASE(replay_damage),
	KUNIT_CASE(replay_wrap),
	KUNIT_CASE(replay_write),
	KUNIT_CASE(replay_crash),
	KUNIT_CASE(replay_ctl),
	{}
};

static struct kunit_suite replay_suite = {
	.name = "refs_replay",
	.test_cases = replay_cases,
};

kunit_test_suite(replay_suite);
