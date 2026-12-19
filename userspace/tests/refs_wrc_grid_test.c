// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wrc_grid_test.c - shared clusters against Windows' own clone steps
 * (spec 055 T004, T005; spec 035 T031, T032): the q061 step images of
 * EXP-206 (3.4), EXP-207 (3.7) and EXP-208 (3.14) at 4 KiB (REFS_W20_DIR,
 * default the lab cache's w20steps; skipped without them). Each step of
 * Windows is replayed through the writer session on the image of the
 * step before (a writable overlay): s2 a 4 KiB overwrite inside the
 * source that two clones share (copy on write), s3 a truncate of the
 * first clone, s4 the delete of the second (decrements). After each:
 * the strict checker without error, every file's bytes equal Windows'
 * image of the same step, and root 6 holds the rows Windows' holds, each
 * with the same entries and sum (F-WR-046); +0x10 and the trailing bytes
 * kept as found are counted, not failed (FR-002, H). Root 6 pages come
 * from table 0x20's range (F-WR-017, gap D-5; this test was the evidence
 * filed with it). Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wrc.h"
#include "tests/refs_wstep.h"

#define GR_ROWS		64
#define GR_FILE		(2U << 20)

struct r6 {
	u32 n;
	u64 start[GR_ROWS];
	u8 val[GR_ROWS][REFS_WRC_VAL_LEN];
};

static int r6_cb(void *ctx, const struct refs_row *row)
{
	struct r6 *r = ctx;

	if (r->n >= GR_ROWS || row->key_len != REFS_WRC_KEY_LEN ||
	    row->val_len != REFS_WRC_VAL_LEN)
		return -E2BIG;
	r->start[r->n] = refs_le64(row->key);
	memcpy(r->val[r->n++], row->val, REFS_WRC_VAL_LEN);
	return 0;
}

static int r6_read(struct refs_volume *vol, struct r6 *r)
{
	struct refs_tree t = {};
	int ret;

	r->n = 0;
	t.pc = &vol->pc;
	t.cmap = refs_global_roots[6].real ? NULL : &vol->cmap;
	t.root = &vol->ck.roots[6];
	t.table_id = refs_global_roots[6].table_id;
	t.cmp = refs_cmp_u64_pair;
	ret = refs_tree_iter(&t, r6_cb, r, NULL);
	return ret > 0 ? 0 : ret;
}

/* The bytes of @name in the root of @vol into @buf, its size in @size */
static int file_read(struct refs_volume *vol, const char *name, u8 *buf,
		     u64 *size)
{
	struct refs_ns *ns = NULL;
	struct refs_stream *st = NULL;
	struct refs_stream_info si;
	struct refs_entry e;
	u8 n16[64], nb[512];
	u32 i, done = 0;
	int ret = refs_ns_open(vol, &ns);

	for (i = 0; name[i]; i++)
		refs_put_le16(n16 + 2 * i, (u8)name[i]);
	if (!ret)
		ret = refs_ns_lookup(ns, REFS_NS_ROOT, n16, i, &e, nb);
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_DATA, NULL, 0, &st);
	if (!ret) {
		refs_stream_stat(st, &si);
		*size = si.size;
		ret = si.size > GR_FILE ? -E2BIG :
		      si.size ? refs_stream_read(st, 0, buf, (u32)si.size,
						 &done) : 0;
		refs_stream_close(st);
	}
	refs_ns_close(ns);
	return ret;
}

/* The bytes of the step's write, served to the executor */
static u8 *wbytes;
static u64 woff;

static void step_content(const char *seed, const char *key, u64 off, u8 *buf,
			 size_t len)
{
	memcpy(buf, wbytes + (off - woff), len);
}

struct gstat {
	u32 rows, rows_same, hdr_same, tail_same, files_same, files;
};

/* The session's image against Windows' image @want */
static void compare(struct kunit *test, struct ws *s, const char *want,
		    struct gstat *g)
{
	static const char *const names[] = { "src.bin", "clone1.bin",
					     "clone2.bin" };
	struct refs_dev *v = NULL, *wd = NULL;
	struct refs_volume *a = NULL, *b = NULL;
	struct r6 *ra = calloc(1, sizeof(*ra)), *rb = calloc(1, sizeof(*rb));
	u8 *ba = malloc(GR_FILE), *bb = malloc(GR_FILE);
	struct ws_check c;
	u32 i, k;

	KUNIT_ASSERT_TRUE(test, ra && rb && ba && bb);
	KUNIT_ASSERT_EQ(test, ws_view_create(s->ov, &v), 0);
	ws_check_dev(v, NULL, true, &c);
	KUNIT_EXPECT_EQ(test, c.errors, 0);
	KUNIT_EXPECT_EQ(test, c.read_errors, 0);
	if (c.errors)
		printf("# wrc grid: %s\n", c.first);
	KUNIT_ASSERT_EQ(test, refs_volume_open(v, NULL, &a), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(want, &wd), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(wd, NULL, &b), 0);
	KUNIT_ASSERT_EQ(test, r6_read(a, ra), 0);
	KUNIT_ASSERT_EQ(test, r6_read(b, rb), 0);
	KUNIT_EXPECT_EQ(test, ra->n, rb->n);
	for (i = 0; i < ra->n && i < rb->n; i++) {
		bool same = ra->start[i] == rb->start[i] &&
			    !memcmp(ra->val[i] + REFS_WRC_SUM_OFF,
				    rb->val[i] + REFS_WRC_SUM_OFF,
				    4 + 2 * REFS_WRC_RANGE);

		g->rows++;
		g->rows_same += same;
		g->hdr_same += !memcmp(ra->val[i] + REFS_WRC_HDR_OFF,
				       rb->val[i] + REFS_WRC_HDR_OFF, 4);
		g->tail_same += !memcmp(ra->val[i] + REFS_WRC_VAL_LEN - 4,
					rb->val[i] + REFS_WRC_VAL_LEN - 4, 4);
		KUNIT_EXPECT_TRUE(test, same);
	}
	for (k = 0; k < ARRAY_SIZE(names); k++) {
		u64 sa = 0, sb = 0;
		int ea = file_read(a, names[k], ba, &sa);
		int eb = file_read(b, names[k], bb, &sb);

		g->files++;
		KUNIT_EXPECT_EQ(test, ea, eb);
		if (!ea && !eb) {
			KUNIT_EXPECT_EQ(test, sa, sb);
			KUNIT_EXPECT_EQ(test, memcmp(ba, bb, sa < sb ? sa : sb),
					0);
			g->files_same += sa == sb && !memcmp(ba, bb, sa);
		} else if (ea == eb) {
			g->files_same++;	/* gone on both */
		}
	}
	refs_volume_close(a);
	refs_volume_close(b);
	refs_dev_put(v);
	refs_dev_put(wd);
	free(ra);
	free(rb);
	free(ba);
	free(bb);
}

/* Replay step @k + 1 of run @exp on Windows' image of step @k */
static void replay(struct kunit *test, const char *dir, u32 exp, u32 k,
		   struct gstat *g)
{
	char from[4200], want[4200], msg[256];
	struct ws_op op = { .via = -1, .seed = "55" };
	struct refs_dev *base = NULL;
	struct ws s = {};

	snprintf(from, sizeof(from), "%s/exp%u_step%02u.raw", dir, exp, k);
	snprintf(want, sizeof(want), "%s/exp%u_step%02u.raw", dir, exp, k + 1);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(from, &base), 0);
	KUNIT_ASSERT_EQ(test, ws_start(&s, base, 0, msg, sizeof(msg)), 0);
	switch (k) {
	case 1: {	/* s2: 4 KiB at 64 KiB of the source, Windows' bytes */
		struct refs_dev *wd = NULL;
		struct refs_volume *b = NULL;
		u64 size = 0;
		u8 *all = malloc(GR_FILE);

		KUNIT_ASSERT_NOT_NULL(test, all);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(want, &wd), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(wd, NULL, &b), 0);
		KUNIT_ASSERT_EQ(test, file_read(b, "src.bin", all, &size), 0);
		refs_volume_close(b);
		refs_dev_put(wd);
		wbytes = all + 65536;
		woff = 65536;
		s.content = step_content;
		op.kind = WS_WRITE;
		op.path = "/src.bin";
		op.a = 65536;
		op.b = 4096;
		KUNIT_EXPECT_EQ(test, ws_do(&s, &op), 0);
		free(all);
		break;
	}
	case 2:		/* s3: the first clone cut to 102,400 bytes */
		op.kind = WS_TRUNC;
		op.path = "/clone1.bin";
		op.a = 102400;
		KUNIT_EXPECT_EQ(test, ws_do(&s, &op), 0);
		break;
	default:	/* s4: the second clone deleted */
		op.kind = WS_DELETE;
		op.path = "/clone2.bin";
		KUNIT_EXPECT_EQ(test, ws_do(&s, &op), 0);
		break;
	}
	KUNIT_EXPECT_EQ(test, ws_finish(&s), 0);
	compare(test, &s, want, g);
	ws_free(&s);
	refs_dev_put(base);
}

static void wrc_grid_q061(struct kunit *test)
{
	static const u32 exps[] = { 206, 207, 208 };
	const char *d = getenv("REFS_W20_DIR");
	char dir[4096], probe[4200];
	struct gstat g = {};
	u32 i, k, done = 0;

	if (d) {
		snprintf(dir, sizeof(dir), "%s", d);
	} else {
		const char *home = getenv("HOME");

		snprintf(dir, sizeof(dir),
			 "%s/Projects/linux-refs-images/cache/w20steps",
			 home ? home : "");
	}
	for (i = 0; i < ARRAY_SIZE(exps); i++) {
		snprintf(probe, sizeof(probe), "%s/exp%u_step04.raw", dir,
			 exps[i]);
		if (access(probe, R_OK))
			continue;
		for (k = 1; k <= 3; k++)
			replay(test, dir, exps[i], k, &g);
		done++;
	}
	if (!done)
		kunit_skip(test, "no q061 step images");
	printf("# wrc grid q061: %u runs, root 6 rows %u, entries and sum equal %u,",
	       done, g.rows, g.rows_same);
	printf(" +0x10 equal %u, tail equal %u, files equal %u of %u\n",
	       g.hdr_same, g.tail_same, g.files_same, g.files);
	KUNIT_EXPECT_EQ(test, g.rows_same, g.rows);
	KUNIT_EXPECT_EQ(test, g.files_same, g.files);
}

static struct kunit_case refs_wrc_grid_cases[] = {
	KUNIT_CASE(wrc_grid_q061),
	{}
};

static struct kunit_suite refs_wrc_grid_suite = {
	.name = "refs_wrc_grid",
	.test_cases = refs_wrc_grid_cases,
};

kunit_test_suite(refs_wrc_grid_suite);
