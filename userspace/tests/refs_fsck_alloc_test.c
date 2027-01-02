// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_alloc_test.c - fsck.refs and the allocator (spec 058 R8, R9,
 * R10): wrong counts, used clusters marked free, leaks; alone, together and
 * on Windows-made volumes. Userspace only; invented data.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "refs_wtx.h"
#include "tests/refs_fsck_vol.h"

#define LIMIT		(64ULL << 20)
#define BIT_OF(c)	(1U << REFS_CLS_##c)
#define ROOT_FREE	(0x50 + 0x28 + 0x10)	/* F-BTREE-014, F-WR-018 */

static const char *const vers[] = { "3.4", "3.7", "3.14" };

static const struct refs_fsck_step count = {
	"the counts", BIT_OF(COUNT), 0, refs_fsck_fix_count, NULL
};

static const struct refs_fsck_step inuse = {
	"the clusters in use", BIT_OF(INUSE), 0, refs_fsck_fix_inuse, NULL
};

static const struct refs_fsck_step leak = {
	"the lost clusters", BIT_OF(LEAK), 0, refs_fsck_fix_leak, NULL
};

static const struct refs_fsck_step sep = {
	"the limits", BIT_OF(SEP), 0, refs_fsck_fix_sep, NULL
};

static const struct refs_fsck_step nc = {
	"the marks of full rows", BIT_OF(NC), 0, refs_fsck_fix_nc, NULL
};

static void try(struct kunit *test, struct refs_fsck_eng *e,
		const struct refs_fsck_step *st)
{
	enum refs_fsck_try res;
	char why[256] = "";

	KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, st, &res, why, sizeof(why)),
			0);
	if (res != REFS_FSCK_DONE)
		printf("        # %s: %d %s\n", st->name, res, why);
	KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
}

static u32 left(const struct refs_fsck_eng *e)
{
	const struct refs_strict_report *r = refs_fsck_eng_report(e);

	return r->errors + r->warnings;
}

static bool mixed_row(const struct refs_row *row)
{
	u16 cnt;

	if (row->key_len < 16 || row->val_len <= REFS_AROW_BM_OFF ||
	    refs_le16(row->val + REFS_AROW_FLAGS_OFF) != 1)
		return false;
	cnt = refs_le16(row->val + REFS_AROW_FREE_OFF);
	return cnt > 8 && cnt < refs_le64(row->key + 8) - 8;
}

/*
 * What to break in the first mixed row of table 0x21: add @cnt to its
 * count and @sum to the root's, and turn @flip bits that are @was
 */
struct brk {
	int cnt;
	int sum;
	int flip;
	bool was;
};

static void raw_break(struct kunit *test, struct refs_fvol *f,
		      const struct brk *b)
{
	u8 *pg = fvol_root(test, f, REFS_ROOT_ALLOC_MEDIUM), *val, *bm;
	int i, n = b->flip;
	u32 len;

	val = fvol_row(test, f, REFS_ROOT_ALLOC_MEDIUM, pg, mixed_row, &len);
	bm = val + REFS_AROW_BM_OFF;
	/* from the end: the start is the fixed set's */
	for (i = (len - REFS_AROW_BM_OFF) * 8 - 1; n && i >= 0; i--) {
		if (((bm[i / 8] >> (i % 8)) & 1) != b->was)
			continue;
		bm[i / 8] ^= 1 << (i % 8);
		n--;
	}
	KUNIT_ASSERT_EQ(test, n, 0);
	refs_put_le16(val + REFS_AROW_FREE_OFF,
		      refs_le16(val + REFS_AROW_FREE_OFF) + b->cnt);
	refs_put_le64(pg + ROOT_FREE, refs_le64(pg + ROOT_FREE) + b->sum);
	fvol_put_root(test, f, REFS_ROOT_ALLOC_MEDIUM, pg, true);
	fvol_reopen(test, f);
}

/* Each kind on fresh volumes; the last ones are more than one at once */
static void alloc_each(struct kunit *test)
{
	static const struct {
		struct brk b;
		const struct refs_fsck_step *st[3];
	} c[] = {
		{ { 3, 0, 0, false }, { &count } },
		{ { -2, 0, 0, false }, { &count } },
		{ { 0, 7, 0, false }, { &count } },
		{ { 1, -4, 0, false }, { &count } },
		{ { 5, 5, 5, true }, { &inuse } },
		{ { -5, -5, 5, false }, { &leak } },
		{ { 0, 0, 2, true }, { &count, &inuse } },
		{ { 0, 0, 2, false }, { &count, &leak } },
	};
	unsigned int v, i, k;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		for (i = 0; i < ARRAY_SIZE(c); i++) {
			struct refs_strict_report r = {};
			struct refs_fsck_eng *e;
			struct refs_fvol f;

			fvol_make(test, &f, vers[v]);
			raw_break(test, &f, &c[i].b);
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT,
								NULL, &e), 0);
			KUNIT_EXPECT_NE(test, left(e), 0);
			for (k = 0; k < 3 && c[i].st[k]; k++)
				try(test, e, c[i].st[k]);
			if (left(e))
				printf("        # %s case %u: %s\n", vers[v], i,
				       refs_fsck_eng_report(e)->f[0].text);
			KUNIT_EXPECT_EQ(test, left(e), 0);
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, f.dev), 0);
			fvol_reopen(test, &f);
			KUNIT_ASSERT_EQ(test, refs_fsck_look(f.vol, &r), 0);
			KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
			refs_strict_free(&r);
			refs_fsck_eng_free(e);
			fvol_free(&f);
		}
	}
}

/*
 * The format-time area at 0x24 is named by table 0x22's row alone
 * (F-WR-033): without it the area looks lost, and must not be given back
 */
static void alloc_area(struct kunit *test)
{
	static const u8 was[16] = { 0x24, 0, 0, 0, 0, 0, 0, 0, 3 };
	static const u8 now[16] = { 0x25, 0, 0, 0, 0, 0, 0, 0, 2 };
	unsigned int v, root;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		enum refs_fsck_try res;
		struct refs_fsck_eng *e;
		struct refs_fvol f;
		char why[256] = "";
		u8 *pg, *key;

		fvol_make(test, &f, vers[v]);
		raw_break(test, &f, &(struct brk){ -5, -5, 5, false });
		for (root = 0; root < REFS_CKPT_ROOT_COUNT; root++)
			if (f.vol->ck.groots[root].table_id == 0x22)
				break;
		KUNIT_ASSERT_TRUE(test, root < REFS_CKPT_ROOT_COUNT);
		pg = fvol_root(test, &f, root);
		key = memmem(pg, 65536, was, sizeof(was));
		KUNIT_ASSERT_NOT_NULL(test, key);
		memcpy(key, now, sizeof(now));
		fvol_put_root(test, &f, root, pg, true);
		fvol_reopen(test, &f);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL,
							&e), 0);
		KUNIT_EXPECT_FALSE(test, refs_fsck_eng_report(e)->exact);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &leak, &res, why,
							sizeof(why)), 0);
		printf("        # %s: %d %s\n", vers[v], res, why);
		KUNIT_EXPECT_NE(test, res, REFS_FSCK_DONE);
		refs_fsck_eng_free(e);
		fvol_free(&f);
	}
}

/* Windows-made volumes, relative to REFS_FSCK_DIR (the lab's cache) */
static const char *const lab[] = {
	"4kn/exp136_after.raw", "upgrade/exp034_after.raw",
	"w20steps/exp184_step01.raw", "w20steps/exp188_step04.raw",
	"w20steps/exp201_step00.raw", "w20steps/exp204_step00.raw",
	"w20steps/exp206_step01.raw", "w20steps/exp210_step02.raw",
	"w20steps/exp213_step04.raw", "w20steps/exp227_step00.raw",
	"w20steps/exp232_step03.raw", "w20steps/exp384_step02.raw",
	"forensics/exp140_step05.raw",
};

#define RUNS	3

/* The clusters to turn: used by a file (@free false), or free ones */
struct turn {
	struct kunit *test;
	bool free;
	u64 at[RUNS];
	u32 n;
};

/* Up to RUNS runs of 4 clusters of one table 0x21 row each, apart */
static void pick(struct turn *t, const struct refs_alloc *al,
		 const struct refs_strict_report *map)
{
	u64 lcn, last = 0;
	u32 k;

	for (lcn = 0x100; lcn + 8 < al->clusters && t->n < RUNS; lcn += 4) {
		int i = refs_atable_lookup(&al->t[REFS_AT_MEDIUM], lcn);
		const struct refs_arow *r;

		if (t->n && lcn < last + 0x40)
			continue;
		if (i < 0 ||
		    refs_atable_lookup(&al->t[REFS_AT_SMALL], lcn) >= 0 ||
		    refs_atable_lookup(&al->t[REFS_AT_CONTAINER], lcn) >= 0)
			continue;
		r = &al->t[REFS_AT_MEDIUM].rows[i];
		if (!r->bm || r->pinned || lcn + 4 > r->start + r->len)
			continue;
		for (k = 0; k < 4; k++)
			if (refs_alloc_is_free(al, lcn + k) != t->free ||
			    (map->data[(lcn + k) / 8] >> ((lcn + k) % 8) & 1) ==
			    t->free)
				break;
		if (k < 4)
			continue;
		t->at[t->n++] = lcn;
		last = lcn;
	}
}

static int turn(struct refs_ns *ns, struct refs_wtx *tx,
		const struct refs_strict_report *map, void *ctx)
{
	struct refs_alloc *al = tx->al_ctx;
	struct turn *t = ctx;
	int ret = 0;
	u32 i;

	pick(t, al, map);
	for (i = 0; !ret && i < t->n; i++)
		ret = t->free ?
		      refs_atable_set(al, REFS_AT_MEDIUM, t->at[i], 4, false) :
		      refs_atable_clear(al, REFS_AT_MEDIUM, t->at[i], 4, false);
	/* the commit's own pages stay off them */
	for (i = 0; !ret && !t->free && i < t->n; i++)
		ret = refs_hold_insert(&al->deny, t->at[i], 4, 0);
	return ret;
}

/* No repair wrote over the 4 clusters at @lcn */
static void same_data(struct kunit *test, struct refs_dev *a,
		      struct refs_dev *b, u64 lcn)
{
	struct refs_volume *vol;
	u8 *x, *y;
	u32 len;

	KUNIT_ASSERT_EQ(test, refs_volume_open(a, NULL, &vol), 0);
	len = 4 * vol->vbr.cluster_size;
	x = malloc(len);
	y = malloc(len);
	KUNIT_ASSERT_TRUE(test, x && y);
	KUNIT_ASSERT_EQ(test, refs_dev_read(a, lcn * (len / 4), x, len), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(b, lcn * (len / 4), y, len), 0);
	KUNIT_EXPECT_EQ(test, memcmp(x, y, len), 0);
	free(x);
	free(y);
	refs_volume_close(vol);
}

/* Clusters of files marked free, and lost ones, where Windows wrote */
static void alloc_lab(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i, k, ran[2] = {};

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < 2 * ARRAY_SIZE(lab); i++) {
		struct turn t = { .test = test, .free = i & 1 };
		struct refs_dev *dev, *ovl;
		struct refs_fsck_eng *e;
		u32 found, n;
		char path[512];
		int ret;

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i / 2]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(dev, LIMIT, NULL, &e),
				0);
		found = left(e);
		refs_fsck_eng_free(e);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl),
				0);
		ret = refs_fsck_commit(ovl, NULL, NULL, turn, &t);
		if (ret)
			printf("        # %s: not damaged (%d)\n", lab[i / 2], ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, NULL, &e),
				0);
		for (n = 0, k = 0; k < refs_fsck_eng_report(e)->n; k++)
			n += refs_fsck_eng_report(e)->f[k].at.cls ==
			     (t.free ? REFS_CLS_LEAK : REFS_CLS_INUSE);
		KUNIT_EXPECT_EQ(test, n, t.n);
		if (!ret && t.n) {
			try(test, e, t.free ? &leak : &inuse);
			KUNIT_EXPECT_EQ(test, left(e), found);
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, ovl), 0);
			for (k = 0; k < t.n; k++)
				same_data(test, dev, ovl, t.at[k]);
			ran[t.free]++;
		}
		refs_fsck_eng_free(e);
		refs_dev_put(ovl);
		refs_dev_put(dev);
	}
	printf("        # %u volumes with used clusters free, %u with leaks\n",
	       ran[0], ran[1]);
	KUNIT_EXPECT_TRUE(test, ran[0] > 5 && ran[1] > 5);
}

static u32 found(const struct refs_fsck_eng *e, enum refs_strict_cls cls)
{
	const struct refs_strict_report *r = refs_fsck_eng_report(e);
	u32 i, n = 0;

	for (i = 0; i < r->n; i++)
		n += r->f[i].at.cls == cls;
	return n;
}

/*
 * R16 on volumes 2.0.0-beta7 filled (REFS_FSCK_FULL_DIR): 0xFFFF on full
 * rows with file data alone (F-WR-139), and its wrong limits (F-WR-141).
 * The repairs stay in memory, the volumes are not written.
 */
static void alloc_full_nc(struct kunit *test)
{
	static const char *const vol[] = {
		"3.7-4k-fullcont.img", "3.14-4k-fullcont.img"
	};
	const char *dir = getenv("REFS_FSCK_FULL_DIR");
	unsigned int i;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_FULL_DIR not set");
	for (i = 0; i < ARRAY_SIZE(vol); i++) {
		struct refs_fsck_eng *e;
		struct refs_dev *dev;
		char path[512];

		snprintf(path, sizeof(path), "%s/%s", dir, vol[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(dev, LIMIT, NULL, &e), 0);
		KUNIT_EXPECT_EQ(test, found(e, REFS_CLS_NC), 1);
		try(test, e, &nc);
		KUNIT_EXPECT_EQ(test, found(e, REFS_CLS_NC), 0);
		if (found(e, REFS_CLS_SEP))
			try(test, e, &sep);
		KUNIT_EXPECT_EQ(test, left(e), 0);
		refs_fsck_eng_free(e);
		refs_dev_put(dev);
	}
}

static struct kunit_case refs_fsck_alloc_cases[] = {
	KUNIT_CASE(alloc_each),
	KUNIT_CASE(alloc_area),
	KUNIT_CASE(alloc_lab),
	KUNIT_CASE(alloc_full_nc),
	{}
};

static struct kunit_suite refs_fsck_alloc_suite = {
	.name = "refs_fsck_alloc",
	.test_cases = refs_fsck_alloc_cases,
};

kunit_test_suite(refs_fsck_alloc_suite);
