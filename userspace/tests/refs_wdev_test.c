// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wdev_test.c - KUnit-style tests of the recording and cutting device
 * (spec 030 T032, T033): event order, the cut, a single failing event, and
 * the replays (prefix, seeded subset of the unflushed writes, torn write).
 * Userspace only; the data is invented.
 */
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_wdev.h"

#define SIZE	(64 * 1024)

struct env {
	struct refs_dev *mem;
	struct refs_wdev *w;
	u8 *base;
	u8 *img;
};

static void env_open(struct kunit *test, struct env *e)
{
	u8 *zero = kunit_kzalloc(test, SIZE, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, zero);
	e->base = kunit_kzalloc(test, SIZE, GFP_KERNEL);
	e->img = kunit_kzalloc(test, SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, e->base);
	KUNIT_ASSERT_NOT_NULL(test, e->img);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(zero, SIZE, &e->mem), 0);
	KUNIT_ASSERT_EQ(test, refs_wdev_create(e->mem, &e->w), 0);
}

static void env_close(struct env *e)
{
	refs_wdev_free(e->w);
	refs_dev_put(e->mem);
}

/* Write @len bytes of @val at @off through the wrapper */
static int put(struct env *e, u64 off, u8 val, u32 len)
{
	u8 buf[4096];

	memset(buf, val, sizeof(buf));
	return refs_dev_write(&e->w->dev, off, buf, len);
}

static void read_all(struct env *e, u8 *out)
{
	refs_dev_read(e->mem, 0, out, SIZE);
}

/* The wrapper needs a writable base and is writable itself */
static void wdev_create(struct kunit *test)
{
	struct refs_dev *ro = NULL;
	struct refs_wdev *w = NULL;
	u8 buf[16] = {};

	KUNIT_ASSERT_EQ(test, refs_memdev_create(buf, sizeof(buf), &ro), 0);
	KUNIT_EXPECT_EQ(test, refs_wdev_create(ro, &w), -EROFS);
	KUNIT_EXPECT_EQ(test, refs_wdev_create(NULL, &w), -EINVAL);
	refs_dev_put(ro);
}

/* T032: events are recorded in arrival order; reads are not events */
static void wdev_order(struct kunit *test)
{
	struct env e = {};
	const struct refs_wev *ev;
	u8 buf[8];

	env_open(test, &e);
	KUNIT_ASSERT_EQ(test, put(&e, 0, 1, 4096), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(&e.w->dev, 0, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_EQ(test, buf[0], 1);
	KUNIT_ASSERT_EQ(test, refs_dev_flush(&e.w->dev), 0);
	KUNIT_ASSERT_EQ(test, put(&e, 8192, 2, 512), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_flush(&e.w->dev), 0);
	KUNIT_EXPECT_EQ(test, refs_wdev_nevents(e.w), 4);
	ev = refs_wdev_event(e.w, 0);
	KUNIT_ASSERT_NOT_NULL(test, ev);
	KUNIT_EXPECT_EQ(test, ev->kind, REFS_WEV_WRITE);
	KUNIT_EXPECT_EQ(test, ev->off, 0);
	KUNIT_EXPECT_EQ(test, ev->len, 4096);
	KUNIT_EXPECT_EQ(test, refs_wdev_event(e.w, 1)->kind, REFS_WEV_FLUSH);
	ev = refs_wdev_event(e.w, 2);
	KUNIT_EXPECT_EQ(test, ev->kind, REFS_WEV_WRITE);
	KUNIT_EXPECT_EQ(test, ev->off, 8192);
	KUNIT_EXPECT_EQ(test, ev->len, 512);
	KUNIT_EXPECT_EQ(test, refs_wdev_event(e.w, 3)->kind, REFS_WEV_FLUSH);
	KUNIT_EXPECT_NULL(test, refs_wdev_event(e.w, 4));
	/* the device is not writable through a read-only view */
	KUNIT_EXPECT_EQ(test, refs_dev_write(&e.w->dev, SIZE, buf, 1), -ERANGE);
	env_close(&e);
}

/* T032: cut at k stops exactly k events, later ones fail and change nothing */
static void wdev_cut(struct kunit *test)
{
	u32 k;

	for (k = 0; k <= 6; k++) {
		struct env e = {};
		u32 i, ok = 0;
		u8 *zero = kunit_kzalloc(test, SIZE, GFP_KERNEL);

		env_open(test, &e);
		refs_wdev_cut_at(e.w, k);
		for (i = 0; i < 6; i++) {
			int ret = (i % 2) ? refs_dev_flush(&e.w->dev) :
					    put(&e, i * 4096, 0x40 + i, 4096);

			if (i < k) {
				KUNIT_EXPECT_EQ(test, ret, 0);
				ok++;
			} else {
				KUNIT_EXPECT_EQ(test, ret, -EIO);
			}
		}
		KUNIT_EXPECT_EQ(test, refs_wdev_nevents(e.w), k > 6 ? 6 : k);
		KUNIT_EXPECT_EQ(test, ok, k > 6 ? 6 : k);
		read_all(&e, e.img);
		/* writes at i >= k never reached the base */
		for (i = 0; i < 6; i += 2)
			KUNIT_EXPECT_EQ(test, e.img[i * 4096], i < k ? 0x40 + i : 0);
		KUNIT_EXPECT_NOT_NULL(test, zero);
		env_close(&e);
	}
}

/* One failing event: it alone returns -EIO and is not applied */
static void wdev_fail_one(struct kunit *test)
{
	struct env e = {};

	env_open(test, &e);
	refs_wdev_fail_at(e.w, 1);
	KUNIT_EXPECT_EQ(test, put(&e, 0, 1, 4096), 0);
	KUNIT_EXPECT_EQ(test, put(&e, 4096, 2, 4096), -EIO);
	KUNIT_EXPECT_EQ(test, put(&e, 8192, 3, 4096), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_flush(&e.w->dev), 0);
	KUNIT_EXPECT_EQ(test, refs_wdev_nevents(e.w), 3);
	read_all(&e, e.img);
	KUNIT_EXPECT_EQ(test, e.img[0], 1);
	KUNIT_EXPECT_EQ(test, e.img[4096], 0);
	KUNIT_EXPECT_EQ(test, e.img[8192], 3);
	env_close(&e);
}

/* T033: all events replayed equal the live result; prefixes are prefixes */
static void wdev_replay(struct kunit *test)
{
	struct env e = {};
	u32 n, i;

	env_open(test, &e);
	KUNIT_ASSERT_EQ(test, put(&e, 0, 1, 4096), 0);
	KUNIT_ASSERT_EQ(test, put(&e, 4096, 2, 4096), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_flush(&e.w->dev), 0);
	KUNIT_ASSERT_EQ(test, put(&e, 0, 3, 1024), 0);
	KUNIT_ASSERT_EQ(test, put(&e, 12288, 4, 4096), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_flush(&e.w->dev), 0);
	n = refs_wdev_nevents(e.w);
	KUNIT_ASSERT_EQ(test, n, 6);
	read_all(&e, e.base);
	memset(e.img, 0, SIZE);
	KUNIT_ASSERT_EQ(test, refs_wdev_replay(e.w, n, e.img, SIZE), 0);
	KUNIT_EXPECT_MEMEQ(test, e.img, e.base, SIZE);
	/* a prefix of k events holds exactly the writes among them */
	for (i = 0; i <= n; i++) {
		memset(e.img, 0, SIZE);
		KUNIT_ASSERT_EQ(test, refs_wdev_replay(e.w, i, e.img, SIZE), 0);
		KUNIT_EXPECT_EQ(test, e.img[0], i >= 4 ? 3 : i >= 1 ? 1 : 0);
		KUNIT_EXPECT_EQ(test, e.img[4096], i >= 2 ? 2 : 0);
		KUNIT_EXPECT_EQ(test, e.img[12288], i >= 5 ? 4 : 0);
		/* the part of the first page the second write left alone */
		KUNIT_EXPECT_EQ(test, e.img[2048], i >= 1 ? 1 : 0);
	}
	KUNIT_EXPECT_EQ(test, refs_wdev_replay(e.w, n + 1, e.img, SIZE), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_wdev_replay(e.w, n, e.img, 8192), -ERANGE);
	env_close(&e);
}

/* T033: a subset replay keeps what a flush made durable and may lose the rest */
static void wdev_subset(struct kunit *test)
{
	struct env e = {};
	u32 seed, lost0 = 0, kept0 = 0, lost1 = 0, kept1 = 0;

	env_open(test, &e);
	KUNIT_ASSERT_EQ(test, put(&e, 0, 1, 4096), 0);		/* before the flush */
	KUNIT_ASSERT_EQ(test, refs_dev_flush(&e.w->dev), 0);
	KUNIT_ASSERT_EQ(test, put(&e, 4096, 2, 4096), 0);	/* after it */
	KUNIT_ASSERT_EQ(test, put(&e, 8192, 3, 4096), 0);
	for (seed = 1; seed < 200; seed++) {
		memset(e.img, 0, SIZE);
		KUNIT_ASSERT_EQ(test, refs_wdev_replay_subset(e.w, 4, seed, e.img,
							      SIZE), 0);
		/* durable by the flush: always there */
		KUNIT_EXPECT_EQ(test, e.img[0], 1);
		if (e.img[4096])
			kept0++;
		else
			lost0++;
		if (e.img[8192])
			kept1++;
		else
			lost1++;
	}
	/* both outcomes occur, for both writes, and independently */
	KUNIT_EXPECT_GT(test, kept0, 20);
	KUNIT_EXPECT_GT(test, lost0, 20);
	KUNIT_EXPECT_GT(test, kept1, 20);
	KUNIT_EXPECT_GT(test, lost1, 20);
	/* the same seed gives the same subset */
	memset(e.img, 0, SIZE);
	memset(e.base, 0, SIZE);
	refs_wdev_replay_subset(e.w, 4, 77, e.img, SIZE);
	refs_wdev_replay_subset(e.w, 4, 77, e.base, SIZE);
	KUNIT_EXPECT_MEMEQ(test, e.img, e.base, SIZE);
	/* the flush is the end of the lossy window: the prefix holds it all */
	memset(e.img, 0, SIZE);
	KUNIT_ASSERT_EQ(test, refs_wdev_replay_subset(e.w, 2, 5, e.img, SIZE), 0);
	KUNIT_EXPECT_EQ(test, e.img[0], 1);
	env_close(&e);
}

/* T033: a torn write is a prefix of the write's bytes */
static void wdev_torn(struct kunit *test)
{
	struct env e = {};

	env_open(test, &e);
	KUNIT_ASSERT_EQ(test, put(&e, 0, 1, 4096), 0);
	KUNIT_ASSERT_EQ(test, put(&e, 4096, 2, 4096), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_flush(&e.w->dev), 0);
	KUNIT_ASSERT_EQ(test, refs_wdev_replay_torn(e.w, 1, 1536, e.img, SIZE), 0);
	KUNIT_EXPECT_EQ(test, e.img[0], 1);
	KUNIT_EXPECT_EQ(test, e.img[4095], 1);
	KUNIT_EXPECT_EQ(test, e.img[4096], 2);
	KUNIT_EXPECT_EQ(test, e.img[4096 + 1535], 2);
	KUNIT_EXPECT_EQ(test, e.img[4096 + 1536], 0);
	/* a flush cannot be torn, nor can an event beyond the record */
	KUNIT_EXPECT_EQ(test, refs_wdev_replay_torn(e.w, 2, 0, e.img, SIZE), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wdev_replay_torn(e.w, 3, 0, e.img, SIZE), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wdev_replay_torn(e.w, 1, 4097, e.img, SIZE),
			-ERANGE);
	env_close(&e);
}

static struct kunit_case refs_wdev_test_cases[] = {
	KUNIT_CASE(wdev_create),
	KUNIT_CASE(wdev_order),
	KUNIT_CASE(wdev_cut),
	KUNIT_CASE(wdev_fail_one),
	KUNIT_CASE(wdev_replay),
	KUNIT_CASE(wdev_subset),
	KUNIT_CASE(wdev_torn),
	{}
};

static struct kunit_suite refs_wdev_test_suite = {
	.name = "refs_wdev",
	.test_cases = refs_wdev_test_cases,
};

kunit_test_suite(refs_wdev_test_suite);
